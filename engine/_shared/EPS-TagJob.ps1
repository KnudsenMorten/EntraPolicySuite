# EntraPolicySuite -- the tagging job: the whole pipeline for user or device tagging (DESIGN §2a, §4, §5.2, §5.3, §5.8):
#   scope -> collect (Graph) -> evaluate + decide (EPS-TagEngine) -> guard (EPS-Guard) -> apply -> record -> report
# Preview = the same run without apply. Every change of a run is recorded in eps.TagChange with its old value, which is
# what the troubleshooting view, the tamper monitor ("the engine's own change") and undo read.
# Dot-source EPS-Conditions, EPS-TagEngine, EPS-Guard, EPS-SqlStore, EPS-Graph and EPS-Exchange first.

Set-StrictMode -Off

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

function Get-EpsScopedObjects {
    # The scope (DESIGN §5.8): everyone, or a list of ids / UPNs / names, or a filter on the collected objects, or (TAG-TEST)
    # the users in an OU (their onPremisesDistinguishedName). A group scope is turned into ids by Invoke-EpsTagJob first.
    # A scoped run says so in its record.
    param([object[]]$Objects, $Scope)
    if (-not $Scope -or $Scope.Kind -eq 'Everyone') { return $Objects }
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
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [object[]]$Changes = @())
    if (-not $Changes.Count) { return 0 }
    $dt = [System.Data.DataTable]::new()
    foreach ($c in 'RunId', 'ObjectType', 'ObjectId', 'ObjectName', 'Directory', 'TagType', 'Attribute', 'OldValue', 'NewValue', 'Reason', 'Persona', 'RuleIds', 'Status', 'Error', 'Via') {
        $col = $dt.Columns.Add($c); if ($c -in 'RunId', 'ObjectId') { $col.DataType = [guid] }
    }
    foreach ($c in $Changes) {
        $row = $dt.NewRow()
        $row.RunId = $RunId; $row.ObjectType = $c.ObjectType; $row.ObjectId = [guid]$c.ObjectId; $row.ObjectName = $c.ObjectName
        $row.Directory = $c.Directory; $row.TagType = $c.TagType; $row.Attribute = $c.Attribute
        $row.OldValue = if ([string]::IsNullOrEmpty($c.OldValue)) { [DBNull]::Value } else { $c.OldValue }
        $row.NewValue = if ([string]::IsNullOrEmpty($c.NewValue)) { [DBNull]::Value } else { $c.NewValue }
        $row.Reason = $c.Reason; $row.Persona = if ($c.Persona) { $c.Persona } else { [DBNull]::Value }
        $row.RuleIds = (@($c.RuleIds) -join ','); $row.Status = if ($c.Status) { $c.Status } else { 'Planned' }
        $row.Error = if ($c.Error) { $c.Error } else { [DBNull]::Value }
        $row.Via = if ($c.Via) { $c.Via } else { [DBNull]::Value }
        $dt.Rows.Add($row)
    }
    $conn = New-EpsSqlConnection -ConnectionString $ConnectionString
    try {
        Open-EpsSqlConnection $conn
        $bcType = ($conn.GetType().FullName -replace 'SqlConnection$', 'SqlBulkCopy') -as [type]
        $bc = $bcType::new($conn); $bc.DestinationTableName = 'eps.TagChange'; $bc.BatchSize = (Get-EpsShrunkSize -Base 5000 -Min 100); $bc.BulkCopyTimeout = 600
        foreach ($col in $dt.Columns) { [void]$bc.ColumnMappings.Add($col.ColumnName, $col.ColumnName) }
        $bc.WriteToServer($dt)
    } finally { $conn.Dispose() }
    $Changes.Count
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
    $applied = 0; $failed = 0; $queued = 0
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
            $c | Add-Member -NotePropertyName Status -NotePropertyValue 'Failed' -Force
            $c | Add-Member -NotePropertyName Error -NotePropertyValue "$($_.Exception.Message)" -Force; $failed++
        }
    }
    [pscustomobject]@{ Applied = $applied; Failed = $failed; Queued = $queued }
}

function Invoke-EpsTagJob {
    <#
    .SYNOPSIS
        One tagging run. -Mode Preview builds and records the plan and writes nothing to the tenant; -Mode Apply also
        applies it unless the mass-change guard holds the run. Returns the run record.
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
        [guid]$RunId = [guid]::NewGuid()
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
    # V1-PARITY P16: Log.Level.<Job> - Off keeps warnings and errors, Verbose adds a line per planned change
    $__epsLogLevel = if (Get-Command Get-EpsLogLevel -ErrorAction SilentlyContinue) { Get-EpsLogLevel -ConnectionString $ConnectionString -Feature $job } else { 'Normal' }
    $log = { param($level, $msg) if ((Get-Command Test-EpsLogLine -ErrorAction SilentlyContinue) -and -not (Test-EpsLogLine -Level $__epsLogLevel -Line $level)) { return }; $script:__seq++; Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $runId; s = $script:__seq; l = $level; m = $msg } -Query 'INSERT INTO eps.RunLog (RunId, Seq, Level, Message) VALUES (@r, @s, @l, @m)' | Out-Null }
    $script:__seq = 0
    try {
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
            $gm = Get-EpsEntraGroupMembers -GroupNames @(& $sv 'Values') -ConnectionString $ConnectionString -Notes $gNotes -Refused $gRefused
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
                try { $Context.EntraGroupMembers = Get-EpsEntraGroupMembers -GroupNames $names -ConnectionString $ConnectionString -Notes $gNotes -Refused $Context.EntraGroupsRefused }
                catch { $Context.EntraGroupMembers = $null; & $isolate 'Entra group membership' $_.Exception.Message }
                foreach ($n in $gNotes) { & $log 'Warning' $n }
            }
            if ($needs -contains 'Mailboxes') {
                if ($TenantId) {
                    try { $Context.Mailboxes = Get-EpsExchangeRecipients -TenantId $TenantId; & $log 'Info' "read $($Context.Mailboxes.Count) Exchange recipient(s)" }
                    catch { $Context.Mailboxes = $null; & $isolate 'Exchange recipients' $_.Exception.Message }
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
                } else { & $log 'Warning' 'no hybrid worker heartbeat in 30 min: AD group membership not available' }
            }
        }
        $scoped = @(Get-EpsScopedObjects -Objects $Objects -Scope $evalScope)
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
        $sum = Get-EpsPlanSummary $plan
        foreach ($k in $plan.Unavailable.Keys) { & $log 'Warning' "unavailable: $k ($($plan.Unavailable[$k]) condition check(s) skipped)" }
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
        [void](Write-EpsTagChanges -ConnectionString $ConnectionString -RunId $runId -Changes (@($plan.Changes) + @(if ($plan.UnknownRows) { $plan.UnknownRows })))
        $status = 'Succeeded'; $held = $null; $applied = 0; $failed = 0; $queuedAd = 0
        if ($Mode -eq 'Apply') {
            $prev = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $job; id = $runId } -Query "SELECT TOP 1 Planned, Overwrites FROM eps.Run WHERE Job = @j AND Mode = 'Apply' AND Status IN ('Succeeded', 'PartlyFailed') AND Scope IS NULL AND RunId <> @id ORDER BY StartedAtUtc DESC")[0]
            # a scoped run (one user, a test group) is measured as it is; the guard protects the run on everyone
            $g = Test-EpsMassChangeGuard -Summary $sum -Previous $(if ($Scope) { @{ Planned = $sum.Changes; Overwrites = $sum.Overwrites } } else { $prev }) -Settings $GuardSettings -Job $job -ApprovedBy $ApprovedBy
            if ($g.Held) {
                $status = 'Held'; $held = $g.Reason
                & $log 'Warning' "HELD by the mass-change guard: $($g.Reason)"
                foreach ($c in $plan.Changes) { $c | Add-Member -NotePropertyName Status -NotePropertyValue 'Skipped' -Force; $c | Add-Member -NotePropertyName Error -NotePropertyValue 'run held by the mass-change guard' -Force }
            } else {
                $res = Invoke-EpsApplyChanges -ObjectType $ObjectType -Changes @($plan.Changes) -Context $Context -TenantId $TenantId
                $applied = $res.Applied; $failed = $res.Failed; $queuedAd = $res.Queued
                if ($failed) { $status = 'PartlyFailed'; & $log 'Warning' "$failed change(s) failed - see the run's changes" }
            }
            if ($g.Record) { $script:EpsLastGuardRecord = $g.Record }   # the job's caller sends it (mail, uplink: GUARD-1.2)
        }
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
            id = $runId; st = $status; h = $held; o = $sum.Objects; p = $sum.Changes; ow = $sum.Overwrites; a = $applied; f = $failed; sk = $sum.Skipped
            js = ([ordered]@{ ByValue = $sum.ByValue; ByRule = $sum.ByRule; Matched = $sum.Matched; Unavailable = $sum.Unavailable; Unchanged = $sum.Unchanged; ObjectsChanged = $sum.ObjectsChanged
                    UnknownTags = $sum.UnknownTags; Codes = @($sum.Codes); Sources = @($sum.Sources); FailedConditions = @($sum.FailedConditions.Keys)
                    RuleSetHash = $ruleHash; Test = $isTest; TagTypes = @($pickTypes); TracedMax = $(if ($isTest) { $script:EpsTagTestTraceMax })
                    HitMax = $script:EpsRuleHitMax; HitsCapped = @($hitsCapped)
                    GoLive = $(if ($goLive) { [ordered]@{ TestRunId = $testRunId } }); Staged = $stagedInfo
                    Traces = $(if ($traceIds.Count) { @($plan.Traces.Values) }) } | ConvertTo-Json -Compress -Depth 8)
        } -Query 'UPDATE eps.Run SET EndedAtUtc = SYSUTCDATETIME(), Status = @st, HeldReason = @h, Objects = @o, Planned = @p, Overwrites = @ow, Applied = @a, Failed = @f, Skipped = @sk, SummaryJson = @js WHERE RunId = @id' | Out-Null
        # INSTALL-PRO (2.0.86): the Pro Business cap - the users a whole-tenant user run looked at, noted on the licence and
        # (at 90 % or more) as ONE warning line on this run. A warning only: tagging never stops at the cap.
        if ($ObjectType -eq 'User' -and $null -eq $Scope -and (Get-Command Invoke-EpsLicenceUsageNote -ErrorAction SilentlyContinue)) { [void](Invoke-EpsLicenceUsageNote -ConnectionString $ConnectionString -UsersInScope $sum.Objects -Log $log) }
        [pscustomobject]@{ RunId = $runId; Job = $job; Mode = $Mode; Status = $status; HeldReason = $held; Summary = $sum; Applied = $applied; Failed = $failed; Queued = $queuedAd; Plan = $plan; RuleSetHash = $ruleHash }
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
        The opt-in directory trigger (<Job>.RunOnDirectoryChange; owner 2026-10-31: off by default, "there are millions of
        chg"): a Graph delta of EXACTLY the properties the rules read; the objects that changed are tagged, nothing else.
        The first check only notes "from now on" ($deltatoken=latest); a check that finds nothing records no run; the
        delta link moves on only after the run succeeded, so a failed run is tried again with the same changes.
        Returns @{ Action = Baseline | NoChange | Ran; Changed; Run }.
    #>
    param([Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType, [Parameter(Mandatory)][ValidateSet('Preview', 'Apply')][string]$Mode,
          [Parameter(Mandatory)][string]$ConnectionString, [hashtable]$GuardSettings = @{}, [int]$MaxObjects = 1000)
    $catalog = Import-EpsConditionCatalog -CustomConditions @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Id AS id, ObjectType AS objectType, Property AS property, Operator AS operator, Guard AS guard, Description AS description, CAST(1 AS bit) AS custom FROM eps.ConditionType WHERE Enabled = 1")
    $rules = Read-EpsTagRules -ConnectionString $ConnectionString -ObjectType $ObjectType
    # the properties the rules read - a delta of them (the tag attributes only when a rule reads one: the engine's own
    # writes are then one extra no-change run, never a loop)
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
    # many changes at once: one run on everyone is cheaper than reading them one filter at a time
    $scope = if ($ids.Count -gt $MaxObjects) { $null } else { @{ Kind = 'Objects'; Values = $ids; ById = $true; Trigger = 'directory' } }
    $r = Invoke-EpsTagJob -ObjectType $ObjectType -Mode $Mode -ConnectionString $ConnectionString -Scope $scope -GuardSettings $GuardSettings
    & $save $d.DeltaLink
    @{ Action = 'Ran'; Changed = $ids.Count; Run = $r }
}
