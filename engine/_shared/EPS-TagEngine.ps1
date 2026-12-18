# EntraPolicySuite -- the tag engine: evaluate (rules: conditions) -> decide (plan) for user and device tagging
# (DESIGN §2a pipeline, §5.2, §5.3). It builds the PLAN only - every change it would make, with old and new value and
# the rule behind it. Preview = this plan; apply, troubleshooting (one object, -Trace) and undo all start from it.
# Writes nothing. Dot-source EPS-Conditions.ps1 first.
#
# v1 rule semantics, kept 1:1 (C:\SCRIPTS\Entra-Policy-Suite\Entra-ID-User-Tagging.ps1 / -Device-Tagging.ps1):
#   * a rule is a CARD = v1's rows with the same Persona|TagType|TagValueAD|TagValueCloud|ConditionGroup (blank group =
#     a card of its own); its conditions are ANDed; cards are evaluated in Order (v1: CSV order, on every PS version).
#   * ValueMode per tag type: First (default) = the first matching card wins; Last = the last; Multiple = every match,
#     in order, blanks skipped, duplicates removed case-insensitively, joined with ','.
#   * a Modified value (Exchange conditions) is taken from the card's LAST condition and gets 'Cloud_' / 'AD_Synced_'
#     inserted after its first '_'.
#   * a user value is skipped when its AD or cloud value is empty, or longer than 1024 characters (extensionAttribute
#     limit); a device value may be empty (= clear the attribute), as in v1.
#   * a tag type that got no value gets its fallback (v1: Classification NonManaged_User_*, Authentication
#     NonManaged_User_*_MFA, DeviceCategory Unknown_DeviceCategory); a CopyProperty fallback (v1 Company <- companyName)
#     applies only when the tag type has no enabled rules at all, and never clears.
#   * an existing value equal to the new one (case-insensitive, as v1's -eq) is not changed.
# Fixed against v1 (DESIGN D3 / owner to confirm, REQUIREMENTS §2): a user is AD-synced when onPremisesSyncEnabled is
# TRUE. v1 tested the value as a [string], so 'False' (sync switched off, the object now cloud-managed) was sent to AD.

Set-StrictMode -Off
. (Join-Path $PSScriptRoot 'EPS-FastEval.ps1')   # the compiled property-condition path (always loaded with the engine)

function Get-EpsTagBaseSelect {
    param([ValidateSet('User', 'Device')][string]$ObjectType)
    # 2.1.142 ASSET-COUNTS: + accountEnabled and userType - two fields of the SAME read (no new scan, the same User.Read.All), so a
    # whole-tenant run can count its enabled member users and its guests (Get-EpsUserAssetCounts)
    if ($ObjectType -eq 'User') { @('id', 'userPrincipalName', 'displayName', 'onPremisesSyncEnabled', 'onPremisesExtensionAttributes', 'onPremisesUserPrincipalName', 'onPremisesSecurityIdentifier', 'companyName', 'accountEnabled', 'userType') }
    else { @('id', 'deviceId', 'displayName', 'extensionAttributes') }
}

function Get-EpsUserAssetCounts {
    <# PURE. 2.1.142 ASSET-COUNTS (framework §8.11) + TELEMETRY-SAME-1: from the users a whole-tenant run READ (no new scan) ->
       [ordered]@{ users = the ENABLED MEMBER users (accountEnabled true, userType Member - cloud-only and AD-synced, each once);
       guests = the guest users, enabled or not }. $null when the read did not CARRY both fields on every object (an older
       select): the counts are then left out, never guessed. A field that is there but empty counts as neither (the same rule
       as the CA analyzer's filter userType eq 'Member' and accountEnabled eq true). An object with no id is not a user. #>
    param([object[]]$Objects = @())
    $m = 0; $g = 0; $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $has = { param($o, $n) if ($o -is [System.Collections.IDictionary]) { $o.Contains($n) } else { $null -ne $o.PSObject.Properties[$n] } }
    # one read = one select: the fields are checked on the first and the last object (a 200,000-user tenant stays one pass)
    $nn = @(foreach ($x in @($Objects)) { if ($null -ne $x) { $x } })
    foreach ($o in @($(if ($nn.Count) { $nn[0]; $nn[-1] }))) { if (-not (& $has $o 'accountEnabled') -or -not (& $has $o 'userType')) { return $null } }
    foreach ($o in $nn) {
        $id = [string](Get-EpsValue $o 'id'); if (-not $id.Trim() -or -not $seen.Add($id)) { continue }
        $en = Get-EpsValue $o 'accountEnabled'; $ut = [string](Get-EpsValue $o 'userType')
        if ($ut -ieq 'Guest') { $g++ } elseif ($ut -ieq 'Member' -and "$en" -match '^(?i)true$') { $m++ }
    }
    [ordered]@{ users = $m; guests = $g }
}

function ConvertTo-EpsModifiedValue {
    # v1: 'Exchange_SharedMailbox' -> 'Exchange_Cloud_SharedMailbox' / 'Exchange_AD_Synced_SharedMailbox'.
    param([string]$Value, [string]$Insert)
    $i = $Value.IndexOf('_')
    if ($i -ge 0) { $Value.Substring(0, $i + 1) + $Insert + $Value.Substring($i + 1) } else { $Value }
}

function Resolve-EpsMatchValue {
    param([System.Collections.IList]$List, [string]$Mode, [string]$Field)
    switch ($Mode) {
        'Last'     { [string]$List[$List.Count - 1].$Field }
        'Multiple' {
            $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $vals = foreach ($m in $List) { $v = [string]$m.$Field; if (-not [string]::IsNullOrWhiteSpace($v) -and $seen.Add($v.Trim())) { $v.Trim() } }
            @($vals) -join ','
        }
        default    { [string]$List[0].$Field }
    }
}

function Invoke-EpsTagPlan {
    <#
    .SYNOPSIS
        Builds the tagging plan for a set of users or devices. Writes nothing.
    .PARAMETER Rules
        Rule cards: @{ RuleId; Order; Persona; TagType; TagValueAD; TagValueCloud; Enabled; Conditions = @(@{ ConditionType; Target }) }.
        Device cards carry their one value in both TagValueAD and TagValueCloud.
    .PARAMETER TagTypes
        Name -> @{ Name; ObjectType; Attribute; ValueMode; FallbackAD; FallbackCloud; FallbackFromProperty; Enabled }.
    .PARAMETER Context
        Run data the condition modules read: EntraGroupMembers, AdGroupMembers, Mailboxes, SkuPartNumbers. A key left
        out = that source was not read; rules that need it are reported unavailable.
    .PARAMETER Trace
        Object ids (or '*') to record the whole decision for - the troubleshooting view (DESIGN §5.8). Tracing evaluates
        every card and every condition, so it is for one object or a few, not a whole tenant.
    #>
    param(
        [Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType,
        [object[]]$Objects = @(),
        [object[]]$Rules = @(),
        [Parameter(Mandatory)][hashtable]$TagTypes,
        [Parameter(Mandatory)][hashtable]$Catalog,
        [hashtable]$Context = @{},
        [string[]]$Trace = @()
    )
    $isUser = $ObjectType -eq 'User'
    $types = @{}
    foreach ($t in $TagTypes.Values) { if ($t.ObjectType -eq $ObjectType) { $types[$t.Name] = $t } }
    # PRIORITY-1 (2.1.94, owner 2026-12-06: "the priority to match the order it is processed in the gui + grid mode"): the
    # run order = Order, and on an equal Order the order the cards came in (Read-EpsTagRules: [Order], RuleId). Sort-Object
    # alone keeps that tie only for a short list (its default sort is not stable), so the input position is the second key.
    # Get-EpsRulePriority (EPS-Rules.ps1) uses the same two keys for the Priority the Rules page shows.
    $seq = 0
    $cards = @($Rules | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ I = ($seq++); C = $_ } } | Sort-Object { [int]$_.C.Order }, { $_.I } | ForEach-Object { $_.C })
    # each card's priority = its place among the cards of its tag type in that order (disabled ones count too: the page
    # shows them in their place) - named in the trace with the rule that won (the test run's "priority 2 of 5")
    $prioOf = @{}; $prioN = @{}
    foreach ($c in $cards) { $pk = "$($c.TagType)"; $prioN[$pk] = 1 + [int]$prioN[$pk]; $prioOf["$($c.RuleId)"] = $prioN[$pk] }
    # each card's conditions with their definition looked up ONCE per run (not once per object)
    $compiled = [System.Collections.Generic.Dictionary[object, object]]::new()   # keyed by the card itself (reference)
    foreach ($c in $cards) {
        $compiled[$c] = @(foreach ($k in $c.Conditions) {
            @{ Def = $Catalog["${ObjectType}:$($k.ConditionType)"]; ConditionType = [string]$k.ConditionType; Target = [string]$k.Target } })
    }
    # the fast path: every card's PROPERTY conditions compiled once; per object only the candidate cards (whose property
    # conditions all pass) are walked below. A traced object takes the full path, which explains every condition.
    $fast = New-EpsFastCards -Cards $cards -Catalog $Catalog -ObjectType $ObjectType
    $all = if ($cards.Count) { [int[]](0..($cards.Count - 1)) } else { [int[]]@() }
    $ruleCountByType = @{}
    foreach ($c in $cards) { if ($c.Enabled -ne $false) { $ruleCountByType[$c.TagType] = 1 + [int]$ruleCountByType[$c.TagType] } }
    $traceAll = $Trace -contains '*'
    $traceSet = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Trace), [StringComparer]::OrdinalIgnoreCase)

    $plan = @{
        ObjectType = $ObjectType; Objects = 0; Unchanged = 0
        Changes = [System.Collections.Generic.List[object]]::new()
        Skipped = [System.Collections.Generic.List[object]]::new()
        Unavailable = @{}; Traces = @{}
        # TRUST-1: Failed = condition type -> how often its module threw; UnknownTags = object x tag type left as it is
        Failed = @{}; FailedSample = [ordered]@{}; UnknownTags = 0; UnknownRows = [System.Collections.Generic.List[object]]::new()
        Matched = @{}   # rule id -> objects the rule DECIDED (changed or already right): the Rules page's "Matched"
        # RULES-MATCHED (owner 2026-11-03: "maybe give more context here which users are in scope like a list" / "a button
        # with more context"): rule id -> WHO it decided - at most $script:EpsRuleHitMax per rule and run (the count above
        # stays exact; a 200,000-user tenant keeps a bounded list); written to eps.TagRuleHit by the tagging job
        Hits = @{}
    }
    $hitMax = if ($script:EpsRuleHitMax) { [int]$script:EpsRuleHitMax } else { 10000 }

    # one change proposal - defined ONCE; it reads $obj / $id / $tr / $ext of the object being planned at call time
    $propose = {
        param($tt, [string]$value, [string]$reason, [string]$persona, $ruleIds)
        $attr = $tt.Attribute
        $old = Get-EpsValue $ext $attr
        $oldS = [string]$old
        $same = [string]::Equals($oldS, $value, [StringComparison]::OrdinalIgnoreCase)
        foreach ($rid in @($ruleIds)) {
            if ($null -eq $rid -or "$rid" -eq '') { continue }
            $plan.Matched["$rid"] = 1 + [int]$plan.Matched["$rid"]
            $hl = $plan.Hits["$rid"]
            if ($null -eq $hl) { $hl = [System.Collections.Generic.List[object]]::new(); $plan.Hits["$rid"] = $hl }
            if ($hl.Count -lt $hitMax) { $hl.Add(@($id, $name, $tt.Name, $value, $oldS, (-not $same))) }
        }
        # PRIORITY-1: the rule(s) that decided it, each with its priority in its tag type at run time
        if ($tr) { $tr.Decisions.Add(@{ TagType = $tt.Name; Attribute = $attr; Current = $oldS; Wanted = $value; Reason = $reason; Persona = $persona; Action = $(if ($same) { 'NoChange' } else { 'Change' })
            RuleIds = @($ruleIds | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { "$_" })
            Priorities = @($ruleIds | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { @{ RuleId = "$_"; Priority = [int]$prioOf["$_"]; Of = [int]$prioN[$tt.Name] } }) }) }
        if ($same) { $plan.Unchanged++; return }
        $plan.Changes.Add([pscustomobject]@{
            ObjectType = $ObjectType; ObjectId = $id; ObjectName = $name
            Directory  = $(if ($synced) { 'AD' } else { 'Cloud' })
            OnPremisesUserPrincipalName = $(if ($synced) { [string](Get-EpsValue $obj 'onPremisesUserPrincipalName') })
            OnPremisesSecurityIdentifier = $(if ($synced) { [string](Get-EpsValue $obj 'onPremisesSecurityIdentifier') })
            TagType = $tt.Name; Attribute = $attr; OldValue = $oldS; NewValue = $value
            Overwrite = -not [string]::IsNullOrEmpty($oldS); Reason = $reason; Persona = $persona; RuleIds = @($ruleIds)
        })
    }

    foreach ($obj in $Objects) {
        # 2.1.135 (support fix e5d532d1): an object with no id (a $null from an empty list) is never planned - no change with an empty id
        if ($null -eq $obj -or -not ([string](Get-EpsValue $obj 'id')).Trim()) { continue }
        $plan.Objects++
        $id = [string](Get-EpsValue $obj 'id')
        $name = if ($isUser) { [string](Get-EpsValue $obj 'userPrincipalName') } else { [string](Get-EpsValue $obj 'displayName') }
        $synced = $isUser -and [bool](Get-EpsValue $obj 'onPremisesSyncEnabled')
        $ext = if ($isUser) { Get-EpsValue $obj 'onPremisesExtensionAttributes' } else { Get-EpsValue $obj 'extensionAttributes' }
        $tr = $null
        if ($traceAll -or $traceSet.Contains($id) -or ($name -and $traceSet.Contains($name))) {
            $tr = @{ ObjectId = $id; Name = $name; Synced = $synced; Rules = [System.Collections.Generic.List[object]]::new(); Decisions = [System.Collections.Generic.List[object]]::new() }
            $plan.Traces[$id] = $tr
        }
        $matchesByType = [ordered]@{}
        $unknownByType = [ordered]@{}   # TRUST-1: tag type -> why it is unknown for this object (a source not read / a condition failed)

        $useFast = $null -eq $tr
        $indexes = if ($useFast) { [Eps.FastEval]::Candidates($obj, $fast.Cards) } else { $all }
        foreach ($ci in $indexes) {
            $card = $cards[$ci]
            $tt = $types[$card.TagType]
            $why = if ($card.Enabled -eq $false) { 'rule disabled' } elseif (-not $tt) { "unknown tag type '$($card.TagType)'" } elseif ($tt.Enabled -eq $false) { "tag type '$($card.TagType)' disabled" }
            if ($why) { if ($tr) { $tr.Rules.Add(@{ RuleId = $card.RuleId; Persona = $card.Persona; TagType = $card.TagType; Result = 'Skipped'; Reason = $why }) }; continue }
            $mode = if ($tt.ValueMode) { $tt.ValueMode } else { 'First' }
            if ($mode -eq 'First' -and $matchesByType.Contains($card.TagType)) {
                if ($tr) { $tr.Rules.Add(@{ RuleId = $card.RuleId; Persona = $card.Persona; TagType = $card.TagType; Result = 'NotNeeded'; Reason = 'an earlier rule already decided this tag type (First)' }) }
                continue
            }
            $met = @($card.Conditions).Count -gt 0     # a card without conditions never matches (it would match everyone)
            $modified = $null
            # never "$x = if (...) { [List]::new() }": an empty list is enumerated away and $x ends up $null
            $condTrace = $null
            if ($tr) { $condTrace = [System.Collections.Generic.List[object]]::new() }
            $explain = $null -ne $tr
            # fast path: the property conditions already passed - only the rest (modules, unknown types) is evaluated
            # here, and the Modified value counts only when the card's LAST condition is one of them (v1)
            $toEval = if ($useFast) { $fast.Rest[$ci] } else { $compiled[$card] }
            # TRUST-1 point 3 (framework; Invardia 2026-11-12: "an unread source must NEVER re-tag"): a condition whose source
            # was not read - or that FAILED (a module that throws) - is UNKNOWN, never "not met". A card with an unknown
            # condition and no condition that is surely false is UNKNOWN: its tag type is left as it is for this object (no
            # change, no fallback), named per object; the run stays whole (eps-src-0101 / eps-rule-0101)
            $unknownWhy = $null
            foreach ($cond in $toEval) {
                $r = if ($cond.Def) {
                         try { Test-EpsCondition $cond.Def $cond.Target $obj $Context $explain }
                         catch { $plan.Failed["$($cond.ConditionType)"] = 1 + [int]$plan.Failed["$($cond.ConditionType)"]
                                 # the key names the condition only (bounded: an error text naming the object would make one key per object);
                                 # the first error text is kept as a sample for the run log
                                 if (-not $plan.FailedSample.Contains("$($cond.ConditionType)")) { $plan.FailedSample["$($cond.ConditionType)"] = (("$($_.Exception.Message)") -split "`n")[0] }
                                 @{ Met = $false; Unavailable = "the condition $($cond.ConditionType) failed" } }
                     } else { $plan.Failed["$($cond.ConditionType)"] = 1 + [int]$plan.Failed["$($cond.ConditionType)"]   # a rule that names no known condition is a failing rule (eps-rule-0101)
                              @{ Met = $false; Unavailable = "unknown condition type '$($cond.ConditionType)'" } }
                # a condition that answers nothing (no result, no Met) has not decided anything: a failing condition, not "false"
                if ($null -eq $r -or $null -eq $r.Met) { $plan.Failed["$($cond.ConditionType)"] = 1 + [int]$plan.Failed["$($cond.ConditionType)"]; if (-not $plan.FailedSample.Contains("$($cond.ConditionType)")) { $plan.FailedSample["$($cond.ConditionType)"] = 'it returned no result' }; $r = @{ Met = $false; Unavailable = "the condition $($cond.ConditionType) failed" } }
                $modified = $r.Modified
                if ($r.Unavailable) { $plan.Unavailable[$r.Unavailable] = 1 + [int]$plan.Unavailable[$r.Unavailable] }
                if ($null -ne $condTrace) { $condTrace.Add(@{ ConditionType = $cond.ConditionType; Target = $cond.Target; Met = [bool]$r.Met; Actual = $r.Actual; Unavailable = $r.Unavailable }) }
                if ($r.Unavailable) { if (-not $unknownWhy) { $unknownWhy = "$($r.Unavailable)" }; continue }   # unknown: the other conditions decide whether it can still be false
                if (-not $r.Met) { $met = $false; $unknownWhy = $null; if (-not $tr) { break } }
            }
            if (-not $met) { $unknownWhy = $null }   # a condition that is surely false decides: not matched, whatever is unknown
            if ($tr) { $tr.Rules.Add(@{ RuleId = $card.RuleId; Persona = $card.Persona; TagType = $card.TagType; Result = $(if ($unknownWhy) { 'Unknown' } elseif ($met) { 'Matched' } else { 'NotMatched' }); Conditions = $condTrace }) }
            if ($unknownWhy) { if (-not $unknownByType.Contains($card.TagType)) { $unknownByType[$card.TagType] = $unknownWhy }; continue }
            if (-not $met) { continue }
            if ($useFast -and -not $fast.LastIsRest[$ci]) { $modified = $null }
            $vAD = [string]$card.TagValueAD; $vCloud = [string]$card.TagValueCloud
            if ($modified) { $vAD = ConvertTo-EpsModifiedValue $modified 'AD_Synced_'; $vCloud = ConvertTo-EpsModifiedValue $modified 'Cloud_' }
            if (-not $matchesByType.Contains($card.TagType)) { $matchesByType[$card.TagType] = [System.Collections.Generic.List[object]]::new() }
            $matchesByType[$card.TagType].Add([pscustomobject]@{ AD = $vAD; Cloud = $vCloud; Persona = $card.Persona; RuleId = $card.RuleId })
        }

        $resolved = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

        # TRUST-1: an UNKNOWN tag type is left exactly as it is - no rule value, no fallback, no copy - and named
        foreach ($typeName in $unknownByType.Keys) {
            [void]$resolved.Add($typeName)
            $plan.UnknownTags++
            $why = "unknown - $($unknownByType[$typeName]); left as it is (no change, no fallback)"
            $plan.Skipped.Add([pscustomobject]@{ ObjectId = $id; ObjectName = $name; TagType = $typeName; Reason = $why; Persona = '' })
            if ($tr) { $tr.Decisions.Add(@{ TagType = $typeName; Wanted = $null; Reason = 'Unknown'; Persona = ''; Action = 'Skipped'; Why = $why }) }
            # named per object on the run's changes page (eps.TagChange Status Skipped, Reason Unknown, the value as it is) -
            # at most $script:EpsUnknownRowMax rows per run (a tenant-wide outage stays one bounded list; the count stays exact)
            $ut = $types[$typeName]
            if ($ut -and $plan.UnknownRows.Count -lt $(if ($script:EpsUnknownRowMax) { [int]$script:EpsUnknownRowMax } else { 5000 })) {
                $cur = [string](Get-EpsValue $ext $ut.Attribute)
                $plan.UnknownRows.Add([pscustomobject]@{ ObjectType = $ObjectType; ObjectId = $id; ObjectName = $name; Directory = $(if ($synced) { 'AD' } else { 'Cloud' })
                    TagType = $typeName; Attribute = $ut.Attribute; OldValue = $cur; NewValue = $cur; Reason = 'Unknown'; Persona = $null; RuleIds = @()
                    Status = 'Skipped'; Error = $why.Substring(0, [Math]::Min(2000, $why.Length)) })
            }
        }

        foreach ($typeName in $matchesByType.Keys) {
            if ($unknownByType.Contains($typeName)) { continue }
            $tt = $types[$typeName]; $list = $matchesByType[$typeName]
            $mode = if ($tt.ValueMode) { $tt.ValueMode } else { 'First' }
            $vAD = Resolve-EpsMatchValue $list $mode 'AD'
            $vCloud = Resolve-EpsMatchValue $list $mode 'Cloud'
            $value = if ($synced) { $vAD } else { $vCloud }
            $used = if ($mode -eq 'First') { @($list[0]) } elseif ($mode -eq 'Last') { @($list[$list.Count - 1]) } else { @($list) }
            $persona = (@($used.Persona | Select-Object -Unique) -join ',')
            $skip = if ($isUser -and ([string]::IsNullOrEmpty($vAD) -or [string]::IsNullOrEmpty($vCloud))) { 'the value is empty' }
                    elseif ($value.Length -gt 1024) { 'the value is longer than 1024 characters' }
            if ($skip) {
                $plan.Skipped.Add([pscustomobject]@{ ObjectId = $id; ObjectName = $name; TagType = $typeName; Reason = $skip; Persona = $persona })
                if ($tr) { $tr.Decisions.Add(@{ TagType = $typeName; Wanted = $value; Reason = 'Rule'; Persona = $persona; Action = 'Skipped'; Why = $skip }) }
                continue
            }
            [void]$resolved.Add($typeName)
            & $propose $tt $(if ($isUser) { $value } elseif ($value -eq '') { $null } else { $value }) 'Rule' $persona @($used.RuleId)
        }

        foreach ($tt in $types.Values) {
            if ($tt.Enabled -eq $false -or $resolved.Contains($tt.Name)) { continue }
            if ($tt.FallbackFromProperty) {
                if ($ruleCountByType[$tt.Name]) { continue }
                $v = ([string](Get-EpsValue $obj $tt.FallbackFromProperty)).Trim()
                if ($v) { & $propose $tt $v 'CopyProperty' $null @() }
                continue
            }
            $fb = if ($synced) { $tt.FallbackAD } else { $tt.FallbackCloud }
            if ($fb) { & $propose $tt ([string]$fb) 'Fallback' $null @() }
        }
    }
    $plan
}

function Get-EpsPlanSummary {
    # The plan's counts - what the preview shows and what the mass-change guard looks at (DESIGN §5.8, §5.9).
    param([Parameter(Mandatory)][hashtable]$Plan)
    # one loop, a HashSet for the distinct objects: Select-Object -Unique is quadratic and took minutes at 60,000 users
    $byValue = @{}; $byRule = @{}; $overwrites = 0
    $objects = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($c in $Plan.Changes) {
        $k = "$($c.TagType)=$($c.NewValue)"; $byValue[$k] = 1 + [int]$byValue[$k]
        foreach ($r in $c.RuleIds) { $byRule["$r"] = 1 + [int]$byRule["$r"] }
        if ($c.Overwrite) { $overwrites++ }
        [void]$objects.Add([string]$c.ObjectId)
    }
    [pscustomobject]@{
        ObjectType = $Plan.ObjectType; Objects = $Plan.Objects; Changes = $Plan.Changes.Count; Unchanged = $Plan.Unchanged
        Overwrites = $overwrites
        ObjectsChanged = $objects.Count
        Skipped = $Plan.Skipped.Count; ByValue = $byValue; ByRule = $byRule; Unavailable = $Plan.Unavailable
        # TRUST-1 point 3: what was left as it is, and the catalogue codes it raises (internal/errors/errors.json)
        UnknownTags = [int]$Plan.UnknownTags; FailedConditions = $(if ($Plan.Failed) { $Plan.Failed } else { @{} })
        # 2.1.108 GROUP-MISSING-RULE-1: an Entra group that does not exist is the rule's (eps-rule-0105, added by the tagging
        # job), never a source not read - left out of eps-src-0101 and its Sources
        Codes = @(@(if ($Plan.Failed -and $Plan.Failed.Count) { 'eps-rule-0101' }) + @(if ([int]$Plan.UnknownTags -gt 0 -and @($Plan.Unavailable.Keys | Where-Object { "$_" -notlike 'the condition * failed' -and "$_" -notlike 'unknown condition type *' -and "$_" -notlike "Entra group '*' does not exist*" }).Count) { 'eps-src-0101' }))
        # framework §8.16 MissingName: WHICH source was not read (a stable id), so Invardia keeps one item per source
        Sources = @(@(foreach ($k in @($Plan.Unavailable.Keys)) { if ("$k" -like "Entra group '*' does not exist*") { continue }; switch -Wildcard ("$k") { 'Exchange recipients*' { 'exchange-recipients' } 'Entra group*' { 'entra-group-members' } 'AD group*' { 'ad-group-snapshot' } 'the tenant licence list*' { 'sku-list' } } }) | Select-Object -Unique)
        FailedSample = $(if ($Plan.FailedSample) { $Plan.FailedSample } else { @{} })
        Matched = $(if ($Plan.Matched) { $Plan.Matched } else { @{} })
    }
}
