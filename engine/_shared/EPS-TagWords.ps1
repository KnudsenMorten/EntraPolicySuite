#Requires -Version 7.0
<#
    Entra Policy Suite - a tagging run in words (2.1.147, owner 2026-12-17 in a customer's install: "i dont understand this logs").
    The tagging job writes these lines in its log; the run's page (GET /api/runs/{id}) opens with them. PURE: no SQL, no Graph.
    They name people, so they stay in the install: nothing here is ever put in a heartbeat or an Invardia report (the codes are).
#>
function Join-EpsWords {
    # PURE. "a", "a and b", "a, b and c"; more than -Max: "a, b and 4 more"
    param([string[]]$Items, [int]$Max = 10)
    $i = @($Items | Where-Object { "$_".Trim() })
    if ($i.Count -gt $Max) { return "$(@($i | Select-Object -First ($Max - 1)) -join ', ') and $($i.Count - $Max + 1) more" }
    if ($i.Count -lt 2) { return "$($i -join '')" }
    "$(@($i | Select-Object -First ($i.Count - 1)) -join ', ') and $($i[-1])"
}

function Get-EpsTagRuleLabel {
    # PURE. A rule as people name it (the Rules page): "Pilot - Internal_Developer"; a device rule has no persona: its value
    param($Rule)
    $p = "$($Rule.Persona)".Trim(); $t = "$($Rule.TagType)".Trim()
    if (-not $p -or $p -eq $t) { $p = "$($Rule.TagValueCloud)".Trim() }
    if ($p) { "$t - $p" } else { $t }
}

function Get-EpsMissingGroupLines {
    <# PURE. 2.1.147 (owner 2026-12-17, on a live run's log: "i dont understand this logs" / "i dont have any sec global pilot"): ONE
       line per group, with its rules by name - it was three lines for two rules. -Kept: the groups whose rules leave the tags as
       they are (a group that was there and is gone); the others tag nobody. #>
    param([object[]]$Missing = @(), $Kept)
    foreach ($g in @(@($Missing) | Where-Object { $_ } | Group-Object { "$($_.Group)".ToLowerInvariant() })) {
        $names = @($g.Group | ForEach-Object { if ("$($_.Label)") { "$($_.Label)" } else { "$($_.TagType)" } } | Select-Object -Unique)
        $n = @($g.Group | ForEach-Object { "$($_.RuleId)" } | Select-Object -Unique).Count; $one = $n -eq 1
        $was = $null -ne $Kept -and $Kept.Contains("$($g.Group[0].Group)")
        $pilot = -not @($g.Group | Where-Object { "$($_.TagType)" -ne 'Pilot' }).Count
        "$n rule$(if ($one) { ' waits' } else { 's wait' }) for the group '$($g.Group[0].Group)', which is $(if ($was) { 'no longer' } else { 'not' }) in this tenant: $(Join-EpsWords $names). $(if ($one) { 'It' } else { 'They' }) $(if ($was) { "leave$(if ($one) { 's' }) the tags as they are" } else { "tag$(if ($one) { 's' }) nobody" }). Switch $(if ($one) { 'it' } else { 'them' }) off if you do not use $(if ($pilot) { 'pilots' } elseif ($one) { 'it' } else { 'them' })."
    }
}

function Get-EpsAdGroupUnreadLine {
    <# PURE. 2.1.147 (owner 2026-12-17: "why do you mention a hybrid worker when not enabled"): AD is named ONLY when a rule with a group
       met an AD-synced user and AD was not read - then with the rule and what happens. '' = nothing to say (a cloud-only tenant). #>
    param($Plan, [object[]]$Rules = @())
    if (-not $Plan -or -not @($Plan.Unavailable.Keys | Where-Object { "$_" -like 'AD group membership was not read*' }).Count) { return '' }
    $r = @(@($Rules) | Where-Object { $_ -and $_.Enabled -ne $false -and @($_.Conditions | Where-Object { "$($_.ConditionType)" -eq 'MemberOfGroup' }).Count } | ForEach-Object { Get-EpsTagRuleLabel -Rule $_ } | Select-Object -Unique)
    "The users synced from AD keep the tags they have where a rule asks for a group: the groups in AD could not be read, because no hybrid worker reports. Rule$(if ($r.Count -ne 1) { 's' }): $(Join-EpsWords $r)."
}

function Get-EpsNotBreakGlassText {
    <# PURE. One user a rule wanted to give a break-glass tag, in words: "BGA 0 was not tagged Break_Glass_Account: it is not on your
       break-glass list. ...". -Listed: the user is on the list by now (the run's page, later). -Unresolved: an account of the list
       was not found in the tenant, so "not on your list" would be a guess. #>
    param([string]$Name, [string[]]$Values = @(), [switch]$Reused, [switch]$Unresolved, [switch]$Listed)
    $h = "$(if ($Name.Trim()) { $Name } else { 'A user' }) was not tagged $(Join-EpsWords $Values)"
    if ($Listed) { return "${h}: it was not on your break-glass list then. It is now, so the next run tags it." }
    if ($Reused) { return "${h}: it has the sign-in name of an earlier break-glass account. Answer that finding on Tamper Detection." }
    if ($Unresolved) { return "${h}: an account on your break-glass list was not found in your tenant, so it is not known whether this is the one. Press Check the tenant under Get Started > Break-glass accounts." }
    "${h}: it is not on your break-glass list. If it is a break-glass account, add it under Get Started > Break-glass accounts."
}

function ConvertTo-EpsTagRunWords {
    <# PURE. A finished tagging run -> the lines its page opens with: @( @{ text; n = numbers for {0}, {1} (the page writes them in the
       reader's format); links = @( @{ text; href } ) } ). No code, no rule number.
       -Run: eps.Run row; -Summary: its SummaryJson, parsed; -Counts: rows { Status; Count; People } of its tag changes; -Replaced: some
       planned changes of a tag that has a value { ObjectName; TagType; OldValue; NewValue }; -NotListed: rows { ObjectName; NewValue } a
       rule wanted to give a break-glass tag; -ListedNow: names on the break-glass list now; -Kept: break-glass accounts a rule wanted to
       change; -Rules: rule id -> its card (as the rules are now); -Sources: what could not be read, in words. #>
    param($Run, $Summary, [object[]]$Counts = @(), [object[]]$Replaced = @(), [object[]]$NotListed = @(), [string[]]$ListedNow = @(), [string[]]$Kept = @(), [hashtable]$Rules = @{}, [string[]]$Sources = @())
    if (-not $Run -or "$($Run.Job)" -notin 'UserTagging', 'DeviceTagging' -or "$($Run.Status)" -notin 'Succeeded', 'PartlyFailed', 'Held' -or -not $Summary) { return }
    $user = "$($Run.Job)" -eq 'UserTagging'; $id = "$($Run.RunId)"
    $who = { param([int]$n) if ($user) { if ($n -eq 1) { 'person' } else { 'people' } } elseif ($n -eq 1) { 'device' } else { 'devices' } }
    $tags = { param([int]$n) if ($n -eq 1) { 'tag' } else { 'tags' } }
    $line = { param([string]$text, [int[]]$n = @(), [object[]]$links = @()) [ordered]@{ text = $text; n = @($n); links = @($links) } }
    $of = { param([string]$s, [string]$p = 'Count') $r = @($Counts | Where-Object { "$($_.Status)" -eq $s })[0]; if ($r) { [int]$r.$p } else { 0 } }
    $preview = "$($Run.Mode)" -ne 'Apply'; $over = [int]$Run.Overwrites; $ch = [int]$Run.Planned
    # a preview: what would replace a value comes first - the number to look at before the tags are written
    if ($preview -and $ch) {
        if ($over) {
            $ex = @($Replaced | Where-Object { $_ } | Select-Object -First 5 | ForEach-Object { "$($_.ObjectName): $($_.TagType) from $($_.OldValue) to $(if ("$($_.NewValue)") { $_.NewValue } else { 'nothing' })" })
            & $line "{0} $(& $tags $over) that already $(if ($over -eq 1) { 'has' } else { 'have' }) a value would change$(if ($ex) { ". $(if ($over -gt $ex.Count) { 'Some of them' } else { 'Namely' }): $($ex -join '; ')" })." @($over) @([ordered]@{ text = 'See all changes'; href = "#changes/$id" })
        } else { & $line 'No tag that already has a value would change.' }
    }
    & $line "{0} $(& $who $Run.Objects) $(if ([int]$Run.Objects -eq 1) { 'was' } else { 'were' }) read." @([int]$Run.Objects)
    if ($preview) {
        if ($ch) { $p = [int]$Summary.ObjectsChanged; & $line "{0} $(& $who $p) would get {1} new $(& $tags $ch). Nothing was written: this was a preview." @($p, $ch) }
        else { & $line 'No tag needs a change.' }
    } else {
        $a = & $of 'Applied'; $p = & $of 'Applied' 'People'; $qd = & $of 'Queued'; $f = [int]$Run.Failed
        if ($a) { & $line "{0} $(& $who $p) got {1} new $(& $tags $a)." @($p, $a) @([ordered]@{ text = 'See them'; href = "#changes/$id" }) } elseif (-not $qd -and -not $f) { & $line $(if ($ch) { 'No tag was written.' } else { 'No tag needed a change.' }) }
        if ($qd) { & $line "{0} $(& $tags $qd) $(if ($qd -eq 1) { 'waits' } else { 'wait' }) for the hybrid worker, which writes $(if ($qd -eq 1) { 'it' } else { 'them' }) in AD." @($qd) }
        if ($f) { & $line "{0} $(& $tags $f) could not be written." @($f) @([ordered]@{ text = 'See which and why'; href = "#changes/$id/Failed" }) }
    }
    if ([int]$Summary.Unchanged) { & $line "{0} $(& $tags $Summary.Unchanged) $(if ([int]$Summary.Unchanged -eq 1) { 'was' } else { 'were' }) already right." @([int]$Summary.Unchanged) }
    $bgl = @([ordered]@{ text = 'Break-glass accounts'; href = '#capolicies/setup' })
    foreach ($g in @(@($NotListed) | Where-Object { $_ } | Group-Object { "$($_.ObjectName)".ToLowerInvariant() } | Select-Object -First 10)) {
        $nm = "$($g.Group[0].ObjectName)"; $now = @($ListedNow) -contains $nm
        & $line (Get-EpsNotBreakGlassText -Name $nm -Values @($g.Group | ForEach-Object { "$($_.NewValue)" } | Select-Object -Unique) -Listed:$now) @() $(if ($now) { @() } else { $bgl })
    }
    if (@($Kept).Count) { & $line "$(Join-EpsWords @($Kept)) kept $(if (@($Kept).Count -eq 1) { 'its' } else { 'their' }) tags: the tags of a break-glass account are never changed here." }
    if ([int]$Summary.UnknownTags) { & $line "{0} $(& $tags $Summary.UnknownTags) $(if ([int]$Summary.UnknownTags -eq 1) { 'was' } else { 'were' }) left as $(if ([int]$Summary.UnknownTags -eq 1) { 'it is' } else { 'they are' }): $(if (@($Sources).Count) { "$(Join-EpsWords @($Sources)) could not be read" } else { 'a rule could not be checked' })." @([int]$Summary.UnknownTags) @([ordered]@{ text = 'See which'; href = "#changes/$id/Skipped" }) }
    $mg = @(foreach ($m in @($Summary.MissingGroups | Where-Object { $_ -and "$($_.group)" })) { $c = $Rules["$($m.rule)"]; [pscustomobject]@{ RuleId = "$($m.rule)"; TagType = "$($c.TagType)"; Group = "$($m.group)"; Label = $(if ($c) { Get-EpsTagRuleLabel -Rule $c } else { 'a rule that is deleted now' }); Was = [bool]$m.was } })
    foreach ($g in @($mg | Group-Object { $_.Group.ToLowerInvariant() })) {
        $was = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); if ($g.Group[0].Was) { [void]$was.Add($g.Group[0].Group) }
        $ot = if ($user) { 'User' } else { 'Device' }
        & $line "$(@(Get-EpsMissingGroupLines -Missing $g.Group -Kept $was)[0])" @() @($g.Group | Where-Object { $Rules[$_.RuleId] } | ForEach-Object { [ordered]@{ text = $_.Label; href = "#rules/$ot/$($_.RuleId)" } })
    }
}

function Get-EpsRulesWaitingForGroup {
    <# PURE. The Rules page's quiet note: the rules that are on, came with an import and name a group the tenant never had, from the last
       run's SummaryJson (MissingGroups) -> @( @{ group; ids; labels } ). A rule changed or switched off since is left out. #>
    param($Summary, [object[]]$Cards = @())
    if (-not $Summary) { return }
    $by = @{}; foreach ($c in @($Cards)) { if ($c) { $by["$($c.RuleId)"] = $c } }
    $hit = @(foreach ($m in @($Summary.MissingGroups | Where-Object { $_ -and "$($_.group)" -and -not $_.was })) {
        $c = $by["$($m.rule)"]
        if ($c -and $c.Enabled -and "$($c.Source)" -eq 'v1-import' -and @($c.Conditions | Where-Object { "$($_.ConditionType)" -eq 'MemberOfGroup' -and "$($_.Target)" -eq "$($m.group)" }).Count) { [pscustomobject]@{ Group = "$($m.group)"; Id = [int]$m.rule; Label = (Get-EpsTagRuleLabel -Rule $c) } }
    })
    foreach ($g in @($hit | Group-Object { $_.Group.ToLowerInvariant() })) { [ordered]@{ group = $g.Group[0].Group; ids = @($g.Group.Id | Select-Object -Unique); labels = @($g.Group.Label | Select-Object -Unique) } }
}
