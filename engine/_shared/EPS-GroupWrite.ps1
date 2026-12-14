# EntraPolicySuite -- the ONE place that changes a group or an administrative unit (CA-GROUPS, DESIGN §5.10 "Groups").
#
#   Owner 2026-11-05: "make sure to also include the underlying groups that must be provisioned and managed" (he chose
#   "Yes, Group.ReadWrite.All"); "solution must be min 1:1 on pair with the old eps script solution" (V1-PARITY); and the
#   CA rule that holds for every write: "it is always 100% opeator controlled" - each change only after a SuperAdmin saw
#   the plan and gave a reason; no schedule, job, tick or monitor calls anything here.
#
# Loaded by the ENGINE only (tools/eps-engine/job-entry.ps1): the web app never loads this file. Callers: the routes
# POST /api/groups/{create|rule|editrule|members|forceupdate|au} (the engine runs them from the SuperAdmin's signed
# request), POST /api/groups/validate (Test-EpsGroupRule: Entra's rule check, changes nothing) and
# the stage move (Invoke-EpsCaStageMove sets the dynamic pilot group's rule for the stage, as v1's CAnnn.ps1 does), and
# a template deploy (EPS-CaWrite.ps1 creates the groups the new policy needs first, as v1's Initial_Setup does).
# tests/Test-EpsGroups.ps1 pins it.

Set-StrictMode -Off

function Invoke-EpsGroupChangeItems {
    # the writes of ONE plan, each read back; returns the items with result / readback
    param([Parameter(Mandatory)]$Plan, [Parameter(Mandatory)]$Managed, [hashtable]$Live = @{}, [scriptblock]$Log = { param($l, $m) })
    $auId = { param($n) $x = $Live["au:$n"]; if ($x -and $x.Found) { "$($x.ObjectId)" } }
    $done = [System.Collections.Generic.List[object]]::new()
    $members = @{}   # group id -> current member ids (lower case)
    # 2.1.116 GROUP-CREATE-BATCH-1: two or more groups to create = their creates and read-backs through Graph $batch (20 per call,
    # New-EpsGroupObjectBatch: retry per group, a 503 / 504 looked up by name first, read back by id) - each group's checks, its
    # administrative unit and its result line below stay one by one
    $pre = @{}
    $mk = @(@($Plan.items) | Where-Object { $_.do -eq 'create' -and "$($_.name)" -notlike 'au:*' })
    if ($mk.Count -ge 2) {
        $bm = New-EpsGroupObjectBatch -Bodies @($mk | ForEach-Object { $_.body })
        for ($i = 0; $i -lt $mk.Count; $i++) { $pre["$($mk[$i].name)"] = $bm[$i] }
        & $Log 'Info' "  groups: $($mk.Count) created in Graph `$batch calls of $($script:EpsGroupBatchSize) ($(@($bm | Where-Object { -not $_.Error }).Count) made and read back)"
    }
    foreach ($it in @($Plan.items)) {
        $r = @{ name = $it.name; do = $it.do; detail = $it.detail; result = 'skipped' }
        # 2.1.133: 'leftout' = a name Entra Policy Suite does not manage - never written (no Graph call), only reported
        if ($it.do -in 'skip', 'refused', 'leftout') { $done.Add($r); continue }
        try {
            switch ($it.do) {
                'create' {
                    if ("$($it.name)" -like 'au:*') {
                        [void](Invoke-EpsGraph -Method POST -Path 'v1.0/directory/administrativeUnits' -Body $it.body)
                        $back = @(Invoke-EpsGraph -Path "v1.0/directory/administrativeUnits?`$filter=displayName eq '$("$($it.body.displayName)".Replace("'", "''"))'&`$select=id,displayName" -All)
                        if ($back.Count -ne 1) { throw "read back: $($back.Count) administrative units with this name" }
                        $Live[$it.name] = @{ Name = $it.name; ObjectId = "$($back[0].id)"; Found = $true }
                        $r.result = 'done'; $r.after = @{ id = "$($back[0].id)" }; break
                    }
                    if ($pre.ContainsKey("$($it.name)")) {
                        $pb = $pre["$($it.name)"]; if ($pb.Error) { throw "$($pb.Error)" }; if (-not $pb.Group) { throw 'read back: the group was not read back' }
                        $g = $pb.Group
                    } else {
                    $made = Invoke-EpsGraph -Method POST -Path 'v1.0/groups' -Body $it.body -Lookup { Get-EpsGroupByName -DisplayName "$($it.body.displayName)" -MailNickname "$($it.body.mailNickname)" }   # 2.1.96 A-M2: a 503 / 504 looks it up first
                    # 2.1.99 (engine review 2): read back BY THE ID the POST (or its look-up) gave - a name search right after a create is eventually consistent
                    $g = Get-EpsGroupReadBackById -Id "$($made.id)"
                    }
                    if ("$($g.displayName)" -cne "$($it.name)") { throw "read back: the group is named $($g.displayName)" }
                    if ($it.body.membershipRule -and (ConvertTo-EpsGroupRuleText "$($g.membershipRule)") -ne (ConvertTo-EpsGroupRuleText $it.body.membershipRule)) { throw "read back: its rule is $($g.membershipRule)" }
                    $r.result = 'done'; $r.after = @{ id = "$($g.id)"; groupTypes = @($g.groupTypes); membershipRule = "$($g.membershipRule)" }
                    # E-CM L1005-1158: a CA group goes into its administrative unit (when the unit is there)
                    $def = $Managed.Groups[$it.name]; $an = "$($Managed.AdminUnits[$def.au].name)"; $aid = & $auId $an
                    if ($aid) {
                        try { [void](Invoke-EpsGraph -Method POST -Path "v1.0/directory/administrativeUnits/$aid/members/`$ref" -Body @{ '@odata.id' = "https://graph.microsoft.com/v1.0/groups/$($g.id)" }); $r.detail += "; placed in $an" }
                        catch { $r.detail += "; NOT placed in $an ($((("$($_.Exception.Message)") -split '->')[-1].Trim()))" }
                    }
                }
                { $_ -in 'rule', 'update', 'editrule' } {
                    $id = "$($Live[$it.name].ObjectId)"
                    $r.before = @{ membershipRule = "$($Live[$it.name].RuleInTenant)"; membershipRuleProcessingState = "$($Live[$it.name].Processing)" }
                    [void](Invoke-EpsGraph -Method PATCH -Path "v1.0/groups/$id" -Body $it.body)
                    $g = Invoke-EpsGraph -Path "v1.0/groups/$id`?`$select=id,description,membershipRule,membershipRuleProcessingState"
                    if ($it.body.membershipRule -and (ConvertTo-EpsGroupRuleText "$($g.membershipRule)") -ne (ConvertTo-EpsGroupRuleText $it.body.membershipRule)) { throw "read back: its rule is $($g.membershipRule)" }
                    if ($it.body.membershipRuleProcessingState -and "$($g.membershipRuleProcessingState)" -ne $it.body.membershipRuleProcessingState) { throw "read back: its rule processing is $($g.membershipRuleProcessingState)" }
                    $r.result = 'done'; $r.after = @{ membershipRule = "$($g.membershipRule)"; membershipRuleProcessingState = "$($g.membershipRuleProcessingState)"; description = "$($g.description)" }
                }
                { $_ -in 'add', 'remove' } {
                    $id = "$($Live[$it.name].ObjectId)"
                    if (-not $members.ContainsKey($id)) { $members[$id] = @(Invoke-EpsGraph -Path "v1.0/groups/$id/members?`$select=id" -All | ForEach-Object { "$($_.id)".ToLowerInvariant() }) }
                    $u = try { Invoke-EpsGraph -Path "v1.0/users/$([uri]::EscapeDataString("$($it.detail)"))?`$select=id,userPrincipalName" } catch { $null }
                    if (-not $u) { $r.result = 'failed'; $r.error = "$($it.detail) is not a user in the tenant"; break }
                    $uid = "$($u.id)".ToLowerInvariant(); $isIn = $members[$id] -contains $uid
                    if ($it.do -eq 'add') {
                        if ($isIn) { $r.detail += ' - already a member'; break }
                        [void](Invoke-EpsGraph -Method POST -Path "v1.0/groups/$id/members/`$ref" -Body @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$uid" })
                    } else {
                        if (-not $isIn) { $r.detail += ' - not a member'; break }
                        [void](Invoke-EpsGraph -Method DELETE -Path "v1.0/groups/$id/members/$uid/`$ref")
                    }
                    $members[$id] = @(Invoke-EpsGraph -Path "v1.0/groups/$id/members?`$select=id" -All | ForEach-Object { "$($_.id)".ToLowerInvariant() })
                    if (($members[$id] -contains $uid) -ne ($it.do -eq 'add')) { throw "read back: $($it.detail) is $(if ($members[$id] -contains $uid) { 'still' } else { 'not' }) a member" }
                    $r.result = 'done'
                }
                'place' {
                    $aid = & $auId $it.au; $gid = "$($Live[$it.name].ObjectId)"
                    if (-not $aid) { $r.result = 'failed'; $r.error = "the administrative unit $($it.au) is not in the tenant"; break }
                    [void](Invoke-EpsGraph -Method POST -Path "v1.0/directory/administrativeUnits/$aid/members/`$ref" -Body @{ '@odata.id' = "https://graph.microsoft.com/v1.0/groups/$gid" })
                    $r.result = 'done'
                }
            }
        } catch { $r.result = 'failed'; $r.error = (("$($_.Exception.Message)" -split '->')[-1]).Trim(); if ($r.error -match '(?i)403|Authorization_RequestDenied|privilege') { $r.error += ' (the engine needs Group.ReadWrite.All / AdministrativeUnit.ReadWrite.All - run the install again to grant them)' } }
        & $Log $(if ($r.result -eq 'failed') { 'Warning' } else { 'Info' }) "  group $($it.do) $($it.name): $($r.result)$(if ($r.error) { " - $($r.error)" })"
        # 2.1.116 RUN-ITEMS-1: what this run handled (groups created / not created / changed) on the run's items
        if ($r.result -in 'done', 'failed') { Add-EpsRunItem -Kind $(if ($it.do -eq 'create' -and $r.result -eq 'done') { 'groupCreated' } elseif ($it.do -eq 'create') { 'groupFailed' } elseif ($r.result -eq 'done') { 'groupChanged' } else { 'groupFailed' }) -Name "$($it.name)" }
        $done.Add($r)
    }
    , @($done)
}

function Invoke-EpsGroupChange {
    <#
      ONE operator request (the engine runs it from a SuperAdmin's signed request):
        1. the managed groups (SQL) and the groups AS THEY ARE NOW (Graph GET) - the plan is made again from the live state
        2. refused when the plan is (a name EPS does not manage, a break-glass account out of the break-glass group, ...)
        3. the writes, each read back; one journal row per group changed (eps.ConfigChange, Entity Group / AdminUnit)
        4. what was read back stored for the Groups page (eps.ManagedGroup)
      -Templates (CA-TEMPLATES): templates not adopted yet whose groups count as managed (a deploy creates them first).
      Returns @{ Result = ok | partial | refused | failed; Reason; Items; Text }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Action, [string[]]$Names = @(), [string[]]$Add = @(), [string[]]$Remove = @(),
          [string]$Template, [string[]]$Templates = @(), [string]$Rule, [switch]$Back, [Parameter(Mandatory)][string]$Actor, [string]$Reason, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" })
    $m = Get-EpsManagedGroups -ConnectionString $ConnectionString -Templates $Templates
    # 2.1.133 (review A LOW): each name as the catalog spells it, once - read and planned by that name (never a second group)
    if ($Action -ne 'au') { $Names = @(Resolve-EpsManagedGroupNames -Managed $m -Names $Names) }
    $read = switch ($Action) { 'forceupdate' { @($m.Groups.Values | Where-Object { @($_.templates) -contains $Template } | ForEach-Object name) } 'au' { @($m.Groups.Keys) } default { @($Names | Where-Object { $m.Groups.Contains($_) }) } }
    $live = @{}; foreach ($x in @(Read-EpsManagedGroupState -Names @($read) -AdminUnits $m.AdminUnits)) { $live["$($x.Name)"] = $x }
    $bg = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT UserPrincipalName FROM eps.BreakGlassAccount' | ForEach-Object { "$($_.UserPrincipalName)" })
    $plan = Get-EpsGroupPlan -Managed $m -State $live -Action $Action -Names $Names -Add $Add -Remove $Remove -Template $Template -BreakGlassUpns $bg -Rule $Rule -Back:$Back
    if (-not $plan.ok) { return @{ Result = 'refused'; Reason = $plan.reason; Items = @($plan.items) } }
    # 2.1.128 (build (3) review A MEDIUM): a removal from an EXCLUDE group (as from the break-glass group) is checked against the
    # break-glass accounts read LIVE - by user principal name AND by id - never on the stored names alone
    if ($Action -eq 'members' -and @($Remove).Count -and "$($m.Groups["$(@($Names)[0])"].kind)" -in 'exclude', 'breakglass') {
        $bgWhy = Test-EpsGroupBreakGlassRemoval -ConnectionString $ConnectionString -Remove $Remove -BreakGlassUpns $bg -Log $Log
        if ($bgWhy) { return @{ Result = 'refused'; Reason = $bgWhy; Items = @($plan.items) } }
    }
    # 2.1.129 BG-RULE-KEEP-1: a new rule on the break-glass group or a dynamic exclude group is refused unless every break-glass
    # account (read live) still matches it - Entra's own rule check per account; a failed check refuses
    # fix round 1 (review A MEDIUM 3): EVERY item that writes a membershipRule (editrule, "Set rule", force update) on a group of kind
    # breakglass or exclude is checked, one by one - the whole request is refused at the first that would take one out
    foreach ($pi in @($plan.items | Where-Object { $_.do -in 'rule', 'update', 'editrule' -and $_.body -and $_.body.membershipRule })) {
        $gk = "$($m.Groups["$($pi.name)"].kind)"
        if ($gk -notin 'exclude', 'breakglass') { continue }
        $ruleWhy = Test-EpsGroupBreakGlassRuleKeep -ConnectionString $ConnectionString -Rule "$($pi.body.membershipRule)" -Kind $gk -GroupId "$($live["$($pi.name)"].ObjectId)" -Log $Log
        if ($ruleWhy) { return @{ Result = 'refused'; Reason = "$($pi.name): $ruleWhy"; Items = @($plan.items) } }
    }
    & $Log 'Info' "Groups: $Action ($($plan.summary)), requested by $Actor"
    $items = Invoke-EpsGroupChangeItems -Plan $plan -Managed $m -Live $live -Log $Log
    # GROUPS-ACTIONS: the operator's own rule is kept as this install's rule for the group (only once it is written and
    # read back); "back to v1's rule" drops it
    foreach ($it in @($items | Where-Object { $_.do -eq 'editrule' -and $_.result -eq 'done' })) {
        $pi = @($plan.items | Where-Object { $_.name -eq $it.name -and $_.do -eq 'editrule' })[0]
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = "$($it.name)"; r = $(if ($pi.back) { [DBNull]::Value } else { "$($pi.customRule)" }); b = $Actor; why = $(if ($Reason) { $Reason.Substring(0, [Math]::Min(1000, $Reason.Length)) } else { [DBNull]::Value }) } -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.GroupRuleOverride WHERE Name = @n;
IF @r IS NOT NULL INSERT INTO eps.GroupRuleOverride (Name, MembershipRule, SetBy, Reason) VALUES (@n, @r, @b, @why);
COMMIT;
"@)
        if ($pi.back) { $it.detail += ' (your rule dropped)' } else { $it.customRule = $pi.customRule }
    }
    # read back what was touched, store it, journal it
    $touched = @($items | Where-Object { $_.result -eq 'done' -and "$($_.name)" -notlike 'au:*' } | ForEach-Object name | Select-Object -Unique)
    if ($touched.Count -or @($items | Where-Object { "$($_.name)" -like 'au:*' -and $_.result -eq 'done' }).Count) {
        $now = @(Read-EpsManagedGroupState -Names @($touched) -AdminUnits $m.AdminUnits)
        Save-EpsManagedGroupState -ConnectionString $ConnectionString -Rows $now
    }
    foreach ($it in @($items | Where-Object { $_.result -eq 'done' })) {
        $ent = if ("$($it.name)" -like 'au:*') { 'AdminUnit' } else { 'Group' }
        $act = switch ($it.do) { 'create' { 'Create' } default { 'Update' } }
        $p = New-EpsJournalParameters -Actor $Actor -Entity $ent -Key ("$($it.name)" -replace '^au:', '') -Action $act -Before $(if ($it.before) { $it.before | ConvertTo-Json -Compress } else { $null }) -After ([ordered]@{ do = $it.do; detail = $it.detail; after = $it.after; reason = $Reason } | ConvertTo-Json -Compress -Depth 5)
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query (Get-EpsJournalSql))
    }
    $failed = @($items | Where-Object { $_.result -eq 'failed' }); $ok = @($items | Where-Object { $_.result -eq 'done' })
    $res = if (-not $failed.Count) { 'ok' } elseif ($ok.Count) { 'partial' } else { 'failed' }
    @{ Result = $res; Reason = (@($failed | ForEach-Object { "$($_.name): $($_.error)" }) -join '; '); Items = @($items)
       Text = "$($ok.Count) done$(if ($failed.Count) { ", $($failed.Count) failed: $(@($failed | ForEach-Object { "$($_.name) ($($_.error))" }) -join '; ')" })$(if (@($items | Where-Object { $_.do -eq 'skip' }).Count) { ", $(@($items | Where-Object { $_.do -eq 'skip' }).Count) already as they should be" })$(if (@($items | Where-Object { $_.do -eq 'leftout' }).Count) { ", $(@($items | Where-Object { $_.do -eq 'leftout' }).Count) left out (not in Entra Policy Suite's group list: $(@($items | Where-Object { $_.do -eq 'leftout' } | ForEach-Object name) -join ', '))" })." }
}

function Set-EpsPilotGroupForStage {
    <#
      P3 (V1-PARITY, CAnnn.ps1 Pilot1 / Pilot2 / Pilot3 / Prod with Dynamic_Using_Tags): before a stage move changes the
      policy, the policy's dynamic pilot group takes the stage's rule (Pilot1 _pilot1; Pilot2 + _pilot2; Pilot3 + _pilot3;
      Prod: the rule paused). Called ONLY by Invoke-EpsCaStageMove. Returns @{ Result = ok | unchanged | n/a | refused |
      failed; Reason; Before; After }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$TemplateId, [Parameter(Mandatory)][string]$To, [Parameter(Mandatory)][string]$Actor, [string]$Reason, [scriptblock]$Log = { param($l, $m) })
    if ($To -notin 'Pilot1', 'Pilot2', 'Pilot3', 'Prod') { return @{ Result = 'n/a'; Reason = 'no pilot group change for this move' } }
    $method = ConvertTo-EpsCaTargetingMethod "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CA.GroupTargetingMethod' -Default '')"
    if ($method -ne 'Dynamic_Using_Tags') { return @{ Result = 'n/a'; Reason = 'assigned pilot groups: the policy names the stage''s group' } }
    $pd = (Get-EpsGroupDefaults).templates[$TemplateId].pilotDynamic
    if (-not $pd) { return @{ Result = 'n/a'; Reason = "v1 has no dynamic pilot group for $TemplateId" } }
    # GROUPS-ACTIONS: a rule the operator set for this pilot group is its Pilot1 base, widened for the stage (as v1 widens
    # its own); without a "_pilot1" clause it is kept as it is, and Prod still pauses it when v1 pauses
    $ov = (Get-EpsGroupRuleOverrides -ConnectionString $ConnectionString)[$pd.name]
    $want = if ($ov) { Get-EpsCustomPilotRule -Rule $ov.rule -Stage $To -ProdProcessing "$($pd.prod)" } else { Get-EpsPilotStageRule -Pilot $pd -Stage $To }
    $live = @(Read-EpsManagedGroupState -Names @($pd.name))[0]
    if ($null -eq $live.Found) { return @{ Result = 'failed'; Reason = "the pilot group $($pd.name) could not be read: $($live.Error)" } }
    if (-not $live.Found) { return @{ Result = 'refused'; Reason = "the pilot group $($pd.name) is not in the tenant - create it on Conditional Access > Groups > Create groups first" } }
    $before = [ordered]@{ membershipRule = "$($live.RuleInTenant)"; membershipRuleProcessingState = "$($live.Processing)" }
    if ((ConvertTo-EpsGroupRuleText $live.RuleInTenant) -eq (ConvertTo-EpsGroupRuleText $want.Rule) -and "$($live.Processing)" -eq $want.Processing) { return @{ Result = 'unchanged'; Before = $before; After = $before } }
    & $Log 'Info' "  the pilot group $($pd.name) for $To`: $($want.Rule) ($($want.Processing))"
    try {
        [void](Invoke-EpsGraph -Method PATCH -Path "v1.0/groups/$($live.ObjectId)" -Body ([ordered]@{ membershipRule = $want.Rule; membershipRuleProcessingState = $want.Processing }))
        $g = Invoke-EpsGraph -Path "v1.0/groups/$($live.ObjectId)`?`$select=id,membershipRule,membershipRuleProcessingState"
    } catch { return @{ Result = 'failed'; Reason = "the tenant refused the pilot group's rule: $((("$($_.Exception.Message)") -split '->')[-1].Trim())$(if ("$_" -match '(?i)403|Authorization|privilege') { ' (the engine needs Group.ReadWrite.All - run the install again to grant it)' })" } }
    $after = [ordered]@{ membershipRule = "$($g.membershipRule)"; membershipRuleProcessingState = "$($g.membershipRuleProcessingState)" }
    if ((ConvertTo-EpsGroupRuleText $after.membershipRule) -ne (ConvertTo-EpsGroupRuleText $want.Rule) -or $after.membershipRuleProcessingState -ne $want.Processing) { return @{ Result = 'failed'; Reason = "read back, the pilot group's rule is $($after.membershipRule) ($($after.membershipRuleProcessingState))"; Before = $before; After = $after } }
    $p = New-EpsJournalParameters -Actor $Actor -Entity 'Group' -Key $pd.name -Action 'Update' -Before ($before | ConvertTo-Json -Compress) -After ([ordered]@{ do = "stage $To"; after = $after; reason = $Reason } | ConvertTo-Json -Compress -Depth 4)
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query (Get-EpsJournalSql))
    Save-EpsManagedGroupState -ConnectionString $ConnectionString -Rows @(@{ Name = $pd.name; ObjectId = $live.ObjectId; Found = $true; Dynamic = $true; RuleInTenant = $after.membershipRule; Processing = $after.membershipRuleProcessingState; Members = $live.Members; AdminUnit = $live.AdminUnit })
    @{ Result = 'ok'; Before = $before; After = $after }
}

function New-EpsTargetingGroupObject {
    # 2.1.99 TGT-GROUP-CREATE-1: the ONE Graph write that creates a targeting group (Invoke-EpsTgtGroupCreate, engine only,
    # from an operator's signed request after its preview). THE PIN: every Graph write to a group lives in this file. A
    # creating POST is never sent again blindly on 503/504 - it is looked up by name first (A-M2, Invoke-EpsGraph -Lookup).
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Body)
    Invoke-EpsGraph -Method POST -Path 'v1.0/groups' -Body $Body -Lookup { Get-EpsGroupByName -DisplayName "$($Body.displayName)" -MailNickname "$($Body.mailNickname)" }.GetNewClosure()
}

# ---- 2.1.116 GROUP-CREATE-BATCH-1 (owner 2026-12-09, internal's 199 twin groups took 37 min one by one: "you need to chg ...
# so this will not happen again"): group creates and their read-backs through Microsoft Graph $batch, 20 per call --------------
$script:EpsGroupBatchSize = 20                 # Graph's $batch limit
$script:EpsGroupBatchWave = 4                  # $batch calls sent at once
$script:EpsGroupBatchTries = 5                 # a throttled request is asked again at most this often
$script:EpsGroupReadBackWaits = @(2, 5, 10, 20, 30)   # a fresh group not visible yet (404) is read again after these waits
$script:EpsGroupReadBackSelect = 'id,displayName,description,mailNickname,groupTypes,membershipRule,membershipRuleProcessingState,isAssignableToRole'

function Send-EpsGroupBatchBodies {
    # the $batch bodies -> one outcome each @{ Status; RetryAfter; Body (the parsed answer); Error }, in order: the shared seam
    # $script:EpsTgtBatchSend (the offline suites' fake Graph), else Send-EpsGraphBatches (the engine: the calls at once, REST),
    # else Invoke-EpsGraph one call at a time
    # (the product's own HTTP only: with an overridden $script:EpsHttp each request of a body goes through it on its own and the
    # answers are put together as $batch's - the same answer either way, as Invoke-EpsOnboardingGraphBatch)
    param([string[]]$Bodies = @())
    if ($script:EpsTgtBatchSend) { return @(& $script:EpsTgtBatchSend $Bodies) }
    $stock = $script:EpsHttpStock -and [object]::ReferenceEquals($script:EpsHttp, $script:EpsHttpStock)
    if ($stock -and (Get-Command Send-EpsGraphBatches -ErrorAction SilentlyContinue)) { return @(Send-EpsGraphBatches -Bodies $Bodies) }
    @(foreach ($b in $Bodies) {
        $j = $b | ConvertFrom-Json -Depth 20
        $resp = @(foreach ($q in @($j.requests)) {
            $h = @{ Authorization = "Bearer $(Get-EpsToken -Resource 'https://graph.microsoft.com')" }
            $bj = if ($null -ne $q.body) { ConvertTo-Json -InputObject $q.body -Depth 10 -Compress } else { $null }
            $r = try { & $script:EpsHttp "$($q.method)" "$("$script:EpsGraphRoot".TrimEnd('/'))/v1.0$($q.url)" $h $bj } catch { @{ Status = 0; Body = "$($_.Exception.Message)" } }
            $pb = try { if ($r.Body) { $r.Body | ConvertFrom-Json -Depth 20 } } catch { $null }
            if ([int]$r.Status -ge 400 -and -not $pb.error) { $pb = [pscustomobject]@{ error = [pscustomobject]@{ message = "$($r.Body)" } } }
            [pscustomobject]@{ id = "$($q.id)"; status = [int]$r.Status; headers = [pscustomobject]@{ 'Retry-After' = "$(if ($r.Headers) { @($r.Headers['Retry-After'])[0] })" }; body = $pb }
        })
        @{ Status = 200; Body = [pscustomobject]@{ responses = $resp } }
    })
}

function Invoke-EpsGroupBatchRequests {
    <# GROUP-CREATE-BATCH-1. Requests @{ Method; Url (under v1.0, e.g. /groups); Body } -> one @{ Status; Body; Error } per request,
       in order. 20 per $batch call, up to $script:EpsGroupBatchWave calls at once. A request answered with a status in -RetryOn
       (each request on its own: one 429 never repeats the others) - or a whole call answered so, or no answer (0) - is asked
       again in a later wave after the largest Retry-After (else 2^try s, at most 60), at most $script:EpsGroupBatchTries
       times; then it is returned with that status. Any other answer is the request's own result: never all-or-nothing. #>
    param([object[]]$Requests = @(), [int[]]$RetryOn = @(429, 503, 504, 0))
    $R = @($Requests); $res = [object[]]::new($R.Count); $tries = [int[]]::new($R.Count)
    if (-not $R.Count) { return , $res }
    $bs = [math]::Max(1, [math]::Min(20, [int]$script:EpsGroupBatchSize)); $wave = [math]::Max(1, [int]$script:EpsGroupBatchWave); $max = [math]::Max(1, [int]$script:EpsGroupBatchTries)
    $todo = [int[]]@(0..($R.Count - 1)); $round = 0
    while ($todo.Count) {
        $again = [System.Collections.Generic.List[int]]::new(); $wait = 0
        $chunks = [System.Collections.Generic.List[object]]::new()
        for ($c0 = 0; $c0 -lt $todo.Count; $c0 += $bs) { $chunks.Add([int[]]@($todo[$c0..([math]::Min($todo.Count, $c0 + $bs) - 1)])) }
        $ca = $chunks.ToArray()
        for ($w0 = 0; $w0 -lt $ca.Count; $w0 += $wave) {
            $wv = @($ca[$w0..([math]::Min($ca.Count, $w0 + $wave) - 1)])
            $bodies = @(foreach ($ch in $wv) {
                $reqs = @(foreach ($k in $ch) { $x = [ordered]@{ id = "$k"; method = "$($R[$k].Method)"; url = "$($R[$k].Url)" }; if ($null -ne $R[$k].Body) { $x.body = $R[$k].Body; $x.headers = @{ 'Content-Type' = 'application/json' } }; $x })
                ConvertTo-Json -Compress -Depth 10 -InputObject @{ requests = $reqs } })
            $out = @(Send-EpsGroupBatchBodies -Bodies $bodies)
            if ($script:EpsWatchOn) { [EpsRunWatchdog]::Step() }   # STALL-1: a batch answered is progress
            for ($j = 0; $j -lt $wv.Count; $j++) {
                $o = $out[$j]; $ch = $wv[$j]
                $whole = { param($st, $why) foreach ($k in $ch) { $tries[$k]++; if ($st -in $RetryOn -and $tries[$k] -lt $max) { $again.Add($k) } else { $res[$k] = @{ Status = $st; Error = $why } } } }
                if (-not $o -or [int]$o.Status -ne 200 -or -not $o.Body) {
                    $st = if ($o) { [int]$o.Status } else { 0 }
                    if ($o -and $o.RetryAfter -and [int]$o.RetryAfter -gt $wait) { $wait = [int]$o.RetryAfter }
                    & $whole $st "$(if ($o -and $o.Error) { $o.Error } else { "the batch call answered $st" })"; continue
                }
                $seen = @{}
                foreach ($x in @($o.Body.responses)) {
                    $k = 0; if (-not [int]::TryParse("$($x.id)", [ref]$k) -or $ch -notcontains $k) { continue }
                    $seen[$k] = $true; $st = [int]"$($x.status)"
                    if ($st -in $RetryOn) {
                        $tries[$k]++
                        if ($tries[$k] -lt $max) { $again.Add($k); $ra = 0; if ($x.headers -and [int]::TryParse("$(@($x.headers.'Retry-After')[0])", [ref]$ra) -and $ra -gt $wait) { $wait = $ra }; continue }
                    }
                    $res[$k] = @{ Status = $st; Body = $x.body; Error = $(if ($st -ge 400) { "$st $($x.body.error.message)".Trim() }) }
                }
                $miss = @($ch | Where-Object { -not $seen[$_] })
                if ($miss.Count) { $ch = $miss; & $whole 0 'the batch call left this request unanswered' }
            }
        }
        $todo = $again.ToArray(); $round++
        if ($todo.Count) { $sec = [math]::Min(60, [math]::Max(1, $(if ($wait) { $wait } else { [math]::Pow(2, [math]::Min(5, $round)) }))); if ($script:EpsTgtSleep) { & $script:EpsTgtSleep ([int]$sec) } else { Start-Sleep -Seconds ([int]$sec) } }
    }
    , $res
}

function Find-EpsGroupsByName {
    # GROUP-CREATE-BATCH-1 (reads only): the groups with each exact name (and mail nickname when given), batched - the -Lookup of
    # Get-EpsGroupByName for many names at once. -> one @{ Name; Hits = @(groups); Error } per name, in order
    param([string[]]$Names = @(), [string[]]$MailNicknames = @())
    $N = @($Names); $rq = @(foreach ($oneName in $N) { @{ Method = 'GET'; Url = "/groups?`$filter=$([uri]::EscapeDataString("displayName eq '$("$oneName".Replace("'", "''"))'"))&`$select=id,displayName,mailNickname" } })
    $an = Invoke-EpsGroupBatchRequests -Requests $rq
    , @(for ($i = 0; $i -lt $N.Count; $i++) {
        $a = $an[$i]; $mn = if ($i -lt @($MailNicknames).Count) { "$(@($MailNicknames)[$i])" } else { '' }
        if (-not $a -or [int]$a.Status -ne 200) { @{ Name = "$($N[$i])"; Hits = @(); Error = "$(if ($a) { $a.Error } else { 'no answer' })" }; continue }
        @{ Name = "$($N[$i])"; Hits = @(@($a.Body.value) | Where-Object { $_ -and "$($_.displayName)" -ceq "$($N[$i])" -and (-not $mn -or "$($_.mailNickname)" -ieq $mn) }); Error = $null }
    })
}

function New-EpsGroupObjectBatch {
    <# GROUP-CREATE-BATCH-1: THE PIN's batched group create (engine only: the engine's twins, the twin build step, the CA groups'
       create). -Bodies: the group bodies (displayName, mailNickname, ...). -LookupFirst: every name is looked up first (batched)
       and a group already there is NOT created again (Existing). Then the creates, POST /groups 20 per $batch: a 429 is asked
       again after its Retry-After; a 503 / 504 / no answer may have created the group, so it is looked up by name and sent once
       more only when it is not there (2.1.96 A-M2, never blindly); any other refusal is that group's Error and the others go
       on. Then the read back BY ID of every group made (batched; a fresh group not visible yet (404) is read again after
       bounded waits). -> one @{ Name; Id; Group (read back); Existing; Error } per body, in order. #>
    param([object[]]$Bodies = @(), [switch]$LookupFirst)
    $B = @($Bodies); $out = @(foreach ($oneBody in $B) { @{ Name = "$($oneBody.displayName)"; Id = $null; Group = $null; Existing = $false; Error = $null } })
    if (-not $B.Count) { return , $out }
    $find = { param([int[]]$Idx) Find-EpsGroupsByName -Names @($Idx | ForEach-Object { "$($B[$_].displayName)" }) -MailNicknames @($Idx | ForEach-Object { "$($B[$_].mailNickname)" }) }
    $todo = [int[]]@(0..($B.Count - 1))
    if ($LookupFirst) {
        $f = & $find $todo
        $todo = [int[]]@(for ($i = 0; $i -lt $todo.Count; $i++) {
            $k = $todo[$i]
            if ($f[$i].Error) { $out[$k].Error = "the tenant could not be read for $($out[$k].Name): $($f[$i].Error)"; continue }
            if (@($f[$i].Hits).Count) { $out[$k].Existing = $true; $out[$k].Id = "$(@($f[$i].Hits)[0].id)"; continue }
            $k })
    }
    for ($round = 1; $todo.Count -and $round -le 2; $round++) {
        $an = Invoke-EpsGroupBatchRequests -Requests @(foreach ($k in $todo) { @{ Method = 'POST'; Url = '/groups'; Body = $B[$k] } }) -RetryOn @(429)
        $unknown = [System.Collections.Generic.List[int]]::new()
        for ($i = 0; $i -lt $todo.Count; $i++) {
            $k = $todo[$i]; $a = $an[$i]
            if ($a -and [int]$a.Status -in 200, 201 -and "$($a.Body.id)") { $out[$k].Id = "$($a.Body.id)"; continue }
            if (-not $a -or [int]$a.Status -in 0, 503, 504) { $unknown.Add($k); continue }
            $out[$k].Error = "$(if ([int]$a.Status -eq 429) { 'Microsoft Entra is throttling (429) - not created, the next run tries again' } else { $a.Error })"
        }
        $todo = [int[]]@()
        if ($unknown.Count) {
            if ($script:EpsTgtSleep) { & $script:EpsTgtSleep 2 } else { Start-Sleep -Seconds 2 }
            $u = $unknown.ToArray(); $f = & $find $u
            $todo = [int[]]@(for ($i = 0; $i -lt $u.Count; $i++) {
                $k = $u[$i]; $hits = @($f[$i].Hits)
                if ($f[$i].Error) { $out[$k].Error = "no answer to the create, and the tenant could not be read for $($out[$k].Name): $($f[$i].Error)"; continue }
                if ($hits.Count -eq 1) { Write-Warning "Graph POST /groups for $($out[$k].Name) had no answer, but the group is there - taken, not sent again"; $out[$k].Id = "$($hits[0].id)"; continue }
                if ($hits.Count -gt 1) { $out[$k].Error = "no answer to the create, and $($hits.Count) groups now have this name - check them in Microsoft Entra"; continue }
                if ($round -ge 2) { $out[$k].Error = 'Microsoft Entra gave no answer to the create (twice) - not created, the next run tries again'; continue }
                $k })
        }
    }
    # the read back BY ID (never a name search right after a create: eventually consistent)
    $rb = [int[]]@(for ($k = 0; $k -lt $B.Count; $k++) { if ($out[$k].Id -and -not $out[$k].Existing -and -not $out[$k].Error) { if ("$($out[$k].Id)" -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { $out[$k].Error = "read back: the create gave no group id ('$($out[$k].Id)')"; continue }; $k } })
    $wi = 0
    while ($rb.Count) {
        $an = Invoke-EpsGroupBatchRequests -Requests @(foreach ($k in $rb) { @{ Method = 'GET'; Url = "/groups/$($out[$k].Id)?`$select=$script:EpsGroupReadBackSelect" } })
        $later = [System.Collections.Generic.List[int]]::new()
        for ($i = 0; $i -lt $rb.Count; $i++) {
            $k = $rb[$i]; $a = $an[$i]
            if ($a -and [int]$a.Status -eq 200) { $out[$k].Group = $a.Body; continue }
            if ($a -and [int]$a.Status -eq 404 -and $wi -lt @($script:EpsGroupReadBackWaits).Count) { $later.Add($k); continue }
            $out[$k].Error = "read back: $(if ($a) { $a.Error } else { 'no answer' })"
        }
        $rb = $later.ToArray()
        if ($rb.Count) { $s = @($script:EpsGroupReadBackWaits)[$wi]; $wi++; if ($script:EpsTgtSleep) { & $script:EpsTgtSleep $s } else { Start-Sleep -Seconds $s } }
    }
    , $out
}

function Set-EpsTargetingGroupObject {
    # 2.1.103 GROUPS-MENU-1 / TARGETING-PREFIX-MIGRATE / MOVE-OFF-DYNAMIC-1: the ONE Graph write that CHANGES or DELETES an
    # existing targeting group (Invoke-EpsTgtGroupDelete / -GroupPause / -GroupRename / -MovePause, engine only, from an
    # operator's signed request after its plan). THE PIN: every Graph write to a group lives in this file. -Patch: only the
    # fields named (displayName for a rename, membershipRuleProcessingState for a pause / resume); -Delete: the group itself.
    # The caller reads back by id (Get-EpsGroupReadBackById) - a DELETE is read back as "not found".
    param([Parameter(Mandatory)][string]$Id, [System.Collections.IDictionary]$Patch, [switch]$Delete)
    if ("$Id" -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { throw "no group id ('$Id')" }
    if ($Delete) { [void](Invoke-EpsGraph -Method DELETE -Path "v1.0/groups/$Id"); return }
    if (-not $Patch -or -not $Patch.Count) { throw 'nothing to change' }
    $bad = @($Patch.Keys | Where-Object { "$_" -notin 'displayName', 'membershipRuleProcessingState' })
    if ($bad.Count) { throw "only the name or the rule processing of a targeting group is changed here (not $($bad -join ', '))" }
    [void](Invoke-EpsGraph -Method PATCH -Path "v1.0/groups/$Id" -Body $Patch)
}

function Add-EpsTargetingGroupMembers {
    # 2.1.110 TGT-UNUSED-DELETE-1 (Restore): the ONE Graph write that puts the saved members back into a group the engine just made
    # again (Invoke-EpsTgtGroupRestore, engine only, from a SuperAdmin's signed request). THE PIN: every Graph write to a group lives
    # in this file. 20 members per PATCH (members@odata.bind, Graph's limit); a batch Entra refuses is tried one by one - a member
    # that is gone from the tenant is counted, never retried.
    # 2.1.110 review round 1 (LOW 14): a member is "gone from the tenant" ONLY on a 404 / ResourceNotFound / "does not exist"; a 403,
    # 429, 5xx or any other refusal is "could not add: <reason>" (Errors) - never reported as gone.
    # -> @{ Added; Failed = @(ids, both kinds); Gone = @(ids); Errors = @(@{ Id; Reason }) }
    param([Parameter(Mandatory)][string]$Id, [string[]]$MemberIds = @())
    if ("$Id" -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { throw "no group id ('$Id')" }
    $ids = @($MemberIds | Where-Object { "$_" -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' } | Select-Object -Unique)
    $added = 0; $failed = [System.Collections.Generic.List[string]]::new(); $gone = [System.Collections.Generic.List[string]]::new(); $errs = [System.Collections.Generic.List[object]]::new()
    $bind = { param($list) [ordered]@{ 'members@odata.bind' = @($list | ForEach-Object { "https://graph.microsoft.com/v1.0/directoryObjects/$_" }) } }
    for ($i = 0; $i -lt $ids.Count; $i += 20) {
        $part = @($ids[$i..([math]::Min($ids.Count, $i + 20) - 1)])
        try { [void](Invoke-EpsGraph -Method PATCH -Path "v1.0/groups/$Id" -Body (& $bind $part)); $added += $part.Count }
        catch {
            foreach ($m in $part) {
                try { [void](Invoke-EpsGraph -Method PATCH -Path "v1.0/groups/$Id" -Body (& $bind @($m))); $added++ }
                catch {
                    $msg = "$($_.Exception.Message)"; $failed.Add("$m")
                    if (Test-EpsGroupMemberGone -Message $msg) { $gone.Add("$m") }
                    else { $errs.Add(@{ Id = "$m"; Reason = (Get-EpsGroupMemberAddReason -Message $msg) }) }
                }
            }
        }
    }
    @{ Added = $added; Failed = @($failed); Gone = @($gone); Errors = @($errs) }
}

function Add-EpsTargetingGroupOwners {
    # 2.1.110 review round 1 (MEDIUM 3, Restore): the ONE Graph write that puts the saved OWNERS back on a group the engine just made
    # again (Invoke-EpsTgtGroupRestore, engine only, from a SuperAdmin's signed request). THE PIN: every Graph write to a group lives
    # in this file. One POST owners/$ref per owner; gone (404) and other refusals are told apart as for the members.
    # -> @{ Added; Failed = @(ids); Gone = @(ids); Errors = @(@{ Id; Reason }) }
    param([Parameter(Mandatory)][string]$Id, [string[]]$OwnerIds = @())
    if ("$Id" -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { throw "no group id ('$Id')" }
    $ids = @($OwnerIds | Where-Object { "$_" -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' } | Select-Object -Unique)
    $added = 0; $failed = [System.Collections.Generic.List[string]]::new(); $gone = [System.Collections.Generic.List[string]]::new(); $errs = [System.Collections.Generic.List[object]]::new()
    foreach ($o in $ids) {
        try { [void](Invoke-EpsGraph -Method POST -Path "v1.0/groups/$Id/owners/`$ref" -Body ([ordered]@{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$o" })); $added++ }
        catch {
            $msg = "$($_.Exception.Message)"; $failed.Add("$o")
            if (Test-EpsGroupMemberGone -Message $msg) { $gone.Add("$o") } else { $errs.Add(@{ Id = "$o"; Reason = (Get-EpsGroupMemberAddReason -Message $msg) }) }
        }
    }
    @{ Added = $added; Failed = @($failed); Gone = @($gone); Errors = @($errs) }
}

function Test-EpsGroupMemberGone {
    # PURE. 2.1.110 review round 1 (LOW 14): a member add refused because the object is GONE from the tenant (404 / ResourceNotFound /
    # "does not exist") - and only then; a 403 / 429 / 5xx is never "gone"
    param([string]$Message)
    if ("$Message" -match '(?i)\b(403|429|5\d\d)\b|Authorization_RequestDenied|TooManyRequests|throttl|ServiceUnavailable|InternalServerError|GatewayTimeout|BadGateway') { return $false }
    [bool]("$Message" -match '(?i)\b404\b|ResourceNotFound|Request_ResourceNotFound|does not exist')
}

function Get-EpsGroupMemberAddReason {
    # PURE. 2.1.110 review round 1 (LOW 14): a short reason for a member that could not be added (not gone): refused / throttled / Entra error
    param([string]$Message)
    $m = "$Message"
    if ($m -match '(?i)\b403\b|Authorization_RequestDenied|privilege') { return 'refused by Microsoft Entra (403 - no right)' }
    if ($m -match '(?i)\b429\b|TooManyRequests|throttl') { return 'Microsoft Entra is throttling (429) - try again later' }
    if ($m -match '(?i)\b5\d\d\b|ServiceUnavailable|InternalServerError|GatewayTimeout|BadGateway') { return 'Microsoft Entra error (5xx) - try again later' }
    $t = ($m -split '->')[-1].Trim(); if ($t.Length -gt 200) { $t = $t.Substring(0, 200) }
    if ($t) { $t } else { 'unknown error' }
}

function Get-EpsGroupReadBackById {
    # 2.1.99 (engine review 2): the read back of a group just created - BY ITS ID (the POST's answer, or the -Lookup's group),
    # never by a display-name search (eventually consistent: right after a create it may find 0). A fresh group not visible
    # yet (404 / ResourceNotFound) is read again after bounded waits (the Invoke-EpsWithRetry pattern of EPS-DbInit.ps1).
    param([Parameter(Mandatory)][AllowEmptyString()][AllowNull()][string]$Id, [int[]]$Waits = @(2, 5, 10, 20, 30))   # an empty id reaches the check below (said plainly)
    if ("$Id" -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { throw "read back: the create gave no group id ('$Id')" }
    $path = "v1.0/groups/$Id`?`$select=id,displayName,description,mailNickname,groupTypes,membershipRule,membershipRuleProcessingState,isAssignableToRole"
    $i = 0
    while ($true) {
        try { return (Invoke-EpsGraph -Path $path) }
        catch {
            if ($i -ge $Waits.Count -or "$_" -notmatch '(?i)404|ResourceNotFound|does not exist|not found') { throw }
            if ($script:EpsTgtSleep) { & $script:EpsTgtSleep $Waits[$i] } else { Start-Sleep -Seconds $Waits[$i] }; $i++
        }
    }
}

function Get-EpsGroupMemberEvaluation {
    # 2.1.116 item 3 (A): Entra's own answer whether ONE object is a member by a Dynamic group's rule (beta POST
    # groups/{id}/evaluateDynamicMembership { memberId } - a read, nothing changes; it lives here with the other POSTs). One call,
    # no retry (the targeting spot-check is a throttled sample). -> $true / $false / $null (no answer); a Graph error throws.
    # 2.1.129 BG-RULE-KEEP-1: -Rule (no -GroupId) = the same check of ONE member against a rule NOT saved yet (beta POST
    # groups/evaluateDynamicMembership { memberId, membershipRule } - the call Validate makes; Graph's normal retry)
    param([string]$GroupId, [Parameter(Mandatory)][string]$MemberId, [string]$Rule)
    $r = if ($Rule) { Invoke-EpsGraph -Method POST -Path 'beta/groups/evaluateDynamicMembership' -Body ([ordered]@{ memberId = $MemberId; membershipRule = $Rule }) }
         elseif ($GroupId) { Invoke-EpsGraph -Method POST -Path "beta/groups/$GroupId/evaluateDynamicMembership" -Body ([ordered]@{ memberId = $MemberId }) -MaxRetry 0 }
         else { throw 'Get-EpsGroupMemberEvaluation: -GroupId or -Rule' }
    if ($null -ne $r -and $null -ne $r.membershipRuleEvaluationResult) { [bool]$r.membershipRuleEvaluationResult } else { $null }
}

function Test-EpsGroupRule {
    <#
      GROUPS-ACTIONS "Validate" (owner 2026-11-05: "... or create or validate etc"): checks a membership rule with Microsoft
      Entra BEFORE it is saved - nothing is created or changed. Graph's documented check is POST
      beta/groups/evaluateDynamicMembership { memberId, membershipRule }: it parses the rule (a rule it cannot parse is a
      400 with Entra's own message) and says whether that one user would be a member. The user is the one the operator
      named, else any user of the tenant (the syntax check needs one). A beta API: when it is not available the answer says
      so, and the rule is still checked when it is saved (Entra refuses it, the read back shows it).
      Returns @{ Valid ($true / $false / $null = Entra gave no answer); Matches ($true / $false / $null); User; Text }.
    #>
    param([Parameter(Mandatory)][string]$Rule, [string]$TestUser)
    $rule = ConvertTo-EpsGroupRuleText $Rule
    if (-not $rule) { return @{ Valid = $false; Text = 'no rule given' } }
    if ($rule.Length -gt $script:EpsGroupRuleMax) { return @{ Valid = $false; Text = "longer than $($script:EpsGroupRuleMax) characters (Microsoft Entra's limit)" } }
    $u = $null
    try {
        $u = if ($TestUser) { Invoke-EpsGraph -Path "v1.0/users/$([uri]::EscapeDataString($TestUser))?`$select=id,userPrincipalName" }
             else { @((Invoke-EpsGraph -Path 'v1.0/users?$top=1&$select=id,userPrincipalName').value)[0] }
    } catch { return @{ Valid = $null; Text = $(if ($TestUser) { "$TestUser is not a user in the tenant - give another test user" } else { "no user could be read to check the rule with: $((("$($_.Exception.Message)") -split '->')[-1].Trim())" }) } }
    if (-not $u) { return @{ Valid = $null; Text = 'no user in the tenant to check the rule with' } }
    try {
        $r = Invoke-EpsGraph -Method POST -Path 'beta/groups/evaluateDynamicMembership' -Body ([ordered]@{ memberId = "$($u.id)"; membershipRule = $rule })
        $hit = [bool]$r.membershipRuleEvaluationResult
        @{ Valid = $true; Matches = $hit; User = "$($u.userPrincipalName)"; Text = "Microsoft Entra accepts the rule. $($u.userPrincipalName) would $(if ($hit) { 'BE' } else { 'NOT be' }) a member." }
    } catch {
        $e = (("$($_.Exception.Message)") -split '->')[-1].Trim()
        if ($e -match '(?i)\b400\b|BadRequest|Invalid|parse|syntax|rule') { return @{ Valid = $false; User = "$($u.userPrincipalName)"; Text = "Microsoft Entra refuses the rule: $e" } }
        @{ Valid = $null; User = "$($u.userPrincipalName)"; Text = "The rule could not be checked before saving ($e) - it is checked when it is saved: Entra refuses a rule it cannot read, and the read back shows it." }
    }
}

function Test-EpsGroupBreakGlassRemoval {
    <# ENGINE (2.1.128, build (3) review A MEDIUM). Before users leave an exclude or break-glass group (the Groups page's "members"):
       '' when none of -Remove is a break-glass account, else the reason it is refused. The break-glass accounts come from the
       membership guard (Get-EpsTgtMemberBreakGlassIds: live ids, stored ids, an account not found = every removal held); each
       user to remove is read live by name - a break-glass account under another name is caught by its id; a read that fails
       refuses (fail closed). A user Entra does not know (404 - 2.1.131: Graph's error code first, Test-EpsGraphNotFound) is
       nothing to remove. 2.1.131 BG-REUSE-1: a break-glass name now used by another user keeps the STORED id only. #>
    # 2.1.130 (review minor): -Log - the run log; the key of an account not found goes there, never into the admin text
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Remove = @(), [string[]]$BreakGlassUpns = @(), [scriptblock]$Log = { param($l, $m) })
    $upns = @($BreakGlassUpns | ForEach-Object { "$_".Trim().ToLowerInvariant() })
    foreach ($u in $Remove) { if ($upns -contains "$u".Trim().ToLowerInvariant()) { return "$u is a break-glass account: it never leaves a group a policy excludes" } }
    if (-not (Get-Command Get-EpsTgtMemberBreakGlassIds -ErrorAction SilentlyContinue)) { return 'the break-glass accounts cannot be checked here - no removal from an exclude group' }
    $ids = try { Get-EpsTgtMemberBreakGlassIds -ConnectionString $ConnectionString } catch { return "the break-glass accounts could not be read live ($((("$($_.Exception.Message)") -split "`n")[0])) - no removal from an exclude group; try again shortly" }
    $unres = @(@($ids) | Where-Object { "$_" -like '*unresolved:*' })
    if ($unres.Count) {
        $adOnly = -not @($unres | Where-Object { "$_" -notlike '*unresolved:ad:*' }).Count
        & $Log 'Warning' "Groups: removal refused - $(if ($adOnly) { 'the synced user of an AD break-glass account could not be read' } else { 'a break-glass account was not found in Entra' }) (key $("$($unres[0])".Substring(12)))"
        if ($adOnly) { return "the synced user of an AD break-glass account could not be read - removals from exclusion groups and the break-glass group are refused; try again shortly" }
        return "a break-glass account could not be found in Entra - removals from exclusion groups and the break-glass group are refused until it is fixed: press Check the tenant in Get Started > Break-glass accounts and fix the account shown as not in the tenant"
    }
    foreach ($u in $Remove) {
        $id = $null
        try { $id = "$((Invoke-EpsGraph -Path "v1.0/users/$([uri]::EscapeDataString("$u".Trim()))?`$select=id").id)" }
        catch { if ($(if (Get-Command Test-EpsGraphNotFound -ErrorAction SilentlyContinue) { Test-EpsGraphNotFound -ErrorRecord $_ } else { "$_" -match '-> 404\b' -or "$_" -match 'Request_ResourceNotFound' })) { continue }; return "$u could not be read to check it is not a break-glass account - nothing was changed; try again shortly" }
        if ($id -and @($ids) -contains $id.ToLowerInvariant()) { return "$u is a break-glass account (by its id): it never leaves a group a policy excludes" }
        # 2.1.131 BG-REUSE-1 (build (1) review A LOW): the new user of a reused break-glass sign-in name is held until the finding is answered
        if ($id -and @($ids) -contains "*reused:$($id.ToLowerInvariant())") { return "$u now has the sign-in name of a break-glass account: it does not leave a group a policy excludes until the break-glass finding on Tamper Detection is answered" }
    }
    ''
}

function Test-EpsGroupBreakGlassRuleKeep {
    <# ENGINE (2.1.129 BG-RULE-KEEP-1). Before a NEW membership rule is written on the break-glass dynamic group or a dynamic exclude
       group (the Groups page's "Edit rule", your own rule or v1's): '' when no break-glass account would leave the group, else the
       reason it is refused. The break-glass accounts come from the membership guard (Get-EpsTgtMemberBreakGlassIds: live ids,
       stored ids, an account not found = refused); each id is checked with Entra's own rule check (Get-EpsGroupMemberEvaluation
       -Rule: POST beta/groups/evaluateDynamicMembership { memberId, membershipRule } - the call Validate already makes, under the
       engine's Group.ReadWrite.All; no new right). The break-glass group: EVERY account must match the new rule. An exclude group:
       every account that is a member by its rule NOW (-GroupId) must still match - a break-glass account never leaves a group a
       policy excludes. A check that fails or gives no answer refuses (fail closed). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Rule, [ValidateSet('breakglass', 'exclude')][string]$Kind = 'breakglass', [string]$GroupId, [scriptblock]$Log = { param($l, $m) })
    if (-not (Get-Command Get-EpsTgtMemberBreakGlassIds -ErrorAction SilentlyContinue)) { return 'the break-glass accounts cannot be checked here - the rule is not changed' }
    $first = { param($e) (("$($e.Exception.Message)") -split "`n")[0] }
    $ids = try { Get-EpsTgtMemberBreakGlassIds -ConnectionString $ConnectionString } catch { return "the break-glass accounts could not be read live ($(& $first $_)) - the rule is not changed; try again shortly" }
    $unres = @(@($ids) | Where-Object { "$_" -like '*unresolved:*' })
    if ($unres.Count) {
        $adOnly = -not @($unres | Where-Object { "$_" -notlike '*unresolved:ad:*' }).Count
        & $Log 'Warning' "Groups: rule change refused - $(if ($adOnly) { 'the synced user of an AD break-glass account could not be read' } else { 'a break-glass account was not found in Entra' }) (key $("$($unres[0])".Substring(12)))"
        if ($adOnly) { return "the synced user of an AD break-glass account could not be read - the rule of the break-glass group and of exclusion groups is not changed; try again shortly" }
        return "a break-glass account could not be found in Entra - the rule of the break-glass group and of exclusion groups is not changed: press Check the tenant in Get Started > Break-glass accounts and fix the account shown as not in the tenant"
    }
    # 2.1.131 BG-REUSE-1 (build (1) review A LOW): the new user of a reused break-glass sign-in name ('*reused:<id>') is checked too - it
    # may be the recreated account, so a rule that would drop it is refused like one that drops a break-glass account
    $ids = @(@($ids) | ForEach-Object { if ("$_" -like '[*]reused:*') { "$_".Substring(8) } else { $_ } } | Select-Object -Unique)
    # the account's key for the reason (never its name): from the stored id, else the id itself
    $keyOf = @{}
    try { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT UserPrincipalName, CONVERT(NVARCHAR(40), ObjectId) AS ObjectId FROM eps.BreakGlassAccount WHERE Enabled = 1 AND ObjectId IS NOT NULL')) { if ($r.ObjectId -is [string] -and $r.ObjectId) { $keyOf["$($r.ObjectId)".ToLowerInvariant()] = $(if (Get-Command Get-EpsBreakGlassUpnKey -ErrorAction SilentlyContinue) { Get-EpsBreakGlassUpnKey "$($r.UserPrincipalName)" } else { '' }) } } } catch { }
    foreach ($id in @(@($ids) | Where-Object { "$_" })) {
        $who = if ($keyOf["$id".ToLowerInvariant()]) { "key $($keyOf["$id".ToLowerInvariant()])" } else { "id $id" }
        if ($Kind -eq 'exclude') {
            if (-not $GroupId) { return 'the exclude group has no id - the rule is not changed; press Check on the group first' }
            $now = $null
            try { $now = Get-EpsGroupMemberEvaluation -GroupId $GroupId -MemberId "$id" } catch { return "a break-glass account ($who) could not be checked against the group's rule now ($(& $first $_)) - the rule is not changed; try again shortly" }
            if ($null -eq $now) { return "Entra gave no answer whether a break-glass account ($who) is in the group now - the rule is not changed; try again shortly" }
            if (-not $now) { continue }   # not a member now: the new rule cannot take it out
        }
        $hit = $null
        try { $hit = Get-EpsGroupMemberEvaluation -MemberId "$id" -Rule $Rule } catch { return "a break-glass account ($who) could not be checked against the new rule ($(& $first $_)) - the rule is not changed; try again shortly" }
        if ($null -eq $hit) { return "Entra gave no answer whether a break-glass account ($who) matches the new rule - the rule is not changed; try again shortly" }
        if (-not $hit) {
            if ($Kind -eq 'breakglass') { return "a break-glass account ($who) would not match the new rule, so it would not be in the break-glass group, which every policy excludes - the rule is not changed. Change the rule so every break-glass account matches it" }
            return "a break-glass account ($who) would not match the new rule: it would leave a group a policy excludes - the rule is not changed. Change the rule so every break-glass account still matches it"
        }
    }
    ''
}