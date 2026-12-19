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

# ---- GROUP-SAME-NAME-1 (owner 2026-12-17: "Create makes a duplicate group each time"): THE LAST GUARD before any create of a group or
# an administrative unit. Every create in this file asks Get-EpsCreateVerdicts right before its POST ------------------------------
$script:EpsCreateMarkWaits = @(1, 2, 3, 5, 5, 5)   # groups made minutes ago that Entra does not show by their id yet are read again, all together (21 s in all)
$script:EpsCreateMarkFresh = 900                   # seconds: an id this young that answers 404 may be a new group not shown yet - never made again
function Get-EpsOtherOrderName {
    # SQL READ. The other name of a policy's group over time (NAME-ORDER-1: the policy number first, or who it is for first); '' = it has only this one
    param([string]$ConnectionString, [Parameter(Mandatory)][string]$Name)
    if (-not $ConnectionString -or -not (Get-Command Get-EpsTgtOrderNames -ErrorAction SilentlyContinue)) { return '' }
    try { foreach ($e in (Get-EpsTgtOrderNames -Content (Get-EpsTgtContent -ConnectionString $ConnectionString)).Values) { if ($e.Old -ceq $Name) { return $e.New }; if ($e.New -ceq $Name) { return $e.Old } } } catch { }
    ''
}
function Get-EpsCreateVerdicts {
    <# ENGINE. May each name be created NOW? -> one @{ Name; Do (create | exists | refused); Id; Reason } per name, in order.
         1. the tenant read live by name: one = exists (its id), several = refused, the read failed = refused (never created)
         2. none found, but the last create of this name left an object id (eps.UplinkState 'made:...'): read BY ID - there with this
            name = exists. Entra's search by name can miss an object for a while after it is made (two creates 9 s apart, 2026-12-14).
            All the ids in one batch, with ONE shared wait. Not there (404) and the create is under 15 minutes old = refused, not
            confirmed (it may be a new group Entra does not show yet); older = deleted in Entra, it may be made again
         3. then, after every read, the names are claimed in SQL (one compare-and-set each): another request that is making one now
            = refused. A claim nobody finished is taken over after 10 minutes. No -ConnectionString = only point 1 #>
    param([string]$Kind = 'group', [string[]]$Names = @(), [string]$ConnectionString)
    $N = @($Names); $out = @(foreach ($one in $N) { @{ Name = "$one"; Do = 'create'; Id = $null; Reason = $null } })
    $coll = if ($Kind -eq 'au') { 'directory/administrativeUnits' } else { 'groups' }
    $msgOf = { param($e) ("$($e.Exception.Message)" -split '->')[-1].Trim() }
    $refuse = { param($v, $why) $v.Do = 'refused'; $v.Reason = $why }
    $batch = $null; if ($Kind -ne 'au' -and $N.Count -gt 1) { $batch = Find-EpsGroupsByName -Names $N }
    for ($i = 0; $i -lt $N.Count; $i++) {
        $v = $out[$i]; $hits = @(); $err = $null
        if ($batch) { $hits = @($batch[$i].Hits); $err = $batch[$i].Error }
        else { try { $hits = @(Invoke-EpsGraph -Path "$coll`?`$filter=$([uri]::EscapeDataString((Get-EpsGraphNameFilter -Name $v.Name)))&`$select=id,displayName" -All | Where-Object { "$($_.displayName)" -ceq $v.Name }) } catch { $err = ConvertTo-EpsPlainReadError -Text (& $msgOf $_) -What $v.Name } }
        if ($err) { & $refuse $v "the tenant could not be read for $($v.Name), so nothing was created$(if ($err -ne 'could not be read') { ": $err" })" }
        elseif ($hits.Count -gt 1) { & $refuse $v "$(Get-EpsSameNameText -Count $hits.Count -Kind $Kind): $($script:EpsSameNameFix)" }
        elseif ($hits.Count -eq 1) { $v.Do = 'exists'; $v.Id = "$($hits[0].id)" }
    }
    $open = @($out | Where-Object { $_.Do -eq 'create' })
    if (-not $ConnectionString -or -not $open.Count) { return , $out }
    # 2.1.159: a group of a policy has two names over time (the policy number first, or who it is for first). While one of them is there the other is never made
    # beside it - a rename our records do not know yet must not lead to a second group
    if ($Kind -ne 'au' -and (Get-Command Get-EpsTgtOrderNames -ErrorAction SilentlyContinue)) {
        $twoN = @{}; try { foreach ($e in (Get-EpsTgtOrderNames -Content (Get-EpsTgtContent -ConnectionString $ConnectionString)).Values) { $twoN[$e.Old] = $e.New; $twoN[$e.New] = $e.Old } } catch { $twoN = @{} }
        $askN = @($open | Where-Object { $twoN.ContainsKey($_.Name) })
        if ($askN.Count) {
            $fn = Find-EpsGroupsByName -Names @($askN | ForEach-Object { $twoN[$_.Name] })
            for ($i = 0; $i -lt $askN.Count; $i++) {
                $v = $askN[$i]; $on = $twoN[$v.Name]
                if ($fn[$i].Error) { & $refuse $v "the tenant could not be read for $($v.Name), so nothing was created" }
                elseif (@($fn[$i].Hits).Count) { & $refuse $v "its group is there under the name $on, so no second one was made" }
            }
            $open = @($out | Where-Object { $_.Do -eq 'create' }); if (-not $open.Count) { return , $out }
        }
    }
    $marks = $null
    try { $marks = Get-EpsCreateMarks -ConnectionString $ConnectionString -Kind $Kind -Names @($open | ForEach-Object { $_.Name }) }
    catch { $why = & $msgOf $_; foreach ($v in $open) { & $refuse $v "the last create of $($v.Name) could not be read, so nothing was created: $why" }; return , $out }
    $ask = @($open | Where-Object { $marks[$_.Name].Id }); $w = 0
    while ($ask.Count) {
        $an = Invoke-EpsGroupBatchRequests -Requests @(foreach ($v in $ask) { @{ Method = 'GET'; Url = "/$coll/$($marks[$v.Name].Id)?`$select=id,displayName" } })
        $later = [System.Collections.Generic.List[object]]::new()
        for ($i = 0; $i -lt $ask.Count; $i++) {
            $v = $ask[$i]; $a = $an[$i]; $m = $marks[$v.Name]
            # another name: renamed in Entra, this name is free - unless the other name is the second name of the same group (NAME-ORDER-1)
            if ($a -and [int]$a.Status -eq 200) { if ("$($a.Body.displayName)" -ceq $v.Name) { $v.Do = 'exists'; $v.Id = "$($m.Id)" } elseif ($twoN -and $twoN[$v.Name] -and "$($a.Body.displayName)" -ceq $twoN[$v.Name]) { & $refuse $v "its group is there under the name $($twoN[$v.Name]), so no second one was made" } }
            elseif ($a -and [int]$a.Status -eq 404) { if ($m.AgeSeconds -le $script:EpsCreateMarkFresh) { $later.Add($v) } }
            else { & $refuse $v "the tenant could not be read for $($v.Name), so nothing was created: $(if ($a) { $a.Error } else { 'no answer' })" }
        }
        $ask = $later.ToArray()
        if (-not $ask.Count) { break }
        if ($w -ge $script:EpsCreateMarkWaits.Count) { foreach ($v in $ask) { & $refuse $v "not confirmed: $($v.Name) was created a few minutes ago and Microsoft Entra does not show it yet - check again in a few minutes" }; break }
        Invoke-EpsReadBackPause -Seconds $script:EpsCreateMarkWaits[$w]; $w++
    }
    foreach ($v in @($open | Where-Object { $_.Do -eq 'create' })) {
        $m = $marks[$v.Name]; $old = if ($m) { $m.Value } else { '' }
        $won = 0
        try { $won = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = (Get-EpsCreateMarkName -Kind $Kind -Name $v.Name); old = $old } -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.UplinkState WITH (UPDLOCK, HOLDLOCK) SET Value = N'making', UpdatedAtUtc = SYSUTCDATETIME()
WHERE Name = @n AND ISNULL(Value, N'') = @old AND (ISNULL(Value, N'') <> N'making' OR UpdatedAtUtc < DATEADD(MINUTE, -10, SYSUTCDATETIME()));
IF @@ROWCOUNT = 0
INSERT INTO eps.UplinkState (Name, Value) SELECT @n, N'making' WHERE @old = N'' AND NOT EXISTS (SELECT 1 FROM eps.UplinkState WITH (UPDLOCK, HOLDLOCK) WHERE Name = @n);
COMMIT;
'@) } catch { & $refuse $v "the create of $($v.Name) could not be noted, so nothing was created: $(& $msgOf $_)"; continue }
        if ($won -lt 1) { & $refuse $v "$($v.Name) is being created, or the last try got no answer - check again in 10 minutes" }
    }
    , $out
}

function Set-EpsCreateMark {
    # ENGINE. Ends the claim of one create: -Id = the object made (the next request reads it by that id); none = not made, the claim
    # is let go. A create Entra gave no answer to never comes here: it may have made it, so its claim stays for its 10 minutes
    param([string]$ConnectionString, [string]$Kind = 'group', [Parameter(Mandatory)][string]$Name, [string]$Id)
    if (-not $ConnectionString) { return }
    try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = (Get-EpsCreateMarkName -Kind $Kind -Name $Name); v = "$Id" } -Query 'UPDATE eps.UplinkState SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @n') } catch { }
}

function Update-EpsCreateClaims {
    # ENGINE. The claims of creates not sent yet start again from now, so none runs out before its own create is sent
    param([string]$ConnectionString, [string]$Kind = 'group', [string[]]$Names = @())
    if (-not $ConnectionString -or -not @($Names).Count) { return }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject @($Names | ForEach-Object { Get-EpsCreateMarkName -Kind $Kind -Name $_ }) -Compress) } -Query "UPDATE eps.UplinkState SET UpdatedAtUtc = SYSUTCDATETIME() WHERE Value = N'making' AND Name IN (SELECT value FROM OPENJSON(@j))")
}

function Get-EpsNotConfirmedText { param([string]$Name) "not confirmed: Microsoft Entra did not answer the create of $Name - check again in a few minutes" }   # PURE

function Test-EpsCreateUnconfirmed {
    # PURE. $true = this failed create may have made the object all the same: a 5xx, a 408, or no answer at all. Any other status is a refusal
    param($ErrorRecord)
    $ex = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord }
    if ($ex.Data -and $ex.Data.Contains('GraphStatus')) { $st = [int]$ex.Data['GraphStatus']; return ($st -ge 500 -or $st -in 0, 408) }
    "$($ex.Message)" -match '(?i)no answer|time[d ]*out|-> (5\d\d|408)\b'
}

function Resolve-EpsCreateFailure {
    <# ENGINE. A single create (group or administrative unit) that threw. A refusal: the claim let go, the error thrown on. No answer
       (Test-EpsCreateUnconfirmed): NEVER sent again in this run - looked for by name once (-Find) and taken when it is there; else
       "not confirmed", the claim kept. -> the object #>
    param([Parameter(Mandatory)]$ErrorRecord, [string]$ConnectionString, [string]$Kind = 'group', [Parameter(Mandatory)][string]$Name, [scriptblock]$Find)
    if (-not (Test-EpsCreateUnconfirmed -ErrorRecord $ErrorRecord)) { Set-EpsCreateMark -ConnectionString $ConnectionString -Kind $Kind -Name $Name; throw $ErrorRecord }
    Invoke-EpsReadBackPause -Seconds 2
    $hit = $null; try { $hit = & $Find } catch { $hit = $null }
    if (-not $hit -or -not "$($hit.id)") { throw (Get-EpsNotConfirmedText -Name $Name) }
    Write-Warning "the create of $Name had no answer, but it is there - taken, not sent again"
    $hit
}

function Get-EpsAdoptedGroupNote {
    # PURE. A group that was there already is used as it is, never changed: '' or what differs from the one that would be made
    # (-Members: an assigned group's member count; $null = not read)
    param($Group, $Body, $Members)
    $dynIs = @($Group.groupTypes) -contains 'DynamicMembership'; $dynWant = @($Body.groupTypes) -contains 'DynamicMembership'
    if ($dynIs -ne $dynWant) { return "it is $(if ($dynIs) { 'a dynamic' } else { 'an assigned' }) group, not $(if ($dynWant) { 'a dynamic' } else { 'an assigned' }) one" }
    if ($dynWant -and (ConvertTo-EpsGroupRuleText "$($Group.membershipRule)") -ne (ConvertTo-EpsGroupRuleText "$($Body.membershipRule)")) { return 'its rule is another one - use Set rule' }
    if (-not $dynWant) { if ($null -eq $Members) { return 'its members could not be counted' }; if ([int]$Members -gt 0) { return "it has $Members member$(if ([int]$Members -ne 1) { 's' }) already" } }
    ''
}

function Invoke-EpsGroupChangeItems {
    # the writes of ONE plan, each read back; returns the items with result / readback. 2.1.159: a rule and a member are handed to -OnAccepted at once when Microsoft
    # took them (the journal), and all of them are read back TOGETHER at the end - 50 groups wait once, not 50 times
    param([Parameter(Mandatory)]$Plan, [Parameter(Mandatory)]$Managed, [hashtable]$Live = @{}, [scriptblock]$Log = { param($l, $m) }, [string]$ConnectionString, [string]$Actor, [switch]$StopOnExisting, [scriptblock]$OnAccepted)
    $took = { param($rk) if ($OnAccepted) { try { & $OnAccepted $rk; $rk.journaled = $true } catch { & $Log 'Warning' "  group $($rk.do) $($rk.name): not in the journal yet ($((("$($_.Exception.Message)") -split "`n")[0]))" } } }
    $auId = { param($n) $x = $Live["au:$n"]; if ($x -and $x.Found) { "$($x.ObjectId)" } }
    $done = [System.Collections.Generic.List[object]]::new()
    $members = @{}   # group id -> current member ids (lower case)
    # 2.1.116 GROUP-CREATE-BATCH-1: two or more groups to create = their creates and read-backs through Graph $batch (20 per call,
    # New-EpsGroupObjectBatch: retry per group, a 503 / 504 looked up by name first, read back by id) - each group's checks, its
    # administrative unit and its result line below stay one by one
    $pre = @{}; $preDone = $false
    $mk = @(@($Plan.items) | Where-Object { $_.do -eq 'create' -and "$($_.name)" -notlike 'au:*' })
    # 2.1.146: called at the first group of the plan, so the administrative units the plan makes are there before the groups
    $batch = {
        $bm = New-EpsGroupObjectBatch -Bodies @($mk | ForEach-Object { $_.body }) -ConnectionString $ConnectionString -StopOnExisting:$StopOnExisting -OnMade { param($rows) if ($ConnectionString -and @($rows).Count) { Save-EpsManagedGroupState -ConnectionString $ConnectionString -Rows @($rows) } }
        for ($i = 0; $i -lt $mk.Count; $i++) { $pre["$($mk[$i].name)"] = $bm[$i] }
        & $Log 'Info' "  groups: $($mk.Count) created in Graph `$batch calls of $($script:EpsGroupBatchSize) ($(@($bm | Where-Object { -not $_.Error -and -not $_.Existing }).Count) made and read back)"
    }
    # 2.1.148: the groups to put into an administrative unit, done together after the loop (20 per call); $tc = the targeting content, read once
    $units = [System.Collections.Generic.List[object]]::new(); $tc = $null; $mkAt = 0
    foreach ($it in @($Plan.items)) {
        if ($mk.Count -ge 2 -and -not $preDone -and $it.do -eq 'create' -and "$($it.name)" -notlike 'au:*') { $preDone = $true; . $batch }
        $r = @{ name = $it.name; do = $it.do; detail = $it.detail; result = 'skipped' }
        if ($mk.Count -ge 2 -and $it.do -eq 'create' -and "$($it.name)" -notlike 'au:*') { $mkAt++; Write-EpsRequestProgress -Step 'Checking the new groups' -Done $mkAt -Total $mk.Count }
        # 2.1.133: 'leftout' = a name Entra Policy Suite does not manage - never written (no Graph call), only reported
        if ($it.do -in 'skip', 'refused', 'leftout') { $done.Add($r); continue }
        try {
            switch ($it.do) {
                'create' {
                    if ("$($it.name)" -like 'au:*') {
                        $an = "$($it.body.displayName)"
                        $vd = (Get-EpsCreateVerdicts -Kind 'au' -Names @($an) -ConnectionString $ConnectionString)[0]   # GROUP-SAME-NAME-1: the last guard
                        if ($vd.Do -eq 'refused') { if ($it.unitKind -and "$($vd.Reason)" -match '^\d+ administrative units have this name') { $r.unitTaken = 'several' }; throw "$($vd.Reason)" }
                        # 2.1.146: a unit of the new-name groups is taken only when Entra Policy Suite made it (its create left this id) - never by its name
                        if ($vd.Do -eq 'exists' -and $it.unitKind) { $mk0 = (Get-EpsCreateMarks -ConnectionString $ConnectionString -Kind 'au' -Names @($an))[$an]; if ("$($mk0.Id)" -ine "$($vd.Id)" -or -not $mk0.Id) { $r.unitTaken = "$($vd.Id)"; throw "Check it: a unit with this name exists, and Entra Policy Suite did not make it - no second one is made; the groups are made without a unit" } }
                        if ($vd.Do -eq 'exists') { $Live[$it.name] = @{ Name = $it.name; ObjectId = "$($vd.Id)"; Found = $true }; $r.do = 'skip'; $r.adopted = $true; $r.detail = 'already in the tenant - not changed'; break }
                        $ma = $null
                        try { $ma = Invoke-EpsGraph -Method POST -Path 'directory/administrativeUnits' -Body $it.body }   # no -Lookup: a 503 / 504 is never sent again
                        catch { $ma = Resolve-EpsCreateFailure -ErrorRecord $_ -ConnectionString $ConnectionString -Kind 'au' -Name $an -Find { $lv = (Get-EpsCreateVerdicts -Kind 'au' -Names @($an))[0]; if ($lv.Do -eq 'exists') { [pscustomobject]@{ id = $lv.Id; displayName = $an } } } }
                        Set-EpsCreateMark -ConnectionString $ConnectionString -Kind 'au' -Name $an -Id "$($ma.id)"
                        # read back BY ITS ID (a search by name right after a create may not find it yet)
                        $back = Get-EpsGroupReadBackById -Id "$($ma.id)" -Collection 'directory/administrativeUnits'
                        if ("$($back.displayName)" -cne $an) { throw "read back: the administrative unit is named $($back.displayName)" }
                        $Live[$it.name] = @{ Name = $it.name; ObjectId = "$($back.id)"; Found = $true }
                        $r.result = 'done'; $r.after = @{ id = "$($back.id)" }; break
                    }
                    if ($pre.ContainsKey("$($it.name)")) {
                        $pb = $pre["$($it.name)"]; if ($pb.Error) { throw "$($pb.Error)" }; if (-not $pb.Group) { throw 'read back: the group was not read back' }
                        $g = $pb.Group; $was = [bool]$pb.Existing
                    } else {
                    $made = New-EpsTargetingGroupObject -Body $it.body -ConnectionString $ConnectionString   # looked up live first; a create with no answer is never sent again
                    $was = [bool]$made.epsExisting
                    # 2.1.135 D10: the create's answer first - a wrong name / rule fails now, never after the read-back polls
                    $cw = Test-EpsGroupCreateReply -Reply $made -Body $it.body; if ($cw) { throw "read back: $cw" }
                    # 2.1.99 (engine review 2): read back BY THE ID the POST (or its look-up) gave - a name search right after a create is eventually consistent
                    $g = Get-EpsGroupReadBackById -Id "$($made.id)"
                    }
                    if ("$($g.displayName)" -cne "$($it.name)") { throw "read back: the group is named $($g.displayName)" }
                    # GROUP-SAME-NAME-1: it was there already (made since the plan's read) = used as it is, as the plan's own "already in the tenant"
                    if ($was) {
                        $gm = $null; if (@($it.body.groupTypes) -notcontains 'DynamicMembership') { try { $gm = [int]"$(Invoke-EpsGraph -Path "groups/$($g.id)/members/`$count" -Eventual)" } catch { $gm = $null } }
                        $note = Get-EpsAdoptedGroupNote -Group $g -Body $it.body -Members $gm
                        $r.do = 'skip'; $r.adopted = $true; $r.note = $note; $r.detail = "already in the tenant - not changed$(if ($note) { "; $note" })"; break
                    }
                    if ($it.body.membershipRule -and (ConvertTo-EpsGroupRuleText "$($g.membershipRule)") -ne (ConvertTo-EpsGroupRuleText $it.body.membershipRule)) { throw "read back: its rule is $($g.membershipRule)" }
                    $r.result = 'done'; $r.after = @{ id = "$($g.id)"; groupTypes = @($g.groupTypes); membershipRule = "$($g.membershipRule)" }
                    $def = $Managed.Groups[$it.name]
                    # 2.1.135 D9: a group made for a DEFINITION (the EPS_ name, the EPS: tag - an EPS-filled group under EPS-assigned) is in the
                    # targeting read at once (eps.TgtGroupSnap + its mode, Save-EpsTgtCreatedGroup - the EPS-assigned create's own writer), so the
                    # templates find it by its definition and the membership engine fills it without waiting for the next sync
                    if ($def.definitionId -and $ConnectionString -and (Get-Command Save-EpsTgtCreatedGroup -ErrorAction SilentlyContinue)) {
                        try {
                            if (-not $tc) { $tc = Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache }
                            $td = $tc.Definitions["$($def.definitionId)"]
                            # the definition gets the type first when it has not got it (an EPS-filled pilot group of a Dynamic-only pilot
                            # definition) - the EPS-assigned create's own step (Set-EpsTgtGroupCreateTypes, journaled)
                            $have = @($td.groupTypes | Where-Object { $_ } | ForEach-Object { "$_" })
                            if ($td -and $have -notcontains "$($def.assignment)" -and (Get-Command Set-EpsTgtGroupCreateTypes -ErrorAction SilentlyContinue)) {
                                $rd = @{ D = $td; C = $tc; Pl = @{ AddTypes = @("$($def.assignment)"); Definition = (ConvertTo-EpsTgtDefinitionObject -InputObject ([pscustomobject]@{ groupTypes = @($have + @("$($def.assignment)")) }) -PackageId "$($td.package)" -Base $td) } }
                                $ty = Set-EpsTgtGroupCreateTypes -ConnectionString $ConnectionString -Ready $rd -DefinitionId "$($def.definitionId)" -Actor "$Actor" -Reason 'its group made by Get Started / Conditional Access > Groups'
                                if (-not $ty) { $tc = $rd.C; $td = $tc.Definitions["$($def.definitionId)"] }
                            }
                            if ($td) { Save-EpsTgtCreatedGroup -ConnectionString $ConnectionString -Ready @{ C = $tc } -Item @{ Name = "$($it.name)"; Type = "$($def.assignment)"; Rule = "$($def.rule)" } -Group $g -DefinitionId "$($def.definitionId)" -Mode (Get-EpsTgtGroupCreateMode -Definition $td) -Actor "$Actor" -Reason 'made by Get Started / Conditional Access > Groups' }
                        } catch { $tc = $null; $r.detail += "; not in the targeting read yet ($((("$($_.Exception.Message)") -split '->')[-1].Trim())) - the next read adopts it" }
                    }
                    # E-CM L1005-1158: a CA group goes into its administrative unit (when the unit is there)
                    $an = if ($def.wanted) { "$(@($Managed.WantedUnits | Where-Object { $_.Kind -eq $def.au })[0].Name)" } else { "$($Managed.AdminUnits[$def.au].name)" }; $aid = & $auId $an
                    if ($aid) { $units.Add(@{ R = $r; Unit = $aid; UnitName = $an; Group = "$($g.id)" }) }
                }
                { $_ -in 'rule', 'update', 'editrule' } {
                    $id = "$($Live[$it.name].ObjectId)"
                    $r.before = @{ membershipRule = "$($Live[$it.name].RuleInTenant)"; membershipRuleProcessingState = "$($Live[$it.name].Processing)" }
                    [void](Invoke-EpsGraph -Method PATCH -Path "groups/$id" -Body $it.body)
                    $r.after = @{ membershipRule = "$(if ($it.body.membershipRule) { $it.body.membershipRule } else { $r.before.membershipRule })"; membershipRuleProcessingState = "$(if ($it.body.membershipRuleProcessingState) { $it.body.membershipRuleProcessingState } else { $r.before.membershipRuleProcessingState })" }; if ($it.body.description) { $r.after.description = "$($it.body.description)" }
                    & $took $r; $r.sent = @{ Id = $id; Body = $it.body }; $r.result = 'waiting'
                }
                { $_ -in 'add', 'remove' } {
                    $id = "$($Live[$it.name].ObjectId)"
                    if (-not $members.ContainsKey($id)) { $members[$id] = @(Invoke-EpsGraph -Path "groups/$id/members?`$select=id" -All | ForEach-Object { "$($_.id)".ToLowerInvariant() }) }
                    $u = try { Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString("$($it.detail)"))?`$select=id,userPrincipalName" } catch { $null }
                    if (-not $u) { $r.result = 'failed'; $r.error = "$($it.detail) is not a user in the tenant"; break }
                    $uid = "$($u.id)".ToLowerInvariant(); $isIn = $members[$id] -contains $uid
                    if ($it.do -eq 'add') {
                        if ($isIn) { $r.detail += ' - already a member'; break }
                        [void](Invoke-EpsGraph -Method POST -Path "groups/$id/members/`$ref" -Body @{ '@odata.id' = (Get-EpsGraphUri -Path "directoryObjects/$uid") })
                    } else {
                        if (-not $isIn) { $r.detail += ' - not a member'; break }
                        [void](Invoke-EpsGraph -Method DELETE -Path "groups/$id/members/$uid/`$ref")
                    }
                    $members[$id] = if ($it.do -eq 'add') { @(@($members[$id]) + $uid) } else { @($members[$id] | Where-Object { $_ -ne $uid }) }
                    & $took $r; $r.sent = @{ Id = $id; User = $uid; In = ($it.do -eq 'add') }; $r.result = 'waiting'
                }
                'place' {
                    $aid = & $auId $it.au; $gid = "$($Live[$it.name].ObjectId)"
                    if (-not $aid) { $r.result = 'failed'; $r.error = "the administrative unit $($it.au) is not in the tenant"; break }
                    $units.Add(@{ R = $r; Unit = $aid; UnitName = "$($it.au)"; Group = $gid; Place = $true }); $r.result = 'waiting'
                }
            }
        } catch { $r.result = 'failed'; $r.error = (("$($_.Exception.Message)" -split '->')[-1]).Trim(); if ($r.error -match '(?i)403|Authorization_RequestDenied|privilege') { $r.error += ' (the engine needs Group.ReadWrite.All / AdministrativeUnit.ReadWrite.All - run the install again to grant them)' } }
        if ($r.result -eq 'waiting') { if ($r.sent -and @($Plan.items).Count -gt 1) { Write-EpsRequestProgress -Step 'Changing the groups' -Done ($done.Count + 1) -Total @($Plan.items).Count }; $done.Add($r); continue }   # its unit, or its read back, comes below
        & $Log $(if ($r.result -eq 'failed') { 'Warning' } else { 'Info' }) "  group $($it.do) $($it.name): $($r.result)$(if ($r.error) { " - $($r.error)" })"
        # 2.1.116 RUN-ITEMS-1: what this run handled (groups created / not created / changed) on the run's items
        if ($r.result -in 'done', 'failed') { Add-EpsRunItem -Kind $(if ($it.do -eq 'create' -and $r.result -eq 'done') { 'groupCreated' } elseif ($it.do -eq 'create') { 'groupFailed' } elseif ($r.result -eq 'done') { 'groupChanged' } else { 'groupFailed' }) -Name "$($it.name)" }
        $done.Add($r)
    }
    # 2.1.148 (owner 2026-12-17: 215 groups took minutes, one by one): into their units 20 per $batch call, one call at a time (Entra answers
    # changes of ONE unit at the same time with a conflict - asked again). What the batch could not do is tried once on its own
    for ($u0 = 0; $u0 -lt $units.Count; $u0 += 20) {
        Write-EpsRequestProgress -Step 'Putting them in their administrative units' -Done $u0 -Total $units.Count
        $part = @($units.GetRange($u0, [math]::Min(20, $units.Count - $u0)))
        $an2 = if ($part.Count -ge 2) { Invoke-EpsGroupBatchRequests -RetryOn @(409, 429, 503, 504, 0) -Requests @($part | ForEach-Object { @{ Method = 'POST'; Url = "/directory/administrativeUnits/$($_.Unit)/members/`$ref"; Body = @{ '@odata.id' = (Get-EpsGraphUri -Path "groups/$($_.Group)") } } }) } else { @($null) }
        for ($i = 0; $i -lt $part.Count; $i++) {
            $x = $part[$i]; $a = if ($part.Count -ge 2 -and $an2) { @($an2)[$i] }; $why = ''   # one group alone goes on its own
            if (-not $a -or [int]$a.Status -lt 200 -or [int]$a.Status -ge 300) {
                try { [void](Invoke-EpsGraph -Method POST -Path "directory/administrativeUnits/$($x.Unit)/members/`$ref" -Body @{ '@odata.id' = (Get-EpsGraphUri -Path "groups/$($x.Group)") }) }
                catch { $why = (("$($_.Exception.Message)") -split '->')[-1].Trim(); if ($why -match '(?i)already exist') { $why = '' } }   # it is in the unit: what was asked for
            }
            if (-not $x.Place) { $x.R.detail += $(if ($why) { "; NOT placed in $($x.UnitName) ($why)" } else { "; placed in $($x.UnitName)" }); if ($why) { & $Log 'Warning' "  group $($x.R.name): NOT placed in $($x.UnitName) - $why" }; continue }
            $x.R.result = if ($why) { 'failed' } else { 'done' }
            if ($why) { $x.R.error = "$why$(if ($why -match '(?i)403|Authorization_RequestDenied|privilege') { ' (the engine needs Group.ReadWrite.All / AdministrativeUnit.ReadWrite.All - run the install again to grant them)' })" }
            & $Log $(if ($why) { 'Warning' } else { 'Info' }) "  group place $($x.R.name): $($x.R.result)$(if ($why) { " - $($x.R.error)" })"
            Add-EpsRunItem -Kind $(if ($why) { 'groupFailed' } else { 'groupChanged' }) -Name "$($x.R.name)"
        }
        Write-EpsRequestProgress -Step 'Putting them in their administrative units' -Done ($u0 + $part.Count) -Total $units.Count
    }
    # SHOWN-LATER-1: what Microsoft took is read back together. Still the old value after the wait = not shown yet; another rule than the old and the new one =
    # a difference, said as failed with what was found
    $sentR = @($done | Where-Object { $_.sent })
    if ($sentR.Count) {
        $bk = @{ Open = $sentR }; $same = { param($p0, $q0) (ConvertTo-EpsGroupRuleText "$p0") -eq (ConvertTo-EpsGroupRuleText "$q0") }
        [void](Wait-EpsWriteShows -Read {
            $got = @{}
            $bk.Open = @(foreach ($y in $bk.Open) {
                $sn = $y.sent; $ky = "$($sn.Id)|$([bool]$sn.User)"
                if (-not $got.ContainsKey($ky)) { $got[$ky] = try { if ($sn.User) { @{ V = @(Invoke-EpsGraph -Path "groups/$($sn.Id)/members?`$select=id" -All | ForEach-Object { "$($_.id)".ToLowerInvariant() }) } } else { @{ V = (Invoke-EpsGraph -Path "groups/$($sn.Id)?`$select=id,description,membershipRule,membershipRuleProcessingState") } } } catch { $null } }
                $rd = $got[$ky]; if (-not $rd) { $y; continue }
                $sn.Last = $rd.V
                $ok = if ($sn.User) { (@($rd.V) -contains $sn.User) -eq $sn.In } else { [bool]$rd.V -and (-not $sn.Body.membershipRule -or (& $same $rd.V.membershipRule $sn.Body.membershipRule)) -and (-not $sn.Body.membershipRuleProcessingState -or "$($rd.V.membershipRuleProcessingState)" -eq $sn.Body.membershipRuleProcessingState) }
                if (-not $ok) { $y }
            })
            , @($bk.Open) } -Shown { param($z) -not @($z).Count })
        foreach ($y in $sentR) {
            $sn = $y.sent; $y.result = 'done'
            if (@($bk.Open | Where-Object { [object]::ReferenceEquals($_, $y) }).Count) {
                $y.notShown = $true
                if (-not $sn.User -and $sn.Last -and (($sn.Body.membershipRule -and -not (& $same $sn.Last.membershipRule $sn.Body.membershipRule) -and -not (& $same $sn.Last.membershipRule $y.before.membershipRule)) -or
                    ($sn.Body.membershipRuleProcessingState -and "$($sn.Last.membershipRuleProcessingState)" -notin "$($sn.Body.membershipRuleProcessingState)", "$($y.before.membershipRuleProcessingState)"))) {
                    $y.result = 'failed'; $y.notShown = $false; $y.error = "Microsoft shows another rule for this group than the one that was set: $($sn.Last.membershipRule) ($($sn.Last.membershipRuleProcessingState))"
                    $y.after = @{ membershipRule = "$($sn.Last.membershipRule)"; membershipRuleProcessingState = "$($sn.Last.membershipRuleProcessingState)" }
                }
            }
            $y.Remove('sent')
            & $Log $(if ($y.result -eq 'failed') { 'Warning' } else { 'Info' }) "  group $($y.do) $($y.name): $($y.result)$(if ($y.error) { " - $($y.error)" })$(if ($y.notShown) { " - $script:EpsNotShownText" })"
            Add-EpsRunItem -Kind $(if ($y.result -eq 'done') { 'groupChanged' } else { 'groupFailed' }) -Name "$($y.name)"
        }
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
          [string]$Template, [string[]]$Templates = @(), [string]$GroupType, [string]$Rule, [switch]$Back, [Parameter(Mandatory)][string]$Actor, [string]$Reason, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" },
          # a template deploy: a group that is there now although the deploy's own read did not find it stops everything - no group is made
          [switch]$StopOnExisting,
          # 2.1.146: the administrative units (Target | Pilot | Exclude) a person did not want made for the new groups
          [string[]]$NoUnits = @())
    $m = Get-EpsManagedGroups -ConnectionString $ConnectionString -Templates $Templates -Names $Names -GroupType $GroupType
    # 2.1.133 (review A LOW): each name as the catalog spells it, once - read and planned by that name (never a second group)
    if ($Action -ne 'au') { $Names = @(Resolve-EpsManagedGroupNames -Managed $m -Names $Names) }
    $read = switch ($Action) { 'forceupdate' { @($m.Groups.Values | Where-Object { @($_.templates) -contains $Template } | ForEach-Object name) } 'au' { @($m.Groups.Keys) } default { @($Names | Where-Object { $m.Groups.Contains($_) }) } }
    $live = @{}; foreach ($x in @(Read-EpsManagedGroupState -Names @($read) -AdminUnits $(if ($Action -eq 'au') { Get-EpsManagedUnits -Managed $m } else { $m.AdminUnits }) -ConnectionString $ConnectionString)) { $live["$($x.Name)"] = $x }
    if ($Action -eq 'au') {
        # 2.1.146: a new unit is the one with the stored id, never one that only has its name
        foreach ($u in @($m.WantedUnits | Where-Object { $_ -and $_.ObjectId })) {
            $live["au:$($u.Name)"] = try { $a1 = Invoke-EpsGraph -Path "directory/administrativeUnits/$($u.ObjectId)?`$select=id,displayName"; @{ Name = "au:$($u.Name)"; ObjectId = "$($a1.id)"; Found = $true } } catch { if (Test-EpsGraphNotFound -ErrorRecord $_) { @{ Name = "au:$($u.Name)"; Found = $false } } else { @{ Name = "au:$($u.Name)"; Found = $null; Error = 'the administrative unit could not be read' } } }
        }
    }
    # 2.1.150 BG-LIST-FILL-1: a break-glass group filled from the break-glass list takes no member by hand (the next run would put it back)
    if ($Action -eq 'members' -and (Get-Command Test-EpsBreakGlassListFill -ErrorAction SilentlyContinue)) {
        foreach ($n in @($Names)) { $gd = $m.Groups["$n"]; if ($gd -and "$($gd.assignment)" -eq 'Assigned' -and (Test-EpsBreakGlassListFill -DefinitionId "$(if ($gd.definitionId) { $gd.definitionId } else { $gd.role })" -GroupType "$($m.GroupType)")) { return @{ Result = 'refused'; Reason = "$n takes its members only from the break-glass list - change the list instead (Get Started > Break-glass accounts)"; Items = @() } } }
    }
    $bg = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT UserPrincipalName FROM eps.BreakGlassAccount' | ForEach-Object { "$($_.UserPrincipalName)" })
    $plan = Get-EpsGroupPlan -Managed $m -State $live -Action $Action -Names $Names -Add $Add -Remove $Remove -Template $Template -BreakGlassUpns $bg -Rule $Rule -Back:$Back -Units:(-not @($NoUnits | Where-Object { $_ }).Count)
    if ($StopOnExisting -and @($plan.items | Where-Object { $_.do -eq 'skip' }).Count) {
        $there = @(foreach ($pi in @($plan.items | Where-Object { $_.do -eq 'skip' })) { $gd = $m.Groups[$pi.name]; $lv = $live[$pi.name]
            $note = Get-EpsAdoptedGroupNote -Group @{ groupTypes = @(if ($lv.Dynamic) { 'DynamicMembership' }); membershipRule = "$($lv.RuleInTenant)" } -Body @{ groupTypes = @(if ($gd.assignment -eq 'Dynamic') { 'DynamicMembership' }); membershipRule = "$($gd.rule)" } -Members $lv.Members
            @{ name = $pi.name; do = 'skip'; detail = 'already in the tenant - not changed'; result = 'skipped'; adopted = $true; note = $note } })
        return @{ Result = 'refused'; Reason = 'a group of this request is in the tenant now'; Text = ''; Items = $there }
    }
    if (-not $plan.ok) {
        # GROUP-SAME-NAME-1: nothing to create - what was read now is stored, so the page stops offering it
        if ($Action -in 'create', 'au' -and $live.Count) { Save-EpsManagedGroupState -ConnectionString $ConnectionString -Rows @($live.Values) }
        return @{ Result = 'refused'; Reason = $plan.reason; Items = @($plan.items) }
    }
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
    # 2.1.146 (owner 2026-12-17: units before groups): each new-name group goes into its own unit - found by its stored id, else made first. A unit
    # that cannot be read or made never stops the groups
    if ($Action -eq 'create' -and @($m.WantedUnits).Count) {
        $kinds = @($plan.items | Where-Object { $_.do -eq 'create' -and $m.Groups["$($_.name)"].wanted } | ForEach-Object { "$($m.Groups["$($_.name)"].au)" } | Select-Object -Unique)
        $front = [System.Collections.Generic.List[object]]::new()
        foreach ($u in @($m.WantedUnits | Where-Object { $kinds -contains $_.Kind })) {
            $st = 'missing'
            if ($u.ObjectId) { $st = try { $a0 = Invoke-EpsGraph -Path "directory/administrativeUnits/$($u.ObjectId)?`$select=id,displayName"; if ("$($a0.id)" -ieq $u.ObjectId) { 'there' } else { 'unread' } } catch { if (Test-EpsGraphNotFound -ErrorRecord $_) { 'missing' } else { 'unread' } } }
            # the stored unit is gone from Entra: its id is let go (made again now, or "Check it" when another unit has the name)
            if ($st -eq 'missing' -and $u.ObjectId) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = "groups.unit.$($u.Kind)"; v = $u.ObjectId } -Query "UPDATE eps.UplinkState SET Value = N'', UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @n AND Value = @v") }
            if ($st -eq 'there') { $live["au:$($u.Name)"] = @{ Name = "au:$($u.Name)"; ObjectId = $u.ObjectId; Found = $true } }
            elseif ($st -eq 'missing' -and @($NoUnits) -notcontains $u.Kind -and -not @($plan.items | Where-Object { $_.name -ceq "au:$($u.Name)" }).Count) { $front.Add(@{ name = "au:$($u.Name)"; do = 'create'; detail = 'administrative unit'; unitKind = $u.Kind; body = [ordered]@{ displayName = $u.Name; description = $u.Description } }) }
        }
        if ($front.Count) { $plan.items = @(@($front) + @($plan.items)) }
    }
    & $Log 'Info' "Groups: $Action ($($plan.summary)), requested by $Actor"
    $journal = { param($itJ, [switch]$Found)
        $ent = if ("$($itJ.name)" -like 'au:*') { 'AdminUnit' } else { 'Group' }; $act = switch ($itJ.do) { 'create' { 'Create' } default { 'Update' } }
        $p = New-EpsJournalParameters -Actor $Actor -Entity $ent -Key ("$($itJ.name)" -replace '^au:', '') -Action $act -Before $(if ($itJ.before) { $itJ.before | ConvertTo-Json -Compress } else { $null }) -After ([ordered]@{ do = $(if ($Found) { 'read back' } else { $itJ.do }); detail = $(if ($Found) { $itJ.error } else { $itJ.detail }); after = $itJ.after; reason = $Reason } | ConvertTo-Json -Compress -Depth 5)
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query (Get-EpsJournalSql)) }
    $items = Invoke-EpsGroupChangeItems -Plan $plan -Managed $m -Live $live -Log $Log -ConnectionString $ConnectionString -Actor $Actor -StopOnExisting:$StopOnExisting -OnAccepted { param($ra) & $journal $ra }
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
    # a unit with the name that is not ours: stored, so the page says "Check it" (never made twice, never taken)
    $takenU = @($items | Where-Object { $_.unitTaken })
    if ($takenU.Count) { Save-EpsManagedGroupState -ConnectionString $ConnectionString -Rows @($takenU | ForEach-Object { if ($_.unitTaken -eq 'several') { @{ Name = $_.name; Found = $null; Error = "$($_.error)" } } else { @{ Name = $_.name; ObjectId = $_.unitTaken; Found = $true } } }) }
    # its own unit is gone and the name is taken: the old id is forgotten, so the page says "Check it" and not "Ready"
    foreach ($pi in @($plan.items | Where-Object { $_.unitKind })) { if (@($takenU | Where-Object { $_.name -eq $pi.name }).Count) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = "groups.unit.$($pi.unitKind)" } -Query "UPDATE eps.UplinkState SET Value = N'', UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @n") } }
    # 2.1.146: the unit Entra Policy Suite made, kept by its id (Get-EpsWantedUnits)
    foreach ($pi in @($plan.items | Where-Object { $_.unitKind })) {
        $ur = @($items | Where-Object { $_.name -eq $pi.name })[0]
        if (-not $ur -or ($ur.result -ne 'done' -and -not $ur.adopted) -or -not "$($live["$($pi.name)"].ObjectId)") { continue }
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = "groups.unit.$($pi.unitKind)"; v = "$($live["$($pi.name)"].ObjectId)" } -Query 'MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT @n AS Name) AS s ON t.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);')
    }
    # 2.1.146: a new EPS-filled pilot group starts at Pilot1 (or its policy's stage): without a stored stage nobody would be put in it
    foreach ($it in @($items | Where-Object { $_.do -eq 'create' -and $_.result -eq 'done' })) {
        $pdf = $m.Groups["$($it.name)"]
        if ($pdf.wanted -and $pdf.eps -and $pdf.kind -eq 'pilot' -and "$($pdf.definitionId)" -match '^(CA\d{3})_Pilot$') { [void](Set-EpsGroupPilotStage -ConnectionString $ConnectionString -TemplateId $Matches[1] -Stage "$($pdf.stage)" -Actor $Actor) }
    }
    # read back what was touched, store it, journal it
    # (a group that was there already, and one whose create was refused, too: the page then shows how it is now)
    $inUnit = 0; $unitLag = 0
    $seen = @($items | Where-Object { $_.result -eq 'done' -or $_.adopted -or $_.journaled -or ($_.do -eq 'create' -and $_.result -eq 'failed') })
    $touched = @($seen | Where-Object { "$($_.name)" -notlike 'au:*' } | ForEach-Object { $_.name } | Select-Object -Unique)
    if ($seen.Count) {
        $now = @(Read-EpsManagedGroupState -Names @($touched) -AdminUnits (Get-EpsManagedUnits -Managed $m) -ConnectionString $ConnectionString)
        # 2.1.146: the unit of each new group, read back (a group the unit does not list yet is said; the next read shows it)
        foreach ($it in @($items | Where-Object { $_.do -in 'create', 'place' -and $_.result -eq 'done' -and "$($_.name)" -notlike 'au:*' })) {
            $nr = @($now | Where-Object { "$($_.Name)" -ceq "$($it.name)" })[0]; $gd1 = $m.Groups["$($it.name)"]; $an = if ($gd1.wanted) { "$(@($m.WantedUnits | Where-Object { $_.Kind -eq $gd1.au })[0].Name)" } else { "$($m.AdminUnits[$gd1.au].name)" }
            if ($nr -and "$($nr.AdminUnit)" -ceq $an) { $inUnit++ } elseif ($it.do -eq 'place' -or "$($it.detail)" -match '; placed in ') { $unitLag++ }
        }
        Save-EpsManagedGroupState -ConnectionString $ConnectionString -Rows $now
    }
    # (a rule and a member are in the journal since Microsoft took them; one that reads back differently gets a second row with what was found)
    foreach ($it in @($items | Where-Object { $_.result -eq 'done' -and -not $_.journaled })) { & $journal $it }
    foreach ($it in @($items | Where-Object { $_.result -eq 'failed' -and $_.journaled })) { & $journal $it -Found }
    $failed = @($items | Where-Object { $_.result -eq 'failed' }); $ok = @($items | Where-Object { $_.result -eq 'done' })
    $res = if (-not $failed.Count) { 'ok' } elseif ($ok.Count) { 'partial' } else { 'failed' }
    $doneWords = { if ($Action -ne 'create') { $nl = @($ok | Where-Object { $_.notShown }).Count; return $(if ($nl -and $nl -eq $ok.Count) { "$nl accepted" } elseif ($nl) { "$($ok.Count - $nl) done, $nl accepted" } else { "$($ok.Count) done" }) }; $gn = @($ok | Where-Object { $_.do -eq 'create' -and "$($_.name)" -notlike 'au:*' }).Count; $un = @($ok | Where-Object { "$($_.name)" -like 'au:*' }).Count; "$(if ($un) { "$un administrative unit$(if ($un -ne 1) { 's' }) and " })$gn group$(if ($gn -ne 1) { 's' }) created" }
    @{ Result = $res; Reason = (@($failed | ForEach-Object { "$($_.name): $($_.error)" }) -join '; '); Items = @($items)
       Text = "$(& $doneWords)$(if ($inUnit) { ", $inUnit in $(if ($inUnit -eq 1) { 'its' } else { 'their' }) administrative unit" })$(if ($unitLag) { ", $unitLag placed but not listed in the unit yet (press Read the groups in a few minutes)" })$(if (@($ok | Where-Object { $_.notShown }).Count) { ". Microsoft has not shown yet: $(@($ok | Where-Object { $_.notShown } | ForEach-Object { "$($_.name)$(if ($_.do -in 'add', 'remove') { " ($($_.detail))" })" }) -join ', '). $($script:EpsNextCheckText.TrimEnd('.'))" })$(if ($failed.Count) { ", $($failed.Count) failed: $(@($failed | ForEach-Object { "$($_.name) ($($_.error))" }) -join '; ')" })$(if (@($items | Where-Object { $_.do -eq 'skip' }).Count) { ", $(@($items | Where-Object { $_.do -eq 'skip' }).Count) already as they should be" })$(foreach ($ai in @($items | Where-Object { $_.note })) { "; $($ai.name) was there already: $($ai.note)" })$(if (@($items | Where-Object { $_.do -eq 'leftout' }).Count) { ", $(@($items | Where-Object { $_.do -eq 'leftout' }).Count) left out (not in Entra Policy Suite's group list: $(@($items | Where-Object { $_.do -eq 'leftout' } | ForEach-Object name) -join ', '))" })." }
}

function Set-EpsPilotGroupForStage {
    <#
      P3 (V1-PARITY, CAnnn.ps1 Pilot1 / Pilot2 / Pilot3 / Prod with Dynamic_Using_Tags): before a stage move changes the
      policy, the policy's dynamic pilot group takes the stage's rule (Pilot1 _pilot1; Pilot2 + _pilot2; Pilot3 + _pilot3;
      Prod: the rule paused). Called ONLY by Invoke-EpsCaStageMove. Returns @{ Result = ok | unchanged | n/a | refused |
      failed; Reason; Before; After }.
      2.1.146 (v1 and v2 side by side): -PilotName = the dynamic pilot group THIS policy uses (else found by the template, as before);
      -StoreOnly = its pilot group is EPS-filled: only the stage is stored; -NoStore = the stored stage belongs to another policy
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$TemplateId, [Parameter(Mandatory)][string]$To, [Parameter(Mandatory)][string]$Actor, [string]$Reason, [scriptblock]$Log = { param($l, $m) },
          # -Always (2.1.159): written also when the rule read now is the wanted one - the put-back of a change Microsoft may show late
          [string]$PilotName, [switch]$StoreOnly, [switch]$NoStore, [switch]$Always,
          # -OnlyOver @{ membershipRule; membershipRuleProcessingState }: written only while the group has one of these rules - a rule somebody else set meanwhile stays
          [object[]]$OnlyOver = @())
    if ($To -notin 'Pilot1', 'Pilot2', 'Pilot3', 'Prod') { return @{ Result = 'n/a'; Reason = 'no pilot group change for this move' } }
    $gt = Get-EpsGroupType -ConnectionString $ConnectionString
    $method = Get-EpsGroupMethodFor -Method "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CA.GroupTargetingMethod' -Default '')" -GroupType $gt
    if ($PilotName -or $StoreOnly) { $method = 'Dynamic_Using_Tags' }
    if ($method -ne 'Dynamic_Using_Tags') { return @{ Result = 'n/a'; Reason = 'assigned pilot groups: the policy names the stage''s group' } }
    # 2.1.135 D9: the stage is STORED with the move (an EPS-filled pilot group reads it - never a name or an Entra dynamic group's rule)
    $stored = if ($NoStore) { $false } else { Set-EpsGroupPilotStage -ConnectionString $ConnectionString -TemplateId $TemplateId -Stage $To -Actor $Actor }
    if ($StoreOnly) { if ($stored) { return @{ Result = 'ok'; Reason = "the stage $To is stored for the EPS-filled pilot group"; Before = $null; After = @{ stage = $To } } }; return @{ Result = 'failed'; Reason = "the stage $To could not be stored for the EPS-filled pilot group" } }
    $pd = (Get-EpsGroupDefaults).templates[$TemplateId].pilotDynamic
    if (-not $pd) { return @{ Result = 'n/a'; Reason = "there is no dynamic pilot group for $TemplateId" } }
    # D9: the policy's Entra dynamic pilot group by its definition (a new one has the EPS_ name), else v1's name
    $pname = if ($PilotName) { $PilotName } else { "$(@((Get-EpsManagedGroups -ConnectionString $ConnectionString -Templates @($TemplateId)).Groups.Values | Where-Object { $_.kind -eq 'pilot' -and $_.assignment -eq 'Dynamic' -and @($_.templates) -contains $TemplateId } | ForEach-Object { $_.name })[0])" }
    if (-not $pname) { $pname = "$($pd.name)" }
    # GROUPS-ACTIONS: a rule the operator set for this pilot group is its Pilot1 base, widened for the stage (as v1 widens
    # its own); without a "_pilot1" clause it is kept as it is, and Prod still pauses it when v1 pauses
    $ov = (Get-EpsGroupRuleOverrides -ConnectionString $ConnectionString)[$pname]
    $want = if ($ov) { Get-EpsCustomPilotRule -Rule $ov.rule -Stage $To -ProdProcessing "$($pd.prod)" } else { Get-EpsPilotStageRule -Pilot $pd -Stage $To }
    $live = @(Read-EpsManagedGroupState -Names @($pname) -ConnectionString $ConnectionString)[0]
    $mw = Get-EpsSameNameWhy $live; if ($mw) { return @{ Result = 'refused'; Reason = "the pilot group ${pname}: $mw" } }
    if ($null -eq $live.Found) { return @{ Result = 'failed'; Reason = "the pilot group $pname could not be read: $($live.Error)" } }
    # under EPS-assigned the policy's pilot group is EPS-filled: no Entra dynamic pilot group is needed - the stored stage is the change
    if (-not $live.Found -and $gt -eq 'EpsAssigned' -and $stored) { return @{ Result = 'ok'; Reason = "the stage $To is stored for the EPS-filled pilot group"; Before = $null; After = @{ stage = $To } } }
    if (-not $live.Found) { return @{ Result = 'refused'; Reason = "the pilot group $pname is not in the tenant - create it on Conditional Access > Groups first" } }
    $before = [ordered]@{ membershipRule = "$($live.RuleInTenant)"; membershipRuleProcessingState = "$($live.Processing)" }
    if (@($OnlyOver | Where-Object { $_ }).Count -and -not @($OnlyOver | Where-Object { $_ -and (ConvertTo-EpsGroupRuleText "$($_.membershipRule)") -eq (ConvertTo-EpsGroupRuleText "$($live.RuleInTenant)") -and "$($_.membershipRuleProcessingState)" -eq "$($live.Processing)" }).Count) { return @{ Result = 'leftalone'; Reason = "somebody else changed the rule meanwhile: $($live.RuleInTenant) ($($live.Processing))"; Before = $before; After = $before } }
    if (-not $Always -and (ConvertTo-EpsGroupRuleText $live.RuleInTenant) -eq (ConvertTo-EpsGroupRuleText $want.Rule) -and "$($live.Processing)" -eq $want.Processing) { return @{ Result = 'unchanged'; Before = $before; After = $before } }
    & $Log 'Info' "  the pilot group $pname for $To`: $($want.Rule) ($($want.Processing))"
    try {
        [void](Invoke-EpsGraph -Method PATCH -Path "groups/$($live.ObjectId)" -Body ([ordered]@{ membershipRule = $want.Rule; membershipRuleProcessingState = $want.Processing }))
        # SHOWN-LATER-1: the rule was accepted; an old one in the read after it = not shown yet, and the stage goes on
        $ws = Wait-EpsWriteShows -Read { Invoke-EpsGraph -Path "groups/$($live.ObjectId)`?`$select=id,membershipRule,membershipRuleProcessingState" } -Shown { param($x) (ConvertTo-EpsGroupRuleText "$($x.membershipRule)") -eq (ConvertTo-EpsGroupRuleText $want.Rule) -and "$($x.membershipRuleProcessingState)" -eq $want.Processing } -StillOld { param($x) (ConvertTo-EpsGroupRuleText "$($x.membershipRule)") -in (ConvertTo-EpsGroupRuleText "$($live.RuleInTenant)"), (ConvertTo-EpsGroupRuleText $want.Rule) -and "$($x.membershipRuleProcessingState)" -in "$($live.Processing)", $want.Processing }
        if (-not $ws.Shown) { & $Log 'Warning' "  the pilot group $pname`: $(if ($ws.Differs) { "Microsoft shows another rule: $($ws.Value.membershipRule)" } else { $script:EpsNotShownText })" }
        $g = if ($ws.Shown -or $ws.Differs) { $ws.Value } else { [pscustomobject]@{ membershipRule = $want.Rule; membershipRuleProcessingState = $want.Processing } }
    } catch { return @{ Result = 'failed'; Reason = "the tenant refused the pilot group's rule: $((("$($_.Exception.Message)") -split '->')[-1].Trim())$(if ("$_" -match '(?i)403|Authorization|privilege') { ' (the engine needs Group.ReadWrite.All - run the install again to grant it)' })" } }
    $after = [ordered]@{ membershipRule = "$($g.membershipRule)"; membershipRuleProcessingState = "$($g.membershipRuleProcessingState)" }

    $p = New-EpsJournalParameters -Actor $Actor -Entity 'Group' -Key $pname -Action 'Update' -Before ($before | ConvertTo-Json -Compress) -After ([ordered]@{ do = "stage $To"; after = $after; shown = [bool]($ws.Shown -or $ws.Differs); reason = $Reason } | ConvertTo-Json -Compress -Depth 4)
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query (Get-EpsJournalSql))
    # not shown yet = the stored state stays as it was read last; the next read of the groups brings the new rule
    if (-not $ws.Shown -and -not $ws.Differs) { return @{ Result = 'ok'; Before = $before; After = $after; NotShown = $true } }
    Save-EpsManagedGroupState -ConnectionString $ConnectionString -Rows @(@{ Name = $pname; ObjectId = $live.ObjectId; Found = $true; Dynamic = $true; RuleInTenant = $after.membershipRule; Processing = $after.membershipRuleProcessingState; Members = $live.Members; AdminUnit = $live.AdminUnit })
    if ($ws.Differs) { return @{ Result = 'failed'; Reason = "Microsoft shows another rule for $pname than the one that was set: $($after.membershipRule) ($($after.membershipRuleProcessingState)). Check the group in Microsoft Entra, then do this again"; Before = $before; After = $after } }
    @{ Result = 'ok'; Before = $before; After = $after }
}

function Set-EpsGroupPilotStage {
    # ENGINE (the stage move, Set-EpsPilotGroupForStage). 2.1.135 D9: the policy's pilot stage STORED for its EPS-filled pilot group
    # (eps.UplinkState 'groups.pilotstage.<CAnnn>' = Pilot1 | Pilot2 | Pilot3 | Prod), journaled. -> $true when stored
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$TemplateId, [Parameter(Mandatory)][string]$Stage, [string]$Actor)
    if ("$TemplateId" -notmatch '^CA\d{3}$' -or $Stage -notin 'Pilot1', 'Pilot2', 'Pilot3', 'Prod') { return $false }
    $n = "groups.pilotstage.$TemplateId"
    try {
        $before = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $n } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n'
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $n; v = $Stage } -Query 'MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT @n AS Name) AS s ON t.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);')
        if ("$before" -ne $Stage) {
            $p = New-EpsJournalParameters -Actor $(if ($Actor) { $Actor } else { 'engine' }) -Entity 'PilotStage' -Key $TemplateId -Action 'Update' -Before $(if ($before -and $before -isnot [DBNull]) { ([ordered]@{ stage = "$before" } | ConvertTo-Json -Compress) } else { $null }) -After ([ordered]@{ stage = $Stage } | ConvertTo-Json -Compress)
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query (Get-EpsJournalSql))
        }
        $true
    } catch { $false }
}

function New-EpsTargetingGroupObject {
    # 2.1.99 TGT-GROUP-CREATE-1: the ONE Graph write that creates a targeting group (Invoke-EpsTgtGroupCreate, engine only,
    # from an operator's signed request after its preview). THE PIN: every Graph write to a group lives in this file. A
    # creating POST with no answer (503 / 504 / nothing) is NEVER sent again in the same run (Resolve-EpsCreateFailure).
    # GROUP-SAME-NAME-1: the last guard first (Get-EpsCreateVerdicts): a group with the name = that one is the answer (epsExisting;
    # the caller checks it), several or not readable = an error, nothing sent. -NoAdopt: one that is there is an error too (a restore).
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Body, [string]$ConnectionString, [switch]$NoAdopt)
    $n = "$($Body.displayName)"
    $vd = (Get-EpsCreateVerdicts -Names @($n) -ConnectionString $ConnectionString)[0]
    if ($vd.Do -eq 'refused') { throw "$($vd.Reason)" }
    if ($vd.Do -eq 'exists') {
        if ($NoAdopt) { throw "a group named $n is in the tenant now - nothing was created" }
        return [pscustomobject]@{ id = "$($vd.Id)"; displayName = $n; epsExisting = $true }
    }
    $made = $null
    try { $made = Invoke-EpsGraph -Method POST -Path 'groups' -Body $Body }   # no -Lookup: a 503 / 504 is never sent again
    catch { $made = Resolve-EpsCreateFailure -ErrorRecord $_ -ConnectionString $ConnectionString -Name $n -Find { Get-EpsGroupByName -DisplayName "$($Body.displayName)" -MailNickname "$($Body.mailNickname)" } }
    Set-EpsCreateMark -ConnectionString $ConnectionString -Name $n -Id "$($made.id)"
    $made
}

# ---- 2.1.116 GROUP-CREATE-BATCH-1 (owner 2026-12-09, internal's 199 twin groups took 37 min one by one: "you need to chg ...
# so this will not happen again"): group creates and their read-backs through Microsoft Graph $batch, 20 per call --------------
$script:EpsGroupBatchSize = 20                 # Graph's $batch limit
$script:EpsGroupBatchWave = 4                  # $batch calls sent at once
$script:EpsGroupBatchTries = 5                 # a throttled request is asked again at most this often
# 2.1.135 D10 (DESIGN §15.3, owner 2026-12-14 "creating a few groups in delta mode should take max 1 min"): a fresh group not
# visible yet (404) is read again after SHORT polls - the same total cap as the old fixed waits 2, 5, 10, 20, 30 (67 s), but a
# group that shows after ~1 s is read after ~1.5 s, not after 2 + 5 + 10 s (a customer install 2026-12-14: 17 s of fixed sleeps per save)
$script:EpsGroupReadBackSelect = 'id,displayName,description,mailNickname,groupTypes,membershipRule,membershipRuleProcessingState,isAssignableToRole'


function Test-EpsGroupCreateReply {
    # PURE. 2.1.135 D10 "check the create reply first": the create's own answer already names the group and its rule - a reply
    # that shows a wrong name or rule fails at once (no read-back polls for a group that is wrong anyway). The read back BY ID
    # still follows for a reply that passes: the group must be visible before it is placed in its unit or used in a policy.
    # -> $null (the reply passes, or carries no such field) or the reason
    param($Reply, $Body)   # $Body: a dictionary or an object (a plan's body)
    if (-not $Reply -or -not $Body) { return $null }
    $rn = "$($Reply.displayName)"
    if ($rn -and "$($Body.displayName)" -and $rn -cne "$($Body.displayName)") { return "the create answered with the name $rn" }
    $rr = "$($Reply.membershipRule)"
    if ($rr -and $Body.membershipRule -and (ConvertTo-EpsGroupRuleText $rr) -ne (ConvertTo-EpsGroupRuleText "$($Body.membershipRule)")) { return "the create answered with the rule $rr" }
    $null
}

function Send-EpsGroupBatchBodies {
    # the $batch bodies -> one outcome each @{ Status; RetryAfter; Body (the parsed answer); Error }, in order: the shared seam
    # $script:EpsTgtBatchSend (the offline suites' fake Graph), else Send-EpsGraphBatches (the engine: the calls at once, REST),
    # else Invoke-EpsGraph one call at a time
    # (the product's own HTTP only: with an overridden $script:EpsHttp each request of a body goes through it on its own and the
    # answers are put together as $batch's - the same answer either way, as Invoke-EpsOnboardingGraphBatch)
    param([string[]]$Bodies = @())
    if ($script:EpsTgtBatchSend) { return @(& $script:EpsTgtBatchSend $Bodies) }
    $stock = $script:EpsHttpStock -and [object]::ReferenceEquals($script:EpsHttp, $script:EpsHttpStock)
    if ($stock -and (Get-Command Send-EpsGraphBatches -ErrorAction SilentlyContinue)) { $sent = Send-EpsGraphBatches -Bodies $Bodies; return @($sent) }   # its answer is ONE array: @(call) nested it, and more than 20 groups at once failed (seen live 2026-12-17)
    @(foreach ($b in $Bodies) {
        $j = $b | ConvertFrom-Json -Depth 20
        $resp = @(foreach ($q in @($j.requests)) {
            $h = @{ Authorization = "Bearer $(Get-EpsToken -Resource 'https://graph.microsoft.com')" }
            $bj = if ($null -ne $q.body) { ConvertTo-Json -InputObject $q.body -Depth 10 -Compress } else { $null }
            $r = try { & $script:EpsHttp "$($q.method)" "$(Get-EpsGraphUri -Path "$($q.url)")" $h $bj } catch { @{ Status = 0; Body = "$($_.Exception.Message)" } }
            $pb = try { if ($r.Body) { $r.Body | ConvertFrom-Json -Depth 20 } } catch { $null }
            if ([int]$r.Status -ge 400 -and -not $pb.error) { $pb = [pscustomobject]@{ error = [pscustomobject]@{ message = "$($r.Body)" } } }
            [pscustomobject]@{ id = "$($q.id)"; status = [int]$r.Status; headers = [pscustomobject]@{ 'Retry-After' = "$(if ($r.Headers) { @($r.Headers['Retry-After'])[0] })" }; body = $pb }
        })
        @{ Status = 200; Body = [pscustomobject]@{ responses = $resp } }
    })
}

function Invoke-EpsGroupBatchRequests {
    <# GROUP-CREATE-BATCH-1. Requests @{ Method; Url (under the Graph base, e.g. /groups); Body } -> one @{ Status; Body; Error } per request,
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
    $N = @($Names); $rq = @(foreach ($oneName in $N) { @{ Method = 'GET'; Url = "/groups?`$filter=$([uri]::EscapeDataString((Get-EpsGraphNameFilter -Name "$oneName")))&`$select=id,displayName,mailNickname" } })
    $an = Invoke-EpsGroupBatchRequests -Requests $rq
    , @(for ($i = 0; $i -lt $N.Count; $i++) {
        $a = $an[$i]; $mn = if ($i -lt @($MailNicknames).Count) { "$(@($MailNicknames)[$i])" } else { '' }
        if (-not $a -or [int]$a.Status -ne 200) { @{ Name = "$($N[$i])"; Hits = @(); Error = "$(if ($a) { ConvertTo-EpsPlainReadError -Text "$($a.Error)" -What "$($N[$i])" } else { 'no answer' })" }; continue }
        @{ Name = "$($N[$i])"; Hits = @(@($a.Body.value) | Where-Object { $_ -and "$($_.displayName)" -ceq "$($N[$i])" -and (-not $mn -or "$($_.mailNickname)" -ieq $mn) }); Error = $null }
    })
}

function New-EpsGroupObjectBatch {
    <# GROUP-CREATE-BATCH-1: THE PIN's batched group create (engine only: the engine's twins, the twin build step, the CA groups'
       create). -Bodies: the group bodies (displayName, mailNickname, ...). GROUP-SAME-NAME-1: every name is looked up first, always
       (Get-EpsCreateVerdicts, batched): a group already there is NOT created again (Existing; read back by id, the caller checks
       it), several with the name or a failed read = that group's Error. Then the creates, POST /groups 20 per $batch: a 429 is asked
       again after its Retry-After; a 503 / 504 / no answer may have created the group, so it is NEVER sent again in this run: looked
       up by name once and taken when it is there, else "not confirmed" with its claim kept (a search can miss a group just made).
       80 groups at a time, the claims of the ones still waiting renewed before each part. -StopOnExisting: one name that may not be
       created (there already, several, not readable) = none is created. Any other refusal is that group's Error and the others go
       on. Then the read back BY ID of every group made (batched; a fresh group not visible yet (404) is read again after
       bounded waits). -> one @{ Name; Id; Group (read back); Existing; Error } per body, in order. #>
    param([object[]]$Bodies = @(), [string]$ConnectionString, [switch]$StopOnExisting, [scriptblock]$OnMade)   # -OnMade (2.1.148): { param($rows) } - the groups just made, so the pages show them while the rest is made
    $B = @($Bodies); $out = @(foreach ($oneBody in $B) { @{ Name = "$($oneBody.displayName)"; Id = $null; Group = $null; Existing = $false; Error = $null } })
    if (-not $B.Count) { return , $out }
    $find = { param([int[]]$Idx) Find-EpsGroupsByName -Names @($Idx | ForEach-Object { "$($B[$_].displayName)" }) -MailNicknames @($Idx | ForEach-Object { "$($B[$_].mailNickname)" }) }
    $vds = Get-EpsCreateVerdicts -Names @($B | ForEach-Object { "$($_.displayName)" }) -ConnectionString $ConnectionString
    $todo = [int[]]@(for ($k = 0; $k -lt $B.Count; $k++) {
        if ($vds[$k].Do -eq 'refused') { $out[$k].Error = "$($vds[$k].Reason)"; continue }
        if ($vds[$k].Do -eq 'exists') { $out[$k].Existing = $true; $out[$k].Id = "$($vds[$k].Id)"; continue }
        $k })
    if ($StopOnExisting -and $todo.Count -lt $B.Count) {
        $why = "not created, because $(@($out | Where-Object { $_.Existing -or $_.Error } | ForEach-Object { $_.Name }) -join ', ') of the same request may not be created now"
        foreach ($k in $todo) { $out[$k].Error = $why; Set-EpsCreateMark -ConnectionString $ConnectionString -Name $out[$k].Name }
        $todo = [int[]]@()
    }
    $rest = [int[]]@($todo); $slice = [math]::Max(1, [int]$script:EpsGroupBatchSize) * [math]::Max(1, [int]$script:EpsGroupBatchWave)
    $toMake = $rest.Count
    while ($rest.Count) {
        Write-EpsRequestProgress -Step 'Creating groups' -Done ($toMake - $rest.Count) -Total $toMake
        $todo = [int[]]@($rest | Select-Object -First $slice)
        if ($rest.Count -lt $B.Count -or $rest.Count -gt $slice) { Update-EpsCreateClaims -ConnectionString $ConnectionString -Names @($rest | ForEach-Object { $out[$_].Name }) }
        $rest = [int[]]@($rest | Select-Object -Skip $slice)
        $an = Invoke-EpsGroupBatchRequests -Requests @(foreach ($k in $todo) { @{ Method = 'POST'; Url = '/groups'; Body = $B[$k] } }) -RetryOn @(429)
        $unknown = [System.Collections.Generic.List[int]]::new()
        for ($i = 0; $i -lt $todo.Count; $i++) {
            $k = $todo[$i]; $a = $an[$i]
            if ($a -and [int]$a.Status -in 200, 201 -and "$($a.Body.id)") {
                $out[$k].Id = "$($a.Body.id)"
                # 2.1.135 D10: the create's answer is checked first - a wrong name / rule is said now, never polled for
                $cw = Test-EpsGroupCreateReply -Reply $a.Body -Body $B[$k]; if ($cw) { $out[$k].Error = "read back: $cw" }
                continue
            }
            if (-not $a -or [int]$a.Status -in 0, 408 -or [int]$a.Status -ge 500) { $unknown.Add($k); continue }
            $out[$k].Error = "$(if ([int]$a.Status -eq 429) { 'Microsoft Entra is throttling (429) - not created, the next run tries again' } else { $a.Error })"
        }
        $open = @{}   # no answer, not found: not confirmed, the claim is kept
        if ($unknown.Count) {
            if ($script:EpsTgtSleep) { & $script:EpsTgtSleep 2 } else { Start-Sleep -Seconds 2 }
            $u = $unknown.ToArray(); $f = & $find $u
            for ($i = 0; $i -lt $u.Count; $i++) {
                $k = $u[$i]; $hits = @($f[$i].Hits)
                if ($hits.Count -eq 1) { Write-Warning "Graph POST /groups for $($out[$k].Name) had no answer, but the group is there - taken, not sent again"; $out[$k].Id = "$($hits[0].id)"; continue }
                $out[$k].Error = Get-EpsNotConfirmedText -Name $out[$k].Name; $open[$k] = $true
            }
        }
        foreach ($k in $todo) { if (-not $open[$k]) { Set-EpsCreateMark -ConnectionString $ConnectionString -Name $out[$k].Name -Id "$($out[$k].Id)" } }
        if ($OnMade) { try { & $OnMade @(foreach ($k in $todo) { if ($out[$k].Id -and -not $out[$k].Error) { $dy = @($B[$k].groupTypes) -contains 'DynamicMembership'; @{ Name = $out[$k].Name; ObjectId = "$($out[$k].Id)"; Found = $true; Dynamic = $dy; RuleInTenant = "$($B[$k].membershipRule)"; Processing = "$($B[$k].membershipRuleProcessingState)"; Members = $(if (-not $dy) { 0 }) } } }) } catch { } }
        Write-EpsRequestProgress -Step 'Creating groups' -Done ($toMake - $rest.Count) -Total $toMake
    }
    # the read back BY ID (never a name search right after a create: eventually consistent)
    $rb = [int[]]@(for ($k = 0; $k -lt $B.Count; $k++) { if ($out[$k].Id -and -not $out[$k].Error) { if ("$($out[$k].Id)" -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { $out[$k].Error = "read back: the create gave no group id ('$($out[$k].Id)')"; continue }; $k } })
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
        if ($rb.Count) { $s = @($script:EpsGroupReadBackWaits)[$wi]; $wi++; Invoke-EpsReadBackPause -Seconds $s }   # 2.1.135 D10: short polls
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
    if ($Delete) { [void](Invoke-EpsGraph -Method DELETE -Path "groups/$Id"); return }
    if (-not $Patch -or -not $Patch.Count) { throw 'nothing to change' }
    $bad = @($Patch.Keys | Where-Object { "$_" -notin 'displayName', 'membershipRuleProcessingState' })
    if ($bad.Count) { throw "only the name or the rule processing of a targeting group is changed here (not $($bad -join ', '))" }
    [void](Invoke-EpsGraph -Method PATCH -Path "groups/$Id" -Body $Patch)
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
    $bind = { param($list) [ordered]@{ 'members@odata.bind' = @($list | ForEach-Object { (Get-EpsGraphUri -Path "directoryObjects/$_") }) } }
    for ($i = 0; $i -lt $ids.Count; $i += 20) {
        $part = @($ids[$i..([math]::Min($ids.Count, $i + 20) - 1)])
        try { [void](Invoke-EpsGraph -Method PATCH -Path "groups/$Id" -Body (& $bind $part)); $added += $part.Count }
        catch {
            foreach ($m in $part) {
                try { [void](Invoke-EpsGraph -Method PATCH -Path "groups/$Id" -Body (& $bind @($m))); $added++ }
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
        try { [void](Invoke-EpsGraph -Method POST -Path "groups/$Id/owners/`$ref" -Body ([ordered]@{ '@odata.id' = (Get-EpsGraphUri -Path "directoryObjects/$o") })); $added++ }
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

function Wait-EpsGroupsShow {
    # ENGINE (reads only). Many groups written one after the other, read back TOGETHER (by id; more than three in one $batch), again in short steps until
    # each shows what was written: 25 groups wait once, not 25 times. -Items @{ Id; Want = @{ property = value } } -> @{ <id> = $true | $false }
    param([object[]]$Items = @(), [double[]]$Waits = @($script:EpsGroupReadBackWaits))
    $out = @{}; $open = @($Items | Where-Object { $_ -and $_.Id }); foreach ($x in $open) { $out["$($x.Id)"] = $false }
    $try = 0
    while ($open.Count) {
        $got = @{}
        if ($open.Count -gt 3) {
            $an = @(try { Invoke-EpsGroupBatchRequests -Requests @(foreach ($x in $open) { @{ Method = 'GET'; Url = "/groups/$($x.Id)?`$select=$script:EpsGroupReadBackSelect" } }) } catch { @() })
            if ($an.Count -eq 1 -and $an[0] -is [array]) { $an = $an[0] }
            for ($i = 0; $i -lt $open.Count; $i++) { $a = if ($i -lt $an.Count) { $an[$i] }; if ($a -and [int]$a.Status -eq 200) { $got["$($open[$i].Id)"] = $a.Body } }
        } else { foreach ($x in $open) { try { $got["$($x.Id)"] = Get-EpsGroupReadBackById -Id "$($x.Id)" -Waits @() } catch { } } }
        $open = @(foreach ($x in $open) { $g = $got["$($x.Id)"]; $ok = [bool]$g; if ($g) { foreach ($k in $x.Want.Keys) { if ("$($g.$k)" -cne "$($x.Want[$k])") { $ok = $false } } }; if ($ok) { $out["$($x.Id)"] = $true } else { $x } })
        if (-not $open.Count -or $try -ge @($Waits).Count) { break }
        Invoke-EpsReadBackPause -Seconds @($Waits)[$try]; $try++
    }
    $out
}

function Get-EpsGroupReadBackById {
    # 2.1.99 (engine review 2): the read back of a group just created - BY ITS ID (the POST's answer, or the -Lookup's group),
    # never by a display-name search (eventually consistent: right after a create it may find 0). A fresh group not visible
    # yet (404 / ResourceNotFound) is read again after bounded waits (the Invoke-EpsWithRetry pattern of EPS-DbInit.ps1).
    # 2.1.135 D10: -Waits default = the short polls ($script:EpsGroupReadBackWaits, the same 67 s cap as the old 2, 5, 10, 20, 30)
    param([Parameter(Mandatory)][AllowEmptyString()][AllowNull()][string]$Id, [double[]]$Waits = @($script:EpsGroupReadBackWaits), [string]$Collection = 'groups')   # an empty id reaches the check below (said plainly); -Collection: an administrative unit, the same way
    if ("$Id" -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { throw "read back: the create gave no group id ('$Id')" }
    $path = "groups/$Id`?`$select=id,displayName,description,mailNickname,groupTypes,membershipRule,membershipRuleProcessingState,isAssignableToRole"
    if ($Collection -ne 'groups') { $path = "$Collection/$Id`?`$select=id,displayName" }
    $i = 0
    while ($true) {
        try { return (Invoke-EpsGraph -Path $path) }
        catch {
            if ($i -ge $Waits.Count -or "$_" -notmatch '(?i)404|ResourceNotFound|does not exist|not found') { throw }
            Invoke-EpsReadBackPause -Seconds $Waits[$i]; $i++   # 2.1.135 D10: short polls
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
    $r = if ($Rule) { Invoke-EpsGraph -Method POST -Path 'groups/evaluateDynamicMembership' -Body ([ordered]@{ memberId = $MemberId; membershipRule = $Rule }) }
         elseif ($GroupId) { Invoke-EpsGraph -Method POST -Path "groups/$GroupId/evaluateDynamicMembership" -Body ([ordered]@{ memberId = $MemberId }) -MaxRetry 0 }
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
        $u = if ($TestUser) { Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString($TestUser))?`$select=id,userPrincipalName" }
             else { @((Invoke-EpsGraph -Path 'users?$top=1&$select=id,userPrincipalName').value)[0] }
    } catch { return @{ Valid = $null; Text = $(if ($TestUser) { "$TestUser is not a user in the tenant - give another test user" } else { "no user could be read to check the rule with: $((("$($_.Exception.Message)") -split '->')[-1].Trim())" }) } }
    if (-not $u) { return @{ Valid = $null; Text = 'no user in the tenant to check the rule with' } }
    try {
        $r = Invoke-EpsGraph -Method POST -Path 'groups/evaluateDynamicMembership' -Body ([ordered]@{ memberId = "$($u.id)"; membershipRule = $rule })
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
        return "a break-glass account could not be found in Entra - removals from exclusion groups and the break-glass group are refused until it is fixed: open Get Started > Break-glass accounts and fix the account shown as not in the tenant"
    }
    foreach ($u in $Remove) {
        $id = $null
        try { $id = "$((Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString("$u".Trim()))?`$select=id").id)" }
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
        return "a break-glass account could not be found in Entra - the rule of the break-glass group and of exclusion groups is not changed: open Get Started > Break-glass accounts and fix the account shown as not in the tenant"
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

# ---- 2.1.135 CA-EXCEPTION-1 (owner 2026-12-14, decision cfce25ca A: "both in 2.1.135"; DESIGN §15.7 b): "Exclude a user from all
# policies until a date" - the user is ADDED to the per-policy exclude groups the policies already exclude (no policy body changes),
# and TAKEN OUT again at the end date. The writes: ONE member add / remove at a time (Set-EpsCaExceptionMember), each read back.
# Callers: the add and the end-now routes (a SuperAdmin's signed request, applied by the engine) and the end date, which the
# engine reaches by itself (Invoke-EpsCaExceptionExpiry, from the engine's runs - job-entry.ps1): the owner's "it ends by itself".
# The end only ever takes out what the exception put in (AddedByEps = 1), never a break-glass account (Test-EpsGroupBreakGlassRemoval).
function Set-EpsCaExceptionMember {
    # ONE user added to / taken out of ONE exclude group (the only Graph writes of an exception)
    param([Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][string]$UserId, [switch]$Remove)
    if ($Remove) { [void](Invoke-EpsGraph -Method DELETE -Path "groups/$GroupId/members/$UserId/`$ref") }
    else { [void](Invoke-EpsGraph -Method POST -Path "groups/$GroupId/members/`$ref" -Body @{ '@odata.id' = (Get-EpsGraphUri -Path "directoryObjects/$UserId") }) }
}

function Get-EpsCaExceptionUserGroups {
    # the groups ONE user is in, read live: -Transitive = also through a nested group (the break-glass check), else direct only.
    # (a user in no group gives no output: every caller wraps the call in , @(...) so that is an empty list, never $null = 'not read')
    param([Parameter(Mandatory)][string]$UserId, [switch]$Transitive)
    $rel = if ($Transitive) { 'transitiveMemberOf' } else { 'memberOf' }
    @(Invoke-EpsGraph -Path "users/$UserId/$rel/microsoft.graph.group?`$select=id" -All | ForEach-Object { "$($_.id)".ToLowerInvariant() })
}

function Invoke-EpsCaExceptionAdd {
    <# The ENGINE (POST /api/caexceptions, a SuperAdmin's signed request). ONE exception:
         1. the plan made again from the last read (Get-EpsCaExceptionPlan, the break-glass context read LIVE); -Expected = the plan
            hash the person saw - another set of groups (the policies changed since) is refused
         2. the user read LIVE: a user (never a group), not a break-glass account by id, not in a break-glass group (also nested)
         3. each exclude group read LIVE: assigned (never dynamic), the name the plan has
         4. the exception and its groups recorded FIRST (AddedByEps = 1 for each group the user is not in yet) - so its end can
            always find what to take out; then ONE member add per group; read back (the user's groups)
         5. a group that could not be set: every add made here is taken out again and the exception ends - all or nothing
       Journaled per group (CaException); audited by the route.
       -> @{ Result = ok | refused | failed; Reason; ExceptionId; Groups; Text } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$User, [string]$Until, [string]$Reason, [string]$Expected, [Parameter(Mandatory)][string]$Actor, [scriptblock]$Log = { param($l, $m) })
    $rs = "$Reason".Trim(); if (-not $rs) { $rs = 'no reason given' }   # 2.1.148: a reason is never required (as everywhere since 2.1.111)
    if ($rs.Length -gt 400) { $rs = $rs.Substring(0, 400) }
    $x = Get-EpsCaExceptionInputs -ConnectionString $ConnectionString -Engine
    $u0 = Test-EpsCaExceptionUser -User $User
    if (-not $u0.Ok) { return @{ Result = 'refused'; Reason = $u0.Reason } }
    $u = try { Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString($u0.Value))?`$select=id,userPrincipalName" } catch { $null }
    if (-not $u -or "$($u.id)" -notmatch '^[0-9a-fA-F-]{36}$') { return @{ Result = 'refused'; Reason = "$($u0.Value) is not a user in the tenant (an exception is for one user - never a group)" } }
    $uid = "$($u.id)".ToLowerInvariant(); $upn = "$($u.userPrincipalName)"
    $plan = Get-EpsCaExceptionPlan -User $upn -UserId $uid -Until $Until -Policies $x.Policies -Groups $x.Groups -BreakGlass $x.BreakGlass -Active $x.Active -ActiveCount $x.ActiveCount
    if (-not $plan.ok) { return @{ Result = 'refused'; Reason = $plan.reason } }
    # the plan the person saw was made for the name he typed: the same user, the same end date and the same groups
    $seen = Get-EpsCaExceptionPlan -User $u0.Value -Until $Until -Policies $x.Policies -Groups $x.Groups -BreakGlass $x.BreakGlass -Active $x.Active -ActiveCount $x.ActiveCount
    if (-not "$Expected".Trim() -or "$Expected".Trim() -ne "$($seen.planHash)") { return @{ Result = 'refused'; Reason = 'the policies or their exclude groups changed since you looked (a newer read) - look at the plan again and send it again' } }
    $bgIds = @(@($x.BreakGlass.Accounts | Where-Object { $_.Id }) | ForEach-Object { "$($_.Id)".ToLowerInvariant() })
    if ($bgIds -contains $uid) { return @{ Result = 'refused'; Reason = "$upn is a break-glass account - never given an exception" } }
    $all = try { , @(Get-EpsCaExceptionUserGroups -UserId $uid -Transitive) } catch { return @{ Result = 'refused'; Reason = "the groups of $upn could not be read ($((("$($_.Exception.Message)") -split '->')[-1].Trim())) - nothing was changed; try again shortly" } }
    $bgGroups = @(@($x.BreakGlass.GroupIds) + @($x.BreakGlass.RelatedGroupIds) | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() })
    if (@($all | Where-Object { $bgGroups -contains $_ }).Count) { return @{ Result = 'refused'; Reason = "$upn is in a break-glass group - an exception is never given to a break-glass identity" } }
    $direct = try { , @(Get-EpsCaExceptionUserGroups -UserId $uid) } catch { return @{ Result = 'refused'; Reason = "the groups of $upn could not be read - nothing was changed; try again shortly" } }
    foreach ($g in @($plan.groups)) {
        $lg = try { Invoke-EpsGraph -Path "groups/$($g.id)?`$select=id,displayName,groupTypes,membershipRule" } catch { $null }
        if (-not $lg) { return @{ Result = 'refused'; Reason = "the exclude group $($g.name) could not be read - read the policy list again; nothing was changed" } }
        if (@($lg.groupTypes) -contains 'DynamicMembership' -or "$($lg.membershipRule)".Trim()) { return @{ Result = 'refused'; Reason = "$($lg.displayName) has a membership rule - only an assigned exclude group takes a person; nothing was changed" } }
        if ("$($lg.displayName)" -ne "$($g.name)") { return @{ Result = 'refused'; Reason = "the exclude group $($g.id) is named $($lg.displayName) now - read the policy list again; nothing was changed" } }
        $g.toAdd = -not ($direct -contains "$($g.id)" -or $all -contains "$($g.id)")
    }
    $gj = ConvertTo-Json -InputObject @($plan.groups | ForEach-Object { [ordered]@{ id = $_.id; name = $_.name; policies = (ConvertTo-Json -InputObject @($_.policies) -Compress); toAdd = [bool]$_.toAdd } }) -Compress -Depth 5
    $after = [ordered]@{ user = $upn; userId = $uid; untilUtc = $plan.untilUtc.ToString('o'); reason = $rs; groups = @($plan.groups | ForEach-Object { $_.name }); covered = @($plan.covered) }
    $p = @{ u = [guid]$uid; n = $upn; rs = $rs; t = $plan.untilUtc; by = $Actor; gj = $gj } + (New-EpsJournalParameters -Actor $Actor -Entity 'CaException' -Key $upn -Action 'Create' -Before $null -After ($after | ConvertTo-Json -Compress -Depth 4))
    $exId = [long](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
IF EXISTS (SELECT 1 FROM eps.CaException WITH (UPDLOCK, HOLDLOCK) WHERE UserId = @u AND Status = N'Active') BEGIN ROLLBACK; SELECT CAST(0 AS BIGINT); RETURN; END
INSERT INTO eps.CaException (UserId, UserPrincipalName, Reason, UntilUtc, CreatedBy) VALUES (@u, @n, @rs, @t, @by);
DECLARE @id BIGINT = SCOPE_IDENTITY();
INSERT INTO eps.CaExceptionGroup (ExceptionId, GroupId, GroupName, Policies, AddedByEps) SELECT @id, x.id, LEFT(x.name, 400), x.policies, x.toAdd FROM OPENJSON(@gj) WITH (id UNIQUEIDENTIFIER '`$.id', name NVARCHAR(400) '`$.name', policies NVARCHAR(MAX) '`$.policies', toAdd BIT '`$.toAdd') AS x;
$(Get-EpsJournalSql)
COMMIT;
SELECT @id;
"@)
    if ($exId -le 0) { return @{ Result = 'refused'; Reason = "$upn has an active exception already - end it first, then make the new one" } }
    & $Log 'Info' "CA exception $exId`: $upn excluded until $($plan.untilUtc.ToString('yyyy-MM-dd HH:mm')) UTC through $(@($plan.groups).Count) exclude group(s), requested by $Actor"
    $done = [System.Collections.Generic.List[object]]::new(); $failed = $null
    foreach ($g in @($plan.groups | Where-Object { $_.toAdd })) {
        try { Set-EpsCaExceptionMember -GroupId $g.id -UserId $uid; $done.Add($g) }
        catch { $failed = "$($g.name): $((("$($_.Exception.Message)") -split '->')[-1].Trim())$(if ("$_" -match '(?i)403|Authorization_RequestDenied|privilege') { ' (the engine needs Group.ReadWrite.All - run the install again to grant it)' })"; break }
    }
    $lag = @()
    if (-not $failed -and $done.Count) {
        # SHOWN-LATER-1: every add was accepted; a group Microsoft does not show yet is said, the exception is not taken back
        $ws = Wait-EpsWriteShows -Read { , @(Get-EpsCaExceptionUserGroups -UserId $uid) } -Shown { param($x) -not @($plan.groups | Where-Object { $_.toAdd -and @($x) -notcontains "$($_.id)" }).Count }
        if (-not $ws.Shown) { $lag = @($plan.groups | Where-Object { $_.toAdd -and @($ws.Value) -notcontains "$($_.id)" } | ForEach-Object { $_.name }); & $Log 'Warning' "CA exception $exId`: $($lag -join ', ') - $script:EpsNotShownText" }
    }
    # the list says it, and the engine's next runs look again (Update-EpsCaExceptionNotShown)
    if ($lag.Count) { $lt = "$script:EpsCaExWaitText$($lag -join ', ')."; [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = $exId; e = $lt.Substring(0, [Math]::Min(1000, $lt.Length)) } -Query "UPDATE eps.CaException SET LastTryUtc = SYSUTCDATETIME(), LastError = @e WHERE ExceptionId = @i AND Status = N'Active'") }
    if ($failed) {
        # all or nothing: what was added here is taken out again, and the exception ends with why
        $back = Invoke-EpsCaExceptionEnd -ConnectionString $ConnectionString -ExceptionId $exId -Actor 'engine' -Why "not made: $failed" -Log $Log
        return @{ Result = 'failed'; ExceptionId = $exId; Reason = "$failed - $(if ($back.Result -eq 'ok') { 'what was added is taken out again; nothing is left' } else { "what was added could not all be taken out ($($back.Reason)) - the exception stays on the list; End now takes it out" })" }
    }
    $nAdd = $done.Count; $nIn = @($plan.groups).Count - $nAdd
    @{ Result = 'ok'; ExceptionId = $exId; Groups = @($plan.groups | ForEach-Object { $_.name }); Covered = @($plan.covered); NotCovered = @($plan.notCovered)
       Text = "$upn $(if ($lag.Count) { 'is being' } else { 'is' }) left out of $(@($plan.covered).Count) policy(ies) until $($plan.untilUtc.ToString('yyyy-MM-dd HH:mm')) UTC: added to $nAdd exclude group(s)$(if ($nIn) { ", in $nIn already (left as it is)" }); taken out again at the end date$(if ($lag.Count) { ". $script:EpsCaExWaitText$($lag -join ', '). Entra Policy Suite looks again at its next run, and the list on this page shows the result" })" }
}

$script:EpsCaExWaitText = 'Microsoft accepted the change but does not show the user yet in: '
$script:EpsCaExGoneText = 'Microsoft does not show the user in: '
$script:EpsCaExWaitMinutes = 60
function Update-EpsCaExceptionNotShown {
    <# The ENGINE (reads Microsoft only; at every engine work run, from Invoke-EpsCaExceptionExpiry): the active exceptions whose groups Microsoft did not show at once
       (LastError as Invoke-EpsCaExceptionAdd left it). The user is in all of them now = done, nothing is said any more; not after an hour = said on the exception, with what
       to do - and still looked at, so it goes away when Microsoft shows it. Nothing is added again. Never throws. -> @{ Seen; Waiting; Missing } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    $out = @{ Seen = 0; Waiting = 0; Missing = 0 }
    try {
        foreach ($e in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (50) ExceptionId, UserId, UserPrincipalName, LastError, DATEDIFF(MINUTE, CreatedAtUtc, SYSUTCDATETIME()) AS Age FROM eps.CaException WHERE Status = N'Active' AND UntilUtc > SYSUTCDATETIME() AND LastError LIKE N'Microsoft %' ORDER BY LastTryUtc" | Where-Object { $_ })) {
            try {
                $need = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = [long]$e.ExceptionId } -Query 'SELECT GroupId, GroupName FROM eps.CaExceptionGroup WHERE ExceptionId = @i AND AddedByEps = 1 AND RemovedAtUtc IS NULL')
                $in = @(Get-EpsCaExceptionUserGroups -UserId "$($e.UserId)".ToLowerInvariant())
                $miss = @($need | Where-Object { $in -notcontains "$($_.GroupId)".ToLowerInvariant() } | ForEach-Object { "$($_.GroupName)" })
                $txt = if (-not $miss.Count) { $null } elseif ([int]$e.Age -lt $script:EpsCaExWaitMinutes) { "$script:EpsCaExWaitText$($miss -join ', ')." } else { "$script:EpsCaExGoneText$($miss -join ', '), more than an hour after the change. The policies may still ask this user. End this exception and make it again, or add the user to the group in Microsoft Entra." }
                if ($txt -and $txt.Length -gt 1000) { $txt = $txt.Substring(0, 1000) }
                [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$e.ExceptionId; e = $(if ($txt) { $txt } else { [DBNull]::Value }); o = "$($e.LastError)" } -Query "UPDATE eps.CaException SET LastTryUtc = SYSUTCDATETIME(), LastError = @e WHERE ExceptionId = @i AND Status = N'Active' AND LastError = @o")
                if (-not $txt) { $out.Seen++; & $Log 'Info' "CA exception $($e.ExceptionId) ($($e.UserPrincipalName)): Microsoft shows the user in the exclude groups now" }
                elseif ([int]$e.Age -lt $script:EpsCaExWaitMinutes) { $out.Waiting++ } else { $out.Missing++; & $Log 'Warning' "CA exception $($e.ExceptionId) ($($e.UserPrincipalName)): $txt" }
            } catch { $out.Waiting++; & $Log 'Warning' "CA exception $($e.ExceptionId): its groups could not be read now ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run looks again" }
        }
    } catch { & $Log 'Warning' "Conditional Access exceptions not shown before: $((("$($_.Exception.Message)") -split "`n")[0])" }
    $out
}

function Invoke-EpsCaExceptionEnd {
    <# The ENGINE: ends ONE active exception - the user taken out of every group the exception added it to (AddedByEps = 1, not
       removed yet), one at a time, read back; a group it was in before is left as it is. Never a break-glass account
       (Test-EpsGroupBreakGlassRemoval: refused - the exception stays, the reason recorded). All out = Ended (who, why); else it
       stays Active with the error, and the next engine run tries again. Journaled per group. Callers: the end-now route (-Actor =
       the SuperAdmin), Invoke-EpsCaExceptionExpiry (the end date) and a failed add (all or nothing).
       -> @{ Result = ok | missing | failed; Reason; Removed } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][long]$ExceptionId, [Parameter(Mandatory)][string]$Actor, [string]$Why, [scriptblock]$Log = { param($l, $m) })
    $e = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = $ExceptionId } -Query "SELECT ExceptionId, UserId, UserPrincipalName, Status FROM eps.CaException WHERE ExceptionId = @i")[0]
    if (-not $e -or "$($e.Status)" -ne 'Active') { return @{ Result = 'missing'; Reason = 'no such active exception (it may have ended already - reload the page)' } }
    $uid = "$($e.UserId)".ToLowerInvariant(); $upn = "$($e.UserPrincipalName)"
    $todo = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = $ExceptionId } -Query 'SELECT GroupId, GroupName FROM eps.CaExceptionGroup WHERE ExceptionId = @i AND AddedByEps = 1 AND RemovedAtUtc IS NULL')
    $err = $null; $removed = 0
    if ($todo.Count) {
        $bg = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT UserPrincipalName FROM eps.BreakGlassAccount' | ForEach-Object { "$($_.UserPrincipalName)" })
        $bgWhy = Test-EpsGroupBreakGlassRemoval -ConnectionString $ConnectionString -Remove @($upn) -BreakGlassUpns $bg -Log $Log
        if ($bgWhy) { $err = "$bgWhy - the user stays in the exclude groups; check the break-glass accounts (Get Started > Break-glass accounts), then End now" }
        else {
            $direct = try { , @(Get-EpsCaExceptionUserGroups -UserId $uid) } catch { if ("$_" -match '(?i)404|ResourceNotFound|does not exist') { , @() } else { $err = "the groups of $upn could not be read: $((("$($_.Exception.Message)") -split '->')[-1].Trim())"; $null } }   # a user deleted since = in no group any more
            foreach ($g in $(if ($null -ne $direct) { $todo } else { @() })) {
                $gid = "$($g.GroupId)".ToLowerInvariant()
                if ($direct -contains $gid) {
                    try { Set-EpsCaExceptionMember -GroupId $gid -UserId $uid -Remove }
                    catch { if ("$_" -notmatch '(?i)404|ResourceNotFound|does not exist') { $err = "$($g.GroupName): $((("$($_.Exception.Message)") -split '->')[-1].Trim())"; break } }
                }
                $p = @{ i = $ExceptionId; g = [guid]$gid } + (New-EpsJournalParameters -Actor $Actor -Entity 'CaException' -Key $upn -Action 'Update' -Before (@{ group = "$($g.GroupName)"; member = $true } | ConvertTo-Json -Compress) -After (@{ group = "$($g.GroupName)"; member = $false; why = "$Why" } | ConvertTo-Json -Compress))
                [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query "SET XACT_ABORT ON; BEGIN TRAN; UPDATE eps.CaExceptionGroup SET RemovedAtUtc = SYSUTCDATETIME() WHERE ExceptionId = @i AND GroupId = @g AND RemovedAtUtc IS NULL; $(Get-EpsJournalSql) COMMIT;")
                $removed++
            }
            if (-not $err) {
                # SHOWN-LATER-1: the removals were accepted. Until Microsoft shows them the exception is NOT said to be ended: its groups stay on the list
                # (not removed) and the next engine run looks again
                $ws = Wait-EpsWriteShows -Read { try { , @(Get-EpsCaExceptionUserGroups -UserId $uid) } catch { if ("$_" -match '(?i)404|ResourceNotFound|does not exist') { , @() } else { throw } } } -Shown { param($x) -not @($todo | Where-Object { @($x) -contains "$($_.GroupId)".ToLowerInvariant() }).Count }
                if (-not $ws.Shown) {
                    $still = @($todo | Where-Object { $null -eq $ws.Value -or @($ws.Value) -contains "$($_.GroupId)".ToLowerInvariant() })
                    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = $ExceptionId; j = (ConvertTo-Json -InputObject @($still | ForEach-Object { "$($_.GroupId)" }) -Compress) } -Query 'UPDATE eps.CaExceptionGroup SET RemovedAtUtc = NULL WHERE ExceptionId = @i AND GroupId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))')
                    $err = "taken out of $(@($still | ForEach-Object { "$($_.GroupName)" }) -join ', '), but Microsoft has not shown it yet"
                }
            }
        }
    }
    if ($err) {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = $ExceptionId; e = $err.Substring(0, [Math]::Min(1000, $err.Length)) } -Query "UPDATE eps.CaException SET LastTryUtc = SYSUTCDATETIME(), LastError = @e WHERE ExceptionId = @i AND Status = N'Active'")
        & $Log 'Warning' "CA exception $ExceptionId ($upn): not ended - $err; tried again at the next engine run"
        return @{ Result = 'failed'; Reason = $err; Removed = $removed }
    }
    $w = "$Why".Trim(); if (-not $w) { $w = 'ended' }; if ($w.Length -gt 400) { $w = $w.Substring(0, 400) }
    $p = @{ i = $ExceptionId; by = $Actor; w = $w } + (New-EpsJournalParameters -Actor $Actor -Entity 'CaException' -Key $upn -Action 'Delete' -Before (@{ status = 'Active' } | ConvertTo-Json -Compress) -After (@{ status = 'Ended'; why = $w; removed = $removed } | ConvertTo-Json -Compress))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query "SET XACT_ABORT ON; BEGIN TRAN; UPDATE eps.CaException SET Status = N'Ended', EndedAtUtc = SYSUTCDATETIME(), EndedBy = @by, EndedWhy = @w, LastError = NULL WHERE ExceptionId = @i AND Status = N'Active'; $(Get-EpsJournalSql) COMMIT;")
    & $Log 'Info' "CA exception $ExceptionId ($upn): ended ($w) - taken out of $removed exclude group(s)"
    @{ Result = 'ok'; Removed = $removed }
}

function Test-EpsCaExceptionCarrierJob {
    # PURE. The engine runs that end the exceptions past their end date (job-entry.ps1, at the end of the run): every engine WORK job
    # (the hourly targeting read, the support link, a person's save, the tagging jobs, ...) - never the scheduler's checks, the web
    # app or the set-up / support / probe / update jobs that run as another identity
    param([string]$Job)
    [bool]($Job -and $Job -notin 'Tick', 'Wake', 'Web', 'DbInit', 'SupportAccess', 'SupportRead', 'MailProbe', 'Update')
}

function Invoke-EpsCaExceptionExpiry {
    <# The ENGINE, by itself (owner 2026-12-14: an exception "ends by itself"): every active exception whose end date has passed is
       ended (Invoke-EpsCaExceptionEnd, -Actor 'engine'). One cheap read when none is due. Never throws.
       -> @{ Due; Ended; Failed; Lines } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    $out = @{ Due = 0; Ended = 0; Failed = 0; Lines = @() }
    [void](Update-EpsCaExceptionNotShown -ConnectionString $ConnectionString -Log $Log)
    try {
        $due = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (50) ExceptionId FROM eps.CaException WHERE Status = N'Active' AND UntilUtc <= SYSUTCDATETIME() ORDER BY UntilUtc")
        $out.Due = $due.Count
        foreach ($d in $due) {
            $r = try { Invoke-EpsCaExceptionEnd -ConnectionString $ConnectionString -ExceptionId ([long]$d.ExceptionId) -Actor 'engine' -Why 'the end date passed' -Log $Log } catch { @{ Result = 'failed'; Reason = (("$($_.Exception.Message)") -split "`n")[0] } }
            if ($r.Result -eq 'ok') { $out.Ended++ } elseif ($r.Result -eq 'failed') { $out.Failed++; $why0 = "$($r.Reason)" }
            # every end by the end date is audited as the engine's own action (the add and End now are audited by their routes)
            if ($r.Result -in 'ok', 'failed' -and (Get-Command Write-EpsAuditEvent -ErrorAction SilentlyContinue)) {
                try { [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'ca.exception.expire' -Actor 'Entra Policy Suite engine (exception end date)' -ActorSource 'job' -Target "CaException|$($d.ExceptionId)" -Outcome $(if ($r.Result -eq 'ok') { 'ok' } else { 'error' }) -OutcomeText $(if ($r.Result -eq 'ok') { "ended: taken out of $([int]$r.Removed) exclude group(s)" } else { "not ended yet: $($r.Reason)" }) -After @{ removed = [int]$r.Removed }) } catch { }
            }
        }
        if ($out.Due) { $out.Lines = @("Conditional Access exceptions: $($out.Due) past the end date, $($out.Ended) ended$(if ($out.Failed) { ", $($out.Failed) not yet (tried again at the next run): $why0" })") }
    } catch { $out.Lines = @("Conditional Access exceptions: the end dates could not be checked ($((("$($_.Exception.Message)") -split "`n")[0])) - tried again at the next run") }
    $out
}
