# EntraPolicySuite -- the ONE place that changes a Conditional Access policy (CA-LIFECYCLE, DESIGN §5.1 "Lifecycle").
#
#   The hard rule (owner 2026-10-30): "it must not automatically do things i have not approved. otherwise i can be locked
#   out of my tenant !!" - and the owner's answers 2026-11-03: "Write on approval" (Policy.ReadWrite.ConditionalAccess for
#   the engine; each button moves ONE adopted policy ONE stage, only after the operator saw the before / after and gave a
#   reason; refused when the break-glass accounts would not be excluded; journaled and audited; no schedule, job or monitor
#   ever writes) and "SuperAdmin only".
#
# Loaded by the ENGINE only (tools/eps-engine/job-entry.ps1): the web app never loads this file, so it cannot write a
# policy even by mistake. Called ONLY from the routes POST /api/capolicies/policies/{policy}/stage, /edit, /clone,
# /newversion, /promote, /rollback, /removeold and POST /api/catemplates/{template}/deploy, which the engine runs from the
# SuperAdmin's signed request (Invoke-EpsEngineConfigRequest). tests/Test-EpsNoCaWrite.ps1 fails the build when a
# Conditional Access write appears anywhere else, or when anything but its route calls one of them.

Set-StrictMode -Off

function Resolve-EpsCaStageIds {
    # the plan's names -> the tenant's ids, by GET: a group by its exact name (exactly one), a user by UPN (a break-glass
    # account's stored id first), keywords (All, None, GuestsOrExternalUsers) as they are. Returns @{ Ok; Reason; Set
    # (path -> ids); Names (new "kind|id" -> name entries) }.
    param([Parameter(Mandatory)]$Plan, $Ctx = @{})
    $set = [ordered]@{}; $names = @{}
    foreach ($path in @($Plan.set.Keys)) {
        $x = $Plan.set[$path]; $ids = [System.Collections.Generic.List[string]]::new()
        foreach ($v in @($x.values)) {
            if ($v -in $script:EpsCaUserKeywords) { $ids.Add($v); continue }
            if ($x.kind -eq 'group') {
                $g = @(Get-EpsGroupsNamed -Name "$v" -Select 'id,displayName,membershipRule')
                if ($g.Count -ne 1) { return @{ Ok = $false; Reason = $(if (-not $g.Count) { "the group $v is not in the tenant - create it first" } else { "$($g.Count) groups are named $v - the move needs exactly one" }) } }
                $ids.Add([string]$g[0].id); $names["group|$("$($g[0].id)".ToLowerInvariant())"] = @{ Kind = 'group'; Name = [string]$g[0].displayName; Detail = $(if ($g[0].membershipRule) { [string]$g[0].membershipRule }) }
            } elseif ($x.kind -eq 'user') {
                $id = @($Ctx.BreakGlass.Accounts | Where-Object { "$($_.Upn)" -ieq "$v" -and $_.Id } | ForEach-Object { "$($_.Id)" })[0]
                if (-not $id) { try { $id = [string](Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString("$v"))?`$select=id").id } catch { return @{ Ok = $false; Reason = "the user $v could not be read: $($_.Exception.Message)" } } }
                $ids.Add($id); $names["user|$($id.ToLowerInvariant())"] = @{ Kind = 'user'; Name = "$v"; Detail = "$v".ToLowerInvariant() }
            } else { return @{ Ok = $false; Reason = "$path ($($x.kind)) is not a setting a stage move changes" } }
        }
        $set[$path] = @($ids)
    }
    @{ Ok = $true; Set = $set; Names = $names }
}

function Get-EpsCaPilotGroupArgs {
    <# 2.1.146, v1 and v2 side by side: which pilot group a stage move / promote of THIS policy sets (Set-EpsPilotGroupForStage's extra
       arguments). A policy under the new names: its own new group (dynamic = by name; EPS-filled = the stored stage only). Any other: as
       before - but the stored stage is left alone when a policy under the new names has it and this one does not use the EPS-filled group. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Policy, $Plan, [string]$TemplateId, [hashtable]$Names = @{}, $Ctx = @{})
    $Ctx = Select-EpsCaContext -Ctx $Ctx -DisplayName "$(Get-EpsCaV $Policy 'displayName')"   # an earlier root: its own groups
    $x = if ($Ctx.NewDir) { $Ctx.NewDir["$($TemplateId)_Pilot"] }
    if (-not $x) { return @{} }
    $has = @(@((Get-EpsCaActualValues -Policy $Policy -Path 'conditions.users.includeGroups' -Kind 'group' -Names $Names) | ForEach-Object { "$_" }) + @(if ($Plan.set) { @($Plan.set['conditions.users.includeGroups'].values) }))
    $eps = [bool]@($has | Where-Object { $_ -ieq "$($x.Eps)" }).Count; $dyn = [bool]@($has | Where-Object { $_ -ieq "$($x.Dynamic)" }).Count
    if ((Split-EpsCaPolicyName "$(Get-EpsCaV $Policy 'displayName')").Prefix) {
        if ($eps -or (-not $dyn -and $Ctx.GroupType -eq 'EpsAssigned')) { return @{ StoreOnly = $true } }
        return @{ PilotName = "$($x.Dynamic)" }
    }
    if ($eps) { return @{} }
    $new = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = $TemplateId } -Query "SELECT DisplayName FROM eps.CaAdoption WHERE Status = 'Adopted' AND TemplateId = @t" | Where-Object { (Split-EpsCaPolicyName "$($_.DisplayName)").Prefix })
    if ($new.Count) { @{ NoStore = $true } } else { @{} }
}

function Save-EpsCaReadyMissing {
    # a group the live check found gone is stored as not in the tenant, so the page offers to create it again
    param([Parameter(Mandatory)][string]$ConnectionString, $Ready)
    $rows = @(@($Ready.Groups) | Where-Object { $_.State -eq 'missing' -and $_.Name } | ForEach-Object { @{ Name = $_.Name; Found = $false } })
    if ($rows.Count) { try { Save-EpsManagedGroupState -ConnectionString $ConnectionString -Rows $rows } catch { } }
}

function Invoke-EpsCaStageMove {
    <#
      Moves ONE adopted policy to another stage (any stage, owner 2026-11-03) (the operator's request, applied by the engine):
        1. the policy must be adopted; it is read LIVE (GET) and must be exactly the policy the operator looked at
           (-Expected = the review hash he saw) - else refused, nothing written
        2. the plan is made again from the live policy (Get-EpsCaStagePlan) and the names resolved to ids (GET)
        3. the break-glass check on the RESULT: refused unless the break-glass accounts stay excluded (it never "fixes")
        4. ONE PATCH of that policy: its name, its state and the users it targets - nothing else
        5. read back (GET) and compared with the plan; recorded: eps.CaPolicy (the new body + review), the adoption
           baseline = the body as deployed (the monitor does not call our own change a drift), eps.CaStageMove (before /
           after, for the history and a step back), the journal
      Returns @{ Result = ok | notadopted | missing | changed | refused | failed; Reason; Plan; Before; After; Verified }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId, [Parameter(Mandatory)][string]$To, [string]$Expected,
          [Parameter(Mandatory)][string]$Actor, [string]$Reason, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" })
    $ad = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PolicyId } -Query 'SELECT Status FROM eps.CaAdoption WHERE PolicyId = @p')[0]
    if (-not $ad -or "$($ad.Status)" -ne 'Adopted') { return @{ Result = 'notadopted'; Reason = 'only an adopted policy moves through the stages - adopt it first' } }
    $raw = try { Invoke-EpsGraph -Path "identity/conditionalAccess/policies/$PolicyId" } catch { if ("$_" -match '(?i)404|not ?found|ResourceNotFound') { return @{ Result = 'missing'; Reason = 'the policy is no longer in the tenant' } }; throw }
    $live = $raw | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable -Depth 20
    $hash = Get-EpsCaBodyHash $live
    if (-not $Expected -or $Expected -ne $hash) { return @{ Result = 'changed'; Reason = 'the policy in the tenant is not the one you looked at (it changed since the last read) - read the list again and look again' } }
    $notes = [System.Collections.Generic.List[string]]::new()
    $names = Resolve-EpsCaDirectoryNames -Policies @($live) -Notes $notes
    $cat = Get-EpsCaTemplateCatalog
    $ctx = Get-EpsCaContext -ConnectionString $ConnectionString -Names $names -Notes $notes -Catalog $cat
    $review = Get-EpsCaReview -Policy $live -Names $names -Ctx $ctx -Catalog $cat
    $plan = Get-EpsCaStagePlan -Policy $live -Review $review -To $To -Ctx $ctx -Names $names -Catalog $cat
    if (-not $plan.ok) { return @{ Result = 'refused'; Reason = $plan.reason; Plan = $plan } }
    $rs = Resolve-EpsCaStageIds -Plan $plan -Ctx $ctx
    if (-not $rs.Ok) { return @{ Result = 'refused'; Reason = $rs.Reason; Plan = $plan } }
    foreach ($k in $rs.Names.Keys) { $names[$k] = $rs.Names[$k] }
    # 2.1.73 two-agent check A #2: the break-glass pilot groups known by id must include the TARGET stage's group (Pilot1 ->
    # Pilot2 switches to another pilot group) - recomputed from the merged names before the check on the result
    $ctx.BreakGlass.PilotGroupIds = @(Get-EpsCaBreakGlassPilotIds -Names $names -Catalog $cat); $ctx.BreakGlass.BlockPilotGroupIds = @(Get-EpsCaBreakGlassPilotIds -Names $names -Catalog $cat -ForBlock); $ctx.BreakGlass.StrengthPilotGroupIds = @(Get-EpsCaBreakGlassPilotIds -Names $names -Catalog $cat -ForStrength)
    # the change: the name, the state, and the users block as read with the planned lists in it (Graph keeps the other
    # conditions as they are; the users block is sent whole, so nothing in it is left to a partial merge)
    $patch = [ordered]@{ state = $plan.stateAfter }
    if ($plan.displayNameAfter -cne $plan.displayNameBefore) { $patch.displayName = $plan.displayNameAfter }
    if ($rs.Set.Count) {
        $users = [ordered]@{}
        $cur = Get-EpsCaV $live 'conditions.users'
        foreach ($k in @($cur.Keys)) { if ("$k" -notlike '@odata*' -and $null -ne $cur[$k]) { $users[$k] = $cur[$k] } }
        foreach ($path in $rs.Set.Keys) { $users[($path -split '\.')[-1]] = @($rs.Set[$path]) }
        $patch.conditions = [ordered]@{ users = $users }
    }
    # the break-glass check on the RESULT (a disabled policy cannot lock anyone out - Disable always passes)
    $after = $live | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable -Depth 20
    $after.state = $patch.state; if ($patch.displayName) { $after.displayName = $patch.displayName }
    if ($patch.conditions) { $after.conditions.users = $patch.conditions.users }
    $t = $cat.ById["$($review.templateId)"]
    $bg = Test-EpsCaBreakGlassExclusion -Policy $after -BreakGlass $ctx.BreakGlass -IsBreakGlassPolicy ([bool]($t -and $t.breakGlassPolicy))
    if ("$($after.state)" -notin $script:EpsCaNoBlockStates -and $bg.Ok -ne $true) { return @{ Result = 'refused'; Reason = "the break-glass check refuses it: $($bg.Text)"; Plan = $plan } }
    # UNDO-BACKUP: the policy as it is, stored BEFORE anything is written - no backup, no change (EPS-Backup.ps1)
    $bk = Backup-EpsCaBeforeWrite -ConnectionString $ConnectionString -Policies @($live) -Cause "before the stage move of $($plan.displayNameBefore) to $To" -Actor $Actor
    if (-not $bk.Ok) { return @{ Result = 'refused'; Reason = $bk.Reason; Plan = $plan } }
    # CA-GROUPS P3 (V1-PARITY, CAnnn.ps1 with Dynamic_Using_Tags): the dynamic pilot group takes the stage's rule FIRST, as
    # v1 does - refused (the policy untouched) when it cannot (EPS-GroupWrite.ps1)
    # 2.1.94 (TARGETING-ADJUSTMENTS item 13 B): ONE call site for the pilot group, so the same step can put the rule back
    # when the policy's PATCH fails (the compensation below)
    $pg = $null
    $pilotArgs = Get-EpsCaPilotGroupArgs -ConnectionString $ConnectionString -Policy $live -Plan $plan -TemplateId "$($review.templateId)" -Names $names -Ctx $ctx
    $setPilot = { param($stage, [switch]$Always, [object[]]$OnlyOver = @()) Set-EpsPilotGroupForStage -ConnectionString $ConnectionString -TemplateId "$($review.templateId)" -To $stage -Actor $Actor -Reason $Reason -Log $Log -Always:$Always -OnlyOver $OnlyOver @pilotArgs }
    # 2.1.146 (DESIGN §15.2b): the move adds a new group = prefix, type and that group are checked live, now, before anything is written
    $rdy = Get-EpsCaStageReady -ConnectionString $ConnectionString -Plan $plan -Live
    if ($rdy -and -not $rdy.Ok) { Save-EpsCaReadyMissing -ConnectionString $ConnectionString -Ready $rdy; return @{ Result = 'refused'; Reason = $rdy.Reason; Plan = $plan } }
    if (Get-Command Set-EpsPilotGroupForStage -ErrorAction SilentlyContinue) {
        $pg = & $setPilot $To
        if ($pg.Result -in 'refused', 'failed') { return @{ Result = 'refused'; Reason = "the pilot group: $($pg.Reason)"; Plan = $plan } }
    }
    & $Log 'Info' "CA stage move: $($plan.displayNameBefore) $($plan.from) -> $To, requested by $Actor"
    # THE write (the only Conditional Access write in EntraPolicySuite)
    try { [void](Invoke-EpsGraph -Method 'PATCH' -Path "identity/conditionalAccess/policies/$PolicyId" -Body $patch) }
    catch {
        $why = "the tenant refused the change: $($_.Exception.Message)$(if ("$_" -match '(?i)403|Authorization|privilege') { ' (the engine needs Policy.ReadWrite.ConditionalAccess - run the install again to grant it)' })"
        # item 13 B: the pilot group's rule was changed FIRST - put it back, so a refused policy change leaves nothing half done
        $undo = Undo-EpsCaStagePilotGroup -PilotResult $pg -SetPilot $setPilot -From "$($plan.from)" -Log $Log
        return @{ Result = 'failed'; Reason = "$why$(if ($undo.Text) { " - $($undo.Text)" })"; Plan = $plan; PilotGroup = $undo }
    }
    # read back and compare with the plan - 2.1.70: a lagging read still shows the policy as it was, so it is read again
    # (up to a minute) until its state and name are the planned ones; what then still differs is recorded as before
    $now = Wait-EpsCaLivePolicy -PolicyId $PolicyId -Want there -Until { param($p) "$($p.state)" -eq $plan.stateAfter -and "$($p.displayName)" -ceq $plan.displayNameAfter }
    if (-not $now) {
        # 2.1.96 review A-M1: the PATCH may have landed - recorded "sent, not confirmed" with the backup id (a rollback can start
        # from it); the pilot group's rule is put back on this path too (the policy is not confirmed in its new stage)
        $undo = Undo-EpsCaStagePilotGroup -PilotResult $pg -SetPilot $setPilot -From "$($plan.from)" -Log $Log
        $rec = Save-EpsCaSentUnconfirmed -ConnectionString $ConnectionString -PolicyId $PolicyId -DisplayName "$($plan.displayNameBefore)" -From "$($plan.from)" -To $To -Live $live -BackupId $bk.BackupId -Actor $Actor -Reason $Reason -Why 'the policy could not be read back within a minute' -Log $Log
        return @{ Result = 'failed'; Unconfirmed = $true; BackupId = $bk.BackupId; Reason = "the change was sent, but the policy could not be read back within a minute - SENT, NOT CONFIRMED (backup $($bk.BackupId)$(if ($rec) { ", recorded" })); read the policy list again$(if ($undo.Text) { " - $($undo.Text)" })"; Plan = $plan; PilotGroup = $undo }
    }
    $off = [System.Collections.Generic.List[string]]::new()
    if ("$($now.state)" -ne $plan.stateAfter) { $off.Add("state is $($now.state)") }
    if ("$($now.displayName)" -cne $plan.displayNameAfter) { $off.Add("name is $($now.displayName)") }
    foreach ($path in $rs.Set.Keys) {
        $a = (@((Get-EpsCaList $now $path) | ForEach-Object { "$_".ToLowerInvariant() } | Sort-Object) -join ','); $b = (@($rs.Set[$path] | ForEach-Object { "$_".ToLowerInvariant() } | Sort-Object) -join ',')
        if ($a -ne $b) { $off.Add("$path is [$a]") }
    }
    $nowReview = Get-EpsCaReview -Policy $now -Names $names -Ctx $ctx -Catalog $cat
    $nowHash = Get-EpsCaBodyHash $now
    $before = [ordered]@{ displayName = $plan.displayNameBefore; state = $plan.stateBefore; stage = $plan.from; hash = $hash }
    $afterRec = [ordered]@{ displayName = "$($now.displayName)"; state = "$($now.state)"; stage = $nowReview.stage; hash = $nowHash; changes = @($plan.changes) }
    $nameRows = @(foreach ($k in $rs.Names.Keys) { $n = $rs.Names[$k]; @{ k = $n.Kind; i = ($k -split '\|', 2)[1]; n = $n.Name; d = $n.Detail } })
    $p = @{ p = $PolicyId; n = "$($now.displayName)"; s = "$($now.state)"; m = $(if ($now.modifiedDateTime) { [datetimeoffset]"$($now.modifiedDateTime)" } else { [DBNull]::Value })
            b = ($now | ConvertTo-Json -Compress -Depth 20); r = ($nowReview | ConvertTo-Json -Compress -Depth 20)
            cb = ((ConvertTo-EpsCaCanonical $now) | ConvertTo-Json -Compress -Depth 20); ch = $nowHash; st = "$($nowReview.stage)"
            f = $plan.from; t = $To; bj = ($live | ConvertTo-Json -Compress -Depth 20); res = $(if ($off.Count) { 'applied, differs' } else { 'applied' }); rt = ($off -join '; '); by = $Actor; rs = $Reason
            nj = $(if ($nameRows.Count) { ConvertTo-Json -InputObject @($nameRows) -Compress -Depth 4 } else { '[]' }) } +
         (New-EpsJournalParameters -Actor $Actor -Entity 'CaPolicy' -Key "$PolicyId" -Action 'Update' -Before ($before | ConvertTo-Json -Compress) -After ($afterRec | ConvertTo-Json -Compress -Depth 6))
    try {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.CaPolicy WHERE PolicyId = @p;
INSERT INTO eps.CaPolicy (PolicyId, DisplayName, State, ModifiedAtUtc, BodyJson, ReviewJson) VALUES (@p, @n, @s, @m, @b, @r);
DELETE FROM eps.CaDirectoryName WHERE EXISTS (SELECT 1 FROM OPENJSON(@nj) WITH (k NVARCHAR(20) '`$.k', i NVARCHAR(100) '`$.i') AS x WHERE x.k = eps.CaDirectoryName.Kind AND x.i = eps.CaDirectoryName.ObjectId);
INSERT INTO eps.CaDirectoryName (Kind, ObjectId, Name, Detail) SELECT x.k, x.i, LEFT(x.n, 400), x.d FROM OPENJSON(@nj) WITH (k NVARCHAR(20) '`$.k', i NVARCHAR(100) '`$.i', n NVARCHAR(MAX) '`$.n', d NVARCHAR(MAX) '`$.d') AS x;
UPDATE eps.CaAdoption SET DisplayName = @n, AdoptedBodyJson = @cb, AdoptedBodyHash = @ch WHERE PolicyId = @p AND Status = 'Adopted';
INSERT INTO eps.CaStageMove (PolicyId, DisplayName, FromStage, ToStage, BeforeJson, AfterJson, Result, ResultText, RequestedBy, Reason) VALUES (@p, @n, @f, @t, @bj, @b, @res, @rt, @by, @rs);
$(Get-EpsJournalSql)
COMMIT;
"@)
    } catch {
        # 2.1.96 review A-M1: the policy WAS changed (read back above) but EPS could not record it - "sent, not confirmed" with the
        # backup id, so the history shows it and a rollback can start from it
        $why = "the change landed, but its record could not be written: $((("$($_.Exception.Message)") -split "`n")[0])"
        $rec = Save-EpsCaSentUnconfirmed -ConnectionString $ConnectionString -PolicyId $PolicyId -DisplayName "$($now.displayName)" -From "$($plan.from)" -To $To -Live $live -BackupId $bk.BackupId -Actor $Actor -Reason $Reason -Why $why -Log $Log
        return @{ Result = 'failed'; Unconfirmed = $true; BackupId = $bk.BackupId; Reason = "$why - SENT, NOT CONFIRMED (backup $($bk.BackupId)$(if ($rec) { ', recorded' }))"; Plan = $plan; Before = $before; After = $afterRec }
    }
    if ($off.Count) { & $Log 'Warning' "  applied, but the policy as read back differs from the plan: $($off -join '; ')" }
    @{ Result = 'ok'; Plan = $plan; Before = $before; After = $afterRec; Verified = (-not $off.Count); Differs = @($off) }
}

function Save-EpsCaSentUnconfirmed {
    <#
      2.1.96 review A-M1: a CA PATCH was SENT but EPS cannot confirm it (no read back, or the record transaction failed). ONE
      history row (eps.CaStageMove, Result 'sent, not confirmed') with the backup id taken before the write, so the history
      shows it and a rollback / restore can start from that backup. Never throws. Returns $true when the row was written.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId, [string]$DisplayName, [string]$From, [string]$To, $Live, $BackupId,
          [string]$Actor, [string]$Reason, [string]$Why, [scriptblock]$Log = { param($l, $m) })
    $txt = "sent, not confirmed: $Why. The policy as it was is in backup $BackupId - restore from it, or read the policy list again"
    try { & $Log 'Warning' "  $txt" } catch { }
    try {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ p = $PolicyId; n = $(if ($DisplayName) { $DisplayName.Substring(0, [math]::Min(256, $DisplayName.Length)) } else { "$PolicyId" })
                f = $(if ($From) { $From.Substring(0, [math]::Min(20, $From.Length)) } else { '?' }); t = $(if ($To) { $To.Substring(0, [math]::Min(20, $To.Length)) } else { '?' })
                bj = $(if ($null -ne $Live) { $Live | ConvertTo-Json -Compress -Depth 30 } else { '{}' }); aj = (@{ backupId = "$BackupId"; unconfirmed = $true } | ConvertTo-Json -Compress)
                rt = $txt.Substring(0, [math]::Min(2000, $txt.Length)); by = $(if ($Actor) { $Actor } else { 'engine' }); rs = $Reason } -Query @'
INSERT INTO eps.CaStageMove (PolicyId, DisplayName, FromStage, ToStage, BeforeJson, AfterJson, Result, ResultText, RequestedBy, Reason) VALUES (@p, @n, @f, @t, @bj, @aj, N'sent, not confirmed', @rt, @by, @rs);
'@)
        $true
    } catch { try { & $Log 'Error' "  the 'sent, not confirmed' record could not be written either: $((("$($_.Exception.Message)") -split "`n")[0])" } catch { }; $false }
}

# ---- CA-EDIT (owner 2026-11-05: "where is the option to modify or/and clone a policy" -> "Edit + clone, any field";
# "again once a policy is imported into from the templates, then it should be fuly manageable in the gui"; "but it is
# always 100% opeator controlled"). Two more writes, under the same rules as the stage move: ONE adopted policy, read live
# and refused when it is not the one the operator looked at, the break-glass check on the RESULT (refused, never fixed),
# ONE write, read back, recorded and journaled. Each has ONE caller, its route (SuperAdmin, a reason, applied by the
# engine from the signed request) - no job, schedule, monitor or retry calls them (tests/Test-EpsNoCaWrite.ps1).

function Get-EpsCaEditLookup {
    # the engine's lookup of a NAME the operator typed in a list -> its id, by GET (exactly one match, else a reason)
    {
        param($kind, $v)
        $esc = "$v".Replace("'", "''")
        switch ($kind) {
            'group' {
                $g = @(Get-EpsGroupsNamed -Name "$v" -Select 'id,displayName,membershipRule')
                if ($g.Count -ne 1) { return @{ Reason = $(if (-not $g.Count) { "the group '$v' is not in the tenant" } else { "$($g.Count) groups are named '$v' - give its id instead" }) } }
                return @{ Id = [string]$g[0].id; Name = [string]$g[0].displayName; Detail = $(if ($g[0].membershipRule) { [string]$g[0].membershipRule }) }
            }
            'user' {
                $u = try { Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString("$v"))?`$select=id,userPrincipalName" } catch { $null }
                if (-not $u -or -not $u.id) { return @{ Reason = "the user '$v' is not in the tenant" } }
                return @{ Id = [string]$u.id; Name = "$($u.userPrincipalName)"; Detail = "$($u.userPrincipalName)".ToLowerInvariant() }
            }
            'role' {
                $r = @(Invoke-EpsGraph -Path "roleManagement/directory/roleDefinitions?`$filter=$([uri]::EscapeDataString("displayName eq '$esc'"))&`$select=id,displayName,templateId" -All | Where-Object { "$($_.displayName)" -ieq "$v" })
                if ($r.Count -ne 1) { return @{ Reason = "the directory role '$v' is not known - give its id instead" } }
                return @{ Id = $(if ($r[0].templateId) { [string]$r[0].templateId } else { [string]$r[0].id }); Name = [string]$r[0].displayName }
            }
            'location' {
                $l = @(Invoke-EpsGraph -Path 'identity/conditionalAccess/namedLocations' -All | Where-Object { "$($_.displayName)" -ieq "$v" })
                if ($l.Count -ne 1) { return @{ Reason = $(if (-not $l.Count) { "the named location '$v' is not in the tenant" } else { "$($l.Count) named locations are called '$v' - give its id instead" }) } }
                return @{ Id = [string]$l[0].id; Name = [string]$l[0].displayName }
            }
        }
        $null
    }
}

function Get-EpsCaEditContext {
    # what an edit / a clone needs about the live policy: the names, the context (break-glass), the review, its template
    # -ReuseNames (2.1.138): the tenant's role and named location NAMES may be up to two minutes old (a batch of switches)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Live, [switch]$ReuseNames)
    $notes = [System.Collections.Generic.List[string]]::new()
    $names = Resolve-EpsCaDirectoryNames -Policies @($Live) -Notes $notes -ReuseSeconds $(if ($ReuseNames) { 120 } else { 0 })
    $cat = Get-EpsCaTemplateCatalog
    $ctx = Get-EpsCaContext -ConnectionString $ConnectionString -Names $names -Notes $notes -Catalog $cat
    $review = Get-EpsCaReview -Policy $Live -Names $names -Ctx $ctx -Catalog $cat
    $t = $cat.ById["$($review.templateId)"]
    @{ Names = $names; Ctx = $ctx; Review = $review; Catalog = $cat; IsBreakGlassPolicy = [bool]($t -and $t.breakGlassPolicy) }
}

function Get-EpsCaEditReadBack {
    # the parts of a policy as read back that the plan set, compared the way the plan made them (read-only parts out)
    param($Now, $Plan, [string[]]$Parts)
    # 2.1.138 SWITCH-SPEED-1 (owner on internal 2026-12-15: 181 s for one policy): an id is the same id in upper and lower case. The
    # switch sent the group id as SQL gives it (upper case), Entra answers lower case - so the read-back NEVER matched: every change
    # waited out the full minute and was recorded as "applied, differs" although it had landed exactly as planned
    $lc = { param($o) [regex]::Replace((ConvertTo-Json -InputObject $o -Depth 30 -Compress), '[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}', { param($m) $m.Value.ToLowerInvariant() }) | ConvertFrom-Json -AsHashtable -Depth 30 }
    $src = [ordered]@{}; foreach ($k in $script:EpsCaEditTop) { if ($Now.Contains($k)) { $src[$k] = $Now[$k] } }
    $bn = & $lc (ConvertTo-EpsCaEditBody $src).Body; $bp = & $lc $Plan.after
    foreach ($b in $bn, $bp) { if ($b['conditions'] -is [System.Collections.IDictionary] -and -not @($b['conditions']['clientAppTypes'] | Where-Object { $_ }).Count) { $b['conditions']['clientAppTypes'] = @('all') } }   # the default named below
    $cn = ConvertTo-EpsCaCanonical $bn; $cp = ConvertTo-EpsCaCanonical $bp
    # seen live 2026-12-17 on most of 107 new policies: Microsoft stores its own default (all client apps) where the plan names none - the same
    # policy; every one of them waited out the full minute and was said to differ. Compared here only: the stored hashes stay as they are
    $say = { param($j) $v = if ("$j") { (@("$j" | ConvertFrom-Json | ForEach-Object { if ($_ -is [string] -or $_ -is [ValueType]) { "$_" } else { ConvertTo-Json -InputObject $_ -Depth 20 -Compress } }) -join ', ') } else { 'none' }; if ($v.Length -gt 200) { $v.Substring(0, 197) + '...' } else { $v } }
    @(foreach ($k in $Parts) { foreach ($d in @(Compare-EpsCaCanonical -Before $cp[$k] -After $cn[$k] -Prefix $k)) { "$((($d.path -replace '^(conditions|grantControls|sessionControls)\.', '') -creplace '([a-z])([A-Z])', '$1 $2').ToLowerInvariant().Replace('.', ' ')) is $(& $say $d.after), planned $(& $say $d.before)" } })
}

function Invoke-EpsCaPolicyEdit {
    <#
      Edits ONE adopted policy (the operator's request, applied by the engine) - any part an operator sets: name, state,
      conditions, grant, session (owner 2026-11-05: "Edit + clone, any field"):
        1. adopted, read LIVE, and exactly the policy the operator looked at (-Expected = the review hash) - else refused
        2. his body checked (only the parts he may set), the names he typed turned into ids (GET; one not found refuses)
        3. the plan (Get-EpsCaEditPlan): only the parts that really change; the break-glass check on the RESULT
        4. ONE PATCH of that policy with those parts; read back and compared; recorded (eps.CaPolicy, the adoption baseline
           so the monitor sees no drift, the history in eps.CaStageMove as '<stage> -> Edited', the journal)
      Returns @{ Result = ok | notadopted | invalid | missing | changed | refused | failed; Reason; Plan; Before; After; Verified; Differs }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId, [Parameter(Mandatory)]$Policy, [string]$Expected,
          [Parameter(Mandatory)][string]$Actor, [string]$Reason, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" },
          # 2.1.138: the policy as the caller read it LIVE just now (the slot swap) - not read a second time a moment later
          $LiveNow)
    $script:EpsCaEditReadBack = $null   # (set again only by a write that was read back - never an older edit's body)
    $ad = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PolicyId } -Query 'SELECT Status FROM eps.CaAdoption WHERE PolicyId = @p')[0]
    if (-not $ad -or "$($ad.Status)" -ne 'Adopted') { return @{ Result = 'notadopted'; Reason = 'only an adopted policy is edited from here - adopt it first' } }
    $e = ConvertTo-EpsCaEditBody $Policy
    if (-not $e.Ok) { return @{ Result = 'invalid'; Reason = $e.Reason } }
    $live = $LiveNow
    if (-not $live) {
        $raw = try { Invoke-EpsGraph -Path "identity/conditionalAccess/policies/$PolicyId" } catch { if ("$_" -match '(?i)404|not ?found|ResourceNotFound') { return @{ Result = 'missing'; Reason = 'the policy is no longer in the tenant' } }; throw }
        $live = $raw | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -Depth 30
    }
    $hash = Get-EpsCaBodyHash $live
    if (-not $Expected -or $Expected -ne $hash) { return @{ Result = 'changed'; Reason = 'the policy in the tenant is not the one you looked at (it changed since the last read) - read the list again and look again' } }
    $x = Get-EpsCaEditContext -ConnectionString $ConnectionString -Live $live -ReuseNames:([bool]$LiveNow)   # (the break-glass part is always read live)
    $rs = Resolve-EpsCaEditNames -Body $e.Body -Lookup (Get-EpsCaEditLookup) -Strict
    if (-not $rs.Ok) { return @{ Result = 'refused'; Reason = $rs.Reason } }
    foreach ($k in $rs.Names.Keys) { $x.Names[$k] = $rs.Names[$k] }
    $x.Ctx.BreakGlass.PilotGroupIds = @(Get-EpsCaBreakGlassPilotIds -Names $x.Names -Catalog $x.Catalog); $x.Ctx.BreakGlass.BlockPilotGroupIds = @(Get-EpsCaBreakGlassPilotIds -Names $x.Names -Catalog $x.Catalog -ForBlock); $x.Ctx.BreakGlass.StrengthPilotGroupIds = @(Get-EpsCaBreakGlassPilotIds -Names $x.Names -Catalog $x.Catalog -ForStrength)   # 2.1.73 two-agent check: the edit's own groups too
    $plan = Get-EpsCaEditPlan -Live $live -Edit $rs.Body -Mode Edit -BreakGlass $x.Ctx.BreakGlass -IsBreakGlassPolicy $x.IsBreakGlassPolicy -Names $x.Names
    if (-not $plan.ok) { return @{ Result = 'refused'; Reason = $plan.reason; Plan = $plan } }
    # 2.1.155 (the 2.1.154 security review's guard gap): an Edit that takes a passkey policy's registration-based group out of its include
    # (or turns it off / off Prod) is refused while an ON policy still excludes that group
    $g0 = Get-EpsCaPasskeyChangeGuardReason -TemplateId "$($x.Review.templateId)" -Before $live -Patch $plan.patch -Ctx $x.Ctx -Names $x.Names -Catalog $x.Catalog
    if ($g0) { return @{ Result = 'refused'; Reason = $g0; Plan = $plan } }
    $bk = Backup-EpsCaBeforeWrite -ConnectionString $ConnectionString -Policies @($live) -Cause "before the edit of $($plan.displayNameBefore)" -Actor $Actor
    if (-not $bk.Ok) { return @{ Result = 'refused'; Reason = $bk.Reason; Plan = $plan } }
    & $Log 'Info' "CA edit: $($plan.displayNameBefore) ($(@($plan.patch.Keys) -join ', ')), requested by $Actor"
    # THE write: ONE PATCH of this policy with the parts that change
    $now = $null; $msNote = ''
    $asPlanned = { param($p) -not @(Get-EpsCaEditReadBack -Now $p -Plan $plan -Parts @($plan.patch.Keys)).Count }
    try { [void](Invoke-EpsGraph -Method 'PATCH' -Path "identity/conditionalAccess/policies/$PolicyId" -Body ($plan.patch | ConvertTo-Json -Depth 30 -Compress)) }
    catch {
        $em = "$($_.Exception.Message)"
        if (-not (Test-EpsCaWriteUnsure $em)) { return @{ Result = 'failed'; Reason = "the tenant refused the change: $em$(if ("$_" -match '(?i)403|Authorization|privilege') { ' (the engine needs Policy.ReadWrite.ConditionalAccess - run the install again to grant it)' })"; Plan = $plan } }
        # 2.1.161 SWITCH-TRUTH-1 (owner 2026-12-20, live at internal: Microsoft Entra answered "internal server error" and HAD made the change): a server error or a
        # time-out says nothing about the write - the policy is READ BACK before anything is said, never a guess
        $short = (($em -split "`n")[0]).Trim()
        $rb = Get-EpsCaWriteReadBack -Read { Wait-EpsCaLivePolicy -PolicyId $PolicyId -Want there -Until $asPlanned } -AsPlanned $asPlanned -BeforeHash $hash
        & $Log 'Warning' "CA edit: Microsoft answered with an error ($short) - read back: $($rb.State)"
        if ($rb.State -eq 'there') { $now = $rb.Now; $msNote = 'Microsoft answered with an error, but the read-back shows the change is there' }
        elseif ($rb.State -eq 'old') { return @{ Result = 'failed'; ReadBack = 'old'; Reason = "not changed (Microsoft error, read back): $short"; Plan = $plan } }
        else {
            $rec = Save-EpsCaSentUnconfirmed -ConnectionString $ConnectionString -PolicyId $PolicyId -DisplayName "$($plan.displayNameBefore)" -From "$($x.Review.stage)" -To 'Edited' -Live $live -BackupId $bk.BackupId -Actor $Actor -Reason $Reason -Why "Microsoft answered with an error and the read-back $(if ($rb.State -eq 'unknown') { 'failed' } else { 'is neither as before nor as planned' })" -Log $Log
            return @{ Result = 'failed'; Unconfirmed = $true; State = 'unsure'; ReadBack = $rb.State; BackupId = $bk.BackupId; Reason = "not known - read the policies again (Microsoft answered with an error, and $(if ($rb.State -eq 'unknown') { "the policy could not be read back: $($rb.Why)" } else { 'the policy reads neither as before nor as planned' }); backup $($bk.BackupId)$(if ($rec) { ', recorded' }))"; Plan = $plan }
        }
    }
    # 2.1.70: a lagging read still shows the policy as it was - read again (up to a minute) until it reads as planned
    if (-not $now) { $now = Wait-EpsCaLivePolicy -PolicyId $PolicyId -Want there -Until { param($p) -not @(Get-EpsCaEditReadBack -Now $p -Plan $plan -Parts @($plan.patch.Keys)).Count } }
    if (-not $now) {
        # 2.1.96 review A-M1: the PATCH may have landed - "sent, not confirmed" with the backup id (a rollback can start from it)
        $rec = Save-EpsCaSentUnconfirmed -ConnectionString $ConnectionString -PolicyId $PolicyId -DisplayName "$($plan.displayNameBefore)" -From "$($x.Review.stage)" -To 'Edited' -Live $live -BackupId $bk.BackupId -Actor $Actor -Reason $Reason -Why 'the policy could not be read back within a minute' -Log $Log
        return @{ Result = 'failed'; Unconfirmed = $true; BackupId = $bk.BackupId; Reason = "the change was sent, but the policy could not be read back within a minute - SENT, NOT CONFIRMED (backup $($bk.BackupId)$(if ($rec) { ', recorded' })); read the policy list again"; Plan = $plan }
    }
    $off = @(Get-EpsCaEditReadBack -Now $now -Plan $plan -Parts @($plan.patch.Keys))
    $nowReview = Get-EpsCaReview -Policy $now -Names $x.Names -Ctx $x.Ctx -Catalog $x.Catalog
    $nowHash = Get-EpsCaBodyHash $now
    $before = [ordered]@{ displayName = $plan.displayNameBefore; state = $plan.stateBefore; stage = $x.Review.stage; hash = $hash }
    $afterRec = [ordered]@{ displayName = "$($now.displayName)"; state = "$($now.state)"; stage = $nowReview.stage; hash = $nowHash; parts = @($plan.patch.Keys); changes = @($plan.changes | ForEach-Object { $_.path }) }
    $nameRows = @(foreach ($k in $rs.Names.Keys) { $n = $rs.Names[$k]; @{ k = $n.Kind; i = ($k -split '\|', 2)[1]; n = $n.Name; d = $n.Detail } })
    $p = @{ p = $PolicyId; n = "$($now.displayName)"; s = "$($now.state)"; m = $(if ($now.modifiedDateTime) { [datetimeoffset]"$($now.modifiedDateTime)" } else { [DBNull]::Value })
            b = ($now | ConvertTo-Json -Compress -Depth 30); r = ($nowReview | ConvertTo-Json -Compress -Depth 20)
            cb = ((ConvertTo-EpsCaCanonical $now) | ConvertTo-Json -Compress -Depth 30); ch = $nowHash
            f = "$($x.Review.stage)"; t = 'Edited'; bj = ($live | ConvertTo-Json -Compress -Depth 30); res = $(if ($off.Count) { 'applied, differs' } else { 'applied' })
            rt = "$(if ($msNote) { "$msNote. " })$(if ($off.Count) { $off -join '; ' } else { "changed: $(@($plan.patch.Keys) -join ', ')" })"; by = $Actor; rs = $Reason
            nj = $(if ($nameRows.Count) { ConvertTo-Json -InputObject @($nameRows) -Compress -Depth 4 } else { '[]' }) } +
         (New-EpsJournalParameters -Actor $Actor -Entity 'CaPolicy' -Key "$PolicyId" -Action 'Update' -Before ($before | ConvertTo-Json -Compress) -After ($afterRec | ConvertTo-Json -Compress -Depth 6))
    try {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.CaPolicy WHERE PolicyId = @p;
INSERT INTO eps.CaPolicy (PolicyId, DisplayName, State, ModifiedAtUtc, BodyJson, ReviewJson) VALUES (@p, @n, @s, @m, @b, @r);
DELETE FROM eps.CaDirectoryName WHERE EXISTS (SELECT 1 FROM OPENJSON(@nj) WITH (k NVARCHAR(20) '`$.k', i NVARCHAR(100) '`$.i') AS x WHERE x.k = eps.CaDirectoryName.Kind AND x.i = eps.CaDirectoryName.ObjectId);
INSERT INTO eps.CaDirectoryName (Kind, ObjectId, Name, Detail) SELECT x.k, x.i, LEFT(x.n, 400), x.d FROM OPENJSON(@nj) WITH (k NVARCHAR(20) '`$.k', i NVARCHAR(100) '`$.i', n NVARCHAR(MAX) '`$.n', d NVARCHAR(MAX) '`$.d') AS x;
UPDATE eps.CaAdoption SET DisplayName = @n, AdoptedBodyJson = @cb, AdoptedBodyHash = @ch WHERE PolicyId = @p AND Status = 'Adopted';
INSERT INTO eps.CaStageMove (PolicyId, DisplayName, FromStage, ToStage, BeforeJson, AfterJson, Result, ResultText, RequestedBy, Reason) VALUES (@p, @n, @f, @t, @bj, @b, @res, LEFT(@rt, 2000), @by, @rs);
$(Get-EpsJournalSql)
COMMIT;
"@)
    } catch {
        # 2.1.96 review A-M1: the policy WAS changed (read back above) but EPS could not record it - "sent, not confirmed"
        $why = "the change landed, but its record could not be written: $((("$($_.Exception.Message)") -split "`n")[0])"
        $rec = Save-EpsCaSentUnconfirmed -ConnectionString $ConnectionString -PolicyId $PolicyId -DisplayName "$($now.displayName)" -From "$($x.Review.stage)" -To 'Edited' -Live $live -BackupId $bk.BackupId -Actor $Actor -Reason $Reason -Why $why -Log $Log
        return @{ Result = 'failed'; Unconfirmed = $true; BackupId = $bk.BackupId; Reason = "$why - SENT, NOT CONFIRMED (backup $($bk.BackupId)$(if ($rec) { ', recorded' }))"; Plan = $plan; Before = $before; After = $afterRec }
    }
    if ($off.Count) { & $Log 'Warning' "  applied, but the policy as read back differs from the plan: $($off -join '; ')" }
    # 2.1.161 review (SWITCH-TRUTH-1): the body this edit read back and checked - the move stores and compares THIS one (Sync-EpsTgtMovedTarget), never a second read
    $script:EpsCaEditReadBack = @{ PolicyId = "$PolicyId".ToLowerInvariant(); Policy = $now; Verified = (-not $off.Count) }
    @{ Result = 'ok'; Plan = $plan; Before = $before; After = $afterRec; Verified = (-not $off.Count); Differs = @($off); Note = $msNote; Reason = $msNote }
}

# 2.1.161 SWITCH-TRUTH-1: a write whose answer does not say whether it was made
function Test-EpsCaWriteUnsure {
    # PURE. A server error (5xx), a time-out or a lost connection: the write may have been made - read back before saying anything
    param([string]$Message)
    ("$Message" -match '->\s*5\d\d\b') -or ("$Message" -match '(?i)\b(timed? ?out|timeout|time-out|the operation was canceled|task was canceled|connection (was )?(closed|reset|aborted)|internal server error|service unavailable|bad gateway|gateway time)')
}

function Get-EpsCaWriteReadBack {
    # After a write answered with a server error or a time-out: the policy read back (-Read: until it reads as planned, at most a minute) ->
    # @{ State = there (as planned) | old (as before, -BeforeHash) | different (neither) | unknown (the read failed); Now; Why }. Never a guess
    param([Parameter(Mandatory)][scriptblock]$Read, [Parameter(Mandatory)][scriptblock]$AsPlanned, [string]$BeforeHash)
    $now = $null
    try { $now = & $Read } catch { return @{ State = 'unknown'; Why = ((("$($_.Exception.Message)") -split "`n")[0]).Trim() } }
    if (-not $now) { return @{ State = 'unknown'; Why = 'the policy was not found' } }
    if (& $AsPlanned $now) { return @{ State = 'there'; Now = $now } }
    if ($BeforeHash -and "$(Get-EpsCaBodyHash $now)" -eq $BeforeHash) { return @{ State = 'old'; Now = $now } }
    @{ State = 'different'; Now = $now }
}

function Invoke-EpsCaPolicyClone {
    <#
      Copies ONE adopted policy into a NEW one (the operator's request, applied by the engine), with his changes:
        1. the source adopted, read LIVE, exactly the one he looked at (-Expected) - else refused
        2. his body checked, names turned into ids (GET); a new name that no policy in the tenant has
        3. the plan (Get-EpsCaEditPlan -Mode Clone): ALWAYS created OFF (disabled), whatever the source's state; refused
           when the copy would not exclude the break-glass accounts
        4. ONE POST that creates it; read back; recorded and ADOPTED on creation (eps.CaPolicy, eps.CaAdoption with its
           baseline, the history 'Copy -> <stage>', the journal) - it then moves through the stages like any other
      Returns @{ Result = ok | notadopted | invalid | missing | changed | refused | failed; Reason; Plan; NewId; Before; After; Verified; Differs }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId, [Parameter(Mandatory)]$Policy, [string]$Expected,
          [Parameter(Mandatory)][string]$Actor, [string]$Reason, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" })
    $ad = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PolicyId } -Query 'SELECT Status FROM eps.CaAdoption WHERE PolicyId = @p')[0]
    if (-not $ad -or "$($ad.Status)" -ne 'Adopted') { return @{ Result = 'notadopted'; Reason = 'only an adopted policy is copied from here - adopt it first' } }
    $e = ConvertTo-EpsCaEditBody $Policy
    if (-not $e.Ok) { return @{ Result = 'invalid'; Reason = $e.Reason } }
    $raw = try { Invoke-EpsGraph -Path "identity/conditionalAccess/policies/$PolicyId" } catch { if ("$_" -match '(?i)404|not ?found|ResourceNotFound') { return @{ Result = 'missing'; Reason = 'the policy is no longer in the tenant' } }; throw }
    $live = $raw | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -Depth 30
    $hash = Get-EpsCaBodyHash $live
    if (-not $Expected -or $Expected -ne $hash) { return @{ Result = 'changed'; Reason = 'the policy in the tenant is not the one you looked at (it changed since the last read) - read the list again and look again' } }
    $x = Get-EpsCaEditContext -ConnectionString $ConnectionString -Live $live
    $rs = Resolve-EpsCaEditNames -Body $e.Body -Lookup (Get-EpsCaEditLookup) -Strict
    if (-not $rs.Ok) { return @{ Result = 'refused'; Reason = $rs.Reason } }
    foreach ($k in $rs.Names.Keys) { $x.Names[$k] = $rs.Names[$k] }
    $x.Ctx.BreakGlass.PilotGroupIds = @(Get-EpsCaBreakGlassPilotIds -Names $x.Names -Catalog $x.Catalog); $x.Ctx.BreakGlass.BlockPilotGroupIds = @(Get-EpsCaBreakGlassPilotIds -Names $x.Names -Catalog $x.Catalog -ForBlock); $x.Ctx.BreakGlass.StrengthPilotGroupIds = @(Get-EpsCaBreakGlassPilotIds -Names $x.Names -Catalog $x.Catalog -ForStrength)   # 2.1.73 two-agent check: the edit's own groups too
    $existing = @(Invoke-EpsGraph -Path 'identity/conditionalAccess/policies?$select=id,displayName' -All | ForEach-Object { "$($_.displayName)" })
    $plan = Get-EpsCaEditPlan -Live $live -Edit $rs.Body -Mode Clone -BreakGlass $x.Ctx.BreakGlass -IsBreakGlassPolicy $x.IsBreakGlassPolicy -Names $x.Names -ExistingNames $existing
    if (-not $plan.ok) { return @{ Result = 'refused'; Reason = $plan.reason; Plan = $plan } }
    $create = [ordered]@{}; foreach ($k in $script:EpsCaEditTop) { if ($plan.after.Contains($k) -and $null -ne $plan.after[$k]) { $create[$k] = $plan.after[$k] } }
    $bk = Backup-EpsCaBeforeWrite -ConnectionString $ConnectionString -Policies @($live) -Cause "before the copy of $($plan.displayNameBefore) to $($plan.displayNameAfter)" -Actor $Actor
    if (-not $bk.Ok) { return @{ Result = 'refused'; Reason = $bk.Reason; Plan = $plan } }
    & $Log 'Info' "CA clone: $($plan.displayNameBefore) -> $($plan.displayNameAfter) (off), requested by $Actor"
    # THE write: ONE POST that creates the copy, off
    $new = try { Invoke-EpsGraph -Method 'POST' -Path 'identity/conditionalAccess/policies' -Body ($create | ConvertTo-Json -Depth 30 -Compress) -Lookup { Get-EpsCaPolicyByName -DisplayName "$($create.displayName)" } }   # 2.1.96 A-M2: a 503 / 504 looks the copy up by its new name first
           catch { return @{ Result = 'failed'; Reason = "the tenant refused the copy: $($_.Exception.Message)$(if ("$_" -match '(?i)403|Authorization|privilege') { ' (the engine needs Policy.ReadWrite.ConditionalAccess - run the install again to grant it)' })"; Plan = $plan } }
    $newId = "$($new.id)"
    if ($newId -notmatch $script:EpsCaGuidRx) { return @{ Result = 'failed'; Reason = 'the tenant created the copy but did not return its id - read the policy list again'; Plan = $plan } }
    $now = Wait-EpsCaLivePolicy -PolicyId $newId -Want there
    if (-not $now) { return @{ Result = 'failed'; Reason = "the tenant created the copy ($newId, off) but it could not be read back within $($script:EpsCaReadBackWaitSeconds) s - read the policy list again; then adopt or remove it"; Plan = $plan; NewId = $newId } }
    $off = @(Get-EpsCaEditReadBack -Now $now -Plan $plan -Parts @($create.Keys))
    $nowReview = Get-EpsCaReview -Policy $now -Names $x.Names -Ctx $x.Ctx -Catalog $x.Catalog
    $nowHash = Get-EpsCaBodyHash $now
    $before = [ordered]@{ source = "$PolicyId"; displayName = $plan.displayNameBefore; state = $plan.stateBefore; stage = $x.Review.stage; hash = $hash }
    $afterRec = [ordered]@{ policyId = $newId; displayName = "$($now.displayName)"; state = "$($now.state)"; stage = $nowReview.stage; hash = $nowHash; status = 'Adopted' }
    $nameRows = @(foreach ($k in $rs.Names.Keys) { $n = $rs.Names[$k]; @{ k = $n.Kind; i = ($k -split '\|', 2)[1]; n = $n.Name; d = $n.Detail } })
    $p = @{ p = [guid]$newId; n = "$($now.displayName)"; s = "$($now.state)"; m = $(if ($now.modifiedDateTime) { [datetimeoffset]"$($now.modifiedDateTime)" } elseif ($now.createdDateTime) { [datetimeoffset]"$($now.createdDateTime)" } else { [DBNull]::Value })
            b = ($now | ConvertTo-Json -Compress -Depth 30); r = ($nowReview | ConvertTo-Json -Compress -Depth 20)
            cb = ((ConvertTo-EpsCaCanonical $now) | ConvertTo-Json -Compress -Depth 30); ch = $nowHash
            tid = $nowReview.templateId; tv = $nowReview.templateVersion; st = "$($nowReview.stage)"
            f = 'Copy'; t = $(if ($nowReview.stage) { "$($nowReview.stage)" } else { 'Initial' }); bj = ($live | ConvertTo-Json -Compress -Depth 30); res = $(if ($off.Count) { 'applied, differs' } else { 'applied' })
            rt = "a copy of $($plan.displayNameBefore) ($PolicyId)$(if ($off.Count) { ' - ' + ($off -join '; ') })"; by = $Actor; rs = $Reason
            nj = $(if ($nameRows.Count) { ConvertTo-Json -InputObject @($nameRows) -Compress -Depth 4 } else { '[]' }) } +
         (New-EpsJournalParameters -Actor $Actor -Entity 'CaPolicy' -Key $newId -Action 'Create' -Before ($before | ConvertTo-Json -Compress) -After ($afterRec | ConvertTo-Json -Compress -Depth 6))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.CaPolicy WHERE PolicyId = @p;
INSERT INTO eps.CaPolicy (PolicyId, DisplayName, State, ModifiedAtUtc, BodyJson, ReviewJson) VALUES (@p, @n, @s, @m, @b, @r);
DELETE FROM eps.CaDirectoryName WHERE EXISTS (SELECT 1 FROM OPENJSON(@nj) WITH (k NVARCHAR(20) '`$.k', i NVARCHAR(100) '`$.i') AS x WHERE x.k = eps.CaDirectoryName.Kind AND x.i = eps.CaDirectoryName.ObjectId);
INSERT INTO eps.CaDirectoryName (Kind, ObjectId, Name, Detail) SELECT x.k, x.i, LEFT(x.n, 400), x.d FROM OPENJSON(@nj) WITH (k NVARCHAR(20) '`$.k', i NVARCHAR(100) '`$.i', n NVARCHAR(MAX) '`$.n', d NVARCHAR(MAX) '`$.d') AS x;
MERGE eps.CaAdoption AS x USING (SELECT @p AS PolicyId) AS s ON x.PolicyId = s.PolicyId
WHEN MATCHED THEN UPDATE SET DisplayName = @n, TemplateId = @tid, TemplateVersion = @tv, StageAtAdopt = @st, Status = 'Adopted', AdoptedBodyJson = @cb, AdoptedBodyHash = @ch, AdoptedBy = @by, AdoptedAtUtc = SYSUTCDATETIME(), AdoptReason = @rs, ReleasedBy = NULL, ReleasedAtUtc = NULL, ReleaseReason = NULL
WHEN NOT MATCHED THEN INSERT (PolicyId, DisplayName, TemplateId, TemplateVersion, StageAtAdopt, Status, AdoptedBodyJson, AdoptedBodyHash, AdoptedBy, AdoptReason) VALUES (@p, @n, @tid, @tv, @st, 'Adopted', @cb, @ch, @by, @rs);
INSERT INTO eps.CaStageMove (PolicyId, DisplayName, FromStage, ToStage, BeforeJson, AfterJson, Result, ResultText, RequestedBy, Reason) VALUES (@p, @n, @f, @t, @bj, @b, @res, LEFT(@rt, 2000), @by, @rs);
$(Get-EpsJournalSql)
COMMIT;
"@)
    if ($off.Count) { & $Log 'Warning' "  created, but the copy as read back differs from the plan: $($off -join '; ')" }
    @{ Result = 'ok'; Plan = $plan; NewId = $newId; Before = $before; After = $afterRec; Verified = (-not $off.Count); Differs = @($off) }
}

# ---- CA-TEMPLATES (owner 2026-11-05: Templates "Side-by-side only" - "can i adopt a template version and add a v1.1
# version of the same policy which i can test, and then i ave a v1.0 vesion of the policy"; "again once a policy is
# imported into from the templates, then it should be fuly manageable in the gui"; "but it is always 100% opeator
# controlled"; V1-PARITY P5 / P6). Four more actions under the same rules as every write here: the operator's request
# only (SuperAdmin, a reason, applied by the engine), the tenant read LIVE first, the break-glass check on the RESULT
# (refused, never fixed), read back, recorded and journaled. The writes: ONE POST that creates a policy from a template
# (a deploy, or a newer version tested next to the policy it replaces), the PATCH of one policy of a version pair (a
# promote and a roll back each make two: the one turned on first, then the one turned off), and the DELETE of an old
# version that was promoted away and is off. No job, schedule, tick, monitor or retry calls any of them.

function Save-EpsCaPolicyRecord {
    # one policy as read back after a write: eps.CaPolicy, the names, the adoption (the baseline = as written, so the
    # monitor does not call our own change a drift; -Create adopts it), the history row (eps.CaStageMove) and the journal
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId, [Parameter(Mandatory)]$Now, $Before, $Review, [hashtable]$NameRows = @{},
          [string]$From, [string]$To, [string]$ResultText, [bool]$Differs, [Parameter(Mandatory)][string]$Actor, [string]$Reason,
          [switch]$Create, [string]$TemplateId, [string]$TemplateVersion, [string]$JournalAction = 'Update', $JournalBefore, $JournalAfter)
    $rows = @(foreach ($k in $NameRows.Keys) { $n = $NameRows[$k]; @{ k = $n.Kind; i = ($k -split '\|', 2)[1]; n = $n.Name; d = $n.Detail } })
    $hash = Get-EpsCaBodyHash $Now
    $p = @{ p = $PolicyId; n = "$($Now.displayName)"; s = "$($Now.state)"; m = $(if ($Now.modifiedDateTime) { [datetimeoffset]"$($Now.modifiedDateTime)" } elseif ($Now.createdDateTime) { [datetimeoffset]"$($Now.createdDateTime)" } else { [DBNull]::Value })
            b = ($Now | ConvertTo-Json -Compress -Depth 30); r = ($Review | ConvertTo-Json -Compress -Depth 20)
            cb = ((ConvertTo-EpsCaCanonical $Now) | ConvertTo-Json -Compress -Depth 30); ch = $hash
            tid = $(if ($TemplateId) { $TemplateId } else { [DBNull]::Value }); tv = $(if ($TemplateVersion) { $TemplateVersion } else { [DBNull]::Value }); st = "$($Review.stage)"
            f = $From; t = $To; bj = $(if ($Before) { $Before | ConvertTo-Json -Compress -Depth 30 } else { '{}' }); res = $(if ($Differs) { 'applied, differs' } else { 'applied' })
            rt = "$ResultText"; by = $Actor; rs = $Reason
            nj = $(if ($rows.Count) { ConvertTo-Json -InputObject @($rows) -Compress -Depth 4 } else { '[]' }) } +
         (New-EpsJournalParameters -Actor $Actor -Entity 'CaPolicy' -Key "$PolicyId" -Action $JournalAction -Before $(if ($JournalBefore) { $JournalBefore | ConvertTo-Json -Compress -Depth 6 }) -After $(if ($JournalAfter) { $JournalAfter | ConvertTo-Json -Compress -Depth 6 }))
    $adopt = if ($Create) { @"
MERGE eps.CaAdoption AS x USING (SELECT @p AS PolicyId) AS s ON x.PolicyId = s.PolicyId
WHEN MATCHED THEN UPDATE SET DisplayName = @n, TemplateId = @tid, TemplateVersion = @tv, StageAtAdopt = @st, Status = 'Adopted', AdoptedBodyJson = @cb, AdoptedBodyHash = @ch, AdoptedBy = @by, AdoptedAtUtc = SYSUTCDATETIME(), AdoptReason = @rs, ReleasedBy = NULL, ReleasedAtUtc = NULL, ReleaseReason = NULL
WHEN NOT MATCHED THEN INSERT (PolicyId, DisplayName, TemplateId, TemplateVersion, StageAtAdopt, Status, AdoptedBodyJson, AdoptedBodyHash, AdoptedBy, AdoptReason) VALUES (@p, @n, @tid, @tv, @st, 'Adopted', @cb, @ch, @by, @rs);
"@ } else { "UPDATE eps.CaAdoption SET DisplayName = @n, AdoptedBodyJson = @cb, AdoptedBodyHash = @ch WHERE PolicyId = @p AND Status = 'Adopted';" }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.CaPolicy WHERE PolicyId = @p;
INSERT INTO eps.CaPolicy (PolicyId, DisplayName, State, ModifiedAtUtc, BodyJson, ReviewJson) VALUES (@p, @n, @s, @m, @b, @r);
DELETE FROM eps.CaDirectoryName WHERE EXISTS (SELECT 1 FROM OPENJSON(@nj) WITH (k NVARCHAR(20) '`$.k', i NVARCHAR(100) '`$.i') AS x WHERE x.k = eps.CaDirectoryName.Kind AND x.i = eps.CaDirectoryName.ObjectId);
INSERT INTO eps.CaDirectoryName (Kind, ObjectId, Name, Detail) SELECT x.k, x.i, LEFT(x.n, 400), x.d FROM OPENJSON(@nj) WITH (k NVARCHAR(20) '`$.k', i NVARCHAR(100) '`$.i', n NVARCHAR(MAX) '`$.n', d NVARCHAR(MAX) '`$.d') AS x;
$adopt
INSERT INTO eps.CaStageMove (PolicyId, DisplayName, FromStage, ToStage, BeforeJson, AfterJson, Result, ResultText, RequestedBy, Reason) VALUES (@p, @n, @f, @t, @bj, @b, @res, LEFT(@rt, 2000), @by, @rs);
$(Get-EpsJournalSql)
COMMIT;
"@)
    $hash
}

function Get-EpsCaLivePolicy {
    # ONE policy read LIVE (GET), as a hashtable; $null when it is no longer in the tenant
    param([Parameter(Mandatory)][string]$PolicyId)
    $raw = try { Invoke-EpsGraph -Path "identity/conditionalAccess/policies/$PolicyId" } catch { if ("$_" -match '(?i)404|not ?found|ResourceNotFound') { return $null }; throw }
    $raw | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -Depth 30
}

# 2.1.70 (Invardia 2026-11-25 (a), found by the SEC-CHANGE-1 live flow on internal at 09:52Z): Graph can answer 404 for a
# policy created a moment ago, and still return one deleted a moment ago (replication). The read-back after a Clone, a
# Deploy and a Remove asks again every few seconds for up to a minute before it reports the policy missing or still there.
# Before, a Clone showed an error while the copy WAS created (off, not recorded). Reads only; nothing is written again.
$script:EpsCaReadBackWaitSeconds = 60
$script:EpsCaReadBackStepSeconds = 5
function Wait-EpsCaLivePolicy {
    # the policy read LIVE until it is there (-Want there: the body) or gone (-Want gone: $null) - at most
    # $script:EpsCaReadBackWaitSeconds; returns the last read (a body, or $null). -Until (with there): also until the
    # body reads as the write left it (an Edit, a stage move: a lagging read still shows the policy as it was before)
    param([Parameter(Mandatory)][string]$PolicyId, [Parameter(Mandatory)][ValidateSet('there', 'gone')][string]$Want, [scriptblock]$Until)
    # 2.1.138 SWITCH-SPEED-1: the waits grow 1, 2, 3 ... up to the step - most changes read back within a second or two
    $sw = [Diagnostics.Stopwatch]::StartNew(); $again = 0
    while ($true) {
        $p = Get-EpsCaLivePolicy -PolicyId $PolicyId
        if (($Want -eq 'there') -eq ($null -ne $p) -and (-not $Until -or $Want -ne 'there' -or (& $Until $p))) { return $p }
        if ($sw.Elapsed.TotalSeconds -ge $script:EpsCaReadBackWaitSeconds) { return $p }
        $again++; Start-Sleep -Seconds ([math]::Min($again, $script:EpsCaReadBackStepSeconds))
    }
}

$script:EpsCaGroupSleep = { param($s) Start-Sleep -Seconds $s }   # replaced by the tests
function Invoke-EpsCaTemplateDeploy {
    <#
      Creates ONE policy from a template (the operator's request, applied by the engine) - v1's CAnnn.ps1 -Mode
      Initial_Setup (a deploy) or -Mode Install_Latest_Policy_Disabled (-VersionOf: a NEWER version tested next to the
      adopted policy it replaces, named CAnnn-vX.Y-<rest>; that policy is not touched):
        1. the template, the targeting method; -VersionOf: that policy adopted, read LIVE and exactly the one the operator
           looked at (-Expected), its template has a newer version, no version is under test next to it already
        2. the tenant's policies read: a template already in the tenant is not deployed again; a name taken is refused
        3. the plan (Get-EpsCaDeployPlan: the root before the name, only the new groups). 2.1.146 (DESIGN §15.2b): the names and the
           type of groups chosen, and every group in the tenant. A missing one is made only when the person asked for it in the same request (-CreateGroups, 2.1.148).
           Checked live again right before the write (Get-EpsDeployReady -Live)
        4. every name -> its id (GET; one not found refuses); the authentication strength by its name
        5. the break-glass check on the RESULT by id (refused, never fixed)
        6. ONE POST that creates it (off, or report-only at Pilot1); read back; recorded and ADOPTED with the template and
           its version; -VersionOf: the version pair recorded (eps.CaVersionPair, Testing)
      Returns @{ Result = ok | invalid | notadopted | missing | changed | refused | failed; Reason; Plan; NewId; Before; After; Groups; Verified; Differs }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$TemplateId, [string]$Stage, [string]$VersionOf, [string]$Expected, [string]$AllowedPasskeys,
          [Parameter(Mandatory)][string]$Actor, [string]$Reason, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" },
          # 2.1.148 (owner 2026-12-17): "Create the groups and deploy" - the person asked for both in ONE signed request: the missing groups (and their
          # administrative units) first, the policy when every one of them is there
          [switch]$CreateGroups)
    $cat = Get-EpsCaTemplateCatalog
    if (-not $Stage) { $Stage = $(if ($VersionOf) { 'Pilot1' } else { 'Initial' }) }
    $ad = $null; $oldLive = $null
    if ($VersionOf) {
        $ad = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = [guid]$VersionOf } -Query 'SELECT Status, TemplateId, TemplateVersion FROM eps.CaAdoption WHERE PolicyId = @p')[0]
        if (-not $ad -or "$($ad.Status)" -ne 'Adopted') { return @{ Result = 'notadopted'; Reason = 'a newer version is tested next to an ADOPTED policy - adopt it first' } }
        $oldLive = Get-EpsCaLivePolicy -PolicyId $VersionOf
        if (-not $oldLive) { return @{ Result = 'missing'; Reason = 'the policy is no longer in the tenant' } }
        if (-not $Expected -or $Expected -ne (Get-EpsCaBodyHash $oldLive)) { return @{ Result = 'changed'; Reason = 'the policy in the tenant is not the one you looked at (it changed since the last read) - read the list again and look again' } }
        $vi = Get-EpsCaVersionInfo -Adoption $ad -Review (Get-EpsCaReview -Policy $oldLive -Catalog $cat) -Catalog $cat
        if (-not $vi.available) { return @{ Result = 'refused'; Reason = "no newer version to test: $($vi.reason)" } }
        $open = Get-EpsCaVersionPair -ConnectionString $ConnectionString -PolicyId ([guid]$VersionOf)
        if ($open -and "$($open.Status)" -in 'Testing', 'RolledBack') { return @{ Result = 'refused'; Reason = "a version is already being tested next to this policy ($($open.NewVersion)) - promote it, or roll it back" } }
        $TemplateId = $(if ($ad.TemplateId -isnot [DBNull] -and "$($ad.TemplateId)") { "$($ad.TemplateId)" } else { (Get-EpsCaNameMatch -DisplayName "$($oldLive.displayName)" -Catalog $cat).TemplateId })
        if ($vi.replacement) { $TemplateId = "$($vi.replacement)" }   # 2.1.152 PASSKEY-1: the successor template, with its new number, next to the old policy
    }
    $t = $cat.ById["$TemplateId".ToUpperInvariant()]
    if (-not $t) { return @{ Result = 'invalid'; Reason = "$TemplateId is not in the template library" } }
    if ($AllowedPasskeys) { try { $t = Get-EpsCaTemplateVariant -Template $t -AllowedPasskeys $AllowedPasskeys } catch { return @{ Result = 'invalid'; Reason = "$($_.Exception.Message)" } } }   # 2.1.152 PASSKEY-1
    # the tenant's policies, as they are now
    Use-EpsCaNameRoot -ConnectionString $ConnectionString
    $mine = @{}; foreach ($a in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT PolicyId FROM eps.CaAdoption WHERE Status = 'Adopted'")) { $mine["$($a.PolicyId)".ToLowerInvariant()] = 1 }
    $existing = @(Invoke-EpsGraph -Path 'identity/conditionalAccess/policies?$select=id,displayName' -All | ForEach-Object { $nm = Get-EpsCaNameMatch -DisplayName "$($_.displayName)" -Catalog $cat; @{ id = "$($_.id)"; own = ($mine.ContainsKey("$($_.id)".ToLowerInvariant()) -or [bool]$nm.Prefix); displayName = "$($_.displayName)"; templateId = $nm.TemplateId; versionCopy = $nm.VersionCopy } })
    # 2.1.128 BG-ID-STORE-1 v2 (review A BLOCKER): the engine builds the exclusions from the LIVE break-glass ids, never the stored ones
    $ctx0 = Get-EpsCaContext -ConnectionString $ConnectionString -Names @{} -Catalog $cat
    $plan = Get-EpsCaDeployPlan -Template $t -Stage $Stage -Ctx $ctx0 -Catalog $cat -Existing $existing -VersionCopy:([bool]$VersionOf)
    $rd0 = Get-EpsDeployReady -ConnectionString $ConnectionString -Module 'CA'
    if (-not $rd0.Ok) { return @{ Result = 'refused'; Reason = $rd0.Reason; Plan = $plan } }   # the names or the type of groups not chosen
    if (-not $plan.ok) { return @{ Result = 'refused'; Reason = $plan.reason; Plan = $plan } }
    if (-not $ctx0.NewDir) { return @{ Result = 'refused'; Reason = 'the group names could not be read'; Plan = $plan } }   # never an old v1 name
    # 2.1.148: an app of the template that is not in the tenant, or Global Secure Access: said before any group is made
    $lo = @(Get-EpsDeployLeftOut -Other @(Get-EpsDeployOther -ConnectionString $ConnectionString -Templates @("$($t.id)") -Live))
    if ($lo.Count) { return @{ Result = 'refused'; Reason = (@($lo | ForEach-Object { "$($_.Name): $($_.Reason)$(if ($_.Line) { ": $($_.Line)" })" }) -join '; '); Plan = $plan } }
    # the groups it names: in the tenant (2.1.146: a missing one is not made here)
    $need = @($plan.groups | ForEach-Object { $_.name } | Select-Object -Unique)
    $live = @{}; foreach ($x in @(Read-EpsManagedGroupState -Names $need -ConnectionString $ConnectionString)) { $live["$($x.Name)"] = $x }
    $twice = @($need | Where-Object { Get-EpsSameNameWhy $live[$_] })   # GROUP-SAME-NAME-1: never one more, never a guess which one
    if ($twice.Count) { return @{ Result = 'refused'; Reason = "$(@($twice | ForEach-Object { "${_}: $(Get-EpsSameNameWhy $live[$_])" }) -join '; ') - no policy was created"; Plan = $plan } }
    $unread = @($need | Where-Object { $null -eq $live[$_].Found })
    if ($unread.Count) { return @{ Result = 'failed'; Reason = "the groups could not be read: $(@($unread | ForEach-Object { "$_ ($($live[$_].Error))" }) -join '; ')"; Plan = $plan } }
    $missing = @($need | Where-Object { $live[$_].Found -eq $false })
    $created = @()
    if ($missing.Count -and $CreateGroups) {
        $gc = Invoke-EpsGroupChange -ConnectionString $ConnectionString -Action 'create' -Names $missing -Templates @("$($t.id)") -Actor $Actor -Reason "$(if ("$Reason".Trim()) { "$Reason - " })created for the deployment of $($t.id)" -Log $Log
        if ($gc.Result -notin 'ok', 'partial') { return @{ Result = $(if ($gc.Result -eq 'refused') { 'refused' } else { 'failed' }); Reason = "the groups could not be created: $($gc.Reason)"; Plan = $plan } }
        # read again by name until every one is there (a new group shows in the directory after some seconds)
        for ($try = 0; $try -lt 12; $try++) {
            foreach ($x in @(Read-EpsManagedGroupState -Names $missing -ConnectionString $ConnectionString)) { $live["$($x.Name)"] = $x }
            $wait = @($missing | Where-Object { $live[$_].Found -ne $true }); if (-not $wait.Count) { break }
            & $script:EpsCaGroupSleep 5
        }
        $created = @($missing | Where-Object { $live[$_].Found -eq $true }); $missing = @($missing | Where-Object { $live[$_].Found -ne $true })
        if ($missing.Count) { return @{ Result = 'failed'; Reason = "$($created.Count) group$(if ($created.Count -ne 1) { 's' }) created, $($missing.Count) not there yet: $($missing -join ', ') - deploy again, it goes on from here$(if ("$($gc.Reason)") { " ($($gc.Reason))" })"; Plan = $plan; Groups = $created } }
    }
    if ($missing.Count) {
        Save-EpsManagedGroupState -ConnectionString $ConnectionString -Rows @($missing | ForEach-Object { @{ Name = $_; Found = $false } })
        return @{ Result = 'refused'; Reason = "$($missing.Count) group$(if ($missing.Count -ne 1) { 's' }) not in the tenant: $($missing -join ', ') - create them first"; Plan = $plan }
    }
    # 2.1.148: the same click also makes the authentication strength or the denied-countries location the template uses, when none has its name
    if ($CreateGroups -and (Get-Command Invoke-EpsOnboardChange -ErrorAction SilentlyContinue)) {
        foreach ($o in @(Get-EpsDeployOther -ConnectionString $ConnectionString -Templates @("$($t.id)") -Live | Where-Object { $_.State -eq 'missing' -and "$($_.Reason)" -like '*create it' -and $_.Key -match '^(strength:(FIDO|WHfB)|location:DeniedCountries)$' })) {
            $oc = if ($o.Key -like 'strength:*') { Invoke-EpsOnboardChange -ConnectionString $ConnectionString -Action 'strengths' -Names @($o.Key.Substring(9)) -Actor $Actor -Reason "created for the deployment of $($t.id)" -Log $Log }
                  else { Invoke-EpsOnboardChange -ConnectionString $ConnectionString -Action 'deniedcountries' -Actor $Actor -Reason "created for the deployment of $($t.id)" -Log $Log }
            if ($oc.Result -ne 'ok') { return @{ Result = $(if ($oc.Result -eq 'refused') { 'refused' } else { 'failed' }); Reason = "$($o.Name) could not be created: $($oc.Reason)"; Plan = $plan; Groups = $created } }
            $created += $o.Name
        }
    }
    # names -> ids; the authentication strength by its name
    $body = ConvertTo-Json -InputObject $plan.body -Depth 30 -Compress | ConvertFrom-Json -AsHashtable -Depth 30
    $rs = Resolve-EpsCaEditNames -Body $body -Lookup (Get-EpsCaEditLookup) -Strict
    if (-not $rs.Ok) { return @{ Result = 'refused'; Reason = $rs.Reason; Plan = $plan; Groups = $created } }
    $body = $rs.Body
    $asName = Get-EpsCaV $body 'grantControls.authenticationStrength.displayName'
    if ($asName) {
        $hit = @(Invoke-EpsGraph -Path 'identity/conditionalAccess/authenticationStrength/policies' -All | Where-Object { "$($_.displayName)" -ieq "$asName" })
        if ($hit.Count -ne 1) { return @{ Result = 'refused'; Reason = "the authentication strength '$asName' is $(if ($hit.Count) { 'there more than once' } else { 'not in the tenant (Get started: authentication strengths)' })"; Plan = $plan; Groups = $created } }
        $body.grantControls.authenticationStrength = [ordered]@{ id = "$($hit[0].id)" }
    }
    # the break-glass check on the RESULT, by id (the context read after any group was created)
    $names = @{}; foreach ($k in $rs.Names.Keys) { $names[$k] = $rs.Names[$k] }
    $ctx = Get-EpsCaContext -ConnectionString $ConnectionString -Names $names -Catalog $cat
    $bg = Test-EpsCaBreakGlassExclusion -Policy $body -BreakGlass $ctx.BreakGlass -IsBreakGlassPolicy ([bool]$t.breakGlassPolicy)
    if ("$($body.state)" -notin $script:EpsCaNoBlockStates -and $bg.Ok -ne $true) { return @{ Result = 'refused'; Reason = "the break-glass check refuses it: the new policy $($bg.Text)"; Plan = $plan; Groups = $created } }
    $create = [ordered]@{}; foreach ($k in $script:EpsCaEditTop) { if ($body.Contains($k) -and $null -ne $body[$k]) { $create[$k] = $body[$k] } }
    # UNDO-BACKUP: a deploy changes no policy that is there (its undo turns the new one off); a test next to a policy
    # stores that policy first
    if ($oldLive) {
        $bk = Backup-EpsCaBeforeWrite -ConnectionString $ConnectionString -Policies @($oldLive) -Cause "before the test of $($t.id) $($t.version) next to $($oldLive.displayName)" -Actor $Actor
        if (-not $bk.Ok) { return @{ Result = 'refused'; Reason = "$($bk.Reason) - no policy was created"; Plan = $plan; Groups = $created } }
    }
    # 2.1.146 (DESIGN §15.2b; owner: "dependency to a) prefix naming, b) type of groups c) actual groups are deployed"): THE check, live, right
    # before the write; every group it read must be the one in the policy
    $rdy = Get-EpsDeployReady -ConnectionString $ConnectionString -Module 'CA' -Needs @($plan.needs) -Templates @($t.id) -Live
    if (-not $rdy.Ok) { Save-EpsCaReadyMissing -ConnectionString $ConnectionString -Ready $rdy; return @{ Result = 'refused'; Reason = $rdy.Reason; Plan = $plan } }
    $inBody = @(@(@($create.conditions.users.includeGroups) + @($create.conditions.users.excludeGroups)) | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $odd = @($inBody | Where-Object { $gid = $_; -not @($rdy.Groups | Where-Object { $_.ObjectId -eq $gid }).Count })
    if ($odd.Count -or $inBody.Count -ne @($rdy.Groups).Count) { return @{ Result = 'refused'; Reason = 'the groups in the tenant are not the ones that were checked - read the groups again'; Plan = $plan } }
    & $Log 'Info' "CA $(if ($VersionOf) { "test of $($t.id) $($t.version) next to $($oldLive.displayName)" } else { "deploy of $($t.id) $($t.version)" }): $($plan.displayName) ($Stage), requested by $Actor"
    # THE write: ONE POST that creates the policy
    $new = try { Invoke-EpsGraph -Method 'POST' -Path 'identity/conditionalAccess/policies' -Body ($create | ConvertTo-Json -Depth 30 -Compress) -Lookup { Get-EpsCaPolicyByName -DisplayName "$($create.displayName)" } }   # 2.1.96 A-M2: a 503 / 504 looks the new policy up by its name first
           catch { $rw = Get-EpsCaRefusedWhy -Message "$($_.Exception.Message)" -Catalog $cat; if ($rw) { return @{ Result = 'refused'; Reason = $rw; Plan = $plan; Groups = $created } }
               return @{ Result = 'failed'; Reason = "the tenant refused the new policy: $($_.Exception.Message)$(if ("$_" -match '(?i)403|Authorization|privilege') { ' (the engine needs Policy.ReadWrite.ConditionalAccess - run the install again to grant it)' })"; Plan = $plan; Groups = $created } }
    $newId = "$($new.id)"
    if ($newId -notmatch $script:EpsCaGuidRx) { return @{ Result = 'failed'; Reason = 'the tenant created the policy but did not return its id - read the policy list again'; Plan = $plan; Groups = $created } }
    $now = Wait-EpsCaLivePolicy -PolicyId $newId -Want there
    if (-not $now) { return @{ Result = 'failed'; Reason = "the tenant created the policy ($newId, $Stage) but it could not be read back within $($script:EpsCaReadBackWaitSeconds) s - read the policy list again; then adopt or remove it"; Plan = $plan; NewId = $newId; Groups = $created } }
    $off = @(Get-EpsCaEditReadBack -Now $now -Plan @{ after = $create } -Parts @($create.Keys))
    foreach ($k in (Resolve-EpsCaDirectoryNames -Policies @($now)).GetEnumerator()) { $names[$k.Key] = $k.Value }
    $review = Get-EpsCaReview -Policy $now -Names $names -Ctx $ctx -Catalog $cat
    $after = [ordered]@{ policyId = $newId; displayName = "$($now.displayName)"; state = "$($now.state)"; stage = $review.stage; template = "$($t.id) $($t.version)"; status = 'Adopted'; groupsCreated = @($created) }
    $before = if ($VersionOf) { [ordered]@{ versionOf = $VersionOf; displayName = "$($oldLive.displayName)"; version = "$($ad.TemplateVersion)" } } else { [ordered]@{ template = "$($t.id) $($t.version)" } }
    [void](Save-EpsCaPolicyRecord -ConnectionString $ConnectionString -PolicyId ([guid]$newId) -Now $now -Before $null -Review $review -NameRows $names -From 'Template' -To $Stage `
        -ResultText "$($t.id) $($t.version)$(if ($VersionOf) { " - a test next to $($oldLive.displayName)" })$(if ($created.Count) { "; groups created first: $($created -join ', ')" })$(if ($off.Count) { ' - ' + ($off -join '; ') })" -Differs ([bool]$off.Count) `
        -Actor $Actor -Reason $Reason -Create -TemplateId "$($t.id)" -TemplateVersion "$($t.version)" -JournalAction 'Create' -JournalBefore $before -JournalAfter $after)
    if ($VersionOf) {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ t = "$($t.id)"; o = [guid]$VersionOf; n = [guid]$newId; ov = $(if ($ad.TemplateVersion -is [DBNull]) { [DBNull]::Value } else { "$($ad.TemplateVersion)" }); nv = "$($t.version)"; by = $Actor; rs = $Reason } `
            -Query "INSERT INTO eps.CaVersionPair (TemplateId, OldPolicyId, NewPolicyId, OldVersion, NewVersion, Status, CreatedBy, Reason) VALUES (@t, @o, @n, @ov, @nv, 'Testing', @by, @rs)")
    }
    if ($off.Count) { & $Log 'Warning' "  created, but the policy as read back differs from the plan: $($off -join '; ')" }
    @{ Result = 'ok'; Plan = $plan; NewId = $newId; Before = $before; After = $after; Groups = @($created); Verified = (-not $off.Count); Differs = @($off) }
}

function Invoke-EpsCaPairPatch {
    # the PATCH of ONE policy of a version pair (a promote, a roll back) - its only caller is Invoke-EpsCaVersionPair
    param([Parameter(Mandatory)][string]$PolicyId, [Parameter(Mandatory)]$Patch)
    [void](Invoke-EpsGraph -Method 'PATCH' -Path "identity/conditionalAccess/policies/$PolicyId" -Body ($Patch | ConvertTo-Json -Depth 30 -Compress))
}

function Remove-EpsCaPolicyById {
    # the DELETE of ONE policy that is off - an old version that was promoted away (Invoke-EpsCaRemoveOldVersion) or one
    # picked for Remove policies (Invoke-EpsCaRemovePolicies); those two are its only callers
    param([Parameter(Mandatory)][string]$PolicyId)
    [void](Invoke-EpsGraph -Method 'DELETE' -Path "identity/conditionalAccess/policies/$PolicyId")
}

function Get-EpsCaPairLive {
    # the pair a policy is in, and both policies read LIVE, checked against what the operator looked at
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId, [string]$ExpectedOld, [string]$ExpectedNew, [switch]$OldOnly)
    $pair = Get-EpsCaVersionPair -ConnectionString $ConnectionString -PolicyId $PolicyId
    if (-not $pair) { return @{ Result = 'refused'; Reason = 'this policy has no version under test' } }
    $old = Get-EpsCaLivePolicy -PolicyId "$($pair.OldPolicyId)"
    $new = if ($OldOnly) { $null } else { Get-EpsCaLivePolicy -PolicyId "$($pair.NewPolicyId)" }
    if (-not $old -or (-not $OldOnly -and -not $new)) { return @{ Result = 'missing'; Reason = "the $(if (-not $old) { 'old' } else { 'new' }) version is no longer in the tenant" } }
    if (-not $ExpectedOld -or $ExpectedOld -ne (Get-EpsCaBodyHash $old) -or (-not $OldOnly -and (-not $ExpectedNew -or $ExpectedNew -ne (Get-EpsCaBodyHash $new)))) { return @{ Result = 'changed'; Reason = 'a policy of the pair is not the one you looked at (it changed since the last read) - read the list again and look again' } }
    @{ Result = 'ok'; Pair = $pair; Old = $old; New = $new }
}

function Invoke-EpsCaVersionPair {
    <#
      Promote or Roll back the version pair ONE policy is in (the operator's request, applied by the engine):
        Promote   the new version to Prod (the template's Prod targets, on, CAnnn-Prod-<rest>) FIRST, then the old one OFF
                  (CAnnn-<its version>-<rest>) and kept - how it was is recorded for a roll back
        Rollback  the old one back as it was before the promote FIRST, then the new one OFF
      Both policies read LIVE and refused when one is not what the operator looked at; the break-glass check on the result
      of the one turned on; each PATCH read back; both recorded; the pair's status changes. When the second PATCH fails, the
      first stays (two policies on is safe; none on is not) and the answer says so.
      Returns @{ Result = ok | partial | missing | changed | refused | failed; Reason; Plan; Before; After; Verified; Differs }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId, [Parameter(Mandatory)][ValidateSet('Promote', 'Rollback')][string]$Action,
          [string]$ExpectedOld, [string]$ExpectedNew, [Parameter(Mandatory)][string]$Actor, [string]$Reason, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" })
    $lv = Get-EpsCaPairLive -ConnectionString $ConnectionString -PolicyId $PolicyId -ExpectedOld $ExpectedOld -ExpectedNew $ExpectedNew
    if ($lv.Result -ne 'ok') { return $lv }
    $pair = $lv.Pair; $old = $lv.Old; $new = $lv.New
    $xo = Get-EpsCaEditContext -ConnectionString $ConnectionString -Live $old
    $xn = Get-EpsCaEditContext -ConnectionString $ConnectionString -Live $new
    $sp = $null; $rs = $null
    if ($Action -eq 'Promote') {
        $sp = Get-EpsCaPromoteStagePlan -New $new -NewReview $xn.Review -TemplateId "$($pair.TemplateId)" -Ctx $xn.Ctx -Names $xn.Names -Catalog $xn.Catalog
        if ($sp.ok) { $rs = Resolve-EpsCaStageIds -Plan $sp -Ctx $xn.Ctx; if (-not $rs.Ok) { return @{ Result = 'refused'; Reason = $rs.Reason } }; foreach ($k in $rs.Names.Keys) { $xn.Names[$k] = $rs.Names[$k] } }
    }
    $plan = Get-EpsCaPairPlan -Action $Action -Pair $pair -Old $old -New $new -NewStagePlan $sp -Catalog $xn.Catalog
    # 2.1.154 review A D1: the same guard at the write - a Roll back of a passkey version while an ON policy still excludes its group
    if ($Action -eq 'Rollback' -and $plan.ok) { $g0 = Get-EpsCaPasskeyGuardReason -TemplateId "$($pair.TemplateId)" -Ctx $xn.Ctx -Catalog $xn.Catalog; if ($g0) { return @{ Result = 'refused'; Reason = $g0; Plan = $plan } } }
    if (-not $plan.ok) { return @{ Result = 'refused'; Reason = $plan.reason; Plan = $plan } }
    $users = { param($live, $set) $u = [ordered]@{}; $cur = Get-EpsCaV $live 'conditions.users'; foreach ($k in @($cur.Keys)) { if ("$k" -notlike '@odata*' -and $null -ne $cur[$k]) { $u[$k] = $cur[$k] } }; foreach ($p in @($set.Keys)) { $u[($p -split '\.')[-1]] = @($set[$p]) }; $u }
    # the one turned ON first, then the one turned OFF
    if ($Action -eq 'Promote') {
        $onId = "$($pair.NewPolicyId)"; $onLive = $new; $onX = $xn; $offId = "$($pair.OldPolicyId)"; $offLive = $old; $offX = $xo
        $onPatch = [ordered]@{ displayName = $plan.new.displayNameAfter; state = $plan.new.stateAfter }
        if ($rs -and $rs.Set.Count) { $onPatch.conditions = [ordered]@{ users = (& $users $new $rs.Set) } }
        $offPatch = $plan.old.patch
        $oldBefore = [ordered]@{ displayName = "$($old.displayName)"; state = "$($old.state)"; users = (& $users $old @{}) }
    } else {
        $onId = "$($pair.OldPolicyId)"; $onLive = $old; $onX = $xo; $offId = "$($pair.NewPolicyId)"; $offLive = $new; $offX = $xn
        $onPatch = $plan.old.patch; $offPatch = $plan.new.patch; $oldBefore = $null
    }
    $onAfter = ConvertTo-Json -InputObject $onLive -Depth 30 -Compress | ConvertFrom-Json -AsHashtable -Depth 30
    foreach ($k in @($onPatch.Keys)) { if ($k -eq 'conditions') { $onAfter.conditions.users = $onPatch.conditions.users } else { $onAfter[$k] = $onPatch[$k] } }
    $bg = Test-EpsCaBreakGlassExclusion -Policy $onAfter -BreakGlass $onX.Ctx.BreakGlass -IsBreakGlassPolicy $onX.IsBreakGlassPolicy
    if ("$($onAfter.state)" -notin $script:EpsCaNoBlockStates -and $bg.Ok -ne $true) { return @{ Result = 'refused'; Reason = "the break-glass check refuses it: $($onAfter.displayName) $($bg.Text)"; Plan = $plan } }
    $bk = Backup-EpsCaBeforeWrite -ConnectionString $ConnectionString -Policies @($old, $new) -Cause "before the $($Action.ToLower()) of $($pair.TemplateId) ($($pair.OldVersion) / $($pair.NewVersion))" -Actor $Actor
    if (-not $bk.Ok) { return @{ Result = 'refused'; Reason = "$($bk.Reason) - nothing was changed"; Plan = $plan } }
    # 2.1.146: a promote that gives the new version a new group (its Prod target) needs it there first; a roll back is never stopped by this
    if ($Action -eq 'Promote') {
        $rdy = Get-EpsCaStageReady -ConnectionString $ConnectionString -Plan $sp -Live
        if ($rdy -and -not $rdy.Ok) { Save-EpsCaReadyMissing -ConnectionString $ConnectionString -Ready $rdy; return @{ Result = 'refused'; Reason = "$($rdy.Reason) - nothing was changed"; Plan = $plan } }
    }
    # CA-TEMPLATES left-over (V1-PARITY, CAnnn.ps1 Dynamic_Using_Tags): both versions share the template's dynamic pilot
    # group - it takes the rule of the stage the one turned ON ends in (a promote = Prod: the rule paused; a roll back =
    # the old version's stage again) FIRST, as a stage move does; refused, both policies untouched, when it cannot
    if (Get-Command Set-EpsPilotGroupForStage -ErrorAction SilentlyContinue) {
        $pgTo = if ($Action -eq 'Promote') { 'Prod' } else { "$((Get-EpsCaReview -Policy $onAfter -Names $onX.Names -Ctx $onX.Ctx -Catalog $onX.Catalog).stage)" }
        $pgArgs = Get-EpsCaPilotGroupArgs -ConnectionString $ConnectionString -Policy $onLive -Plan $sp -TemplateId "$($pair.TemplateId)" -Names $onX.Names -Ctx $onX.Ctx
        $pg = Set-EpsPilotGroupForStage -ConnectionString $ConnectionString -TemplateId "$($pair.TemplateId)" -To $pgTo -Actor $Actor -Reason $Reason -Log $Log @pgArgs
        # 2.1.146 (owner: a roll back is never blocked): the pilot group's rule could not be set = said in the log, the old version goes on
        if ($Action -eq 'Rollback' -and $pg.Result -in 'refused', 'failed') { & $Log 'Warning' "  the pilot group keeps its rule: $($pg.Reason)" }
        elseif ($pg.Result -in 'refused', 'failed') { return @{ Result = 'refused'; Reason = "the pilot group: $($pg.Reason) - nothing was changed"; Plan = $plan } }
    }
    & $Log 'Info' "CA version $($Action.ToLower()) $($pair.TemplateId) ($($pair.OldVersion) / $($pair.NewVersion)): on $($onPatch.displayName), off $($offPatch.displayName), requested by $Actor"
    $fail = { param($e) "the tenant refused it: $($e.Exception.Message)$(if ("$e" -match '(?i)403|Authorization|privilege') { ' (the engine needs Policy.ReadWrite.ConditionalAccess - run the install again to grant it)' })" }
    try { Invoke-EpsCaPairPatch -PolicyId $onId -Patch $onPatch } catch { return @{ Result = 'failed'; Reason = "$(& $fail $_) - nothing was changed"; Plan = $plan } }
    $offErr = $null
    try { Invoke-EpsCaPairPatch -PolicyId $offId -Patch $offPatch } catch { $offErr = & $fail $_ }
    # read back and record both
    $out = @{}
    foreach ($side in @(@{ Id = $onId; Live = $onLive; X = $onX; Patch = $onPatch; On = $true }, @{ Id = $offId; Live = $offLive; X = $offX; Patch = $offPatch; On = $false })) {
        if (-not $side.On -and $offErr) { continue }
        $now = Get-EpsCaLivePolicy -PolicyId $side.Id
        $d = [System.Collections.Generic.List[string]]::new()
        if ("$($now.state)" -ne "$($side.Patch.state)") { $d.Add("state is $($now.state)") }
        if ("$($now.displayName)" -cne "$($side.Patch.displayName)") { $d.Add("name is $($now.displayName)") }
        $rv = Get-EpsCaReview -Policy $now -Names $side.X.Names -Ctx $side.X.Ctx -Catalog $side.X.Catalog
        $isNew = $side.Id -eq "$($pair.NewPolicyId)"
        $txt = switch ("$Action|$isNew") { 'Promote|True' { "promoted: $($pair.NewVersion) replaces $($pair.OldVersion) ($($old.displayName))" } 'Promote|False' { "replaced by $($pair.NewVersion) ($($plan.new.displayNameAfter)) - off, kept for a roll back" } 'Rollback|False' { "rolled back: $($pair.OldVersion) on again as before the promote" } default { "rolled back: off, $($pair.OldVersion) is on again" } }
        [void](Save-EpsCaPolicyRecord -ConnectionString $ConnectionString -PolicyId ([guid]$side.Id) -Now $now -Before $side.Live -Review $rv -NameRows $side.X.Names -From "$($side.X.Review.stage)" -To $(if ($side.On) { "$($rv.stage)" } else { 'Disabled' }) `
            -ResultText "$txt$(if ($d.Count) { ' - ' + ($d -join '; ') })" -Differs ([bool]$d.Count) -Actor $Actor -Reason $Reason `
            -JournalBefore ([ordered]@{ displayName = "$($side.Live.displayName)"; state = "$($side.Live.state)"; stage = "$($side.X.Review.stage)" }) -JournalAfter ([ordered]@{ displayName = "$($now.displayName)"; state = "$($now.state)"; stage = "$($rv.stage)"; action = $Action }))
        $out[$(if ($side.On) { 'on' } else { 'off' })] = @{ displayName = "$($now.displayName)"; state = "$($now.state)"; stage = "$($rv.stage)"; differs = @($d) }
    }
    $status = if ($Action -eq 'Promote') { 'Promoted' } else { 'RolledBack' }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [long]$pair.PairId; s = $status; ob = $(if ($oldBefore) { $oldBefore | ConvertTo-Json -Compress -Depth 30 } else { [DBNull]::Value }); by = $Actor; rs = $Reason } `
        -Query 'UPDATE eps.CaVersionPair SET Status = @s, OldBeforeJson = COALESCE(@ob, OldBeforeJson), ChangedBy = @by, ChangedAtUtc = SYSUTCDATETIME(), Reason = @rs WHERE PairId = @id')
    $differs = @(@($out.on.differs) + @($out.off.differs) | Where-Object { $_ })
    $before = [ordered]@{ pair = "$($pair.PairId)"; status = "$($pair.Status)"; on = "$($onLive.displayName) ($($onLive.state))"; off = "$($offLive.displayName) ($($offLive.state))" }
    $after = [ordered]@{ pair = "$($pair.PairId)"; status = $status; on = $out.on; off = $out.off }
    if ($offErr) { & $Log 'Warning' "  $($onPatch.displayName) is on; $($offLive.displayName) could NOT be turned off: $offErr"; return @{ Result = 'partial'; Reason = "$($onPatch.displayName) is on, but $($offLive.displayName) could not be turned off ($offErr) - both are on; turn it off with Edit or Disable"; Plan = $plan; Before = $before; After = $after } }
    @{ Result = 'ok'; Plan = $plan; Before = $before; After = $after; Verified = (-not $differs.Count); Differs = $differs }
}

function Invoke-EpsCaRemoveOldVersion {
    <#
      DELETES the old version of a promoted pair (the operator's request, applied by the engine; never part of a promote):
      the pair promoted, the old policy read LIVE, exactly the one he looked at (-ExpectedOld), OFF, and its name typed to
      confirm (-Confirm). ONE DELETE; read back (gone); its record released, its history and the journal written, the pair
      Removed. Returns @{ Result = ok | missing | changed | refused | failed; Reason; Before; After }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId, [string]$ExpectedOld, [string]$Confirm,
          [Parameter(Mandatory)][string]$Actor, [string]$Reason, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" })
    $lv = Get-EpsCaPairLive -ConnectionString $ConnectionString -PolicyId $PolicyId -ExpectedOld $ExpectedOld -OldOnly
    if ($lv.Result -ne 'ok') { return $lv }
    $pair = $lv.Pair; $old = $lv.Old
    $plan = Get-EpsCaPairPlan -Action 'Remove' -Pair $pair -Old $old
    if (-not $plan.ok) { return @{ Result = 'refused'; Reason = $plan.reason; Plan = $plan } }
    if ("$Confirm".Trim() -cne "$($old.displayName)") { return @{ Result = 'refused'; Reason = "type the old version's name exactly to confirm ($($old.displayName))"; Plan = $plan } }
    $oldId = "$($pair.OldPolicyId)"
    $bk = Backup-EpsCaBeforeWrite -ConnectionString $ConnectionString -Policies @($old) -Cause "before the removal of the old version $($old.displayName)" -Actor $Actor
    if (-not $bk.Ok) { return @{ Result = 'refused'; Reason = "$($bk.Reason) - nothing was deleted"; Plan = $plan } }
    & $Log 'Info' "CA remove of the old version $($old.displayName) ($($pair.TemplateId) $($pair.OldVersion), replaced by $($pair.NewVersion)), requested by $Actor"
    try { Remove-EpsCaPolicyById -PolicyId $oldId } catch { return @{ Result = 'failed'; Reason = "the tenant refused the delete: $($_.Exception.Message)$(if ("$_" -match '(?i)403|Authorization|privilege') { ' (the engine needs Policy.ReadWrite.ConditionalAccess - run the install again to grant it)' })"; Plan = $plan } }
    $gone = $null -eq (Get-EpsCaLivePolicy -PolicyId $oldId)
    $before = [ordered]@{ policyId = $oldId; displayName = "$($old.displayName)"; state = "$($old.state)"; version = "$($pair.OldVersion)" }
    $after = [ordered]@{ deleted = $gone; replacedBy = "$($pair.NewPolicyId)"; version = "$($pair.NewVersion)" }
    $p = @{ p = [guid]$oldId; n = "$($old.displayName)"; bj = ($old | ConvertTo-Json -Compress -Depth 30); res = $(if ($gone) { 'applied' } else { 'applied, differs' }); rt = $(if ($gone) { "deleted: replaced by $($pair.NewVersion)" } else { 'deleted, but it is still read in the tenant' }); by = $Actor; rs = $Reason; id = [long]$pair.PairId
            rr = "deleted from the tenant: replaced by $($pair.NewVersion)$(if ($Reason) { " - $Reason" })" } +
         (New-EpsJournalParameters -Actor $Actor -Entity 'CaPolicy' -Key $oldId -Action 'Delete' -Before ($before | ConvertTo-Json -Compress) -After ($after | ConvertTo-Json -Compress))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.CaPolicy WHERE PolicyId = @p;
UPDATE eps.CaAdoption SET Status = 'Released', ReleasedBy = @by, ReleasedAtUtc = SYSUTCDATETIME(), ReleaseReason = LEFT(@rr, 1000) WHERE PolicyId = @p AND Status = 'Adopted';
INSERT INTO eps.CaStageMove (PolicyId, DisplayName, FromStage, ToStage, BeforeJson, AfterJson, Result, ResultText, RequestedBy, Reason) VALUES (@p, @n, 'Disabled', 'Removed', @bj, '{}', @res, LEFT(@rt, 2000), @by, @rs);
UPDATE eps.CaVersionPair SET Status = 'Removed', ChangedBy = @by, ChangedAtUtc = SYSUTCDATETIME(), Reason = @rs WHERE PairId = @id;
$(Get-EpsJournalSql)
COMMIT;
"@)
    if (-not $gone) { & $Log 'Warning' "  deleted, but $($old.displayName) is still read in the tenant" }
    @{ Result = 'ok'; Plan = $plan; Before = $before; After = $after; Verified = $gone }
}

function Invoke-EpsCaRemovePolicies {
    <#
      "Remove policies" (CA-TEMPLATES left-over = v1's optional "REMOVE CA POLICIES" block, E-CM L984-1003): DELETES the
      picked policies, or those whose name is like a pattern - ONLY policies that are OFF (the operator's request, applied by
      the engine; SuperAdmin, a reason):
        1. the plan made again from the last read (Get-EpsCaRemovePlanFromStore); -Confirm must be exactly its "DELETE <n>"
        2. each policy read LIVE: gone = skipped; not the one he looked at (-Expected hash) or not OFF any more = refused
        3. ONE backup of every policy about to go, BEFORE any delete (none = nothing deleted)
        4. ONE DELETE per policy (Remove-EpsCaPolicyById, the pinned write), read back (gone), its record removed, an adopted
           one released, its history ('Disabled -> Removed') and the journal written
      Returns @{ Result = ok | partial | refused; Reason; Items; Text }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$PolicyIds = @(), [string]$Pattern, [hashtable]$Expected = @{}, [string]$Confirm,
          [Parameter(Mandatory)][string]$Actor, [string]$Reason, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" })
    $plan = Get-EpsCaRemovePlanFromStore -ConnectionString $ConnectionString -PolicyIds $PolicyIds -Pattern $Pattern
    if (-not $plan.ok) { return @{ Result = 'refused'; Reason = $plan.reason; Items = @($plan.items) } }
    if ("$Confirm".Trim() -cne $plan.confirm) { return @{ Result = 'refused'; Reason = "type $($plan.confirm) exactly to confirm (the number of policies the plan removes now)"; Items = @($plan.items) } }
    $out = [System.Collections.Generic.List[object]]::new(); $go = [System.Collections.Generic.List[object]]::new()
    foreach ($it in @($plan.items | Where-Object { $_.ok })) {
        $res = [ordered]@{ policyId = $it.policyId; displayName = $it.displayName; result = 'refused'; text = $null }; $out.Add($res)
        $live = Get-EpsCaLivePolicy -PolicyId $it.policyId
        if (-not $live) { $res.result = 'gone'; $res.text = 'no longer in the tenant'; continue }
        $exp = "$($Expected[$it.policyId])"; if (-not $exp) { $exp = "$($Expected[$it.policyId.ToLowerInvariant()])" }
        if (-not $exp -or $exp -ne (Get-EpsCaBodyHash $live)) { $res.text = 'the policy in the tenant is not the one you looked at (it changed since the last read) - read the list again'; continue }
        if ("$($live.state)" -ne 'disabled') { $res.text = "it is $($live.state) now - only a policy that is OFF is removed"; continue }
        $go.Add(@{ Res = $res; Live = $live; Item = $it })
    }
    if ($go.Count) {
        $bk = Backup-EpsCaBeforeWrite -ConnectionString $ConnectionString -Policies @($go | ForEach-Object { $_.Live }) -Cause "before Remove policies ($($go.Count)$(if ($plan.pattern) { ", name like '$($plan.pattern)'" }))" -Actor $Actor
        if (-not $bk.Ok) { foreach ($g in $go) { $g.Res.text = "$($bk.Reason) - nothing was deleted" }; $go.Clear() }
    }
    foreach ($g in $go) {
        $id = "$($g.Item.policyId)"; $live = $g.Live; $res = $g.Res
        & $Log 'Info' "CA remove: $($live.displayName) (off), requested by $Actor"
        try { Remove-EpsCaPolicyById -PolicyId $id } catch { $res.result = 'failed'; $res.text = "the tenant refused the delete: $($_.Exception.Message)$(if ("$_" -match '(?i)403|Authorization|privilege') { ' (the engine needs Policy.ReadWrite.ConditionalAccess - run the install again to grant it)' })"; continue }
        $gone = $null -eq (Wait-EpsCaLivePolicy -PolicyId $id -Want gone)
        $p = @{ p = [guid]$id; n = "$($live.displayName)"; bj = ($live | ConvertTo-Json -Compress -Depth 30); res = $(if ($gone) { 'applied' } else { 'applied, differs' }); rt = $(if ($gone) { 'deleted (Remove policies)' } else { 'deleted, but it is still read in the tenant' }); by = $Actor; rs = $Reason
                rr = "deleted from the tenant (Remove policies)$(if ($Reason) { " - $Reason" })" } +
             (New-EpsJournalParameters -Actor $Actor -Entity 'CaPolicy' -Key $id -Action 'Delete' -Before ([ordered]@{ policyId = $id; displayName = "$($live.displayName)"; state = "$($live.state)" } | ConvertTo-Json -Compress) -After ([ordered]@{ deleted = $gone; pattern = $plan.pattern } | ConvertTo-Json -Compress))
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.CaPolicy WHERE PolicyId = @p;
UPDATE eps.CaAdoption SET Status = 'Released', ReleasedBy = @by, ReleasedAtUtc = SYSUTCDATETIME(), ReleaseReason = LEFT(@rr, 1000) WHERE PolicyId = @p AND Status = 'Adopted';
INSERT INTO eps.CaStageMove (PolicyId, DisplayName, FromStage, ToStage, BeforeJson, AfterJson, Result, ResultText, RequestedBy, Reason) VALUES (@p, @n, 'Disabled', 'Removed', @bj, '{}', @res, LEFT(@rt, 2000), @by, @rs);
$(Get-EpsJournalSql)
COMMIT;
"@)
        $res.result = $(if ($gone) { 'deleted' } else { 'deleted, differs' }); $res.text = $(if ($gone) { 'deleted' } else { 'deleted, but it is still read in the tenant' })
    }
    $done = @($out | Where-Object { "$($_.result)" -like 'deleted*' }).Count; $bad = @($out | Where-Object { $_.result -in 'refused', 'failed' }).Count
    @{ Result = $(if ($bad -and $done) { 'partial' } elseif ($bad) { 'refused' } else { 'ok' }); Reason = (@($out | Where-Object { $_.result -in 'refused', 'failed' } | ForEach-Object { "$($_.displayName): $($_.text)" }) -join '; '); Items = @($out)
       Text = "$done deleted$(if (@($out | Where-Object result -eq 'gone').Count) { ", $(@($out | Where-Object result -eq 'gone').Count) already gone" })$(if ($bad) { ", $bad not deleted: " + (@($out | Where-Object { $_.result -in 'refused', 'failed' } | ForEach-Object { "$($_.displayName) ($($_.text))" }) -join '; ') })" }
}

# ---- UNDO-BACKUP (owner 2026-11-05: "i need to have both a new feature Undo + another new feature backup/restore. look at
# how PIM does it"; "it must work for both ca policies + tagging so i can recover"; "always 100% opeator controlled"):
# a restore from a backup, and the undo of one change in a policy's history, are the SAME action - put a body that is
# stored back - under the rules of every write here: a SuperAdmin's request (a reason, applied by the engine), each
# policy read LIVE and refused when it is not the one the operator looked at, the break-glass check on the RESULT
# (refused, never fixed), a backup of the policy as it is BEFORE the write, ONE write per policy, read back, recorded
# and journaled. Two more writes, pinned in tests/Test-EpsNoCaWrite.ps1: the PATCH of a policy that is there (only the
# parts that differ) and the POST that creates a policy that is gone - ALWAYS OFF. Each has one caller,
# Invoke-EpsCaRestore, which only the restore and the undo routes call. No job, schedule, tick, monitor or retry.

function Set-EpsCaPolicyFromBackup {
    # the PATCH of ONE policy back to a stored body (the parts that differ) - its only caller is Invoke-EpsCaRestore
    param([Parameter(Mandatory)][string]$PolicyId, [Parameter(Mandatory)]$Patch)
    [void](Invoke-EpsGraph -Method 'PATCH' -Path "identity/conditionalAccess/policies/$PolicyId" -Body ($Patch | ConvertTo-Json -Depth 30 -Compress))
}

function New-EpsCaPolicyFromBackup {
    # the POST that creates ONE policy again from a stored body, OFF - its only caller is Invoke-EpsCaRestore
    param([Parameter(Mandatory)]$Create)
    Invoke-EpsGraph -Method 'POST' -Path 'identity/conditionalAccess/policies' -Body ($Create | ConvertTo-Json -Depth 30 -Compress) -Lookup { Get-EpsCaPolicyByName -DisplayName "$($Create.displayName)" }   # 2.1.96 A-M2
}

function Invoke-EpsCaRestore {
    <#
      Puts stored bodies back, ONE policy at a time (the operator's request, applied by the engine):
        -Items  @{ PolicyId; Expected (the review hash he saw; needed when the policy is there); Body (the stored policy:
                a backup's copy, or its body before a change); Mode = Restore | Off (the undo of a copy / a deploy) }
        1. the policy read LIVE; there and not the one he looked at = refused (that one only)
        2. the plan (Get-EpsCaRestorePlan): a PATCH of only the parts that differ; gone = created again OFF with a name no
           policy has; the break-glass check on the result; nothing to change = left as it is
        3. a backup of the policy as it is, BEFORE the write (none = refused)
        4. ONE write; read back; recorded (the policy, the history '<stage> -> Restored', the journal; a policy created
           again is ADOPTED, as a copy is)
      Returns @{ Result = ok | partial | refused; Items (per policy: policyId; displayName; result; text); Done; Text }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Items = @(), [Parameter(Mandatory)][string]$Source,
          [Parameter(Mandatory)][string]$Actor, [string]$Reason, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" })
    $out = [System.Collections.Generic.List[object]]::new()
    $existing = $null
    foreach ($it in @($Items)) {
        if ($null -eq $it) { continue }
        $pid0 = "$($it.PolicyId)"; $mode = if ("$($it.Mode)" -eq 'Off') { 'Off' } else { 'Restore' }
        $res = [ordered]@{ policyId = $pid0; displayName = $(if ($it.Body) { "$($it.Body.displayName)" }); result = 'refused'; text = $null }
        $out.Add($res)
        $live = if ($pid0 -match $script:EpsCaGuidRx) { Get-EpsCaLivePolicy -PolicyId $pid0 } else { $null }
        if ($live) {
            $res.displayName = "$($live.displayName)"
            if (-not "$($it.Expected)" -or "$($it.Expected)" -ne (Get-EpsCaBodyHash $live)) { $res.result = 'changed'; $res.text = 'the policy in the tenant is not the one you looked at (it changed since the last read) - read the list again and look again'; continue }
        }
        # 2.1.135 CA-PUTBACK-1: "Put back" (-Items PutBackOf = the recorded body) - only a policy that is THERE; its body is made
        # from the policy as read LIVE now (Get-EpsCaPutBackBody), then planned and checked like every restore
        if ($null -ne $it.PutBackOf) {
            if (-not $live) { $res.result = 'missing'; $res.text = 'the policy is no longer in the tenant - nothing was changed (a policy that is gone is put back from Backups)'; continue }
            $it.Body = Get-EpsCaPutBackBody -Live $live -Baseline $it.PutBackOf; $res.displayName = "$($live.displayName)"
        }
        if ($mode -eq 'Restore' -and -not $live -and $null -eq $existing) { $existing = @(Invoke-EpsGraph -Path 'identity/conditionalAccess/policies?$select=id,displayName' -All | ForEach-Object { "$($_.displayName)" }) }
        $x = Get-EpsCaEditContext -ConnectionString $ConnectionString -Live $(if ($live) { $live } else { $it.Body })
        $plan = Get-EpsCaRestorePlan -Backup $it.Body -Current $live -Mode $mode -BreakGlass $x.Ctx.BreakGlass -IsBreakGlassPolicy $x.IsBreakGlassPolicy -Names $x.Names -ExistingNames @($existing) -PolicyId $pid0
        if (-not $plan.ok) { $res.text = $plan.reason; continue }
        if ($plan.action -eq 'none') { $res.result = 'same'; $res.text = $plan.reason; continue }
        # 2.1.155 (the 2.1.154 security review's guard gap): the passkey guard on the Undo (and every put-back of a stored body) - a passkey
        # policy is not turned off / moved off Prod / its group taken out while an ON policy still excludes its registration-based group
        if ($live -and $plan.action -eq 'patch') { $g0 = Get-EpsCaPasskeyChangeGuardReason -TemplateId "$($x.Review.templateId)" -Before $live -Patch $plan.patch -Ctx $x.Ctx -Names $x.Names -Catalog $x.Catalog; if ($g0) { $res.text = $g0; continue } }
        if ($live) {
            $bk = Backup-EpsCaBeforeWrite -ConnectionString $ConnectionString -Policies @($live) -Cause "before $Source of $($live.displayName)" -Actor $Actor
            if (-not $bk.Ok) { $res.text = "$($bk.Reason) - not changed"; continue }
        }
        $fail = { param($e) "the tenant refused it: $($e.Exception.Message)$(if ("$e" -match '(?i)403|Authorization|privilege') { ' (the engine needs Policy.ReadWrite.ConditionalAccess - run the install again to grant it)' })" }
        if ($plan.action -eq 'patch') {
            & $Log 'Info' "CA $Source`: $($live.displayName) ($(@($plan.patch.Keys) -join ', ')), requested by $Actor"
            try { Set-EpsCaPolicyFromBackup -PolicyId $pid0 -Patch $plan.patch } catch { $res.result = 'failed'; $res.text = & $fail $_; continue }
            $now = Get-EpsCaLivePolicy -PolicyId $pid0
            $off = @(Get-EpsCaEditReadBack -Now $now -Plan @{ after = $plan.patch } -Parts @($plan.patch.Keys))
            $rv = Get-EpsCaReview -Policy $now -Names $x.Names -Ctx $x.Ctx -Catalog $x.Catalog
            [void](Save-EpsCaPolicyRecord -ConnectionString $ConnectionString -PolicyId ([guid]$pid0) -Now $now -Before $live -Review $rv -NameRows $x.Names -From "$($x.Review.stage)" -To 'Restored' `
                -ResultText "$Source`: $(@($plan.patch.Keys) -join ', ')$(if ($off.Count) { ' - ' + ($off -join '; ') })" -Differs ([bool]$off.Count) -Actor $Actor -Reason $Reason `
                -JournalBefore ([ordered]@{ displayName = "$($live.displayName)"; state = "$($live.state)"; stage = "$($x.Review.stage)" }) -JournalAfter ([ordered]@{ displayName = "$($now.displayName)"; state = "$($now.state)"; stage = "$($rv.stage)"; restored = $Source; parts = @($plan.patch.Keys) }))
            $res.result = $(if ($off.Count) { 'applied, differs' } else { 'applied' }); $res.displayName = "$($now.displayName)"; $res.text = "$($plan.stateBefore) -> $($now.state); changed: $(@($plan.patch.Keys) -join ', ')"
            continue
        }
        # created again, OFF
        & $Log 'Info' "CA $Source`: $($plan.displayName) created again (off), requested by $Actor"
        $new = try { New-EpsCaPolicyFromBackup -Create $plan.create } catch { $res.result = 'failed'; $res.text = & $fail $_; continue }
        $newId = "$($new.id)"
        if ($newId -notmatch $script:EpsCaGuidRx) { $res.result = 'failed'; $res.text = 'the tenant created the policy but did not return its id - read the policy list again'; continue }
        $now = Get-EpsCaLivePolicy -PolicyId $newId
        $off = @(Get-EpsCaEditReadBack -Now $now -Plan @{ after = $plan.create } -Parts @($plan.create.Keys))
        $rv = Get-EpsCaReview -Policy $now -Names $x.Names -Ctx $x.Ctx -Catalog $x.Catalog
        [void](Save-EpsCaPolicyRecord -ConnectionString $ConnectionString -PolicyId ([guid]$newId) -Now $now -Before $null -Review $rv -NameRows $x.Names -From 'Backup' -To 'Initial' `
            -ResultText "$Source`: created again, off (it was $pid0)$(if ($off.Count) { ' - ' + ($off -join '; ') })" -Differs ([bool]$off.Count) -Actor $Actor -Reason $Reason `
            -Create -TemplateId "$($rv.templateId)" -TemplateVersion "$($rv.templateVersion)" -JournalAction 'Create' -JournalBefore ([ordered]@{ policyId = $pid0; gone = $true }) -JournalAfter ([ordered]@{ policyId = $newId; displayName = "$($now.displayName)"; state = "$($now.state)"; restored = $Source; status = 'Adopted' }))
        $res.result = $(if ($off.Count) { 'applied, differs' } else { 'applied' }); $res.policyId = $newId; $res.displayName = "$($now.displayName)"; $res.text = "created again, OFF (it was $pid0) - adopted; move it through the stages when it is ready"
    }
    $done = @($out | Where-Object { "$($_.result)" -like 'applied*' }).Count
    $bad = @($out | Where-Object { "$($_.result)" -notlike 'applied*' -and $_.result -ne 'same' }).Count
    @{ Result = $(if ($bad -and $done) { 'partial' } elseif ($bad) { 'refused' } else { 'ok' }); Items = @($out); Done = $done
       Text = "$done put back, $(@($out | Where-Object result -eq 'same').Count) already as stored, $bad not changed$(if ($bad) { ': ' + (@($out | Where-Object { "$($_.result)" -notlike 'applied*' -and $_.result -ne 'same' } | ForEach-Object { "$($_.displayName) ($($_.text))" }) -join '; ') })" }
}

# ---- 2.1.94 Targeting (TARGETING-ADJUSTMENTS item 13) ---------------------------------------------------------------------
function Undo-EpsCaStagePilotGroup {
    <#
      item 13 B: the stage move rewrote the dynamic pilot group's rule FIRST; when the policy's PATCH then fails, the rule
      is put back through the SAME step (-SetPilot: the stage move's one call of Set-EpsPilotGroupForStage) for the stage
      the policy is still in (-From), and read back against the rule as it was. A From that is not a pilot stage cannot be
      set by stage: the result says what the rule was, for the operator. Never throws.
      Returns @{ Result = none | putback | differs | failed; Text }.
    #>
    param($PilotResult, [scriptblock]$SetPilot, [string]$From, [scriptblock]$Log = { param($l, $m) })
    if (-not $PilotResult -or "$($PilotResult.Result)" -ne 'ok') { return @{ Result = 'none'; Text = '' } }
    $was = "$($PilotResult.Before.membershipRule)"; $wasP = "$($PilotResult.Before.membershipRuleProcessingState)"
    if ($From -notin 'Pilot1', 'Pilot2', 'Pilot3', 'Prod') { & $Log 'Warning' "  the pilot group keeps the new rule: the policy's stage $From has no pilot rule to go back to"; return @{ Result = 'failed'; Text = "the pilot group keeps its new rule - set it back on Groups to: $was ($wasP)" } }
    try {
        $back = & $SetPilot $From -Always -OnlyOver @($PilotResult.Before, $PilotResult.After)   # written also when the read still shows the old rule: Microsoft may show the new one late, and then nothing was put back
        if ("$($back.Result)" -eq 'leftalone') { & $Log 'Warning' "  the pilot group's rule is left as it is: $($back.Reason)"; return @{ Result = 'differs'; Text = "the pilot group's rule is left as it is, because $($back.Reason). Before this move it was $was ($wasP)" } }
        if ("$($back.Result)" -notin 'ok', 'unchanged') { return @{ Result = 'failed'; Text = "the pilot group's rule could not be put back ($($back.Reason)) - set it back on Groups to: $was ($wasP)" } }
        $norm = { param($r) if (Get-Command ConvertTo-EpsGroupRuleText -ErrorAction SilentlyContinue) { ConvertTo-EpsGroupRuleText "$r" } else { "$r".Trim() } }
        $now = $back.After
        if ($now -and ((& $norm $now.membershipRule) -ne (& $norm $was) -or "$($now.membershipRuleProcessingState)" -ne $wasP)) { return @{ Result = 'differs'; Text = "the pilot group's rule was set back for $From, but it reads $($now.membershipRule) ($($now.membershipRuleProcessingState)) - it was $was ($wasP)" } }
        & $Log 'Info' "  the pilot group's rule is put back for $From"
        @{ Result = 'putback'; Text = "the pilot group's rule is put back as it was" }
    } catch { @{ Result = 'failed'; Text = "the pilot group's rule could not be put back ($($_.Exception.Message)) - set it back on Groups to: $was ($wasP)" } }
}

function Invoke-EpsTgtCaSlotSwap {
    <#
      Targeting switch / rollback (Principle 0: ONLY from an operator's signed request, run by Invoke-EpsTgtSwitch): in ONE
      adopted policy, the group -FromGroupId in the -Slot (include / exclude) groups is replaced by -ToGroupId - nothing
      else. It goes through the CA edit (Invoke-EpsCaPolicyEdit): read live, refused unless it is the policy the operator
      looked at (-Expected), the break-glass check on the RESULT, the backup, ONE PATCH, read back, recorded and journaled.
      Refused before that when the slot no longer holds the group, or already holds the new one.
      Returns Invoke-EpsCaPolicyEdit's answer + Before / After (the slot's group lists).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId, [Parameter(Mandatory)][ValidateSet('include', 'exclude')][string]$Slot,
          [Parameter(Mandatory)][string]$FromGroupId, [Parameter(Mandatory)][string]$ToGroupId, [string]$Expected, [Parameter(Mandatory)][string]$Actor, [string]$Reason, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" },
          # 2.1.138 ONE-PATCH-1 (agreed with Invardia 2026-12-15): the other slots of the SAME policy in the same change, @(@{ Slot; From; To }) -
          # every slot goes in ONE PATCH, so the policy is never half switched; the break-glass check runs on the whole result
          [object[]]$More = @())
    # 2.1.138: SQL gives an id in upper case, Entra in lower case - sent the way Entra keeps it
    $FromGroupId = $FromGroupId.ToLowerInvariant(); $ToGroupId = $ToGroupId.ToLowerInvariant()
    $raw = try { Invoke-EpsGraph -Path "identity/conditionalAccess/policies/$PolicyId" } catch { if ("$_" -match '(?i)404|not ?found|ResourceNotFound') { return @{ Result = 'missing'; Reason = 'the policy is no longer in the tenant' } }; throw }
    $live = $raw | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -Depth 30
    if (-not $Expected -or $Expected -ne (Get-EpsCaBodyHash $live)) { return @{ Result = 'changed'; Reason = 'the policy in the tenant is not the one you looked at (it changed since the last read) - read the list again and look again' } }
    $cond = $live.conditions | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -Depth 30
    $sBefore = @{}; $sAfter = @{}; $said = [System.Collections.Generic.List[string]]::new()
    foreach ($w in @(@{ Slot = $Slot; From = $FromGroupId; To = $ToGroupId }) + @($More | Where-Object { $_ })) {
        $sl = "$($w.Slot)".ToLowerInvariant(); $wf = "$($w.From)".ToLowerInvariant(); $wt = "$($w.To)".ToLowerInvariant()
        if ($sl -notin 'include', 'exclude') { return @{ Result = 'refused'; Reason = 'a slot is include or exclude' } }
        $key = "$($sl)Groups"; $cur = @($cond.users[$key] | Where-Object { "$_" } | ForEach-Object { "$_" })
        if (-not @($cur | Where-Object { $_ -ieq $wf }).Count) { return @{ Result = 'refused'; Reason = "the policy's $sl groups no longer hold the group being replaced" } }
        if (@($cur | Where-Object { $_ -ieq $wt }).Count) { return @{ Result = 'refused'; Reason = "the policy's $sl groups already hold the new group" } }
        if (-not $sBefore.ContainsKey($key)) { $sBefore[$key] = $cur }
        $sAfter[$key] = @($cur | ForEach-Object { if ($_ -ieq $wf) { $wt } else { $_ } }); $cond.users[$key] = @($sAfter[$key]); $said.Add("$sl $wf -> $wt")
    }
    $r = Invoke-EpsCaPolicyEdit -ConnectionString $ConnectionString -PolicyId $PolicyId -Policy @{ conditions = $cond } -Expected $Expected -Actor $Actor -Reason "Targeting: $($said -join '; '). $Reason" -Log $Log -LiveNow $live
    $r.SlotBefore = $sBefore; $r.SlotAfter = $sAfter
    $r
}

# ---- GRAPH-BETA-1 (2.1.150): the ONE take-over of the stored Conditional Access records (engine only: it writes eps.CaAdoption,
# eps.CaFindingAccept, eps.CaFinding and eps.UplinkState; the pure helpers are in EPS-CaManage.ps1) ----
function Invoke-EpsCaBetaTakeover {
    <# ENGINE, ONCE (eps.UplinkState 'graph.version' = 'beta'), at the first read of the policies on beta, BEFORE that read is stored.
       The stored records were made from Graph v1.0 reads; beta shows more fields and names the version in "...@odata.context":
         - each adopted policy's record is taken over QUIETLY: the fields v1.0 knows as recorded, the beta-only fields as the live
           policy has them now. Where the record and the policy agree on every v1.0 field it now equals the policy (no finding);
           a real difference stays a finding.
         - an accepted finding (eps.CaFindingAccept) and an open change finding keep their accept / alert when the policy did not
           change: their hash (taken on v1.0) is moved to the beta hash only where the v1.0 fields are equal.
       v1.0's field set = the fields of the policies as last read on v1.0 (eps.CaPolicy). Nothing in the tenant is changed.
       -> @{ Done; Records; Accepts; Findings } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Policies = @(), [scriptblock]$Log = { param($l, $m) })
    $mark = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'graph.version'")"
    if ($mark -eq 'beta') { return @{ Done = $false } }
    $h = { param($o) if ($null -eq $o) { return $null }; ConvertTo-Json -InputObject $o -Depth 30 -Compress | ConvertFrom-Json -AsHashtable -Depth 30 }
    $old = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT PolicyId, BodyJson FROM eps.CaPolicy')) {
        if (-not $r.BodyJson -or $r.BodyJson -is [DBNull] -or "$($r.BodyJson)" -match '(?i)graph\.microsoft\.com/beta/') { continue }   # a body already read on beta is not v1.0's
        $b = try { "$($r.BodyJson)" | ConvertFrom-Json -AsHashtable -Depth 30 } catch { $null }
        # only a whole read (Graph returns every field, also the empty ones: the read-only three among them) tells v1.0's field set
        if ($b -and $b.Contains('createdDateTime') -and $b.Contains('modifiedDateTime') -and $b.Contains('templateId')) { $old["$($r.PolicyId)".ToLowerInvariant()] = $b }
    }
    $nRec = 0; $nAcc = 0; $nFind = 0
    if ($old.Count) {
        $shape = Get-EpsGraphShape -Bodies @($old.Values)
        $adopted = @{}; foreach ($a in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT PolicyId, AdoptedBodyJson, AdoptedBodyHash FROM eps.CaAdoption WHERE Status = 'Adopted'")) { $adopted["$($a.PolicyId)".ToLowerInvariant()] = $a }
        foreach ($p in @($Policies)) {
            $k = "$($p.id)".ToLowerInvariant(); $v1 = $old[$k]
            if (-not $k -or -not $v1) { continue }
            $live = & $h $p
            $same = (Get-EpsCaBodyHash (Select-EpsGraphShape -Value $live -Shape $shape)) -eq (Get-EpsCaBodyHash $v1)
            $oldHash = Get-EpsCaBodyHash $v1 -Legacy; $newHash = Get-EpsCaBodyHash $live
            $a = $adopted[$k]
            if ($a -and $a.AdoptedBodyJson -and $a.AdoptedBodyJson -isnot [DBNull]) {
                $rec = try { "$($a.AdoptedBodyJson)" | ConvertFrom-Json -AsHashtable -Depth 30 } catch { $null }
                if ($rec) {
                    $m = Merge-EpsGraphRecord -Record $rec -Live $live -Shape $shape
                    $mh = Get-EpsCaBodyHash $m
                    if ($mh -ne "$($a.AdoptedBodyHash)") {
                        $nRec += [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = [guid]$k; b = ((ConvertTo-EpsCaCanonical $m) | ConvertTo-Json -Compress -Depth 20); hn = $mh; ho = "$($a.AdoptedBodyHash)" } -Query @'
UPDATE eps.CaAdoption SET AdoptedBodyJson = @b, AdoptedBodyHash = @hn WHERE PolicyId = @p AND Status = 'Adopted' AND AdoptedBodyHash = @ho;
SELECT @@ROWCOUNT;
'@)
                    }
                }
            }
            if ($same -and $oldHash -ne $newHash) {
                $nAcc += [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = [guid]$k; hn = $newHash; ho = $oldHash } -Query 'UPDATE eps.CaFindingAccept SET PolicyHash = @hn WHERE PolicyId = @p AND EndedAtUtc IS NULL AND PolicyHash = @ho; SELECT @@ROWCOUNT;')
                $nFind += [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = [guid]$k; hn = $newHash; ho = $oldHash } -Query "UPDATE eps.CaFinding SET DetailJson = JSON_MODIFY(DetailJson, '$.hash', @hn) WHERE PolicyId = @p AND Kind = 'Drift' AND Status = 'Open' AND ISJSON(DetailJson) = 1 AND JSON_VALUE(DetailJson, '$.hash') = @ho; SELECT @@ROWCOUNT;")
            }
        }
    }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query "MERGE eps.UplinkState AS t USING (SELECT N'graph.version' AS Name) AS s ON t.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = N'beta', UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'graph.version', N'beta');")
    & $Log 'Info' "Microsoft Graph beta: the stored Conditional Access records were taken over once ($nRec record(s), $nAcc accepted finding(s), $nFind open change finding(s) moved; a real difference stays a finding)"
    @{ Done = $true; Records = $nRec; Accepts = $nAcc; Findings = $nFind }
}
