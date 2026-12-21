# EntraPolicySuite -- CA-MOVE-1: Conditional Access > "Move to EPS-assigned groups" (DESIGN 24.4 / 24.8 step 3, approved by the owner
# 2026-12-20 ~13:50Z: "approved, start building the redesign").
#
#   The two ideas (DESIGN 24.1): a group pair (the old Entra dynamic group and its EPS-assigned twin) is right or not; a policy is moved in its own
#   area, only onto pairs that hold EXACTLY the same people ("equal means equal": then nobody's access changes).
#
#   WEB (SQL only, no Graph): Get-EpsCaMoveGrid - one row per adopted policy that still uses an Entra dynamic group: the groups now -> after with a
#   lamp per pair (green = the stored member lists are exactly equal, amber = they differ, grey = the members are not known), break-glass, the
#   policy's own exclusions and pilot group, the people now / after, and whether it was changed outside Entra Policy Suite. A row is selectable only
#   when every pair is green and nothing else holds it; it says why in plain words otherwise. Paged and filtered on the server.
#
#   ENGINE (the person's signed request, POST /api/ca/move): Invoke-EpsCaMoveBatch - 1 to 10 policies, ONE AT A TIME, as a server job (closing the
#   page does not stop it). Per policy: the two groups of each pair read LIVE (transitive, page by page into SQL - never a group in memory) and
#   compared in SQL - the difference must be 0 (an exclude slot always 0; an include slot only people added by hand that a person accepted); the
#   dynamic group's processing up to date and nobody waiting in the fill queue; the policy unchanged since the grid showed it (hash) -> the EXISTING
#   switch path (Invoke-EpsTgtWebSwitch: the signer and roles again, the backup, ONE PATCH, its read back) -> read back here again (waits for
#   replication) - THE READ-BACK DECIDES: Moved / Not changed / Sent - could not confirm -> the policy and its links stored -> only then the next
#   policy. Anything that is not Moved stops the batch. Roll back (per policy, or the last batch) goes back to the old group while it exists.
#   eps.CaMovePair keeps each old -> new pair with its move time: the shadow comparison after a move reads it (step 4).

Set-StrictMode -Off

$script:EpsCaMoveMax = 10                  # 1-10 policies per click, no "move the rest" (DESIGN 24.4)
$script:EpsCaMoveRunHours = 2              # a batch older than this that never ended is not "running" any more
$script:EpsCaMoveReadBackWaits = @(0, 2, 3, 5, 8, 12)   # seconds between the read-backs while Microsoft shows the old policy (replication), 30 s in all
$script:EpsCaMoveCheckedSeconds = 120      # the exact live compare of a pair counts for the write that follows it, never longer
$script:EpsCaMoveChecked = @{}
$script:EpsCaMoveStates = @{ disabled = 0; enabledForReportingButNotEnforced = 1; enabled = 2 }
$script:EpsCaMoveStateWords = @{ disabled = 'Off'; enabledForReportingButNotEnforced = 'Report-only'; enabled = 'On' }

# ---- the exact compare a move made, used once by the switch path's own live check (Test-EpsTgtSwitchLiveRules) --------------------------------
function Set-EpsCaMoveChecked {
    # ENGINE. The pairs of ONE policy were compared exactly, live, just now: the switch path that writes it does not read the groups a second time
    param([object[]]$Pairs = @())
    foreach ($p in @($Pairs | Where-Object { $_ })) { $script:EpsCaMoveChecked["$($p.Slot)|$($p.From)|$($p.To)".ToLowerInvariant()] = [datetime]::UtcNow }
}
function Clear-EpsCaMoveChecked { $script:EpsCaMoveChecked = @{} }
function Test-EpsCaMoveChecked {
    # ENGINE. $true once (it is used up) when the move job compared this pair exactly in the last $script:EpsCaMoveCheckedSeconds
    param([string]$Slot, [string]$FromGroupId, [string]$ToGroupId)
    $k = "$Slot|$FromGroupId|$ToGroupId".ToLowerInvariant(); $at = $script:EpsCaMoveChecked[$k]
    if (-not $at) { return $false }
    $script:EpsCaMoveChecked.Remove($k)
    ([datetime]::UtcNow - [datetime]$at).TotalSeconds -le $script:EpsCaMoveCheckedSeconds
}

# ---- PURE ---------------------------------------------------------------------------------------------------------------------------------------
function Get-EpsCaMoveLamp {
    <# PURE. The lamp of ONE pair from its stored member compare. -Pair @{ Slot; To (the twin; '' = none); Known (both stored lists whole); OnlyOld; OnlyNew;
       Accepted (of OnlyNew: people added by hand that a person accepted); Paused (the dynamic group's rule) } -> green | amber | grey.
       green = exactly the same people (an include slot: apart from the people added by hand that were accepted; an exclude slot: exactly) #>
    param([Parameter(Mandatory)]$Pair)
    if (-not "$($Pair.To)" -or -not $Pair.Known) { return 'grey' }
    if ($Pair.Paused) { return 'amber' }
    $old = [int]"0$($Pair.OnlyOld)"; $new = [int]"0$($Pair.OnlyNew)"; $acc = [int]"0$($Pair.Accepted)"
    if ("$($Pair.Slot)" -eq 'exclude') { if ($old + $new -eq 0) { return 'green' } else { return 'amber' } }
    if ($old -eq 0 -and ($new - $acc) -le 0) { 'green' } else { 'amber' }
}

function Get-EpsCaMovePairWhy {
    # PURE. Why ONE pair holds its policy, in plain words ('' = it does not)
    param([Parameter(Mandatory)]$Pair)
    $fn = "$($Pair.FromName)"; $tn = "$($Pair.ToName)"
    if (-not "$($Pair.To)") { return "$fn has no EPS-assigned group yet - create it on Groups" }
    if (-not $Pair.Known) { return "the members of $fn or $tn are not all stored here yet - they are read page by page by themselves, or open Groups > Group pairs and Read the members" }
    if ($Pair.Paused) { return "the rule of $fn is paused, so Microsoft Entra does not keep its members" }
    $old = [int]"0$($Pair.OnlyOld)"; $new = [int]"0$($Pair.OnlyNew)"; $acc = [int]"0$($Pair.Accepted)"
    if ("$($Pair.Slot)" -eq 'exclude') { $acc = 0 }   # a left-out group: nobody added by hand is accepted
    $open = $new - $acc
    if ($old -eq 0 -and $open -le 0) { return '' }
    $p = { param($n) if ($n -eq 1) { '1 person' } else { "$n people" } }
    "$fn and $tn do not hold the same people: $(@(if ($old) { "$(& $p $old) only in $fn" }; if ($open -gt 0) { "$(& $p $open) only in $tn$(if ("$($Pair.Slot)" -eq 'exclude' -and $new) { ' (a left-out group must hold exactly the same people)' })" }) -join ', ')"
}

function Get-EpsCaMoveVerdict {
    <# PURE. May this row be selected? -Pairs (each with Lamp and Why), -Outside ($true = changed outside Entra Policy Suite since its last write), -Moving
       ($true = in a batch that runs now). -> @{ Selectable; Why } - every reason in plain words, joined #>
    param([object[]]$Pairs = @(), $Outside, [bool]$Moving)
    $why = [System.Collections.Generic.List[string]]::new()
    if ($Moving) { $why.Add('it is being moved now') }
    if (-not @($Pairs).Count) { $why.Add('it uses no Entra dynamic group that has an EPS-assigned group') }
    foreach ($p in @($Pairs)) { if ("$($p.Lamp)" -ne 'green' -and "$($p.Why)") { $why.Add("$($p.Why)") } elseif ("$($p.Lamp)" -ne 'green') { $why.Add("$($p.FromName): not ready") } }
    if ($Outside -eq $true) { $why.Add('it was changed outside Entra Policy Suite since its last write - look at it under Policies first') }
    @{ Selectable = -not $why.Count; Why = (@($why | Select-Object -Unique) -join '; ') }
}

function Get-EpsCaMoveOrder {
    # PURE. The grid's order: off and report-only first, then on; within each by name
    param([object[]]$Rows = @())
    @($Rows | Sort-Object @{ Expression = { $o = $script:EpsCaMoveStates["$($_.State)"]; if ($null -eq $o) { 3 } else { $o } } }, @{ Expression = { "$($_.Name)" } })
}

function Get-EpsCaMoveDecision {
    <# PURE. THE READ-BACK DECIDES (DESIGN 24.4). -Links: the policy as read back now, @(@{ Slot; GroupId }); -Pairs @(@{ Slot; From; To }) the move that was
       asked for. Moved = every pair's slot holds its new group and no longer its old one; NotChanged = every pair's slot still holds the old group and not the
       new one; anything else (half, both, neither) = Unconfirmed. -Back: the pairs are read the other way (a roll back) #>
    param([object[]]$Links = @(), [object[]]$Pairs = @(), [switch]$Back)
    $moved = 0; $old = 0; $n = 0
    foreach ($p in @($Pairs | Where-Object { $_ })) {
        $n++; $sl = "$($p.Slot)".ToLowerInvariant()
        $f = "$(if ($Back) { $p.To } else { $p.From })".ToLowerInvariant(); $t = "$(if ($Back) { $p.From } else { $p.To })".ToLowerInvariant()
        $in = @($Links | Where-Object { $_ -and "$($_.Slot)".ToLowerInvariant() -eq $sl } | ForEach-Object { "$($_.GroupId)".ToLowerInvariant() })
        if (($in -contains $t) -and ($in -notcontains $f)) { $moved++ } elseif (($in -contains $f) -and ($in -notcontains $t)) { $old++ }
    }
    if ($n -and $moved -eq $n) { 'Moved' } elseif ($n -and $old -eq $n) { 'NotChanged' } else { 'Unconfirmed' }
}

function Get-EpsCaMovePolicyLinks {
    # PURE. A policy body (hashtable or object) -> its group links @(@{ Slot; GroupId })
    param($Policy)
    if (-not $Policy) { return @() }
    $u = $Policy.conditions.users
    @(foreach ($s in 'include', 'exclude') { foreach ($g in @($u."$($s)Groups")) { if ("$g") { @{ Slot = $s; GroupId = "$g".ToLowerInvariant() } } } })
}

function Get-EpsCaMoveSwapped {
    # PURE. The group lists of a policy body after the pairs are swapped -> @{ include; exclude } (lower case ids)
    param($Policy, [object[]]$Pairs = @())
    $out = @{}
    foreach ($s in 'include', 'exclude') {
        $list = @($Policy.conditions.users."$($s)Groups" | Where-Object { "$_" } | ForEach-Object { "$_".ToLowerInvariant() })
        foreach ($p in @($Pairs | Where-Object { "$($_.Slot)" -eq $s -and "$($_.To)" })) { $list = @($list | ForEach-Object { if ($_ -eq "$($p.From)".ToLowerInvariant()) { "$($p.To)".ToLowerInvariant() } else { $_ } }) }
        $out[$s] = @($list | Select-Object -Unique)
    }
    $out
}

function Format-EpsCaMoveTime {
    # PURE. A time -> 'yyyy-MM-ddTHH:mm:ssZ' ('' = none)
    param($Value)
    if ($Value -is [datetime]) { $d = if ($Value.Kind -eq 'Local') { $Value.ToUniversalTime() } else { $Value }; return $d.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    if ("$Value" -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d') { return "$($Matches[0])Z" }
    ''
}

# ---- SQL reads (web and engine) -----------------------------------------------------------------------------------------------------------------
function Get-EpsCaMoveCandidates {
    <# SQL READ. Every ADOPTED Conditional Access policy that still uses a managed Entra dynamic group, with the pairs it would move: each dynamic group in
       its slot and its EPS-assigned twin (the one with the chosen prefix - Get-EpsTgtMoveRows, the same as every move). The break-glass groups stay as
       they are (always Entra dynamic), unless the package is EPS-assigned and the break-glass group is filled from the list (BG-LIST-FILL-1).
       -PolicyId: only that one. -> @(@{ PolicyId; Name; State; Body; BodyHash; RecordedHash; Pairs = @(@{ Slot; From; FromName; To; ToName; DefinitionId; Paused }) }) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$PolicyId = '')
    $pol = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = "$PolicyId" } -Query @"
SELECT LOWER(CONVERT(NVARCHAR(36), p.PolicyId)) AS MovePolicyId, p.DisplayName, p.State, p.BodyJson, a.AdoptedBodyHash
FROM eps.CaAdoption a JOIN eps.CaPolicy p ON p.PolicyId = a.PolicyId
WHERE a.Status = N'Adopted' AND (@p = N'' OR a.PolicyId = TRY_CONVERT(UNIQUEIDENTIFIER, @p))
  AND EXISTS (SELECT 1 FROM eps.TgtLinkSnap l JOIN eps.TgtGroupSnap g ON g.ObjectId = l.ObjectId
              WHERE l.TargetKind = N'CA' AND TRY_CONVERT(UNIQUEIDENTIFIER, l.TargetId) = a.PolicyId AND g.GroupType = N'Dynamic' AND g.Unmanaged = 0 AND g.DefinitionId IS NOT NULL)
"@ | Where-Object { $_ -and $_.MovePolicyId })
    if (-not $pol.Count) { return @() }
    $rows = @{}; foreach ($r in @(Get-EpsTgtMoveRows -ConnectionString $ConnectionString)) { $rows["$($r.objectId)".ToLowerInvariant()] = $r }
    $bgList = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CA.GroupType' -Default '')".Trim().Trim('"') -eq 'EpsAssigned'
    $links = @{}
    foreach ($l in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = "$PolicyId" } -Query "SELECT LOWER(CONVERT(NVARCHAR(36), TRY_CONVERT(UNIQUEIDENTIFIER, TargetId))) AS LinkPolicyId, LOWER(CONVERT(NVARCHAR(36), ObjectId)) AS LinkGroupId, Role FROM eps.TgtLinkSnap WHERE TargetKind = N'CA' AND (@p = N'' OR TRY_CONVERT(UNIQUEIDENTIFIER, TargetId) = TRY_CONVERT(UNIQUEIDENTIFIER, @p))")) {
        $k = "$($l.LinkPolicyId)"; if (-not $links[$k]) { $links[$k] = [System.Collections.Generic.List[object]]::new() }; $links[$k].Add($l)
    }
    @(foreach ($p in $pol) {
        $id = "$($p.MovePolicyId)"; $body = $null
        if ($p.BodyJson -is [string] -and "$($p.BodyJson)".Trim()) { $body = try { "$($p.BodyJson)" | ConvertFrom-Json -AsHashtable -Depth 30 } catch { $null } }
        $pairs = @(foreach ($l in @($links[$id] | Where-Object { $_ })) {
            $r = $rows["$($l.LinkGroupId)"]; if (-not $r) { continue }
            if ("$($r.definitionId)" -match '^BreakGlassAccounts' -and -not $bgList) { continue }   # stays as it is: always filled by Microsoft Entra
            # DESIGN 24.11 (owner 2026-12-20, the Intune list's wider "suggested group"): the group after is ONLY the exact twin - the EPS-assigned group of the
            # SAME definition (the same people); a wider or narrower group is never offered. A twin that is not one of its definition's groups = none
            $tw = "$($r.twinObjectId)"; if ($tw -and -not @($r.assigned | Where-Object { "$($_.id)" -ieq $tw }).Count) { $tw = '' }
            [ordered]@{ Slot = "$($l.Role)".ToLowerInvariant(); From = "$($r.objectId)"; FromName = "$($r.name)"; To = $tw; ToName = $(if ($tw) { "$($r.twinName)" } else { '' })
                DefinitionId = "$($r.definitionId)"; Paused = ("$($r.processingState)" -eq 'Paused'); FromCount = $r.members; ToCount = $(if ($tw) { $r.twinMembers }) }
        })
        if (-not $pairs.Count) { continue }
        # the exclude side first (Join-EpsTgtMoveSlots): the order the pairs are written in ONE change
        $pairs = @(@($pairs | Where-Object { $_.Slot -eq 'exclude' }) + @($pairs | Where-Object { $_.Slot -ne 'exclude' }))
        @{ PolicyId = $id; Name = "$($p.DisplayName)"; State = "$($p.State)"; Body = $body; BodyHash = $(if ($body) { Get-EpsCaBodyHash $body } else { '' }); RecordedHash = "$($p.AdoptedBodyHash)"; Pairs = $pairs }
    })
}

function Get-EpsCaMoveAccepted {
    <# SQL READ. The people added by hand to these EPS-assigned groups that a person ACCEPTED for a move (2.1.138 PILOT-MEMBERS-1: an active pick in
       Get-EpsTgtPicks AND in the group's accept record Targeting.Move.Picks.<group>) -> @(@{ g; m }) (lower case ids) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$GroupIds = @())
    $ids = @($GroupIds | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    if (-not $ids.Count) { return @() }
    $picks = Get-EpsTgtPicks -ConnectionString $ConnectionString -GroupObjectIds $ids
    @(foreach ($g in $ids) {
        $mine = $picks[$g]; if (-not $mine -or -not $mine.Count) { continue }
        $rec = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = "Targeting.Move.Picks.$g" } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')" | ConvertFrom-Json -AsHashtable } catch { $null }
        # 2.1.162 GROUP-PAIRS-1 (DESIGN 24.10, the one model): an accept with an end date counts only until that date
        if ($rec -and (Get-Command Test-EpsGroupPairAcceptEnded -ErrorAction SilentlyContinue) -and (Test-EpsGroupPairAcceptEnded -Record $rec)) { continue }
        foreach ($m in @(if ($rec) { $rec.ids })) { $k = "$m".ToLowerInvariant(); if ($k -and $mine.ContainsKey($k)) { @{ g = $g; m = $k } } }
    })
}

function Get-EpsCaMovePairDiff {
    <# SQL READ, set based (one statement for every pair). The STORED member lists of each pair compared in SQL (never a list in memory): only in the old /
       only in the new / of those, accepted people added by hand; Known = both lists are whole (the stored count is there and the rows are that count).
       -Pairs @(@{ Slot; From; To }) -> hashtable 'slot|from|to' -> @{ Known; OnlyOld; OnlyNew; Accepted } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Pairs = @())
    $out = @{}
    $list = @($Pairs | Where-Object { $_ -and "$($_.To)" } | ForEach-Object { [ordered]@{ o = "$($_.From)".ToLowerInvariant(); n = "$($_.To)".ToLowerInvariant(); s = "$($_.Slot)".ToLowerInvariant() } })
    $seen = @{}; $list = @($list | Where-Object { $k = "$($_.s)|$($_.o)|$($_.n)"; if ($seen[$k]) { $false } else { $seen[$k] = 1; $true } })
    if (-not $list.Count) { return $out }
    $acc = @(Get-EpsCaMoveAccepted -ConnectionString $ConnectionString -GroupIds @($list | Where-Object { $_.s -eq 'include' } | ForEach-Object { $_.n }))
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($list) -Compress); a = (ConvertTo-Json -InputObject @($acc) -Compress) } -Query @'
SELECT x.s AS PairSlot, LOWER(CONVERT(NVARCHAR(36), x.o)) AS PairOld, LOWER(CONVERT(NVARCHAR(36), x.n)) AS PairNew, go.MemberCount AS OldCount, gn.MemberCount AS NewCount,
  (SELECT COUNT(*) FROM eps.TgtMemberSnap a WHERE a.GroupObjectId = x.o) AS OldRows,
  (SELECT COUNT(*) FROM eps.TgtMemberSnap b WHERE b.GroupObjectId = x.n) AS NewRows,
  (SELECT COUNT(*) FROM eps.TgtMemberSnap a WHERE a.GroupObjectId = x.o AND a.MemberType <> N'group'
     AND NOT EXISTS (SELECT 1 FROM eps.TgtMemberSnap b WHERE b.GroupObjectId = x.n AND b.MemberId = a.MemberId)) AS OnlyOld,
  (SELECT COUNT(*) FROM eps.TgtMemberSnap b WHERE b.GroupObjectId = x.n AND b.MemberType <> N'group'
     AND NOT EXISTS (SELECT 1 FROM eps.TgtMemberSnap a WHERE a.GroupObjectId = x.o AND a.MemberId = b.MemberId)) AS OnlyNew,
  (SELECT COUNT(*) FROM eps.TgtMemberSnap b WHERE b.GroupObjectId = x.n AND b.MemberType <> N'group'
     AND NOT EXISTS (SELECT 1 FROM eps.TgtMemberSnap a WHERE a.GroupObjectId = x.o AND a.MemberId = b.MemberId)
     AND EXISTS (SELECT 1 FROM OPENJSON(@a) WITH (g UNIQUEIDENTIFIER '$.g', m UNIQUEIDENTIFIER '$.m') z WHERE z.g = x.n AND z.m = b.MemberId)) AS Accepted
FROM OPENJSON(@j) WITH (o UNIQUEIDENTIFIER '$.o', n UNIQUEIDENTIFIER '$.n', s NVARCHAR(10) '$.s') x
LEFT JOIN eps.TgtGroupSnap go ON go.ObjectId = x.o
LEFT JOIN eps.TgtGroupSnap gn ON gn.ObjectId = x.n
'@)) {
        if (-not $r -or -not $r.PairOld) { continue }
        $whole = { param($c, $n) $null -ne $c -and $c -isnot [DBNull] -and [int]$c -eq [int]$n }
        $out["$($r.PairSlot)|$($r.PairOld)|$($r.PairNew)"] = @{ Known = ((& $whole $r.OldCount $r.OldRows) -and (& $whole $r.NewCount $r.NewRows)); OnlyOld = [int]$r.OnlyOld; OnlyNew = [int]$r.OnlyNew; Accepted = $(if ("$($r.PairSlot)" -eq 'include') { [int]$r.Accepted } else { 0 }) }
    }
    $out
}

function Get-EpsCaMovePeople {
    <# SQL READ. How many people ONE policy reaches through its groups (the included groups and users, minus the left-out groups and users), from the stored
       member lists, in SQL. -Include / -Exclude: group ids; -IncludeUsers / -ExcludeUsers: user ids. -> @{ Known; Count; Why } - not known when a list is not
       whole (never a guess) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Include = @(), [string[]]$Exclude = @(), [string[]]$IncludeUsers = @(), [string[]]$ExcludeUsers = @())
    $j = { param($l) ConvertTo-Json -InputObject @($l | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique) -Compress }
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ ig = (& $j $Include); eg = (& $j $Exclude); iu = (& $j $IncludeUsers); eu = (& $j $ExcludeUsers) } -Query @'
WITH ig AS (SELECT DISTINCT TRY_CONVERT(UNIQUEIDENTIFIER, value) AS Id FROM OPENJSON(@ig)),
     eg AS (SELECT DISTINCT TRY_CONVERT(UNIQUEIDENTIFIER, value) AS Id FROM OPENJSON(@eg)),
     inc AS (SELECT m.MemberId AS Id FROM eps.TgtMemberSnap m JOIN ig ON ig.Id = m.GroupObjectId WHERE m.MemberType <> N'group'
             UNION SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@iu)),
     exc AS (SELECT m.MemberId AS Id FROM eps.TgtMemberSnap m JOIN eg ON eg.Id = m.GroupObjectId WHERE m.MemberType <> N'group'
             UNION SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@eu))
SELECT (SELECT COUNT(*) FROM inc WHERE inc.Id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM exc WHERE exc.Id = inc.Id)) AS PeopleCount,
       (SELECT COUNT(*) FROM (SELECT Id FROM ig UNION SELECT Id FROM eg) a LEFT JOIN eps.TgtGroupSnap g ON g.ObjectId = a.Id
        WHERE g.ObjectId IS NULL OR g.MemberCount IS NULL OR g.MemberCount <> (SELECT COUNT(*) FROM eps.TgtMemberSnap s WHERE s.GroupObjectId = a.Id)) AS NotWhole
'@)[0]
    if (-not $r) { return @{ Known = $false; Count = $null; Why = 'not read' } }
    if ([int]$r.NotWhole -gt 0) { return @{ Known = $false; Count = $null; Why = 'the members of a group are not all stored here yet (they are read page by page by themselves)' } }
    @{ Known = $true; Count = [int]$r.PeopleCount; Why = '' }
}

function Get-EpsCaMoveBreakGlass {
    <# SQL READ (the web's plan; the engine checks again on the LIVE policy inside the write). Framework GUARD-1.6: are the break-glass accounts left out of
       this policy now (-Body) and after its pairs are swapped? -> @{ Before = ok | missing | n/a; After; Text } (n/a = off or report-only: it cannot lock anyone out) #>
    param([Parameter(Mandatory)][string]$ConnectionString, $Body, [object[]]$Pairs = @(), [string]$TemplateId = '')
    if (-not $Body) { return @{ Before = 'unknown'; After = 'unknown'; Text = 'the policy is not in the last read' } }
    $names = @(Get-EpsTgtPlanRead "names" { $nmAll = @{}; foreach ($n in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(36), ObjectId) AS ObjectId, DisplayName FROM eps.TgtGroupSnap')) { $nmAll["group|$("$($n.ObjectId)".ToLowerInvariant())"] = @{ Kind = 'group'; Name = "$($n.DisplayName)" } }; $nmAll })[0]
    $cat = @(Get-EpsTgtPlanRead "catalog" { Get-EpsCaTemplateCatalog })[0]
    $ctx = @(Get-EpsTgtPlanRead "context" { Get-EpsCaContext -ConnectionString $ConnectionString -Names $names -Catalog $cat -NoGraph })[0]
    $t = if ($TemplateId) { $cat.ById["$TemplateId"] }
    $isBg = [bool]($t -and $t.breakGlassPolicy)
    $after = ConvertTo-Json -InputObject $Body -Depth 30 -Compress | ConvertFrom-Json -AsHashtable -Depth 30
    $sw = Get-EpsCaMoveSwapped -Policy $Body -Pairs $Pairs
    if ($after.conditions -and $after.conditions.users) { $after.conditions.users['includeGroups'] = @($sw.include); $after.conditions.users['excludeGroups'] = @($sw.exclude) }
    $word = { param($b) if ("$($b.state)" -in $script:EpsCaNoBlockStates) { 'n/a' } else { $x = Test-EpsCaBreakGlassExclusion -Policy $b -BreakGlass $ctx.BreakGlass -IsBreakGlassPolicy $isBg; if ($x.Ok -eq $true) { 'ok' } elseif ($x.Ok -eq $false) { 'missing' } else { 'unknown' } } }
    $b0 = & $word $Body; $b1 = & $word $after
    @{ Before = $b0; After = $b1; Text = $(switch ($b1) { 'ok' { 'the break-glass accounts stay left out' } 'missing' { 'the break-glass accounts would not be left out' } 'n/a' { 'off or report-only: it cannot lock anyone out' } default { 'not known' } }) }
}

function Get-EpsCaMoveGrid {
    <# SQL READ (GET /api/ca/move). The grid of the policies to move, ordered off / report-only first, filtered and paged ON THE SERVER:
         -Filter '' (all) | ready (selectable) | wait (not selectable); -Search: a part of the name; -Page (1 ..) / -PageSize (1 - 100).
       Each row of the page: its pairs with their lamp, break-glass, its own left-out groups / users and pilot group, the people now / after, changed outside
       Entra Policy Suite, selectable or why not. With it: the batch that runs (or the last one) with each policy's state, the policies moved in the last
       30 days (their Roll back) and when the policies were read from the tenant. Nothing in the tenant is read. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Filter = '', [string]$Search = '', [int]$Page = 1, [int]$PageSize = 25)
    $memo0 = $script:EpsTgtPlanReads; $script:EpsTgtPlanReads = @{}
    try {
    $PageSize = [math]::Min(100, [math]::Max(1, $PageSize)); $Page = [math]::Max(1, $Page)
    $cand = @(Get-EpsCaMoveCandidates -ConnectionString $ConnectionString)
    $diff = Get-EpsCaMovePairDiff -ConnectionString $ConnectionString -Pairs @($cand | ForEach-Object { $_.Pairs })
    $batch = Get-EpsCaMoveBatchView -ConnectionString $ConnectionString
    $moving = @{}; if ($batch -and $batch.running) { foreach ($i in @($batch.items)) { if ("$($i.status)" -in 'Waiting', 'Moving') { $moving["$($i.policyId)"] = $true } } }
    $all = @(foreach ($c in $cand) {
        $ps = @(foreach ($p in $c.Pairs) {
            $d = $diff["$($p.Slot)|$("$($p.From)".ToLowerInvariant())|$("$($p.To)".ToLowerInvariant())"]
            $q = @{ Slot = $p.Slot; From = $p.From; FromName = $p.FromName; To = $p.To; ToName = $p.ToName; Paused = $p.Paused; FromCount = $p.FromCount; ToCount = $p.ToCount; Known = [bool]($d -and $d.Known); OnlyOld = $(if ($d) { $d.OnlyOld } else { $null }); OnlyNew = $(if ($d) { $d.OnlyNew } else { $null }); Accepted = $(if ($d) { $d.Accepted } else { 0 }) }
            $q.Lamp = Get-EpsCaMoveLamp -Pair $q; $q.Why = Get-EpsCaMovePairWhy -Pair $q; $q
        })
        $outside = if ($c.BodyHash -and $c.RecordedHash) { $c.BodyHash -ne $c.RecordedHash } else { $null }
        $v = Get-EpsCaMoveVerdict -Pairs $ps -Outside $outside -Moving ([bool]$moving[$c.PolicyId])
        @{ C = $c; Pairs = $ps; Outside = $outside; Verdict = $v; State = $c.State; Name = $c.Name }
    })
    $all = @(Get-EpsCaMoveOrder -Rows $all)
    $ready = @($all | Where-Object { $_.Verdict.Selectable }).Count
    $s = "$Search".Trim()
    $f = @($all | Where-Object { (-not $s -or "$($_.Name)".IndexOf($s, [StringComparison]::OrdinalIgnoreCase) -ge 0) -and ($Filter -ne 'ready' -or $_.Verdict.Selectable) -and ($Filter -ne 'wait' -or -not $_.Verdict.Selectable) })
    $pageRows = @($f | Select-Object -Skip (($Page - 1) * $PageSize) -First $PageSize)
    # the names of every group the page's policies use, and their pilot groups - one read each
    $gids = @($pageRows | ForEach-Object { foreach ($s0 in 'include', 'exclude') { @($_.C.Body.conditions.users."$($s0)Groups") } } | Where-Object { "$_" } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $gn = @{}; $gc = @{}; $pilot = @{}
    if ($gids.Count) { foreach ($g in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($gids) -Compress) } -Query "SELECT LOWER(CONVERT(NVARCHAR(36), ObjectId)) AS NameId, DisplayName, Lifecycle, MemberCount FROM eps.TgtGroupSnap WHERE ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))")) { $gn["$($g.NameId)"] = "$($g.DisplayName)"; if ($g.MemberCount -is [int]) { $gc["$($g.NameId)"] = [int]$g.MemberCount }; if ("$($g.Lifecycle)" -like 'Pilot*') { $pilot["$($g.NameId)"] = $true } } }
    $nm = { param($id) $k = "$id".ToLowerInvariant(); [ordered]@{ id = $k; name = $(if ($gn[$k]) { $gn[$k] } else { $k }); members = $gc[$k] } }   # every group shown with its members within reach (DESIGN 24.11)
    $tid = @{}; foreach ($t in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT LOWER(CONVERT(NVARCHAR(36), PolicyId)) AS TplPolicyId, JSON_VALUE(ReviewJson, '$.templateId') AS TemplateId FROM eps.CaPolicy WHERE ISJSON(ReviewJson) = 1")) { if ($t.TemplateId -is [string]) { $tid["$($t.TplPolicyId)"] = "$($t.TemplateId)" } }
    $rows = @(foreach ($x in $pageRows) {
        $c = $x.C; $b = $c.Body; $u = if ($b) { $b.conditions.users } else { $null }
        $sw = if ($b) { Get-EpsCaMoveSwapped -Policy $b -Pairs @($x.Pairs | Where-Object { $_.To }) } else { @{ include = @(); exclude = @() } }
        $inc0 = @($u.includeGroups | Where-Object { "$_" }); $exc0 = @($u.excludeGroups | Where-Object { "$_" })
        $iu = @($u.includeUsers | Where-Object { "$_" }); $eu = @($u.excludeUsers | Where-Object { "$_" })
        $wide = if (@($iu | Where-Object { "$_" -ieq 'All' }).Count) { 'All users' } elseif (@($u.includeRoles | Where-Object { "$_" }).Count -or @($u.includeGuestsOrExternalUsers | Where-Object { $_ }).Count) { 'directory roles or guests too' } else { '' }
        $pp = if ($wide) { $null } else { @{ Now = (Get-EpsCaMovePeople -ConnectionString $ConnectionString -Include $inc0 -Exclude $exc0 -IncludeUsers $iu -ExcludeUsers $eu); After = (Get-EpsCaMovePeople -ConnectionString $ConnectionString -Include $sw.include -Exclude $sw.exclude -IncludeUsers $iu -ExcludeUsers $eu) } }
        # (a check that cannot be made here says "not known"; the engine checks the break-glass exclusion on the LIVE policy inside the write either way)
        $bg = try { Get-EpsCaMoveBreakGlass -ConnectionString $ConnectionString -Body $b -Pairs @($x.Pairs | Where-Object { $_.To }) -TemplateId "$($tid[$c.PolicyId])" } catch { @{ Before = 'unknown'; After = 'unknown'; Text = "not known ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
        [ordered]@{ policyId = $c.PolicyId; name = $c.Name; state = $c.State; stateWord = "$(if ($script:EpsCaMoveStateWords[$c.State]) { $script:EpsCaMoveStateWords[$c.State] } else { $c.State })"; expected = $c.BodyHash
            pairs = @($x.Pairs | ForEach-Object { [ordered]@{ slot = $_.Slot; fromId = $_.From; fromName = $_.FromName; fromMembers = $_.FromCount; toId = $_.To; toName = $_.ToName; toMembers = $_.ToCount; lamp = $_.Lamp; known = $_.Known; onlyOld = $_.OnlyOld; onlyNew = $_.OnlyNew; accepted = $_.Accepted; why = $_.Why } })
            breakGlass = [ordered]@{ before = $bg.Before; after = $bg.After; text = $bg.Text }
            excludeBefore = @($exc0 | ForEach-Object { & $nm $_ }); excludeAfter = @($sw.exclude | ForEach-Object { & $nm $_ }); excludeUsers = $eu.Count
            pilot = @(@($inc0 + $exc0) | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique | Where-Object { $pilot[$_] } | ForEach-Object { & $nm $_ })
            people = $(if ($wide) { [ordered]@{ known = $false; now = $null; after = $null; why = $wide } } else { [ordered]@{ known = [bool]($pp.Now.Known -and $pp.After.Known); now = $pp.Now.Count; after = $pp.After.Count; why = "$(if (-not $pp.Now.Known) { $pp.Now.Why } elseif (-not $pp.After.Known) { $pp.After.Why })" } })
            outside = $x.Outside; selectable = [bool]$x.Verdict.Selectable; why = "$($x.Verdict.Why)"; moving = [bool]$moving[$c.PolicyId] }
    })
    [ordered]@{ total = $f.Count; all = $all.Count; ready = $ready; wait = $all.Count - $ready; page = $Page; pageSize = $PageSize; filter = "$Filter"; rows = $rows; max = $script:EpsCaMoveMax
        batch = $batch; recent = @(Get-EpsCaMoveRecent -ConnectionString $ConnectionString); links = (Get-EpsTgtLinksState -ConnectionString $ConnectionString -Package 'CA') }
    } finally { $script:EpsTgtPlanReads = $memo0 }
}

function Get-EpsCaMoveBatchView {
    <# SQL READ. The batch that runs now, else the newest one, with each policy's place and state (the grid shows it in place: Moving... -> Moved ✓ (read
       back hh:mm)). A batch that never ended within $script:EpsCaMoveRunHours is said as stopped. $null = none yet #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$BatchId = '')
    $b = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ b = "$BatchId" } -Query "SELECT TOP (1) BatchId, Kind, RequestId, RequestedBy, Status, Total, Moved, ResultText, StartedAtUtc, EndedAtUtc, CASE WHEN Status = N'Running' AND StartedAtUtc > DATEADD(HOUR, -$script:EpsCaMoveRunHours, SYSUTCDATETIME()) THEN 1 ELSE 0 END AS RunsNow FROM eps.CaMoveBatch WHERE (@b = N'' OR BatchId = TRY_CONVERT(BIGINT, @b)) ORDER BY RunsNow DESC, BatchId DESC")[0]
    if (-not $b) { return $null }
    $items = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ b = [long]$b.BatchId } -Query 'SELECT ItemId, Seq, LOWER(CONVERT(NVARCHAR(36), PolicyId)) AS ItemPolicyId, PolicyName, Status, StatusText, ReadBackAtUtc, UpdatedAtUtc FROM eps.CaMoveItem WHERE BatchId = @b ORDER BY Seq')
    $run = [int]$b.RunsNow -eq 1
    [ordered]@{ batchId = "$($b.BatchId)"; kind = "$($b.Kind)"; requestId = "$($b.RequestId)"; by = "$($b.RequestedBy)"; status = $(if ("$($b.Status)" -eq 'Running' -and -not $run) { 'Stopped' } else { "$($b.Status)" }); running = $run
        total = [int]$b.Total; moved = [int]$b.Moved; text = "$(if ("$($b.Status)" -eq 'Running' -and -not $run) { 'The engine did not finish this batch. Each policy below says how far it came.' } else { $b.ResultText })"
        startedUtc = (Format-EpsCaMoveTime $b.StartedAtUtc); endedUtc = (Format-EpsCaMoveTime $b.EndedAtUtc)
        items = @($items | ForEach-Object { [ordered]@{ itemId = "$($_.ItemId)"; seq = [int]$_.Seq; policyId = "$($_.ItemPolicyId)"; name = "$($_.PolicyName)"; status = "$($_.Status)"; text = "$(if ($_.StatusText -is [string]) { $_.StatusText })"; readBackUtc = (Format-EpsCaMoveTime $_.ReadBackAtUtc) } }) }
}

function Get-EpsCaMoveRecent {
    <# SQL READ. The policies moved in the last 30 days that were not rolled back (the newest move of each) - each has its Roll back; lastBatch marks the
       ones of the newest move batch ("Roll back the last batch") #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @"
SELECT i.ItemId, i.BatchId, LOWER(CONVERT(NVARCHAR(36), i.PolicyId)) AS RecentPolicyId, i.PolicyName, i.PairsJson, i.ReadBackAtUtc,
       CASE WHEN i.BatchId = (SELECT MAX(b2.BatchId) FROM eps.CaMoveBatch b2 WHERE b2.Kind = N'move' AND EXISTS (SELECT 1 FROM eps.CaMoveItem i2 WHERE i2.BatchId = b2.BatchId AND i2.Status = N'Moved')) THEN 1 ELSE 0 END AS LastBatch
FROM eps.CaMoveItem i JOIN eps.CaMoveBatch b ON b.BatchId = i.BatchId
WHERE b.Kind = N'move' AND i.Status = N'Moved' AND i.ReadBackAtUtc > DATEADD(DAY, -30, SYSUTCDATETIME())
  AND i.ItemId = (SELECT MAX(i3.ItemId) FROM eps.CaMoveItem i3 JOIN eps.CaMoveBatch b3 ON b3.BatchId = i3.BatchId WHERE b3.Kind = N'move' AND i3.PolicyId = i.PolicyId AND i3.Status IN (N'Moved', N'RolledBack'))
ORDER BY i.ItemId DESC
"@ | Where-Object { $_ -and $_.ItemId } | ForEach-Object {
        $pj = @(try { "$($_.PairsJson)" | ConvertFrom-Json } catch { @() })
        [ordered]@{ itemId = "$($_.ItemId)"; batchId = "$($_.BatchId)"; policyId = "$($_.RecentPolicyId)"; name = "$($_.PolicyName)"; movedUtc = (Format-EpsCaMoveTime $_.ReadBackAtUtc); lastBatch = ([int]$_.LastBatch -eq 1)
            pairs = @($pj | Where-Object { $_ } | ForEach-Object { [ordered]@{ slot = "$($_.slot)"; fromName = "$($_.fromName)"; toName = "$($_.toName)" } }) } })
}

function Get-EpsCaMoveJobRow {
    <# SQL READ (GET /api/jobs). The move runs as their own job on the Jobs page (DESIGN 24.8 step 3): its last run and the last 20 with what they did.
       $null = none yet, or the table is not there yet (a database before schema v68) #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $h = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (20) BatchId, Kind, RequestedBy, Status, Total, Moved, ResultText, StartedAtUtc, EndedAtUtc, CASE WHEN Status = N'Running' AND StartedAtUtc > DATEADD(HOUR, -$script:EpsCaMoveRunHours, SYSUTCDATETIME()) THEN 1 ELSE 0 END AS RunsNow FROM eps.CaMoveBatch ORDER BY BatchId DESC" } catch { @() })
    $h = @($h | Where-Object { $_ -and $_.BatchId })
    $word = { param($x) $st = if ("$($x.Status)" -eq 'Running' -and [int]$x.RunsNow -ne 1) { 'Stopped' } else { "$($x.Status)" }; switch ($st) { 'Running' { 'Running' } 'Done' { 'Succeeded' } 'Stopped' { if ([int]$x.Moved -gt 0) { 'PartlyFailed' } else { 'Stopped' } } default { 'Failed' } } }
    $l = if ($h.Count) { $h[0] }
    [ordered]@{ Job = 'CaMove'; Schedule = 'manual'; Enabled = $true; Implemented = $true; Synthetic = $true
        LastStatus = $(if ($l) { & $word $l }); LastRunUtc = $(if ($l) { Format-EpsCaMoveTime $l.StartedAtUtc }); LastHeldReason = $(if ($l -and $l.ResultText -is [string]) { "$($l.ResultText)" })
        History = @($h | ForEach-Object { [ordered]@{ batchId = "$($_.BatchId)"; kind = "$($_.Kind)"; by = "$($_.RequestedBy)"; status = (& $word $_); total = [int]$_.Total; moved = [int]$_.Moved; text = "$(if ($_.ResultText -is [string]) { $_.ResultText })"; startedUtc = (Format-EpsCaMoveTime $_.StartedAtUtc); endedUtc = (Format-EpsCaMoveTime $_.EndedAtUtc) } }) }
}

# ---- ENGINE --------------------------------------------------------------------------------------------------------------------------------------
function New-EpsCaMoveBatch {
    <# ENGINE (SQL). ONE batch and its items in their order, only while no other batch runs (one atomic INSERT: two clicks at the same time never both run).
       -Items @(@{ PolicyId; Name; Expected; Pairs; RollbackOf }) -> the batch id, or $null when another batch runs #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('move', 'rollback')][string]$Kind, [Parameter(Mandatory)][string]$Actor, [string]$RequestId, [object[]]$Items = @())
    $id = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ k = $Kind; r = $(if ("$RequestId" -match '^[0-9a-fA-F-]{36}$') { [guid]$RequestId } else { [DBNull]::Value }); by = $Actor; n = @($Items).Count
        j = (ConvertTo-Json -InputObject @(for ($i = 0; $i -lt @($Items).Count; $i++) { $it = @($Items)[$i]; [ordered]@{ s = $i + 1; p = "$($it.PolicyId)"; n = "$($it.Name)"; h = "$($it.Expected)"; pj = (ConvertTo-Json -InputObject @($it.Pairs) -Depth 4 -Compress); rb = $(if ("$($it.RollbackOf)" -match '^\d+$') { [long]"$($it.RollbackOf)" }) } }) -Depth 6 -Compress) } -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DECLARE @b TABLE (Id BIGINT);
INSERT INTO eps.CaMoveBatch (Kind, RequestId, RequestedBy, Status, Total) OUTPUT INSERTED.BatchId INTO @b
SELECT @k, @r, @by, N'Running', @n WHERE NOT EXISTS (SELECT 1 FROM eps.CaMoveBatch WITH (UPDLOCK, HOLDLOCK) WHERE Status = N'Running' AND StartedAtUtc > DATEADD(HOUR, -$script:EpsCaMoveRunHours, SYSUTCDATETIME()));
INSERT INTO eps.CaMoveItem (BatchId, Seq, PolicyId, PolicyName, ExpectedHash, Status, PairsJson, RollbackOfItemId)
SELECT b.Id, x.s, TRY_CONVERT(UNIQUEIDENTIFIER, x.p), LEFT(x.n, 256), NULLIF(x.h, N''), N'Waiting', x.pj, x.rb
FROM @b b CROSS JOIN OPENJSON(@j) WITH (s INT '$.s', p NVARCHAR(40) '$.p', n NVARCHAR(400) '$.n', h NVARCHAR(64) '$.h', pj NVARCHAR(MAX) '$.pj', rb BIGINT '$.rb') x;
COMMIT;
SELECT Id FROM @b;
"@
    if ($null -eq $id -or $id -is [DBNull]) { return $null }
    "$id"
}

function Set-EpsCaMoveItem {
    # ENGINE (SQL). Where one policy of a batch is now; -ReadBack: the read-back's time; -SwitchIds: the switch requests that wrote it
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$ItemId, [Parameter(Mandatory)][ValidateSet('Waiting', 'Moving', 'Moved', 'NotChanged', 'Unconfirmed', 'NotStarted', 'RolledBack')][string]$Status, [string]$Text = '', [switch]$ReadBack, [string]$SwitchIds = '')
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$ItemId; s = $Status; t = $(if ($Text) { $Text.Substring(0, [math]::Min(1000, $Text.Length)) } else { [DBNull]::Value }); rb = [int][bool]$ReadBack; sw = $(if ($SwitchIds) { $SwitchIds.Substring(0, [math]::Min(400, $SwitchIds.Length)) } else { [DBNull]::Value }) } -Query 'UPDATE eps.CaMoveItem SET Status = @s, StatusText = COALESCE(@t, StatusText), ReadBackAtUtc = CASE WHEN @rb = 1 THEN SYSUTCDATETIME() ELSE ReadBackAtUtc END, SwitchIds = COALESCE(@sw, SwitchIds), UpdatedAtUtc = SYSUTCDATETIME() WHERE ItemId = @i')
}

function Complete-EpsCaMoveBatch {
    # ENGINE (SQL). The end of a batch: its state, how many moved, its one line; the policies it never came to are NotStarted
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$BatchId, [Parameter(Mandatory)][ValidateSet('Done', 'Stopped', 'Failed')][string]$Status, [int]$Moved = 0, [string]$Text = '')
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ b = [long]$BatchId; s = $Status; m = $Moved; t = $(if ($Text) { $Text.Substring(0, [math]::Min(1000, $Text.Length)) } else { [DBNull]::Value }) } -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.CaMoveItem SET Status = N'NotStarted', StatusText = N'not started: the batch stopped before it', UpdatedAtUtc = SYSUTCDATETIME() WHERE BatchId = @b AND Status IN (N'Waiting', N'Moving');
UPDATE eps.CaMoveBatch SET Status = @s, Moved = @m, ResultText = @t, EndedAtUtc = SYSUTCDATETIME() WHERE BatchId = @b;
COMMIT;
'@)
}

function Read-EpsCaMoveLiveSide {
    # ENGINE. The members of ONE group read LIVE from Graph beta (transitive: what a policy reaches; the nested group objects left out), page by page into
    # eps.CaMoveMember - one page in memory at a time (SCALE: never a tenant in memory). A read that does not come whole throws
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$ItemId, [Parameter(Mandatory)][int]$Pair, [Parameter(Mandatory)][ValidateSet('o', 'n')][string]$Side, [Parameter(Mandatory)][string]$GroupId)
    $cs0 = $ConnectionString; $i0 = [long]$ItemId; $p0 = $Pair; $s0 = $Side
    $r = Read-EpsGraphPages -Path "groups/$GroupId/transitiveMembers?`$select=id,displayName,userPrincipalName&`$top=999" -OnPage {
        param($Rows)
        $j = @($Rows | Where-Object { $_ -and "$($_.'@odata.type')" -notmatch 'group$' -and "$($_.id)" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { [ordered]@{ i = "$($_.id)"; n = "$(if ($_.userPrincipalName) { $_.userPrincipalName } else { $_.displayName })" } })
        if ($j.Count) { [void](Invoke-EpsSql -ConnectionString $cs0 -NonQuery -Parameters @{ i = $i0; p = $p0; s = $s0; j = (ConvertTo-Json -InputObject @($j) -Compress) } -Query "INSERT INTO eps.CaMoveMember (ItemId, Pair, Side, MemberId, DisplayName) SELECT @i, @p, @s, x.id, LEFT(x.n, 400) FROM OPENJSON(@j) WITH (id UNIQUEIDENTIFIER '$.i', n NVARCHAR(400) '$.n') x WHERE x.id IS NOT NULL") }
    }
    $r
}

function Get-EpsCaMoveLiveDiff {
    <# ENGINE. ONE pair compared LIVE and EXACTLY (DESIGN 24.4): both groups read now, transitive, page by page into SQL, compared in SQL, the rows deleted again.
       An exclude slot needs 0 difference either way; an include slot 0, apart from people added by hand that a person accepted (-Accepted @(@{ g; m })).
       -> @{ Ok; OnlyOld; OnlyNew; Why } - a read that fails = not Ok (nothing is changed on a doubt) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$ItemId, [Parameter(Mandatory)][int]$Pair, [Parameter(Mandatory)]$PairInfo, [object[]]$Accepted = @())
    $p = $PairInfo; $i = [long]$ItemId
    $clean = { try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = $i; p = $Pair } -Query 'DELETE FROM eps.CaMoveMember WHERE ItemId = @i AND Pair = @p') } catch { } }
    try {
        & $clean
        try { [void](Read-EpsCaMoveLiveSide -ConnectionString $ConnectionString -ItemId $ItemId -Pair $Pair -Side 'o' -GroupId "$($p.From)"); [void](Read-EpsCaMoveLiveSide -ConnectionString $ConnectionString -ItemId $ItemId -Pair $Pair -Side 'n' -GroupId "$($p.To)") }
        catch { return @{ Ok = $false; OnlyOld = $null; OnlyNew = $null; Why = "the members of $($p.FromName) and $($p.ToName) could not be read just now ($((("$($_.Exception.Message)") -split "`n")[0].Trim())) - nothing is changed on a doubt" } }
        $acc = if ("$($p.Slot)" -eq 'include') { @($Accepted | Where-Object { "$($_.g)" -ieq "$($p.To)" }) } else { @() }
        $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = $i; p = $Pair; a = (ConvertTo-Json -InputObject @($acc) -Compress) } -Query @'
SELECT (SELECT COUNT(*) FROM eps.CaMoveMember o WHERE o.ItemId = @i AND o.Pair = @p AND o.Side = 'o' AND NOT EXISTS (SELECT 1 FROM eps.CaMoveMember n WHERE n.ItemId = @i AND n.Pair = @p AND n.Side = 'n' AND n.MemberId = o.MemberId)) AS OnlyOld,
       (SELECT COUNT(*) FROM eps.CaMoveMember n WHERE n.ItemId = @i AND n.Pair = @p AND n.Side = 'n' AND NOT EXISTS (SELECT 1 FROM eps.CaMoveMember o WHERE o.ItemId = @i AND o.Pair = @p AND o.Side = 'o' AND o.MemberId = n.MemberId)) AS OnlyNew,
       (SELECT COUNT(*) FROM eps.CaMoveMember n WHERE n.ItemId = @i AND n.Pair = @p AND n.Side = 'n' AND NOT EXISTS (SELECT 1 FROM eps.CaMoveMember o WHERE o.ItemId = @i AND o.Pair = @p AND o.Side = 'o' AND o.MemberId = n.MemberId)
          AND NOT EXISTS (SELECT 1 FROM OPENJSON(@a) WITH (m UNIQUEIDENTIFIER '$.m') z WHERE z.m = n.MemberId)) AS OnlyNewOpen,
       (SELECT STRING_AGG(CONVERT(NVARCHAR(MAX), x.DisplayName), N', ') FROM (SELECT TOP (10) o.DisplayName FROM eps.CaMoveMember o WHERE o.ItemId = @i AND o.Pair = @p AND o.Side = 'o' AND NOT EXISTS (SELECT 1 FROM eps.CaMoveMember n WHERE n.ItemId = @i AND n.Pair = @p AND n.Side = 'n' AND n.MemberId = o.MemberId) ORDER BY o.DisplayName) x) AS OldNames,
       (SELECT STRING_AGG(CONVERT(NVARCHAR(MAX), x.DisplayName), N', ') FROM (SELECT TOP (10) n.DisplayName FROM eps.CaMoveMember n WHERE n.ItemId = @i AND n.Pair = @p AND n.Side = 'n' AND NOT EXISTS (SELECT 1 FROM eps.CaMoveMember o WHERE o.ItemId = @i AND o.Pair = @p AND o.Side = 'o' AND o.MemberId = n.MemberId) ORDER BY n.DisplayName) x) AS NewNames
'@)[0]
        $old = [int]$r.OnlyOld; $new = [int]$r.OnlyNew; $open = if ("$($p.Slot)" -eq 'exclude') { $new } else { [int]$r.OnlyNewOpen }
        if ($old -eq 0 -and $open -eq 0) { return @{ Ok = $true; OnlyOld = 0; OnlyNew = $new; Why = '' } }
        $who = { param($n, $names) "$(if ($n -eq 1) { '1 person' } else { "$n people" })$(if ("$names") { " ($names$(if ($n -gt 10) { ' ...' }))" })" }
        @{ Ok = $false; OnlyOld = $old; OnlyNew = $new; Why = "read live just now, $($p.FromName) and $($p.ToName) do not hold the same people: $(@(if ($old) { "$(& $who $old $r.OldNames) only in $($p.FromName)" }; if ($open) { "$(& $who $open $r.NewNames) only in $($p.ToName)" }) -join ', ')" }
    } finally { & $clean }
}

function Test-EpsCaMoveGroupReady {
    <# ENGINE. The dynamic group of a pair, right before the write: Microsoft Entra's processing of its rule is on and up to date (Graph beta
       membershipRuleProcessingState On + membershipRuleProcessingStatus Succeeded), and nobody waits in Entra Policy Suite's fill queue for the EPS-assigned
       group. -> @{ Ok; Why } - a read that fails = not Ok #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$PairInfo)
    $p = $PairInfo
    try { $g = Invoke-EpsGraph -Path "groups/$($p.From)?`$select=id,displayName,membershipRuleProcessingState,membershipRuleProcessingStatus" }
    catch { return @{ Ok = $false; Why = "$($p.FromName) could not be read just now ($((("$($_.Exception.Message)") -split '->')[-1].Trim())) - nothing is changed on a doubt" } }
    if ("$($g.membershipRuleProcessingState)" -ne 'On') { return @{ Ok = $false; Why = "the rule of $($p.FromName) is $(if ("$($g.membershipRuleProcessingState)") { "$($g.membershipRuleProcessingState)".ToLowerInvariant() } else { 'not known' }), so Microsoft Entra does not keep its members up to date" } }
    $st = "$($g.membershipRuleProcessingStatus.status)"
    if ($st -ne 'Succeeded') { return @{ Ok = $false; Why = "Microsoft Entra is $(if ($st -in 'Running', 'NotStarted') { 'still working out' } else { "not done working out ($(if ($st) { $st } else { 'its state is not known' }))" }) the members of $($p.FromName) - move it when that is done" } }
    $t = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ g = "$($p.To)" } -Query 'SELECT Target FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')".ToLowerInvariant()
    $q = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ t = $(if ($t -in 'user', 'device') { $t } else { '' }) } -Query 'SELECT COUNT(*) FROM eps.TgtFillQueue WHERE @t = N'''' OR ObjectType = @t')
    if ($q -gt 0) { return @{ Ok = $false; Why = "$(if ($q -eq 1) { '1 change waits' } else { "$q changes wait" }) to be put into the EPS-assigned groups - move it when the fill queue is empty" } }
    @{ Ok = $true; Why = '' }
}

function Read-EpsCaMoveBack {
    <# ENGINE. The policy read back LIVE (Graph beta) until the read-back decides (Get-EpsCaMoveDecision): read again while it is not the wanted state and the write
       said it went through (replication), at most $script:EpsCaMoveReadBackWaits. -> @{ Decision; Policy; Why } - a read that fails = Unconfirmed with why #>
    param([Parameter(Mandatory)][string]$PolicyId, [object[]]$Pairs = @(), [bool]$Wrote = $true, [switch]$Back)
    $last = $null; $why = ''; $dec = 'Unconfirmed'
    foreach ($w in @($script:EpsCaMoveReadBackWaits)) {
        if ($w -gt 0) { Invoke-EpsReadBackPause -Seconds $w }
        try { $last = Get-EpsCaLivePolicy -PolicyId $PolicyId; $why = '' } catch { $last = $null; $why = (("$($_.Exception.Message)") -split "`n")[0].Trim() }
        if (-not $last) { if (-not $why) { $why = 'the policy is not in the tenant' }; $dec = 'Unconfirmed'; if (-not $Wrote) { break }; continue }
        $dec = Get-EpsCaMoveDecision -Links @(Get-EpsCaMovePolicyLinks -Policy $last) -Pairs $Pairs -Back:$Back
        if ($dec -eq 'Moved' -or -not $Wrote) { break }
    }
    @{ Decision = $dec; Policy = $last; Why = $why }
}

function Get-EpsCaMoveSwitchRows {
    # ENGINE (SQL). The switch requests the move of ONE policy made since -SinceUtc (the way back starts from them)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PolicyId, [Parameter(Mandatory)][string]$Actor, [Parameter(Mandatory)][datetime]$SinceUtc, [ValidateSet('Switch', 'Rollback')][string]$Kind = 'Switch')
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = $PolicyId; b = $Actor; s = $SinceUtc.AddSeconds(-5); k = $Kind } -Query "SELECT $script:EpsTgtSwitchCols FROM eps.TgtSwitch WHERE Kind = @k AND TargetKind = N'CA' AND TRY_CONVERT(UNIQUEIDENTIFIER, TargetId) = TRY_CONVERT(UNIQUEIDENTIFIER, @t) AND RequestedBy = @b AND RequestedAtUtc >= @s ORDER BY SwitchId" | Where-Object { $_ -and $_.SwitchId })
}

function Invoke-EpsCaMoveBatch {
    <# ENGINE (POST /api/ca/move, the person's signed request; DESIGN 24.4). 1 to $script:EpsCaMoveMax policies, ONE AT A TIME, in the order clicked:
         a. both groups of each pair read LIVE (transitive) and b. compared exactly in SQL (Get-EpsCaMoveLiveDiff);
         c. the dynamic group's processing up to date and the fill queue empty (Test-EpsCaMoveGroupReady);
         d. the policy unchanged since the grid showed it (its hash, -Policies[].expected; the write compares it with the LIVE policy again);
         e. the EXISTING switch path writes it - the signer and the CA package role again, deploy-ready, the backup, ONE PATCH (Invoke-EpsTgtWebSwitch) - and
            THE READ-BACK DECIDES (Read-EpsCaMoveBack, retried for replication): Moved / Not changed / Sent - could not confirm;
         f. Moved: the read-back stored as EPS's copy of the policy and its links, each old -> new pair recorded (eps.CaMovePair, the shadow's hook);
         g. only then the next policy. Anything that is not Moved stops the batch; the rest is "not started".
       -> the route's answer @{ Result = ok | partial | refused | failed; Text; Reason; After } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][object[]]$Policies, [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Ctx, $Confirmation,
          [scriptblock]$Log = { param($l, $m) Write-Host "  [ca-move] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a move runs only in the engine, from a signed request' } }
    $want = @($Policies | Where-Object { $_ -and "$($_.id)" -match '^[0-9a-fA-F-]{36}$' })
    if (-not $want.Count -or $want.Count -gt $script:EpsCaMoveMax) { return @{ Result = 'refused'; Reason = "1 to $script:EpsCaMoveMax policies at a time" } }
    # the plan of each, now (the same reads as the grid)
    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($w in $want) {
        $c = @(Get-EpsCaMoveCandidates -ConnectionString $ConnectionString -PolicyId "$($w.id)")[0]
        $items.Add(@{ PolicyId = "$($w.id)".ToLowerInvariant(); Name = $(if ($c) { $c.Name } else { "$($w.id)" }); Expected = "$($w.expected)"; Pairs = @(if ($c) { @($c.Pairs | ForEach-Object { [ordered]@{ slot = $_.Slot; from = $_.From; to = $_.To; fromName = $_.FromName; toName = $_.ToName } }) }); Plan = $c })
    }
    $bid = New-EpsCaMoveBatch -ConnectionString $ConnectionString -Kind 'move' -Actor $Actor -RequestId "$($Confirmation.RequestId)" -Items @($items)
    if (-not $bid) { return @{ Result = 'refused'; Reason = 'another move or roll back runs now - wait until it ends; the grid shows how far it is' } }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ b = [long]$bid } -Query 'SELECT ItemId, Seq FROM eps.CaMoveItem WHERE BatchId = @b ORDER BY Seq')
    $moved = [System.Collections.Generic.List[string]]::new(); $stop = $null; $state = ''; $n = $items.Count
    try {
        for ($k = 0; $k -lt $n; $k++) {
            $it = $items[$k]; $iid = "$(@($rows | Where-Object { [int]$_.Seq -eq $k + 1 })[0].ItemId)"; $c = $it.Plan
            Write-EpsRequestProgress -Step 'Moving policies' -Done $k -Total $n
            Set-EpsCaMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'Moving' -Text 'Moving...'
            & $Log 'Info' "move $($k + 1) of $($n): $($it.Name)"
            $end = { param($st, $tx) Set-EpsCaMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status $st -Text $tx -ReadBack:($st -ne 'NotChanged' -or $tx -match 'read back') }
            # the plan: what the grid showed must still be what is stored (d), and nothing outside Entra Policy Suite changed it since its last write
            if (-not $c) { $stop = "$($it.Name): not changed - it is not an adopted policy that uses an Entra dynamic group any more (read the policies again)"; & $end 'NotChanged' 'Not changed: it uses no Entra dynamic group any more'; break }
            if (-not $it.Expected -or $it.Expected -ne $c.BodyHash) { $stop = "$($it.Name): not changed - it changed since the grid showed it; look at it again"; & $end 'NotChanged' 'Not changed: it changed since the grid showed it - look at it again'; break }
            if ($c.RecordedHash -and $c.BodyHash -ne $c.RecordedHash) { $stop = "$($it.Name): not changed - it was changed outside Entra Policy Suite since its last write"; & $end 'NotChanged' 'Not changed: it was changed outside Entra Policy Suite - look at it under Policies first'; break }
            $pairs = @($c.Pairs)
            $bad = @($pairs | Where-Object { -not "$($_.To)" -or $_.Paused })
            if ($bad.Count) { $pw = @{ Known = $true }; foreach ($k0 in @($bad[0].Keys)) { $pw[$k0] = $bad[0][$k0] }; $w0 = Get-EpsCaMovePairWhy -Pair $pw; $stop = "$($it.Name): not changed - $w0"; & $end 'NotChanged' "Not changed: $w0"; break }
            # a.-c. each pair live: Entra's processing, the fill queue, the exact compare
            $acc = @(Get-EpsCaMoveAccepted -ConnectionString $ConnectionString -GroupIds @($pairs | Where-Object { $_.Slot -eq 'include' } | ForEach-Object { "$($_.To)" }))
            $why = ''
            for ($q = 0; $q -lt $pairs.Count -and -not $why; $q++) {
                $rd = Test-EpsCaMoveGroupReady -ConnectionString $ConnectionString -PairInfo $pairs[$q]; if (-not $rd.Ok) { $why = $rd.Why; break }
                $df = Get-EpsCaMoveLiveDiff -ConnectionString $ConnectionString -ItemId $iid -Pair ($q + 1) -PairInfo $pairs[$q] -Accepted $acc; if (-not $df.Ok) { $why = $df.Why }
            }
            if ($why) { $stop = "$($it.Name): not changed - $why"; & $end 'NotChanged' "Not changed: $why"; break }
            # e. the write: the existing switch path, every pair of the policy in ONE change; the exact compare above stands for its own live check
            $t0 = [datetime]::UtcNow; $sp = @($pairs | ForEach-Object { @{ Slot = $_.Slot; From = $_.From; To = $_.To } })
            Set-EpsCaMoveChecked -Pairs $sp
            $r = try { Invoke-EpsTgtWebSwitch -Ctx $Ctx -TargetKind 'CA' -TargetId $it.PolicyId -GroupObjectId "$($pairs[0].From)" -TwinObjectId "$($pairs[0].To)" -Expected $it.Expected -Confirmation $Confirmation -Also @($pairs | Select-Object -Skip 1 | ForEach-Object { @{ From = "$($_.From)"; To = "$($_.To)" } }) }
                 catch { @{ Result = 'failed'; State = 'unsure'; Reason = "the write did not end ($((("$($_.Exception.Message)") -split "`n")[0].Trim()))" } }
            finally { Clear-EpsCaMoveChecked }
            $res = "$($r.Result)"; $said = "$(if ($r.Reason) { $r.Reason } else { $r.Text })"
            # nothing was sent when the switch path refused before its write (its own checks, a changed policy); else it may have been
            $wrote = $res -notin 'refused', 'changed', 'missing', 'pending'
            if (-not $wrote) { $stop = "$($it.Name): not changed - $said"; Set-EpsCaMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'NotChanged' -Text "Not changed: $said"; break }
            $rb = Read-EpsCaMoveBack -PolicyId $it.PolicyId -Pairs $sp -Wrote $true
            $sw = @(Get-EpsCaMoveSwitchRows -ConnectionString $ConnectionString -PolicyId $it.PolicyId -Actor $Actor -SinceUtc $t0)
            $ids = (@($sw | ForEach-Object { "$($_.SwitchId)" }) -join ',')
            $at = [datetime]::UtcNow.ToString("HH:mm", [Globalization.CultureInfo]::InvariantCulture)
            if ($rb.Decision -eq 'Moved') {
                # f. stored: the policy as read back and its links (EPS's copy), the pairs for the shadow comparison; a switch row Microsoft did not answer clearly
                # for is marked sent (the read-back shows it), so its Roll back works
                try { [void](Save-EpsTgtCaPolicySnap -ConnectionString $ConnectionString -Policy $rb.Policy) } catch { & $Log 'Warning' "the read-back of $($it.Name) could not be stored: $((("$($_.Exception.Message)") -split "`n")[0])" }
                foreach ($s0 in @($sw | Where-Object { "$($_.Status)" -notin 'Applied', 'SentUnconfirmed' })) { try { Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId "$($s0.SwitchId)" -Status 'SentUnconfirmed' -Text 'the read-back shows the change is there (Move to EPS-assigned groups)' -Row $s0 } catch { } }
                [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$iid; p = [guid]$it.PolicyId; j = (ConvertTo-Json -InputObject @($sp | ForEach-Object { [ordered]@{ s = $_.Slot; o = $_.From; n = $_.To } }) -Compress) } -Query "INSERT INTO eps.CaMovePair (PolicyId, Slot, OldGroupId, NewGroupId, MovedAtUtc, ItemId) SELECT @p, x.s, x.o, x.n, SYSUTCDATETIME(), @i FROM OPENJSON(@j) WITH (s NVARCHAR(10) '$.s', o UNIQUEIDENTIFIER '$.o', n UNIQUEIDENTIFIER '$.n') x")
                Set-EpsCaMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'Moved' -Text "Moved (read back $at)" -ReadBack -SwitchIds $ids
                $moved.Add($it.Name); continue
            }
            if ($rb.Decision -eq 'NotChanged') {
                $w1 = if ($wrote) { "Microsoft shows the policy as before (read back $at)$(if ($said) { ": $said" })" } else { $said }
                Set-EpsCaMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'NotChanged' -Text "Not changed: $w1" -ReadBack:$wrote -SwitchIds $ids
                $stop = "$($it.Name): not changed - $w1"; break
            }
            $w2 = "Sent - could not confirm: $(if ($rb.Why) { "the policy could not be read back ($($rb.Why))" } else { 'the read-back shows the groups neither as before nor as planned' })$(if ($said) { ". $said" }). Read the policies again before you move it again; Roll back puts it back"
            Set-EpsCaMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'Unconfirmed' -Text $w2 -ReadBack -SwitchIds $ids
            $stop = "$($it.Name): $w2"; $state = 'unsure'; break
        }
        Write-EpsRequestProgress -Step 'Moving policies' -Done $n -Total $n
    } catch {
        $e = (("$($_.Exception.Message)") -split "`n")[0]
        try { Complete-EpsCaMoveBatch -ConnectionString $ConnectionString -BatchId $bid -Status 'Failed' -Moved $moved.Count -Text "the batch stopped: $e" } catch { }
        throw
    }
    $line = "$(if ($moved.Count) { "Moved and read back: $($moved -join '; '). " })$(if ($stop) { "Stopped at $stop." } else { '' })".Trim()
    if (-not $line) { $line = 'Nothing to move.' }
    Complete-EpsCaMoveBatch -ConnectionString $ConnectionString -BatchId $bid -Status $(if ($stop) { 'Stopped' } else { 'Done' }) -Moved $moved.Count -Text $line
    $after = @{ batchId = $bid; moved = $moved.Count; total = $n }
    if (-not $stop) { return @{ Result = 'ok'; Text = "$line The old groups stay as they are, so Roll back can go back to them."; After = $after } }
    if ($moved.Count) { return @{ Result = 'partial'; Text = $line; Reason = $stop; After = $after; State = $state } }
    if ($state) { return @{ Result = 'failed'; State = $state; Text = $line; Reason = $stop; After = $after } }
    @{ Result = 'refused'; Reason = $stop; After = $after }
}

function Invoke-EpsCaMoveRollback {
    <# ENGINE (POST /api/ca/rollback, the person's signed request; DESIGN 24.4 "Roll back (per policy or per batch) swaps back to it with one click while
       it exists"). -PolicyIds: those policies' newest move; -Last: every policy of the newest move batch. Each, one at a time: the old groups still there
       (read live), the EXISTING roll back of its switch (Invoke-EpsTgtWebRollback: the signer, the backup, ONE PATCH, its read back), then THE READ-BACK DECIDES;
       went back = the move is marked rolled back (eps.CaMoveItem / eps.CaMovePair) and the policy stored. Anything else stops. -> the route's answer #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$PolicyIds = @(), [switch]$Last, [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Ctx, $Confirmation,
          [scriptblock]$Log = { param($l, $m) Write-Host "  [ca-move] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a roll back runs only in the engine, from a signed request' } }
    $rec = @(Get-EpsCaMoveRecent -ConnectionString $ConnectionString)
    $pick = if ($Last) { @($rec | Where-Object { $_.lastBatch }) } else { $ids = @($PolicyIds | ForEach-Object { "$_".ToLowerInvariant() }); @($rec | Where-Object { $ids -contains "$($_.policyId)" }) }
    if (-not $pick.Count) { return @{ Result = 'refused'; Reason = 'nothing to roll back: no policy moved in the last 30 days that is not rolled back already' } }
    if ($pick.Count -gt $script:EpsCaMoveMax) { return @{ Result = 'refused'; Reason = "1 to $script:EpsCaMoveMax policies at a time" } }
    $items = @(foreach ($x in $pick) {
        $o = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = [long]"$($x.itemId)" } -Query 'SELECT PairsJson, SwitchIds FROM eps.CaMoveItem WHERE ItemId = @i')[0]
        $pj = @(try { "$($o.PairsJson)" | ConvertFrom-Json } catch { @() })
        @{ PolicyId = "$($x.policyId)"; Name = "$($x.name)"; RollbackOf = "$($x.itemId)"; SwitchIds = "$($o.SwitchIds)"; Pairs = @($pj | Where-Object { $_ } | ForEach-Object { [ordered]@{ slot = "$($_.slot)"; from = "$($_.from)"; to = "$($_.to)"; fromName = "$($_.fromName)"; toName = "$($_.toName)" } }) }
    })
    $bid = New-EpsCaMoveBatch -ConnectionString $ConnectionString -Kind 'rollback' -Actor $Actor -RequestId "$($Confirmation.RequestId)" -Items $items
    if (-not $bid) { return @{ Result = 'refused'; Reason = 'another move or roll back runs now - wait until it ends; the grid shows how far it is' } }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ b = [long]$bid } -Query 'SELECT ItemId, Seq FROM eps.CaMoveItem WHERE BatchId = @b ORDER BY Seq')
    $back = [System.Collections.Generic.List[string]]::new(); $stop = $null; $state = ''; $n = $items.Count
    try {
        for ($k = 0; $k -lt $n; $k++) {
            $it = $items[$k]; $iid = "$(@($rows | Where-Object { [int]$_.Seq -eq $k + 1 })[0].ItemId)"
            Write-EpsRequestProgress -Step 'Rolling back policies' -Done $k -Total $n
            Set-EpsCaMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'Moving' -Text 'Rolling back...'
            $sp = @($it.Pairs | ForEach-Object { @{ Slot = "$($_.slot)"; From = "$($_.from)"; To = "$($_.to)" } })
            $first = @("$($it.SwitchIds)" -split ',' | Where-Object { "$_" -match '^\d{1,18}$' })[0]
            if (-not $first -or -not $sp.Count) { $stop = "$($it.Name): not changed - this move has no switch to roll back"; Set-EpsCaMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'NotChanged' -Text 'Not changed: this move has no switch to roll back'; break }
            # while it exists (DESIGN 24.4): each old group read live
            $gone = @(foreach ($p in $it.Pairs) { try { [void](Invoke-EpsGraph -Path "groups/$($p.from)?`$select=id") } catch { if (Test-EpsGraphNotFound -ErrorRecord $_) { "$($p.fromName)" } else { "$($p.fromName) (could not be read: $((("$($_.Exception.Message)") -split '->')[-1].Trim()))" } } })
            if ($gone.Count) { $w0 = "the old group is not there any more: $($gone -join ', ') - it cannot go back to it"; $stop = "$($it.Name): not changed - $w0"; Set-EpsCaMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'NotChanged' -Text "Not changed: $w0"; break }
            $t0 = [datetime]::UtcNow
            $r = try { Invoke-EpsTgtWebRollback -Ctx $Ctx -TargetKind 'CA' -TargetId $it.PolicyId -ChangeId $first -Confirmation $Confirmation }
                 catch { @{ Result = 'failed'; State = 'unsure'; Reason = "the roll back did not end ($((("$($_.Exception.Message)") -split "`n")[0].Trim()))" } }
            $res = "$($r.Result)"; $said = "$(if ($r.Reason) { $r.Reason } else { $r.Text })"; $wrote = $res -notin 'refused', 'changed', 'missing', 'pending'
            if (-not $wrote) { $stop = "$($it.Name): not changed - $said"; Set-EpsCaMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'NotChanged' -Text "Not changed: $said"; break }
            $rb = Read-EpsCaMoveBack -PolicyId $it.PolicyId -Pairs $sp -Wrote $true -Back
            $ids = (@(Get-EpsCaMoveSwitchRows -ConnectionString $ConnectionString -PolicyId $it.PolicyId -Actor $Actor -SinceUtc $t0 -Kind 'Rollback' | ForEach-Object { "$($_.SwitchId)" }) -join ',')
            $at = [datetime]::UtcNow.ToString("HH:mm", [Globalization.CultureInfo]::InvariantCulture)
            if ($rb.Decision -eq 'Moved') {
                try { [void](Save-EpsTgtCaPolicySnap -ConnectionString $ConnectionString -Policy $rb.Policy) } catch { }
                [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ o = [long]$it.RollbackOf } -Query "SET XACT_ABORT ON; BEGIN TRAN; UPDATE eps.CaMovePair SET RolledBackAtUtc = SYSUTCDATETIME() WHERE ItemId = @o AND RolledBackAtUtc IS NULL; UPDATE eps.CaMoveItem SET Status = N'RolledBack', StatusText = N'Rolled back', UpdatedAtUtc = SYSUTCDATETIME() WHERE ItemId = @o; COMMIT;")
                Set-EpsCaMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'Moved' -Text "Rolled back (read back $at)" -ReadBack -SwitchIds $ids
                $back.Add($it.Name); continue
            }
            if ($rb.Decision -eq 'NotChanged') {
                $w1 = if ($wrote) { "Microsoft shows the policy as before (read back $at)$(if ($said) { ": $said" })" } else { $said }
                Set-EpsCaMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'NotChanged' -Text "Not changed: $w1" -ReadBack:$wrote -SwitchIds $ids
                $stop = "$($it.Name): not changed - $w1"; break
            }
            $w2 = "Sent - could not confirm: $(if ($rb.Why) { "the policy could not be read back ($($rb.Why))" } else { 'the read-back shows the groups neither as before nor as planned' })$(if ($said) { ". $said" }). Read the policies again"
            Set-EpsCaMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'Unconfirmed' -Text $w2 -ReadBack -SwitchIds $ids
            $stop = "$($it.Name): $w2"; $state = 'unsure'; break
        }
        Write-EpsRequestProgress -Step 'Rolling back policies' -Done $n -Total $n
    } catch {
        $e = (("$($_.Exception.Message)") -split "`n")[0]
        try { Complete-EpsCaMoveBatch -ConnectionString $ConnectionString -BatchId $bid -Status 'Failed' -Moved $back.Count -Text "the roll back stopped: $e" } catch { }
        throw
    }
    $line = "$(if ($back.Count) { "Rolled back and read back: $($back -join '; '). " })$(if ($stop) { "Stopped at $stop." })".Trim()
    Complete-EpsCaMoveBatch -ConnectionString $ConnectionString -BatchId $bid -Status $(if ($stop) { 'Stopped' } else { 'Done' }) -Moved $back.Count -Text $line
    $after = @{ batchId = $bid; rolledBack = $back.Count; total = $n }
    if (-not $stop) { return @{ Result = 'ok'; Text = "$line The policies use the Entra dynamic groups again."; After = $after } }
    if ($back.Count) { return @{ Result = 'partial'; Text = $line; Reason = $stop; After = $after; State = $state } }
    if ($state) { return @{ Result = 'failed'; State = $state; Text = $line; Reason = $stop; After = $after } }
    @{ Result = 'refused'; Reason = $stop; After = $after }
}

# ---- MEMBERS-PANEL-1 (DESIGN 24.11, owner 2026-12-20 ~14:45Z: "everywhere i must have an easy way to see members - i am in the blind here") -----------
# THE members view every page uses (the CA move grid first; Group pairs, the Intune move grid and the other pages reuse it): ONE group, or TWO side by side
# (a pair: the old group and its exact twin) - who, and why they are in it; paged, searched and filtered IN SQL from the stored lists (never a group in
# memory); for a pair who is only in the first (missing after the move) and who only in the second (extra), by name. GET /api/groups/members-view.
function Get-EpsMembersWhy {
    <# SQL READ. Why each member of ONE group is in it, for one page of members: by field (an Entra dynamic group's rule), by hand (until <date>) - a person
       added them, by tag (Entra Policy Suite added them from the tags), or outside change (in the group, and Entra Policy Suite never added them).
       -> hashtable member id (lower case) -> @{ Why = field | hand | tag | outside; Until; By } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupId, [string[]]$MemberIds = @(), [string]$GroupType = '')
    $out = @{}; $ids = @($MemberIds | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    if (-not $ids.Count) { return $out }
    if ($GroupType -eq 'Dynamic') { foreach ($i in $ids) { $out[$i] = @{ Why = 'field' } }; return $out }
    $g = "$GroupId".ToLowerInvariant()
    $picks = (Get-EpsTgtPicks -ConnectionString $ConnectionString -GroupObjectIds @($g))[$g]
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = [guid]$g; j = (ConvertTo-Json -InputObject @($ids) -Compress) } -Query @'
SELECT LOWER(CONVERT(NVARCHAR(36), x.Mid)) AS WhyMemberId,
       (SELECT TOP (1) c.Actor FROM eps.GroupMemberChange c WHERE c.GroupObjectId = @g AND c.MemberId = x.Mid AND c.Action = N'Add' AND c.Mode = N'Live' AND c.Status IN (N'Applied', N'Skipped') ORDER BY c.ChangeId DESC) AS AddedBy
FROM (SELECT DISTINCT TRY_CONVERT(UNIQUEIDENTIFIER, value) AS Mid FROM OPENJSON(@j)) x WHERE x.Mid IS NOT NULL
'@)) {
        $k = "$($r.WhyMemberId)"; if (-not $k) { continue }
        $pk = if ($picks) { $picks[$k] }
        $out[$k] = if ($pk) { @{ Why = 'hand'; Until = $(if ($pk.UntilUtc) { Format-EpsCaMoveTime $pk.UntilUtc }); By = "$($pk.By)" } }
                   elseif ($r.AddedBy -is [string] -and "$($r.AddedBy)") { @{ Why = 'tag' } } else { @{ Why = 'outside' } }
    }
    $out
}

function Get-EpsMembersView {
    <# SQL READ. The members panel's page. -GroupIds: one group, or two (a pair: the first = the group in use now, the second = the one it goes to).
       -View all | missing (only in the first) | extra (only in the second) | both (in both); -Search: a part of the name or the id; -Page / -PageSize (1 - 500).
       -> @{ groups = @({ id; name; type; members (stored count); rows (stored rows); known; readUtc }); total; missing; extra; rows = @({ id; name; type; inFirst;
       inSecond; why; whyFirst; whySecond; until }) } - counts from the store with their age; "Read now" reads the groups live (POST /api/targeting/sync) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string[]]$GroupIds, [ValidateSet('all', 'missing', 'extra', 'both')][string]$View = 'all', [string]$Search = '', [int]$Page = 1, [int]$PageSize = 100, [switch]$All)
    $ids = @($GroupIds | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    if ($ids.Count -lt 1 -or $ids.Count -gt 2) { throw 'one group, or two side by side' }
    $vw = if ($ids.Count -eq 1) { 'all' } else { $View }   # one group has no sides
    $a = $ids[0]; $b = if ($ids.Count -eq 2) { $ids[1] } else { $ids[0] }
    $PageSize = [math]::Min(500, [math]::Max(1, $PageSize)); $Page = [math]::Max(1, $Page)
    $gs = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($ids) -Compress) } -Query @'
SELECT LOWER(CONVERT(NVARCHAR(36), g.ObjectId)) AS ViewGroupId, g.DisplayName, g.GroupType, g.MemberCount, g.SeenAtUtc,
       (SELECT COUNT(*) FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = g.ObjectId) AS StoredRows, (SELECT MAX(m.SeenAtUtc) FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = g.ObjectId) AS MembersSeenUtc
FROM eps.TgtGroupSnap g WHERE g.ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))
'@)
    $q = "$Search".Trim(); $like = if ($q) { '%' + $q.Replace('[', '[[]').Replace('%', '[%]').Replace('_', '[_]') + '%' } else { '' }
    $p = @{ a = [guid]$a; b = [guid]$b; q = $like; v = $vw; k = $(if ($All) { 0 } else { ($Page - 1) * $PageSize }); n = $(if ($All) { 1000000 } else { $PageSize }) }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query @'
WITH u AS (
  SELECT m.MemberId, MAX(m.DisplayName) AS DisplayName, MAX(m.MemberType) AS MemberType,
         MAX(CASE WHEN m.GroupObjectId = @a THEN 1 ELSE 0 END) AS InA, MAX(CASE WHEN m.GroupObjectId = @b THEN 1 ELSE 0 END) AS InB
  FROM eps.TgtMemberSnap m WHERE m.GroupObjectId IN (@a, @b) AND m.MemberType <> N'group' GROUP BY m.MemberId),
f AS (SELECT u.*, SUM(CASE WHEN u.InA = 1 AND u.InB = 0 THEN 1 ELSE 0 END) OVER () AS OnlyA, SUM(CASE WHEN u.InB = 1 AND u.InA = 0 THEN 1 ELSE 0 END) OVER () AS OnlyB FROM u)
SELECT LOWER(CONVERT(NVARCHAR(36), f.MemberId)) AS ViewMemberId, f.DisplayName, f.MemberType, f.InA, f.InB, f.OnlyA, f.OnlyB, COUNT(*) OVER () AS Total
FROM f
WHERE (@v = N'all' OR (@v = N'missing' AND f.InA = 1 AND f.InB = 0) OR (@v = N'extra' AND f.InB = 1 AND f.InA = 0) OR (@v = N'both' AND f.InA = 1 AND f.InB = 1))
  AND (@q = N'' OR f.DisplayName LIKE @q OR CONVERT(NVARCHAR(36), f.MemberId) LIKE @q)
ORDER BY f.DisplayName, f.MemberId OFFSET @k ROWS FETCH NEXT @n ROWS ONLY
'@ | Where-Object { $_ -and $_.ViewMemberId })
    $gi = @{}; foreach ($g in $gs) { $gi["$($g.ViewGroupId)"] = $g }
    $type = { param($id) "$(if ($gi[$id]) { $gi[$id].GroupType })" }
   $wa = Get-EpsMembersWhy -ConnectionString $ConnectionString -GroupId $a -MemberIds @($rows | Where-Object { [int]$_.InA -eq 1 } | ForEach-Object { "$($_.ViewMemberId)" }) -GroupType (& $type $a)
    $wb = if ($ids.Count -eq 2) { Get-EpsMembersWhy -ConnectionString $ConnectionString -GroupId $b -MemberIds @($rows | Where-Object { [int]$_.InB -eq 1 } | ForEach-Object { "$($_.ViewMemberId)" }) -GroupType (& $type $b) } else { @{} }
    $f0 = @($rows)[0]
    [ordered]@{ view = $vw; search = $q; page = $Page; pageSize = $PageSize; total = $(if ($f0) { [int]$f0.Total } else { 0 })
        missing = $(if ($ids.Count -eq 2 -and $f0) { [int]$f0.OnlyA } elseif ($ids.Count -eq 2) { $null }); extra = $(if ($ids.Count -eq 2 -and $f0) { [int]$f0.OnlyB } elseif ($ids.Count -eq 2) { $null })
        groups = @(foreach ($id in $ids) { $g = $gi[$id]; [ordered]@{ id = $id; name = $(if ($g) { "$($g.DisplayName)" } else { $id }); type = $(if ($g) { "$($g.GroupType)" } else { '' })
            members = $(if ($g -and $g.MemberCount -is [int]) { [int]$g.MemberCount }); stored = $(if ($g) { [int]$g.StoredRows } else { 0 })
            known = [bool]($g -and $g.MemberCount -is [int] -and [int]$g.MemberCount -eq [int]$g.StoredRows); readUtc = $(if ($g) { Format-EpsCaMoveTime $(if ($g.MembersSeenUtc -is [datetime]) { $g.MembersSeenUtc } else { $g.SeenAtUtc }) }) } })
        rows = @(foreach ($r in $rows) { $k = "$($r.ViewMemberId)"; $x = $wa[$k]; $y = $wb[$k]
            [ordered]@{ id = $k; name = "$(if ($r.DisplayName -is [string]) { $r.DisplayName })"; type = "$($r.MemberType)"; inFirst = ([int]$r.InA -eq 1); inSecond = ([int]$r.InB -eq 1)
                whyFirst = $(if ($x) { $x.Why }); whySecond = $(if ($y) { $y.Why }); until = $(if ($y -and $y.Until) { $y.Until } elseif ($x -and $x.Until) { $x.Until }) } }) }
}
