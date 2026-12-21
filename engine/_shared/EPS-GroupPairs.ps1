# EntraPolicySuite -- GROUP-PAIRS-1: Groups > Group pairs and the shadow after a move (DESIGN 24.2 / 24.4 / 24.8 step 4, approved by the owner 2026-12-20
# ~13:50Z: "approved, start building the redesign").
#
#   A group pair = an old (Entra dynamic) group and its EPS-assigned twin. "Equal means equal" (DESIGN 24.1): the two STORED member lists are compared IN SQL
#   (EXCEPT both ways: the counts and the first names) at any size - never a group in memory. The lamp:
#     green = exactly the same people; amber = they differ only by people added by hand that a person accepted (until their end date), only by fill work that
#     waits in the queue, or (a pair a policy was moved onto) any divergence in the shadow time - with an alert; red = they differ; grey = not known (a list is
#     not stored whole yet: "Read the members").
#   Get-EpsGroupPairCompare is THE compare: the Group pairs grid (stored, every cycle), the switch's live check (both groups read page by page into
#   eps.GroupPairLive right before a write) and the preview of a large pair use it. Get-EpsCaMoveGrid's lamps read the same stored lists.
#   The shadow (DESIGN 24.4): every pair in eps.CaMovePair (and, 2.1.162 INTUNE-MOVE-1, eps.IntuneMovePair) that is not rolled back is compared each cycle for Targeting.Shadow.Days (14) after its move, or until
#   a person ends it; a divergence turns the lamp amber and raises the "Target groups out of sync" alert (Get-EpsReportMailAlerts).
#   The paged store (owner 2026-12-19: "you cannot have 1000000 users in memory"): Read-EpsGroupMembersPaged reads a group's members page by page into
#   eps.GroupPairLive and replaces its stored list in one set-based transaction - the 5,000-member cap is lifted for the groups EPS manages or a policy uses.

Set-StrictMode -Off

$script:EpsGroupPairNames = 10                 # the first names each way the compare gives (the panel shows them all, paged)
$script:EpsGroupPairShadowDaysDefault = 14     # DESIGN 24.4: "default 14 days, or until the admin ends it" (setting Targeting.Shadow.Days)
$script:EpsGroupPairLamps = @{ red = 0; amber = 1; grey = 2; green = 3 }

# ---- PURE ------------------------------------------------------------------------------------------------------------------------------------------------
function ConvertTo-EpsGroupPairMemberType {
    # PURE. A Graph @odata.type -> user | device | group | other
    param([string]$ODataType)
    switch -Wildcard ($ODataType) { '*user' { 'user' } '*device' { 'device' } '*group' { 'group' } '' { 'user' } default { 'other' } }
}

function Get-EpsGroupPairLamp {
    <# PURE. The lamp of ONE pair. -Pair @{ HasTwin; Known; Missing; Extra (not added by hand); HandOpen (added by hand, not accepted); Accepted; Queued (of the
       difference, waiting in the fill queue); Shadow ($true = a policy was moved onto this pair and its shadow time runs) } -> green | amber | red | grey #>
    param([Parameter(Mandatory)]$Pair)
    if (-not $Pair.HasTwin -or -not $Pair.Known) { return 'grey' }
    $open = [long]"0$($Pair.Missing)" + [long]"0$($Pair.Extra)" + [long]"0$($Pair.HandOpen)"
    $acc = [long]"0$($Pair.Accepted)"
    if ($open -eq 0) { if ($acc -eq 0) { return 'green' } else { return 'amber' } }
    if ($Pair.Shadow) { return 'amber' }                                     # DESIGN 24.4: any divergence in the shadow = amber + the alert
    if ([long]"0$($Pair.Queued)" -ge $open) { return 'amber' }               # only fill work that waits
    'red'
}

function Get-EpsGroupPairWhy {
    # PURE. The lamp in plain words (the grid's line under the lamp)
    param([Parameter(Mandatory)]$Pair)
    $p = { param($n) if ([long]$n -eq 1) { '1 person' } else { "$n people" } }
    if (-not $Pair.HasTwin) { return 'no EPS-assigned group yet - create it on Groups' }
    if (-not $Pair.Known) { return 'the members of one of the two groups are not all stored here yet - Read the members' }
    $m = [long]"0$($Pair.Missing)"; $e = [long]"0$($Pair.Extra)"; $h = [long]"0$($Pair.HandOpen)"; $a = [long]"0$($Pair.Accepted)"; $q = [long]"0$($Pair.Queued)"
    $bits = [System.Collections.Generic.List[string]]::new()
    if ($m) { $bits.Add("$(& $p $m) missing in the EPS-assigned group") }
    if ($e) { $bits.Add("$(& $p $e) extra in the EPS-assigned group") }
    if ($h) { $bits.Add("$(& $p $h) added by hand, not accepted") }
    if (-not $bits.Count) { if ($a) { return "the same people, apart from $(& $p $a) added by hand and accepted" } else { return 'exactly the same people' } }
    $t = $bits -join ', '
    if ($a) { $t += "; $(& $p $a) added by hand and accepted" }
    if ($Pair.Shadow) { $t += ' - a policy was moved onto this pair: the old group and its twin drifted apart' }
    elseif ($q -ge ($m + $e + $h)) { $t += ' - waiting in the fill queue only' }
    $t
}

function Split-EpsGroupPairPicks {
    <# PURE. The people added by hand that make the EPS-assigned group (-GroupId) differ (-List @(@{ Id; Name })) against its accept record (-Accepted: a set of
       ids) -> @{ Ids; Names; Open; Accepted; Hash } - the shape and the hash of Get-EpsTgtPickDiff (2.1.138), so an accept made on any page counts here #>
    # -Total (2.1.162 review A M2): the EXACT count of the compare (PdN / LoseN). The list holds at most 5,000; when the count is larger the rest is not known by id,
    # so it counts as NOT accepted (fail closed: Cut = $true, Open holds one marker per unlisted person's group of them, Names says how many more). -1 = the list is whole
    param([string]$GroupId, [object[]]$List = @(), $Accepted, [long]$Total = -1)
    $gid = "$GroupId".ToLowerInvariant(); $rows = @($List | Where-Object { $_ -and "$($_.Id)" })
    $more = if ($Total -gt $rows.Count) { $Total - $rows.Count } else { 0 }
    if (-not $rows.Count -and -not $more) { return @{ Ids = @(); Names = @(); Open = @(); Accepted = @(); Hash = ''; Cut = $false } }
    $acc = @{}; foreach ($i in @($Accepted)) { if ("$i") { $acc["$i".ToLowerInvariant()] = $true } }
    $ids = @($rows | ForEach-Object { "$($_.Id)".ToLowerInvariant() } | Sort-Object)
    $names = @($rows | ForEach-Object { $(if ("$($_.Name)") { "$($_.Name)" } else { "$($_.Id)" }) } | Sort-Object)
    $open = @($ids | Where-Object { -not $acc.ContainsKey($_) })
    if ($more) { $names += "$more more people (over 5,000 added by hand - too many to list by name)"; $open += "more:$more" }
    @{ Ids = $ids; Names = $names; Open = $open; Accepted = @($ids | Where-Object { $acc.ContainsKey($_) }); Cut = [bool]$more
       Hash = ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes("$gid|$($ids -join ',')$(if ($more) { "|$more" })")))).Replace('-', '').Substring(0, 24).ToLowerInvariant() }
}

function ConvertTo-EpsGroupPairParity {
    <# PURE. A compare (Get-EpsGroupPairCompare) -> the parity the switch rules read (Get-EpsTgtParity's shape): Colour (green = exactly equal; a paused / errored
       dynamic group never green), Missing / Extra (the first names), MissingCount / ExtraCount (exact), Percent, FromCount, ToCount, Mixed. The people added by
       hand (Pd: in the group after; Lose: in the group now) are left out of both sides, as Get-EpsTgtSwitchLiveRules always did #>
    param([Parameter(Mandatory)]$Compare, [string]$ProcessingState = 'On')
    $c = $Compare; $miss = [long]$c.Missing; $ext = [long]$c.Extra
    $from = [long]$c.FromN - [long]$c.LoseN; $to = [long]$c.ToN - [long]$c.PdN
    $diff = $miss + $ext; $base = [math]::Max($from, $to); $pct = if ($base) { 100.0 * $diff / $base } else { 0 }
    $colour = if ($diff -eq 0) { 'green' } else { 'red' }
    if ("$ProcessingState" -and "$ProcessingState" -notin 'On', 'Evaluated', '') { $colour = $(if ($colour -eq 'green') { 'yellow' } else { $colour }) }
    @{ Colour = $colour; Missing = @($c.MissingList); Extra = @($c.ExtraList); MissingCount = $miss; ExtraCount = $ext; Percent = [math]::Round($pct, 2); FromCount = $from; ToCount = $to; Mixed = [bool]$c.Mixed }
}

function Format-EpsGroupPairNames {
    # PURE. The first names of a list, with "and N more" when the count is larger
    param([object[]]$List = @(), [long]$Count = 0)
    $n = @($List | Where-Object { $_ } | ForEach-Object { if ("$($_.Name)") { "$($_.Name)" } else { "$($_.Id)" } })
    $t = "$($n -join ', ')$(if ($Count -gt $n.Count) { " and $($Count - $n.Count) more" })"
    if ($t.Length -gt 1000) { $t.Substring(0, 996) + ' ...' } else { $t }   # the stored column holds 1000
}

# ---- SQL reads (web and engine) ----------------------------------------------------------------------------------------------------------------------------
$script:EpsGroupPairCompareSql = @'
WITH o AS (#O#), n AS (#N#),
pt AS (SELECT DISTINCT TRY_CONVERT(UNIQUEIDENTIFIER, value) AS Id FROM OPENJSON(@pt) WHERE TRY_CONVERT(UNIQUEIDENTIFIER, value) IS NOT NULL),
pf AS (SELECT DISTINCT TRY_CONVERT(UNIQUEIDENTIFIER, value) AS Id FROM OPENJSON(@pf) WHERE TRY_CONVERT(UNIQUEIDENTIFIER, value) IS NOT NULL),
oo AS (SELECT Id FROM o EXCEPT SELECT Id FROM n),
nn AS (SELECT Id FROM n EXCEPT SELECT Id FROM o),
pd AS (SELECT nn.Id FROM nn JOIN pt ON pt.Id = nn.Id),
lo AS (SELECT oo.Id FROM oo JOIN pf ON pf.Id = oo.Id),
mi AS (SELECT Id FROM oo EXCEPT SELECT Id FROM lo),
ex AS (SELECT Id FROM nn EXCEPT SELECT Id FROM pd)
SELECT N'sum' AS PairK, CAST(NULL AS NVARCHAR(36)) AS PairId, CAST(NULL AS NVARCHAR(400)) AS PairNm, CAST(NULL AS NVARCHAR(10)) AS PairTy,
       (SELECT COUNT_BIG(*) FROM o) AS FromN, (SELECT COUNT_BIG(*) FROM n) AS ToN, (SELECT COUNT_BIG(*) FROM mi) AS MissN, (SELECT COUNT_BIG(*) FROM ex) AS ExtraN,
       (SELECT COUNT_BIG(*) FROM lo) AS LoseN, (SELECT COUNT_BIG(*) FROM pd) AS PdN,
       (SELECT COUNT(DISTINCT z.Ty) FROM (SELECT o.Ty FROM o WHERE NOT EXISTS (SELECT 1 FROM lo WHERE lo.Id = o.Id) UNION ALL SELECT n.Ty FROM n WHERE NOT EXISTS (SELECT 1 FROM pd WHERE pd.Id = n.Id)) z WHERE z.Ty IN (N'user', N'device')) AS Kinds,
       #KNOWN# AS KnownBoth, #READ# AS ReadAtUtc
UNION ALL SELECT N'miss', LOWER(CONVERT(NVARCHAR(36), t.Id)), t.Nm, t.Ty, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL FROM (SELECT TOP (@k) o.Id, o.Nm, o.Ty FROM o JOIN mi ON mi.Id = o.Id ORDER BY o.Nm, o.Id) t
UNION ALL SELECT N'extra', LOWER(CONVERT(NVARCHAR(36), t.Id)), t.Nm, t.Ty, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL FROM (SELECT TOP (@k) n.Id, n.Nm, n.Ty FROM n JOIN ex ON ex.Id = n.Id ORDER BY n.Nm, n.Id) t
UNION ALL SELECT N'pd', LOWER(CONVERT(NVARCHAR(36), t.Id)), t.Nm, t.Ty, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL FROM (SELECT TOP (5000) n.Id, n.Nm, n.Ty FROM n JOIN pd ON pd.Id = n.Id ORDER BY n.Id) t
UNION ALL SELECT N'lose', LOWER(CONVERT(NVARCHAR(36), t.Id)), t.Nm, t.Ty, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL FROM (SELECT TOP (5000) o.Id, o.Nm, o.Ty FROM o JOIN lo ON lo.Id = o.Id ORDER BY o.Id) t
'@
# the two sources: the STORED lists (eps.TgtMemberSnap, the nested group rows left out) or the rows a live read put in eps.GroupPairLive
$script:EpsGroupPairStoredO = "SELECT s.MemberId AS Id, s.DisplayName AS Nm, s.MemberType AS Ty FROM eps.TgtMemberSnap s WHERE s.GroupObjectId = @f AND s.MemberType <> N'group'"
$script:EpsGroupPairStoredN = "SELECT s.MemberId AS Id, s.DisplayName AS Nm, s.MemberType AS Ty FROM eps.TgtMemberSnap s WHERE s.GroupObjectId = @t AND s.MemberType <> N'group'"
$script:EpsGroupPairLiveO = "SELECT s.MemberId AS Id, s.DisplayName AS Nm, s.MemberType AS Ty FROM eps.GroupPairLive s WHERE s.RunId = @r AND s.Side = 'o'"
$script:EpsGroupPairLiveN = "SELECT s.MemberId AS Id, s.DisplayName AS Nm, s.MemberType AS Ty FROM eps.GroupPairLive s WHERE s.RunId = @r AND s.Side = 'n'"
$script:EpsGroupPairKnownSql = "CASE WHEN EXISTS (SELECT 1 FROM eps.TgtGroupSnap g WHERE g.ObjectId = @f AND g.MemberCount = (SELECT COUNT(*) FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = @f)) AND EXISTS (SELECT 1 FROM eps.TgtGroupSnap g WHERE g.ObjectId = @t AND g.MemberCount = (SELECT COUNT(*) FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = @t)) THEN 1 ELSE 0 END"
$script:EpsGroupPairReadSql = '(SELECT MIN(g.SeenAtUtc) FROM eps.TgtGroupSnap g WHERE g.ObjectId IN (@f, @t))'

function Get-EpsGroupPairCompare {
    <# SQL READ. THE compare of ONE pair, set based in SQL at any size (EXCEPT both ways) - never a list in memory.
       -FromGroupId: the group now (old, Entra dynamic); -ToGroupId: the group after (its EPS-assigned twin). Source: the STORED lists, or -RunId = the rows a live
       read put in eps.GroupPairLive (side o / n). -PicksTo / -PicksFrom: the ids of the people added by hand to each (Get-EpsTgtPicks) - they are counted apart.
       -> @{ Known; ReadAtUtc; FromN; ToN; Missing; Extra; LoseN; PdN; Mixed; MissingList; ExtraList (the first -Names); PdList; LoseList (each @{ Id; Name; Type }) } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$FromGroupId, [Parameter(Mandatory)][string]$ToGroupId, [string]$RunId = '',
          [string[]]$PicksTo = @(), [string[]]$PicksFrom = @(), [int]$Names = $script:EpsGroupPairNames)
    $live = [bool]$RunId
    $sql = $script:EpsGroupPairCompareSql.Replace('#O#', $(if ($live) { $script:EpsGroupPairLiveO } else { $script:EpsGroupPairStoredO })).Replace('#N#', $(if ($live) { $script:EpsGroupPairLiveN } else { $script:EpsGroupPairStoredN })).
        Replace('#KNOWN#', $(if ($live) { '1' } else { $script:EpsGroupPairKnownSql })).Replace('#READ#', $(if ($live) { 'SYSUTCDATETIME()' } else { $script:EpsGroupPairReadSql }))
    $j = { param($l) ConvertTo-Json -InputObject @($l | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique) -Compress }
    $g = { param($v) $x = [guid]::Empty; if ([guid]::TryParse("$v", [ref]$x)) { $x } else { [guid]::Empty } }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ f = (& $g $FromGroupId); t = (& $g $ToGroupId); r = $(if ($live) { [guid]$RunId } else { [guid]::Empty }); pt = (& $j $PicksTo); pf = (& $j $PicksFrom); k = [math]::Max(0, $Names) } -Query $sql)
    $s = @($rows | Where-Object { "$($_.PairK)" -eq 'sum' })[0]
    if (-not $s) { throw 'the compare gave no answer' }
    $obj = { param($k) @($rows | Where-Object { "$($_.PairK)" -eq $k } | ForEach-Object { @{ Id = "$($_.PairId)"; Name = "$(if ($_.PairNm -is [string]) { $_.PairNm })"; Type = "$(if ($_.PairTy -is [string]) { $_.PairTy })" } }) }
    @{ Known = ([int]$s.KnownBoth -eq 1); ReadAtUtc = $(if ($s.ReadAtUtc -is [datetime]) { $s.ReadAtUtc }); FromN = [long]$s.FromN; ToN = [long]$s.ToN; Missing = [long]$s.MissN; Extra = [long]$s.ExtraN
       LoseN = [long]$s.LoseN; PdN = [long]$s.PdN; Mixed = ([int]$s.Kinds -gt 1); MissingList = @(& $obj 'miss'); ExtraList = @(& $obj 'extra'); PdList = @(& $obj 'pd'); LoseList = @(& $obj 'lose') }
}

function Get-EpsGroupPairAccepted {
    <# SQL READ. 2.1.138 PILOT-MEMBERS-1, made the one model (DESIGN 24.10 / 23.11): the people added by hand to these EPS-assigned groups that a person ACCEPTED
       (eps.Setting Targeting.Move.Picks.<group>) - an accept whose end date (untilUtc) has passed counts for nothing. -> hashtable group (lower case) -> @(ids) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$GroupIds = @())
    $out = @{}; $ids = @($GroupIds | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    if (-not $ids.Count) { return $out }
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($ids | ForEach-Object { "Targeting.Move.Picks.$_" }) -Compress) } -Query 'SELECT Name, Value FROM eps.Setting WHERE Name IN (SELECT value FROM OPENJSON(@j))')) {
        if ("$($r.Name)" -notmatch '^Targeting\.Move\.Picks\.([0-9a-fA-F-]{36})$') { continue }
        $k = $Matches[1].ToLowerInvariant(); $rec = try { "$($r.Value)" | ConvertFrom-Json -AsHashtable } catch { $null }
        if (-not $rec) { continue }
        if (Test-EpsGroupPairAcceptEnded -Record $rec) { continue }
        $out[$k] = @(@($rec.ids) | Where-Object { "$_" } | ForEach-Object { "$_".ToLowerInvariant() })
    }
    $out
}

function Test-EpsGroupPairAcceptEnded {
    # PURE. Has the end date of an accept record passed? (no end date = never)
    param($Record, [datetime]$NowUtc = [datetime]::UtcNow)
    $u = if ($Record -is [System.Collections.IDictionary]) { $Record['untilUtc'] } else { $Record.untilUtc }
    if (-not "$u") { return $false }
    $at = [datetime]::MinValue
    $ok = if ($u -is [datetime]) { $at = $u.ToUniversalTime(); $true } else { [datetime]::TryParse("$u", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$at) }
    $ok -and $at -le $NowUtc
}

function Get-EpsGroupPairShadowDays {
    # SQL READ. Targeting.Shadow.Days (1 - 90, default 14): how long the old group is compared with its twin after a move
    param([Parameter(Mandatory)][string]$ConnectionString)
    $d = 0; [void][int]::TryParse("$(try { Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.Shadow.Days' -Default "$script:EpsGroupPairShadowDaysDefault" } catch { '' })".Trim().Trim('"'), [ref]$d)
    if ($d -lt 1 -or $d -gt 90) { $script:EpsGroupPairShadowDaysDefault } else { $d }
}

function Get-EpsGroupPairList {
    <# SQL READ. Every pair: each managed Entra dynamic group with its EPS-assigned twin (Get-EpsTgtMoveRows: the exact twin of the same definition, DESIGN 24.11),
       and every pair a policy was moved onto that is not rolled back (eps.CaMovePair) - with its shadow: the newest move, until when it is watched, ended by whom.
       -> @(@{ Old; OldName; New; NewName; PackageId; Shadow = $null | @{ MovedAtUtc; UntilUtc; Active; EndedBy } }) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$Days = 0)
    if ($Days -lt 1) { $Days = Get-EpsGroupPairShadowDays -ConnectionString $ConnectionString }
    $out = [ordered]@{}
    foreach ($r in @(Get-EpsTgtMoveRows -ConnectionString $ConnectionString)) {
        $tw = "$($r.twinObjectId)"; if (-not $tw) { continue }
        $out["$($r.objectId)|$tw".ToLowerInvariant()] = @{ Old = "$($r.objectId)".ToLowerInvariant(); OldName = "$($r.name)"; New = $tw.ToLowerInvariant(); NewName = "$($r.twinName)"; PackageId = "$($r.packageId)"; Shadow = $null }
    }
    foreach ($s in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = $Days } -Query @'
SELECT LOWER(CONVERT(NVARCHAR(36), p.OldGroupId)) AS ShOld, LOWER(CONVERT(NVARCHAR(36), p.NewGroupId)) AS ShNew, MAX(p.MovedAtUtc) AS ShMoved,
       MAX(CASE WHEN p.ShadowEndedAtUtc IS NULL THEN 0 ELSE 1 END) AS ShEnded, MAX(p.ShadowEndedBy) AS ShEndedBy, MAX(go.DisplayName) AS ShOldName, MAX(gn.DisplayName) AS ShNewName, MAX(go.PackageId) AS ShPkg
FROM (SELECT OldGroupId, NewGroupId, MovedAtUtc, ShadowEndedAtUtc, ShadowEndedBy, RolledBackAtUtc FROM eps.CaMovePair
      UNION ALL SELECT OldGroupId, NewGroupId, MovedAtUtc, ShadowEndedAtUtc, ShadowEndedBy, RolledBackAtUtc FROM eps.IntuneMovePair) p
LEFT JOIN eps.TgtGroupSnap go ON go.ObjectId = p.OldGroupId LEFT JOIN eps.TgtGroupSnap gn ON gn.ObjectId = p.NewGroupId
WHERE p.RolledBackAtUtc IS NULL
GROUP BY p.OldGroupId, p.NewGroupId
'@ | Where-Object { $_ -and $_.ShOld })) {
        $k = "$($s.ShOld)|$($s.ShNew)"; $moved = [datetime]::SpecifyKind([datetime]$s.ShMoved, 'Utc'); $until = $moved.AddDays($Days)
        $sh = @{ MovedAtUtc = $moved; UntilUtc = $until; Ended = ([int]$s.ShEnded -eq 1); EndedBy = "$(if ($s.ShEndedBy -is [string]) { $s.ShEndedBy })"; Active = ([int]$s.ShEnded -ne 1 -and $until -gt [datetime]::UtcNow) }
        if ($out.Contains($k)) { $out[$k].Shadow = $sh }
        else { $out[$k] = @{ Old = "$($s.ShOld)"; OldName = "$(if ($s.ShOldName -is [string]) { $s.ShOldName } else { $s.ShOld })"; New = "$($s.ShNew)"; NewName = "$(if ($s.ShNewName -is [string]) { $s.ShNewName } else { $s.ShNew })"; PackageId = "$(if ($s.ShPkg -is [string]) { $s.ShPkg } else { 'CA' })"; Shadow = $sh } }
    }
    @($out.Values)
}

function Get-EpsGroupPairsGrid {
    <# SQL READ (GET /api/groups/pairs and its export). The Group pairs grid from the engine's last compare (eps.GroupPairState), filtered, sorted and paged IN SQL:
       red first, then amber, grey, green; by the old group's name. -Packages: the packages the person sees ($null = all). -Filter keys (each optional):
         q (either name), old, new (a part of the name), lamp (red,amber,...), diff (yes | no), used (ca | intune | any | none), shadow (yes), read (stale = over 24 h)
       -All: every row (the export). -> @{ total; counts = @{ red; amber; grey; green }; rows; shadowDays; comparedUtc } #>
    param([Parameter(Mandatory)][string]$ConnectionString, $Packages = $null, [hashtable]$Filter = @{}, [int]$Page = 1, [int]$PageSize = 50, [switch]$All)
    $f = @{}; foreach ($k in 'q', 'old', 'new', 'lamp', 'diff', 'used', 'shadow', 'read') { $f[$k] = "$($Filter[$k])".Trim() }
    $like = { param($v) if ($v) { '%' + $v.Replace('[', '[[]').Replace('%', '[%]').Replace('_', '[_]') + '%' } else { '' } }
    $lamps = @("$($f.lamp)" -split ',' | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $script:EpsGroupPairLamps.ContainsKey($_) } | Select-Object -Unique)
    $days = Get-EpsGroupPairShadowDays -ConnectionString $ConnectionString
    $PageSize = [math]::Min(500, [math]::Max(1, $PageSize)); $Page = [math]::Max(1, $Page)
    $p = @{ q = (& $like $f.q); o = (& $like $f.old); nw = (& $like $f.new); lp = (ConvertTo-Json -InputObject @($lamps) -Compress); df = "$($f.diff)"; us = "$($f.used)"; sh = "$($f.shadow)"; rd = "$($f.read)"; d = $days
           pk = $(if ($null -eq $Packages) { '' } else { ConvertTo-Json -InputObject @(@($Packages) | ForEach-Object { "$_" }) -Compress }); k = $(if ($All) { 0 } else { ($Page - 1) * $PageSize }); n = $(if ($All) { 1000000 } else { $PageSize }) }
    $base = @'
WITH b AS (
  SELECT s.OldGroupId, s.NewGroupId, s.Known, s.OldMembers, s.NewMembers, s.Missing, s.Extra, s.HandOpen, s.Accepted, s.Queued, s.Lamp, s.Why, s.MissingNames, s.ExtraNames, s.HandNames, s.HandHash, s.ReadAtUtc, s.ComparedAtUtc,
         COALESCE(go.DisplayName, CONVERT(NVARCHAR(36), s.OldGroupId)) AS OldName, COALESCE(gn.DisplayName, CONVERT(NVARCHAR(36), s.NewGroupId)) AS NewName, go.PackageId,
         (SELECT COUNT(DISTINCT l.TargetId) FROM eps.TgtLinkSnap l WHERE l.ObjectId IN (s.OldGroupId, s.NewGroupId) AND l.TargetKind = N'CA') AS UsedCa,
         (SELECT COUNT(DISTINCT l.TargetId) FROM eps.TgtLinkSnap l WHERE l.ObjectId IN (s.OldGroupId, s.NewGroupId) AND l.TargetKind = N'Intune') AS UsedIntune,
         sh.MovedAtUtc, sh.ShadowEndedAtUtc, sh.ShadowEndedBy, sh.DivergedAtUtc,
         CASE WHEN sh.MovedAtUtc IS NOT NULL AND sh.ShadowEndedAtUtc IS NULL AND sh.MovedAtUtc > DATEADD(DAY, -@d, SYSUTCDATETIME()) THEN 1 ELSE 0 END AS ShadowActive
  FROM eps.GroupPairState s
  LEFT JOIN eps.TgtGroupSnap go ON go.ObjectId = s.OldGroupId
  LEFT JOIN eps.TgtGroupSnap gn ON gn.ObjectId = s.NewGroupId
  OUTER APPLY (SELECT TOP (1) p.MovedAtUtc, p.ShadowEndedAtUtc, p.ShadowEndedBy, p.DivergedAtUtc
               FROM (SELECT OldGroupId, NewGroupId, MovedAtUtc, ShadowEndedAtUtc, ShadowEndedBy, DivergedAtUtc, RolledBackAtUtc FROM eps.CaMovePair
                     UNION ALL SELECT OldGroupId, NewGroupId, MovedAtUtc, ShadowEndedAtUtc, ShadowEndedBy, DivergedAtUtc, RolledBackAtUtc FROM eps.IntuneMovePair) p
               WHERE p.OldGroupId = s.OldGroupId AND p.NewGroupId = s.NewGroupId AND p.RolledBackAtUtc IS NULL ORDER BY p.MovedAtUtc DESC) sh
  WHERE (@pk = N'' OR go.PackageId IN (SELECT value FROM OPENJSON(@pk)))),
f AS (
  SELECT b.* FROM b
  WHERE (@q = N'' OR b.OldName LIKE @q OR b.NewName LIKE @q) AND (@o = N'' OR b.OldName LIKE @o) AND (@nw = N'' OR b.NewName LIKE @nw)
    AND (@df = N'' OR (@df = N'yes' AND (ISNULL(b.Missing, 0) + ISNULL(b.Extra, 0) + b.HandOpen + b.Accepted) > 0) OR (@df = N'no' AND b.Known = 1 AND (ISNULL(b.Missing, 0) + ISNULL(b.Extra, 0) + b.HandOpen + b.Accepted) = 0))
    AND (@us = N'' OR (@us = N'ca' AND b.UsedCa > 0) OR (@us = N'intune' AND b.UsedIntune > 0) OR (@us = N'any' AND b.UsedCa + b.UsedIntune > 0) OR (@us = N'none' AND b.UsedCa + b.UsedIntune = 0))
    AND (@sh = N'' OR (@sh = N'yes' AND b.ShadowActive = 1))
    AND (@rd = N'' OR (@rd = N'stale' AND (b.ReadAtUtc IS NULL OR b.ReadAtUtc < DATEADD(HOUR, -24, SYSUTCDATETIME())))))
'@
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query ($base + @'
SELECT LOWER(CONVERT(NVARCHAR(36), f.OldGroupId)) AS GpOld, LOWER(CONVERT(NVARCHAR(36), f.NewGroupId)) AS GpNew, f.*, COUNT(*) OVER () AS GpTotal
FROM f WHERE (NOT EXISTS (SELECT 1 FROM OPENJSON(@lp)) OR f.Lamp IN (SELECT value FROM OPENJSON(@lp)))
ORDER BY CASE f.Lamp WHEN N'red' THEN 0 WHEN N'amber' THEN 1 WHEN N'grey' THEN 2 ELSE 3 END, f.OldName, f.OldGroupId
OFFSET @k ROWS FETCH NEXT @n ROWS ONLY
'@) | Where-Object { $_ -and $_.GpOld })
    $counts = @{ red = 0; amber = 0; grey = 0; green = 0 }
    foreach ($c in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query ($base + 'SELECT f.Lamp AS GpLamp, COUNT(*) AS GpN FROM f GROUP BY f.Lamp'))) { if ($c -and $counts.ContainsKey("$($c.GpLamp)")) { $counts["$($c.GpLamp)"] = [int]$c.GpN } }
    $cmp = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT MAX(ComparedAtUtc) FROM eps.GroupPairState'
    $t = { param($v) if ($v -is [datetime]) { $d0 = if ($v.Kind -eq 'Local') { $v.ToUniversalTime() } else { $v }; $d0.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } else { $null } }
    $iv = { param($v) if ($null -eq $v -or $v -is [DBNull]) { $null } else { [long]$v } }
    $sv = { param($v) if ($v -is [string]) { $v } else { '' } }
    [ordered]@{ total = $(if ($rows.Count) { [int]$rows[0].GpTotal } else { 0 }); counts = $counts; shadowDays = $days; comparedUtc = (& $t $cmp); page = $Page; pageSize = $PageSize
        rows = @(foreach ($r in $rows) {
            $shOn = [int]$r.ShadowActive -eq 1
            [ordered]@{ oldId = "$($r.GpOld)"; oldName = "$($r.OldName)"; newId = "$($r.GpNew)"; newName = "$($r.NewName)"; packageId = (& $sv $r.PackageId)
                oldMembers = (& $iv $r.OldMembers); newMembers = (& $iv $r.NewMembers); known = [bool]$r.Known; missing = (& $iv $r.Missing); extra = (& $iv $r.Extra)
                handOpen = [int]$r.HandOpen; accepted = [int]$r.Accepted; queued = [int]$r.Queued; lamp = "$($r.Lamp)"; why = (& $sv $r.Why)
                missingNames = (& $sv $r.MissingNames); extraNames = (& $sv $r.ExtraNames); handNames = (& $sv $r.HandNames); handHash = (& $sv $r.HandHash)
                usedCa = [int]$r.UsedCa; usedIntune = [int]$r.UsedIntune; readUtc = (& $t $r.ReadAtUtc); comparedUtc = (& $t $r.ComparedAtUtc)
                shadow = $(if ($r.MovedAtUtc -is [datetime]) { [ordered]@{ active = $shOn; movedUtc = (& $t $r.MovedAtUtc); untilUtc = (& $t ([datetime]::SpecifyKind([datetime]$r.MovedAtUtc, 'Utc').AddDays($days))); endedUtc = (& $t $r.ShadowEndedAtUtc); endedBy = (& $sv $r.ShadowEndedBy); divergedUtc = (& $t $r.DivergedAtUtc) } }) }
        }) }
}

function Get-EpsGroupPairShadowAlert {
    <# SQL READ (engine: the alert of Get-EpsReportMailAlerts; web: the count of GET /api/attention). The pairs in their shadow time whose old group and twin
       drifted apart -> @{ Count; Names (the first 5 old -> new) } #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $d = Get-EpsGroupPairShadowDays -ConnectionString $ConnectionString
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = $d } -Query @'
SELECT DISTINCT TOP (50) COALESCE(go.DisplayName, CONVERT(NVARCHAR(36), p.OldGroupId)) AS ShOld, COALESCE(gn.DisplayName, CONVERT(NVARCHAR(36), p.NewGroupId)) AS ShNew, p.DivergedText AS ShText
FROM (SELECT OldGroupId, NewGroupId, MovedAtUtc, ShadowEndedAtUtc, DivergedAtUtc, DivergedText, RolledBackAtUtc FROM eps.CaMovePair
      UNION ALL SELECT OldGroupId, NewGroupId, MovedAtUtc, ShadowEndedAtUtc, DivergedAtUtc, DivergedText, RolledBackAtUtc FROM eps.IntuneMovePair) p
LEFT JOIN eps.TgtGroupSnap go ON go.ObjectId = p.OldGroupId LEFT JOIN eps.TgtGroupSnap gn ON gn.ObjectId = p.NewGroupId
WHERE p.RolledBackAtUtc IS NULL AND p.ShadowEndedAtUtc IS NULL AND p.DivergedAtUtc IS NOT NULL AND p.MovedAtUtc > DATEADD(DAY, -@d, SYSUTCDATETIME())
'@ | Where-Object { $_ -and $_.ShOld })
    @{ Count = $r.Count; Names = @($r | Select-Object -First 5 | ForEach-Object { "$($_.ShOld) -> $($_.ShNew)$(if ($_.ShText -is [string] -and $_.ShText) { " ($($_.ShText))" })" }) }
}

# ---- ENGINE ---------------------------------------------------------------------------------------------------------------------------------------------------
function Read-EpsGroupPairLiveSide {
    <# ENGINE. The members of ONE group read LIVE from Graph beta (transitive: what a policy reaches; the nested group objects left out), page by page into
       eps.GroupPairLive (-RunId, -Side o | n) - one page in memory at a time. A read that does not come whole throws. -> the rows read #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RunId, [Parameter(Mandatory)][ValidateSet('o', 'n')][string]$Side, [Parameter(Mandatory)][string]$GroupId)
    $gplCs = $ConnectionString; $gplRun = [guid]$RunId; $gplSide = $Side; $gplN = @{ N = 0L }
    [void](Read-EpsGraphPages -Path "groups/$GroupId/transitiveMembers?`$select=id,displayName,userPrincipalName&`$top=999" -OnPage {
        param($gplRows)
        $gplJ = @(foreach ($m in $gplRows) { $ty = ConvertTo-EpsGroupPairMemberType "$($m.'@odata.type')"; if ($ty -eq 'group' -or "$($m.id)" -notmatch '^[0-9a-fA-F-]{36}$') { continue }; [ordered]@{ i = "$($m.id)"; n = "$(if ($m.userPrincipalName) { $m.userPrincipalName } else { $m.displayName })"; t = $ty } })
        if ($gplJ.Count) { [void](Invoke-EpsSql -ConnectionString $gplCs -NonQuery -Parameters @{ r = $gplRun; s = $gplSide; j = (ConvertTo-Json -InputObject @($gplJ) -Compress) } -Query "INSERT INTO eps.GroupPairLive (RunId, Side, MemberId, DisplayName, MemberType) SELECT @r, @s, x.i, LEFT(x.n, 400), LEFT(x.t, 10) FROM OPENJSON(@j) WITH (i UNIQUEIDENTIFIER '$.i', n NVARCHAR(400) '$.n', t NVARCHAR(20) '$.t') x WHERE x.i IS NOT NULL"); $gplN.N += $gplJ.Count }
    })
    $gplN.N
}

function Clear-EpsGroupPairLive {
    # ENGINE (SQL). The rows of one live read, in slices; and what a read that died left (a day old). Never throws
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$RunId = '')
    try {
        # a slice smaller than 50,000 was the last one (never a loop on an answer that does not shrink)
        if ($RunId) { $k = 0; do { $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 600 -Parameters @{ r = [guid]$RunId } -Query 'DELETE TOP (50000) FROM eps.GroupPairLive WHERE RunId = @r'); $k++ } while ($n -ge 50000 -and $k -lt 1000) }
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 600 -Query 'DELETE TOP (50000) FROM eps.GroupPairLive WHERE AddedAtUtc < DATEADD(HOUR, -24, SYSUTCDATETIME())')
    } catch { }
}

function Read-EpsGroupMembersPaged {
    <# ENGINE. The PAGED STORE (owner 2026-12-19: "you cannot have 1000000 users in memory"): ONE group's members read whole from Graph beta, page by page into
       eps.GroupPairLive, then its stored list (eps.TgtMemberSnap) made exactly that in ONE set-based transaction - only the rows that differ are touched. No size
       limit. A read that does not come to its end changes nothing; an empty answer for a group that had members counts only when Microsoft's own count says 0
       too. Never throws. -> @{ Ok; Members; Pages; Why } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId)
    $gmpCs = $ConnectionString; $gmpRun = [guid]::NewGuid(); $gmpG = "$GroupObjectId".ToLowerInvariant(); $gmpSt = @{ N = 0L; Nested = $false }
    $out = @{ Ok = $false; Members = 0L; Pages = 0; Why = '' }
    try {
        if ($gmpG -notmatch '^[0-9a-f-]{36}$') { throw 'not a group id' }
        $rd = Read-EpsGraphPages -Path "groups/$gmpG/members?`$select=id,displayName,userPrincipalName&`$top=999" -OnPage {
            param($gmpRows)
            $gmpJ = @(foreach ($m in $gmpRows) { if ("$($m.id)" -notmatch '^[0-9a-fA-F-]{36}$') { continue }; $ty = ConvertTo-EpsGroupPairMemberType "$($m.'@odata.type')"; if ($ty -eq 'group') { $gmpSt.Nested = $true }; [ordered]@{ i = "$($m.id)"; n = "$(if ($m.displayName) { $m.displayName } else { $m.userPrincipalName })"; t = $ty } })
            if ($gmpJ.Count) { [void](Invoke-EpsSql -ConnectionString $gmpCs -NonQuery -Parameters @{ r = $gmpRun; j = (ConvertTo-Json -InputObject @($gmpJ) -Compress) } -Query "INSERT INTO eps.GroupPairLive (RunId, Side, MemberId, DisplayName, MemberType) SELECT @r, 'o', x.i, LEFT(x.n, 400), LEFT(x.t, 10) FROM OPENJSON(@j) WITH (i UNIQUEIDENTIFIER '$.i', n NVARCHAR(400) '$.n', t NVARCHAR(20) '$.t') x WHERE x.i IS NOT NULL"); $gmpSt.N += $gmpJ.Count }
        }
        $out.Pages = [int]$rd.Pages; $out.Members = [long]$gmpSt.N
        if (-not $gmpSt.N -and [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ g = [guid]$gmpG } -Query 'SELECT COUNT(*) FROM eps.TgtMemberSnap WHERE GroupObjectId = @g') -gt 0) {
            if ([int](Invoke-EpsGraph -Path "groups/$gmpG/members/`$count" -Eventual) -ne 0) { throw 'the answer was empty, but Microsoft counts members in the group' }
        }
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 3600 -Parameters @{ g = [guid]$gmpG; r = $gmpRun; nested = [int]$gmpSt.Nested } -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
DECLARE @t DATETIME2 = SYSUTCDATETIME();
DELETE m FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = @g AND NOT EXISTS (SELECT 1 FROM eps.GroupPairLive s WHERE s.RunId = @r AND s.Side = 'o' AND s.MemberId = m.MemberId);
INSERT INTO eps.TgtMemberSnap (GroupObjectId, MemberId, DisplayName, MemberType, SeenAtUtc)
SELECT @g, s.MemberId, s.DisplayName, s.MemberType, @t FROM eps.GroupPairLive s
WHERE s.RunId = @r AND s.Side = 'o' AND EXISTS (SELECT 1 FROM eps.TgtGroupSnap g WHERE g.ObjectId = @g) AND NOT EXISTS (SELECT 1 FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = @g AND m.MemberId = s.MemberId);
UPDATE m SET SeenAtUtc = @t FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = @g;
UPDATE eps.TgtGroupSnap SET MemberCount = CASE WHEN @nested = 0 THEN (SELECT COUNT(*) FROM eps.TgtMemberSnap x WHERE x.GroupObjectId = @g) ELSE MemberCount END, SeenAtUtc = @t WHERE ObjectId = @g;
COMMIT;
'@)
        $out.Ok = $true
    } catch { $out.Why = (("$($_.Exception.Message)") -split "`n")[0] }
    finally { Clear-EpsGroupPairLive -ConnectionString $ConnectionString -RunId "$gmpRun" }
    $out
}

function Get-EpsGroupPairQueued {
    # ENGINE (SQL). Of the difference of ONE pair (stored lists, both ways; -Accepted ids left out): how many wait in the fill queue
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$FromGroupId, [Parameter(Mandatory)][string]$ToGroupId, [string[]]$Accepted = @())
    [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ f = [guid]$FromGroupId; t = [guid]$ToGroupId; a = (ConvertTo-Json -InputObject @($Accepted | Where-Object { $_ }) -Compress) } -Query @'
WITH o AS (SELECT MemberId AS Id FROM eps.TgtMemberSnap WHERE GroupObjectId = @f AND MemberType <> N'group'),
n AS (SELECT MemberId AS Id FROM eps.TgtMemberSnap WHERE GroupObjectId = @t AND MemberType <> N'group'),
d AS ((SELECT Id FROM o EXCEPT SELECT Id FROM n) UNION (SELECT Id FROM n EXCEPT SELECT Id FROM o))
SELECT COUNT(*) FROM d JOIN eps.TgtFillQueue q ON q.ObjectId = d.Id WHERE NOT EXISTS (SELECT 1 FROM OPENJSON(@a) a WHERE TRY_CONVERT(UNIQUEIDENTIFIER, a.value) = d.Id)
'@)
}

function Update-EpsGroupPairState {
    <# ENGINE (each TargetingSync cycle, and after a read of members). Every pair (Get-EpsGroupPairList) compared on its STORED lists (Get-EpsGroupPairCompare),
       its lamp worked out and stored (eps.GroupPairState: one MERGE per 200 pairs); a pair that is gone is removed (only on a whole run). -GroupIds: only the
       pairs of these groups. THE SHADOW (DESIGN 24.4): a pair a policy was moved onto that is not rolled back is watched for Targeting.Shadow.Days after its
       move or until a person ends it - a divergence is kept on eps.CaMovePair (DivergedAtUtc / DivergedText; the alert reads it) until the two are the same
       again. One pair that cannot be compared is said and skipped. -> @{ Pairs; Green; Amber; Red; Grey; Diverged; Failed } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$GroupIds = @(), [scriptblock]$Log = { param($l, $m) })
    $days = Get-EpsGroupPairShadowDays -ConnectionString $ConnectionString
    $pairs = @(Get-EpsGroupPairList -ConnectionString $ConnectionString -Days $days)
    $only = @($GroupIds | Where-Object { "$_" } | ForEach-Object { "$_".ToLowerInvariant() })
    if ($only.Count) { $pairs = @($pairs | Where-Object { $only -contains $_.Old -or $only -contains $_.New }) }
    $res = @{ Pairs = 0; Green = 0; Amber = 0; Red = 0; Grey = 0; Diverged = 0; Failed = 0 }
    $news = @($pairs | ForEach-Object { $_.New } | Select-Object -Unique)
    $picks = if ($news.Count) { Get-EpsTgtPicks -ConnectionString $ConnectionString -GroupObjectIds $news } else { @{} }
    $acc = Get-EpsGroupPairAccepted -ConnectionString $ConnectionString -GroupIds $news
    $rows = [System.Collections.Generic.List[object]]::new(); $shadow = [System.Collections.Generic.List[object]]::new()
    foreach ($pr in $pairs) {
        try {
            $pk = @(if ($picks[$pr.New]) { $picks[$pr.New].Keys })
            $c = Get-EpsGroupPairCompare -ConnectionString $ConnectionString -FromGroupId $pr.Old -ToGroupId $pr.New -PicksTo $pk
            $sp = Split-EpsGroupPairPicks -GroupId $pr.New -List @($c.PdList) -Accepted @($acc[$pr.New]) -Total $c.PdN
            $open = [long]$c.Missing + [long]$c.Extra + @($sp.Open).Count
            $q = if ($c.Known -and $open -gt 0) { Get-EpsGroupPairQueued -ConnectionString $ConnectionString -FromGroupId $pr.Old -ToGroupId $pr.New -Accepted @($sp.Accepted) } else { 0 }
            $sh = [bool]($pr.Shadow -and $pr.Shadow.Active)
            $lp = @{ HasTwin = $true; Known = $c.Known; Missing = $c.Missing; Extra = $c.Extra; HandOpen = @($sp.Open).Count; Accepted = @($sp.Accepted).Count; Queued = $q; Shadow = $sh }
            $lamp = Get-EpsGroupPairLamp -Pair $lp; $why = Get-EpsGroupPairWhy -Pair $lp
            $res[$lamp]++; $res.Pairs++   # (the keys are case-insensitive: green -> Green)
            $hn = @($sp.Names | Select-Object -First $script:EpsGroupPairNames)
            $rows.Add([ordered]@{ o = $pr.Old; n = $pr.New; k = [int][bool]$c.Known; om = $(if ($c.Known) { $c.FromN }); nm = $(if ($c.Known) { $c.ToN }); mi = $(if ($c.Known) { $c.Missing }); ex = $(if ($c.Known) { $c.Extra })
                ho = @($sp.Open).Count; ac = @($sp.Accepted).Count; qu = [int]$q; lp = $lamp; w = $why.Substring(0, [math]::Min(400, $why.Length))
                mn = (Format-EpsGroupPairNames -List $c.MissingList -Count $c.Missing); xn = (Format-EpsGroupPairNames -List $c.ExtraList -Count $c.Extra)
                hn = (Format-EpsGroupPairNames -List @($hn | ForEach-Object { @{ Name = "$_" } }) -Count @($sp.Names).Count); hh = "$($sp.Hash)"
                ra = $(if ($c.ReadAtUtc) { ([datetime]$c.ReadAtUtc).ToString('yyyy-MM-ddTHH:mm:ss.fffffff', [Globalization.CultureInfo]::InvariantCulture) }) })
            if ($pr.Shadow -and $sh) {
                # a divergence = any difference that is not accepted (a list that is not known says nothing: kept as it was)
                if ($c.Known) {
                    $dv = $open -gt 0; if ($dv) { $res.Diverged++ }
                    $shadow.Add([ordered]@{ o = $pr.Old; n = $pr.New; d = [int]$dv; t = $(if ($dv) { "$why".Substring(0, [math]::Min(1000, "$why".Length)) } else { '' }) })
                }
            }
        } catch { $res.Failed++; & $Log 'Warning' "group pair $($pr.OldName) -> $($pr.NewName): not compared this time ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    }
    for ($i = 0; $i -lt $rows.Count; $i += 200) {
        $chunk = @($rows[$i..([math]::Min($rows.Count, $i + 200) - 1)])
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject $chunk -Depth 3 -Compress) } -Query @'
MERGE eps.GroupPairState WITH (HOLDLOCK) AS d
USING (SELECT x.* FROM OPENJSON(@j) WITH (o UNIQUEIDENTIFIER '$.o', n UNIQUEIDENTIFIER '$.n', k BIT '$.k', om INT '$.om', nm INT '$.nm', mi INT '$.mi', ex INT '$.ex', ho INT '$.ho', ac INT '$.ac', qu INT '$.qu',
       lp NVARCHAR(5) '$.lp', w NVARCHAR(400) '$.w', mn NVARCHAR(1000) '$.mn', xn NVARCHAR(1000) '$.xn', hn NVARCHAR(1000) '$.hn', hh NVARCHAR(64) '$.hh', ra DATETIME2 '$.ra') x WHERE x.o IS NOT NULL AND x.n IS NOT NULL) AS s
ON d.OldGroupId = s.o AND d.NewGroupId = s.n
WHEN MATCHED THEN UPDATE SET Known = s.k, OldMembers = s.om, NewMembers = s.nm, Missing = s.mi, Extra = s.ex, HandOpen = s.ho, Accepted = s.ac, Queued = s.qu, Lamp = s.lp, Why = s.w,
     MissingNames = NULLIF(s.mn, N''), ExtraNames = NULLIF(s.xn, N''), HandNames = NULLIF(s.hn, N''), HandHash = NULLIF(s.hh, N''), ReadAtUtc = s.ra, ComparedAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (OldGroupId, NewGroupId, Known, OldMembers, NewMembers, Missing, Extra, HandOpen, Accepted, Queued, Lamp, Why, MissingNames, ExtraNames, HandNames, HandHash, ReadAtUtc)
     VALUES (s.o, s.n, s.k, s.om, s.nm, s.mi, s.ex, s.ho, s.ac, s.qu, s.lp, s.w, NULLIF(s.mn, N''), NULLIF(s.xn, N''), NULLIF(s.hn, N''), NULLIF(s.hh, N''), s.ra);
'@)
    }
    # a whole run: the pairs that are no longer pairs leave the grid (none when nothing could be listed - never "all gone" on a failed read)
    if (-not $only.Count -and $pairs.Count) {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject @($pairs | ForEach-Object { [ordered]@{ o = $_.Old; n = $_.New } }) -Compress) } -Query "DELETE s FROM eps.GroupPairState s WHERE NOT EXISTS (SELECT 1 FROM OPENJSON(@j) WITH (o UNIQUEIDENTIFIER '$.o', n UNIQUEIDENTIFIER '$.n') x WHERE x.o = s.OldGroupId AND x.n = s.NewGroupId)")
    }
    if ($shadow.Count) {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject @($shadow) -Compress) } -Query @'
UPDATE p SET DivergedAtUtc = CASE WHEN x.d = 1 THEN COALESCE(p.DivergedAtUtc, SYSUTCDATETIME()) END, DivergedText = CASE WHEN x.d = 1 THEN NULLIF(x.t, N'') END
FROM eps.CaMovePair p JOIN OPENJSON(@j) WITH (o UNIQUEIDENTIFIER '$.o', n UNIQUEIDENTIFIER '$.n', d INT '$.d', t NVARCHAR(1000) '$.t') x ON x.o = p.OldGroupId AND x.n = p.NewGroupId
WHERE p.RolledBackAtUtc IS NULL AND p.ShadowEndedAtUtc IS NULL;
UPDATE p SET DivergedAtUtc = CASE WHEN x.d = 1 THEN COALESCE(p.DivergedAtUtc, SYSUTCDATETIME()) END, DivergedText = CASE WHEN x.d = 1 THEN NULLIF(x.t, N'') END
FROM eps.IntuneMovePair p JOIN OPENJSON(@j) WITH (o UNIQUEIDENTIFIER '$.o', n UNIQUEIDENTIFIER '$.n', d INT '$.d', t NVARCHAR(1000) '$.t') x ON x.o = p.OldGroupId AND x.n = p.NewGroupId
WHERE p.RolledBackAtUtc IS NULL AND p.ShadowEndedAtUtc IS NULL;
'@)
    }
    & $Log $(if ($res.Diverged -or $res.Failed) { 'Warning' } else { 'Info' }) "group pairs: $($res.Pairs) compared in SQL - $($res.Green) the same, $($res.Amber) amber, $($res.Red) differ, $($res.Grey) not known$(if ($res.Diverged) { "; $($res.Diverged) moved pair(s) drifted apart in their shadow time (alert)" })$(if ($res.Failed) { "; $($res.Failed) not compared" })"
    $res
}

function Read-EpsGroupPairMembers {
    <# ENGINE. The large member lists the store does not hold whole yet - of the groups EPS manages or a policy uses, at any size - read page by page
       (Read-EpsGroupMembersPaged). -GroupIds: these; else every such group whose stored rows are not its count, at most -Max per call (the next cycle goes on).
       -> @{ Read; Failed; Members } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$GroupIds = @(), [int]$Max = 25, [scriptblock]$Log = { param($l, $m) })
    $ids = @($GroupIds | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    if (-not $ids.Count) {
        $ids = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = [math]::Max(1, $Max) } -Query @'
SELECT TOP (@n) LOWER(CONVERT(NVARCHAR(36), g.ObjectId)) AS RdId FROM eps.TgtGroupSnap g
WHERE g.MemberCount IS NOT NULL AND g.MemberCount > 0 AND (g.Unmanaged = 0 OR EXISTS (SELECT 1 FROM eps.TgtLinkSnap l WHERE l.ObjectId = g.ObjectId))
  AND g.MemberCount <> (SELECT COUNT(*) FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = g.ObjectId)
  AND NOT EXISTS (SELECT 1 FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = g.ObjectId AND m.MemberType = N'group')
ORDER BY g.MemberCount
'@ | ForEach-Object { "$($_.RdId)" } | Where-Object { $_ })
    }
    $o = @{ Read = 0; Failed = 0; Members = 0L }
    foreach ($g in $ids) {
        $r = Read-EpsGroupMembersPaged -ConnectionString $ConnectionString -GroupObjectId $g
        if ($r.Ok) { $o.Read++; $o.Members += $r.Members } else { $o.Failed++; & $Log 'Warning' "members of group $($g): not read page by page ($($r.Why)) - the stored list stays as it was" }
    }
    if ($o.Read -or $o.Failed) { & $Log 'Info' "member lists read page by page: $($o.Read) group(s), $($o.Members) member(s)$(if ($o.Failed) { "; $($o.Failed) not read" })" }
    $o
}

function Stop-EpsGroupPairShadow {
    <# ENGINE (POST /api/groups/pairs/shadow/end, a person's signed request): the shadow of ONE pair ends now (DESIGN 24.4 "or until the admin ends it"): the old
       group is no longer compared with its twin and raises no alert. Nothing in the tenant changes; Roll back stays while the old group exists. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$OldGroupId, [Parameter(Mandatory)][string]$NewGroupId,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Ctx, $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a watch is ended only in the engine, from a signed request' } }
    $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'move.accept' -GroupObjectId "$NewGroupId".ToLowerInvariant() -AppRole $AppRole
    if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    # 2.1.162 INTUNE-MOVE-1: the pair's watch ends for the Conditional Access moves AND the Intune moves onto it (eps.IntuneMovePair, step 5)
    $n = 0; foreach ($tb in 'eps.CaMovePair', 'eps.IntuneMovePair') { $n += [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ o = [guid]$OldGroupId; n = [guid]$NewGroupId; by = $Actor } -Query "UPDATE $tb SET ShadowEndedAtUtc = SYSUTCDATETIME(), ShadowEndedBy = LEFT(@by, 320), DivergedAtUtc = NULL, DivergedText = NULL WHERE OldGroupId = @o AND NewGroupId = @n AND RolledBackAtUtc IS NULL AND ShadowEndedAtUtc IS NULL") }
    if (-not $n) { return @{ Result = 'refused'; Reason = 'this pair is not watched (no policy was moved onto it, it was rolled back, or the watch ended already)' } }
    try { [void](Update-EpsGroupPairState -ConnectionString $ConnectionString -GroupIds @($OldGroupId, $NewGroupId)) } catch { }
    @{ Result = 'ok'; Text = 'The watch of this pair has ended: the old group is no longer compared with its EPS-assigned group, and no alert comes from it. Nothing in your tenant changed; Roll back under Conditional Access still works while the old group exists.'; After = @{ old = "$OldGroupId"; new = "$NewGroupId" } }
}
