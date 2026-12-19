# EntraPolicySuite -- the ONE check before anything is deployed (2.1.146, DESIGN §15.2b; owner 2026-12-17: "the ca policy
# deployment should have a dependency to a) prefix naming, b) type of groups c) actual groups are deployed - same for intune" /
# "ca + intune must use the new groups"). Conditional Access and Intune call the same function.
#
# READS only (SQL; -Live also Microsoft Graph, in the engine). Nothing here creates or changes a group: a person does that in the
# deploy dialog. Loaded by EPS-CaManage.ps1 (so every process that has the Conditional Access code has it) and by name in the web
# app and the engine.

Set-StrictMode -Off

$script:EpsNameRootDefault = 'EPS_'
$script:EpsNameRootRx = '^[A-Za-z0-9](?:[A-Za-z0-9_]*[A-Za-z0-9])?_$'   # THE pattern of a root (the save refuses what does not match; ABC__ does not)

function ConvertTo-EpsNameRoot {
    # PURE. A target prefix setting -> what stands before the product word: EPS_Entra_CA_ -> EPS_, EPS_Intune_ -> EPS_. Nothing left, or
    # not letters / digits / '_' ending with '_' = the default (a policy name must never look like v1's)
    param([AllowEmptyString()][string]$TargetPrefix)
    $r = "$TargetPrefix".Trim() -replace '(?i)(?<=^|_)(Entra_)?(CA|SSPR|Registration)_$', '' -replace '(?i)(?<=^|_)Intune_$', ''
    if ($r -match $script:EpsNameRootRx) { $r } else { $script:EpsNameRootDefault }
}

# ---- THE ONE READER of a policy's name (DESIGN §15.2b: "EPS_CA001-Global-..." beside v1's "CA001-Global-..."). Every place that reads the
# CA number, the template or a name rule from a policy's name goes through it: a name that starts with this install's root (or the
# default EPS_) and then a CA number is read without the root; every other name is read exactly as it is ------------------------
$script:EpsCaNameRoots = @($script:EpsNameRootDefault)
$script:EpsCaNameRootSeen = $null
function Set-EpsCaNameRoot { param([string[]]$Root) $script:EpsCaNameRoots = @(@(@($Root) + @($script:EpsNameRootDefault)) | Where-Object { $_ -match $script:EpsNameRootRx } | Select-Object -Unique) }
function Use-EpsCaNameRoot {
    # SQL READ, at most once a minute per database: the root the reader below knows (a failed read keeps the last one)
    param([string]$ConnectionString)
    if (-not $ConnectionString) { return }
    $s = $script:EpsCaNameRootSeen
    if ($s -and $s.Cs -eq $ConnectionString -and ([datetime]::UtcNow - $s.At).TotalSeconds -lt 60) { return }
    try { [void](Get-EpsNameRoot -ConnectionString $ConnectionString); $script:EpsCaNameRootSeen = @{ Cs = $ConnectionString; At = [datetime]::UtcNow } } catch { }
}
function Split-EpsCaPolicyName {
    # PURE. -> @{ Prefix = 'EPS_' | ''; Bare = the name as v1 writes it (CA001-Prod-...) }. Prefix '' = a name without the root
    param([AllowEmptyString()][string]$DisplayName)
    $n = "$DisplayName"
    foreach ($r in @($script:EpsCaNameRoots)) {
        if ($n.Length -gt $r.Length -and $n.StartsWith($r, [StringComparison]::OrdinalIgnoreCase) -and $n.Substring($r.Length) -match '^(?i)CA\d{3}(?![0-9A-Za-z])') { return @{ Prefix = $n.Substring(0, $r.Length); Bare = $n.Substring($r.Length) } }
    }
    @{ Prefix = ''; Bare = $n }
}
function Get-EpsCaPolicyNumber {
    # PURE. The CA number in a policy's name ('' = none): after the root, or - as before - anywhere as a word of its own
    param([AllowEmptyString()][string]$DisplayName)
    [regex]::Match((Split-EpsCaPolicyName $DisplayName).Bare, '\bCA\d{3}\b').Value
}

function Get-EpsNameRoot {
    # SQL READ. -> @{ Root = 'EPS_'; Chosen }. Root from Targeting.TargetPrefix.CA (else .Intune); Saved = the setting Names.Chosen, saved by
    # a person. 2.1.148 (owner 2026-12-17: an operator's own action "should not require extra"): EPS_ counts as chosen - Chosen is always true, and
    # Saved says whether a person saved the start (Get Started > Names offers the change). No page and no write waits for it
    param([Parameter(Mandatory)][string]$ConnectionString)
    $get = { param($n, $d) "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $n -Default $d)".Trim().Trim('"').Trim() }
    $ca = & $get 'Targeting.TargetPrefix.CA' ''; $in = if ($ca) { '' } else { & $get 'Targeting.TargetPrefix.Intune' '' }
    $root = ConvertTo-EpsNameRoot $(if ($ca) { $ca } else { $in })
    # the reader knows every root ever saved (Targeting.Prefixes.CA keeps them) and the one an adopted policy with a stored template carries
    # (eps.CaAdoption.TemplateId): a policy deployed under an earlier root stays the template's. New names get $root only
    $all = [System.Collections.Generic.List[string]]::new(); $all.Add($root)
    foreach ($p in @((& $get 'Targeting.Prefixes.CA' '') -split ',')) { if ($p.Trim() -match '_$') { $all.Add((ConvertTo-EpsNameRoot $p)) } }
    try { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT DISTINCT LEFT(DisplayName, CHARINDEX(TemplateId, DisplayName) - 1) AS Root FROM eps.CaAdoption WHERE TemplateId IS NOT NULL AND CHARINDEX(TemplateId, DisplayName) > 1')) { if ("$($r.Root)" -match $script:EpsNameRootRx) { $all.Add("$($r.Root)") } } } catch { }
    Set-EpsCaNameRoot $all.ToArray()
    @{ Root = $root; Chosen = $true; Saved = ((& $get 'Names.Chosen' 'false') -eq 'true') }
}

function Get-EpsBreakGlassGroupSql {
    <# THE ONE condition that says "this row of eps.TgtGroupSnap is a break-glass group" - for every guard that reads it (SAFETY): by its definition
       first, then by every name it can have: the chosen prefix, the accepted prefixes, EPS_Entra_CA_ and v1's Entra-CA-. Settings that
       cannot be read = the definition and the two fixed names still hold. Text without input: a prefix is letters, digits, '-' and '_' only #>
    param([string]$ConnectionString)
    $px = [System.Collections.Generic.List[string]]::new(); foreach ($p in 'Entra-CA-', 'EPS_Entra_CA_') { $px.Add($p) }
    if ($ConnectionString) {
        foreach ($n in 'Targeting.TargetPrefix.CA', 'Targeting.Prefixes.CA') {
            $v = try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $n -Default '')" } catch { '' }
            foreach ($p in @($v.Trim().Trim('"') -split ',')) { $p = $p.Trim(); if ($p -match '^[A-Za-z0-9_-]{1,40}$' -and -not $px.Contains($p)) { $px.Add($p) } }
        }
    }
    "(DefinitionId LIKE N'BreakGlassAccounts%'$(@($px | ForEach-Object { " OR (DisplayName LIKE N'$($_.Replace('_', '[_]'))BreakGlassAccounts%' AND DisplayName NOT LIKE N'$($_.Replace('_', '[_]'))BreakGlassAccounts[-_]CA[0-9][0-9][0-9][-_]%')" }) -join ''))"
}

# ---- 2.1.150 BG-LIST-FILL-1 (owner 2026-12-17: "yes, build it filled from the break-glass list"): under EPS-assigned the three break-glass
# groups are EPS-assigned groups too, filled ONLY from the stored list of break-glass accounts (Get Started > Break-glass accounts,
# eps.BreakGlassAccount, by object id) - never from the tag. Under Entra dynamic nothing changes (Microsoft fills them from the tag) ----
$script:EpsBreakGlassListMethods = @{ BreakGlassAccounts_All = ''; BreakGlassAccounts_MFA_All = 'MFA'; BreakGlassAccounts_FIDO_All = 'FIDO'; BreakGlassAccounts_Mobile_All = 'MFA' }   # 2.1.152: the phone passkey group (BGA 0) is filled from the list's phone accounts
function Test-EpsBreakGlassListFill {
    # PURE. $true when this definition's group is filled from the break-glass list: a break-glass definition under EPS-assigned
    param([AllowEmptyString()][string]$DefinitionId, [AllowEmptyString()][string]$GroupType)
    [bool]("$GroupType".Trim() -eq 'EpsAssigned' -and $script:EpsBreakGlassListMethods.ContainsKey("$DefinitionId"))
}
function Get-EpsBreakGlassListIds {
    <# SQL READ. The members a break-glass group gets from the list: the enabled Entra accounts with a stored object id (MFA / FIDO by each
       account's method, as the tag splits them; the All group = every one). -> @{ Ok; Ids (lower case); NoId (accounts on the list with no
       id: not found in Entra, or not read yet); Error }. A read that fails = Ok $false (nothing is written from it).
       2.1.150 review A2: an AD break-glass account is put in by its SYNCED Entra user - the stored id, else (-Live, the engine) looked up by its
       objectSid (onPremisesSecurityIdentifier), as Get-EpsTgtMemberBreakGlassIds does. Not found / no SID = said by name (NotResolved) and nothing
       is written for that one; a lookup that fails = Ok $false (the whole group waits, fail closed). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$DefinitionId, [switch]$Live)
    if (-not $script:EpsBreakGlassListMethods.ContainsKey($DefinitionId)) { return @{ Ok = $false; Ids = @(); NoId = 0; Error = "$DefinitionId is not a break-glass group" } }
    $want = $script:EpsBreakGlassListMethods[$DefinitionId]
    try { $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT AuthenticationMethod AS BgMethod, CONVERT(NVARCHAR(40), ObjectId) AS BgId, Directory AS BgDir, Sid AS BgSid, UserPrincipalName AS BgUpn FROM eps.BreakGlassAccount WHERE Enabled = 1 AND Directory IN ('Entra', 'AD')") }
    catch { return @{ Ok = $false; Ids = @(); NoId = 0; Error = "the break-glass list could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
    $ids = [System.Collections.Generic.List[string]]::new(); $noId = 0; $notRes = [System.Collections.Generic.List[string]]::new()
    $gx = '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
    foreach ($r in @($rows | Where-Object { $_ })) {
        if ($want -and "$(if ($r.BgMethod -is [string]) { $r.BgMethod })".Trim() -ine $want) { continue }
        $id = if ($r.BgId -is [string]) { "$($r.BgId)".Trim().ToLowerInvariant() } else { '' }
        if ("$($r.BgDir)" -eq 'AD' -and $id -notmatch $gx) {
            # review A2: the synced Entra user of an AD account, by its objectSid
            $sid = if ($r.BgSid -is [string]) { "$($r.BgSid)".Trim() } else { '' }; $nm = if ($r.BgUpn -is [string]) { ("$($r.BgUpn)" -split '@')[0] } else { 'an AD account' }
            if ($Live -and $sid -match '^S-1-[0-9-]{5,180}$') {
                try { $id = "$(@((Invoke-EpsGraph -Path "users?`$filter=onPremisesSecurityIdentifier eq '$sid'&`$select=id").value | Where-Object { $_.id })[0].id)".ToLowerInvariant() }
                catch { return @{ Ok = $false; Ids = @(); NoId = 0; NotResolved = @(); Error = "the synced Entra user of the AD break-glass account $nm could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
            }
            if ($id -notmatch $gx) { $notRes.Add("$nm (AD: $(if (-not $sid) { 'no objectSid stored' } elseif (-not $Live) { 'looked up by the engine' } else { 'no synced user in Entra' }))"); continue }
        }
        if ($id -match $gx) { if (-not $ids.Contains($id)) { $ids.Add($id) } } else { $noId++ }
    }
    @{ Ok = $true; Ids = $ids.ToArray(); NoId = $noId; NotResolved = $notRes.ToArray(); Error = '' }
}
function Test-EpsBreakGlassListMembers {
    # PURE. Are the members of a break-glass group exactly the list's? -> @{ Same; Extra (ids not on the list); Missing (listed ids not in it) }
    param([string[]]$Members = @(), [string[]]$ListIds = @())
    $m = @($Members | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique); $l = @($ListIds | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $extra = @($m | Where-Object { $l -notcontains $_ }); $miss = @($l | Where-Object { $m -notcontains $_ })
    @{ Same = (-not $extra.Count -and -not $miss.Count -and $l.Count -gt 0); Extra = $extra; Missing = $miss }
}

function Get-EpsWantedUnits {
    <# SQL READ. The administrative units of the groups under the new names: <root>Entra_CA_Policy_TargetGroups / _PilotGroups / _ExcludeGroups ->
       @(@{ Kind = Target | Pilot | Exclude; Name; Description; ObjectId; State }). ObjectId = the unit Entra Policy Suite made, or a person
       linked, by its id (eps.UplinkState 'groups.unit.<Kind>'); none = $null. State = ready | missing | check (a unit with this name is there that
       Entra Policy Suite did not make: never taken, and no second one is made - Reason says it). A missing unit never stops a deployment. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $root = (Get-EpsNameRoot -ConnectionString $ConnectionString).Root; $id = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Name, Value FROM eps.UplinkState WHERE Name LIKE N'groups.unit.%'")) { if ("$($r.Value)" -match '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$') { $id["$($r.Name)".Substring(12)] = "$($r.Value)".ToLowerInvariant() } }
    $seen = @{}   # a unit with the name that a create met (eps.ManagedGroup 'au:<name>')
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Name, Found, Error FROM eps.ManagedGroup WHERE Name LIKE N'au:%'")) { if (($r.Found -isnot [DBNull] -and $r.Found -eq $true) -or "$($r.Error)" -match '^\d+ administrative units have this name') { $seen["$($r.Name)"] = 1 } }
    $word = [ordered]@{ Target = 'the groups the policies apply to'; Pilot = 'the pilot groups'; Exclude = 'the exclusion groups' }
    @(foreach ($k in $word.Keys) {
        $n = "$($root)Entra_CA_Policy_$($k)Groups"; $st = if ($id[$k]) { 'ready' } elseif ($seen["au:$n"]) { 'check' } else { 'missing' }
        @{ Kind = $k; Name = $n; Description = "Entra Policy Suite: $($word[$k])"; ObjectId = $id[$k]; State = $st; Reason = $(if ($st -eq 'check') { 'Check it: a unit with this name exists' } else { '' }) } })
}

$script:EpsTgtPackageSwitch = $false   # 2.1.150 review A1: set ONLY while the Groups page's switch of a whole package plans or moves (Test-EpsTgtModeSwitch)
$script:EpsTgtModeTo = @{}   # 2.1.148: while a switch of a package runs: package -> the mode its policies go to (set and put back by the switch's own functions)

function Get-EpsPackageGroupType {
    <# SQL READ. 2.1.148 (owner 2026-12-17: "the get started mode should be per package"): who fills the groups of ONE package - EntraDynamic | EpsAssigned | ''
       (not chosen). Conditional Access = CA.GroupType, Intune = Intune.GroupType; the two never follow each other. Until the engine has copied the one
       choice of before into Intune's own (Sync-EpsIntuneGroupType) Intune has no row, and that one choice still counts #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Package = 'CA')
    if ($script:EpsTgtModeTo -and $script:EpsTgtModeTo[$Package]) { return "$($script:EpsTgtModeTo[$Package])" }
    $v = if ($Package -eq 'Intune') { Get-EpsSetting -ConnectionString $ConnectionString -Name 'Intune.GroupType' -Default '-' } else { '-' }
    # an empty row = not chosen, on purpose (the read above answers its default for it)
    if ("$v" -eq '-' -and $Package -eq 'Intune' -and [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.Setting WHERE Name = N'Intune.GroupType'")) { return '' }
    if ("$v" -eq '-') { $v = Get-EpsSetting -ConnectionString $ConnectionString -Name 'CA.GroupType' -Default '' }
    $v = "$v".Trim().Trim('"'); if ($v -in 'EntraDynamic', 'EpsAssigned') { $v } else { '' }
}

function Sync-EpsIntuneGroupType {
    <# ENGINE (the update job, every run; never throws). Intune's own mode: no row yet = the value CA.GroupType has now is written ONCE (empty when that one
       is not chosen), journaled. From then on neither follows the other -> @{ Moved; Reason } #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        if ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.Setting WHERE Name = N'Intune.GroupType'")) { return @{ Moved = $false; Reason = '' } }
        $v = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CA.GroupType' -Default '')".Trim().Trim('"'); if ($v -notin 'EntraDynamic', 'EpsAssigned') { $v = '' }
        $p = @{ v = $v } + (New-EpsJournalParameters -Actor 'engine' -Entity 'Setting' -Key 'Intune.GroupType' -Action 'Create' -Before $null -After (@{ value = $v; reason = 'Intune has its own choice of who fills the groups; it starts on the one this install had' } | ConvertTo-Json -Compress))
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query "SET XACT_ABORT ON; BEGIN TRAN; IF NOT EXISTS (SELECT 1 FROM eps.Setting WHERE Name = N'Intune.GroupType') BEGIN INSERT INTO eps.Setting (Name, Feature, Value, UpdatedBy) VALUES (N'Intune.GroupType', N'Intune', @v, N'engine'); $(Get-EpsJournalSql) END COMMIT;")
        @{ Moved = [bool]$v; Reason = $(if ($v) { "who fills the Intune groups is its own choice now: $v, as before" } else { '' }) }
    } catch { @{ Moved = $false; Reason = "Intune's own choice of who fills the groups could not be stored: $((("$($_.Exception.Message)") -split "`n")[0])" } }
}

function Get-EpsWantedGroupType {
    # PURE. The type a definition's NEW group has (2.1.151 SSPR-FOLLOWS-MODE-1, owner 2026-12-18: "we need to switch it or support as eps
    # assigned also": the SSPR registration group follows the package's choice like every other group); the break-glass groups are Entra dynamic under
    # Entra dynamic and Assigned (filled from the break-glass list, 2.1.150 BG-LIST-FILL-1) under EPS-assigned; EPS-assigned = Assigned;
    # Entra dynamic = Dynamic where the definition has a rule, else Assigned (an exclude group, filled by a person)
    param([Parameter(Mandatory)]$Definition, [AllowEmptyString()][string]$GroupType)
    $id = "$($Definition.id)"
    if ($id -like 'BreakGlassAccounts*') { return $(if (Test-EpsBreakGlassListFill -DefinitionId $id -GroupType $GroupType) { 'Assigned' } else { 'Dynamic' }) }
    if ($GroupType -eq 'EpsAssigned') { return 'Assigned' }
    if (@($Definition.groupTypes) -contains 'Dynamic') { 'Dynamic' } else { 'Assigned' }
}

function Get-EpsWantedGroups {
    <# SQL READ (the content and the settings; no Graph). The group each definition gets in a NEW deployment: the chosen prefix and the
       chosen type - never an old v1 name -> definition id -> @{ DefinitionId; Name; Type; DynamicName; AssignedName; Purpose; Definition }.
       A definition that is not in the content is left out. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Ids = @(), [AllowEmptyString()][string]$GroupType, $Content)
    $out = @{}
    if (-not (Get-Command Get-EpsTgtContent -ErrorAction SilentlyContinue)) { return $out }
    if (-not $Content) { $Content = Get-EpsTgtContent -ConnectionString $ConnectionString }
    # 2.1.159: a name is worked out once per content (the content is the same object until its version changes, as Get-EpsTgtOrderNames)
    if (-not $script:EpsWantedNameMemo -or -not [object]::ReferenceEquals($script:EpsWantedNameMemo.Content, $Content)) { $script:EpsWantedNameMemo = @{ Content = $Content; Map = @{} } }
    $memo = $script:EpsWantedNameMemo.Map
    foreach ($id in @($Ids | Where-Object { $_ } | Select-Object -Unique)) {
        $d = $Content.Definitions["$id"]; if (-not $d) { continue }
        $mk = { param($t) $mk0 = "$id|$t"; if (-not $memo.ContainsKey($mk0)) { $memo[$mk0] = try { "$(ConvertTo-EpsTgtName -Definition $d -GroupType $t -Content $Content)" } catch { '' } }; $memo[$mk0] }
        $type = Get-EpsWantedGroupType -Definition $d -GroupType $GroupType
        $dn = & $mk 'Dynamic'; $an = & $mk 'Assigned'
        $out["$id"] = @{ DefinitionId = "$id"; Name = $(if ($type -eq 'Dynamic') { $dn } else { $an }); Type = $type; DynamicName = $dn; AssignedName = $an; Purpose = "$($d.purpose)"; Definition = $d }
    }
    # NAME-ORDER-1: until it is renamed a group has the earlier order in its name; it is the same group, so nothing is made beside it. A read that fails throws:
    # without it the groups would look missing
    $old = @{}; $on = if (@($out.Values | Where-Object { "$($_.Definition.policyRef)" }).Count) { Get-EpsTgtOrderNames -Content $Content } else { @{} }
    foreach ($w in @($out.Values)) { foreach ($t in 'Dynamic', 'Assigned') { $e = $on["$($w.DefinitionId)|$t"]; if ($e) { $old[$e.Old] = @{ W = $w; T = $t; New = $e.New } } } }
    if ($old.Count) {
        $there = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $j = ConvertTo-Json -InputObject @(@($old.Keys) + @($old.Values | ForEach-Object { $_.New })) -Compress
        foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $j } -Query 'SELECT g.DisplayName AS OrderName FROM eps.TgtGroupSnap g JOIN (SELECT DISTINCT n FROM OPENJSON(@j) WITH (n NVARCHAR(400) ''$'')) x ON x.n = g.DisplayName UNION SELECT g.Name FROM eps.ManagedGroup g JOIN (SELECT DISTINCT n FROM OPENJSON(@j) WITH (n NVARCHAR(400) ''$'')) x ON x.n = g.Name WHERE g.Found = 1 OPTION (HASH JOIN)')) { [void]$there.Add("$($x.OrderName)") }
        foreach ($o in @($old.Keys)) { $e = $old[$o]; if (-not $there.Contains($o) -or $there.Contains($e.New)) { continue }
            $e.W["$($e.T)Name"] = $o; if ($e.W.Type -eq $e.T) { $e.W.Name = $o } }
    }
    $out
}

function Test-EpsWantedGroupRule {
    # the rule of an Entra dynamic group is one Entra Policy Suite sets: this install's own rule for that name, v1's, or the generated one
    # (a pilot group: any of its stages) - compared as text, else as the parsed rule
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Wanted, [AllowEmptyString()][string]$Rule, [hashtable]$Overrides = @{}, $Content)
    $norm = { param($r) ("$r" -replace '\s+', ' ').Trim() }
    $have = & $norm $Rule; if (-not $have) { return $false }
    $ok = [System.Collections.Generic.List[string]]::new(); $d = $Wanted.Definition
    $add = { param($r) $r = & $norm $r; if ($r -and -not $ok.Contains($r)) { $ok.Add($r) } }
    if ($Overrides["$($Wanted.Name)"]) {
        $o = "$($Overrides["$($Wanted.Name)"].rule)"; & $add $o
        if ($Wanted.DefinitionId -like '*_Pilot' -and (Get-Command Get-EpsCustomPilotRule -ErrorAction SilentlyContinue)) { foreach ($s in 'Pilot2', 'Pilot3') { & $add (Get-EpsCustomPilotRule -Rule $o -Stage $s).Rule } }
    }
    if (Get-Command Get-EpsGroupDefaults -ErrorAction SilentlyContinue) {
        $gd = Get-EpsGroupDefaults
        if ($Wanted.DefinitionId -eq 'BreakGlassAccounts_All') { & $add $gd.breakGlass.rule }
        foreach ($g in @($gd.targetGroups.Dynamic | Where-Object { "$($_.role)" -eq $Wanted.DefinitionId })) { & $add $g.rule }
        if ($Wanted.DefinitionId -match '^(CA\d{3})_Pilot$') { $pd = $gd.templates[$Matches[1]].pilotDynamic; if ($pd) { foreach ($r in @($pd.rules.Values)) { & $add $r } } }
    }
    & $add $d.designedRule
    if (Get-Command New-EpsTgtRule -ErrorAction SilentlyContinue) {
        foreach ($s in $(if ("$($d.lifecycle)" -eq 'Pilot') { 'Pilot1', 'Pilot2', 'Pilot3' } else { 'Pilot1' })) { try { & $add (New-EpsTgtRule -Definition $d -Stage $s -Content $Content).Rule } catch { } }
    }
    if ($ok.Contains($have)) { return $true }
    if (-not (Get-Command ConvertFrom-EpsTgtRule -ErrorAction SilentlyContinue)) { return $false }
    $can = { param($r) try { "$(ConvertTo-EpsTgtCanonical (ConvertFrom-EpsTgtRule -Rule $r))" } catch { '' } }
    $hc = & $can $have; if (-not $hc) { return $false }
    foreach ($r in $ok) { if ((& $can $r) -ceq $hc) { return $true } }
    $false
}

# Internet resources / Microsoft apps with Global Secure Access (the admin center's "All internet resources with Global Secure Access" is both). Graph v1.0
# refused a policy on them (1038, 2026-12-17) though its documentation names no exception: left out until one policy, created off, shows what it takes
$script:EpsGsaApps = @('5dc48733-b5df-475c-a49b-fa307ef00853', 'c08f52c9-8f03-4558-a0ea-9a4c878cf343')
function Get-EpsDeployLeftOut {
    # PURE: from Get-EpsDeployOther's rows, what can only be left out of a selection (an app that is not in the tenant, Global Secure Access, an input
    # that is missing) -> @( @{ Templates; Name; Reason; Line } ); the other templates go on
    param([object[]]$Other = @())
    @($Other | Where-Object { $_ -and $_.State -eq 'missing' -and "$($_.Key)" -match '^(app:|gsa$|input:)' } | ForEach-Object { @{ Templates = @($_.Templates); Name = "$($_.Name)"; Reason = "$($_.Reason)"; Line = "$($_.Line)" } })
}
function Get-EpsCaRefusedWhy {
    # PURE: Microsoft's refusal of a new policy as one plain sentence with the way out; a text it does not know stays as it is
    param([string]$Message, $Catalog)
    if ($Message -match '(?i)ServicePrincipalNotFound') {
        $a = "$([regex]::Match($Message, '(?i)([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\s*:\s*ServicePrincipalNotFound').Groups[1].Value)".ToLowerInvariant()
        $nm = if ($a -and $Catalog -and $Catalog.applications -and $Catalog.applications[$a]) { "$($Catalog.applications[$a].name)" } else { $a }
        return "the app $nm is not in your tenant yet - a Global Administrator adds it with Grant-EpsEnginePermissions.ps1 -TemplateApps, then deploy again"
    }
    if ($Message -match '(?i)preview features|Beta endpoint') { return 'Microsoft does not take this policy in this form yet - leave this template out; nothing was created' }
    ''
}
function Get-EpsDeployOther {
    <# What ONE or more Conditional Access templates need besides the groups -> @( @{ Key; Name; State; Reason } ): the break-glass accounts
       (every policy but the break-glass policies), an authentication strength, the denied-countries location or an input - each only when
       a template uses it. From the last tenant check; -Live reads the strength and the location in the tenant. State = ready | missing |
       unknown | check ('check' is shown and never stops a deploy). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Templates = @(), [switch]$Live)
    $cat = Get-EpsCaTemplateCatalog; $out = [System.Collections.Generic.List[object]]::new()
    $ts = @($Templates | Where-Object { $_ } | Select-Object -Unique | ForEach-Object { $cat.ById["$_".ToUpperInvariant()] } | Where-Object { $_ })
    if (-not $ts.Count) { return @() }
    $json = @($ts | ForEach-Object { ConvertTo-Json -InputObject @{ b = $_.body; p = $_.prod } -Depth 30 -Compress }) -join "`n"
    $rows = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Step, Item, State FROM eps.OnboardingCheck')) { $rows["$($r.Step)|$($r.Item)".ToLowerInvariant()] = "$($r.State)" }
    $stored = { param($k) switch ($rows["$k".ToLowerInvariant()]) { 'missing' { 'missing' } { $_ -in 'ok', 'check' } { 'ready' } default { 'unknown' } } }
    $set = { param($n, $d) $v = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $n -Default '')".Trim(); if ($v) { $v } else { "$d" } }
    $found = { param($rows, $name) $c = @($rows | Where-Object { "$($_.displayName)" -ieq $name }).Count; if ($c -eq 1) { 'ready' } elseif ($c) { 'several' } else { 'missing' } }
    $say = { param($st) switch ($st) { 'missing' { 'not in the tenant - create it' } 'several' { 'several have this name in the tenant - keep one' } 'unknown' { 'not read yet' } default { '' } } }
    if (@($ts | Where-Object { -not $_.breakGlassPolicy }).Count) {
        $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.BreakGlassAccount WHERE Enabled = 1 AND Directory = 'Entra'")
        # 2.1.150 (blockers row 39): a new policy is off or report-only, so it cannot lock anyone out - none listed is said and never stops
        # the deployment; turning it on is refused until they are listed (the break-glass check on the result, every stage move)
        $out.Add(@{ Key = 'breakglass'; Name = 'Break-glass accounts'; State = $(if ($n) { 'ready' } else { 'check' }); Reason = $(if ($n) { "$n listed" } else { 'none listed yet - the policy is created off or report-only, and it cannot be turned on until they are added' }) })
    }
    foreach ($k in 'FIDO', 'WHfB', 'PasskeySynced', 'PasskeyDeviceBound', 'PasskeyRegister', 'BreakGlassTap', 'BreakGlassPhone') {   # 2.1.152 PASSKEY-1: the passkey strengths too
        if (-not $json.Contains("{authStrength:$k}")) { continue }
        # Microsoft's built-in Phishing-resistant MFA strength is in every tenant: never missing
        if ($k -eq 'PasskeySynced') { $out.Add(@{ Key = "strength:$k"; Name = "Authentication strength $($cat.authStrengthDefaults[$k]) (built in)"; State = 'ready'; Reason = '' }); continue }
        $nm = switch ($k) { 'FIDO' { & $set 'CA.AuthStrengthFidoName' $cat.authStrengthDefaults[$k] } 'WHfB' { & $set 'CA.AuthStrengthWhfbName' $cat.authStrengthDefaults[$k] } default { "$($cat.authStrengthDefaults[$k])" } }
        $st = if ($Live) { try { & $found @(Invoke-EpsGraph -Path 'identity/conditionalAccess/authenticationStrength/policies' -All) $nm } catch { 'unknown' } } else { & $stored "auth|strength:$k" }
        $out.Add(@{ Key = "strength:$k"; Name = "Authentication strength $nm"; State = $(if ($st -eq 'several') { 'missing' } else { $st }); Reason = (& $say $st) })
    }
    if ($json.Contains('{namedLocation:DeniedCountries}')) {
        $nm = & $set 'CA.DeniedCountriesLocationName' $cat.namedLocationDefaults.DeniedCountries
        $st = if ($Live) { try { & $found @(Invoke-EpsGraph -Path 'identity/conditionalAccess/namedLocations' -All) $nm } catch { 'unknown' } } else { & $stored 'locations|denied' }
        $out.Add(@{ Key = 'location:DeniedCountries'; Name = "Named location $nm"; State = $(if ($st -eq 'several') { 'missing' } else { $st }); Reason = (& $say $st) })
    }
    # 2.1.148 (live: "ServicePrincipalNotFound", and "contains preview features. Use the Beta endpoint"): the Microsoft applications a template names.
    # One that is not in the tenant yet has one line that adds it. Not known = said, never a stop: the write itself answers.
    $apps = @($cat.applications.Keys | Where-Object { $json.Contains("$_") })
    if ($apps.Count) {
        $have = $null
        if ($Live) { try { $have = @(Invoke-EpsGraph -Path "servicePrincipals?`$filter=appId in ($((@($apps) | ForEach-Object { "'$_'" }) -join ','))&`$select=appId" -All | ForEach-Object { "$($_.appId)".ToLowerInvariant() }) } catch { $have = $null } }
        $stOf = { param($a) if ($Live) { if ($null -eq $have) { 'unknown' } elseif ($have -contains "$a".ToLowerInvariant()) { 'ready' } else { 'missing' } } else { switch ($rows["rights|app:$a".ToLowerInvariant()]) { 'ok' { 'ready' } 'info' { 'missing' } default { 'unknown' } } } }
        foreach ($a in @($apps | Where-Object { $_ -notin $script:EpsGsaApps })) {
            $st = & $stOf $a; $nm = "$($cat.applications[$a].name)"
            $out.Add(@{ Key = "app:$a"; Name = "The app $nm"; State = $(if ($st -eq 'unknown') { 'check' } else { $st }); Reason = $(switch ($st) { 'missing' { 'not in your tenant yet - a Global Administrator adds it with this command' } 'unknown' { 'looked up when the policy is deployed' } default { '' } })
                        Line = $(if ($st -eq 'missing') { 'Grant-EpsEnginePermissions.ps1 -TemplateApps' } else { '' }); Templates = @($ts | Where-Object { (ConvertTo-Json -InputObject $_.body -Depth 30 -Compress).Contains("$a") } | ForEach-Object { "$($_.id)" }) })
        }
        $gsa = @($apps | Where-Object { $_ -in $script:EpsGsaApps })
        if ($gsa.Count) {
            $out.Add(@{ Key = 'gsa'; Name = 'Global Secure Access'; State = 'missing'; Reason = 'this template comes in the next version'
                        Line = ''; Templates = @($ts | Where-Object { $tj = ConvertTo-Json -InputObject $_.body -Depth 30 -Compress; @($gsa | Where-Object { $tj.Contains("$_") }).Count } | ForEach-Object { "$($_.id)" }) })
        }
    }
    if ($json.Contains('AllTrusted') -and (& $stored 'locations|trusted') -eq 'missing') { $out.Add(@{ Key = 'location:trusted'; Name = 'Trusted locations (your office addresses)'; State = 'check'; Reason = 'the tenant has none, so no place counts as trusted for this policy' }) }
    foreach ($t in @($ts | Where-Object { $_.incomplete })) { $out.Add(@{ Key = "input:$($t.id)"; Name = "$($t.id) needs an input"; State = 'missing'; Reason = "$(@($t.gaps) -join '; ')"; Templates = @("$($t.id)") }) }
    $out.ToArray()
}

function Get-EpsDeployReady {
    <#
      May this be deployed? The three things first: (a) the prefix is chosen, (b) the type of groups is chosen, (c) every group it needs is
      in the tenant - found by its STORED object id, with the wanted name, the right type and (Entra dynamic) the right rule.
        -Module CA | Intune; -Needs @(@{ DefinitionId; Role = include | exclude | pilot }) (each group once, whatever it is asked for).
                A need may carry Type = Dynamic | Assigned and Name: an existing policy that keeps its type or its group (else the chosen ones)
        -Live   the engine, right before the write: each group read in Microsoft Graph by its id; a read that fails = unknown = not Ok
        -Templates (CA): also what these templates need besides the groups (Get-EpsDeployOther) -> Other
      -> @{ Ok; PrefixChosen; TypeChosen; NameRoot; GroupType; Groups = @(@{ DefinitionId; Name; Type; Role; ObjectId;
            State = ready | missing | wrong | unknown; Members ($null = not known); Reason }); Missing = @(names that are not ready);
            Other = @(@{ Key; Name; State; Reason }); Units = @(Get-EpsWantedUnits' rows for these groups - never a reason to stop); Reason }
      An empty group is ready: Members 0 says it. Any error here = not Ok (fail closed).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('CA', 'Intune')][string]$Module, [object[]]$Needs = @(), [string[]]$Templates = @(), [switch]$Live, [string]$GroupType)   # -GroupType: the groups of THIS mode (the Groups page shows both), else the one chosen
    $r = @{ Ok = $false; PrefixChosen = $false; TypeChosen = $false; NameRoot = $script:EpsNameRootDefault; GroupType = ''; Groups = @(); Missing = @(); Other = @(); Units = @(); Reason = '' }
    $nv = { param($v) if ($v -is [DBNull]) { $null } else { $v } }
    $msg = { param($e) ("$($e.Exception.Message)" -split '->')[-1].Trim() }
    try {
        $root = Get-EpsNameRoot -ConnectionString $ConnectionString
        $gt = if ($GroupType) { $GroupType } else { Get-EpsPackageGroupType -ConnectionString $ConnectionString -Package $Module }
        $r.NameRoot = $root.Root; $r.PrefixChosen = [bool]$root.Chosen; $r.GroupType = $gt; $r.TypeChosen = [bool]$gt
        $need = [ordered]@{}; $typeOf = @{}; $nameOf = @{}
        foreach ($n in @($Needs | Where-Object { $_ -and "$($_.DefinitionId)" })) { $k = "$($n.DefinitionId)"; if ("$($n.Type)" -in 'Dynamic', 'Assigned') { $typeOf[$k] = "$($n.Type)" }; if ("$($n.Name)") { $nameOf[$k] = "$($n.Name)" }; if (-not $need.Contains($k)) { $need[$k] = "$($n.Role)" } elseif ("$($n.Role)" -eq 'exclude') { $need[$k] = 'exclude' } }
        $rows = [System.Collections.Generic.List[object]]::new()
        if ($need.Count) {
            $content = if (Get-Command Get-EpsTgtContent -ErrorAction SilentlyContinue) { Get-EpsTgtContent -ConnectionString $ConnectionString }
            $want = Get-EpsWantedGroups -ConnectionString $ConnectionString -Ids @($need.Keys) -GroupType $gt -Content $content
            foreach ($k in @($typeOf.Keys)) { if ($want[$k]) { $want[$k].Type = $typeOf[$k]; $want[$k].Name = $(if ($typeOf[$k] -eq 'Dynamic') { $want[$k].DynamicName } else { $want[$k].AssignedName }) } }
            foreach ($k in @($nameOf.Keys)) { if ($want[$k]) { $want[$k].Name = $nameOf[$k] } }   # a policy under an earlier root that keeps its group
            $snap = @{}
            foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $Module; j = (ConvertTo-Json -InputObject @($need.Keys) -Compress) } -Query 'SELECT DefinitionId, CONVERT(NVARCHAR(40), ObjectId) AS Id, DisplayName, GroupType, MembershipRule, MemberCount, SeenAtUtc FROM eps.TgtGroupSnap WHERE PackageId = @p AND DefinitionId IN (SELECT value FROM OPENJSON(@j))')) {
                $w = $want["$($x.DefinitionId)"]; if ($w -and "$($x.DisplayName)" -ceq $w.Name) { $snap["$($x.DefinitionId)"] = $x } }
            $mg = @{}
            $names = @($want.Values | ForEach-Object { $_.Name } | Where-Object { $_ })
            if ($names.Count) { foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject $names -Compress) } -Query 'SELECT Name, ObjectId, Found, Dynamic, RuleInTenant, Members, Error, CheckedAtUtc FROM eps.ManagedGroup WHERE Name IN (SELECT value FROM OPENJSON(@j))')) { $mg["$($x.Name)"] = $x } }
            # which object ids Entra Policy Suite made (its journal): a group with the right name that it did not make is checked more strictly
            $gidsJ = @(@($snap.Values | ForEach-Object { "$($_.Id)" }) + @($mg.Values | ForEach-Object { "$(& $nv $_.ObjectId)" }) | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
            $made = @{}
            # 2.1.150 (owner 2026-12-17 at a customer: "why are there noone in these groups"): the last time Entra Policy Suite wrote members
            # into a group - a stored count older than that is not used ("not known", and the window reads it again), never "empty"
            $wrote = @{}
            if ($gidsJ.Count) { try { foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject $gidsJ -Compress) } -Query "SELECT LOWER(CONVERT(NVARCHAR(36), GroupObjectId)) AS Id, MAX(AtUtc) AS LastWriteUtc FROM eps.GroupMemberChange WHERE Status = N'Applied' AND Mode = N'Live' AND GroupObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j)) GROUP BY GroupObjectId")) { $wrote["$($x.Id)"] = $x.LastWriteUtc } } catch { } }
            if ($gidsJ.Count) { foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject $gidsJ -Compress) } -Query "SELECT DISTINCT x.Id FROM (SELECT c.EntityKey AS Id FROM eps.ConfigChange c WHERE c.Action = 'Create' AND c.Entity = 'TgtGroup' UNION ALL SELECT CASE WHEN ISJSON(c.AfterJson) = 1 THEN JSON_VALUE(c.AfterJson, '$.after.id') END FROM eps.ConfigChange c WHERE c.Action = 'Create' AND c.Entity = 'Group') x WHERE x.Id IN (SELECT value FROM OPENJSON(@j))")) { $made["$($x.Id)".ToLowerInvariant()] = 1 } }
            $ov = @{}; if (Get-Command Get-EpsGroupRuleOverrides -ErrorAction SilentlyContinue) { $ov = Get-EpsGroupRuleOverrides -ConnectionString $ConnectionString }
            foreach ($k in @($need.Keys)) {
                $w = $want[$k]; $g = @{ DefinitionId = $k; Name = $(if ($w) { $w.Name } else { '' }); Type = $(if ($w) { $w.Type } else { '' }); Role = $need[$k]; ObjectId = $null; State = 'unknown'; Members = $null; Reason = '' }
                $rows.Add($g)
                if (-not $w -or -not $w.Name) { $g.Reason = "no group definition for $k"; continue }
                $s = $snap[$k]; $m = $mg[$w.Name]
                # the newest read wins: a group that is gone since the last targeting read is not there
                if ($s -and $m -and [datetime]$m.CheckedAtUtc -ge [datetime]$s.SeenAtUtc) { $s = $null }
                if ($s) { $g.ObjectId = "$($s.Id)".ToLowerInvariant(); $isDyn = "$($s.GroupType)" -eq 'Dynamic'; $rule = "$(& $nv $s.MembershipRule)"; $g.Members = & $nv $s.MemberCount; $countAt = $s.SeenAtUtc; $nameNow = "$($s.DisplayName)" }
                elseif ($m -and "$(& $nv $m.Error)" -match '^\d+ groups have this name') { $g.State = 'wrong'; $g.Reason = "$($Matches[0]) - keep one, delete the others in Microsoft Entra"; continue }
                elseif ($m -and $null -eq (& $nv $m.Found)) { $g.Reason = "could not be read$(if ("$(& $nv $m.Error)" -and "$(& $nv $m.Error)" -notmatch '^could not be read$|query filter clause') { ": $(& $nv $m.Error)" })"; if (-not "$(& $nv $m.ObjectId)") { continue } }
                elseif (-not $m -or -not [bool]$m.Found -or -not "$(& $nv $m.ObjectId)") { $g.State = 'missing'; $g.Reason = 'not created yet'; continue }
                if (-not $s) { $g.ObjectId = "$($m.ObjectId)".ToLowerInvariant(); $isDyn = [bool](& $nv $m.Dynamic); $rule = "$(& $nv $m.RuleInTenant)"; $g.Members = & $nv $m.Members; $countAt = $m.CheckedAtUtc; $nameNow = $w.Name }
                if ($Live) {
                    $g.Members = $null
                    try { $x = Invoke-EpsGraph -Path "groups/$($g.ObjectId)?`$select=id,displayName,groupTypes,membershipRule" }
                    catch { if (Test-EpsGraphNotFound -ErrorRecord $_) { $g.State = 'missing'; $g.Reason = 'no longer in the tenant' } else { $g.State = 'unknown'; $g.Reason = "could not be read: $(& $msg $_)" }; continue }
                    if ("$($x.id)" -ine $g.ObjectId) { $g.State = 'unknown'; $g.Reason = 'could not be read'; continue }
                    $isDyn = @($x.groupTypes) -contains 'DynamicMembership'; $rule = "$($x.membershipRule)"; $nameNow = "$($x.displayName)"; $g.Reason = ''
                    # the count is for the person only: Entra counts a new group late, so a count that fails leaves Members unknown
                    $g.Members = try { [int]"$(Invoke-EpsGraph -Path "groups/$($g.ObjectId)/members/`$count" -Eventual)" } catch { $null }; $countAt = [datetime]::UtcNow
                }
                if ($g.Reason) { continue }
                if ($nameNow -cne $w.Name) { $g.State = 'wrong'; $g.Reason = "its name is $nameNow"; continue }
                if ($isDyn -ne ($w.Type -eq 'Dynamic')) { $g.State = 'wrong'; $g.Reason = "it is $(if ($isDyn) { 'an Entra dynamic' } else { 'an assigned' }) group, not $(if ($isDyn) { 'an assigned' } else { 'an Entra dynamic' }) one"; continue }
                if ($isDyn -and -not (Test-EpsWantedGroupRule -ConnectionString $ConnectionString -Wanted $w -Rule $rule -Overrides $ov -Content $content)) { $g.State = 'wrong'; $g.Reason = 'its membership rule is another one'; continue }
                # 2.1.150 BG-LIST-FILL-1: an assigned break-glass group somebody else made is ADOPTED by its name when its members are exactly
                # the break-glass list (never a twin next to it); other members = it is not used, said
                if (-not $isDyn -and -not $made.ContainsKey($g.ObjectId) -and $g.Members -ne 0 -and (Test-EpsBreakGlassListFill -DefinitionId $k -GroupType $gt)) {
                    $li = Get-EpsBreakGlassListIds -ConnectionString $ConnectionString -DefinitionId $k -Live:$Live
                    $mem = if ($Live) { try { @(Invoke-EpsGraph -Path "groups/$($g.ObjectId)/members?`$select=id&`$top=999" -All | ForEach-Object { "$($_.id)" }) } catch { $null } }
                           else { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $g.ObjectId } -Query 'SELECT CONVERT(NVARCHAR(40), MemberId) AS BgMemberId FROM eps.TgtMemberSnap WHERE GroupObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)' | ForEach-Object { "$($_.BgMemberId)" }) }
                    $cmp = if ($li.Ok -and $null -ne $mem) { Test-EpsBreakGlassListMembers -Members @($mem) -ListIds @($li.Ids) } else { $null }
                    if ($cmp -and $cmp.Same) { $g.State = 'ready'; $g.Reason = 'adopted: its members are the break-glass list'; continue }
                    $g.State = 'wrong'; $g.Reason = $(if (-not $li.Ok) { "$($li.Error)" } elseif ($null -eq $mem) { 'its members could not be read' } else { "Entra Policy Suite did not make it, and its members are not the break-glass list ($($cmp.Extra.Count) not on the list, $($cmp.Missing.Count) listed account(s) missing) - make them the same, or rename it in Microsoft Entra" }); continue
                }
                # GROUP-SAME-NAME-1: an assigned group somebody else made is never used unseen - its members are not the ones this policy means
                if (-not $isDyn -and -not $made.ContainsKey($g.ObjectId) -and $g.Members -ne 0) { $g.State = 'wrong'; $g.Reason = $(if ($null -eq $g.Members) { 'Entra Policy Suite did not make it, and its members could not be counted' } else { "Entra Policy Suite did not make it, and it has $($g.Members) member$(if ([int]$g.Members -ne 1) { 's' }) already - rename or delete it in Microsoft Entra" }); continue }
                $g.State = 'ready'
                if (-not $Live -and $null -ne $g.Members -and $wrote[$g.ObjectId] -and ($countAt -isnot [datetime] -or [datetime]$wrote[$g.ObjectId] -gt [datetime]$countAt)) { $g.Members = $null; $g.Stale = $true }
                $ca = $countAt -as [datetime]; if ($null -ne $g.Members -and $ca) { $g.CountedAtUtc = [datetime]::SpecifyKind($ca, 'Utc').ToString('o') }   # 2.1.150: the age of the count is shown
            }
        }
        $r.Groups = $rows.ToArray(); $r.Missing = @($rows | Where-Object { $_.State -ne 'ready' } | ForEach-Object { if ($_.Name) { $_.Name } else { $_.DefinitionId } })
        # the administrative units of these groups (Conditional Access): shown, made with the groups, never a reason to stop
        if ($Module -eq 'CA' -and $rows.Count) { $uk = @($rows | ForEach-Object { if ($_.DefinitionId -like '*_Pilot') { 'Pilot' } elseif ($_.DefinitionId -like '*_Excluded') { 'Exclude' } else { 'Target' } } | Select-Object -Unique); $r.Units = @(Get-EpsWantedUnits -ConnectionString $ConnectionString | Where-Object { $uk -contains $_.Kind }) }
        if ($Module -eq 'CA' -and @($Templates).Count) { $r.Other = @(Get-EpsDeployOther -ConnectionString $ConnectionString -Templates $Templates -Live:$Live) }
        $why = [System.Collections.Generic.List[string]]::new()
        if (-not $r.PrefixChosen) { $why.Add('the names are not chosen yet (Get Started)') }
        if (-not $r.TypeChosen) { $why.Add('who fills the groups is not chosen yet (Get Started)') }
        if ($r.Missing.Count) { $why.Add("$($r.Missing.Count) group$(if ($r.Missing.Count -ne 1) { 's' }) not ready: $(@($rows | Where-Object { $_.State -ne 'ready' } | ForEach-Object { "$(if ($_.Name) { $_.Name } else { $_.DefinitionId }) ($($_.Reason))" }) -join '; ')") }
        foreach ($o in @($r.Other | Where-Object { $_.State -notin 'ready', 'check' })) { $why.Add("$($o.Name): $($o.Reason)") }
        $r.Reason = $why -join '; '; $r.Ok = -not $why.Count
    } catch { $r.Ok = $false; $r.Reason = "the check before a deployment failed: $(& $msg $_)" }
    $r
}
