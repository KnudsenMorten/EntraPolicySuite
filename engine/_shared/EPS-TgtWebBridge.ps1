# EntraPolicySuite -- Targeting Packages: the thin bridge between the GUI's /api/targeting/* routes (EPS-WebApi.ps1) and
# the CORE / WRITE functions (EPS-TgtModel, EPS-TgtMembership, EPS-TgtSwitch, EPS-TgtReports, EPS-TgtDelegation), 2.1.94.
#
#   The routes call functions by the contract's names (the 2.1.94 build contract); where CORE / WRITE
#   built the feature under another name or another shape, this file maps it - and nothing more: no table of its own, no
#   Graph read in a web-side function, no change outside a WRITE function. Every name here is new (none shadows a CORE /
#   WRITE function).
#
#   Web side (SQL reads only): Get-EpsTgtSyncStatus, Get-EpsTgtHistory, Get-EpsTgtTrace, Get-EpsTgtPlanPreview,
#     Get-EpsTgtStopRows, Get-EpsTgtProposals, Get-EpsTgtPackageSettings, Get-EpsTgtPackageAccess, Get-EpsTgtReportList,
#     Get-EpsTgtReportView.
#   Engine side (run by Invoke-EpsWebTgtChange inside the engine's Config job, as the verified requester): Invoke-EpsTgtWebSwitch,
#     Invoke-EpsTgtWebRollback, Invoke-EpsTgtWebIntuneAssign, Invoke-EpsTgtProposal, New-EpsTgtProposal, Set-EpsTgtPackageSetting,
#     Set-EpsTgtPackageAccess, Send-EpsTgtReportNow, Invoke-EpsTgtWebIntuneGrant. Both: Get-EpsTgtGroupProtection (SQL only).
#   A switch / rollback / approval: WRITE's web half (New-EpsTgtSwitchRequest / Approve-EpsTgtSwitchRequest) stores the request
#   and queues its signed TargetingSwitch request; because this already runs in the engine from a verified signed request,
#   Invoke-EpsTgtWebRunRequest takes that queued request at once and runs WRITE's engine half (Invoke-EpsTgtSwitchJob, which
#   verifies the signature again) - no second job, no second wait.
# Loaded by the web app (tools/eps-web/Start-EpsWeb.ps1) and the engine (tools/eps-engine/job-entry.ps1), after the Tgt files.

Set-StrictMode -Off

# the GUI's report names (EPS-WebApi $script:EpsWebTgtReports) -> WRITE's report ids (EPS-TgtReports $script:EpsTgtReports)
$script:EpsTgtWebReportIds = [ordered]@{
    CaPilot = 'ca-pilot'; CaGuidanceGaps = 'ca-guidance-gaps'; CaWrongTargeting = 'ca-wrong-targeting'; CaBreakGlass = 'ca-breakglass'
    IntunePilot = 'intune-pilot'; IntuneUnassigned = 'intune-unassigned'; CoverageGap = 'coverage-gap' }
# CORE's Intune object type (the sync part name in eps.TgtIntuneSnap / TgtLinkSnap) -> WRITE's assignable collection key
$script:EpsTgtWebIntuneTypes = @{
    configurationPolicy = 'configurationPolicies'; deviceConfiguration = 'deviceConfigurations'; deviceCompliancePolicy = 'deviceCompliancePolicies'
    intent = 'intents'; deviceManagementScript = 'deviceManagementScripts'; deviceHealthScript = 'deviceHealthScripts'
    enrollmentConfiguration = 'deviceEnrollmentConfigurations'; mobileApp = 'mobileApps' }

# review M item 5: the web app never calls Graph, so its preview reads the last sync - the engine checks live before it acts
$script:EpsTgtWebLiveNote = 'this preview reads the last sync; before anything changes the engine reads both groups'' members live from the tenant (nested groups included) and refuses the change unless the switch rules still hold - an exclude slot needs zero missing'

# ---- small helpers -------------------------------------------------------------------------------------------------------
function Get-EpsTgtWebValue {
    # PURE. The first non-empty of several property names (CORE / WRITE rows use either name while the schema settles)
    param($Row, [string[]]$Names)
    if ($null -eq $Row) { return $null }
    foreach ($n in $Names) {
        $v = if ($Row -is [System.Collections.IDictionary]) { $Row[$n] } else { $p = $Row.PSObject.Properties[$n]; if ($p) { $p.Value } }
        if ($null -ne $v -and $v -isnot [DBNull] -and "$v" -ne '') { return $v }
    }
    $null
}

function Get-EpsTgtWebIntuneType {
    # PURE. CORE's type name -> WRITE's collection key; a key already = itself; a type EPS cannot assign = $null
    param([string]$Type)
    if (-not $Type) { return $null }
    if (@($script:EpsTgtWebIntuneTypes.Values) -contains $Type) { return $Type }
    $script:EpsTgtWebIntuneTypes[$Type]
}

function Test-EpsTgtWebGuid { param([string]$Value) "$Value" -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' }

function Get-EpsTgtWebLink {
    # the slot a group holds in one CA policy / Intune object, from the last sync: @{ Slot = include | exclude; TargetType;
    # TargetName } - $null when the group is not linked there; @{ Error } when it holds both slots
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$TargetId, [Parameter(Mandatory)][string]$GroupObjectId)
    if (-not (Test-EpsTgtWebGuid $GroupObjectId)) { return $null }
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = [guid]$GroupObjectId; k = $Kind; t = "$TargetId" } -Query 'SELECT Role, TargetType, TargetName FROM eps.TgtLinkSnap WHERE ObjectId = @g AND TargetKind = @k AND TargetId = @t')
    if (-not $r.Count) { return $null }
    $roles = @($r | ForEach-Object { "$($_.Role)".ToLowerInvariant() } | Select-Object -Unique)
    if ($roles.Count -gt 1) { return @{ Error = 'the group is both included and excluded there - switch it by hand' } }
    @{ Slot = $roles[0]; TargetType = "$($r[0].TargetType)"; TargetName = "$($r[0].TargetName)" }
}

function Get-EpsTgtWebIntuneExpected {
    # the hash of an Intune object's group assignments as the last sync read them - the same tuples and hash WRITE's
    # New-EpsTgtIntuneAssignRequest compares the operator's preview with
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$ObjectId)
    $snap = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = "$ObjectId" } -Query "SELECT ObjectId, Role, FilterId, FilterMode, Intent FROM eps.TgtLinkSnap WHERE TargetKind = N'Intune' AND TargetId = @t")
    $tuples = @($snap | ForEach-Object { @{ Role = "$($_.Role)".ToLowerInvariant(); GroupId = "$($_.ObjectId)"; FilterId = $(if ($_.FilterId -is [string]) { "$($_.FilterId)" }); FilterType = $(if ($_.FilterMode -is [string] -and "$($_.FilterMode)" -ne 'none') { "$($_.FilterMode)" }); Intent = $(if ($_.Intent -is [string]) { "$($_.Intent)" }) } })
    Get-EpsTgtIntuneHash -Tuples $tuples
}

function Get-EpsTgtWebGroupNames {
    # group object id -> @{ Name; PackageId; GroupType } from the last sync (one read for many ids)
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$GroupIds = @())
    $ids = @($GroupIds | Where-Object { Test-EpsTgtWebGuid $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $out = @{}; if (-not $ids.Count) { return $out }
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($ids) -Compress) } -Query 'SELECT CONVERT(NVARCHAR(36), ObjectId) AS ObjectId, DisplayName, PackageId, GroupType FROM eps.TgtGroupSnap WHERE ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))')) {
        $out["$($r.ObjectId)".ToLowerInvariant()] = @{ Name = "$($r.DisplayName)"; PackageId = $(if ($r.PackageId -is [string]) { "$($r.PackageId)" } else { '' }); GroupType = "$($r.GroupType)" }
    }
    $out
}

function ConvertTo-EpsTgtWebResult {
    # WRITE's answer -> the route's standard @{ Result = ok | pending | refused | changed | failed | dryrun; Text; Reason }
    param($Value, [string]$Done = 'Done.')
    $res = "$(Get-EpsTgtWebValue $Value @('Result'))".ToLowerInvariant(); $why = "$(Get-EpsTgtWebValue $Value @('Reason', 'Text'))"
    switch ($res) {
        'ok' { return @{ Result = 'ok'; Text = $(if ($why) { "$Done $why" } else { $Done }); Reason = $why; Before = (Get-EpsTgtWebValue $Value @('Before')); After = (Get-EpsTgtWebValue $Value @('After')) } }
        'awaitingapproval' { return @{ Result = 'pending'; Text = 'Waiting for a second approver of this package: another package Manager approves it (Administration > People & roles > Package access).'; Reason = $why } }
        'needsdelegation' { return @{ Result = 'pending'; Text = "Prepared, not applied yet: Intune is written only under a write right granted for this one change. $why"; Reason = $why } }
        'missing' { return @{ Result = 'refused'; Reason = $(if ($why) { $why } else { 'it is not there (any more)' }) } }
        { $_ -in 'refused', 'changed', 'failed', 'dryrun', 'partial', 'pending' } { return @{ Result = $res; Text = $why; Reason = $why } }
        default { return @{ Result = $(if ($res) { $res } else { 'ok' }); Text = $(if ($why) { $why } else { $Done }); Reason = $why } }
    }
}

function Invoke-EpsTgtWebRunRequest {
    <#
      ENGINE. Runs the TargetingSwitch request WRITE's web half just queued (New-EpsTgtSwitchRequest / Approve-EpsTgtSwitchRequest)
      at once, in this engine run: claims it (as job-entry claims a request: the token taken out), lets WRITE's engine half
      verify its signature again and apply it (Invoke-EpsTgtSwitchJob), and records the request's outcome. A request someone
      else claimed first is left alone (it runs there). Returns WRITE's answer.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RequestId)
    if (-not (Test-EpsTgtWebGuid $RequestId)) { return @{ Result = 'pending'; Reason = 'the request is queued; the engine applies it, usually within a minute' } }
    # review M item 1: switched off = not even claimed (the request stays queued, the switch row prepared)
    $off = Get-EpsTgtFeatureOff -ConnectionString $ConnectionString -Key 'TargetingSwitch.Enabled'
    if ($off) { return @{ Result = 'refused'; Reason = $off } }
    $q = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = [guid]$RequestId } -Query @'
UPDATE eps.JobRequest SET Status = 'Running', UpdatedAtUtc = SYSUTCDATETIME(), SignedToken = NULL
OUTPUT INSERTED.RequestId, INSERTED.Job, INSERTED.Mode, INSERTED.Scope, INSERTED.RequestedBy, DELETED.SignedToken, INSERTED.SignedVerifiedAtUtc, INSERTED.CorrelationId
WHERE RequestId = @id AND Job = 'TargetingSwitch' AND Status IN ('Pending', 'Dispatched')
'@)[0]
    if (-not $q) { return @{ Result = 'pending'; Reason = 'the request is queued; the engine applies it, usually within a minute' } }
    $res = try { Invoke-EpsTgtSwitchJob -ConnectionString $ConnectionString -Request $q -Log { param($l, $m) Write-Host "  [targeting] $l $m" } } catch { @{ Result = 'failed'; Reason = "$((("$($_.Exception.Message)") -split "`n")[0])" } }
    $r = "$(Get-EpsTgtWebValue $res @('Result'))"
    $st = switch ($r) { 'ok' { 'Done' } 'failed' { 'Failed' } { $_ -in 'needsdelegation', 'awaitingapproval' } { 'Done' } default { 'Refused' } }
    $txt = "$(Get-EpsTgtWebValue $res @('Reason', 'Text'))"; if (-not $txt) { $txt = $r }; if ($txt.Length -gt 1000) { $txt = $txt.Substring(0, 997) + '...' }
    try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [guid]$RequestId; s = $st; t = $txt } -Query 'UPDATE eps.JobRequest SET Status = @s, StatusText = @t, UpdatedAtUtc = SYSUTCDATETIME() WHERE RequestId = @id') } catch { }
    $res
}

# ---- reads (web) -----------------------------------------------------------------------------------------------------------
function Get-EpsTgtSyncStatus {
    # the contract's sync state = CORE's Get-EpsTgtSyncState + whether a TargetingSync run is busy now: @{ Parts; Progress; Syncing }
    param([Parameter(Mandatory)][string]$ConnectionString)
    $s = Get-EpsTgtSyncState -ConnectionString $ConnectionString
    $parts = @(foreach ($p in @($s.parts)) { [pscustomobject]@{ Part = "$($p.part)"; LastRunUtc = $p.lastRunUtc; Result = "$($p.result)"; Reason = "$($p.reason)"; Items = $p.items } })
    $busy = try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = 'TargetingSync' AND Status = 'Running' AND StartedAtUtc > DATEADD(hour, -12, SYSUTCDATETIME())") -gt 0 } catch { $false }
    @{ Parts = $parts; Progress = $null; Syncing = $busy; Delta = @($s.delta) }
}

function Get-EpsTgtHistory {
    # the membership history of one group, paged, for the group panel: WRITE's Get-EpsTgtMemberHistory -> @{ Rows; Total }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$ObjectId, [int]$Page = 1, [int]$PageSize = 50)
    $all = @(Get-EpsTgtMemberHistory -ConnectionString $ConnectionString -GroupObjectId $ObjectId -Top 5000)
    $size = [math]::Max(1, [math]::Min(500, $PageSize)); $skip = ([math]::Max(1, $Page) - 1) * $size
    $rows = @($all | Select-Object -Skip $skip -First $size | ForEach-Object {
        [pscustomobject]@{ atUtc = $_.AtUtc; member = "$($_.MemberId)"; memberType = "$($_.MemberType)"; action = "$($_.Action)"
            by = $(if ("$($_.Actor)" -and "$($_.Actor)" -ne 'engine') { "by hand: $($_.Actor)" } else { 'Entra Policy Suite (the membership engine)' })
            reason = "$($_.Reason)"; result = "$(if ("$($_.Error)") { "$($_.Status): $($_.Error)" } else { $_.Status })" } })
    @{ Rows = $rows; Total = $all.Count }
}

function Get-EpsTgtTrace {
    <#
      Why a user or device is in scope (TARGETING-ADJUSTMENTS: why-in-scope trace), from the last sync only: the object (by
      object id, user principal name or device name), every targeting group it is a member of with the dimension values in
      the group's name, and the CA policies / Intune objects each group reaches. Groups of a package the caller may not see
      are left out (item 35 k). $null = not found.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Object, [Parameter(Mandatory)][string]$Identity, [string]$ObjectId, [string]$AppRole)
    $o = "$Object".Trim()
    $hit = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ o = $o } -Query "SELECT TOP (1) ObjectId AS Id, Kind, DisplayName, Principal FROM eps.DirectoryObject WHERE ObjectId = @o OR Principal = @o OR DisplayName = @o ORDER BY CASE WHEN CONVERT(NVARCHAR(36), ObjectId) = @o THEN 0 WHEN Principal = @o THEN 1 ELSE 2 END" } catch { @() })[0]
    $id = if ($hit) { "$($hit.Id)" } else { $null }
    $obj = if ($hit) { [ordered]@{ id = $id; displayName = "$(if ($hit.DisplayName -is [string]) { $hit.DisplayName } else { $hit.Principal })"; type = "$($hit.Kind)" } } else { $null }
    if (-not $id) {
        # 2.1.96 B-M6: by the member id on its own column (TRY_CONVERT on the PARAMETER - a seek, never a convert of every row);
        # by name only when the text is no id
        $m = if ($o -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ o = $o } -Query 'SELECT TOP (1) CONVERT(NVARCHAR(36), MemberId) AS Id, DisplayName, MemberType FROM eps.TgtMemberSnap WHERE MemberId = TRY_CONVERT(UNIQUEIDENTIFIER, @o)')[0] }
             else { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ o = $o } -Query 'SELECT TOP (1) CONVERT(NVARCHAR(36), MemberId) AS Id, DisplayName, MemberType FROM eps.TgtMemberSnap WHERE DisplayName = @o')[0] }
        if (-not $m) { return $null }
        $id = "$($m.Id)"; $obj = [ordered]@{ id = $id; displayName = "$($m.DisplayName)"; type = "$($m.MemberType)" }
    }
    $groups = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = $id } -Query @'
SELECT CONVERT(NVARCHAR(36), g.ObjectId) AS ObjectId, g.DisplayName, g.PackageId, g.GroupType, g.Lifecycle, g.Role, g.Dims, g.Unmanaged
FROM eps.TgtMemberSnap m JOIN eps.TgtGroupSnap g ON g.ObjectId = m.GroupObjectId
WHERE m.MemberId = TRY_CONVERT(UNIQUEIDENTIFIER, @i) ORDER BY g.DisplayName
'@)
    $pk = @($groups | ForEach-Object { if ($_.PackageId -is [string]) { "$($_.PackageId)" } } | Where-Object { $_ } | Select-Object -Unique)
    $vis = if ($pk.Count) { @(Get-EpsTgtVisiblePackages -ConnectionString $ConnectionString -Identity $Identity -ObjectId $ObjectId -PackageIds $pk) } else { @() }
    $links = @{}
    if ($groups.Count) {
        foreach ($l in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($groups | ForEach-Object { "$($_.ObjectId)" }) -Compress) } -Query 'SELECT CONVERT(NVARCHAR(36), ObjectId) AS ObjectId, TargetKind, TargetName, TargetId, Role FROM eps.TgtLinkSnap WHERE ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j)) ORDER BY TargetKind, TargetName')) {
            $k = "$($l.ObjectId)".ToLowerInvariant(); if (-not $links[$k]) { $links[$k] = [System.Collections.Generic.List[object]]::new() }
            $links[$k].Add([pscustomobject]@{ kind = "$($l.TargetKind)"; name = $(if ("$($l.TargetName)") { "$($l.TargetName)" } else { "$($l.TargetId)" }); role = "$($l.Role)" })
        }
    }
    $steps = @(foreach ($g in $groups) {
        $p = if ($g.PackageId -is [string]) { "$($g.PackageId)" } else { '' }
        if ($p -and $vis -notcontains $p) { continue }
        $dims = if ("$($g.Dims)") { try { "$($g.Dims)" | ConvertFrom-Json -AsHashtable } catch { @{} } } else { @{} }
        $why = @(foreach ($k in @($dims.Keys | Sort-Object)) { "$k = $($dims[$k])" })
        if ("$($g.Lifecycle)") { $why += "lifecycle $($g.Lifecycle)" }
        [pscustomobject]@{ groupObjectId = "$($g.ObjectId)"; groupName = "$($g.DisplayName)"; groupType = "$($g.GroupType)"; packageId = $p; role = "$($g.Role)"
            why = $(if ($g.Unmanaged -eq $true) { 'a member of a group whose name does not follow the package naming' } elseif ($why.Count) { $why -join ', ' } else { '' })
            reaches = @($links["$($g.ObjectId)".ToLowerInvariant()] | Where-Object { $_ }) }
    })
    # 2.1.116 item 18: a device's Intune record(s), mapped by azureADDeviceId - its primary user, shared, enrolled more than once
    $intune = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = $id } -Query 'SELECT IntuneDeviceId, DeviceName, PrimaryUserUpn, Shared, Duplicate, Latest, Status, LastSyncUtc FROM eps.TgtDeviceMap WHERE EntraObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @i) ORDER BY Latest DESC, LastSyncUtc DESC' } catch { @() }) | ForEach-Object {
        [pscustomobject]@{ intuneId = "$($_.IntuneDeviceId)"; name = "$($_.DeviceName)"; primaryUser = $(if ($_.PrimaryUserUpn -is [string]) { "$($_.PrimaryUserUpn)" } else { '' }); shared = [bool]$_.Shared; duplicate = [bool]$_.Duplicate; latest = [bool]$_.Latest; status = "$($_.Status)"; lastSyncUtc = $_.LastSyncUtc } }
    @{ Object = $obj; Steps = $steps; Intune = @($intune) }
}

function Get-EpsTgtStopRows {
    # WRITE's Get-EpsTgtStops (@{ Frozen; FrozenPackages; Tenant; Groups; Text }) -> one row per open stop, for the page:
    # @{ id; scope; scopeKey; packageId; groupObjectId; groupName; kind; why; atUtc; planned }
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$PackageId)
    $s = Get-EpsTgtStops -ConnectionString $ConnectionString
    $raw = @(@($s.Tenant) + @($s.Groups) + @($s.Packages) | Where-Object { $_ })
    $seen = @{}; $list = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $raw) {
        $id = "$(Get-EpsTgtWebValue $r @('StopId', 'Id'))"; if (-not $id -or $seen[$id]) { continue }; $seen[$id] = $true
        $scope = "$(Get-EpsTgtWebValue $r @('Scope'))"; $key = "$(Get-EpsTgtWebValue $r @('ScopeKey'))"
        if ($scope -match '^(?i)group:(.+)$') { $key = $Matches[1]; $scope = 'Group' } elseif ($scope -match '^(?i)tenant$') { $scope = 'Tenant'; if (-not $key) { $key = 'tenant' } }
        $det = $null; $dj = "$(Get-EpsTgtWebValue $r @('DetailJson'))"; if ($dj) { $det = try { $dj | ConvertFrom-Json } catch { $null } }
        $list.Add([ordered]@{ id = $id; scope = $scope; scopeKey = $key; packageId = $(if ($scope -eq 'Package') { $key } else { '' }); groupObjectId = $(if ($scope -eq 'Group') { $key } else { '' }); groupName = ''
            kind = "$(Get-EpsTgtWebValue $r @('Kind'))"; why = "$(Get-EpsTgtWebValue $r @('Reason'))"; atUtc = (Get-EpsTgtWebValue $r @('RaisedAtUtc', 'FiredAtUtc'))
            planned = $(if ($det -and ($null -ne $det.adds -or $null -ne $det.removes)) { [int]$det.adds + [int]$det.removes } else { $null })
            # 2.1.96 review B1: the engine's note on a stop a 2.1.95 first read raised ("safe to release") - shown with the release
            note = $(if ($det -and "$($det.baselineNote)") { "$($det.baselineNote)" } else { '' })
            runId = "$(Get-EpsTgtWebValue $r @('RunId'))".ToLowerInvariant() })   # 2.1.111 review B: the run that raised it (the run page lists ITS stops)
    }
    $names = Get-EpsTgtWebGroupNames -ConnectionString $ConnectionString -GroupIds @($list | ForEach-Object { $_.groupObjectId })
    foreach ($x in $list) { if ($x.groupObjectId) { $n = $names["$($x.groupObjectId)".ToLowerInvariant()]; if ($n) { $x.groupName = $n.Name; $x.packageId = $n.PackageId } } elseif ($x.scope -eq 'Tenant') { $x.groupName = 'every package (the whole tenant)' } }
    @($list | Where-Object { -not $PackageId -or -not $_.packageId -or $_.packageId -eq $PackageId })
}

function Get-EpsTgtProposals {
    <#
      The changes waiting for a person. There is no dimension / naming proposal store in this version, so the list is the
      switch / rollback / link requests waiting for a second approver (WRITE's eps.TgtSwitch, AwaitingApproval) - the ones
      the "approve" route applies. Rows: @{ id; atUtc; packageId; by; kind = switch; title; summary; status }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$PackageId)
    $rows = @(try { Get-EpsTgtSwitchHistory -ConnectionString $ConnectionString -Top 500 } catch { @() })
    # review M (the write grant): a link prepared under "needs delegation" is listed too (status needsgrant) - once a SuperAdmin
    # recorded its write grant (POST /api/targeting/intune/grant), its REQUESTER runs it from here ("approve" = run it now)
    @(foreach ($r in $rows) {
        if ("$($r.Status)" -notin 'AwaitingApproval', 'NeedsDelegation') { continue }
        $ng = "$($r.Status)" -eq 'NeedsDelegation'
        $pk = "$(Get-EpsTgtWebValue $r @('PackageId'))"; if (-not $pk) { $pk = $(if ("$($r.Kind)" -eq 'CA') { 'CA' } else { 'Intune' }) }
        if ($PackageId -and $pk -ne $PackageId) { continue }
        $what = switch ("$($r.Action)") { 'rollback' { 'Roll back a switch' } 'assign' { 'Link a group' } 'create' { 'Create targeting group(s)' } default { 'Switch to the Assigned twin' } }
        $tn = "$(Get-EpsTgtWebValue $r @('TargetName', 'TargetId'))"
        [pscustomobject]@{ id = "$($r.SwitchId)"; atUtc = (Get-EpsTgtWebValue $r @('CreatedAtUtc', 'RequestedAtUtc')); packageId = $pk; by = "$($r.RequestedBy)"; kind = $(if ("$($r.Action)" -eq 'create') { 'create' } else { 'switch' })
            title = "$($what): $tn$(if ($ng) { ' (waiting for its Intune write grant)' })"; summary = "$($what) in $tn$(if ("$($r.Slot)") { " ($("$($r.Slot)".ToLowerInvariant()) slot)" })$(if ("$($r.Reason)") { " - $($r.Reason)" })$(if ($ng) { '. A SuperAdmin records the write grant of this one change; then the requester runs it.' })"; status = $(if ($ng) { 'needsgrant' } else { 'waiting' }) }
    })
}

function Get-EpsTgtPackageSettings {
    # a package's settings for the page header and its settings dialog, from WRITE's settings:
    # @{ mode = Off | DryRun | Live; killSwitch; stopPercent; stopCount; massWipePercent; greenSyncs; allowedTypes; secondApprover }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PackageId)
    $s = Get-EpsTgtMembershipSettings -ConnectionString $ConnectionString -PackageId $PackageId
    $kill = ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.Membership.Freeze' -Default 'false')" -eq 'true') -or ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name "Targeting.Membership.Freeze.$PackageId" -Default 'false')" -eq 'true')
    $types = @("$(Get-EpsSetting -ConnectionString $ConnectionString -Name "Targeting.AllowedTypes.$PackageId" -Default 'Dynamic,Assigned')" -split '\s*,\s*' | Where-Object { $_ })
    # 2.1.103 GUARDS-NOT-SWITCHES-1: the mode follows the ONE switch (Live = EPS fills groups, DryRun = Entra fills; computed and shown)
    [ordered]@{ mode = $(if ($s.Live) { 'Live' } elseif (-not $s.Enabled) { 'Off' } else { 'DryRun' }); killSwitch = $kill; epsFillsGroups = [bool]$s.FillsGroups
        stopPercent = $s.StopPercent; stopCount = $s.StopAbsolute; massWipePercent = $s.MassWipePercent; greenSyncs = $null; allowedTypes = $types
        secondApprover = [bool](Get-EpsTgtSecondApproverOn -ConnectionString $ConnectionString -PackageId $PackageId)
        # review M item 3: the safety settings that hold for every package, shown (and changed) here, never on the Settings page
        stopFloor = $s.StopFloor; excludeAddPercent = $s.ExcludeAddPercent; excludeAddAbsolute = $s.ExcludeAddAbsolute
        firstFillReview = ($s.FirstFillReview -ne $false)   # 2.1.111 GUARD-FIRSTFILL-SETTING-1 (Targeting.Stop.FirstFill)
        resumeMaxMinutes = $s.ResumeMaxMinutes; partitionAbove = $s.PartitionAbove
        managersCreateGroups = ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name "Targeting.GroupCreate.Managers.$PackageId" -Default 'false')" -eq 'true')   # 2.1.99
        acceptedPrefixes = @($(switch ($PackageId) { 'CA' { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.Prefixes.CA' -Default 'EPS_Entra_CA_,Entra-CA-,Entra-SSPR-')" -split '\s*,\s*' } 'Intune' { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.Prefixes.Intune' -Default 'EPS_Intune_,Intune_,Intune-')" -split '\s*,\s*' } }) | Where-Object { $_ })
        targetPrefix = $(switch ($PackageId) { 'CA' { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.TargetPrefix.CA' -Default 'EPS_Entra_CA_')" } 'Intune' { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.TargetPrefix.Intune' -Default 'EPS_Intune_')" } default { $null } })
        nameTokens = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name "Targeting.Tokens.$PackageId" -Default '')" }   # 2.1.116 item 33
}

function Get-EpsTgtPackageAccess {
    # who is named in a package (WRITE's eps.TgtPackageRole rows) and its second approvers: @{ Managers; Approvers; SecondApprover; Warnings }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PackageId)
    $g = @(Get-EpsTgtPackageGrants -ConnectionString $ConnectionString -PackageIds @($PackageId))
    $mg = @(foreach ($r in $g) { [pscustomobject]@{ principal = "$(Get-EpsTgtWebValue $r @('DisplayName', 'PrincipalName', 'PrincipalId'))"; objectId = "$($r.PrincipalId)"
        kind = "$(Get-EpsTgtWebValue $r @('PrincipalKind', 'PrincipalType'))".ToLowerInvariant(); role = "$($r.Role)"; canApprove = ($r.CanApprove -eq $true) } })
    $on = [bool](Get-EpsTgtSecondApproverOn -ConnectionString $ConnectionString -PackageId $PackageId)
    $eligible = @((Get-EpsTgtApprovers -ConnectionString $ConnectionString -PackageId $PackageId).Approvers)
    $warn = @(if ($on -and $eligible.Count -lt 2) { "the second approver is on, but only $($eligible.Count) person can approve - add another Manager who may approve" })
    @{ Managers = $mg; Approvers = @($mg | Where-Object { $_.canApprove } | ForEach-Object { [pscustomobject]@{ principal = $_.principal; objectId = $_.objectId } }); SecondApprover = $on; Warnings = $warn; Eligible = $eligible }
}

function Get-EpsTgtReportList {
    # the GUI's report list: each report (GUI name) of a package the caller may see, its schedule, its last stored run and
    # how many it flagged then
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Identity, [string]$ObjectId, [string]$AppRole)
    $vis = @(Get-EpsTgtVisiblePackages -ConnectionString $ConnectionString -Identity $Identity -ObjectId $ObjectId)
    $last = @{}; foreach ($r in @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT f.Kind AS Report, f.CreatedAtUtc, f.RowsFlagged AS [Rows] FROM eps.TgtReportFile f WHERE f.FileId = (SELECT MAX(x.FileId) FROM eps.TgtReportFile x WHERE x.Kind = f.Kind)' } catch { @() })) { $last["$($r.Report)"] = $r }
    @(foreach ($n in $script:EpsTgtWebReportIds.Keys) {
        $id = $script:EpsTgtWebReportIds[$n]; $def = $script:EpsTgtReports[$id]
        if (-not $def -or $vis -notcontains $def.Package) { continue }
        $l = $last[$id]
        [pscustomobject]@{ name = $n; title = $def.Title; schedule = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name "Targeting.Report.$n.Schedule" -Default 'Weekly')"
            lastRunUtc = $(if ($l) { $l.CreatedAtUtc }); flagged = $(if ($l) { [int]$l.Rows }) }
    })
}

function Get-EpsTgtReportView {
    # one report by its GUI name: WRITE's Get-EpsTgtReport (the caller's Viewer role in its package) -> @{ Rows; Summary;
    # Title; GeneratedUtc } or @{ Refused; Reason }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Identity, [string]$ObjectId, [string]$AppRole)
    $id = $script:EpsTgtWebReportIds[$Name]; if (-not $id) { return @{ Refused = $true; Reason = 'no such report' } }
    $r = Get-EpsTgtReport -ConnectionString $ConnectionString -Report $id -Identity $Identity -ObjectId $ObjectId -AppRole $AppRole
    if (Get-EpsTgtWebValue $r @('Refused')) { return @{ Refused = $true; Reason = "$(Get-EpsTgtWebValue $r @('Reason'))" } }
    @{ Rows = @($r.Rows); Summary = "$($r.Summary)"; Title = "$($r.Title)"; GeneratedUtc = [datetime]::UtcNow.ToString('o') }
}

# ---- the preview (web; SQL only) -------------------------------------------------------------------------------------------
function Get-EpsTgtPlanPreview {
    <#
      The GUI's preview of a change (GET /api/targeting/plan; WRITE's Get-EpsTgtPlan is the membership engine's own pure plan,
      a different thing). -Action switch | rollback | assign | members | release | proposal, -Query: that change's fields.
      Returns @{ Ok; Reason; Summary; Expected; Checks; People; Objects; NeedsSecondApprover } - Expected is what the change
      must send back, so the engine can refuse a target that changed since.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Action, [string]$PackageId, [hashtable]$Query = @{}, [Parameter(Mandatory)][string]$Identity, [string]$ObjectId, [string]$AppRole)
    $no = { param($t) @{ Ok = $false; Reason = $t; Checks = @(@{ state = 'fail'; name = 'Can it be done'; text = $t }) } }
    $check = { param($state, $name, $text) [ordered]@{ state = $state; name = $name; text = $text } }
    switch ($Action) {
        'switch' {
            $kind = if ("$($Query.kind)" -match '^(?i)intune$') { 'Intune' } else { 'CA' }
            $tid = "$($Query.targetId)"; $gid = "$($Query.groupObjectId)"; $twin = "$($Query.twinObjectId)"
            # TGT-SWITCH-MENU-1 (2.1.99): both directions - groupObjectId = the group in the slot now (Dynamic or Assigned),
            # twinObjectId = its twin of the other type
            if (-not (Test-EpsTgtWebGuid $tid) -or -not (Test-EpsTgtWebGuid $gid) -or -not (Test-EpsTgtWebGuid $twin)) { return (& $no 'the policy or Intune object, the group in the slot now and its twin are needed') }
            $ln = Get-EpsTgtWebLink -ConnectionString $ConnectionString -Kind $kind -TargetId $tid -GroupObjectId $gid
            if (-not $ln) { return (& $no 'the group is not linked there in the last sync - read the targeting groups again') }
            if ($ln.Error) { return (& $no $ln.Error) }
            $tt = if ($kind -eq 'Intune') { Get-EpsTgtWebIntuneType $ln.TargetType } else { $null }
            if ($kind -eq 'Intune' -and -not $tt) { return (& $no "this kind of Intune object cannot be switched by Entra Policy Suite ($($ln.TargetType))") }
            $pv = Get-EpsTgtSwitchPreview -ConnectionString $ConnectionString -Kind $kind -TargetId $tid -TargetType $tt -Slot $ln.Slot -FromGroupId $gid -ToGroupId $twin -FromSnapshot
            $nm = Get-EpsTgtWebGroupNames -ConnectionString $ConnectionString -GroupIds @($gid, $twin)
            $what = if ("$($pv.TargetName)") { "$($pv.TargetName)" } else { $ln.TargetName }
            $people = @(@($pv.Parity.Missing | Where-Object { $_ } | ForEach-Object { [ordered]@{ name = $(if ("$($_.Name)") { "$($_.Name)" } else { "$($_.Id)" }); type = "$($_.Type)"; change = $(if ($ln.Slot -eq 'exclude') { 'no longer excluded' } else { 'loses it' }); what = $what } }) +
                        @($pv.Parity.Extra | Where-Object { $_ } | ForEach-Object { [ordered]@{ name = $(if ("$($_.Name)") { "$($_.Name)" } else { "$($_.Id)" }); type = "$($_.Type)"; change = $(if ($ln.Slot -eq 'exclude') { 'now excluded' } else { 'gains it' }); what = $what } }))
            $checks = @(foreach ($x in @($pv.Reasons)) { & $check 'fail' 'Switch rules' "$x" }); if (-not $checks.Count) { $checks = @(& $check 'ok' 'Switch rules' 'the group in the slot now and its twin are in sync') }
            # a switch replaces a group by its TWIN of the other type (Dynamic <-> Assigned), never by just any group
            $np = Test-EpsTgtWebTwinPair -Names $nm -GroupObjectId $gid -TwinObjectId $twin
            if ($np) { $checks = @(& $check 'fail' 'Twins' $np) + @($checks) }
            $checks = @($checks) + @(& $check 'ok' 'Checked live again' $script:EpsTgtWebLiveNote)
            return @{ Ok = ([bool]$pv.Ok -and -not $np); Reason = (@(@($np) + @($pv.Reasons) | Where-Object { $_ }) -join '; '); Expected = $pv.Expected; Checks = $checks; People = $people
                Summary = "In the $($ln.Slot) slot of $what, $($nm[$gid.ToLowerInvariant()].Name) is replaced by $($nm[$twin.ToLowerInvariant()].Name): $(@($pv.Parity.Missing).Count) lose it, $(@($pv.Parity.Extra).Count) gain it."
                Objects = @([ordered]@{ name = $what; before = "$($nm[$gid.ToLowerInvariant()].Name) ($($ln.Slot))"; after = "$($nm[$twin.ToLowerInvariant()].Name) ($($ln.Slot))"; note = 'nothing else in it changes' })
                NeedsSecondApprover = [bool](Get-EpsTgtSecondApproverOn -ConnectionString $ConnectionString -PackageId $kind) }
        }
        'rollback' {
            $cid = "$($Query.changeId)"; if ($cid -notmatch '^\d{1,18}$') { return (& $no 'the switch to roll back is needed (from its history)') }
            $d = New-EpsTgtRollbackDraft -ConnectionString $ConnectionString -SwitchId $cid
            if (-not $d.Ok) { return (& $no "$($d.Reason)") }
            # 2.1.111 review A M5: an Intune assign's roll back = its backup put back exactly
            if ("$($d.Kind)" -eq 'IntuneAssign') {
                $nmR = Get-EpsTgtWebGroupNames -ConnectionString $ConnectionString -GroupIds @($d.Restore | ForEach-Object { (ConvertTo-EpsTgtAssignmentTuple $_).GroupId })
                $objsR = @($d.Restore | ForEach-Object { $tp = ConvertTo-EpsTgtAssignmentTuple $_; [ordered]@{ name = $(if ($nmR[$tp.GroupId]) { $nmR[$tp.GroupId].Name } elseif ($tp.GroupId) { $tp.GroupId } else { $tp.Role }); before = 'as now'; after = "$($tp.Role)$(if ($tp.Intent) { ", intent $($tp.Intent)" })$(if ($tp.FilterId) { ", filter $($tp.FilterId) ($($tp.FilterType))" })"; note = 'from the backup taken before the change' } })
                return @{ Ok = $true; Reason = ''; Expected = $d.Expected; Objects = $objsR
                    Checks = @((& $check 'ok' 'Roll back rules' "the backup of change $cid is there"), (& $check 'info' 'Exactly as it was' 'every assignment of the object is put back as the backup holds it (the groups, include / exclude, intent and filter); anything added since is removed'), (& $check 'ok' 'Checked live again' 'the engine reads the assignments live and refuses when they are not the ones shown here'))
                    Summary = "The assignments of $($d.Preview.TargetName) are put back as they were before change $cid ($(@($d.Restore).Count) assignment(s))."; NeedsSecondApprover = $false }
            }
            $pv = $d.Preview
            # review M (item 28): only the stage-move checks hold a rollback back (the policy known, the slot still holding what the
            # switch wrote); the parity is shown for information - a red switch is always rollable
            $checks = @(foreach ($x in @($pv.Reasons)) { & $check 'fail' 'Roll back rules' "$x" }); if (-not $checks.Count) { $checks = @(& $check 'ok' 'Roll back rules' 'the slot still holds what the switch wrote') }
            $checks = @($checks) + @(foreach ($x in @($pv.ParityNotes)) { & $check 'info' 'Parity (for information - it never holds a rollback)' "$x" })
            $checks = @($checks) + @(& $check 'ok' 'Checked live again' $script:EpsTgtWebLiveNote)
            $people = @(@($pv.Affected.Missing | ForEach-Object { [ordered]@{ name = "$_"; type = ''; change = 'loses it'; what = "$($pv.TargetName)" } }) + @($pv.Affected.Extra | ForEach-Object { [ordered]@{ name = "$_"; type = ''; change = 'gains it'; what = "$($pv.TargetName)" } }))
            return @{ Ok = [bool]$pv.Ok; Reason = (@($pv.Reasons) -join '; '); Expected = $d.Expected; Checks = $checks; People = $people
                Summary = "The group that was there before the switch is put back in the $($d.Slot) slot of $($pv.TargetName)."
                NeedsSecondApprover = [bool](Get-EpsTgtSecondApproverOn -ConnectionString $ConnectionString -PackageId "$($d.Kind)") }
        }
        'assign' {
            $ids = @("$($Query.objectIds)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $gid = "$($Query.groupObjectId)"; $slot = "$($Query.slot)"
            if (-not $ids.Count -or $ids.Count -gt 50 -or @($ids | Where-Object { -not (Test-EpsTgtWebGuid $_) }).Count) { return (& $no '1 to 50 Intune objects are needed') }
            if (-not (Test-EpsTgtWebGuid $gid) -or $slot -notin 'Include', 'Exclude') { return (& $no 'the target group and include or exclude are needed') }
            $checks = [System.Collections.Generic.List[object]]::new()
            if ("$($Query.newFilter)".Trim()) { $checks.Add((& $check 'fail' 'Assignment filter' 'making a new assignment filter is not available in this version yet - pick an existing filter')) }
            $snap = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($ids) -Compress) } -Query 'SELECT ObjectId, Name, ObjectType, Assignments FROM eps.TgtIntuneSnap WHERE ObjectId IN (SELECT value FROM OPENJSON(@j))')) { $snap["$($r.ObjectId)".ToLowerInvariant()] = $r }
            $nm = Get-EpsTgtWebGroupNames -ConnectionString $ConnectionString -GroupIds @($gid); $gname = if ($nm[$gid.ToLowerInvariant()]) { $nm[$gid.ToLowerInvariant()].Name } else { $gid }
            $exp = [ordered]@{}; $objs = [System.Collections.Generic.List[object]]::new()
            foreach ($i in $ids) {
                $s = $snap[$i.ToLowerInvariant()]
                if (-not $s) { $checks.Add((& $check 'fail' 'Intune object' "$i is not in the last sync - read the targeting groups again")); continue }
                if (-not (Get-EpsTgtWebIntuneType "$($s.ObjectType)")) { $checks.Add((& $check 'fail' 'Intune object' "$($s.Name): this kind of Intune object cannot be linked by Entra Policy Suite")); continue }
                $exp[$i] = Get-EpsTgtWebIntuneExpected -ConnectionString $ConnectionString -ObjectId $i
                $objs.Add([ordered]@{ name = "$($s.Name)"; before = "$([int]$s.Assignments) assignment(s)"; after = "+ $gname ($($slot.ToLowerInvariant()))$(if ("$($Query.intent)") { " [$($Query.intent)]" })"; note = 'merged with the assignments it has; filter and intent of the others kept' })
            }
            if (-not @($checks | Where-Object { $_.state -eq 'fail' }).Count) { $checks.Add((& $check 'ok' 'Intune objects' "$($objs.Count) object(s) can be linked")) }
            $people = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = [guid]$gid } -Query 'SELECT TOP (500) DisplayName, MemberType FROM eps.TgtMemberSnap WHERE GroupObjectId = @g ORDER BY DisplayName' | ForEach-Object { [ordered]@{ name = "$($_.DisplayName)"; type = "$($_.MemberType)"; change = $(if ($slot -eq 'Exclude') { 'now excluded' } else { 'gains it' }); what = "$($objs.Count) Intune object(s)" } })
            $fail = @($checks | Where-Object { $_.state -eq 'fail' })
            return @{ Ok = -not $fail.Count; Reason = (@($fail | ForEach-Object { $_.text }) -join '; '); Expected = (ConvertTo-Json -InputObject $exp -Compress); Checks = @($checks); People = $people; Objects = @($objs)
                Summary = "$gname is linked to $($objs.Count) Intune object(s) as an $($slot.ToLowerInvariant()). Intune is written only under a write right granted for this change."
                NeedsSecondApprover = [bool](Get-EpsTgtSecondApproverOn -ConnectionString $ConnectionString -PackageId 'Intune') }
        }
        'members' {
            $gid = "$($Query.groupObjectId)"; if (-not (Test-EpsTgtWebGuid $gid)) { return (& $no 'the group is needed') }
            $g = Get-EpsTgtGroup -ConnectionString $ConnectionString -ObjectId $gid
            if (-not $g) { return (& $no 'the group is not in the last sync - read the targeting groups again') }
            $add = @("$($Query.add)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }); $rem = @("$($Query.remove)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $checks = [System.Collections.Generic.List[object]]::new()
            if ("$($g.groupType)" -ne 'Assigned') { $checks.Add((& $check 'fail' 'Group type' 'only an Assigned group''s members are changed by hand - a Dynamic group follows its rule')) }
            if (-not ($add.Count + $rem.Count)) { $checks.Add((& $check 'fail' 'Members' 'name at least one person or device to add or remove')) }
            if (($add.Count + $rem.Count) -gt 500) { $checks.Add((& $check 'fail' 'Members' 'at most 500 changes at once')) }
            # 2.1.116 item 32: the optional end date of the members added
            $untilTxt = ''
            if ("$($Query.until)".Trim()) {
                $uu = ConvertTo-EpsTgtPickUntil -Value "$($Query.until)"
                if (-not $add.Count) { $checks.Add((& $check 'fail' 'End date' 'an end date is for the members you add')) }
                elseif (-not $uu.Ok) { $checks.Add((& $check 'fail' 'End date' $uu.Reason)) }
                else { $untilTxt = "; the added members stay until $($uu.Utc.ToString('yyyy-MM-dd HH:mm')) UTC, then the membership run takes them out (while EPS fills groups is on)" }
            }
            if (-not @($checks | Where-Object { $_.state -eq 'fail' }).Count) { $checks.Add((& $check 'ok' 'Members' "$($add.Count) to add, $($rem.Count) to remove")) }
            $last = try { Get-EpsTgtPlanView -ConnectionString $ConnectionString -GroupObjectId $gid } catch { $null }
            $fail = @($checks | Where-Object { $_.state -eq 'fail' })
            return @{ Ok = -not $fail.Count; Reason = (@($fail | ForEach-Object { $_.text }) -join '; '); Expected = 'members'; Checks = @($checks)
                People = @(@($add | ForEach-Object { [ordered]@{ name = $_; type = ''; change = 'added'; what = "$($g.name)" } }) + @($rem | ForEach-Object { [ordered]@{ name = $_; type = ''; change = 'removed'; what = "$($g.name)" } }))
                Summary = "$($add.Count) added to and $($rem.Count) removed from $($g.name)$untilTxt$(if ($last -and $last.atUtc) { "; the engine's last plan for it is from $($last.atUtc)" })." }
        }
        'release' {
            $sid = "$($Query.stopId)"; if ($sid -notmatch '^\d{1,18}$') { return (& $no 'the stop is needed') }
            $st = @(Get-EpsTgtStopRows -ConnectionString $ConnectionString | Where-Object { "$($_.id)" -eq $sid })[0]
            if (-not $st) { return (& $no 'no such stop, or it was released already') }
            $checks = @(if ($AppRole -ne 'SuperAdmin') { & $check 'fail' 'Who releases' 'only a SuperAdmin releases a safety stop' } else { & $check 'ok' 'Who releases' 'a SuperAdmin, with a reason' })
            return @{ Ok = $AppRole -eq 'SuperAdmin'; Reason = $(if ($AppRole -ne 'SuperAdmin') { 'only a SuperAdmin releases a safety stop' }); Expected = "stop:$sid"; Checks = $checks; People = @()
                Objects = @([ordered]@{ name = $(if ($st.groupName) { $st.groupName } else { $st.scopeKey }); before = "held: $($st.why)"; after = 'membership writes may run again at the next run, within the stops'; note = "$(if ($null -ne $st.planned) { "$($st.planned) change(s) held" })" })
                Summary = "The $($st.kind) stop is released: $($st.why)" }
        }
        'releasemany' {
            # 2.1.111 GUARD-RELEASE-MANY-1: ONE preview of every selected stop with its held changes; Expected = "stops:<ids>" in the
            # order asked (the page sends parts of 50, each part's ids in this order)
            $ids = @("$($Query.stopIds)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^\d{1,18}$' } | Select-Object -Unique -First 1000)
            if (-not $ids.Count) { return (& $no 'the stops are needed') }
            $all = @(Get-EpsTgtStopRows -ConnectionString $ConnectionString)
            $rows = @(foreach ($i in $ids) { $x = @($all | Where-Object { "$($_.id)" -eq $i })[0]; if ($x) { $x } })
            $gone = $ids.Count - $rows.Count
            $checks = [System.Collections.Generic.List[object]]::new()
            $checks.Add($(if ($AppRole -ne 'SuperAdmin') { & $check 'fail' 'Who lets them through' 'only a SuperAdmin lets a safety stop through' } else { & $check 'ok' 'Who lets them through' 'a SuperAdmin' }))
            if (-not $rows.Count) { $checks.Add((& $check 'fail' 'Stops' 'none of them is open any more')) }
            elseif ($gone) { $checks.Add((& $check 'info' 'Stops' "$gone of them are not open any more - left out")) }
            $held = 0; foreach ($x in $rows) { if ($null -ne $x.planned) { $held += [int]$x.planned } }
            $okP = $AppRole -eq 'SuperAdmin' -and $rows.Count -gt 0
            return @{ Ok = $okP; Reason = $(if (-not $okP) { @($checks | Where-Object { $_.state -eq 'fail' } | ForEach-Object { $_.text }) -join '; ' }); Expected = "stops:$(@($rows | ForEach-Object { "$($_.id)" }) -join ',')"; StopIds = @($rows | ForEach-Object { "$($_.id)" })
                Checks = @($checks); People = @()
                Objects = @(foreach ($x in $rows) { [ordered]@{ name = $(if ($x.groupName) { $x.groupName } else { $x.scopeKey }); before = "stopped: $($x.why)"; after = 'written at the next run, within the stops'; note = "$(if ($null -ne $x.planned) { "$($x.planned) change(s) waiting" })" } })
                Summary = "$($rows.Count) safety stop(s) let through once: $held waiting change(s) are written at the next run, within the stops." }
        }
        'proposal' {
            $pid0 = "$($Query.proposalId)"
            $w = @(Get-EpsTgtProposals -ConnectionString $ConnectionString | Where-Object { "$($_.id)" -eq $pid0 })[0]
            if (-not $w) { return (& $no 'dimension and naming proposals are not available in this version yet') }
            $mine = "$($w.by)" -ieq $Identity
            if ("$($w.status)" -eq 'needsgrant') {
                return @{ Ok = $mine; Reason = $(if (-not $mine) { 'only the requester runs a prepared link, after its write grant is recorded' }); Expected = "switch:$pid0"; People = @()
                    Checks = @($(if (-not $mine) { & $check 'fail' 'Who runs it' 'only the requester runs a prepared link' } else { & $check 'ok' 'Who runs it' 'you asked for it; it runs only under the write grant recorded for this change' }))
                    Objects = @([ordered]@{ name = $w.title; before = 'prepared, waiting for its Intune write grant'; after = 'applied by the engine after its checks, if the grant is there'; note = $w.summary }); Summary = $w.summary }
            }
            return @{ Ok = -not $mine; Reason = $(if ($mine) { 'another person approves your own request' }); Expected = "switch:$pid0"; People = @()
                Checks = @($(if ($mine) { & $check 'fail' 'Second approver' 'another person approves your own request' } else { & $check 'ok' 'Second approver' "requested by $($w.by)" }))
                Objects = @([ordered]@{ name = $w.title; before = 'waiting for a second approver'; after = 'applied by the engine after its checks'; note = $w.summary }); Summary = $w.summary }
        }
        'create' {
            # 2.1.99 TGT-GROUP-CREATE-1: create a definition's Dynamic group, its Assigned group or both ("Create Assigned twin")
            $did = "$($Query.definitionId)"; $types = @("$($Query.types)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -in 'Dynamic', 'Assigned' } | Select-Object -Unique)
            if (-not $did -or -not $types.Count) { return (& $no 'the definition and the group type(s) - Dynamic and / or Assigned - are needed') }
            $c = Get-EpsTgtContent -ConnectionString $ConnectionString
            $d = $c.Definitions[$did]; if (-not $d) { return (& $no 'no such definition (or it was removed)') }
            $pl = Get-EpsTgtCreatePlan -ConnectionString $ConnectionString -Definition $d -Content $c -GroupTypes $types
            $checks = [System.Collections.Generic.List[object]]::new()
            foreach ($x in @($pl.Reasons)) { $checks.Add((& $check 'fail' 'Can it be created' "$x")) }
            if (-not $checks.Count) { $checks.Add((& $check 'ok' 'Can it be created' "$(@($pl.Items).Count) group(s): the names are free and within Entra's limits")) }
            if (@($pl.AddTypes).Count) { $checks.Add((& $check 'warn' 'The definition' "the definition gets the group type $(@($pl.AddTypes) -join ' and ') (a customer edit, kept by every update)")) }
            $who = Test-EpsTgtGroupCreateAllowed -RoleCheck (Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Identity -ObjectId $ObjectId -Action 'group.create' -PackageIds @("$($d.package)") -AppRole $AppRole) -AppRole $AppRole `
                -ManagersMayCreate ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name "Targeting.GroupCreate.Managers.$($d.package)" -Default 'false')" -eq 'true') -Exclude ("$($d.role)" -eq 'Exclude') -BreakGlass ("$(Get-EpsTgtPropValue $d.dims 'Persona')" -eq 'BreakGlassAccounts')
            $checks.Add((& $check $(if ($who.Allowed) { 'ok' } else { 'fail' }) 'Who creates it' "$($who.Reason)"))
            $two = [bool](Get-EpsTgtSecondApproverOn -ConnectionString $ConnectionString -PackageId "$($d.package)")
            if ($two) { $checks.Add((& $check 'info' 'Second approver' "the $($d.package) package needs a second approver: the create waits until another package Manager or a SuperAdmin approves it (never you), then it is created")) }
            $off = Get-EpsTgtFeatureOff -ConnectionString $ConnectionString -Key 'TargetingSwitch.Enabled' -What 'Creating targeting groups'
            if ($off) { $checks.Add((& $check 'fail' 'Switched on' "$off")) }
            $e = Get-EpsTgtExpectedPreview -ConnectionString $ConnectionString -Definition $pl.Definition -Content $c
            $checks.Add((& $check 'info' 'Expected members' $(if ($e.Computed) { "$($e.Count) by Entra Policy Suite's own evaluation$(if (@($e.Sample).Count -lt $e.Count) { " - the first $(@($e.Sample).Count) by name below" })" } elseif ($e.Note) { "$($e.Note)" } else { "$($e.Reason)" })))
            $checks.Add((& $check 'ok' 'Checked live again' 'before anything is created the engine looks each name up in the tenant (a group made by hand meanwhile is adopted, never made twice)'))
            $fail = @($checks | Where-Object { $_.state -eq 'fail' })
            $mode = if (@($types) -contains 'Assigned') { "$(if ("$($d.assignmentMode)" -in 'AutoReport', 'AutoEnforce', 'AutoAllowManual', 'Manual') { $d.assignmentMode } else { 'AutoReport' })" }
            return @{ Ok = -not $fail.Count; Reason = (@($fail | ForEach-Object { $_.text }) -join '; '); Expected = $pl.Expected; Checks = @($checks)
                People = @(@($e.Sample) | ForEach-Object { [ordered]@{ name = "$($_.name)"; type = "$($_.type)"; change = 'expected member'; what = "$did" } })
                Objects = @(foreach ($it in @($pl.Items)) { [ordered]@{ name = "$($it.Name)"; before = 'not in the tenant'; after = $(if ($it.Type -eq 'Dynamic') { "Dynamic group, rule: $($it.Rule)" } else { "Assigned group, filled by Entra Policy Suite ($mode) once the package is Live" }); note = "description EPS:$did" } })
                Summary = "Creates $(@($pl.Items | ForEach-Object { "$($_.Name) ($($_.Type))" }) -join ' and ') from the definition $did$(if ($e.Computed) { "; $($e.Count) expected member(s)" })."
                NeedsSecondApprover = $two }
        }
        'definition' {
            # 2.1.99 TGT-DEFINITIONS-EDIT-1: the save of a definition (new / edit / duplicate) - its checks, names, rule and expected members
            $pv = Get-EpsTgtDefinitionSavePlan -ConnectionString $ConnectionString -PackageId $PackageId -DefinitionJson "$($Query.definition)" -Mode "$($Query.mode)" -From "$($Query.from)"
            $checks = @(foreach ($x in @($pv.Reasons)) { & $check 'fail' 'The definition' "$x" })
            if (-not $checks.Count) { $checks = @(& $check 'ok' 'The definition' 'its names, rule and conditions are valid') }
            # 2.1.99 (engine review 1): an Assigned group of this definition in an Auto mode on a LIVE package is filled by the
            # membership engine from the SAVED definition - the preview says the next run adds / removes its members (never
            # "nothing changes"); a definition that expects nobody by attributes leaves such a group unchanged (unavailable)
            $autoG = @(if ("$($Query.mode)" -eq 'edit' -and $pv.Id) { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = "$($pv.Id)" } -Query @'
SELECT s.DisplayName, s.MemberCount, m.AssignmentMode FROM eps.TgtGroupSnap s JOIN eps.TgtGroupInstance m ON m.ObjectId = s.ObjectId
WHERE s.DefinitionId = @d AND s.GroupType = N'Assigned' AND s.Unmanaged = 0 AND m.AssignmentMode IN (N'AutoReport', N'AutoEnforce', N'AutoAllowManual')
'@ })
            $pkLive = if ($autoG.Count) { $ms = Get-EpsTgtMembershipSettings -ConnectionString $ConnectionString -PackageId "$($pv.Definition.package)"; [bool]($ms.Enabled -and $ms.Live) } else { $false }
            if ($pkLive) {
                $gl = @($autoG | ForEach-Object { "$($_.DisplayName) ($($_.AssignmentMode), $(if ($_.MemberCount -is [int]) { "$($_.MemberCount) member(s) now" } else { 'members not counted' }))" }) -join '; '
                $exTxt = if ($null -ne $pv.Preview.expected) { "$($pv.Preview.expected) expected member(s) by the saved definition" } else { 'the expected members are not counted here' }
                $checks = @($checks) + @(& $check 'warn' 'Groups' "the $($pv.Definition.package) package is Live: the next membership run ADDS and REMOVES members of $($autoG.Count) Assigned group(s) to match the saved definition - $gl; $exTxt. A definition that expects nobody by attributes changes none of them (set such a group to Manual)")
            } else {
                $checks = @($checks) + @(& $check 'info' 'Groups' 'saving changes no group in the tenant; a Dynamic group''s rule changes only by a person, after the impact preview')
            }
            return @{ Ok = [bool]$pv.Ok; Reason = (@($pv.Reasons) -join '; '); Expected = "$($pv.Version)"; Checks = $checks
                People = @(@($pv.Preview.sample) | ForEach-Object { [ordered]@{ name = "$($_.name)"; type = "$($_.type)"; change = 'expected member'; what = "$($pv.Id)" } })
                Objects = @(foreach ($k in @($pv.Preview.names.Keys)) { [ordered]@{ name = "$k group"; before = $(if ($pv.Before) { "$($pv.BeforeNames[$k])" } else { 'new' }); after = "$($pv.Preview.names[$k])"; note = $(if ($k -eq 'Dynamic') { "rule: $($pv.Preview.rule)" } else { '' }) } })
                Summary = "$(switch ("$($Query.mode)") { 'edit' { 'Saves your change of' } 'duplicate' { 'Saves a copy as' } default { 'Saves the new definition' } }) $($pv.Id)$(if ($null -ne $pv.Preview.expected) { " - $($pv.Preview.expected) expected member(s)" } elseif ($pv.Preview.expectedNote) { " - $($pv.Preview.expectedNote)" })." }
        }
        'package' {
            # 2.1.99 TGT-CUSTOM-PACKAGE-1: a custom package (Pro, SuperAdmin) - previewed like a dimension change
            $sp = try { "$($Query.spec)" | ConvertFrom-Json -Depth 20 } catch { $null }
            if (-not $sp) { return (& $no 'the package (its fields) is needed') }
            $c = Get-EpsTgtContent -ConnectionString $ConnectionString
            $edit = "$($Query.mode)" -eq 'edit'
            $b = New-EpsTgtCustomPackageObject -Spec $sp -Content $c -Existing:$edit
            $checks = [System.Collections.Generic.List[object]]::new()
            foreach ($x in @($b.Reasons)) { $checks.Add((& $check 'fail' 'The package' "$x")) }
            if ($AppRole -ne 'SuperAdmin') { $checks.Add((& $check 'fail' 'Who' 'a SuperAdmin makes, changes and removes a custom package')) }
            $groups = if ($edit) { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = "$($sp.id)" } -Query 'SELECT COUNT(*) FROM eps.TgtGroupSnap WHERE PackageId = @p') } else { 0 }
            if ($edit -and $groups -and $c.Packages["$($sp.id)"]) {
                $old = $c.Packages["$($sp.id)"].Raw
                if ("$($old.template)" -cne "$($b.Package.template)" -or "$($old.separator)" -cne "$($b.Package.separator)" -or "$($old.customSpec.prefix)" -cne "$($b.Package.customSpec.prefix)" -or (@($old.customSpec.dimensions | ForEach-Object { "$($_.from)/$($_.id)/$($_.position)" }) -join ',') -cne (@($b.Package.customSpec.dimensions | ForEach-Object { "$($_.from)/$($_.id)/$($_.position)" }) -join ',')) {
                    $checks.Add((& $check 'fail' 'Its groups' "the package has $groups group(s): its prefix, separator, template and dimensions make their names and cannot change - make a new package instead"))
                }
            }
            if (-not @($checks | Where-Object { $_.state -eq 'fail' }).Count) { $checks.Add((& $check 'ok' 'The package' "a group name looks like $($b.SampleName)")) }
            $fail = @($checks | Where-Object { $_.state -eq 'fail' })
            return @{ Ok = -not $fail.Count; Reason = (@($fail | ForEach-Object { $_.text }) -join '; '); Expected = "$(if ($edit) { "$($c.Packages["$($sp.id)"].Raw.customSpec.prefix)" })"; Checks = @($checks); People = @()
                Objects = @([ordered]@{ name = "$($sp.name)"; before = $(if ($edit) { 'as saved' } else { 'new' }); after = "template $($b.Package.template), prefix $($sp.prefix), $(@($b.Package.customSpec.dimensions).Count) shared dimension(s)"; note = "e.g. $($b.SampleName)" })
                Summary = "$(if ($edit) { 'Saves the custom package' } else { 'Makes the custom package' }) $($sp.id). Nothing in the tenant changes; its groups are created from its definitions." }
        }
        # 2.1.103 GROUPS-MENU-1 / TARGETING-PREFIX-MIGRATE / MOVE-OFF-DYNAMIC-1: delete, pause, rename and the move's steps
        { $_ -in 'delete', 'pause', 'rename', 'movetwins', 'migrate', 'moveback' } { return (Get-EpsTgtGroupOpsPreview -ConnectionString $ConnectionString -Action $Action -Query $Query -AppRole $AppRole) }
        # 2.1.111 INTUNE-STAGES-1: an Intune object moved to a stage, or a group unassigned from it
        { $_ -in 'intunestage', 'intuneunassign' } { return (Get-EpsTgtIntuneStagePreview -ConnectionString $ConnectionString -Action $Action -Query $Query -AppRole $AppRole) }
        # 2.1.110 TGT-UNUSED-DELETE-1 (not linked: delete, restore) and TGT-USED-IS-MANAGED-1 (rename to the standard name)
        { $_ -in 'unlinkeddelete', 'restore', 'standardname' } { return (Get-EpsTgtGroupOps110Preview -ConnectionString $ConnectionString -Action $Action -Query $Query -AppRole $AppRole) }
        default { return (& $no "unknown preview '$Action'") }
    }
}

# ---- 2.1.99: definitions, group creation, custom packages ----------------------------------------------------------------
function Get-EpsTgtCreatePlan {
    <# SQL READS (web preview AND engine). What creating -GroupTypes of -Definition would make: per type its name, rule and mail
       nickname, and why not (a name a group already has, a group of the definition of that type already there, a type the
       package does not allow, no rule for a Dynamic group). A type the definition does not have yet is added to it (AddTypes -
       an Assigned twin of a Dynamic group), only when EPS and Entra read the same (Test-EpsTgtDefinitionInput).
       -> @{ Ok; Reasons; Items = @(@{ Type; Name; Rule; MailNickname }); Expected (Get-EpsTgtCreateHash); AddTypes; Definition } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Definition, [Parameter(Mandatory)]$Content, [Parameter(Mandatory)][string[]]$GroupTypes)
    $why = [System.Collections.Generic.List[string]]::new()
    $pkId = "$($Definition.package)"
    $allowed = @("$(Get-EpsSetting -ConnectionString $ConnectionString -Name "Targeting.AllowedTypes.$pkId" -Default 'Dynamic,Assigned')" -split '\s*,\s*' | Where-Object { $_ })
    $have = @($Definition.groupTypes | Where-Object { $_ } | ForEach-Object { "$_" })
    $add = @($GroupTypes | Where-Object { $have -notcontains $_ })
    $def = if ($add.Count) { ConvertTo-EpsTgtDefinitionObject -InputObject ([pscustomobject]@{ groupTypes = @($have + $add) }) -PackageId $pkId -Base $Definition } else { $Definition }
    foreach ($t in $GroupTypes) { if ($allowed -notcontains $t) { $why.Add("the $pkId package does not allow $t groups (Package settings)") } }
    $chk = Test-EpsTgtDefinitionInput -Definition $def -Content $Content -Mode 'edit' -Before $Definition
    foreach ($r in @($chk.Reasons)) { $why.Add("$r") }
    $snap = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = "$($Definition.id)" } -Query 'SELECT DisplayName, GroupType FROM eps.TgtGroupSnap WHERE DefinitionId = @d')
    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($t in $GroupTypes) {
        $n = $chk.Names[$t]; if (-not ($n -is [string])) { continue }
        if (@($snap | Where-Object { "$($_.GroupType)" -eq $t }).Count) { $why.Add("the definition has a $t group already ($(@($snap | Where-Object { "$($_.GroupType)" -eq $t } | ForEach-Object { $_.DisplayName }) -join ', '))") }
        if ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $n } -Query 'SELECT COUNT(*) FROM eps.TgtGroupSnap WHERE DisplayName = @n')) { $why.Add("a group named $n exists - it is adopted by its name at the next sync, nothing to create") }
        $rule = if ($t -eq 'Dynamic') { $chk.Rule } else { $null }
        if ($t -eq 'Dynamic' -and -not $rule) { $why.Add('a Dynamic group needs a rule and this definition gives none') }
        $items.Add(@{ Type = $t; Name = $n; Rule = $rule; MailNickname = (Test-EpsTgtNameLimits -Name $n).MailNickname })
    }
    @{ Ok = -not $why.Count; Reasons = @($why | Select-Object -Unique); Items = @($items); Expected = (Get-EpsTgtCreateHash -Items @($items)); AddTypes = @($add); Definition = $def }
}

function Get-EpsTgtDefinitionSavePlan {
    <# SQL READS (web preview AND engine). A definition as the editor sends it (-DefinitionJson), for -Mode new | edit |
       duplicate (-From: the definition it copies) -> @{ Ok; Reasons; Id; Definition; Before; BeforeNames; Version; Groups;
       NameChanged; Preview (Get-EpsTgtDefinitionPreview) }. The checks of the save: the id free (new / duplicate - also not a
       removed one's), the definition there (edit), its groups keep their names. #>
    # -NoPreview: the checks only (the click's check, and the engine's save - the engine counts without the web's bound itself);
    # -Fresh: the content read again (the engine)
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$PackageId, [Parameter(Mandatory)][string]$DefinitionJson, [string]$Mode, [string]$From, [switch]$NoPreview, [switch]$Fresh)
    $no = { param($w) @{ Ok = $false; Reasons = @($w); Id = ''; Preview = @{ names = [ordered]@{} } } }
    if ($Mode -notin 'new', 'edit', 'duplicate') { return (& $no 'mode: new, edit or duplicate') }
    $in = try { $DefinitionJson | ConvertFrom-Json -Depth 20 } catch { $null }
    if (-not $in) { return (& $no 'the definition (its fields) is needed') }
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache:$Fresh
    $pkId = if ($PackageId) { $PackageId } else { "$($in.package)" }
    if (-not $c.Packages[$pkId]) { return (& $no "the package '$pkId' does not exist") }
    $id = "$($in.id)".Trim()
    $row = if ($id) { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = $id } -Query 'SELECT DefinitionId, PackageId, Enabled, Version FROM eps.TgtDefinition WHERE DefinitionId = @d')[0] }
    $before = $null; $base = $null; $drop = $false
    switch ($Mode) {
        'edit' { $before = $c.Definitions[$id]; if (-not $before) { return (& $no "no definition $id to change (or it was removed)") }; if ("$($before.package)" -ne $pkId) { return (& $no "$id is a definition of the $($before.package) package") }; $base = $before }
        'duplicate' { $base = $c.Definitions["$From"]; if (-not $base) { return (& $no "no definition $From to copy") }; $drop = $true }
    }
    if ($Mode -ne 'edit' -and ($row -or $c.Definitions[$id])) { return (& $no "the id $id is taken$(if ($row -and -not [bool]$row.Enabled) { ' by a removed definition' }) - choose another") }
    $def = ConvertTo-EpsTgtDefinitionObject -InputObject $in -PackageId $pkId -Base $base -DropDesigned:$drop -Content $c
    $groups = @(if ($Mode -eq 'edit') { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = $id } -Query 'SELECT DisplayName, GroupType FROM eps.TgtGroupSnap WHERE DefinitionId = @d' | ForEach-Object { @{ Name = "$($_.DisplayName)"; GroupType = "$($_.GroupType)" } } })
    $t = Test-EpsTgtDefinitionInput -Definition $def -Content $c -Mode $Mode -Before $before -GroupNames $groups
    # an edit that changes the name of a definition with no group drops its designed v1 names (they described the old one)
    if ($t.NameChanged -and -not $groups.Count) { $def = ConvertTo-EpsTgtDefinitionObject -InputObject $in -PackageId $pkId -Base $base -DropDesigned -Content $c }
    $pv = if ($NoPreview) { $null } else { Get-EpsTgtDefinitionPreview -ConnectionString $ConnectionString -Definition $def -Content $c -Mode $Mode -Before $before -GroupNames $groups }
    @{ Ok = [bool]$t.Ok; Reasons = @($t.Reasons); Id = $id; Definition = $def; Before = $before; BeforeNames = $(if ($before) { Get-EpsTgtDefinitionNames -Definition $before -Content $c } else { @{} })
       Version = $(if ($row) { [int]$row.Version } else { 0 }); Groups = $groups; NameChanged = [bool]$t.NameChanged; Content = $c
       Preview = $(if ($pv) { $pv } else { [ordered]@{ names = $t.Names; rule = $t.Rule } }) }
}

function Save-EpsTgtDefinitionRow {
    <# ENGINE. One definition into eps.TgtDefinition as a CUSTOMER EDIT (CustomerEdited = 1: the content sync never overwrites it,
       item 7; a new one is Shipped = 0), its Version + 1 - refused when -ExpectVersion is not the version stored (item 15: a
       stale save). Journaled (eps.ConfigChange, Entity TgtDefinition). -> 1 saved | 0 stale #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Definition, [Nullable[int]]$ExpectVersion, [Parameter(Mandatory)][string]$Actor, [string]$Reason, $Before, [string]$Action = 'Update')
    $j = { param($o) ConvertTo-Json -InputObject $o -Depth 30 -Compress }
    $d = $Definition
    $p = @{ id = "$($d.id)"; pk = "$($d.package)"; pu = "$($d.purpose)"; t = "$(if ($d.target) { $d.target } else { 'User' })"; r = "$(if ($d.role) { $d.role } else { 'Include' })"; l = "$(if ($d.lifecycle) { $d.lifecycle } else { 'Prod' })"
          dm = (& $j $(if ($d.dims) { $d.dims } else { [pscustomobject]@{} })); pr = $(if ($d.policyRef) { "$($d.policyRef)" } else { [DBNull]::Value }); gt = (& $j @($d.groupTypes)); am = $(if ($d.assignmentMode) { "$($d.assignmentMode)" } else { [DBNull]::Value })
          b = $(if ($d.basis) { "$($d.basis)" } else { [DBNull]::Value }); cj = (& $j $d); a = $Actor; v = $(if ($null -ne $ExpectVersion) { [int]$ExpectVersion } else { [DBNull]::Value }) } +
         (New-EpsJournalParameters -Actor $Actor -Entity 'TgtDefinition' -Key "$($d.id)" -Action $Action -Before $(if ($Before) { & $j $Before }) -After ([ordered]@{ definition = $d; reason = $Reason } | ConvertTo-Json -Depth 30 -Compress))
    [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DECLARE @n INT = 0;
IF EXISTS (SELECT 1 FROM eps.TgtDefinition WITH (UPDLOCK, HOLDLOCK) WHERE DefinitionId = @id)
BEGIN
    UPDATE eps.TgtDefinition SET ContentJson = @cj, Purpose = @pu, Target = @t, Role = @r, Lifecycle = @l, Dims = @dm, PolicyRef = @pr, GroupTypes = @gt, AssignmentMode = @am, Basis = @b,
        Enabled = 1, CustomerEdited = 1, Version = Version + 1, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = @a
    WHERE DefinitionId = @id AND PackageId = @pk AND (@v IS NULL OR Version = @v);
    SET @n = @@ROWCOUNT;
END
ELSE
BEGIN
    INSERT INTO eps.TgtDefinition (DefinitionId, PackageId, Purpose, Target, Role, Lifecycle, Dims, PolicyRef, GroupTypes, AssignmentMode, Basis, ContentJson, Shipped, CustomerEdited, UpdatedBy)
    VALUES (@id, @pk, @pu, @t, @r, @l, @dm, @pr, @gt, @am, @b, @cj, 0, 1, @a);
    SET @n = 1;
END
IF @n = 1 BEGIN $(Get-EpsJournalSql) END
COMMIT;
SELECT @n;
"@)
}

function Save-EpsTgtDefinition {
    <#
      ENGINE (POST /api/targeting/definitions, the operator's signed request): a new definition, a change of one (shipped or
      not - a shipped one becomes a customer edit the updates never overwrite) or a copy. The package Manager (an exclude
      definition: a SuperAdmin), the checks of the preview again, the version the operator loaded (a stale save is refused),
      then the expected members counted by the engine without the web's bound. Nothing in the tenant changes.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PackageId, [Parameter(Mandatory)][string]$DefinitionJson, [Parameter(Mandatory)][string]$Mode, [string]$From, [string]$Version,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a definition is saved only in the engine, from a signed request' } }
    $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'definition.edit' -PackageIds @($PackageId) -AppRole $AppRole
    if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    $pl = Get-EpsTgtDefinitionSavePlan -ConnectionString $ConnectionString -PackageId $PackageId -DefinitionJson $DefinitionJson -Mode $Mode -From $From -NoPreview -Fresh
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    # 2.1.99 (engine review 3): the STORED definition counts too - a non-SuperAdmin never turns an exclude definition into an
    # include one, and never saves a break-glass definition (stored or new persona), as the group create guards it
    if ($AppRole -ne 'SuperAdmin') {
        if ("$($pl.Definition.role)" -eq 'Exclude' -or ($pl.Before -and "$($pl.Before.role)" -eq 'Exclude')) { return @{ Result = 'refused'; Reason = 'an exclude definition is saved only by a SuperAdmin' } }
        if ("$(Get-EpsTgtPropValue $pl.Definition.dims 'Persona')" -eq 'BreakGlassAccounts' -or ($pl.Before -and "$(Get-EpsTgtPropValue $pl.Before.dims 'Persona')" -eq 'BreakGlassAccounts')) { return @{ Result = 'refused'; Reason = 'a break-glass definition is saved only by a SuperAdmin' } }
    }
    $exp = $null; if ($Mode -eq 'edit') { $x = 0; if (-not [int]::TryParse("$Version", [ref]$x)) { return @{ Result = 'refused'; Reason = 'the version you loaded is needed (open the definition again)' } }; $exp = $x }
    $n = Save-EpsTgtDefinitionRow -ConnectionString $ConnectionString -Definition $pl.Definition -ExpectVersion $exp -Actor $Actor -Reason $Reason -Before $pl.Before -Action $(if ($Mode -eq 'edit') { 'Update' } else { 'Create' })
    if ($n -ne 1) { return @{ Result = 'changed'; Reason = 'someone saved this definition after you opened it' } }
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache
    $e = try { Get-EpsTgtExpectedPreview -ConnectionString $ConnectionString -Definition $pl.Definition -Content $c -Unbounded } catch { @{ Computed = $false; Reason = "$((("$($_.Exception.Message)") -split "`n")[0])" } }
    $names = @(foreach ($k in @($pl.Preview.names.Keys)) { "$k $($pl.Preview.names[$k])" })
    @{ Result = 'ok'; Text = "Saved $($pl.Id) ($($names -join '; '))$(if ($e.Computed) { "; $($e.Count) expected member(s) by Entra Policy Suite's evaluation" } elseif ($e.Reason) { "; expected members not counted: $($e.Reason)" }). Nothing in the tenant changed$(if (@($pl.Groups).Count) { " - its groups' rules change only through their preview" })."
       Before = $(if ($pl.Before) { @{ id = $pl.Id } }); After = @{ id = $pl.Id; mode = $Mode; expected = $(if ($e.Computed) { $e.Count }) } }
}

function Remove-EpsTgtDefinition {
    # ENGINE (POST /api/targeting/definitions/{id}/remove): a definition with no group is switched off (Enabled = 0, a customer
    # edit - an update never brings it back); one that has groups is refused (move or release them first). Journaled.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$DefinitionId, [string]$Version, [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a definition is removed only in the engine, from a signed request' } }
    $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = $DefinitionId } -Query 'SELECT DefinitionId, PackageId, Role, Version, Enabled FROM eps.TgtDefinition WHERE DefinitionId = @d')[0]
    if (-not $row -or -not [bool]$row.Enabled) { return @{ Result = 'refused'; Reason = 'no such definition (or it was removed already)' } }
    $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'definition.edit' -PackageIds @("$($row.PackageId)") -AppRole $AppRole
    if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    if ("$($row.Role)" -eq 'Exclude' -and $AppRole -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'an exclude definition is removed only by a SuperAdmin' } }
    $g = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = $DefinitionId } -Query 'SELECT DisplayName FROM eps.TgtGroupSnap WHERE DefinitionId = @d')
    if ($g.Count) { return @{ Result = 'refused'; Reason = "it has groups ($(@($g | ForEach-Object { $_.DisplayName }) -join ', ')) - remove or move them first" } }
    $v = 0; if ("$Version" -and -not [int]::TryParse("$Version", [ref]$v)) { return @{ Result = 'refused'; Reason = 'version: a number' } }
    $p = @{ d = $DefinitionId; a = $Actor; v = $(if ("$Version") { $v } else { [DBNull]::Value }) } + (New-EpsJournalParameters -Actor $Actor -Entity 'TgtDefinition' -Key $DefinitionId -Action 'Delete' -Before (@{ enabled = $true; version = [int]$row.Version } | ConvertTo-Json -Compress) -After ([ordered]@{ enabled = $false; reason = $Reason } | ConvertTo-Json -Compress))
    $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.TgtDefinition SET Enabled = 0, CustomerEdited = 1, Version = Version + 1, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = @a WHERE DefinitionId = @d AND Enabled = 1 AND (@v IS NULL OR Version = @v);
DECLARE @n INT = @@ROWCOUNT;
IF @n = 1 BEGIN $(Get-EpsJournalSql) END
COMMIT;
SELECT @n;
"@)
    if ($n -ne 1) { return @{ Result = 'changed'; Reason = 'someone changed this definition after you opened it' } }
    @{ Result = 'ok'; Text = "The definition $DefinitionId is removed (switched off; an update never brings it back). Nothing in the tenant changed."; Before = @{ enabled = $true }; After = @{ enabled = $false } }
}

function Invoke-EpsTgtGroupCreate {
    <#
      ENGINE (POST /api/targeting/groups/create, the operator's signed request; Principle 0): creates a definition's Dynamic group
      (EPS's generated rule), its Assigned group, or both - the package naming, the description "EPS:<definition id>" (TARGETING-
      DISCOVERY Q8). The writer pattern of EPS-GroupWrite.ps1 / EPS-TgtSwitch.ps1: the plan made again (the preview's Expected
      must still hold), who may (Test-EpsTgtGroupCreateAllowed), each name looked up LIVE first (never made twice), the POST with a
      look-up-by-name on a 503 / 504 (Invoke-EpsGraph -Lookup), read back (name, type, rule), the snapshot row written at once
      (eps.TgtGroupSnap) and an Assigned group's mode (eps.TgtGroupInstance: the definition's, else AutoReport) - the membership
      engine fills it once the package is Live -, journaled. Behind TargetingSwitch.Enabled (off by default). Group.ReadWrite.All
      (already the engine's, the CA groups) - no new right.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$DefinitionId, [Parameter(Mandatory)][string[]]$GroupTypes, [Parameter(Mandatory)][string]$Expected,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" },
          # 2.1.99: -ApprovedBy = the second approver who approved this create (Invoke-EpsTgtProposal): it then runs instead of waiting
          [string]$ApprovedBy,
          # 2.1.110 TGT-TWINS-ALL-1 (owner 2026-12-09: "just create them + cverify" / "they are side by side and impacts none"): the
          # engine's OWN creation of a missing twin (Invoke-EpsTgtAutoTwins, only while EPS fills groups is on) - one group type
          # whose other type exists; not behind TargetingSwitch.Enabled and no second-approver wait (nothing is linked to a policy)
          [switch]$EngineTwin,
          # 2.1.116 GROUP-CREATE-BATCH-1 (Invoke-EpsTgtGroupCreateBatch): -CheckOnly = only the checks (the signed request, who may,
          # the plan and -Expected, the second approver's wait) -> @{ Result = 'ready'; Ready } or the answer; the batch makes the
          # groups. -Content: the content the batch read once (else read here)
          [switch]$CheckOnly, $Content)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a group is created only in the engine, from a signed request' } }
    if ($EngineTwin -and @($GroupTypes).Count -ne 1) { return @{ Result = 'refused'; Reason = 'the engine creates one twin at a time' } }
    $off = if ($EngineTwin) { $null } else { Get-EpsTgtFeatureOff -ConnectionString $ConnectionString -Key 'TargetingSwitch.Enabled' -What 'Creating targeting groups' }; if ($off) { return @{ Result = 'refused'; Reason = $off } }
    $c = if ($Content) { $Content } else { Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache }
    $d = $c.Definitions[$DefinitionId]; if (-not $d) { return @{ Result = 'refused'; Reason = 'no such definition (or it was removed)' } }
    $pkId = "$($d.package)"
    $who = Test-EpsTgtGroupCreateAllowed -RoleCheck (Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'group.create' -PackageIds @($pkId) -AppRole $AppRole) -AppRole $AppRole `
        -ManagersMayCreate ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name "Targeting.GroupCreate.Managers.$pkId" -Default 'false')" -eq 'true') -Exclude ("$($d.role)" -eq 'Exclude') -BreakGlass ("$(Get-EpsTgtPropValue $d.dims 'Persona')" -eq 'BreakGlassAccounts')
    if (-not $who.Allowed) { return @{ Result = 'refused'; Reason = $who.Reason } }
    $pl = Get-EpsTgtCreatePlan -ConnectionString $ConnectionString -Definition $d -Content $c -GroupTypes $GroupTypes
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    if ("$Expected" -ne "$($pl.Expected)") { return @{ Result = 'changed'; Reason = 'the definition gives other names or another rule than your preview' } }
    # 2.1.99 (coordinator, the owner's second-approver model): a package with a second approver keeps the create WAITING in the
    # existing approval flow (eps.TgtSwitch, Kind GroupCreate, AwaitingApproval - Targeting Groups > waiting changes); another
    # package Manager / SuperAdmin approves it (POST /api/targeting/proposals/<id>/approve -> Invoke-EpsTgtProposal, never the
    # requester), and only then the engine creates - with the same checks again
    if (-not $ApprovedBy -and -not $EngineTwin -and (Get-EpsTgtSecondApproverOn -ConnectionString $ConnectionString -PackageId $pkId)) {
        $sw = New-EpsTgtGroupCreateWait -ConnectionString $ConnectionString -PackageId $pkId -DefinitionId $DefinitionId -GroupTypes $GroupTypes -Expected $Expected -Names @($pl.Items | ForEach-Object { "$($_.Name)" }) -Actor $Actor -ActorObjectId $ActorObjectId -Reason $Reason
        return @{ Result = 'awaitingapproval'; Text = "Waiting for a second approver of the $pkId package: another package Manager or a SuperAdmin approves it (change $sw), then Entra Policy Suite creates $(@($pl.Items | ForEach-Object { $_.Name }) -join ' and ')."; Reason = 'a second approver'; After = @{ switchId = "$sw" } }
    }
    if ($CheckOnly) { return @{ Result = 'ready'; Ready = @{ D = $d; C = $c; PkId = $pkId; Pl = $pl } } }
    # 2.1.116 item 20: the tenant's dynamic group quota is checked before a Dynamic group is made (fail closed when it cannot be read)
    $quota = Test-EpsTgtDynamicQuota -Needed @($pl.Items | Where-Object { "$($_.Type)" -eq 'Dynamic' }).Count
    if ($quota) { return @{ Result = 'refused'; Reason = $quota } }
    # LIVE: a group with the name made by hand meanwhile is never made twice (it is adopted at the next sync)
    foreach ($it in @($pl.Items)) {
        $live = try { Get-EpsGroupByName -DisplayName "$($it.Name)" } catch { return @{ Result = 'failed'; Reason = "the tenant could not be read for $($it.Name): $((("$($_.Exception.Message)") -split '->')[-1].Trim())" } }
        if ($live) { return @{ Result = 'changed'; Reason = "a group named $($it.Name) is in the tenant now - it is adopted at the next sync, nothing was created" } }
    }
    $rd = @{ D = $d; C = $c; PkId = $pkId; Pl = $pl }
    $ty = Set-EpsTgtGroupCreateTypes -ConnectionString $ConnectionString -Ready $rd -DefinitionId $DefinitionId -Actor $Actor -Reason $Reason; if ($ty) { return $ty }
    $mode = Get-EpsTgtGroupCreateMode -Definition $d
    $done = [System.Collections.Generic.List[string]]::new(); $bad = [System.Collections.Generic.List[string]]::new(); $after = [ordered]@{}
    foreach ($it in @($pl.Items)) {
        $body = New-EpsTgtGroupCreateBody -Item $it -Definition $d -DefinitionId $DefinitionId
        try {
            & $Log 'Info' "create $($it.Type) group $($it.Name) for $DefinitionId (requested by $Actor)"
            $made = New-EpsTargetingGroupObject -Body $body   # THE PIN: the Graph write lives in EPS-GroupWrite.ps1
            # 2.1.99 (engine review 2): read back BY THE ID of the created group (or of the group the 503 / 504 look-up found) -
            # a display-name search right after the create is eventually consistent and may find nothing
            $g = Get-EpsGroupReadBackById -Id "$($made.id)"
            Save-EpsTgtCreatedGroup -ConnectionString $ConnectionString -Ready $rd -Item $it -Group $g -DefinitionId $DefinitionId -Mode $mode -Actor $Actor -Reason $Reason
            $done.Add("$($it.Name) ($($it.Type)$(if ($it.Type -eq 'Assigned') { ", $mode" }))"); $after["$($it.Type)"] = "$($g.id)"; Add-EpsRunItem -Kind 'groupCreated' -Name "$($it.Name)"
        } catch {
            $e = (("$($_.Exception.Message)") -split '->')[-1].Trim()
            if ($e -match '(?i)403|Authorization_RequestDenied|privilege') { $e += ' (the engine needs Group.ReadWrite.All - run the install again to grant it)' }
            $bad.Add("$($it.Name): $e"); & $Log 'Warning' "create $($it.Name): $e"; Add-EpsRunItem -Kind 'groupFailed' -Name "$($it.Name)"
        }
    }
    Format-EpsTgtGroupCreateResult -Items @($pl.Items) -Done @($done) -Bad @($bad) -After $after
}

# ---- 2.1.116 GROUP-CREATE-BATCH-1: the parts of a create that the one-by-one create (Invoke-EpsTgtGroupCreate) and the batched
# one (Invoke-EpsTgtGroupCreateBatch) share - the same checks, bodies, read-back checks, snapshot row and journal either way ------
function Set-EpsTgtGroupCreateTypes {
    # an Assigned twin of a Dynamic-only definition: the definition gets the type first (a customer edit, journaled); -Ready.C is
    # the content read again then. -> $null, or the answer when the definition changed meanwhile (nothing created)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][hashtable]$Ready, [Parameter(Mandatory)][string]$DefinitionId, [string]$Actor, [string]$Reason)
    if (-not @($Ready.Pl.AddTypes).Count) { return $null }
    $v = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ d = $DefinitionId } -Query 'SELECT Version FROM eps.TgtDefinition WHERE DefinitionId = @d')
    if ((Save-EpsTgtDefinitionRow -ConnectionString $ConnectionString -Definition $Ready.Pl.Definition -ExpectVersion $v -Actor $Actor -Reason "group type $(@($Ready.Pl.AddTypes) -join ', ') added to create its group: $Reason" -Before $Ready.D) -ne 1) { return @{ Result = 'changed'; Reason = 'the definition changed while the group was created - nothing was created' } }
    $Ready.C = Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache
    $null
}

function Get-EpsTgtGroupCreateMode {
    # PURE. An Assigned group's mode: the definition's, else AutoReport
    param($Definition)
    if ("$($Definition.assignmentMode)" -in 'AutoReport', 'AutoEnforce', 'AutoAllowManual', 'Manual') { "$($Definition.assignmentMode)" } else { 'AutoReport' }
}

function New-EpsTgtGroupCreateBody {
    # PURE. The Graph body of one group of a definition: the package name, the description "EPS:<definition id> - <purpose>"
    # (TARGETING-DISCOVERY Q8), a Dynamic group with EPS's generated rule, processing On
    param([Parameter(Mandatory)]$Item, [Parameter(Mandatory)]$Definition, [Parameter(Mandatory)][string]$DefinitionId)
    $desc = "EPS:$DefinitionId $(if ("$($Definition.purpose)") { "- $($Definition.purpose)" })".Trim(); if ($desc.Length -gt 1024) { $desc = $desc.Substring(0, 1024) }
    $body = [ordered]@{ displayName = "$($Item.Name)"; mailNickname = "$($Item.MailNickname)"; mailEnabled = $false; securityEnabled = $true; description = $desc; groupTypes = @() }
    if ($Item.Type -eq 'Dynamic') { $body.groupTypes = @('DynamicMembership'); $body.membershipRule = "$($Item.Rule)"; $body.membershipRuleProcessingState = 'On' }
    $body
}

function Save-EpsTgtCreatedGroup {
    # a created group read back (name, type, rule, the EPS: tag - throws "read back: ..." when one is not as made), then its
    # snapshot row (eps.TgtGroupSnap) and an Assigned group's mode (eps.TgtGroupInstance) at once, journaled - one transaction
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][hashtable]$Ready, [Parameter(Mandatory)]$Item, [Parameter(Mandatory)]$Group, [Parameter(Mandatory)][string]$DefinitionId,
          [string]$Mode, [string]$Actor, [string]$Reason)
    $it = $Item; $g = $Group; $c = $Ready.C; $mode = $Mode
    if ("$($g.displayName)" -cne "$($it.Name)") { throw "read back: the group is named $($g.displayName)" }
    $isDyn = @($g.groupTypes) -contains 'DynamicMembership'
    if ($isDyn -ne ($it.Type -eq 'Dynamic')) { throw "read back: the group is $(if ($isDyn) { 'Dynamic' } else { 'Assigned' })" }
    if ($it.Type -eq 'Dynamic' -and (ConvertTo-EpsTgtCanonical (ConvertFrom-EpsTgtRule -Rule "$($g.membershipRule)")) -ne (ConvertTo-EpsTgtCanonical (ConvertFrom-EpsTgtRule -Rule "$($it.Rule)"))) { throw "read back: its rule is $($g.membershipRule)" }
    if ("$($g.description)" -notmatch "\bEPS:$([regex]::Escape($DefinitionId))\b") { throw 'read back: the description has no EPS: tag' }
    $row = ConvertTo-EpsTgtGroupSnapRow -Group $g -Content $c -MemberCount 0
    $jp = @{ j = (ConvertTo-Json -InputObject @($row) -Depth 5 -Compress); gid = "$($g.id)"; d = $DefinitionId; n = "$($it.Name)"; t = "$($it.Type)"; m = $(if ($it.Type -eq 'Assigned') { $mode } else { [DBNull]::Value }); a = $Actor } +
          (New-EpsJournalParameters -Actor $Actor -Entity 'TgtGroup' -Key "$($g.id)" -Action 'Create' -Before $null -After ([ordered]@{ name = "$($it.Name)"; type = "$($it.Type)"; definition = $DefinitionId; rule = "$($it.Rule)"; mode = $(if ($it.Type -eq 'Assigned') { $mode }); reason = $Reason } | ConvertTo-Json -Compress))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $jp -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
INSERT INTO eps.TgtGroupSnap (ObjectId, DisplayName, Description, DefinitionId, PackageId, GroupType, Lifecycle, Role, Target, PolicyRef, Dims, MembershipRule, ProcessingState, RoleAssignable, MemberCount, Unmanaged, ParseReason, EpsTag, Prefix)
SELECT TRY_CONVERT(UNIQUEIDENTIFIER, x.id), LEFT(x.n, 256), NULLIF(x.ds, ''), x.d, x.p, x.gt, NULLIF(x.lc, ''), NULLIF(x.r, ''), NULLIF(x.t, ''), x.pr, x.dm, NULLIF(x.mr, ''), NULLIF(x.ps, ''), x.ra, x.mc, x.u, LEFT(x.why, 400), x.tag, NULLIF(x.px, '')
FROM OPENJSON(@j) WITH (id NVARCHAR(40) '`$.id', n NVARCHAR(400) '`$.n', ds NVARCHAR(1024) '`$.ds', d NVARCHAR(200) '`$.d', p NVARCHAR(40) '`$.p', gt NVARCHAR(10) '`$.gt', lc NVARCHAR(20) '`$.lc', r NVARCHAR(10) '`$.r', t NVARCHAR(10) '`$.t',
    pr NVARCHAR(20) '`$.pr', dm NVARCHAR(MAX) '`$.dm', mr NVARCHAR(MAX) '`$.mr', ps NVARCHAR(20) '`$.ps', ra BIT '`$.ra', mc INT '`$.mc', u BIT '`$.u', why NVARCHAR(1000) '`$.why', tag NVARCHAR(200) '`$.tag', px NVARCHAR(40) '`$.px') AS x
WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.id) IS NOT NULL AND NOT EXISTS (SELECT 1 FROM eps.TgtGroupSnap s WHERE s.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, x.id));
MERGE eps.TgtGroupInstance AS d USING (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, @gid) AS ObjectId) AS s ON d.ObjectId = s.ObjectId
WHEN MATCHED THEN UPDATE SET DefinitionId = @d, CurrentName = @n, AssignmentMode = COALESCE(@m, d.AssignmentMode), AdoptedAtUtc = SYSUTCDATETIME(), AdoptedBy = @a
WHEN NOT MATCHED THEN INSERT (ObjectId, DefinitionId, GroupType, CurrentName, AssignmentMode, AdoptedAtUtc, AdoptedBy) VALUES (s.ObjectId, @d, @t, @n, @m, SYSUTCDATETIME(), @a);
$(Get-EpsJournalSql)
COMMIT;
"@)
}

function Format-EpsTgtGroupCreateResult {
    # PURE. The answer of one definition's create: ok / partial / failed with the groups created and read back, and the ones not
    param([object[]]$Items = @(), [string[]]$Done = @(), [string[]]$Bad = @(), $After = [ordered]@{})
    $txt = "$(if ($Done.Count) { "Created and read back: $($Done -join '; ')." } else { '' })$(if ($Bad.Count) { " Not created: $($Bad -join '; ')." })$(if (@($Items | Where-Object { $_.Type -eq 'Assigned' }).Count -and $Done.Count) { ' Entra Policy Suite fills the Assigned group from its own evaluation once the package is Live (Package settings).' })".Trim()
    if (-not $Done.Count) { return @{ Result = 'failed'; Text = $txt; Reason = ($Bad -join '; ') } }
    if ($Bad.Count) { return @{ Result = 'partial'; Text = $txt; Reason = ($Bad -join '; '); After = $After } }
    @{ Result = 'ok'; Text = $txt; After = $After }
}

# ---- 2.1.116 item 20 (TARGETING-ADJUSTMENTS v5: "dynamic-group tenant quota checked before building twins"): Entra allows at most
# 15,000 dynamic membership groups in one tenant. Before EPS makes a Dynamic group (one create, or a batch), the tenant's count is
# read and the create is refused when it would pass the limit - or when the count cannot be read (fail closed, item 8).
$script:EpsTgtDynamicGroupMax = 15000
function Get-EpsTgtDynamicQuotaVerdict {
    # PURE. -Count: the tenant's dynamic groups ($null = not read, -ReadError says why); -Needed: the Dynamic groups to make.
    # -> $null (room) or the reason nothing Dynamic is made
    param($Count, [int]$Needed, [int]$Limit = $script:EpsTgtDynamicGroupMax, [string]$ReadError)
    if ($Needed -le 0) { return $null }
    if ($null -eq $Count -or "$Count" -notmatch '^\d+$') { return "the number of dynamic groups in the tenant could not be read$(if ($ReadError) { " ($ReadError)" }) - no Dynamic group is made until it can be (Entra allows $Limit per tenant)" }
    if ([int]$Count + $Needed -gt $Limit) { return "the tenant has $Count dynamic groups and Entra allows $Limit - $Needed more would pass the limit, so no Dynamic group was made (an Assigned group is not counted)" }
    $null
}
function Test-EpsTgtDynamicQuota {
    # ENGINE. -Needed Dynamic groups against the tenant's count (Graph $count, eventual consistency) -> $null or the reason
    param([int]$Needed)
    if ($Needed -le 0) { return $null }
    $n = $null; $err = ''
    try { $n = "$(Invoke-EpsGraph -Path "v1.0/groups/`$count?`$filter=$([uri]::EscapeDataString("groupTypes/any(c:c eq 'DynamicMembership')"))" -Eventual)".Trim() }
    catch { $err = (("$($_.Exception.Message)") -split '->')[-1].Trim(); $n = $null }
    Get-EpsTgtDynamicQuotaVerdict -Count $n -Needed $Needed -ReadError $err
}

function Invoke-EpsTgtGroupCreateBatch {
    <#
      ENGINE (2.1.116 GROUP-CREATE-BATCH-1): MANY definitions' groups created at once - the engine's own twins (Invoke-EpsTgtAutoTwins)
      and the twin build step (Invoke-EpsTgtMoveTwins). The SAME checks per definition as Invoke-EpsTgtGroupCreate (its -CheckOnly:
      the signed request, who may, the plan and the preview's Expected, the second approver's wait), the SAME bodies, read-back
      checks, snapshot rows and journal (Save-EpsTgtCreatedGroup) - only the Graph calls are batched (New-EpsGroupObjectBatch in
      EPS-GroupWrite.ps1, THE PIN): the names looked up live (a group already there is never made twice), the creates 20 per $batch
      with retry / Retry-After per group, the read back by id of every group made. A group that fails is said; the others go on.
      -Requests: @{ Key; DefinitionId; GroupTypes; Expected; Reason }. -> @{ <Key> = the create's answer (as Invoke-EpsTgtGroupCreate) }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Requests = @(), [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, $Confirmation,
          [switch]$EngineTwin, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" })
    $res = [ordered]@{}
    $c0 = Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache
    $ready = [System.Collections.Generic.List[object]]::new()
    foreach ($rq in @($Requests)) {
        $ck = Invoke-EpsTgtGroupCreate -ConnectionString $ConnectionString -DefinitionId "$($rq.DefinitionId)" -GroupTypes @($rq.GroupTypes) -Expected "$($rq.Expected)" -Actor $Actor -ActorObjectId $ActorObjectId -AppRole $AppRole -Reason "$($rq.Reason)" -Confirmation $Confirmation -EngineTwin:$EngineTwin -Content $c0 -CheckOnly -Log $Log
        if ("$($ck.Result)" -ne 'ready') { $res["$($rq.Key)"] = $ck; continue }
        $ready.Add(@{ Rq = $rq; Rd = $ck.Ready })
    }
    if (-not $ready.Count) { return $res }
    # 2.1.116 item 20: the tenant's dynamic group quota, ONCE for every Dynamic group of the batch - over it (or not readable) the
    # definitions that would make a Dynamic group are refused and said; the Assigned-only ones go on
    $dynOf = { param($r) @($r.Rd.Pl.Items | Where-Object { "$($_.Type)" -eq 'Dynamic' }).Count }
    $dynN = 0; foreach ($r in $ready) { $dynN += (& $dynOf $r) }
    $quota = Test-EpsTgtDynamicQuota -Needed $dynN
    if ($quota) {
        $keepR = [System.Collections.Generic.List[object]]::new()
        foreach ($r in $ready) { if ((& $dynOf $r) -gt 0) { $res["$($r.Rq.Key)"] = @{ Result = 'refused'; Reason = $quota } } else { $keepR.Add($r) } }
        & $Log 'Warning' "create: $quota"
        $ready = $keepR
        if (-not $ready.Count) { return $res }
    }
    # LIVE, batched: a group with the name made by hand meanwhile is never made twice (it is adopted at the next sync)
    $names = @(foreach ($r in $ready) { foreach ($it in @($r.Rd.Pl.Items)) { "$($it.Name)" } })
    $found = Find-EpsGroupsByName -Names $names
    $at = 0; $go = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $ready) {
        $why = $null
        foreach ($it in @($r.Rd.Pl.Items)) {
            $f = $found[$at]; $at++
            if ($why) { continue }
            if ($f.Error) { $why = @{ Result = 'failed'; Reason = "the tenant could not be read for $($it.Name): $($f.Error)" } }
            elseif (@($f.Hits).Count) { $why = @{ Result = 'changed'; Reason = "a group named $($it.Name) is in the tenant now - it is adopted at the next sync, nothing was created" } }
        }
        if ($why) { $res["$($r.Rq.Key)"] = $why; continue }
        $ty = Set-EpsTgtGroupCreateTypes -ConnectionString $ConnectionString -Ready $r.Rd -DefinitionId "$($r.Rq.DefinitionId)" -Actor $Actor -Reason "$($r.Rq.Reason)"
        if ($ty) { $res["$($r.Rq.Key)"] = $ty; continue }
        $go.Add($r)
    }
    $bodies = [System.Collections.Generic.List[object]]::new(); $owner = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $go) { foreach ($it in @($r.Rd.Pl.Items)) { $bodies.Add((New-EpsTgtGroupCreateBody -Item $it -Definition $r.Rd.D -DefinitionId "$($r.Rq.DefinitionId)")); $owner.Add(@{ R = $r; It = $it }) } }
    if ($bodies.Count) { & $Log 'Info' "create $($bodies.Count) group(s) for $($go.Count) definition(s) in Graph `$batch calls of $($script:EpsGroupBatchSize) (requested by $Actor)" }
    $made = if ($bodies.Count) { New-EpsGroupObjectBatch -Bodies $bodies.ToArray() } else { @() }   # THE PIN: the Graph writes live in EPS-GroupWrite.ps1
    $per = @{}
    for ($i = 0; $i -lt $owner.Count; $i++) {
        $r = $owner[$i].R; $it = $owner[$i].It; $m = $made[$i]; $key = "$($r.Rq.Key)"
        if (-not $per.ContainsKey($key)) { $per[$key] = @{ R = $r; Done = [System.Collections.Generic.List[string]]::new(); Bad = [System.Collections.Generic.List[string]]::new(); After = [ordered]@{} } }
        $p = $per[$key]; $mode = Get-EpsTgtGroupCreateMode -Definition $r.Rd.D
        try {
            if ($m.Error) { throw "$($m.Error)" }
            if ($m.Existing -or -not $m.Group) { throw 'read back: the group was not read back' }
            Save-EpsTgtCreatedGroup -ConnectionString $ConnectionString -Ready $r.Rd -Item $it -Group $m.Group -DefinitionId "$($r.Rq.DefinitionId)" -Mode $mode -Actor $Actor -Reason "$($r.Rq.Reason)"
            $p.Done.Add("$($it.Name) ($($it.Type)$(if ($it.Type -eq 'Assigned') { ", $mode" }))"); $p.After["$($it.Type)"] = "$($m.Group.id)"; Add-EpsRunItem -Kind 'groupCreated' -Name "$($it.Name)"
            & $Log 'Info' "created $($it.Type) group $($it.Name) for $($r.Rq.DefinitionId) (read back)"
        } catch {
            $e = (("$($_.Exception.Message)") -split '->')[-1].Trim()
            if ($e -match '(?i)403|Authorization_RequestDenied|privilege') { $e += ' (the engine needs Group.ReadWrite.All - run the install again to grant it)' }
            $p.Bad.Add("$($it.Name): $e"); & $Log 'Warning' "create $($it.Name): $e"; Add-EpsRunItem -Kind 'groupFailed' -Name "$($it.Name)"
        }
    }
    foreach ($key in $per.Keys) { $p = $per[$key]; $res[$key] = Format-EpsTgtGroupCreateResult -Items @($p.R.Rd.Pl.Items) -Done @($p.Done) -Bad @($p.Bad) -After $p.After }
    $res
}

function New-EpsTgtGroupCreateWait {
    # ENGINE (2.1.99): a group create that waits for the package's second approver - ONE eps.TgtSwitch row (Kind GroupCreate,
    # TargetKind Group, AwaitingApproval) in the existing approval list; what to create, the preview's hash and the requester
    # (with the object id the approval re-checks by) are kept in RequestJson. -> the change id
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PackageId, [Parameter(Mandatory)][string]$DefinitionId, [Parameter(Mandatory)][string[]]$GroupTypes,
          [Parameter(Mandatory)][string]$Expected, [string[]]$Names = @(), [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$Reason)
    $req = [ordered]@{ kind = 'groupcreate'; package = $PackageId; definitionId = $DefinitionId; types = @($GroupTypes); expected = $Expected; names = @($Names); requesterId = $ActorObjectId }
    $tn = (@($Names) -join ' + '); if ($tn.Length -gt 400) { $tn = $tn.Substring(0, 397) + '...' }
    "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ pk = $PackageId; t = $(if ($DefinitionId.Length -gt 100) { $DefinitionId.Substring(0, 100) } else { $DefinitionId }); tn = $tn; h = $Expected; rj = ($req | ConvertTo-Json -Compress); by = $Actor; r = $(if ($Reason) { $Reason.Substring(0, [math]::Min(1000, $Reason.Length)) } else { [DBNull]::Value }) } -Query @'
INSERT INTO eps.TgtSwitch (Kind, TargetKind, PackageId, TargetId, TargetName, TargetType, ExpectedHash, RequestJson, Status, RequestedBy, Reason)
OUTPUT INSERTED.SwitchId
VALUES (N'GroupCreate', N'Group', @pk, @t, @tn, N'group', @h, @rj, N'AwaitingApproval', @by, @r)
'@)"
}

function Invoke-EpsTgtGroupCreateApproval {
    <#
      ENGINE (2.1.99): the second approver approves a waiting group create (Invoke-EpsTgtProposal, from the approver's own signed
      request). Test-EpsTgtSecondApproval: an eligible approver of the package who is NOT the requester (nobody approves their own
      create). Then Invoke-EpsTgtGroupCreate runs as the REQUESTER (their roles checked again, by object id) with -ApprovedBy, the
      plan and the preview's hash checked again; the row ends Applied / Failed / Refused with the result. -> the create's answer
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$SwitchId, [Parameter(Mandatory)][string]$Approver, [string]$ApproverObjectId, $Confirmation)
    $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = [long]$SwitchId } -Query "SELECT SwitchId, Kind, PackageId, RequestJson, Status, RequestedBy, Reason FROM eps.TgtSwitch WHERE SwitchId = @i AND Kind = N'GroupCreate'")[0]
    if (-not $row -or "$($row.Status)" -ne 'AwaitingApproval') { return @{ Result = 'refused'; Reason = 'this group create is not waiting' } }
    $rq = "$($row.RequestJson)" | ConvertFrom-Json
    $ap = Get-EpsTgtApprovers -ConnectionString $ConnectionString -PackageId "$($row.PackageId)"
    $ok = Test-EpsTgtSecondApproval -On $true -RequestedBy "$($row.RequestedBy)" -RequestedById "$($rq.requesterId)" -ApprovedBy $Approver -ApprovedById $ApproverObjectId -Approvers $ap.Approvers
    if (-not $ok.Allowed) { return @{ Result = 'refused'; Reason = $ok.Reason } }
    $role = try { Get-EpsWebRole -ConnectionString $ConnectionString -Identity "$($row.RequestedBy)" -ObjectId "$($rq.requesterId)" } catch { '' }
    $res = Invoke-EpsTgtGroupCreate -ConnectionString $ConnectionString -DefinitionId "$($rq.definitionId)" -GroupTypes @($rq.types) -Expected "$($rq.expected)" -Actor "$($row.RequestedBy)" -ActorObjectId "$($rq.requesterId)" -AppRole $role `
        -Reason "$($row.Reason) (approved by $Approver)" -Confirmation $Confirmation -ApprovedBy $Approver
    $st = switch ("$($res.Result)") { 'ok' { 'Applied' } 'partial' { 'Applied' } 'failed' { 'Failed' } default { 'Refused' } }
    $txt = "$(if ($res.Text) { $res.Text } else { $res.Reason })"; if ($txt.Length -gt 1000) { $txt = $txt.Substring(0, 997) + '...' }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$SwitchId; s = $st; a = $Approver; t = $txt } -Query "UPDATE eps.TgtSwitch SET Status = @s, ApprovedBy = @a, AppliedAtUtc = CASE WHEN @s = N'Applied' THEN SYSUTCDATETIME() ELSE AppliedAtUtc END, ResultText = @t WHERE SwitchId = @i AND Status = N'AwaitingApproval'")
    $res
}

function Invoke-EpsTgtGroupCreateReject {
    <#
      ENGINE (2.1.99, engine review 6): a waiting group create (eps.TgtSwitch Kind GroupCreate, AwaitingApproval) is REJECTED by
      an eligible second approver of its package who is not the requester (Test-EpsTgtSecondApproval), or WITHDRAWN by its
      requester (matched by object id, else by sign-in name). Nothing is created; the row ends Refused with who decided and the
      note, journaled (eps.ConfigChange Entity TgtSwitch, Action Reject) in the same transaction. -> @{ Result; Text | Reason }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$SwitchId, [Parameter(Mandatory)][string]$Rejector, [string]$RejectorObjectId, [string]$Note, $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a rejection runs only in the engine, from a signed request' } }
    $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = [long]$SwitchId } -Query "SELECT SwitchId, Kind, PackageId, RequestJson, Status, RequestedBy, Reason FROM eps.TgtSwitch WHERE SwitchId = @i AND Kind = N'GroupCreate'")[0]
    if (-not $row -or "$($row.Status)" -ne 'AwaitingApproval') { return @{ Result = 'refused'; Reason = 'this group create is not waiting' } }
    $rq = try { "$($row.RequestJson)" | ConvertFrom-Json } catch { $null }
    $isReq = if ("$($rq.requesterId)" -and $RejectorObjectId) { "$($rq.requesterId)" -ieq $RejectorObjectId } else { "$($row.RequestedBy)" -ieq $Rejector }
    if (-not $isReq) {
        $ap = Get-EpsTgtApprovers -ConnectionString $ConnectionString -PackageId "$($row.PackageId)"
        $ok = Test-EpsTgtSecondApproval -On $true -RequestedBy "$($row.RequestedBy)" -RequestedById "$($rq.requesterId)" -ApprovedBy $Rejector -ApprovedById $RejectorObjectId -Approvers $ap.Approvers
        if (-not $ok.Allowed) { return @{ Result = 'refused'; Reason = "only a second approver of the $($row.PackageId) package, or the requester, may reject it ($($ok.Reason))" } }
    }
    $how = if ($isReq) { 'withdrawn by the requester' } else { 'rejected' }
    $txt = "$how $Rejector$(if ("$Note".Trim()) { ": $("$Note".Trim())" })"; if ($txt.Length -gt 1000) { $txt = $txt.Substring(0, 997) + '...' }
    $p = @{ i = [long]$SwitchId; a = $Rejector; t = $txt } + (New-EpsJournalParameters -Actor $Rejector -Entity 'TgtSwitch' -Key "$SwitchId" -Action 'Reject' -Before (@{ status = 'AwaitingApproval'; kind = 'GroupCreate' } | ConvertTo-Json -Compress) -After ([ordered]@{ status = 'Refused'; by = $Rejector; withdrawn = [bool]$isReq; note = "$Note" } | ConvertTo-Json -Compress))
    $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.TgtSwitch SET Status = N'Refused', ApprovedBy = @a, ResultText = @t WHERE SwitchId = @i AND Kind = N'GroupCreate' AND Status = N'AwaitingApproval';
DECLARE @n INT = @@ROWCOUNT;
IF @n = 1 BEGIN $(Get-EpsJournalSql) END
COMMIT;
SELECT @n;
"@)
    if ($n -ne 1) { return @{ Result = 'refused'; Reason = 'this group create is not waiting any more (approved or rejected meanwhile)' } }
    @{ Result = 'ok'; Text = "The group create $SwitchId is $txt - nothing was created."; Before = @{ status = 'AwaitingApproval' }; After = @{ status = 'Refused'; by = $Rejector } }
}

function Save-EpsTgtCustomPackage {
    <#
      ENGINE (POST /api/targeting/packages/custom, a SuperAdmin's signed request; Pro): a custom package made or changed from the
      editor's spec (New-EpsTgtCustomPackageObject - the checks of the preview again): eps.TgtPackage (Product Custom, Edition
      Pro, a customer row: Shipped = 0, CustomerEdited = 1, ContentVersion + 1 - a stale save is refused), its dimensions and
      values replaced (only a custom package's: the shipped packages are never touched here), the allowed group types, then
      its people and second approver through the package access writers. A package with groups keeps the parts of their names.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$SpecJson, [Parameter(Mandatory)][string]$Mode, [string]$ContentVersion,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a package is saved only in the engine, from a signed request' } }
    $lic = if (Get-Command Get-EpsLicence -ErrorAction SilentlyContinue) { try { "$((Get-EpsLicence -ConnectionString $ConnectionString).Edition)" } catch { 'community' } } else { 'community' }
    if ($lic -eq 'community') { return @{ Result = 'refused'; Reason = 'custom packages are a Pro feature' } }
    $sp = try { $SpecJson | ConvertFrom-Json -Depth 20 } catch { $null }
    if (-not $sp) { return @{ Result = 'refused'; Reason = 'the package (its fields) is needed' } }
    $id = "$($sp.id)"
    $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'package.custom' -PackageIds @($id) -AppRole $AppRole
    if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $id } -Query 'SELECT PackageId, Product, Shipped, Enabled, ContentVersion FROM eps.TgtPackage WHERE PackageId = @p')[0]
    $edit = $Mode -eq 'edit'
    if (-not $edit -and $row) { return @{ Result = 'refused'; Reason = "the id $id is taken$(if (-not [bool]$row.Enabled) { ' by a removed package' }) - choose another" } }
    if ($edit -and (-not $row -or "$($row.Product)" -ne 'Custom' -or [bool]$row.Shipped)) { return @{ Result = 'refused'; Reason = "$id is not a custom package" } }
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache
    $b = New-EpsTgtCustomPackageObject -Spec $sp -Content $c -Existing:$edit
    if (-not $b.Ok) { return @{ Result = 'refused'; Reason = (@($b.Reasons) -join '; ') } }
    if ($edit) {
        $cv = 0; if (-not [int]::TryParse("$ContentVersion", [ref]$cv) -or $cv -ne [int]$row.ContentVersion) { return @{ Result = 'changed'; Reason = 'someone saved this package after you opened it' } }
        $groups = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = $id } -Query 'SELECT COUNT(*) FROM eps.TgtGroupSnap WHERE PackageId = @p')
        $old = if ($c.Packages[$id]) { $c.Packages[$id].Raw }
        if ($groups -and $old -and ("$($old.template)" -cne "$($b.Package.template)" -or "$($old.separator)" -cne "$($b.Package.separator)" -or "$($old.customSpec.prefix)" -cne "$($b.Package.customSpec.prefix)" -or (@($old.customSpec.dimensions | ForEach-Object { "$($_.from)/$($_.id)/$($_.position)" }) -join ',') -cne (@($b.Package.customSpec.dimensions | ForEach-Object { "$($_.from)/$($_.id)/$($_.position)" }) -join ','))) {
            return @{ Result = 'refused'; Reason = "the package has $groups group(s): its prefix, separator, template and dimensions cannot change" }
        }
    }
    $j = { param($o) ConvertTo-Json -InputObject $o -Depth 30 -Compress }
    $pkRaw = $b.Package
    $dimRows = @(foreach ($d in @($pkRaw.dimensions)) { [ordered]@{ d = "$($d.id)"; n = "$($d.name)"; sl = "$(if ($d.slot) { $d.slot } else { 'Dimensions' })"; ap = "$(if ($d.appliesTo) { $d.appliesTo } else { 'User' })"; sa = "$($d.sourceAttribute)"; op = "$($d.operator)"; po = [int]$d.position; sh = [bool]($d.shownInName -ne $false); dc = [bool]$d.defaultColumn; cj = (& $j ($d | Select-Object * -ExcludeProperty values)) } })
    $valRows = @(foreach ($d in @($pkRaw.dimensions)) { $i = 0; foreach ($v in @($d.values)) { $i++; [ordered]@{ d = "$($d.id)"; v = "$($v.id)"; ds = "$(if ($v.display) { $v.display } else { $v.id })"; t = "$($v.token)"; m = (& $j @($v.matchValues | Where-Object { $null -ne $_ })); so = $i; cj = (& $j $v) } } })
    $p = @{ id = $id; n = "$($pkRaw.name)"; s = "$($pkRaw.separator)"; t = "$($pkRaw.template)"; g = (& $j @($pkRaw.allowedGroupTypes)); cj = (& $j ($pkRaw | Select-Object * -ExcludeProperty dimensions)); a = $Actor; dj = (& $j @($dimRows)); vj = (& $j @($valRows)) } +
         (New-EpsJournalParameters -Actor $Actor -Entity 'TgtPackage' -Key $id -Action $(if ($edit) { 'Update' } else { 'Create' }) -Before $(if ($edit -and $c.Packages[$id]) { & $j ($c.Packages[$id].Raw | Select-Object * -ExcludeProperty dimensions) }) -After ([ordered]@{ package = ($pkRaw | Select-Object * -ExcludeProperty dimensions); reason = $Reason } | ConvertTo-Json -Depth 20 -Compress))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
MERGE eps.TgtPackage AS d USING (SELECT @id AS PackageId) AS s ON d.PackageId = s.PackageId
WHEN MATCHED AND d.Product = N'Custom' AND d.Shipped = 0 THEN UPDATE SET Name = @n, Separator = @s, AltSeparators = N'[]', Template = @t, Enabled = 1, Edition = N'Pro', AllowedGroupTypes = @g, ContentJson = @cj,
    CustomerEdited = 1, ContentVersion = d.ContentVersion + 1, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = @a
WHEN NOT MATCHED THEN INSERT (PackageId, Name, Product, Separator, AltSeparators, Template, Enabled, Edition, AllowedGroupTypes, ContentJson, Shipped, CustomerEdited, UpdatedBy)
    VALUES (@id, @n, N'Custom', @s, N'[]', @t, 1, N'Pro', @g, @cj, 0, 1, @a);
DELETE v FROM eps.TgtDimensionValue v WHERE v.PackageId = @id AND EXISTS (SELECT 1 FROM eps.TgtPackage p WHERE p.PackageId = @id AND p.Product = N'Custom' AND p.Shipped = 0);
DELETE x FROM eps.TgtDimension x WHERE x.PackageId = @id AND EXISTS (SELECT 1 FROM eps.TgtPackage p WHERE p.PackageId = @id AND p.Product = N'Custom' AND p.Shipped = 0);
INSERT INTO eps.TgtDimension (PackageId, DimensionId, Name, Slot, AppliesTo, SourceAttribute, Operator, Position, ShownInName, DefaultColumn, ContentJson, Shipped, CustomerEdited)
SELECT @id, x.d, x.n, x.sl, x.ap, NULLIF(x.sa, N''), NULLIF(x.op, N''), x.po, x.sh, x.dc, x.cj, 0, 1
FROM OPENJSON(@dj) WITH (d NVARCHAR(60) '`$.d', n NVARCHAR(200) '`$.n', sl NVARCHAR(20) '`$.sl', ap NVARCHAR(10) '`$.ap', sa NVARCHAR(200) '`$.sa', op NVARCHAR(20) '`$.op', po INT '`$.po', sh BIT '`$.sh', dc BIT '`$.dc', cj NVARCHAR(MAX) '`$.cj') AS x;
INSERT INTO eps.TgtDimensionValue (PackageId, DimensionId, ValueId, Display, NameToken, MatchValues, SortOrder, ContentJson, Shipped, CustomerEdited)
SELECT @id, x.d, x.v, x.ds, NULLIF(x.t, N''), x.m, x.so, x.cj, 0, 1
FROM OPENJSON(@vj) WITH (d NVARCHAR(60) '`$.d', v NVARCHAR(100) '`$.v', ds NVARCHAR(200) '`$.ds', t NVARCHAR(100) '`$.t', m NVARCHAR(MAX) '`$.m', so INT '`$.so', cj NVARCHAR(MAX) '`$.cj') AS x;
$(Get-EpsJournalSql)
COMMIT;
"@)
    Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name "Targeting.AllowedTypes.$id" -Value (@($pkRaw.allowedGroupTypes) -join ',') -Actor $Actor -Reason $Reason
    $notes = [System.Collections.Generic.List[string]]::new(); $partial = $false
    $mgr = @($sp.managers | Where-Object { $_ }); $aps = @($sp.approvers | Where-Object { $_ } | ForEach-Object { "$_" })
    if ($mgr.Count -or $aps.Count) {
        $a = Set-EpsTgtPackageAccess -ConnectionString $ConnectionString -PackageId $id -Managers $mgr -Approvers $aps -Actor $Actor -ActorObjectId $ActorObjectId -AppRole $AppRole -Reason $Reason
        $notes.Add("people: $(if ($a.Text) { $a.Text } else { $a.Reason })"); if ("$($a.Result)" -ne 'ok') { $partial = $true }
    }
    # 2.1.103 GUARDS-NOT-SWITCHES-1: the per-package second approver is retired - asked for, it is said and not saved
    if ($sp.secondApprover -eq $true) { $notes.Add('the second approver is retired in 2.1.103 (the guard set protects every group Entra Policy Suite fills) - not saved') }
    $txt = "The custom package $id is $(if ($edit) { 'saved' } else { 'made' }) (a name looks like $($b.SampleName)). Nothing in the tenant changed; add its definitions under EPS-assigned groups > Definitions.$(if ($notes.Count) { ' ' + ($notes -join '; ') + '.' })"
    @{ Result = $(if ($partial) { 'partial' } else { 'ok' }); Text = $txt; Reason = $(if ($partial) { $notes -join '; ' }); After = @{ package = $id; sample = $b.SampleName } }
}

function Remove-EpsTgtCustomPackage {
    # ENGINE (POST /api/targeting/packages/{pkg}/remove, a SuperAdmin's signed request): a custom package with no group and no
    # definition is switched off (Enabled = 0, journaled); one with groups or definitions is refused (owner: "a package with
    # groups: refused until they are moved or released"). A shipped package is never removed.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PackageId, [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a package is removed only in the engine, from a signed request' } }
    $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'package.custom' -PackageIds @($PackageId) -AppRole $AppRole
    if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PackageId } -Query 'SELECT Product, Shipped, Enabled FROM eps.TgtPackage WHERE PackageId = @p')[0]
    if (-not $row -or "$($row.Product)" -ne 'Custom' -or [bool]$row.Shipped -or -not [bool]$row.Enabled) { return @{ Result = 'refused'; Reason = "$PackageId is not a custom package (or it was removed already)" } }
    $g = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = $PackageId } -Query 'SELECT COUNT(*) FROM eps.TgtGroupSnap WHERE PackageId = @p')
    if ($g) { return @{ Result = 'refused'; Reason = "the package has $g group(s) - move or release them first" } }
    $d = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = $PackageId } -Query 'SELECT COUNT(*) FROM eps.TgtDefinition WHERE PackageId = @p AND Enabled = 1')
    if ($d) { return @{ Result = 'refused'; Reason = "the package has $d definition(s) - remove them first" } }
    $p = @{ p = $PackageId; a = $Actor } + (New-EpsJournalParameters -Actor $Actor -Entity 'TgtPackage' -Key $PackageId -Action 'Delete' -Before (@{ enabled = $true } | ConvertTo-Json -Compress) -After ([ordered]@{ enabled = $false; reason = $Reason } | ConvertTo-Json -Compress))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.TgtPackage SET Enabled = 0, ContentVersion = ContentVersion + 1, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = @a WHERE PackageId = @p AND Product = N'Custom' AND Shipped = 0;
$(Get-EpsJournalSql)
COMMIT;
"@)
    @{ Result = 'ok'; Text = "The custom package $PackageId is removed. Nothing in the tenant changed."; Before = @{ enabled = $true }; After = @{ enabled = $false } }
}

# ---- changes (ENGINE: run by Invoke-EpsWebTgtChange inside the Config job, as the verified requester) ------------------------
function Test-EpsTgtWebTwinPair {
    <#
      TGT-SWITCH-MENU-1 (2.1.99): a switch replaces the group in a slot by its TWIN of the other type - Dynamic -> Assigned or
      back, Assigned -> Dynamic - never by just any group. -Names: Get-EpsTgtWebGroupNames' answer for both ids. $null = a twin
      pair; else the plain reason.
    #>
    param([hashtable]$Names = @{}, [Parameter(Mandatory)][string]$GroupObjectId, [Parameter(Mandatory)][string]$TwinObjectId)
    if ($null -eq $Names) { $Names = @{} }
    $ft ="$(if ($Names["$GroupObjectId".ToLowerInvariant()]) { $Names["$GroupObjectId".ToLowerInvariant()].GroupType })"
    $tt = "$(if ($Names["$TwinObjectId".ToLowerInvariant()]) { $Names["$TwinObjectId".ToLowerInvariant()].GroupType })"
    if (($ft -eq 'Dynamic' -and $tt -eq 'Assigned') -or ($ft -eq 'Assigned' -and $tt -eq 'Dynamic')) { return $null }
    "a switch replaces a group by its twin of the other type (Dynamic or Assigned) - here $(if ($ft) { $ft } else { 'unknown' }) and $(if ($tt) { $tt } else { 'unknown' })"
}

function Invoke-EpsTgtWebSwitch {
    # a switch to the twin (CA or Intune): Dynamic -> Assigned, or back Assigned -> Dynamic (TGT-SWITCH-MENU-1, 2.1.99): the slot
    # from the last sync, the two groups a twin pair, WRITE's request (roles, preview, the operator's Expected), then WRITE's
    # engine half at once (read live, refused if changed since the preview, backup, write, read back, compensate). -Ctx: the
    # route context the engine runs the handler with.
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][ValidateSet('CA', 'Intune')][string]$TargetKind, [Parameter(Mandatory)][string]$TargetId,
          [Parameter(Mandatory)][string]$GroupObjectId, [Parameter(Mandatory)][string]$TwinObjectId, [Parameter(Mandatory)][string]$Expected, $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a switch runs only in the engine, from a signed request' } }
    $cs = $Ctx.Ctx.ConnectionString
    $off = Get-EpsTgtFeatureOff -ConnectionString $cs -Key 'TargetingSwitch.Enabled' -What 'Switching a group to its twin'; if ($off) { return @{ Result = 'refused'; Reason = $off } }
    $ln = Get-EpsTgtWebLink -ConnectionString $cs -Kind $TargetKind -TargetId $TargetId -GroupObjectId $GroupObjectId
    if (-not $ln) { return @{ Result = 'changed'; Reason = 'the group is not linked there any more' } }
    if ($ln.Error) { return @{ Result = 'refused'; Reason = $ln.Error } }
    $tt = if ($TargetKind -eq 'Intune') { Get-EpsTgtWebIntuneType $ln.TargetType } else { $null }
    if ($TargetKind -eq 'Intune' -and -not $tt) { return @{ Result = 'refused'; Reason = 'this kind of Intune object cannot be switched by Entra Policy Suite' } }
    $nm = Get-EpsTgtWebGroupNames -ConnectionString $cs -GroupIds @($GroupObjectId, $TwinObjectId)
    if ($np = Test-EpsTgtWebTwinPair -Names $nm -GroupObjectId $GroupObjectId -TwinObjectId $TwinObjectId) { return @{ Result = 'refused'; Reason = $np } }
    $back = "$(if ($nm[$GroupObjectId.ToLowerInvariant()]) { $nm[$GroupObjectId.ToLowerInvariant()].GroupType })" -eq 'Assigned'
    $r = New-EpsTgtSwitchRequest -Ctx $Ctx -Kind $TargetKind -TargetId $TargetId -TargetType $tt -Slot $ln.Slot -FromGroupId $GroupObjectId -ToGroupId $TwinObjectId -Expected $Expected
    if ("$($r.Result)" -eq 'queued') { $r = Invoke-EpsTgtWebRunRequest -ConnectionString $cs -RequestId "$($r.RequestId)" }
    ConvertTo-EpsTgtWebResult $r $(if ($back) { 'Switched back to the Dynamic twin and read back.' } else { 'Switched to the Assigned twin and read back.' })
}

function Invoke-EpsTgtWebRollback {
    # a rollback of one applied switch (-ChangeId = its id from the history): the way back from WRITE's draft, WRITE's request
    # (-RollbackOf), then WRITE's engine half at once
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][ValidateSet('CA', 'Intune')][string]$TargetKind, [Parameter(Mandatory)][string]$TargetId,
          [Parameter(Mandatory)][string]$ChangeId, [string]$Expected, $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a rollback runs only in the engine, from a signed request' } }
    # 2.1.111 review A re-check: rolling an Intune change back is a SuperAdmin's (the same as the stage move)
    if ($TargetKind -eq 'Intune' -and "$($Ctx.Role)" -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'rolling back a change of an Intune object needs the Entra Policy Suite SuperAdmin role' } }
    $cs = $Ctx.Ctx.ConnectionString
    $off = Get-EpsTgtFeatureOff -ConnectionString $cs -Key 'TargetingSwitch.Enabled' -What 'Rolling back a switch'; if ($off) { return @{ Result = 'refused'; Reason = $off } }
    $d = New-EpsTgtRollbackDraft -ConnectionString $cs -SwitchId $ChangeId -Live
    if (-not $d.Ok) { return @{ Result = 'refused'; Reason = "$($d.Reason)" } }
    # 2.1.111 review A M5: the roll back of an Intune assign (link, stage move, unassign) = its backup put back exactly
    if ("$($d.Kind)" -eq 'IntuneAssign') {
        if ($TargetKind -ne 'Intune' -or "$($d.TargetId)" -ne "$TargetId") { return @{ Result = 'refused'; Reason = 'that change belongs to another Intune object' } }
        $x = New-EpsTgtIntuneRestoreRequest -Ctx $Ctx -Draft $d -Expected $Expected
        if ("$($x.Result)" -eq 'needsdelegation') { return @{ Result = 'pending'; Text = "Prepared: the assignments as they were before change $ChangeId are put back once the write right for this change is granted ($($x.Right))."; After = @{ switchId = "$($x.SwitchId)"; rollbackOf = $ChangeId } } }
        return @{ Result = 'refused'; Reason = "$($x.Reason)" }
    }
    if ("$($d.TargetId)" -ne "$TargetId" -or "$($d.Kind)" -ne $TargetKind) { return @{ Result = 'refused'; Reason = 'that switch belongs to another policy or Intune object' } }
    if ($Expected -and $d.Expected -and $Expected -ne $d.Expected) { return @{ Result = 'changed'; Reason = 'the target changed since your preview' } }
    $r = New-EpsTgtSwitchRequest -Ctx $Ctx -Kind $TargetKind -TargetId $TargetId -TargetType "$($d.TargetType)" -Slot ("$($d.Slot)".ToLowerInvariant()) -FromGroupId "$($d.FromGroupId)" -ToGroupId "$($d.ToGroupId)" -Expected $(if ($Expected) { $Expected } else { "$($d.Expected)" }) -RollbackOf $ChangeId
    if ("$($r.Result)" -eq 'queued') { $r = Invoke-EpsTgtWebRunRequest -ConnectionString $cs -RequestId "$($r.RequestId)" }
    ConvertTo-EpsTgtWebResult $r 'Rolled back and read back.'
}

function Invoke-EpsTgtWebIntuneAssign {
    # the linking wizard's apply: WRITE's New-EpsTgtIntuneAssignRequest per object (role check, validity, a prepared request);
    # Intune is written only under a write right granted for that change, so each object answers "prepared" until then
    # 2.1.111 INTUNE-STAGES-1: -RemoveGroupIds = groups unassigned in the same change (a stage move); -GroupObjectId may be empty then (an unassign)
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string[]]$ObjectIds, [AllowEmptyString()][string]$GroupObjectId = '', [ValidateSet('Include', 'Exclude')][string]$Slot = 'Include',
          [string]$FilterId, [string]$FilterMode, $NewFilter, [string]$Intent, [string]$Expected, $Confirmation, [string[]]$RemoveGroupIds = @())
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a link runs only in the engine, from a signed request' } }
    $off = Get-EpsTgtFeatureOff -ConnectionString $Ctx.Ctx.ConnectionString -Key 'TargetingSwitch.Enabled' -What 'Linking a group to Intune objects'; if ($off) { return @{ Result = 'refused'; Reason = $off } }
    if ($NewFilter) { return @{ Result = 'refused'; Reason = 'making a new assignment filter is not available in this version yet - pick an existing filter' } }
    $cs = $Ctx.Ctx.ConnectionString
    $exp = @{}; if ("$Expected".Trim().StartsWith('{')) { $j = try { "$Expected" | ConvertFrom-Json -AsHashtable } catch { $null }; if ($j) { foreach ($k in $j.Keys) { $exp["$k".ToLowerInvariant()] = "$($j[$k])" } } }
    $types = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ j = (ConvertTo-Json -InputObject @($ObjectIds) -Compress) } -Query 'SELECT ObjectId, ObjectType FROM eps.TgtIntuneSnap WHERE ObjectId IN (SELECT value FROM OPENJSON(@j))')) { $types["$($r.ObjectId)".ToLowerInvariant()] = Get-EpsTgtWebIntuneType "$($r.ObjectType)" }
    $objs = @(foreach ($i in $ObjectIds) { @{ ObjectType = "$($types["$i".ToLowerInvariant()])"; ObjectId = "$i"; Expected = $(if ($exp.Count) { "$($exp["$i".ToLowerInvariant()])" } else { "$Expected" }) } })
    $add = @(if ($GroupObjectId) { @{ GroupId = $GroupObjectId; Role = $Slot.ToLowerInvariant(); FilterId = $(if ($FilterId) { $FilterId }); FilterType = $(if ($FilterId -and $FilterMode) { $FilterMode.ToLowerInvariant() }); Intent = $(if ($Intent) { $Intent }) } })
    if (-not $add.Count -and -not @($RemoveGroupIds).Count) { return @{ Result = 'refused'; Reason = 'nothing to assign or unassign' } }
    $out = @(New-EpsTgtIntuneAssignRequest -Ctx $Ctx -Objects $objs -Add $add -Remove @($RemoveGroupIds))
    $done = @($out | Where-Object { "$($_.Result)" -in 'ok', 'queued' }); $wait = @($out | Where-Object { "$($_.Result)" -eq 'needsdelegation' }); $no = @($out | Where-Object { "$($_.Result)" -notin 'ok', 'queued', 'needsdelegation' })
    $lines = @(foreach ($x in $out) { "$($x.ObjectId): $($x.Result)$(if ("$($x.Reason)") { " - $($x.Reason)" })" })
    if (-not $done.Count -and -not $wait.Count) { return @{ Result = 'refused'; Reason = ($lines -join '; ') } }
    if ($no.Count) { return @{ Result = 'partial'; Text = ($lines -join '; '); Reason = (@($no | ForEach-Object { "$($_.ObjectId): $($_.Reason)" }) -join '; ') } }
    if ($wait.Count) { return @{ Result = 'pending'; Text = "Prepared for $($wait.Count) Intune object(s): Intune is written only under a write right granted for this change - the requests wait for it ($(@($wait | ForEach-Object { $_.Right } | Select-Object -Unique) -join ', '))." } }
    @{ Result = 'ok'; Text = ($lines -join '; ') }
}

function New-EpsTgtProposal {
    # dimension / value / naming proposals have no store in this version: refused with the reason, nothing written
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$PackageId, [string]$Kind, $Change, [string]$Actor)
    @{ Result = 'refused'; Reason = 'proposing a dimension, value or naming change is not available in this version yet' }
}

function Invoke-EpsTgtProposal {
    # approve / reject a waiting change: a switch / rollback / link request waiting for a second approver is approved through
    # WRITE's Approve-EpsTgtSwitchRequest (the approver's own signed request) and then applied at once; anything else = not
    # available in this version
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$ProposalId, [Parameter(Mandatory)][ValidateSet('Approve', 'Reject')][string]$Decision, $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'an approval runs only in the engine, from a signed request' } }
    $cs = $Ctx.Ctx.ConnectionString
    $off = Get-EpsTgtFeatureOff -ConnectionString $cs -Key 'TargetingSwitch.Enabled' -What 'Approving a switch, roll back or Intune link'; if ($off) { return @{ Result = 'refused'; Reason = $off } }
    $w = @(Get-EpsTgtProposals -ConnectionString $cs | Where-Object { "$($_.id)" -eq "$ProposalId" })[0]
    if (-not $w) { return @{ Result = 'refused'; Reason = 'dimension and naming proposals are not available in this version yet - nothing is waiting under this number' } }
    # 2.1.99 (engine review 6): a waiting GROUP CREATE can be rejected by a second approver, or withdrawn by its requester -
    # else it waited for ever (and its alert mailed every day)
    if ($Decision -eq 'Reject' -and "$($w.kind)" -eq 'create') {
        $r = Invoke-EpsTgtGroupCreateReject -ConnectionString $cs -SwitchId "$ProposalId" -Rejector "$($Ctx.Caller.identity)" -RejectorObjectId "$($Ctx.Caller.objectId)" -Note "$($Ctx.Body.reason)" -Confirmation $Confirmation
        return (ConvertTo-EpsTgtWebResult $r 'Rejected - nothing was created.')
    }
    if ($Decision -eq 'Reject') { return @{ Result = 'refused'; Reason = 'rejecting a waiting switch is not available in this version yet - it waits until a second approver approves it' } }
    # 2.1.99: a waiting GROUP CREATE (the package's second approver) is approved and created here, in the engine
    if ("$($w.kind)" -eq 'create') {
        $r = Invoke-EpsTgtGroupCreateApproval -ConnectionString $cs -SwitchId "$ProposalId" -Approver "$($Ctx.Caller.identity)" -ApproverObjectId "$($Ctx.Caller.objectId)" -Confirmation $Confirmation
        return (ConvertTo-EpsTgtWebResult $r 'Approved, created and read back.')
    }
    $r = Approve-EpsTgtSwitchRequest -Ctx $Ctx -SwitchId "$ProposalId"
    if ("$($r.Result)" -eq 'queued') { $r = Invoke-EpsTgtWebRunRequest -ConnectionString $cs -RequestId "$($r.RequestId)" }
    ConvertTo-EpsTgtWebResult $r 'Approved and applied.'
}

function Test-EpsTgtPrefixes {
    # PURE. A package's name prefixes: each letters, digits, '-' or '_', ending with '-' or '_', at most 40; at most 10; the
    # target prefix (what new groups get) must be one of the accepted. Returns @{ Ok; Reason }.
    param([string[]]$Accepted = @(), [string]$Target)
    $acc = @($Accepted | Where-Object { "$_" })
    if (-not $acc.Count) { return @{ Ok = $false; Reason = 'at least one accepted prefix is needed' } }
    if ($acc.Count -gt 10) { return @{ Ok = $false; Reason = 'at most 10 accepted prefixes' } }
    $wrong = @($acc + @($Target) | Where-Object { "$_" -cnotmatch '^[A-Za-z0-9_-]{1,39}[-_]$' })
    if ($wrong.Count) { return @{ Ok = $false; Reason = "a prefix is letters, digits, - or _ and ends with - or _ (at most 40): $(@($wrong | ForEach-Object { "'$_'" }) -join ', ')" } }
    if ($acc -cnotcontains $Target) { return @{ Ok = $false; Reason = "the prefix new groups get ('$Target') must be one of the accepted prefixes" } }
    @{ Ok = $true; Reason = 'ok' }
}

function Set-EpsTgtPackageSetting {
    <#
      A package's settings from the settings dialog, through WRITE's journaled setting writer. Mode Live / DryRun / Off =
      Targeting.Membership.Live.<package> (Off writes nothing either: there is no separate per-package off); the stop numbers
      are the membership engine's settings and hold for EVERY package; allowed group types = Targeting.AllowedTypes.<package>;
      the second approver through Set-EpsTgtSecondApprover (needs two eligible approvers). Syncs-in-step before a switch is
      not used in this version (said, not saved).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PackageId, [Parameter(Mandatory)][System.Collections.IDictionary]$Settings,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason)
    # 2.1.103 GUARDS-NOT-SWITCHES-1: EpsFillsGroups (the ONE switch, every package) replaces Mode / MembershipEnabled / LinkedGroups /
    # SecondApprover (SUPERSEDED: the per-package live switch, the linked-groups switch and the per-package second approver)
    foreach ($old in 'Mode', 'MembershipEnabled', 'LinkedGroups', 'SecondApprover') { if ($Settings.Contains($old)) { return @{ Result = 'refused'; Reason = "$old is retired in 2.1.103 - EPS fills groups is the one switch (guards, not switches)" } } }
    $act = if ($Settings.Contains('EpsFillsGroups') -and $Settings.EpsFillsGroups) { 'membership.live' } else { 'mode.set' }
    $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action $act -PackageIds @($PackageId) -AppRole $AppRole
    if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    $done = [System.Collections.Generic.List[string]]::new(); $notes = [System.Collections.Generic.List[string]]::new(); $after = [ordered]@{}
    $set = { param($n, $v) Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name $n -Value "$v" -Actor $Actor -Reason $Reason; $after[$n] = "$v" }
    # review M item 3: the Targeting safety settings are changed ONLY here (and by the kill switch route) - never on the generic
    # settings route - so each value is checked against the catalog here, and the ones that hold for every package need the
    # EPS SuperAdmin role whatever the package role says
    $bad = [System.Collections.Generic.List[string]]::new()
    $valid = { param($n, $v) $e = if (Get-Command Get-EpsSettingEntry -ErrorAction SilentlyContinue) { Get-EpsSettingEntry $n }; if (-not $e) { return @{ Ok = $true; Value = $(if ($v -is [bool]) { "$v".ToLowerInvariant() } else { "$v" }) } }; ConvertTo-EpsSettingValue -Entry $e -Value $v }
    $glob = [ordered]@{ StopPercent = 'Targeting.Stop.Percent'; StopCount = 'Targeting.Stop.Absolute'; MassWipePercent = 'Targeting.MassWipe.Percent'; StopFloor = 'Targeting.Stop.Floor'
        ExcludeAddPercent = 'Targeting.Stop.ExcludeAddPercent'; ExcludeAddAbsolute = 'Targeting.Stop.ExcludeAddAbsolute'; ResumeMaxMinutes = 'Targeting.Membership.ResumeMaxMinutes'; PartitionAbove = 'Targeting.Membership.PartitionAbove'
        EpsFillsGroups = 'Targeting.Membership.EpsFillsGroups'; FirstFillReview = 'Targeting.Stop.FirstFill' }   # 2.1.111 GUARD-FIRSTFILL-SETTING-1
    $wantGlob = @($glob.Keys | Where-Object { $Settings.Contains($_) })
    if ($wantGlob.Count -and $AppRole -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'the safety settings that hold for every package need the Entra Policy Suite SuperAdmin role' } }
    # the name prefixes of the package's groups (owner 2026-12-06: new groups get the EPS- / EPS_ prefix; groups under the older
    # prefixes keep working): the accepted list and the one new groups get - only CA and Intune have them
    $pfx = @{ CA = @{ Accepted = 'Targeting.Prefixes.CA'; Target = 'Targeting.TargetPrefix.CA' }; Intune = @{ Accepted = 'Targeting.Prefixes.Intune'; Target = 'Targeting.TargetPrefix.Intune' } }
    $cur = if ($pfx[$PackageId]) { Get-EpsTgtPackageSettings -ConnectionString $ConnectionString -PackageId $PackageId }
    if (($Settings.Contains('AcceptedPrefixes') -or $Settings.Contains('TargetPrefix')) -and -not $pfx[$PackageId]) { $bad.Add("the $PackageId package has no name prefixes") }
    elseif ($Settings.Contains('AcceptedPrefixes') -or $Settings.Contains('TargetPrefix')) {
        if ($AppRole -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'the name prefixes of a package need the Entra Policy Suite SuperAdmin role' } }
        $acc = if ($Settings.Contains('AcceptedPrefixes')) { @($Settings.AcceptedPrefixes | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique) } else { @($cur.acceptedPrefixes) }
        $tgt = if ($Settings.Contains('TargetPrefix')) { "$($Settings.TargetPrefix)".Trim() } else { "$($cur.targetPrefix)" }
        $pe = Test-EpsTgtPrefixes -Accepted $acc -Target $tgt
        if (-not $pe.Ok) { $bad.Add("name prefixes not changed: $($pe.Reason)") }
        else {
            if ($Settings.Contains('AcceptedPrefixes')) { & $set $pfx[$PackageId].Accepted ($acc -join ',') }
            if ($Settings.Contains('TargetPrefix')) { & $set $pfx[$PackageId].Target $tgt }
            $done.Add('the name prefixes'); $notes.Add('the rename preview shows the groups under an older prefix; a SuperAdmin applies the renames there (Rename)')
        }
    }
    # 2.1.116 item 33: this tenant's own name tokens of the package (Targeting.Tokens.<package>) - a SuperAdmin's, checked against
    # the package's values (Test-EpsTgtTokenOverrides); an empty list = the package's own tokens again
    if ($Settings.Contains('NameTokens')) {
        if ($AppRole -ne 'SuperAdmin') { $bad.Add('the name tokens of a package are set by a SuperAdmin') }
        else {
            $txt = (@(@($Settings.NameTokens) | ForEach-Object { "$_" -split '[;,\r\n]+' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join '; ')
            $ov = ConvertFrom-EpsTgtTokenSetting -Text $txt
            $pk0 = (Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache).Packages[$PackageId]
            $tk = if ($pk0) { Test-EpsTgtTokenOverrides -Package $pk0 -Items @($ov.Items) } else { @{ Ok = $false; Reasons = @("the $PackageId package is not there") } }
            if (@($ov.Errors).Count -or -not $tk.Ok) { $bad.Add("name tokens not changed: $(@(@($ov.Errors) + @($tk.Reasons)) -join '; ')") }
            else {
                & $set "Targeting.Tokens.$PackageId" (@($ov.Items | ForEach-Object { "$($_.Dim)/$($_.Value)=$($_.Token)" }) -join '; ')
                $done.Add('the name tokens'); $notes.Add('new names use them; a name with the old token still reads; a group''s name changes only through the rename preview, a Dynamic group''s rule only through its preview')
            }
        }
    }
    $refused = $null
    $g = 0
    foreach ($k in $wantGlob) {
        $v = & $valid $glob[$k] $Settings[$k]
        if (-not $v.Ok) { $bad.Add("$($glob[$k]): $($v.Error)"); continue }
        & $set $glob[$k] $v.Value; $g++
    }
    if ($g) { $done.Add('the safety settings'); $notes.Add('the stop limits and EPS fills groups hold for every package') }
    if ($Settings.Contains('GreenSyncs')) { $notes.Add('syncs in step before a switch is not used in this version yet - not saved') }
    if ($Settings.Contains('AllowedTypes')) { & $set "Targeting.AllowedTypes.$PackageId" (@($Settings.AllowedTypes) -join ','); $done.Add('the allowed group types') }
    # 2.1.99 TGT-GROUP-CREATE-1: whether the package's Managers may create its groups in the tenant (off = a SuperAdmin only)
    if ($Settings.Contains('ManagersCreateGroups')) {
        if ($AppRole -ne 'SuperAdmin') { $bad.Add('who may create groups is set by a SuperAdmin') }
        else { & $set "Targeting.GroupCreate.Managers.$PackageId" $(if ($Settings.ManagersCreateGroups) { 'true' } else { 'false' }); $done.Add("Managers $(if ($Settings.ManagersCreateGroups) { 'may' } else { 'may not' }) create groups") }
    }
    if ($bad.Count) { $refused = (@(@($refused) + @($bad)) | Where-Object { $_ }) -join '; ' }
    $text = "$PackageId package: $(if ($done.Count) { ($done -join ', ') + ' saved' } else { 'nothing saved' })$(if ($notes.Count) { " ($($notes -join '; '))" })."
    if ($refused -and -not $done.Count) { return @{ Result = 'refused'; Reason = $refused } }
    if ($refused) { return @{ Result = 'partial'; Text = "$text $refused"; Reason = $refused; After = $after } }
    @{ Result = 'ok'; Text = $text; After = $after }
}

function Set-EpsTgtPackageAccess {
    <#
      Who is named in a package: the dialog's full list is applied through WRITE's Set-EpsTgtPackageRole (one journaled row per
      principal; nobody changes their own) - a principal no longer listed is removed (role None); a second approver is a
      listed Manager with "may approve". A principal given by name is resolved to its object id here, in the engine.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PackageId, [object[]]$Managers = @(), [string[]]$Approvers = @(),
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason)
    $have = @(Get-EpsTgtPackageGrants -ConnectionString $ConnectionString -PackageIds @($PackageId))
    $ok = [System.Collections.Generic.List[string]]::new(); $bad = [System.Collections.Generic.List[string]]::new(); $warn = [System.Collections.Generic.List[string]]::new()
    $ap = @($Approvers | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    $keep = @{}
    foreach ($m in @($Managers)) {
        $who = "$(Get-EpsTgtWebValue $m @('principal'))"; $kind = "$(Get-EpsTgtWebValue $m @('kind'))".ToLowerInvariant(); $role = "$(Get-EpsTgtWebValue $m @('role'))"
        $oid = "$(Get-EpsTgtWebValue $m @('objectId'))"
        # 2.1.96 B-M1: the dialog's picker sends the object id; a group given by NAME only is taken when exactly ONE group has
        # that name - none or several = refused (a role is never given to a same-named group by chance)
        if (-not (Test-EpsTgtWebGuid $oid)) {
            $oid = try {
                if ($kind -eq 'group') {
                    $gs = @(Invoke-EpsGraph -Path "v1.0/groups?`$filter=$([uri]::EscapeDataString("displayName eq '$($who.Replace("'", "''"))'"))&`$select=id&`$top=2")
                    if ($gs.Count -gt 1) { 'MANY' } elseif ($gs.Count -eq 1) { "$($gs[0].id)" } else { '' }
                }
                else { "$((Invoke-EpsGraph -Path "v1.0/users/$([uri]::EscapeDataString($who))?`$select=id").id)" }
            } catch { '' }
        }
        if ($oid -eq 'MANY') { $bad.Add("$($who): more than one group has this name - pick the group in the list (its object id)"); continue }
        if (-not (Test-EpsTgtWebGuid $oid)) { $bad.Add("$($who): not found in the tenant"); continue }
        $keep[$oid.ToLowerInvariant()] = $true
        $can = ($ap -contains $who.ToLowerInvariant() -or $ap -contains $oid.ToLowerInvariant())
        if ($can -and $role -ne 'Manager') { $warn.Add("$who approves only as a Manager - not made an approver") ; $can = $false }
        $r = Set-EpsTgtPackageRole -ConnectionString $ConnectionString -PackageId $PackageId -PrincipalId $oid -PrincipalKind $(if ($kind -eq 'group') { 'group' } else { 'user' }) -Role $role -CanApprove $can -DisplayName $who -Actor $Actor -ActorObjectId $ActorObjectId -AppRole $AppRole -Reason $Reason
        if ("$($r.Result)" -eq 'ok') { $ok.Add("$who $role$(if ($can) { ', approves' })"); if ($r.Warning) { $warn.Add("$($r.Warning)") } } else { $bad.Add("$($who): $($r.Reason)") }
    }
    foreach ($h in $have) {
        $hid = "$($h.PrincipalId)".ToLowerInvariant(); if ($keep[$hid]) { continue }
        $hn = "$(Get-EpsTgtWebValue $h @('DisplayName', 'PrincipalName', 'PrincipalId'))"
        $r = Set-EpsTgtPackageRole -ConnectionString $ConnectionString -PackageId $PackageId -PrincipalId $hid -PrincipalKind $(if ("$(Get-EpsTgtWebValue $h @('PrincipalKind', 'PrincipalType'))" -match '(?i)group') { 'group' } else { 'user' }) -Role 'None' -Actor $Actor -ActorObjectId $ActorObjectId -AppRole $AppRole -Reason $Reason
        if ("$($r.Result)" -eq 'ok') { $ok.Add("$hn removed") } else { $bad.Add("$($hn): $($r.Reason)") }
    }
    foreach ($a in $ap) { if (-not @($Managers | Where-Object { "$(Get-EpsTgtWebValue $_ @('principal'))".ToLowerInvariant() -eq $a -or "$(Get-EpsTgtWebValue $_ @('objectId'))".ToLowerInvariant() -eq $a }).Count) { $warn.Add("$a is not named in the package - add them as a Manager first") } }
    $text = "$(if ($ok.Count) { ($ok -join '; ') } else { 'nothing changed' })$(if ($warn.Count) { ". Note: $($warn -join '; ')" })"
    if (-not $ok.Count -and $bad.Count) { return @{ Result = 'refused'; Reason = ($bad -join '; ') } }
    if ($bad.Count) { return @{ Result = 'partial'; Text = "$text. Not changed: $($bad -join '; ')"; Reason = ($bad -join '; ') } }
    @{ Result = 'ok'; Text = "$text." }
}

function Send-EpsTgtReportNow {
    # "Send now": the report made, kept and mailed by WRITE's Invoke-EpsTgtReportRun (the caller needs Viewer in its package)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole)
    $id = $script:EpsTgtWebReportIds[$Name]; $def = if ($id) { $script:EpsTgtReports[$id] }
    if (-not $def) { return @{ Result = 'refused'; Reason = 'no such report' } }
    # review M: Send now respects TargetingReports.Enabled (off by default) like the schedule
    $off = Get-EpsTgtFeatureOff -ConnectionString $ConnectionString -Key 'TargetingReports.Enabled' -What 'Sending a targeting report'
    if ($off) { return @{ Result = 'refused'; Reason = $off } }
    $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'report' -PackageIds @($def.Package) -AppRole $AppRole
    if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    $r = Invoke-EpsTgtReportRun -ConnectionString $ConnectionString -Report $id -RequestedBy $Actor
    if ($r.Refused) { return @{ Result = 'refused'; Reason = "$($r.Reason)" } }
    @{ Result = 'ok'; Text = "$($def.Title): $($r.Rows) finding(s), kept; mail $($r.Mail)."; After = @{ fileId = "$($r.FileId)"; rows = $r.Rows } }
}

function Invoke-EpsTgtWebIntuneGrant {
    <#
      ENGINE (review M, POST /api/targeting/intune/grant, a SuperAdmin's signed request): records the per-change Intune write
      grant of ONE prepared link / switch (WRITE's Add-EpsTgtWriteGrant: one operation, one right, at most -Minutes, journaled) -
      after the right was given to the engine for this change through the support / install script. The requester then runs
      the prepared change (Targeting Groups > waiting changes); a SuperAdmin who is the requester runs it at once here.
    #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$SwitchId, [string]$Right, [int]$Minutes = 60, $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a write grant is recorded only in the engine, from a signed request' } }
    $cs = $Ctx.Ctx.ConnectionString; $who = "$($Ctx.Caller.identity)"; $oid = "$($Ctx.Caller.objectId)"
    $off = Get-EpsTgtFeatureOff -ConnectionString $cs -Key 'TargetingSwitch.Enabled' -What 'Recording an Intune write grant'; if ($off) { return @{ Result = 'refused'; Reason = $off } }
    if ("$SwitchId" -notmatch '^\d{1,18}$') { return @{ Result = 'refused'; Reason = 'no such prepared change' } }
    $row = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [long]$SwitchId } -Query "SELECT SwitchId, TargetKind, TargetType, Status, RequestedBy FROM eps.TgtSwitch WHERE SwitchId = @i")[0]
    if (-not $row -or "$($row.TargetKind)" -ne 'Intune') { return @{ Result = 'refused'; Reason = 'no such prepared Intune change' } }
    if ("$($row.Status)" -ne 'NeedsDelegation') { return @{ Result = 'refused'; Reason = "this change is $($row.Status) - it does not wait for a write grant" } }
    $col = $script:EpsTgtIntuneCollections["$($row.TargetType)"]
    if (-not $col) { return @{ Result = 'refused'; Reason = "$($row.TargetType) is not an Intune object type EPS can assign" } }
    if ($Right -and $Right -ne $col.Right) { return @{ Result = 'refused'; Reason = "this change needs $($col.Right), not $Right" } }
    $g = Add-EpsTgtWriteGrant -ConnectionString $cs -OperationId $SwitchId -Right $col.Right -Actor $who -ActorObjectId $oid -Minutes ([math]::Max(5, [math]::Min(240, $Minutes))) -Reason "$($Ctx.Body.reason)"
    if ("$($g.Result)" -ne 'ok') { return @{ Result = 'refused'; Reason = "$($g.Reason)" } }
    $txt = "The write grant for change $SwitchId is recorded ($($col.Right), $([math]::Max(5, [math]::Min(240, $Minutes))) minutes)."
    if ("$($row.RequestedBy)" -ieq $who) {
        $r = Approve-EpsTgtSwitchRequest -Ctx $Ctx -SwitchId $SwitchId
        if ("$($r.Result)" -eq 'queued') { $r = Invoke-EpsTgtWebRunRequest -ConnectionString $cs -RequestId "$($r.RequestId)" }
        $x = ConvertTo-EpsTgtWebResult $r 'Linked and read back.'
        $x.Text = "$txt $($x.Text)"; $x.After = @{ grantId = "$($g.GrantId)"; switchId = $SwitchId }; return $x
    }
    @{ Result = 'ok'; Text = "$txt $($row.RequestedBy) runs it now from the waiting changes."; After = @{ grantId = "$($g.GrantId)"; switchId = $SwitchId } }
}

function Get-EpsTgtGroupProtection {
    <#
      Review M item 4: a group's protection from its LINKS, not its name - ANY Exclude link (CA or Intune) in the last sync =
      the exclude rules; the break-glass group (the name CORE's sync uses for it, Entra-CA-BreakGlassAccounts-*, or a managed
      break-glass group) = every change waits for a review. SQL reads only (web and engine). A read that fails = protected.
      Returns @{ Exclude; BreakGlass; LinkRoles }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId)
    try {
        $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = "$GroupObjectId" } -Query @'
SELECT (SELECT COUNT(*) FROM eps.TgtLinkSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g) AND Role = N'Exclude') AS Excl,
       (SELECT COUNT(*) FROM eps.TgtLinkSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g) AND Role = N'Include') AS Incl,
       (SELECT COUNT(*) FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g) AND (DisplayName LIKE N'Entra-CA-BreakGlassAccounts-%' OR DisplayName LIKE N'EPS[_]Entra[_]CA[_]BreakGlassAccounts%')) AS Bg
'@)[0]
        @{ Exclude = [int]$r.Excl -gt 0; BreakGlass = [int]$r.Bg -gt 0; LinkRoles = @(@(if ([int]$r.Excl) { 'Exclude' }) + @(if ([int]$r.Incl) { 'Include' })) }
    } catch { @{ Exclude = $true; BreakGlass = $true; LinkRoles = @('Exclude'); Error = "$($_.Exception.Message)" } }
}

# ==== 2.1.103 GROUPS-MENU-1, TARGETING-PREFIX-MIGRATE, MOVE-OFF-DYNAMIC-1 ====================================================
#   GROUPS-MENU-1 (owner 2026-12-05: "i need gui to deploy, manage, delete, pau, etc" / "multi select"): delete an EPS-made
#   group (refused while anything uses it), pause / resume (a Dynamic group's rule processing; EPS filling an Assigned group).
#   TARGETING-PREFIX-MIGRATE (owner 2026-12-06: "i want to mirate from entra-ca- to eps-entra-ca-"): the rename preview APPLIED.
#   MOVE-OFF-DYNAMIC-1 (owner 2026-12-07: "we need to build the groups; verify the memberships matches current and then migrate
#   the ca policies + intune settings to the new groups and then turn off the old entra groups (pause them)"): build the
#   twins, verify, migrate, pause - and roll back in one click.
#   The owner's CA rule (DESIGN "Conditional Access is changed only by a person"): a CA / Intune change is a SuperAdmin's click
#   with a plan first, a backup of each, a read back - never automatic. Every plan below is SQL only (the web's preview AND the
#   engine's check again: -Expected); every write runs in the engine from the signed request (-Confirmation), each group /
#   policy one at a time, read back, journaled, stopping at the first failure. The migrate and its rollback call the EXISTING
#   switch path (Invoke-EpsTgtWebSwitch / Invoke-EpsTgtWebRollback -> Invoke-EpsTgtCaSlotSwap -> the CA policy edit:
#   the break-glass lock-out guard Test-EpsCaBreakGlassExclusion on the result, the backup, ONE PATCH, the read back), and the
#   plan runs the same break-glass guard on each policy first (framework GUARD-1.6). Graph writes: Set-EpsTargetingGroupObject
#   (EPS-GroupWrite.ps1, THE PIN) and the existing create / switch writers - nothing else here writes the tenant.
#   Part A's guard set for EPS-filled groups (mass-change hold, never empty, first-fill preview, break-glass, journal) is CALLED
#   through the named hook Get-EpsTgtFillGuardHold when it is loaded; without it the membership engine's own stops hold.

$script:EpsTgtOpsMax = 50

function Get-EpsTgtOpsHash {
    # PURE. The short hash of a plan's lines (order-free): what the operator looked at, so the engine refuses a plan that changed since
    param([string[]]$Lines = @())
    $s = (@($Lines | Where-Object { $null -ne $_ } | ForEach-Object { "$_" } | Sort-Object) -join "`n")
    ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($s)))).Replace('-', '').Substring(0, 24).ToLowerInvariant()
}

function Get-EpsTgtFillGuardHook {
    <# The hook into part A's ONE guard set for EPS-filled groups (GUARDS-NOT-SWITCHES-1). When A's Get-EpsTgtFillGuardHold is loaded
       it is asked (-ConnectionString -GroupObjectIds -Action) and its text holds the change; not loaded = $null (the membership
       engine's own stops and the kill switches still hold every fill). Never throws: a guard that fails = held (fail closed). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$GroupObjectIds = @(), [Parameter(Mandatory)][string]$Action)
    $cmd = Get-Command 'Get-EpsTgtFillGuardHold' -CommandType Function -ErrorAction SilentlyContinue
    if (-not $cmd) { return $null }
    try { $h = & $cmd -ConnectionString $ConnectionString -GroupObjectIds $GroupObjectIds -Action $Action; if ($h) { "$h" } else { $null } }
    catch { "the guard set could not be checked ($((("$($_.Exception.Message)") -split "`n")[0])) - held (fail closed)" }
}

function Get-EpsTgtOpsGroups {
    # SQL READ. The snapshot rows of -GroupIds with what a group action needs: name, type, package, definition, the EPS: tag, the
    # rule processing, the members, its Assigned mode, whether EPS's filling is paused, and every CA / Intune link -> id -> row
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$GroupIds = @())
    $ids = @($GroupIds | Where-Object { Test-EpsTgtWebGuid $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $out = @{}; if (-not $ids.Count) { return $out }
    $j = ConvertTo-Json -InputObject @($ids) -Compress
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $j } -Query @'
SELECT CONVERT(NVARCHAR(36), g.ObjectId) AS ObjectId, g.DisplayName, g.Description, g.DefinitionId, g.PackageId, g.GroupType, g.Role, g.ProcessingState, g.MemberCount, g.Unmanaged, g.EpsTag, g.Prefix, m.AssignmentMode
FROM eps.TgtGroupSnap g LEFT JOIN eps.TgtGroupInstance m ON m.ObjectId = g.ObjectId
WHERE g.ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))
'@)) {
        $k = "$($r.ObjectId)".ToLowerInvariant()
        $out[$k] = @{ Id = $k; Name = "$($r.DisplayName)"; Description = $(if ($r.Description -is [string]) { "$($r.Description)" } else { '' }); DefinitionId = $(if ($r.DefinitionId -is [string]) { "$($r.DefinitionId)" } else { '' })
            PackageId = $(if ($r.PackageId -is [string]) { "$($r.PackageId)" } else { '' }); GroupType = "$($r.GroupType)"; Role = "$($r.Role)"; Processing = $(if ($r.ProcessingState -is [string]) { "$($r.ProcessingState)" } else { '' })
            Members = $(if ($r.MemberCount -is [int]) { [int]$r.MemberCount } else { $null }); Unmanaged = ($r.Unmanaged -eq $true); EpsTag = $(if ($r.EpsTag -is [string]) { "$($r.EpsTag)" } else { '' })
            Prefix = $(if ($r.Prefix -is [string]) { "$($r.Prefix)" } else { '' }); Mode = $(if ($r.AssignmentMode -is [string]) { "$($r.AssignmentMode)" } else { '' }); Links = [System.Collections.Generic.List[object]]::new(); FillPaused = $false }
    }
    foreach ($l in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $j } -Query "SELECT CONVERT(NVARCHAR(36), ObjectId) AS ObjectId, TargetKind, TargetId, TargetName, TargetType, Role FROM eps.TgtLinkSnap WHERE ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j)) ORDER BY TargetKind, TargetName")) {
        $k = "$($l.ObjectId)".ToLowerInvariant(); if ($out[$k]) { $out[$k].Links.Add(@{ Kind = "$($l.TargetKind)"; TargetId = "$($l.TargetId)"; Name = $(if ("$($l.TargetName)") { "$($l.TargetName)" } else { "$($l.TargetId)" }); TargetType = "$($l.TargetType)"; Slot = "$($l.Role)".ToLowerInvariant() }) }
    }
    foreach ($s in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Name, Value FROM eps.Setting WHERE Name LIKE N'Targeting.Fill.Paused.%'")) {
        $k = "$($s.Name)".Substring('Targeting.Fill.Paused.'.Length).ToLowerInvariant(); if ($out[$k]) { $out[$k].FillPaused = ("$($s.Value)" -eq 'true') }
    }
    $out
}

function Test-EpsTgtEpsMade {
    # PURE. An EPS-made group: its description carries the EPS:<definition> tag Entra Policy Suite writes when it creates one (2.1.99)
    param([string]$Description, [string]$EpsTag)
    [bool]("$EpsTag" -or "$Description" -match '(?<![A-Za-z0-9])EPS:[A-Za-z0-9]')
}

function Get-EpsTgtDeleteConfirmText {
    # PURE. What a person types to confirm a delete: one group = its name exactly; several = "delete <n> groups"; '' = nothing to confirm
    param([string[]]$Names = @())
    $n = @($Names | Where-Object { "$_" })
    if ($n.Count -ne @($Names).Count -or -not $n.Count) { return '' }
    if ($n.Count -eq 1) { "$($n[0])" } else { "delete $($n.Count) groups" }
}

function Test-EpsTgtDeleteConfirm {
    <# PURE. 2.1.110 review round 1 (LOW 7): is -Typed (what the PERSON typed, sent in every part) the confirmation of this part?
       Yes when it is the part's own text (-Want: one group = its name; several = "delete <n> groups"), or - for a plan sent in
       parts - exactly "delete <Total> groups" with -Total the whole selection, larger than this part (-Count) and at least 2. #>
    param([string]$Typed, [string]$Want, [int]$Count, [int]$Total = 0)
    if (-not "$Typed" -or -not "$Want") { return $false }
    if ("$Typed" -ceq "$Want") { return $true }
    [bool]($Total -ge 2 -and $Total -gt $Count -and $Total -le 100000 -and "$Typed" -ceq "delete $Total groups")
}

function Test-EpsTgtPartTotal {
    <# PURE. gate round 4 (reviewer A, LOW 1): -Total names the WHOLE selection of a plan sent in parts only when it is larger than
       this part (-Count) and at least 2 - then the part's plan carries it in its Expected and its confirm text is "delete <Total>
       groups"; a one-part plan keeps its own text (one group: its name). The engine plans again with the request's total, so a
       total the page did not plan with gives another Expected and is refused. #>
    param([int]$Total, [int]$Count)
    [bool]($Total -ge 2 -and $Total -gt $Count -and $Total -le 100000)
}

function Get-EpsTgtLinkText {
    # PURE. A group's links in plain words: "CA: CA100 Admins MFA (include); Intune: Windows baseline (exclude)"
    param([object[]]$Links = @())
    (@($Links | Where-Object { $_ } | ForEach-Object { "$($_.Kind): $($_.Name) ($($_.Slot))" }) -join '; ')
}

# ---- GROUPS-MENU-1: delete ---------------------------------------------------------------------------------------------------
function Get-EpsTgtGroupDeletePlan {
    <# SQL READ (the web's plan AND the engine's check again). Deleting -GroupObjectIds: each must be an EPS-made group (the EPS: tag),
       not the break-glass group, and used by NOTHING in the last read (no CA policy, no Intune assignment - each use named). All or
       nothing: one refused group refuses the plan. -> @{ Ok; Reasons; Items = @(@{ Id; Name; Ok; Reason }); Expected; ConfirmText } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$GroupObjectIds, [int]$Total = 0)
    $ids = @($GroupObjectIds | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $why = [System.Collections.Generic.List[string]]::new()
    if (-not $ids.Count -or $ids.Count -gt $script:EpsTgtOpsMax) { $why.Add("1 to $script:EpsTgtOpsMax groups at once") }
    $g = Get-EpsTgtOpsGroups -ConnectionString $ConnectionString -GroupIds $ids
    $items = @(foreach ($id in $ids) {
        $r = $g[$id]; $no = $null
        if (-not $r) { $no = 'not in the last read of the targeting groups - read them again' }
        elseif (-not (Test-EpsTgtEpsMade -Description $r.Description -EpsTag $r.EpsTag)) { $no = 'not made by Entra Policy Suite (no EPS: tag in its description) - delete it in Microsoft Entra if it should go' }
        elseif ((Get-EpsTgtGroupProtection -ConnectionString $ConnectionString -GroupObjectId $id).BreakGlass) { $no = 'the break-glass group is never deleted here' }
        elseif ($r.Links.Count) { $no = "in use - $(Get-EpsTgtLinkText $r.Links). Move or remove those first" }
        @{ Id = $id; Name = $(if ($r) { $r.Name } else { $id }); Ok = -not $no; Reason = "$no"; Type = $(if ($r) { $r.GroupType } else { '' }); Members = $(if ($r) { $r.Members } else { $null }) }
    })
    foreach ($i in $items) { if (-not $i.Ok) { $why.Add("$($i.Name): $($i.Reason)") } }
    @{ Ok = -not $why.Count; Reasons = @($why); Items = $items; Expected = (Get-EpsTgtOpsHash -Lines @(@($items | ForEach-Object { "delete|$($_.Id)|$($_.Name)" }) + @(if (Test-EpsTgtPartTotal -Total $Total -Count @($items).Count) { "total|$Total" })))
       ConfirmText = $(if (Test-EpsTgtPartTotal -Total $Total -Count @($items).Count) { "delete $Total groups" } else { Get-EpsTgtDeleteConfirmText -Names @($items | ForEach-Object { "$($_.Name)" }) }) }
}

function Test-EpsTgtGroupGone {
    # ENGINE. The read back of a delete: the group is not found by its id any more ($true), still there ($false)
    param([Parameter(Mandatory)][string]$Id)
    try { [void](Get-EpsGroupReadBackById -Id $Id -Waits @()); $false } catch { if ("$_" -match '(?i)404|ResourceNotFound|does not exist|not found') { $true } else { throw } }
}

function Get-EpsTgtCaPoliciesUsingGroup {
    # ENGINE (Graph READ). The Conditional Access policies that name -Id in an include / exclude group list NOW (the live check of a delete)
    param([Parameter(Mandatory)][string]$Id)
    @(Invoke-EpsGraph -Path 'v1.0/identity/conditionalAccess/policies?$select=id,displayName,conditions' -All | Where-Object {
        $u = $_.conditions.users; @(@($u.includeGroups) + @($u.excludeGroups) | Where-Object { "$_" -ieq $Id }).Count } | ForEach-Object { "$($_.displayName)" })
}

# 2.1.104 (Invardia 2026-12-07, fail closed refined): a tenant PROVEN to have no Intune has no Intune use - proven = the tenant's
# licences (Graph subscribedSkus, the engine's Organization.Read.All) were READ, at least one SKU came back, and no SKU carries an
# Intune service plan (any INTUNE_* plan, whatever its state - the widest reading). A read that fails is NEVER "no use".
$script:EpsTgtNoIntuneText = 'this tenant has no Intune - no Intune use to check'
function Test-EpsTgtNoIntunePlan {
    # PURE. subscribedSkus rows (skuPartNumber, servicePlans [{ servicePlanName }]) -> $true only when they PROVE no Intune
    param([AllowNull()][object[]]$Skus)
    $s = @($Skus | Where-Object { $_ })
    if (-not $s.Count) { return $false }   # nothing read is no proof
    -not @($s | ForEach-Object { @($_.servicePlans) } | Where-Object { $_ -and "$($_.servicePlanName)" -match '(?i)^INTUNE' }).Count
}
function Test-EpsTgtTenantWithoutIntune {
    # ENGINE (Graph READ). $true only when the tenant's licences were read and prove no Intune; a failed read = $false. Never throws.
    try { Test-EpsTgtNoIntunePlan -Skus @(Invoke-EpsGraph -Path 'v1.0/subscribedSkus?$select=skuPartNumber,servicePlans' -All) } catch { $false }
}

function Get-EpsTgtIntuneUsingGroup {
    <# ENGINE (Graph READ, 2.1.104 review leftover (d)). The Intune objects that assign -Id (include or exclude) NOW - every type the
       targeting sync reads ($script:EpsTgtIntuneParts: the same paths and the same read rights, nothing new). Never throws:
       @{ Read; Uses = @('<name> (<type>)'); Reason }. A type that cannot be read = Read $false (the delete stops: fail closed). #>
    param([Parameter(Mandatory)][string]$Id)
    # PROVEN no Intune (the licences read, no Intune plan) = no Intune use; anything else reads Intune, and a read error refuses
    if (Test-EpsTgtTenantWithoutIntune) { return @{ Read = $true; Uses = @(); NoIntune = $true; Reason = $script:EpsTgtNoIntuneText } }
    if (-not $script:EpsTgtIntuneParts) { return @{ Read = $false; Uses = @(); Reason = 'the Intune object types are not known in this component' } }
    $hits =[System.Collections.Generic.List[string]]::new()
    $stOf = { param($er) $m = [regex]::Match("$($er.Exception.Message)$er", '-> (\d{3}):'); if ($m.Success) { [int]$m.Groups[1].Value } else { 0 } }   # as Get-EpsTgtGraphStatus (EPS-TgtSync)
    foreach ($p0 in @($script:EpsTgtIntuneParts)) {
        $part = $p0
        try {
            $objs = @(try { Invoke-EpsGraph -Path $part.Path -All } catch {
                    # a collection that cannot $expand its assignments is read without, then per object (as the sync does)
                    if ((& $stOf $_) -eq 400 -and $part.Path -match '\$expand=assignments') { $part = @{} + $part; $part.Assign = ($part.Path -replace '\?.*$', '') + '/{id}/assignments'; Invoke-EpsGraph -Path (($part.Path -replace '[&?]\$expand=assignments', '') -replace '\?$', '') -All } else { throw } })
            foreach ($o in $objs) {
                if (-not $o) { continue }
                $as = if ($part.Assign) { @(Invoke-EpsGraph -Path ($part.Assign -replace '\{id\}', "$($o.id)") -All) } else { @($o.assignments) }
                if (@($as | Where-Object { $_ -and "$($_.target.groupId)" -ieq $Id }).Count) { $hits.Add("$(if ("$($o.displayName)") { "$($o.displayName)" } else { "$($o.name)" }) ($($p0.Part))") }
            }
        } catch {
            $st = & $stOf $_
            return @{ Read = $false; Uses = @($hits); Reason = "Intune $($p0.Part): $(if ($st -in 401, 403) { "not readable, it needs $($p0.Right)" } else { "HTTP $st" })" }
        }
    }
    @{ Read = $true; Uses = @($hits); Reason = '' }
}

function Get-EpsTgtGroupOtherUse {
    <# ENGINE (Graph READ, 2.1.110 review round 1 MEDIUM 3). Why the not-linked delete must REFUSE (skip, reported) group -Id besides
       Conditional Access and Intune, read LIVE - or '' when nothing else uses it: it is a member of another group (memberOf not
       empty - nested), it hands out licences (assignedLicenses not empty), or it holds app role assignments (an app access).
       A read that fails is never "not used": the group is refused with what could not be read. Never throws. #>
    param([Parameter(Mandatory)][string]$Id)
    $why = { param($what, $er) "its $what could not be read now ($((("$($er.Exception.Message)") -split '->')[-1].Trim())) - a group is deleted only when nothing uses it, read live" }
    try { $mo = @(Invoke-EpsGraph -Path "v1.0/groups/$Id/memberOf?`$select=id,displayName" -All | Where-Object { $_ }) } catch { return (& $why 'group memberships' $_) }
    # gate round 4 (reviewer A, LOW 2): memberOf lists administrative units too - only a #microsoft.graph.group is "nested in
    # another group"; an administrative unit is named as such; any other entry is named as what it is. Each one is still a use: refused.
    if ($mo.Count) {
        $nm = { param($l) @($l | Select-Object -First 5 | ForEach-Object { if ("$($_.displayName)") { "$($_.displayName)" } else { "$($_.id)" } }) -join ', ' }
        $typeOf = { param($x) "$(if ($x -is [System.Collections.IDictionary]) { $x['@odata.type'] } else { $x.'@odata.type' })" }
        $grp = @($mo | Where-Object { (& $typeOf $_) -eq '#microsoft.graph.group' }); $au = @($mo | Where-Object { (& $typeOf $_) -eq '#microsoft.graph.administrativeUnit' })
        $oth = @($mo | Where-Object { (& $typeOf $_) -notin '#microsoft.graph.group', '#microsoft.graph.administrativeUnit' })
        $parts = @(if ($grp.Count) { "it is a member of $($grp.Count) other group(s) (nested): $(& $nm $grp)" }
                   if ($au.Count) { "it is in $($au.Count) administrative unit(s): $(& $nm $au)" }
                   if ($oth.Count) { "it is a member of $($oth.Count) other directory object(s): $(& $nm $oth)" })
        return ($parts -join '; ')
    }
    try { $lic = @((Invoke-EpsGraph -Path "v1.0/groups/$Id`?`$select=id,assignedLicenses").assignedLicenses | Where-Object { $_ }) } catch { return (& $why 'licences' $_) }
    if ($lic.Count) { return "it assigns $($lic.Count) licence(s) to its members" }
    try { $ara = @(Invoke-EpsGraph -Path "v1.0/groups/$Id/appRoleAssignments?`$select=id,resourceDisplayName" -All | Where-Object { $_ }) } catch { return (& $why 'app role assignments' $_) }
    if ($ara.Count) { return "it gives access to $($ara.Count) app(s) (app role assignments): $(@($ara | Select-Object -First 5 | ForEach-Object { "$($_.resourceDisplayName)" } | Select-Object -Unique) -join ', ')" }
    ''
}

function Invoke-EpsTgtGroupDelete {
    <# ENGINE (POST /api/targeting/groups/delete, a SuperAdmin's signed request). The plan again (-Expected, -Confirm: the typed name or
       "delete <n> groups"), then ONE group at a time: the package role, read LIVE by id (still the EPS-made group of that name), no CA
       policy names it NOW, the BACKUP (its definition and member ids, journaled BEFORE the delete - no backup, no delete), the DELETE
       (Set-EpsTargetingGroupObject), the read back (not found), the snapshot rows dropped, journaled. Stops at the first failure. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string[]]$GroupObjectIds, [Parameter(Mandatory)][string]$Confirm, [Parameter(Mandatory)][string]$Expected,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation, [int]$ConfirmTotal = 0, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a group is deleted only in the engine, from a signed request' } }
    if ($AppRole -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'deleting a group needs the Entra Policy Suite SuperAdmin role' } }
    $pl = Get-EpsTgtGroupDeletePlan -ConnectionString $ConnectionString -GroupObjectIds $GroupObjectIds -Total $ConfirmTotal
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    if ("$Expected" -ne "$($pl.Expected)") { return @{ Result = 'changed'; Reason = 'the groups are not the ones in your plan any more' } }
    # review round 1 (LOW 7): the PERSON's typing is checked for this part (a plan sent in parts: "delete <whole count> groups")
    if (-not (Test-EpsTgtDeleteConfirm -Typed $Confirm -Want "$($pl.ConfirmText)" -Count @($pl.Items).Count)) { return @{ Result = 'refused'; Reason = "the confirmation does not match (type: $($pl.ConfirmText))" } }
    $done = [System.Collections.Generic.List[string]]::new()
    foreach ($it in @($pl.Items)) {
        $stop = $null
        try {
            $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'group.delete' -GroupObjectId $it.Id -AppRole $AppRole
            if (-not $chk.Allowed) { $stop = $chk.Reason }
            else {
                $g = Get-EpsGroupReadBackById -Id $it.Id -Waits @()
                if ("$($g.displayName)" -cne "$($it.Name)") { $stop = "it is named $($g.displayName) in the tenant now - read the groups again" }
                elseif (-not (Test-EpsTgtEpsMade -Description "$($g.description)")) { $stop = 'its description has no EPS: tag in the tenant now' }
                else {
                    $uses = @(Get-EpsTgtCaPoliciesUsingGroup -Id $it.Id)
                    if ($uses.Count) { $stop = "a Conditional Access policy names it now: $($uses -join ', ')" }
                    # 2.1.104 (review leftover (d) of 2.1.103): Intune is read LIVE again too - never only the last sync
                    elseif (-not ($iu = Get-EpsTgtIntuneUsingGroup -Id $it.Id).Read) { $stop = "its Intune assignments could not be read now ($($iu.Reason)) - a group is deleted only when nothing uses it, read live" }
                    elseif (@($iu.Uses).Count) { $stop = "an Intune assignment names it now: $(@($iu.Uses | Select-Object -First 10) -join ', ')$(if (@($iu.Uses).Count -gt 10) { ', ...' })" }
                    else {
                        $mem = @(Invoke-EpsGraph -Path "v1.0/groups/$($it.Id)/members?`$select=id" -All | ForEach-Object { "$($_.id)" })
                        $bk = [ordered]@{ id = "$($g.id)"; displayName = "$($g.displayName)"; description = "$($g.description)"; mailNickname = "$($g.mailNickname)"; groupTypes = @($g.groupTypes)
                            membershipRule = "$($g.membershipRule)"; membershipRuleProcessingState = "$($g.membershipRuleProcessingState)"; members = $mem }
                        # the BACKUP first (no backup, no delete): the group as it is, journaled
                        $p0 = New-EpsJournalParameters -Actor $Actor -Entity 'TgtGroup' -Key $it.Id -Action 'Backup' -Before ($bk | ConvertTo-Json -Compress -Depth 5) -After ([ordered]@{ before = 'delete'; reason = $Reason } | ConvertTo-Json -Compress)
                        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p0 -Query (Get-EpsJournalSql))
                        & $Log 'Info' "delete group $($it.Name) ($($it.Id)), requested by $Actor"
                        Set-EpsTargetingGroupObject -Id $it.Id -Delete   # THE PIN: the Graph write lives in EPS-GroupWrite.ps1
                        if (-not (Test-EpsTgtGroupGone -Id $it.Id)) { $stop = 'read back: the group is still there' }
                        else {
                            $p1 = @{ g = $it.Id } + (New-EpsJournalParameters -Actor $Actor -Entity 'TgtGroup' -Key $it.Id -Action 'Delete' -Before ($bk | ConvertTo-Json -Compress -Depth 5) -After ([ordered]@{ deleted = $true; reason = $Reason } | ConvertTo-Json -Compress))
                            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p1 -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.TgtMemberSnap WHERE GroupObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g);
DELETE FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g);
$(Get-EpsJournalSql)
COMMIT;
"@)
                            $done.Add("$($it.Name)$(if ($iu.NoIntune) { " ($($iu.Reason))" })")   # 2.1.104: a tenant proven without Intune says so
                        }
                    }
                }
            }
        } catch { $e = (("$($_.Exception.Message)") -split '->')[-1].Trim(); if ($e -match '(?i)403|Authorization_RequestDenied|privilege') { $e += ' (the engine needs Group.ReadWrite.All - run the install again to grant it)' }; $stop = $e }
        if ($stop) {
            & $Log 'Warning' "delete $($it.Name): $stop - stopped"
            $left = @($pl.Items | Select-Object -Skip ($done.Count + 1) | ForEach-Object { $_.Name })
            $txt = "$(if ($done.Count) { "Deleted and read back: $($done -join '; '). " })Stopped at $($it.Name): $stop.$(if ($left.Count) { " Not deleted: $($left -join ', ')." })"
            return @{ Result = $(if ($done.Count) { 'partial' } else { 'failed' }); Text = $txt; Reason = "$($it.Name): $stop" }
        }
    }
    @{ Result = 'ok'; Text = "Deleted and read back: $($done -join '; '). Each group's definition and members are kept in the change journal."; After = @{ deleted = @($done) } }
}

# ---- GROUPS-MENU-1: pause / resume -----------------------------------------------------------------------------------------
function Get-EpsTgtGroupPausePlan {
    <# SQL READ. Pause (-State Paused) or resume (-State On) -GroupObjectIds: a Dynamic group = its rule processing in Entra
       (membershipRuleProcessingState; the group, its rule and members are kept); an Assigned group Entra Policy Suite fills (an Auto
       mode) = EPS stops / starts filling it (Targeting.Fill.Paused.<group>); a Manual group = nothing fills it (refused). The
       break-glass group: a SuperAdmin's. -RequireUnused (the move's step 4): only a group no policy / Intune object uses any more.
       -> @{ Ok; Reasons; Items = @(@{ Id; Name; How = rule | fill | skip | refused; Ok; Reason; Before; After }); Expected } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$GroupObjectIds, [Parameter(Mandatory)][ValidateSet('Paused', 'On')][string]$State, [string]$AppRole, [bool]$RequireUnused)
    $ids = @($GroupObjectIds | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $why = [System.Collections.Generic.List[string]]::new()
    if (-not $ids.Count -or $ids.Count -gt $script:EpsTgtOpsMax) { $why.Add("1 to $script:EpsTgtOpsMax groups at once") }
    $g = Get-EpsTgtOpsGroups -ConnectionString $ConnectionString -GroupIds $ids
    $items = @(foreach ($id in $ids) {
        $r = $g[$id]; $no = $null; $how = 'skip'; $before = ''
        if (-not $r) { $no = 'not in the last read of the targeting groups - read them again' }
        elseif ($r.Unmanaged) { $no = 'an unmanaged group (its name does not follow a package) is never touched' }
        elseif ((Get-EpsTgtGroupProtection -ConnectionString $ConnectionString -GroupObjectId $id).BreakGlass -and $AppRole -ne 'SuperAdmin') { $no = 'the break-glass group is paused or resumed only by a SuperAdmin' }
        elseif ($RequireUnused -and $State -eq 'Paused' -and $r.Links.Count) { $no = "still used - $(Get-EpsTgtLinkText $r.Links). Migrate it first (step 3)" }
        elseif ($r.GroupType -eq 'Dynamic') { $how = 'rule'; $before = $(if ($r.Processing) { $r.Processing } else { 'On' }); if ($before -eq $State) { $how = 'skip' } }
        elseif ($r.Mode -match '^Auto') { $how = 'fill'; $before = $(if ($r.FillPaused) { 'Paused' } else { 'On' }); if ($before -eq $State) { $how = 'skip' } }
        else { $no = 'a Manual group: nobody but a person fills it - nothing to pause' }
        @{ Id = $id; Name = $(if ($r) { $r.Name } else { $id }); How = $(if ($no) { 'refused' } else { $how }); Ok = -not $no; Reason = "$no"; Before = $before; After = $(if ($no) { $before } else { $State }); Used = $(if ($r) { Get-EpsTgtLinkText $r.Links } else { '' }) }
    })
    foreach ($i in $items) { if (-not $i.Ok) { $why.Add("$($i.Name): $($i.Reason)") } }
    if (-not @($items | Where-Object { $_.How -in 'rule', 'fill' }).Count -and -not $why.Count) { $why.Add("every group is $(if ($State -eq 'Paused') { 'paused' } else { 'running' }) already - nothing to change") }
    @{ Ok = -not $why.Count; Reasons = @($why); Items = $items; Expected = (Get-EpsTgtOpsHash -Lines @($items | ForEach-Object { "pause|$($_.Id)|$($_.How)|$($_.Before)|$State" })) }
}

function Invoke-EpsTgtGroupPause {
    <# ENGINE (POST /api/targeting/groups/pause, an Admin's signed request; the move's step 4 with -RequireUnused). The plan again
       (-Expected), then ONE group at a time: the package role ('group.pause' = Manager), a Dynamic group's rule processing PATCHed
       (Set-EpsTargetingGroupObject) and read back by id, or EPS's filling of an Assigned group switched (Targeting.Fill.Paused.<group>,
       journaled; the membership engine's Get-EpsTgtKillReason holds a paused group's writes). A resume of the filling asks part A's
       guard set first (Get-EpsTgtFillGuardHook). Journaled. Stops at the first failure. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string[]]$GroupObjectIds, [Parameter(Mandatory)][ValidateSet('Paused', 'On')][string]$State, [Parameter(Mandatory)][string]$Expected, [bool]$RequireUnused,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a group is paused or resumed only in the engine, from a signed request' } }
    $pl = Get-EpsTgtGroupPausePlan -ConnectionString $ConnectionString -GroupObjectIds $GroupObjectIds -State $State -AppRole $AppRole -RequireUnused $RequireUnused
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    if ("$Expected" -ne "$($pl.Expected)") { return @{ Result = 'changed'; Reason = 'the groups are not as in your plan any more - open the plan again' } }
    $fill = @($pl.Items | Where-Object { $_.How -eq 'fill' } | ForEach-Object { $_.Id })
    if ($State -eq 'On' -and $fill.Count) { $h = Get-EpsTgtFillGuardHook -ConnectionString $ConnectionString -GroupObjectIds $fill -Action 'fill.resume'; if ($h) { return @{ Result = 'refused'; Reason = "the guard set holds it: $h" } } }
    $done = [System.Collections.Generic.List[string]]::new()
    foreach ($it in @($pl.Items | Where-Object { $_.How -in 'rule', 'fill' })) {
        $stop = $null
        try {
            $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'group.pause' -GroupObjectId $it.Id -AppRole $AppRole
            if (-not $chk.Allowed) { $stop = $chk.Reason }
            elseif ($it.How -eq 'rule') {
                & $Log 'Info' "group $($it.Name): rule processing $($it.Before) -> $State (requested by $Actor)"
                Set-EpsTargetingGroupObject -Id $it.Id -Patch ([ordered]@{ membershipRuleProcessingState = $State })   # THE PIN
                $g = Get-EpsGroupReadBackById -Id $it.Id -Waits @()
                if ("$($g.membershipRuleProcessingState)" -ne $State) { $stop = "read back: its rule processing is $($g.membershipRuleProcessingState)" }
                else {
                    $p = @{ g = $it.Id; s = $State } + (New-EpsJournalParameters -Actor $Actor -Entity 'TgtGroup' -Key $it.Id -Action 'Update' -Before (@{ membershipRuleProcessingState = $it.Before } | ConvertTo-Json -Compress) -After ([ordered]@{ membershipRuleProcessingState = $State; reason = $Reason } | ConvertTo-Json -Compress))
                    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query "SET XACT_ABORT ON; BEGIN TRAN; UPDATE eps.TgtGroupSnap SET ProcessingState = @s WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g); $(Get-EpsJournalSql) COMMIT;")
                    $done.Add("$($it.Name): rule $(if ($State -eq 'Paused') { 'paused' } else { 'resumed' })")
                }
            } else {
                Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name "Targeting.Fill.Paused.$($it.Id)" -Value $(if ($State -eq 'Paused') { 'true' } else { 'false' }) -Actor $Actor -Reason $Reason
                $done.Add("$($it.Name): Entra Policy Suite $(if ($State -eq 'Paused') { 'stopped' } else { 'starts' }) filling it")
            }
        } catch { $e = (("$($_.Exception.Message)") -split '->')[-1].Trim(); if ($e -match '(?i)403|Authorization_RequestDenied|privilege') { $e += ' (the engine needs Group.ReadWrite.All - run the install again to grant it)' }; $stop = $e }
        if ($stop) { & $Log 'Warning' "pause $($it.Name): $stop - stopped"; return @{ Result = $(if ($done.Count) { 'partial' } else { 'failed' }); Text = "$(if ($done.Count) { "Done and read back: $($done -join '; '). " })Stopped at $($it.Name): $stop."; Reason = "$($it.Name): $stop" } }
    }
    @{ Result = 'ok'; Text = "Done and read back: $($done -join '; ').$(if ($State -eq 'On' -and @($pl.Items | Where-Object { $_.How -eq 'rule' }).Count) { ' Entra evaluates a resumed rule again: its members can change over the next hours.' })"; After = @{ state = $State; groups = @($done) } }
}

# ---- TARGETING-PREFIX-MIGRATE: apply the renames -----------------------------------------------------------------------------
function Get-EpsTgtGroupRenamePlan {
    <# SQL READ. The rename preview (Get-EpsTgtRenamePreview) made an operator's plan: the rows it can rename (-GroupObjectIds: only
       these; none = all), each old name -> new name. Kept (not renamed, the reason said): a name Conditional Access finds by its
       NAME (the managed CA groups of the adopted templates, the break-glass group - rename those there first), and a row the
       preview cannot rename. CA policies and Intune assignments name groups by their object id: a rename changes no targeting.
       -> @{ Ok; Reasons; Items = @(@{ Id; Name; NewName; NewPrefix; Ok; Reason }); Expected; Note } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PackageId, [string[]]$GroupObjectIds = @())
    $pv = Get-EpsTgtRenamePreview -ConnectionString $ConnectionString -Package $PackageId
    $want = @($GroupObjectIds | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() })
    $byName = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    try { foreach ($n in @((Get-EpsManagedGroups -ConnectionString $ConnectionString).Groups.Keys)) { [void]$byName.Add("$n") } } catch { }
    $items = @(foreach ($r in @($pv.rows)) {
        $id = "$($r.objectId)".ToLowerInvariant(); if ($want.Count -and $want -notcontains $id) { continue }
        $no = if (-not $r.ok) { "$($r.reason)" } elseif ((Get-EpsTgtGroupProtection -ConnectionString $ConnectionString -GroupObjectId $id).BreakGlass) { 'the break-glass group keeps its name (Conditional Access finds it by its name)' }
              elseif ($byName.Contains("$($r.name)")) { 'Conditional Access > Groups finds this group by its name (an adopted template uses it) - it keeps its name here' } else { $null }
        @{ Id = $id; Name = "$($r.name)"; NewName = "$($r.newName)"; NewPrefix = "$($r.targetPrefix)"; Ok = -not $no; Reason = "$no" }
    })
    $why = [System.Collections.Generic.List[string]]::new()
    if (-not @($items | Where-Object { $_.Ok }).Count) { $why.Add($(if ($items.Count) { 'no group of this selection can take the new name - see each reason' } else { 'every group is on the target prefix already - nothing to rename' })) }
    @{ Ok = -not $why.Count; Reasons = @($why); Items = $items; TargetPrefix = "$($pv.targetPrefix)"
       Expected = (Get-EpsTgtOpsHash -Lines @($items | Where-Object { $_.Ok } | ForEach-Object { "rename|$($_.Id)|$($_.Name)|$($_.NewName)" }))
       Note = 'Conditional Access policies and Intune assignments name a group by its object id, never by its name: a rename changes no policy and no assignment.' }
}

function Invoke-EpsTgtGroupRename {
    <# ENGINE (POST /api/targeting/packages/{pkg}/rename, a SuperAdmin's signed request). The plan again (-Expected), then ONE group
       at a time: the package role, read LIVE by id (still the old name), the new name still free (Get-EpsGroupByName), the PATCH of
       displayName (Set-EpsTargetingGroupObject), the read back by id, the snapshot name / prefix updated, journaled. Stops at the
       first failure. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PackageId, [string[]]$GroupObjectIds = @(), [Parameter(Mandatory)][string]$Expected,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'groups are renamed only in the engine, from a signed request' } }
    if ($AppRole -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'renaming groups needs the Entra Policy Suite SuperAdmin role' } }
    $pl = Get-EpsTgtGroupRenamePlan -ConnectionString $ConnectionString -PackageId $PackageId -GroupObjectIds $GroupObjectIds
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    if ("$Expected" -ne "$($pl.Expected)") { return @{ Result = 'changed'; Reason = 'the names are not the ones in your plan any more - open the plan again' } }
    $done = [System.Collections.Generic.List[string]]::new()
    foreach ($it in @($pl.Items | Where-Object { $_.Ok })) {
        $stop = $null
        try {
            $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'group.rename' -GroupObjectId $it.Id -AppRole $AppRole
            if (-not $chk.Allowed) { $stop = $chk.Reason }
            else {
                $g = Get-EpsGroupReadBackById -Id $it.Id -Waits @()
                if ("$($g.displayName)" -cne "$($it.Name)") { $stop = "it is named $($g.displayName) in the tenant now - read the groups again" }
                elseif (Get-EpsGroupByName -DisplayName "$($it.NewName)") { $stop = "a group named $($it.NewName) is in the tenant now" }
                else {
                    & $Log 'Info' "rename group $($it.Name) -> $($it.NewName) (requested by $Actor)"
                    Set-EpsTargetingGroupObject -Id $it.Id -Patch ([ordered]@{ displayName = "$($it.NewName)" })   # THE PIN
                    $b = Get-EpsGroupReadBackById -Id $it.Id -Waits @()
                    if ("$($b.displayName)" -cne "$($it.NewName)") { $stop = "read back: the group is named $($b.displayName)" }
                    else {
                        $p = @{ g = $it.Id; n = "$($it.NewName)"; px = "$($it.NewPrefix)" } + (New-EpsJournalParameters -Actor $Actor -Entity 'TgtGroup' -Key $it.Id -Action 'Update' -Before (@{ displayName = $it.Name } | ConvertTo-Json -Compress) -After ([ordered]@{ displayName = $it.NewName; reason = $Reason } | ConvertTo-Json -Compress))
                        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.TgtGroupSnap SET DisplayName = LEFT(@n, 256), Prefix = NULLIF(LEFT(@px, 40), N'') WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g);
UPDATE eps.TgtGroupInstance SET CurrentName = @n WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g);
$(Get-EpsJournalSql)
COMMIT;
"@)
                        $done.Add("$($it.Name) -> $($it.NewName)")
                    }
                }
            }
        } catch { $e = (("$($_.Exception.Message)") -split '->')[-1].Trim(); if ($e -match '(?i)403|Authorization_RequestDenied|privilege') { $e += ' (the engine needs Group.ReadWrite.All - run the install again to grant it)' }; $stop = $e }
        if ($stop) { & $Log 'Warning' "rename $($it.Name): $stop - stopped"; return @{ Result = $(if ($done.Count) { 'partial' } else { 'failed' }); Text = "$(if ($done.Count) { "Renamed and read back: $($done -join '; '). " })Stopped at $($it.Name): $stop."; Reason = "$($it.Name): $stop" } }
    }
    @{ Result = 'ok'; Text = "Renamed and read back: $($done -join '; '). $($pl.Note)"; After = @{ renamed = @($done) } }
}

# ---- MOVE-OFF-DYNAMIC-1 ------------------------------------------------------------------------------------------------------
function Get-EpsTgtMoveRecord {
    # SQL READ. The move's verify / accept records of each group: Targeting.Move.Verify.<id> and Targeting.Move.Accept.<id> (JSON)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $out = @{}
    foreach ($s in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Name, Value FROM eps.Setting WHERE Name LIKE N'Targeting.Move.%'")) {
        if ("$($s.Name)" -notmatch '^Targeting\.Move\.(Verify|Accept)\.([0-9a-fA-F-]{36})$') { continue }
        $k = $Matches[2].ToLowerInvariant(); $kind = $Matches[1]
        if (-not $out[$k]) { $out[$k] = @{} }
        $out[$k][$kind] = try { "$($s.Value)" | ConvertFrom-Json -AsHashtable } catch { $null }
    }
    $out
}

function Test-EpsTgtMoveReady {
    # PURE. A verified group is ready to move: EPS's members and the Dynamic group's are the same, or an Admin accepted exactly these differences
    param($Verify, $Accept)
    if (-not $Verify -or -not $Verify.computed) { return $false }
    if ($Verify.equal) { return $true }
    [bool]($Accept -and "$($Accept.hash)" -and "$($Accept.hash)" -eq "$($Verify.hash)")
}

function Get-EpsTgtMoveRows {
    <# SQL READ (GET /api/targeting/move). One row per managed Dynamic group (with a definition): its Assigned twin, the last verify
       (EPS's members vs the Dynamic group's, the differences), accepted or not, its CA / Intune links, the switches already made to
       the twin, the rule processing - and the step it is at: build (no twin) | verify | migrate (still used) | pause | done. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $dyn = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT CONVERT(NVARCHAR(36), ObjectId) AS ObjectId, DisplayName, PackageId, DefinitionId, ProcessingState, MemberCount, ExpectedCount FROM eps.TgtGroupSnap WHERE GroupType = N'Dynamic' AND Unmanaged = 0 AND DefinitionId IS NOT NULL ORDER BY DisplayName")
    $asg = @{}; foreach ($a in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT CONVERT(NVARCHAR(36), ObjectId) AS ObjectId, DisplayName, DefinitionId, MemberCount FROM eps.TgtGroupSnap WHERE GroupType = N'Assigned' AND Unmanaged = 0 AND DefinitionId IS NOT NULL")) { if (-not $asg["$($a.DefinitionId)"]) { $asg["$($a.DefinitionId)"] = $a } }
    $links = @{}; foreach ($l in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(36), ObjectId) AS ObjectId, TargetKind, TargetName, Role FROM eps.TgtLinkSnap')) { $k = "$($l.ObjectId)".ToLowerInvariant(); if (-not $links[$k]) { $links[$k] = [System.Collections.Generic.List[object]]::new() }; $links[$k].Add(@{ Kind = "$($l.TargetKind)"; Name = "$($l.TargetName)"; Slot = "$($l.Role)".ToLowerInvariant() }) }
    $moved = @{}; foreach ($s in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT CONVERT(NVARCHAR(36), s.FromObjectId) AS FromId, s.Status FROM eps.TgtSwitch s WHERE s.Kind = N'Switch' AND s.Status IN (N'Applied', N'NeedsDelegation', N'Prepared', N'AwaitingApproval') AND NOT EXISTS (SELECT 1 FROM eps.TgtSwitch r WHERE r.RollbackOfId = s.SwitchId AND r.Status = N'Applied')")) { $k = "$($s.FromId)".ToLowerInvariant(); if (-not $moved[$k]) { $moved[$k] = @{ Applied = 0; Waiting = 0 } }; if ("$($s.Status)" -eq 'Applied') { $moved[$k].Applied++ } else { $moved[$k].Waiting++ } }
    $rec = Get-EpsTgtMoveRecord -ConnectionString $ConnectionString
    # 2.1.110 TGT-TWINS-ALL-1: the engine's last own twin run, per group (created / not created and why / held)
    $auto = @{}; try { $aj = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $script:EpsTgtAutoTwinsKey -Default '')"; if ($aj) { $ax = $aj | ConvertFrom-Json -AsHashtable; foreach ($k in @($ax.groups.Keys)) { $auto["$k".ToLowerInvariant()] = $ax.groups[$k] } } } catch { }
    @(foreach ($d in $dyn) {
        $id = "$($d.ObjectId)".ToLowerInvariant(); $tw = $asg["$($d.DefinitionId)"]; $v = if ($rec[$id]) { $rec[$id].Verify }; $ac = if ($rec[$id]) { $rec[$id].Accept }
        $ready = Test-EpsTgtMoveReady -Verify $v -Accept $ac; $lk = @($links[$id] | Where-Object { $_ }); $mv = $moved[$id]
        $paused = "$($d.ProcessingState)" -eq 'Paused'
        $step = if (-not $tw) { 'build' } elseif (-not $ready -and $lk.Count) { 'verify' } elseif ($lk.Count) { 'migrate' } elseif (-not $paused) { 'pause' } else { 'done' }
        [pscustomobject]@{ objectId = $id; name = "$($d.DisplayName)"; packageId = "$($d.PackageId)"; definitionId = "$($d.DefinitionId)"; processingState = $(if ("$($d.ProcessingState)") { "$($d.ProcessingState)" } else { 'On' })
            members = $(if ($d.MemberCount -is [int]) { [int]$d.MemberCount }); expected = $(if ($d.ExpectedCount -is [int]) { [int]$d.ExpectedCount })
            twinObjectId = $(if ($tw) { "$($tw.ObjectId)".ToLowerInvariant() } else { '' }); twinName = $(if ($tw) { "$($tw.DisplayName)" } else { '' }); twinMembers = $(if ($tw -and $tw.MemberCount -is [int]) { [int]$tw.MemberCount })
            verifiedAtUtc = $(if ($v) { $v.atUtc }); verifyComputed = [bool]($v -and $v.computed); verifyEqual = [bool]($v -and $v.equal); verifyReason = $(if ($v) { "$($v.reason)" } else { '' })
            epsCount = $(if ($v) { $v.eps }); entraCount = $(if ($v) { $v.entra }); missing = $(if ($v) { $v.missing }); extra = $(if ($v) { $v.extra })
            missingSample = @(if ($v) { @($v.missingSample) }); extraSample = @(if ($v) { @($v.extraSample) }); diffHash = $(if ($v) { "$($v.hash)" } else { '' })
            accepted = [bool]($ac -and $v -and "$($ac.hash)" -eq "$($v.hash)"); acceptedBy = $(if ($ac) { "$($ac.by)" } else { '' }); ready = $ready
            usedBy = (Get-EpsTgtLinkText $lk); links = $lk.Count; moved = $(if ($mv) { $mv.Applied } else { 0 }); waiting = $(if ($mv) { $mv.Waiting } else { 0 }); step = $step
            autoTwin = "$(if ($auto[$id]) { $auto[$id].result })"; autoTwinText = "$(if ($auto[$id]) { $auto[$id].text })"; autoTwinAtUtc = $(if ($auto[$id]) { "$($auto[$id].atUtc)" }) }
    })
}

function Invoke-EpsTgtMoveVerify {
    <# ENGINE (POST /api/targeting/move/verify, an Admin's signed request; reads only). Per Dynamic group: its members read NOW from
       Entra (transitive: what a policy reaches) and the members Entra Policy Suite works out for its definition (Get-EpsTgtGroupFilter
       over the synced users / devices - FAIL CLOSED: an object without an attribute the filter reads = not computed, never "nobody"),
       the differences counted and named (the first 50 each way), stored as Targeting.Move.Verify.<group> (journaled). Nothing in the
       tenant changes. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string[]]$GroupObjectIds,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a verify runs only in the engine, from a signed request' } }
    $g = Get-EpsTgtOpsGroups -ConnectionString $ConnectionString -GroupIds $GroupObjectIds
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache
    $objs = @{}; $synced = @{}; foreach ($t in 'user', 'device') { $objs[$t] = @(Get-EpsTgtScopeObjects -ConnectionString $ConnectionString -Type $t); $synced[$t] = $objs[$t].Count }
    $cache = @{}; $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($id in @($GroupObjectIds | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)) {
        $r = $g[$id]
        if (-not $r -or $r.GroupType -ne 'Dynamic') { $lines.Add("$(if ($r) { $r.Name } else { $id }): not a managed Dynamic group - skipped"); continue }
        $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'preview' -GroupObjectId $id -AppRole $AppRole
        if (-not $chk.Allowed) { $lines.Add("$($r.Name): $($chk.Reason)"); continue }
        $def = $c.Definitions["$($r.DefinitionId)"]
        $tgt = if ($def -and "$($def.target)" -eq 'Device') { 'Device' } elseif ($def -and "$($def.target)" -eq 'Both') { 'Mixed' } else { 'User' }
        $rec = [ordered]@{ atUtc = [datetime]::UtcNow.ToString('o'); by = $Actor; computed = $false; equal = $false; eps = $null; entra = $null; missing = $null; extra = $null; missingSample = @(); extraSample = @(); hash = ''; reason = '' }
        try {
            $rule = "$((Invoke-EpsGraph -Path "v1.0/groups/$id`?`$select=membershipRule").membershipRule)"
            $ev = Get-EpsTgtGroupFilter -Definition $def -Content $c -Rule $rule -Target $tgt -Synced $synced -Cache $cache
            if (-not $ev.Ready) { throw "$($ev.Why)" }
            $want = @{}
            if ($ev.Filter) {
                foreach ($t in $(switch ($tgt) { 'Device' { @('device') } 'Mixed' { @('user', 'device') } default { @('user') } })) {
                    foreach ($o in $objs[$t]) {
                        if ($null -eq $o.Attr) { throw "a $t without its attributes ($($o.Name)) - not computed (fail closed)" }
                        $m = Test-EpsTgtMember -Filter $ev.Filter -Object $o.Attr -Detailed
                        if ($null -eq $m.Member) { throw "the $t attribute(s) $(@($m.Unavailable) -join ', ') are not read - not computed (fail closed)" }
                        if ($m.Member) { $want[$o.Id] = $o.Name }
                    }
                }
            }
            $have = @{}; foreach ($x in @(Get-EpsTgtLiveMembers -GroupObjectId $id -Transitive)) { $have["$($x.Id)".ToLowerInvariant()] = "$($x.Name)" }
            $miss = @($want.Keys | Where-Object { -not $have.ContainsKey($_) } | Sort-Object); $ext = @($have.Keys | Where-Object { -not $want.ContainsKey($_) } | Sort-Object)
            $rec.computed = $true; $rec.eps = $want.Count; $rec.entra = $have.Count; $rec.missing = $miss.Count; $rec.extra = $ext.Count; $rec.equal = -not ($miss.Count + $ext.Count)
            $rec.missingSample = @($miss | Select-Object -First 50 | ForEach-Object { "$($want[$_])" }); $rec.extraSample = @($ext | Select-Object -First 50 | ForEach-Object { "$($have[$_])" })
            $rec.hash = Get-EpsTgtOpsHash -Lines @(@($miss | ForEach-Object { "m|$_" }) + @($ext | ForEach-Object { "x|$_" }))
        } catch { $rec.reason = (("$($_.Exception.Message)") -split '->')[-1].Trim() }
        Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name "Targeting.Move.Verify.$id" -Value ($rec | ConvertTo-Json -Compress -Depth 4) -Actor $Actor -Reason $Reason
        $lines.Add("$($r.Name): $(if (-not $rec.computed) { "not computed - $($rec.reason)" } elseif ($rec.equal) { "the same $($rec.eps) member(s) - ready" } else { "Entra Policy Suite $($rec.eps), Entra $($rec.entra): $($rec.missing) only in Entra Policy Suite's, $($rec.extra) only in the Dynamic group" })")
        & $Log 'Info' "verify $($lines[-1])"
    }
    @{ Result = 'ok'; Text = "Verified (nothing in the tenant changed): $($lines -join '; ')." }
}

function Set-EpsTgtMoveAccept {
    # ENGINE (POST /api/targeting/move/accept, an Admin's signed request): the differences of the LAST verify of one Dynamic group are
    # accepted (-Expected = that verify's hash; a newer verify with other differences needs its own accept), recorded and journaled
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId, [Parameter(Mandatory)][string]$Expected,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'an accept is recorded only in the engine, from a signed request' } }
    if (-not "$Reason".Trim()) { $Reason = 'no reason given' }   # 2.1.111 NO-REASON-1 (owner 2026-12-09): a reason is never required; the audit stores "no reason given"
    $id = "$GroupObjectId".ToLowerInvariant()
    $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'move.accept' -GroupObjectId $id -AppRole $AppRole
    if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    $v = (Get-EpsTgtMoveRecord -ConnectionString $ConnectionString)[$id]; $v = if ($v) { $v.Verify }
    if (-not $v -or -not $v.computed) { return @{ Result = 'refused'; Reason = 'verify the group first (nothing to accept)' } }
    if ($v.equal) { return @{ Result = 'refused'; Reason = 'no difference to accept - the group is ready' } }
    if ("$Expected" -ne "$($v.hash)") { return @{ Result = 'changed'; Reason = 'the differences are not the ones you looked at (a newer verify) - look again' } }
    Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name "Targeting.Move.Accept.$id" -Value ([ordered]@{ hash = "$($v.hash)"; by = $Actor; atUtc = [datetime]::UtcNow.ToString('o'); missing = $v.missing; extra = $v.extra; reason = $Reason } | ConvertTo-Json -Compress) -Actor $Actor -Reason $Reason
    @{ Result = 'ok'; Text = "Accepted: $($v.missing) member(s) only in Entra Policy Suite's list and $($v.extra) only in the Dynamic group. The group is ready to move."; After = @{ hash = "$($v.hash)" } }
}

function Test-EpsTgtMoveBreakGlass {
    <# SQL READ (the plan) - framework GUARD-1.6: the break-glass lock-out guard (Test-EpsCaBreakGlassExclusion) on ONE policy AS IT
       WOULD BE after its -Slot group -FromGroupId is replaced by -ToGroupId, from the last read of the policy (eps.CaPolicy). A
       policy that is off or report-only cannot lock anyone out. The engine checks again on the LIVE policy (the CA policy edit of the switch path).
       -> @{ Ok; Text } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PolicyId, [Parameter(Mandatory)][ValidateSet('include', 'exclude')][string]$Slot, [Parameter(Mandatory)][string]$FromGroupId, [Parameter(Mandatory)][string]$ToGroupId, [switch]$Live)
    $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = "$PolicyId" } -Query "SELECT BodyJson, JSON_VALUE(ReviewJson, '$.templateId') AS TemplateId FROM eps.CaPolicy WHERE PolicyId = TRY_CONVERT(UNIQUEIDENTIFIER, @p)")[0]
    if (-not $row -or -not ($row.BodyJson -is [string])) { return @{ Ok = $false; Text = 'the policy is not in the last read - read the policies again' } }
    $after = "$($row.BodyJson)" | ConvertFrom-Json -AsHashtable -Depth 30
    $key = "$($Slot)Groups"
    if (-not $after.conditions -or -not $after.conditions.users) { return @{ Ok = $false; Text = 'the policy has no user conditions in the last read' } }
    $after.conditions.users[$key] = @(@($after.conditions.users[$key]) | ForEach-Object { if ("$_" -ieq $FromGroupId) { $ToGroupId } else { "$_" } })
    $names = @{}; foreach ($n in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(36), ObjectId) AS ObjectId, DisplayName FROM eps.TgtGroupSnap')) { $names["group|$("$($n.ObjectId)".ToLowerInvariant())"] = @{ Kind = 'group'; Name = "$($n.DisplayName)" } }
    $cat = Get-EpsCaTemplateCatalog
    # 2.1.128 BG-ID-STORE-1 v2 (review A BLOCKER): -Live (the engine's plan again and its check right before each switch) reads the
    # break-glass ids live; without it (the web app's plan) the stored ids
    $ctx = if ($Live) { Get-EpsCaContext -ConnectionString $ConnectionString -Names $names -Catalog $cat } else { Get-EpsCaContext -ConnectionString $ConnectionString -Names $names -Catalog $cat -NoGraph }
    $t = if ($row.TemplateId -is [string] -and $row.TemplateId) { $cat.ById["$($row.TemplateId)"] }
    $bg = Test-EpsCaBreakGlassExclusion -Policy $after -BreakGlass $ctx.BreakGlass -IsBreakGlassPolicy ([bool]($t -and $t.breakGlassPolicy))
    if ("$($after.state)" -in $script:EpsCaNoBlockStates -or $bg.Ok -eq $true) { return @{ Ok = $true; Text = "$(if ($bg.Text) { $bg.Text } else { 'the break-glass accounts stay out of it' })" } }
    @{ Ok = $false; Text = "the break-glass check refuses it: $($bg.Text)" }
}

function Get-EpsTgtMovePlan {
    <# SQL READ (the web's plan AND the engine's check again). -Step:
         twins    - the Assigned twin of each Dynamic group that has none (Get-EpsTgtCreatePlan, as "Create Assigned twin")
         migrate  - every CA policy / Intune assignment slot of each Dynamic group switched to its twin: the twin there, the group
                    READY (verify equal or accepted), each slot's switch preview from the last read (Get-EpsTgtSwitchPreview: an include
                    slot needs green parity, an exclude slot zero missing) and, for a CA policy, the break-glass guard on the result
         (rollback - the one-click bulk way back - removed 2.1.116, MIGRATE-PER-POLICY-ONLY-1; migrate needs -PolicyId)
       All or nothing: one refused group / slot refuses the plan. -> @{ Ok; Reasons; Items; Expected }
       -PolicyId (CA-MOVE-ACTION-1, 2.1.110: a CA policy row's "Move to its EPS group ..."): migrate only THAT Conditional Access
       policy's slots of the groups - the same checks, the same switch path; the policy must use the group. #>
    # 2.1.111 CA-USE-EPS-GROUPS-1 (owner 2026-12-09: "it must be possible to swtich easy between eps assigned vs. entra dynamics groups in
    # fx ca policy and intune config"): -TargetKind Intune = -PolicyId is an Intune object's id (its slots of the groups); -Step back = the
    # way back for ONE policy / Intune object (-PolicyId required): each EPS-filled twin in its slots replaced by its Dynamic group again -
    # the same switch preview (the Dynamic group's members against the twin's), the break-glass guard on a CA policy, refused while the
    # Dynamic group's rule is paused (it would hold stale members)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('twins', 'migrate', 'back')][string]$Step, [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$GroupObjectIds, [string]$PolicyId,
          [ValidateSet('CA', 'Intune')][string]$TargetKind = 'CA', [switch]$Live)
    $onlyPolicy = "$PolicyId".Trim().ToLowerInvariant()
    $ids = @($GroupObjectIds | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $why = [System.Collections.Generic.List[string]]::new(); $items = [System.Collections.Generic.List[object]]::new()
    # 2.1.133 CA-SWITCH-SCOPE-1: the slots of THIS policy being switched (@{ Slot; From; To }), for its users in scope before / after
    $pairs = [System.Collections.Generic.List[object]]::new(); $allAccepted = $true
    if (-not $ids.Count -or $ids.Count -gt $script:EpsTgtOpsMax) { $why.Add("1 to $script:EpsTgtOpsMax groups at once") }
    $rows = @{}; foreach ($r in @(Get-EpsTgtMoveRows -ConnectionString $ConnectionString)) { $rows["$($r.objectId)"] = $r }
    $g = Get-EpsTgtOpsGroups -ConnectionString $ConnectionString -GroupIds $ids
    $c = if ($Step -eq 'twins') { Get-EpsTgtContent -ConnectionString $ConnectionString }
    foreach ($id in $ids) {
        $r = $rows[$id]
        if (-not $r) { $why.Add("$(if ($g[$id]) { $g[$id].Name } else { $id }): not a managed Dynamic group with a definition"); continue }
        if ($Step -eq 'twins') {
            if ($r.twinObjectId) { $items.Add(@{ Kind = 'skip'; Group = $id; Name = $r.name; Text = "has its twin $($r.twinName)" }); continue }
            $d = $c.Definitions["$($r.definitionId)"]; if (-not $d) { $why.Add("$($r.name): its definition is not there"); continue }
            $cp = Get-EpsTgtCreatePlan -ConnectionString $ConnectionString -Definition $d -Content $c -GroupTypes @('Assigned')
            if (-not $cp.Ok) { $why.Add("$($r.name): $(@($cp.Reasons) -join '; ')"); continue }
            $items.Add(@{ Kind = 'twin'; Group = $id; Name = $r.name; DefinitionId = "$($r.definitionId)"; Expected = "$($cp.Expected)"; TwinName = (@($cp.Items | ForEach-Object { "$($_.Name)" }) -join ', '); Text = "creates $(@($cp.Items | ForEach-Object { $_.Name }) -join ', ') (Assigned, filled by Entra Policy Suite, used by nothing)" })
        } elseif ($Step -eq 'migrate') {
            # MIGRATE-PER-POLICY-ONLY-1 (2.1.116): a migrate is planned for ONE policy or Intune object only
            if (-not $onlyPolicy) { $why.Add('moving to the EPS groups is done per policy or Intune object (its Actions menu: Use EPS groups ...)'); break }
            if (-not $r.twinObjectId) { $why.Add("$($r.name): no Assigned twin yet (step 1)"); continue }
            if (-not $r.ready) { $why.Add("$($r.name): not ready yet - run step 2 (verify) or accept the differences"); continue }
            $lk = @($g[$id].Links)
            if ($onlyPolicy) {
                $lk = @($lk | Where-Object { $_.Kind -eq $TargetKind -and "$($_.TargetId)".ToLowerInvariant() -eq $onlyPolicy })
                if (-not $lk.Count) { $why.Add("$($r.name): this $(if ($TargetKind -eq 'CA') { 'policy' } else { 'Intune object' }) does not use the group any more (read the policies again)"); continue }
            }
            if (-not $lk.Count) { $items.Add(@{ Kind = 'skip'; Group = $id; Name = $r.name; Text = 'used by nothing any more' }); continue }
            if ($onlyPolicy) { if (-not $r.accepted) { $allAccepted = $false }; foreach ($l in $lk) { $pairs.Add(@{ Slot = "$($l.Slot)".ToLowerInvariant(); From = $id; To = "$($r.twinObjectId)".ToLowerInvariant() }) } }
            foreach ($l in $lk) {
                $tt = if ($l.Kind -eq 'Intune') { Get-EpsTgtWebIntuneType $l.TargetType } else { $null }
                if ($l.Kind -eq 'Intune' -and -not $tt) { $why.Add("$($r.name) in $($l.Name): this kind of Intune object cannot be switched by Entra Policy Suite"); continue }
                $ln = Get-EpsTgtWebLink -ConnectionString $ConnectionString -Kind $l.Kind -TargetId $l.TargetId -GroupObjectId $id
                if ($ln -and $ln.Error) { $why.Add("$($r.name) in $($l.Name): $($ln.Error)"); continue }
                $pv = Get-EpsTgtSwitchPreview -ConnectionString $ConnectionString -Kind $l.Kind -TargetId $l.TargetId -TargetType $tt -Slot $l.Slot -FromGroupId $id -ToGroupId $r.twinObjectId -FromSnapshot
                if (-not $pv.Ok) { $why.Add("$($r.name) in $($l.Name): $(@($pv.Reasons) -join '; ')"); continue }
                $bgText = ''
                if ($l.Kind -eq 'CA') { $bg = Test-EpsTgtMoveBreakGlass -ConnectionString $ConnectionString -PolicyId $l.TargetId -Slot $l.Slot -FromGroupId $id -ToGroupId $r.twinObjectId -Live:$Live; if (-not $bg.Ok) { $why.Add("$($r.name) in $($l.Name): $($bg.Text)"); continue }; $bgText = "$($bg.Text)" }
                $items.Add(@{ Kind = $l.Kind; Group = $id; Name = $r.name; Twin = $r.twinObjectId; TwinName = $r.twinName; TargetId = $l.TargetId; TargetName = $l.Name; Slot = $l.Slot; Expected = "$($pv.Expected)"; BreakGlass = $bgText
                    From = $id; To = $r.twinObjectId; Text = "$($l.Kind) $($l.Name): $($l.Slot) $($r.name) -> $($r.twinName)" })
            }
        } elseif ($Step -eq 'back') {
            # 2.1.111: the way back for ONE policy / Intune object - its EPS-filled twin replaced by the Dynamic group again
            if (-not $onlyPolicy) { $why.Add('going back to the Entra dynamic groups is done per policy or Intune object'); break }
            if (-not $r.twinObjectId) { $why.Add("$($r.name): it has no EPS group (twin) - nothing to go back from"); continue }
            if ("$($r.processingState)" -eq 'Paused') { $why.Add("needs: the rule of $($r.name) resumed (it is paused, so its members are not kept) - Resume it on Groups first"); continue }
            $tg = Get-EpsTgtOpsGroups -ConnectionString $ConnectionString -GroupIds @($r.twinObjectId)
            $lk = @(@($tg["$($r.twinObjectId)"].Links) | Where-Object { $_ -and $_.Kind -eq $TargetKind -and "$($_.TargetId)".ToLowerInvariant() -eq $onlyPolicy })
            if (-not $lk.Count) { $why.Add("$($r.twinName): this $(if ($TargetKind -eq 'CA') { 'policy' } else { 'Intune object' }) does not use the EPS group (read the policies again)"); continue }
            if (-not $r.accepted) { $allAccepted = $false }; foreach ($l in $lk) { $pairs.Add(@{ Slot = "$($l.Slot)".ToLowerInvariant(); From = "$($r.twinObjectId)".ToLowerInvariant(); To = $id }) }
            foreach ($l in $lk) {
                $tt = if ($l.Kind -eq 'Intune') { Get-EpsTgtWebIntuneType $l.TargetType } else { $null }
                if ($l.Kind -eq 'Intune' -and -not $tt) { $why.Add("$($r.twinName) in $($l.Name): this kind of Intune object cannot be switched by Entra Policy Suite"); continue }
                $ln = Get-EpsTgtWebLink -ConnectionString $ConnectionString -Kind $l.Kind -TargetId $l.TargetId -GroupObjectId $r.twinObjectId
                if ($ln -and $ln.Error) { $why.Add("$($r.twinName) in $($l.Name): $($ln.Error)"); continue }
                $pv = Get-EpsTgtSwitchPreview -ConnectionString $ConnectionString -Kind $l.Kind -TargetId $l.TargetId -TargetType $tt -Slot $l.Slot -FromGroupId $r.twinObjectId -ToGroupId $id -FromSnapshot
                if (-not $pv.Ok) { $why.Add("$($r.twinName) in $($l.Name): $(@($pv.Reasons) -join '; ')"); continue }
                $bgText = ''
                if ($l.Kind -eq 'CA') { $bg = Test-EpsTgtMoveBreakGlass -ConnectionString $ConnectionString -PolicyId $l.TargetId -Slot $l.Slot -FromGroupId $r.twinObjectId -ToGroupId $id -Live:$Live; if (-not $bg.Ok) { $why.Add("$($r.twinName) in $($l.Name): $($bg.Text)"); continue }; $bgText = "$($bg.Text)" }
                $items.Add(@{ Kind = $l.Kind; Group = $id; Name = $r.twinName; Twin = $id; TwinName = $r.name; TargetId = $l.TargetId; TargetName = $l.Name; Slot = $l.Slot; Expected = "$($pv.Expected)"; BreakGlass = $bgText
                    From = $r.twinObjectId; To = $id; Text = "$($l.Kind) $($l.Name): $($l.Slot) $($r.twinName) -> $($r.name)" })
            }
        }
    }
    # 2.1.133 CA-SWITCH-SCOPE-1 (owner 2026-12-14: "i feel the users in scope is missing in the switch + confidense that the count is ok
    # between before with entra dnamics to eps assigned"): the people this policy reaches through these groups now and after the switch
    # (included minus excluded, from the stored member lists). Not the same people = the switch WAITS (the web's plan and the engine's
    # check again alike) until the groups hold the same people, unless their differences were accepted on Move to EPS groups.
    # 2.1.133 build (1) review A (MEDIUM) + review B (BLOCKER, MAJOR): FAIL CLOSED - a member read that fails, or a group whose stored
    # member list is not whole (Get-EpsTgtScopeCompare -Counts: TgtGroupSnap.MemberCount from the move rows read above, no new query),
    # WAITS like a difference does; the way out is "Read the members again" on both groups (Verify now does not read the stored lists)
    $scope = $null
    if ($onlyPolicy -and $pairs.Count) {
        $cnt = @{}; $nms = @{}
        foreach ($rw in @($rows.Values)) { $k0 = "$($rw.objectId)".ToLowerInvariant(); $cnt[$k0] = $rw.members; $nms[$k0] = "$($rw.name)"; if ($rw.twinObjectId) { $k1 = "$($rw.twinObjectId)".ToLowerInvariant(); $cnt[$k1] = $rw.twinMembers; $nms[$k1] = "$($rw.twinName)" } }
        $readAgain = 'Read the members again on both groups (or wait for the next sync), then open the switch again'
        $scope = try { Get-EpsTgtMoveScope -ConnectionString $ConnectionString -Pairs @($pairs) -Counts $cnt -Names $nms } catch { $null }
        if (-not $scope) {
            $scope = [ordered]@{ known = $false; readFailed = $true; why = 'could not be read'; measure = 'inScope'; before = 0; after = 0; same = $false; more = 0; fewer = 0; moreNames = @(); fewerNames = @(); groups = @(Get-EpsTgtScopeGroups -Pairs @($pairs) -Names $nms) }
            $why.Add("the users in scope could not be read - it waits until they can: $readAgain")
        } elseif (-not $scope.known) {
            $why.Add("the users in scope are $($scope.why) - it waits until they are known: $readAgain")
        } elseif (-not $scope.same -and -not $allAccepted) {
            $what = if ($scope.measure -eq 'excluded') { 'excluded people' } else { 'users in scope' }
            # the stuck case (review B): the last verify found NO difference (so Move to EPS groups has nothing to accept) but the stored
            # lists differ - reading the members again is then the only way out, and it is said
            $canAccept = [bool]@($ids | Where-Object { $rows[$_] -and $rows[$_].verifyComputed -and -not $rows[$_].verifyEqual }).Count
            $acc = if ($canAccept) { ' - or accept the differences on Move to EPS groups' } else { ' (accepting is not offered: the last verify found no difference to accept, so reading the members again is the way out)' }
            $why.Add("the $what are not the same people: $($scope.before) now, $($scope.after) after ($($scope.more) more / $($scope.fewer) fewer) - it waits until both groups hold the same people: $readAgain$acc")
        }
    }
    if (-not $why.Count -and -not @($items | Where-Object { $_.Kind -ne 'skip' }).Count) { $why.Add('nothing to do for these groups') }
    @{ Ok = -not $why.Count; Reasons = @($why); Items = @($items); Scope = $scope; Expected = (Get-EpsTgtOpsHash -Lines @($items | ForEach-Object { "$Step|$($_.Kind)|$($_.Group)|$($_.TargetId)|$($_.Slot)|$($_.ChangeId)|$($_.Expected)" })) }
}

function Get-EpsTgtScopeCompare {
    <# PURE. 2.1.133 CA-SWITCH-SCOPE-1: the people ONE policy reaches through the groups being switched, now (From) and after (To) - the
       include slots' members minus the exclude slots' members, as the policy targets them; nested group objects left out. -Pairs:
       @(@{ Slot = include | exclude; From; To }); -Members: group id (lower case) -> @(@{ Id; Name; Type }). A policy whose switched
       groups are ALL in exclude slots is measured by the people excluded (measure 'excluded'). Known = every group's member list is
       there and not all of them are empty (no stored list = not known, never "0 = the same").
       2.1.133 build (1) review B (MAJOR): -Counts (group id -> TgtGroupSnap.MemberCount) - a group whose count is not there (null: over
       5,000 members or the count failed) or whose stored rows are not that count is NOT KNOWN (the same test as EPS-CaManage's known
       group); -Names (group id -> name) names it in why, and groups lists the pairs' groups for "Read the members again".
       -> [ordered]@{ known; measure (inScope | excluded); before; after; same; more; fewer; moreNames; fewerNames (sorted, -NameMax each); why; groups } #>
    param([object[]]$Pairs = @(), [hashtable]$Members = @{}, [int]$NameMax = 200, [hashtable]$Counts, [hashtable]$Names = @{})
    $known = [bool]@($Pairs).Count; $any = $false
    $short = [System.Collections.Generic.List[string]]::new(); $allZero = [bool]$Counts
    if ($Counts) {
        foreach ($gr in @(Get-EpsTgtScopeGroups -Pairs @($Pairs) -Names $Names)) {
            $c = $Counts[$gr.id]; $n = if ($Members.ContainsKey($gr.id)) { @($Members[$gr.id] | Where-Object { $_ }).Count } else { -1 }
            if ($null -eq $c -or "$c" -notmatch '^\d+$' -or ([int]"$c" -gt 0 -and $n -ne [int]"$c")) { $short.Add($gr.name) }
            if ($null -eq $c -or "$c" -ne '0') { $allZero = $false }
        }
    }
    $hasInc = [bool]@($Pairs | Where-Object { "$($_.Slot)" -ne 'exclude' }).Count
    $sets = @{}
    foreach ($key in 'From', 'To') {
        $inc = @{}; $exc = @{}
        foreach ($p in @($Pairs)) {
            $gid = "$($p[$key])".ToLowerInvariant()
            if (-not $Members.ContainsKey($gid)) { $known = $false; continue }
            foreach ($m in @($Members[$gid])) {
                if (-not $m -or "$($m.Type)" -eq 'group') { continue }
                $any = $true; $mid = "$($m.Id)".ToLowerInvariant(); $nm = if ("$($m.Name)") { "$($m.Name)" } else { $mid }
                if ("$($p.Slot)" -eq 'exclude') { $exc[$mid] = $nm } else { $inc[$mid] = $nm }
            }
        }
        $s = @{}
        if ($hasInc) { foreach ($k in $inc.Keys) { if (-not $exc.ContainsKey($k)) { $s[$k] = $inc[$k] } } } else { $s = $exc }
        $sets[$key] = $s
    }
    if (-not $any -and -not $allZero) { $known = $false }   # every count 0 (and no row) = truly empty groups: known, the same
    if ($short.Count) { $known = $false }
    $b = $sets['From']; $a = $sets['To']
    $more = @($a.Keys | Where-Object { -not $b.ContainsKey($_) } | ForEach-Object { $a[$_] } | Sort-Object)
    $fewer = @($b.Keys | Where-Object { -not $a.ContainsKey($_) } | ForEach-Object { $b[$_] } | Sort-Object)
    $why = if ($short.Count) { "not known yet - a member list is not stored for $($short -join ', ') (over 5,000 members or not read) - read the members again, then open the switch right after reading the members again" } elseif (-not $known) { 'not known yet - no member list is stored for these groups' } else { '' }
    [ordered]@{ known = $known; measure = $(if ($hasInc) { 'inScope' } else { 'excluded' }); before = $b.Count; after = $a.Count; same = ($known -and -not ($more.Count + $fewer.Count))
        more = $more.Count; fewer = $fewer.Count; moreNames = @($more | Select-Object -First $NameMax); fewerNames = @($fewer | Select-Object -First $NameMax)
        why = $why; groups = @(Get-EpsTgtScopeGroups -Pairs @($Pairs) -Names $Names) }
}

function Get-EpsTgtScopeGroups {
    # PURE. The groups of the pairs (each From, then each To; lower-case id, once) with their names - "Read the members again" reads each
    param([object[]]$Pairs = @(), [hashtable]$Names = @{})
    $seen = @{}
    @(foreach ($key in 'From', 'To') { foreach ($p in @($Pairs)) { $gid = "$($p[$key])".ToLowerInvariant(); if ($gid -and -not $seen.ContainsKey($gid)) { $seen[$gid] = 1; [ordered]@{ id = $gid; name = $(if ("$($Names[$gid])") { "$($Names[$gid])" } else { $gid }) } } } })
}

function Get-EpsTgtMoveScope {
    # SQL READ (the existing stored-member read, Get-EpsTgtSnapMembers - no new query): the member lists of the pairs' groups, compared
    # (-Counts / -Names: the stored member counts and names of the groups, from the move rows - review B MAJOR, see Get-EpsTgtScopeCompare)
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Pairs = @(), [hashtable]$Counts, [hashtable]$Names = @{})
    $mem = @{}
    foreach ($p in @($Pairs)) { foreach ($gid in @("$($p.From)".ToLowerInvariant(), "$($p.To)".ToLowerInvariant())) { if ($gid -and -not $mem.ContainsKey($gid)) { $mem[$gid] = @(Get-EpsTgtSnapMembers -ConnectionString $ConnectionString -GroupObjectId $gid) } } }
    Get-EpsTgtScopeCompare -Pairs @($Pairs) -Members $mem -Counts $Counts -Names $Names
}

function Invoke-EpsTgtMoveTwins {
    <# ENGINE (POST /api/targeting/move/twins, an Admin's signed request) - step 1, in bulk: the plan again (-Expected), then each
       Dynamic group's Assigned twin through the EXISTING group create (Invoke-EpsTgtGroupCreate: who may, the names looked up live,
       the POST, the read back, journaled), part A's guard set asked first (the first fill). 2.1.116 GROUP-CREATE-BATCH-1: through
       the batched create (Invoke-EpsTgtGroupCreateBatch) - a twin that fails is said, the others are made. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string[]]$GroupObjectIds, [Parameter(Mandatory)][string]$Expected,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'twins are created only in the engine, from a signed request' } }
    $pl = Get-EpsTgtMovePlan -ConnectionString $ConnectionString -Step 'twins' -GroupObjectIds $GroupObjectIds
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    if ("$Expected" -ne "$($pl.Expected)") { return @{ Result = 'changed'; Reason = 'the groups are not as in your plan any more - open the plan again' } }
    $h = Get-EpsTgtFillGuardHook -ConnectionString $ConnectionString -GroupObjectIds @($pl.Items | ForEach-Object { $_.Group }) -Action 'twins.create'; if ($h) { return @{ Result = 'refused'; Reason = "the guard set holds it: $h" } }
    $done = [System.Collections.Generic.List[string]]::new(); $wait = [System.Collections.Generic.List[string]]::new()
    $made = [System.Collections.Generic.List[string]]::new()   # 2.1.111: the audit row reads "Twin groups created: <names>" (names, never ids)
    # 2.1.116 GROUP-CREATE-BATCH-1: every twin through ONE batched create (the same checks per twin, the Graph calls 20 per $batch);
    # a twin that cannot be made is said and the others are made (no longer "stops at the first failure")
    $tw = @($pl.Items | Where-Object { $_.Kind -eq 'twin' })
    $all = Invoke-EpsTgtGroupCreateBatch -ConnectionString $ConnectionString -Actor $Actor -ActorObjectId $ActorObjectId -AppRole $AppRole -Confirmation $Confirmation -Log $Log `
        -Requests @(for ($i = 0; $i -lt $tw.Count; $i++) { @{ Key = "$i"; DefinitionId = $tw[$i].DefinitionId; GroupTypes = @('Assigned'); Expected = $tw[$i].Expected; Reason = "twin group of $($tw[$i].Name). $Reason" } })
    $bad = [System.Collections.Generic.List[string]]::new(); $kinds = [System.Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt $tw.Count; $i++) {
        $it = $tw[$i]; $r = $all["$i"]; $res = "$($r.Result)"
        if ($res -eq 'ok') { $done.Add("$($it.Name): $($r.Text)"); $made.Add("$(if ($it.TwinName) { $it.TwinName } else { "$($it.Name) (Assigned twin)" })"); continue }
        if ($res -eq 'awaitingapproval') { $wait.Add("$($it.Name): $($r.Text)"); continue }
        if ($res -eq 'partial') { $made.Add("$(if ($it.TwinName) { $it.TwinName } else { "$($it.Name) (Assigned twin)" })") }
        $kinds.Add($res); $bad.Add("$($it.Name): $(if ($r.Reason) { $r.Reason } else { $r.Text })")
    }
    if ($bad.Count) {
        $res0 = if ($done.Count -or $wait.Count -or $made.Count) { 'partial' } elseif (@($kinds | Select-Object -Unique).Count -eq 1 -and $kinds[0] -in 'changed', 'refused') { $kinds[0] } else { 'failed' }
        return @{ Result = $res0; Text = "$(if ($made.Count) { "Twin groups created: $($made -join ', '). " })$(if ($done.Count) { "$($done -join ' ') " })Not created: $($bad -join '; ').$(if ($wait.Count) { " Waiting for a second approver: $($wait -join ' ')" })"; Reason = ($bad -join '; '); After = @{ created = $done.Count; waiting = $wait.Count; failed = $bad.Count; names = @($made) } }
    }
    @{ Result = 'ok'; Text = "$(if ($made.Count) { "Twin groups created: $($made -join ', '). " })$($done -join ' ')$(if ($wait.Count) { " Waiting for a second approver: $($wait -join ' ')" }) Next: verify (step 2)."; After = @{ created = $done.Count; waiting = $wait.Count; names = @($made) } }
}

function Invoke-EpsTgtMoveMigrate {
    <# ENGINE (POST /api/targeting/move/migrate, a SuperAdmin's signed request) - "Use EPS groups ..." on ONE Conditional Access
       policy or Intune object (-PolicyId, -TargetKind): the plan again (-Expected: every slot checked by its switch preview and the
       break-glass guard), then ONE slot at a time through the EXISTING switch path (Invoke-EpsTgtWebSwitch: the roles, the switch
       rules on the members read LIVE, the policy's backup, ONE PATCH, the read back; Intune: prepared under its per-change write
       grant). A policy switched earlier in this run is previewed again from its fresh record before its next slot. Stops at the
       first problem; what was switched stays switched ("Use Entra dynamic groups ..." on the policy puts it back).
       MIGRATE-PER-POLICY-ONLY-1 (owner 2026-12-09: "i have not accepted any migration and it will alwats be per policy"): no
       -PolicyId = refused; the bulk migrate of every policy of the groups and its one-click rollback are gone (2.1.116). #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string[]]$GroupObjectIds, [Parameter(Mandatory)][string]$Expected, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" }, [string]$PolicyId,
          [ValidateSet('CA', 'Intune')][string]$TargetKind = 'CA')
    # -PolicyId (CA-MOVE-ACTION-1, 2.1.110; required since 2.1.116): only that Conditional Access policy's slots (the plan was made the same way)
    # -TargetKind Intune (2.1.111 CA-USE-EPS-GROUPS-1): -PolicyId is an Intune object - only its slots
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a migrate runs only in the engine, from a signed request' } }
    if (-not "$PolicyId".Trim()) { return @{ Result = 'refused'; Reason = 'moving to the EPS groups is done per policy or Intune object (its Actions menu: Use EPS groups ...)' } }
    if ("$($Ctx.Role)" -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'moving Conditional Access policies and Intune assignments needs the Entra Policy Suite SuperAdmin role' } }
    $cs = $Ctx.Ctx.ConnectionString
    $pl = Get-EpsTgtMovePlan -ConnectionString $cs -Step 'migrate' -GroupObjectIds $GroupObjectIds -PolicyId $PolicyId -TargetKind $TargetKind -Live
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    if ("$Expected" -ne "$($pl.Expected)") { return @{ Result = 'changed'; Reason = 'the policies or groups are not as in your plan any more - open the plan again' } }
    $touched = @{}; $done = [System.Collections.Generic.List[string]]::new(); $wait = [System.Collections.Generic.List[string]]::new()
    $stopAt = { param($it, $why0) @{ Result = $(if ($done.Count -or $wait.Count) { 'partial' } else { 'refused' }); Text = "$(if ($done.Count) { "Switched and read back: $($done -join '; '). " })$(if ($wait.Count) { "Prepared: $($wait -join '; '). " })Stopped at $($it.Text): $why0. Use Entra dynamic groups ... on the policy puts it back."; Reason = "$($it.Text): $why0" } }
    foreach ($it in @($pl.Items | Where-Object { $_.Kind -in 'CA', 'Intune' })) {
        $exp = $it.Expected
        if ($touched["$($it.Kind)|$($it.TargetId)"]) {
            $tt = if ($it.Kind -eq 'Intune') { Get-EpsTgtWebIntuneType "$((Get-EpsTgtWebLink -ConnectionString $cs -Kind $it.Kind -TargetId $it.TargetId -GroupObjectId $it.Group).TargetType)" } else { $null }
            $exp = "$((Get-EpsTgtSwitchPreview -ConnectionString $cs -Kind $it.Kind -TargetId $it.TargetId -TargetType $tt -Slot $it.Slot -FromGroupId $it.Group -ToGroupId $it.Twin -FromSnapshot).Expected)"
        }
        # framework GUARD-1.6: the break-glass guard on the policy as it would be - again right before its switch (and once more on the
        # LIVE policy inside the switch path, in the CA edit)
        if ($it.Kind -eq 'CA') { $bg = Test-EpsTgtMoveBreakGlass -ConnectionString $cs -PolicyId $it.TargetId -Slot $it.Slot -FromGroupId $it.Group -ToGroupId $it.Twin -Live; if (-not $bg.Ok) { return (& $stopAt $it $bg.Text) } }
        & $Log 'Info' "move: $($it.Text)"
        $r = Invoke-EpsTgtWebSwitch -Ctx $Ctx -TargetKind $it.Kind -TargetId $it.TargetId -GroupObjectId $it.Group -TwinObjectId $it.Twin -Expected $exp -Confirmation $Confirmation
        $touched["$($it.Kind)|$($it.TargetId)"] = $true
        $res = "$($r.Result)"
        if ($res -eq 'ok') { $done.Add($it.Text); continue }
        if ($res -eq 'pending') { $wait.Add("$($it.Text) ($($r.Text))"); continue }
        $x = & $stopAt $it "$(if ($r.Reason) { $r.Reason } else { $r.Text })"
        if (-not ($done.Count -or $wait.Count) -and $res -notin 'changed', 'refused') { $x.Result = 'failed' }
        return $x
    }
    @{ Result = 'ok'; Text = "$(if ($done.Count) { "Switched and read back: $($done -join '; '). " })$(if ($wait.Count) { "Prepared (Intune is written under its write grant): $($wait -join '; '). " })Each policy was backed up before its change. Next: pause the Dynamic groups (step 4) once nothing uses them."; After = @{ switched = $done.Count; prepared = $wait.Count } }
}

function Invoke-EpsTgtMoveBack {
    <# ENGINE (POST /api/targeting/move/back, a SuperAdmin's signed request) - 2.1.111 CA-USE-EPS-GROUPS-1, "Use Entra dynamic groups ..." on
       ONE Conditional Access policy or Intune object (-PolicyId, -TargetKind): the plan again (-Expected: Get-EpsTgtMovePlan -Step back),
       then ONE slot at a time through the EXISTING switch path (Invoke-EpsTgtWebSwitch: Assigned -> its Dynamic twin, the switch rules on
       the members read LIVE, the backup, ONE PATCH / assign, the read back; the break-glass guard on the CA policy as it would be). #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string[]]$GroupObjectIds, [Parameter(Mandatory)][string]$Expected, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" },
          [Parameter(Mandatory)][string]$PolicyId, [ValidateSet('CA', 'Intune')][string]$TargetKind = 'CA')
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a switch back runs only in the engine, from a signed request' } }
    if ("$($Ctx.Role)" -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'switching Conditional Access policies and Intune assignments back to the Entra dynamic groups needs the Entra Policy Suite SuperAdmin role' } }
    $cs = $Ctx.Ctx.ConnectionString
    $pl = Get-EpsTgtMovePlan -ConnectionString $cs -Step 'back' -GroupObjectIds $GroupObjectIds -PolicyId $PolicyId -TargetKind $TargetKind -Live
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    if ("$Expected" -ne "$($pl.Expected)") { return @{ Result = 'changed'; Reason = 'the policy or its groups are not as in your plan any more - open the plan again' } }
    $touched = $false; $done = [System.Collections.Generic.List[string]]::new(); $wait = [System.Collections.Generic.List[string]]::new()
    foreach ($it in @($pl.Items | Where-Object { $_.Kind -in 'CA', 'Intune' })) {
        $exp = $it.Expected
        if ($touched) {
            $tt = if ($it.Kind -eq 'Intune') { Get-EpsTgtWebIntuneType "$((Get-EpsTgtWebLink -ConnectionString $cs -Kind $it.Kind -TargetId $it.TargetId -GroupObjectId $it.From).TargetType)" } else { $null }
            $exp = "$((Get-EpsTgtSwitchPreview -ConnectionString $cs -Kind $it.Kind -TargetId $it.TargetId -TargetType $tt -Slot $it.Slot -FromGroupId $it.From -ToGroupId $it.To -FromSnapshot).Expected)"
        }
        if ($it.Kind -eq 'CA') { $bg = Test-EpsTgtMoveBreakGlass -ConnectionString $cs -PolicyId $it.TargetId -Slot $it.Slot -FromGroupId $it.From -ToGroupId $it.To -Live; if (-not $bg.Ok) { return @{ Result = $(if ($done.Count) { 'partial' } else { 'refused' }); Text = "$(if ($done.Count) { "Switched back and read back: $($done -join '; '). " })Stopped at $($it.Text): $($bg.Text)."; Reason = "$($it.Text): $($bg.Text)" } } }
        & $Log 'Info' "back: $($it.Text)"
        $r = Invoke-EpsTgtWebSwitch -Ctx $Ctx -TargetKind $it.Kind -TargetId $it.TargetId -GroupObjectId $it.From -TwinObjectId $it.To -Expected $exp -Confirmation $Confirmation
        $touched = $true
        $res = "$($r.Result)"
        if ($res -eq 'ok') { $done.Add($it.Text); continue }
        if ($res -eq 'pending') { $wait.Add("$($it.Text) ($($r.Text))"); continue }
        $why0 = "$(if ($r.Reason) { $r.Reason } else { $r.Text })"
        return @{ Result = $(if ($done.Count -or $wait.Count) { 'partial' } elseif ($res -in 'changed', 'refused') { $res } else { 'failed' }); Text = "$(if ($done.Count) { "Switched back and read back: $($done -join '; '). " })Stopped at $($it.Text): $why0."; Reason = "$($it.Text): $why0" }
    }
    @{ Result = 'ok'; Text = "$(if ($done.Count) { "Switched back to the Entra dynamic groups and read back: $($done -join '; '). " })$(if ($wait.Count) { "Prepared (Intune is written under its write grant): $($wait -join '; '). " })It was backed up before the change."; After = @{ switchedBack = $done.Count; prepared = $wait.Count } }
}

# ---- 2.1.111 INTUNE-STAGES-1 (owner 2026-12-09: "i'm missing the same action opportunity in intune with pilot, switch to other groups etc" /
# "does the intune package not support pilot 1,2,3 - then we need to create that support similar to ca"): an Intune object's include
# assignment moved to a stage (Pilot1 / Pilot2 / Pilot3 = the Intune package's ring-set groups; Prod = an Intune Prod include group the
# person picks), or a group unassigned. SQL only (the web's plan AND the shape the engine checks again); the write is the EXISTING
# Intune assign request (New-EpsTgtIntuneAssignRequest, now with -Remove): the per-change write grant, the live read, the backup of
# the assignments, ONE assign, the read back, put back on a failure.
$script:EpsTgtIntuneStages = @('Pilot1', 'Pilot2', 'Pilot3', 'Prod')

$script:EpsTgtStageWords = @{ Pilot1 = 'Pilot 1'; Pilot2 = 'Pilot 2'; Pilot3 = 'Pilot 3'; Prod = 'Production' }

function Get-EpsTgtIntuneStagePlan {
    <# SQL READ (the web's plan AND the engine's check again: -Expected). -Stage: the group the object's include goes to - a Pilot stage's
       group from the package's ring set (the ring set of the pilot group it has now, else the first), Production = -ToGroupObjectId (a
       managed Intune include group, not a pilot group). Removed: a Pilot move removes the other managed stage includes (Pilot 1-3 and
       Production - a Production group removed is a WARNING that names who loses the object); a Production move removes ONLY the Pilot 1-3
       groups (review A M1). Groups Entra Policy Suite does not manage and every exclusion are kept.
       The new assignment takes the intent and the assignment filter (id + include / exclude) of the stage groups it replaces (review A
       HIGH / M2): refused when they differ, never an uninstall intent, an app with no intent to take refused; the stage group must target
       the same kind (users / devices) as the groups it replaces (M3).
       -Unassign: only -RemoveGroupIds go (either slot); when no include assignment would remain it is refused unless -RemoveAll (M4).
       -> @{ Ok; Reasons; Warnings; Name; ObjectType; Add; Remove = @(@{ Id; Name; Slot }); Kept; Needs; Intent; FilterId; FilterMode;
            Losing; LosingCount; LeavesNone; IntuneHash; Expected } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$ObjectId, [string]$Stage, [string]$ToGroupObjectId, [string[]]$RemoveGroupIds = @(), [switch]$Unassign, [switch]$RemoveAll)
    $why = [System.Collections.Generic.List[string]]::new(); $warn = [System.Collections.Generic.List[string]]::new()
    $out = @{ Ok = $false; Reasons = $why; Warnings = $warn; Name = ''; ObjectType = ''; Add = $null; Remove = @(); Kept = @(); Needs = $null; Intent = ''; FilterId = ''; FilterMode = ''; Losing = @(); LosingCount = 0; LeavesNone = $false; IntuneHash = ''; Expected = '' }
    if (-not (Test-EpsTgtWebGuid $ObjectId)) { $why.Add('the Intune object is given by its id'); return $out }
    $o = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ o = "$ObjectId" } -Query 'SELECT ObjectId, Name, ObjectType FROM eps.TgtIntuneSnap WHERE ObjectId = @o')[0]
    if (-not $o) { $why.Add('the Intune object is not in the last read - read Intune again'); return $out }
    $out.Name = "$($o.Name)"; $out.ObjectType = "$($o.ObjectType)"
    $col = Get-EpsTgtWebIntuneType "$($o.ObjectType)"
    if (-not $col) { $why.Add("$($o.Name): this kind of Intune object cannot be assigned by Entra Policy Suite") }
    $isApp = $col -eq 'mobileApps'
    $ln = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ o = "$ObjectId" } -Query "SELECT CONVERT(NVARCHAR(36), l.ObjectId) AS GroupId, l.Role, l.FilterId, l.FilterMode, l.Intent, g.DisplayName, g.GroupType, g.Lifecycle, g.Unmanaged, g.PackageId, g.DefinitionId, g.Target FROM eps.TgtLinkSnap l LEFT JOIN eps.TgtGroupSnap g ON g.ObjectId = l.ObjectId WHERE l.TargetKind = N'Intune' AND l.TargetId = @o")
    $nm = { param($l) if ("$($l.DisplayName)") { "$($l.DisplayName)" } else { "$($l.GroupId)" } }
    $managed = { param($l) "$($l.DisplayName)" -and $l.Unmanaged -ne $true -and "$($l.PackageId)" -eq 'Intune' }
    $sv = { param($v) if ($v -is [string] -and "$v" -ne 'none') { "$v" } else { '' } }
    $sw = if ($script:EpsTgtStageWords[$Stage]) { $script:EpsTgtStageWords[$Stage] } else { "$Stage" }
    if ($Unassign) {
        $want = @($RemoveGroupIds | Where-Object { Test-EpsTgtWebGuid $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
        if (-not $want.Count) { $why.Add('pick the group(s) to unassign') }
        $rm = @(foreach ($g in $want) { $l = @($ln | Where-Object { "$($_.GroupId)".ToLowerInvariant() -eq $g })[0]; if (-not $l) { $why.Add("$g is not assigned to this object any more - read Intune again"); continue }; @{ Id = $g; Name = (& $nm $l); Slot = "$($l.Role)".ToLowerInvariant() } })
        $out.Remove = $rm
        $out.Kept = @($ln | Where-Object { $want -notcontains "$($_.GroupId)".ToLowerInvariant() } | ForEach-Object { "$(& $nm $_) ($("$($_.Role)".ToLowerInvariant()))" })
        # review A M4: no include left = nobody gets the object - only on purpose ("remove all assignments")
        if (-not @($ln | Where-Object { "$($_.Role)" -eq 'Include' -and $want -notcontains "$($_.GroupId)".ToLowerInvariant() }).Count) {
            $out.LeavesNone = $true
            if ($RemoveAll) { $warn.Add("after this nobody gets $($o.Name) - every include assignment is removed (you ticked remove all assignments)") }
            else { $why.Add("after this nobody gets $($o.Name): no include assignment would remain - tick ""remove all assignments"" to do that on purpose") }
        }
    } else {
        if ($Stage -notin $script:EpsTgtIntuneStages) { $why.Add('stage: Pilot1, Pilot2, Pilot3 or Prod'); return $out }
        $inc = @($ln | Where-Object { "$($_.Role)" -eq 'Include' })
        $pilots = @('Pilot1', 'Pilot2', 'Pilot3')
        $to = $null
        if ($Stage -eq 'Prod') {
            if (-not (Test-EpsTgtWebGuid $ToGroupObjectId)) { $why.Add('pick the Production group the object goes to') }
            else {
                $to = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = "$ToGroupObjectId" } -Query 'SELECT CONVERT(NVARCHAR(36), ObjectId) AS Id, DisplayName, GroupType, Lifecycle, Role, Unmanaged, PackageId, Target FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')[0]
                if (-not $to -or $to.Unmanaged -eq $true -or "$($to.PackageId)" -ne 'Intune' -or "$($to.Lifecycle)" -like 'Pilot*' -or "$($to.Role)" -eq 'Exclude') { $why.Add('the Production group must be a managed Intune include group that is not a pilot group'); $to = $null }
            }
        } else {
            $c = Get-EpsTgtContent -ConnectionString $ConnectionString
            $sets = @($c.RingSets | Where-Object { "$($_.package)" -eq 'Intune' })
            $now = @($inc | Where-Object { "$($_.Lifecycle)" -like 'Pilot*' -and "$($_.DefinitionId)" } | ForEach-Object { "$($_.DefinitionId)" })
            $rs = @($sets | Where-Object { $s = $_; @($s.members | Where-Object { $now -contains "$_" }).Count })[0]; if (-not $rs) { $rs = $sets[0] }
            $defId = if ($rs) { @($rs.members | Where-Object { $d = $c.Definitions["$_"]; $d -and "$($d.lifecycle)" -eq $Stage })[0] }
            if (-not $defId) { $why.Add("the Intune package has no $sw group definition") }
            else {
                $gs = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = "$defId" } -Query 'SELECT CONVERT(NVARCHAR(36), ObjectId) AS Id, DisplayName, GroupType, Lifecycle, Role, Unmanaged, PackageId, Target FROM eps.TgtGroupSnap WHERE DefinitionId = @d AND Unmanaged = 0')
                # the group type the object uses now (its managed include groups all Assigned = Assigned, else Dynamic)
                $mi = @($inc | Where-Object { & $managed $_ })
                $pref = if ($mi.Count -and -not @($mi | Where-Object { "$($_.GroupType)" -ne 'Assigned' }).Count) { 'Assigned' } else { 'Dynamic' }
                $to = @($gs | Where-Object { "$($_.GroupType)" -eq $pref })[0]; if (-not $to) { $to = $gs[0] }
                if (-not $to) { $d0 = $c.Definitions["$defId"]; $out.Needs = [ordered]@{ kind = 'create'; package = 'Intune'; definitionId = "$defId"; types = @(@($d0.groupTypes | Where-Object { $_ }) | Select-Object -First 1); label = "the $sw group" }; $why.Add("needs: the $sw group (definition $defId) - it is not made yet: create it first") }
            }
        }
        if ($to) {
            $tid = "$($to.Id)".ToLowerInvariant()
            $has = @($ln | Where-Object { "$($_.GroupId)".ToLowerInvariant() -eq $tid })
            if (@($has | Where-Object { "$($_.Role)" -eq 'Exclude' }).Count) { $why.Add("$($to.DisplayName) is excluded on this object - unassign that exclusion first") }
            # review A M1: a Production move removes ONLY the pilot groups; a Pilot move the other stage groups (Production too - a warning)
            $outOf = if ($Stage -eq 'Prod') { $pilots } else { @($pilots) + @('Prod') }
            $rmRows = @($inc | Where-Object { (& $managed $_) -and "$($_.Lifecycle)" -in $outOf -and "$($_.GroupId)".ToLowerInvariant() -ne $tid })
            $out.Remove = @($rmRows | ForEach-Object { @{ Id = "$($_.GroupId)".ToLowerInvariant(); Name = (& $nm $_); Slot = 'include'; Lifecycle = "$($_.Lifecycle)" } })
            $out.Add = if ($has.Count) { $null } else { @{ Id = $tid; Name = "$($to.DisplayName)"; GroupType = "$($to.GroupType)" } }
            $rmIds = @($out.Remove | ForEach-Object { $_.Id })
            $out.Kept = @($ln | Where-Object { "$($_.GroupId)".ToLowerInvariant() -ne $tid -and $rmIds -notcontains "$($_.GroupId)".ToLowerInvariant() } | ForEach-Object { "$(& $nm $_) ($("$($_.Role)".ToLowerInvariant())$(if (-not (& $managed $_)) { ', not managed by Entra Policy Suite' }))" })
            if (-not $out.Add -and -not $out.Remove.Count) { $why.Add("$($o.Name) is at $sw already ($($to.DisplayName))") }
            # review A M3: the stage group targets the same kind (users / devices) as the groups it replaces
            $tk = "$($to.Target)"
            $odd = @($rmRows | Where-Object { "$($_.Target)" -and $tk -and "$($_.Target)" -ne $tk })
            if ($odd.Count) { $why.Add("the $sw group $($to.DisplayName) targets $($tk.ToLowerInvariant())s, but $(@($odd | ForEach-Object { "$(& $nm $_) ($("$($_.Target)".ToLowerInvariant())s)" }) -join ', ') - a stage never switches between users and devices") }
            # review A HIGH + M2: the new assignment takes the intent and the filter of the groups it replaces - one set only, never uninstall
            $sets0 = @($rmRows | ForEach-Object { "$(& $sv $_.Intent)|$("$(& $sv $_.FilterId)".ToLowerInvariant())|$(& $sv $_.FilterMode)" } | Select-Object -Unique)
            if ($sets0.Count -gt 1) { $why.Add("the groups it replaces have different intents or assignment filters ($(@($rmRows | ForEach-Object { "$(& $nm $_): $(if (& $sv $_.Intent) { "intent $(& $sv $_.Intent)" } else { 'no intent' }), $(if (& $sv $_.FilterId) { "filter $(& $sv $_.FilterId) ($(& $sv $_.FilterMode))" } else { 'no filter' })" }) -join '; ')) - move them one at a time (Unassign, then Link a group)") }
            elseif ($sets0.Count -eq 1) { $p0 = "$($sets0[0])".Split('|'); $out.Intent = $p0[0]; $out.FilterId = $p0[1]; $out.FilterMode = $p0[2] }
            if ($out.Intent -eq 'uninstall') { $why.Add('the groups it replaces UNINSTALL this app - an uninstall assignment is never moved to a stage; change it by hand') }
            if ($isApp -and $out.Add -and -not $out.Intent -and -not $sets0.Count) { $why.Add('an app assignment needs its intent: no stage group is replaced to take it from - link the group with Link a group (the intent picked there)') }
            if ($out.Add -and $out.Intent -and $out.Intent -notin 'required', 'available') { $why.Add("the intent $($out.Intent) is not moved to a stage") }
            # review A M1: a Pilot move that removes a Production group - who loses the object (the members not in the stage group)
            $prodOut = @($rmRows | Where-Object { "$($_.Lifecycle)" -eq 'Prod' })
            if ($prodOut.Count) {
                $keep = @{}; foreach ($m in @(Get-EpsTgtSnapMembers -ConnectionString $ConnectionString -GroupObjectId $tid)) { $keep["$($m.Id)".ToLowerInvariant()] = $true }
                $lose = [ordered]@{}; foreach ($pg in $prodOut) { foreach ($m in @(Get-EpsTgtSnapMembers -ConnectionString $ConnectionString -GroupObjectId "$($pg.GroupId)")) { $k = "$($m.Id)".ToLowerInvariant(); if (-not $keep[$k]) { $lose[$k] = $(if ("$($m.Name)") { "$($m.Name)" } else { $k }) } } }
                $out.LosingCount = $lose.Count; $out.Losing = @($lose.Values | Select-Object -First 20)
                $warn.Add("the Production group(s) $(@($prodOut | ForEach-Object { & $nm $_ }) -join ', ') are unassigned: $($lose.Count) member(s) not in $($to.DisplayName) lose $($o.Name)$(if ($lose.Count) { ": $(@($out.Losing) -join ', ')$(if ($lose.Count -gt $out.Losing.Count) { ' ...' })" })")
            }
        }
    }
    $out.IntuneHash = Get-EpsTgtWebIntuneExpected -ConnectionString $ConnectionString -ObjectId "$ObjectId"
    $out.Expected = Get-EpsTgtOpsHash -Lines @(@("hash|$($out.IntuneHash)", "add|$(if ($out.Add) { $out.Add.Id })", "intent|$($out.Intent)", "filter|$($out.FilterId)|$($out.FilterMode)", "stage|$(if ($Unassign) { 'unassign' } else { $Stage })", "all|$([bool]$RemoveAll)") + @($out.Remove | ForEach-Object { "remove|$($_.Id)" }))
    $out.Ok = -not $why.Count
    $out
}

function Get-EpsTgtIntuneStagePreview {
    # SQL READ. The plan route's answer for intunestage / intuneunassign: @{ Ok; Reason; Summary; Expected; Checks; Objects; People; After; Needs }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Action, [hashtable]$Query = @{}, [string]$AppRole)
    $check = { param($state, $name, $text) [ordered]@{ state = $state; name = $name; text = $text } }
    $un = $Action -eq 'intuneunassign'
    $pl = Get-EpsTgtIntuneStagePlan -ConnectionString $ConnectionString -ObjectId "$($Query.objectId)" -Stage "$($Query.stage)" -ToGroupObjectId "$($Query.toGroupObjectId)" -RemoveGroupIds @("$($Query.removeGroupObjectIds)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -Unassign:$un -RemoveAll:("$($Query.removeAll)" -eq 'true')
    $sw = if ($script:EpsTgtStageWords["$($Query.stage)"]) { $script:EpsTgtStageWords["$($Query.stage)"] } else { "$($Query.stage)" }
    $checks = [System.Collections.Generic.List[object]]::new()
    # review A L1: a stage move / unassign that removes assignments is a SuperAdmin's (the same as Use EPS groups)
    if ($AppRole -ne 'SuperAdmin') { $checks.Add((& $check 'fail' 'Who' 'moving an Intune object between stages or unassigning a group needs the Entra Policy Suite SuperAdmin role')) }
    foreach ($w in @($pl.Reasons)) { $checks.Add((& $check 'fail' 'Can it be done' "$w")) }
    foreach ($w in @($pl.Warnings)) { $checks.Add((& $check 'warn' 'Who loses it' "$w")) }
    if (-not $un -and $pl.Add) { $checks.Add((& $check 'ok' 'Assigned' "$($pl.Add.Name) ($($pl.Add.GroupType)) is included")) }
    if (-not $un -and $pl.Add) { $checks.Add((& $check 'info' 'Taken over from the groups it replaces' "$(if ($pl.Intent) { "intent: $($pl.Intent)" } else { 'no intent' }); $(if ($pl.FilterId) { "assignment filter $($pl.FilterId) ($($pl.FilterMode))" } else { 'no assignment filter' })")) }
    foreach ($r in @($pl.Remove)) { $checks.Add((& $check $(if ($r.Slot -eq 'exclude') { 'warn' } else { 'ok' }) 'Unassigned' "$($r.Name) ($($r.Slot))$(if ($r.Slot -eq 'exclude') { ' - the people and devices in it are no longer excluded' })")) }
    if (@($pl.Kept).Count) { $checks.Add((& $check 'info' 'Kept as it is' (@($pl.Kept) -join '; '))) }
    $checks.Add((& $check 'info' 'Backup and read back' 'the assignments are read live, backed up before the change, written in ONE assign and read back - put back as they were if the read back differs. Intune is written only under a write right granted for this one change; "Roll back the last change" puts the backup back.'))
    $objs = @(@(if ($pl.Add) { [ordered]@{ name = "$($pl.Add.Name)"; before = 'not assigned'; after = 'included'; note = $(if ($un) { '' } else { "the $sw group" }) } }) + @($pl.Remove | ForEach-Object { [ordered]@{ name = "$($_.Name)"; before = "$($_.Slot)d"; after = 'not assigned'; note = '' } }))
    $people = @($pl.Losing | ForEach-Object { [ordered]@{ name = "$_"; type = ''; change = 'loses it'; what = "$($pl.Name)" } })
    @{ Ok = ([bool]$pl.Ok -and $AppRole -eq 'SuperAdmin'); Reason = (@(@($pl.Reasons) + @(if ($AppRole -ne 'SuperAdmin') { 'a SuperAdmin moves stages and unassigns' })) -join '; '); Expected = "$($pl.Expected)"; Checks = @($checks); Objects = $objs; People = $people; Needs = $pl.Needs
       After = [ordered]@{ add = $(if ($pl.Add) { "$($pl.Add.Id)" } else { '' }); remove = @($pl.Remove | ForEach-Object { "$($_.Id)" }); intent = "$($pl.Intent)"; filterId = "$($pl.FilterId)"; filterMode = "$($pl.FilterMode)"; leavesNone = [bool]$pl.LeavesNone }
       Summary = "$(if ($un) { "Unassigns $(@($pl.Remove).Count) group(s) from $($pl.Name)." } else { "Moves $($pl.Name) to $sw." }) Each change is read back." }
}

function Invoke-EpsTgtWebIntuneStage {
    <# ENGINE (POST /api/targeting/intune/assign with stage, or with removeGroupObjectIds only = an unassign; a SuperAdmin's signed request).
       The stage plan again (-Expected: the plan's hash - the assignments, the group added and removed, the intent and filter taken over);
       an intent or a filter in the request that is not the plan's is refused (review A HIGH); then the EXISTING Intune assign request
       (New-EpsTgtIntuneAssignRequest -Add -Remove: the roles, the validity, the per-change write grant, the live read, the backup, ONE
       assign, the read back). #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$ObjectId, [string]$Stage, [string]$ToGroupObjectId, [string[]]$RemoveGroupIds = @(), [bool]$RemoveAll = $false,
          [Parameter(Mandatory)][string]$Expected, [string]$Intent, [string]$FilterId, [string]$FilterMode, $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a stage move runs only in the engine, from a signed request' } }
    if ("$($Ctx.Role)" -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'moving an Intune object between stages or unassigning a group needs the Entra Policy Suite SuperAdmin role' } }
    $cs = $Ctx.Ctx.ConnectionString
    $off = Get-EpsTgtFeatureOff -ConnectionString $cs -Key 'TargetingSwitch.Enabled' -What 'Changing Intune assignments'; if ($off) { return @{ Result = 'refused'; Reason = $off } }
    $un = -not "$Stage"
    $pl = Get-EpsTgtIntuneStagePlan -ConnectionString $cs -ObjectId $ObjectId -Stage $Stage -ToGroupObjectId $ToGroupObjectId -RemoveGroupIds $RemoveGroupIds -Unassign:$un -RemoveAll:$RemoveAll
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    if ("$Expected" -ne "$($pl.Expected)") { return @{ Result = 'changed'; Reason = 'the object or its groups are not as in your plan any more - open the plan again' } }
    if (("$Intent" -and "$Intent" -ne "$($pl.Intent)") -or ("$FilterId" -and "$FilterId".ToLowerInvariant() -ne "$($pl.FilterId)") -or ("$FilterMode" -and "$FilterMode" -ne "$($pl.FilterMode)")) { return @{ Result = 'refused'; Reason = "the intent or the assignment filter is not the plan's (intent $(if ($pl.Intent) { $pl.Intent } else { 'none' }), filter $(if ($pl.FilterId) { "$($pl.FilterId) $($pl.FilterMode)" } else { 'none' }))" } }
    $add = @(if ($pl.Add) { @{ GroupId = "$($pl.Add.Id)"; Role = 'include'; FilterId = $(if ($pl.FilterId) { "$($pl.FilterId)" }); FilterType = $(if ($pl.FilterId -and $pl.FilterMode) { "$($pl.FilterMode)" }); Intent = $(if ($pl.Intent) { "$($pl.Intent)" }) } })
    $obj = @{ ObjectType = "$(Get-EpsTgtWebIntuneType "$($pl.ObjectType)")"; ObjectId = "$ObjectId"; Expected = "$($pl.IntuneHash)" }
    $out = @(New-EpsTgtIntuneAssignRequest -Ctx $Ctx -Objects @($obj) -Add $add -Remove @($pl.Remove | ForEach-Object { "$($_.Id)" }) -AllowNone:([bool]$RemoveAll))
    $x = $out[0]
    # review A L4: the audit target names the groups added and removed
    $at = "Targeting|intune.$(if ($un) { 'unassign' } else { 'stage' })|$($pl.Name)|$(if ($pl.Add) { "+$($pl.Add.Name)" })$(if (@($pl.Remove).Count) { " -$(@($pl.Remove | ForEach-Object { $_.Name }) -join ', -')" })"
    switch ("$($x.Result)") {
        'needsdelegation' { return @{ Result = 'pending'; Text = "Prepared: Intune is written only under a write right granted for this change ($($x.Right)) - the request waits for it."; AuditTarget = $at; After = @{ switchId = "$($x.SwitchId)"; added = $(if ($pl.Add) { $pl.Add.Name }); removed = @($pl.Remove | ForEach-Object { $_.Name }) } } }
        { $_ -in 'ok', 'queued' } { return @{ Result = 'ok'; Text = 'Done and read back.'; AuditTarget = $at } }
        default { return @{ Result = 'refused'; Reason = "$($x.Reason)"; AuditTarget = $at } }
    }
}

# ---- 2.1.111 TGT-THREE-CONTROLS-1: "Compare twins" (owner 2026-12-09: "so is the conclusion from the view that the eps assigned is matching
# the dynamic group, i canot tell") - the Dynamic group and its Assigned twin side by side, member by member, from the stored member lists
function Get-EpsTgtTwinCompare {
    <# SQL READ (GET /api/targeting/groups/{oid}/compare). -GroupObjectId: either group of the pair. -> @{ Ok; Reason; Dynamic = @{ objectId; name;
       members }; Assigned = @{ ... }; OnlyDynamic = @(@{ id; name; type }); OnlyAssigned = @(...); Same; Gap; ReadAtUtc } - the member
       lists as the last sync stored them (a group over the stored limit has no list: said, never shown as 0) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId)
    if (-not (Test-EpsTgtWebGuid $GroupObjectId)) { return @{ Ok = $false; Reason = 'the group' } }
    $me = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = "$GroupObjectId" } -Query 'SELECT CONVERT(NVARCHAR(36), ObjectId) AS Id, DisplayName, GroupType, DefinitionId, MemberCount FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')[0]
    if (-not $me) { return @{ Ok = $false; Reason = 'the group is not in the last read' } }
    if (-not "$($me.DefinitionId)") { return @{ Ok = $false; Reason = 'the group has no definition, so it has no twin' } }
    $pair = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = "$($me.DefinitionId)" } -Query "SELECT CONVERT(NVARCHAR(36), ObjectId) AS Id, DisplayName, GroupType, MemberCount, SeenAtUtc FROM eps.TgtGroupSnap WHERE DefinitionId = @d AND Unmanaged = 0 AND GroupType IN (N'Dynamic', N'Assigned')")
    $dyn = @($pair | Where-Object { "$($_.GroupType)" -eq 'Dynamic' })[0]; $asg = @($pair | Where-Object { "$($_.GroupType)" -eq 'Assigned' })[0]
    if (-not $dyn -or -not $asg) { return @{ Ok = $false; Reason = "$($me.DisplayName) has no twin yet (a Dynamic group and an Assigned group of the same definition)" } }
    $side = { param($g) [ordered]@{ objectId = "$($g.Id)".ToLowerInvariant(); name = "$($g.DisplayName)"; members = $(if ($g.MemberCount -is [int]) { [int]$g.MemberCount } else { $null }) } }
    $dm = @(Get-EpsTgtSnapMembers -ConnectionString $ConnectionString -GroupObjectId "$($dyn.Id)"); $am = @(Get-EpsTgtSnapMembers -ConnectionString $ConnectionString -GroupObjectId "$($asg.Id)")
    $listed = { param($g, $m) $g.MemberCount -is [int] -and ([int]$g.MemberCount -eq 0 -or $m.Count -gt 0) }
    if (-not (& $listed $dyn $dm) -or -not (& $listed $asg $am)) { return @{ Ok = $false; Reason = 'the member list of one of the two groups is not stored yet (a very large group, or not read yet) - read the members again'; Dynamic = (& $side $dyn); Assigned = (& $side $asg) } }
    $p = Get-EpsTgtParity -From $dm -To $am
    $row = { param($x) [ordered]@{ id = "$($x.Id)"; name = $(if ("$($x.Name)") { "$($x.Name)" } else { "$($x.Id)" }); type = "$($x.Type)" } }
    @{ Ok = $true; Reason = ''; Dynamic = (& $side $dyn); Assigned = (& $side $asg); OnlyDynamic = @($p.Missing | ForEach-Object { & $row $_ } | Sort-Object { $_.name }); OnlyAssigned = @($p.Extra | ForEach-Object { & $row $_ } | Sort-Object { $_.name })
       Same = [math]::Max(0, $p.FromCount - @($p.Missing).Count); Gap = (@($p.Missing).Count + @($p.Extra).Count); ReadAtUtc = $(@($pair | ForEach-Object { $_.SeenAtUtc } | Where-Object { $_ -is [datetime] } | Sort-Object)[0])
       # review A L3: a stored list that is not as long as the group's count is older than the count; two empty groups are "both empty", not a match
       Stale = @(@(if ($dyn.MemberCount -is [int] -and $dm.Count -ne [int]$dyn.MemberCount) { "$($dyn.DisplayName): the list has $($dm.Count), the count says $($dyn.MemberCount)" }) + @(if ($asg.MemberCount -is [int] -and $am.Count -ne [int]$asg.MemberCount) { "$($asg.DisplayName): the list has $($am.Count), the count says $($asg.MemberCount)" }))
       BothEmpty = (-not $dm.Count -and -not $am.Count) }
}

# ---- the web's plans (GET /api/targeting/plan?action=delete|pause|rename|movetwins|migrate|moveback) -----------------------
function Get-EpsTgtGroupOpsPreview {
    # SQL READ. The plan route's answer for the 2.1.103 actions: @{ Ok; Reason; Summary; Expected; Checks; Objects; ConfirmText }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Action, [hashtable]$Query = @{}, [string]$AppRole)
    $check = { param($state, $name, $text) [ordered]@{ state = $state; name = $name; text = $text } }
    $ids = @("$($Query.groupObjectIds)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { Test-EpsTgtWebGuid $_ })
    $tenant = 'Each change is applied by the engine one at a time, read back and journaled; it stops at the first failure.'
    if ($Action -eq 'delete') {
        $pl = Get-EpsTgtGroupDeletePlan -ConnectionString $ConnectionString -GroupObjectIds $ids -Total $(if ("$($Query.total)" -match '^\d{1,6}$') { [int]"$($Query.total)" } else { 0 })
        $checks = @(@($pl.Items | ForEach-Object { & $check $(if ($_.Ok) { 'ok' } else { 'fail' }) $_.Name $(if ($_.Ok) { 'made by Entra Policy Suite, used by nothing in the last read' } else { $_.Reason }) }) +
            @(& $check 'info' 'Backup' 'the group''s definition and its member ids are kept in the change journal before it is deleted') + @(& $check 'info' 'Checked live again' 'before each delete the engine reads the group, every Conditional Access policy and every Intune assignment again - a group a policy or an Intune assignment names now is never deleted, nor one whose Intune assignments cannot be read'))
        # 2.1.104 (Invardia 2026-12-07): the tenant check found no Intune licence -> said in the plan; the engine PROVES it again
        # from the tenant's licences before each delete (Get-EpsTgtIntuneUsingGroup) - the hint never decides anything
        $noIntuneHint = try { "$(@(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT State FROM eps.OnboardingCheck WHERE Step = 'rights' AND Item = 'licence:INTUNE_A'")[0].State)" -eq 'check' } catch { $false }
        if ($noIntuneHint) { $checks = @($checks) + @(& $check 'info' 'Intune' "$script:EpsTgtNoIntuneText (the engine proves it again from the tenant's licences before the delete)") }
        if ($AppRole -ne 'SuperAdmin') { $checks = @(& $check 'fail' 'Who' 'deleting a group needs the Entra Policy Suite SuperAdmin role') + $checks }
        return @{ Ok = ($pl.Ok -and $AppRole -eq 'SuperAdmin'); Reason = (@(@($pl.Reasons) + @(if ($AppRole -ne 'SuperAdmin') { 'a SuperAdmin deletes groups' })) -join '; '); Expected = $pl.Expected; ConfirmText = $pl.ConfirmText; Checks = $checks
            Objects = @($pl.Items | ForEach-Object { [ordered]@{ name = $_.Name; before = "$($_.Type) group$(if ($null -ne $_.Members) { ", $($_.Members) member(s)" })"; after = 'deleted'; note = $(if ($_.Ok) { 'backed up first' } else { $_.Reason }) } })
            Summary = "Deletes $(@($pl.Items).Count) group(s). Type $(if (@($pl.Items).Count -eq 1) { 'its name' } else { "'$($pl.ConfirmText)'" }) to confirm. $tenant" }
    }
    if ($Action -eq 'pause') {
        $st = if ("$($Query.state)" -eq 'On') { 'On' } else { 'Paused' }
        $pl = Get-EpsTgtGroupPausePlan -ConnectionString $ConnectionString -GroupObjectIds $ids -State $st -AppRole $AppRole -RequireUnused ("$($Query.move)" -eq 'true')
        $checks = @($pl.Items | ForEach-Object { & $check $(if (-not $_.Ok) { 'fail' } elseif ($_.How -eq 'skip') { 'info' } else { 'ok' }) $_.Name $(if (-not $_.Ok) { $_.Reason } elseif ($_.How -eq 'skip') { "already $($_.Before)" } elseif ($_.How -eq 'rule') { "its Entra rule processing: $($_.Before) -> $st (the group, its rule and members are kept)" } else { "Entra Policy Suite $(if ($st -eq 'Paused') { 'stops' } else { 'starts' }) filling it" }) })
        if ($st -eq 'On') { $checks += @(& $check 'warn' 'Resume' 'Entra evaluates a resumed rule again; an Assigned group is filled again within the safety stops') }
        return @{ Ok = $pl.Ok; Reason = (@($pl.Reasons) -join '; '); Expected = $pl.Expected; Checks = $checks
            Objects = @($pl.Items | Where-Object { $_.How -in 'rule', 'fill' } | ForEach-Object { [ordered]@{ name = $_.Name; before = $_.Before; after = $st; note = $(if ($_.Used) { "used by $($_.Used)" } else { 'used by nothing' }) } })
            Summary = "$(if ($st -eq 'Paused') { 'Pauses' } else { 'Resumes' }) $(@($pl.Items | Where-Object { $_.How -in 'rule', 'fill' }).Count) group(s). $tenant" }
    }
    if ($Action -eq 'rename') {
        $pl = try { Get-EpsTgtGroupRenamePlan -ConnectionString $ConnectionString -PackageId "$($Query.package)" -GroupObjectIds $ids } catch { @{ Ok = $false; Reasons = @("$($_.Exception.Message)"); Items = @(); Note = '' } }
        $checks = @(@($pl.Items | ForEach-Object { & $check $(if ($_.Ok) { 'ok' } else { 'info' }) $_.Name $(if ($_.Ok) { "-> $($_.NewName)" } else { "keeps its name: $($_.Reason)" }) }) + @(& $check 'info' 'Policies' "$($pl.Note)"))
        if ($AppRole -ne 'SuperAdmin') { $checks = @(& $check 'fail' 'Who' 'renaming groups needs the Entra Policy Suite SuperAdmin role') + $checks }
        return @{ Ok = ($pl.Ok -and $AppRole -eq 'SuperAdmin'); Reason = (@(@($pl.Reasons) + @(if ($AppRole -ne 'SuperAdmin') { 'a SuperAdmin renames groups' })) -join '; '); Expected = $pl.Expected; Checks = $checks
            Objects = @($pl.Items | Where-Object { $_.Ok } | ForEach-Object { [ordered]@{ name = $_.Name; before = $_.Name; after = $_.NewName; note = 'the same group (object id), a new name' } })
            Summary = "Renames $(@($pl.Items | Where-Object { $_.Ok }).Count) group(s) to the target prefix $($pl.TargetPrefix), one at a time. $($pl.Note) $tenant" }
    }
    if ($Action -in 'movetwins', 'migrate', 'moveback') {
        $step = if ($Action -eq 'movetwins') { 'twins' } elseif ($Action -eq 'migrate') { 'migrate' } else { 'back' }
        # CA-MOVE-ACTION-1 (2.1.110): policyId = only that Conditional Access policy's slots (migrate only)
        # 2.1.111 CA-USE-EPS-GROUPS-1: also the way back (moveback, policyId required) and an Intune object (targetKind Intune)
        $onePol = if ($step -in 'migrate', 'back' -and (Test-EpsTgtWebGuid "$($Query.policyId)")) { "$($Query.policyId)" } else { '' }
        $tk = if ("$($Query.targetKind)" -eq 'Intune') { 'Intune' } else { 'CA' }
        $pl = Get-EpsTgtMovePlan -ConnectionString $ConnectionString -Step $step -GroupObjectIds $ids -PolicyId $onePol -TargetKind $tk
        $checks = @(@($pl.Reasons | ForEach-Object { & $check 'fail' 'Can it be done' "$_" }) + @($pl.Items | ForEach-Object { & $check $(if ($_.Kind -eq 'skip') { 'info' } else { 'ok' }) $_.Name "$($_.Text)$(if ($_.BreakGlass) { " - break-glass: $($_.BreakGlass)" })" }))
        if ($step -in 'migrate', 'back') { $checks += @(& $check 'info' 'Backup and read back' 'each policy is backed up before its change and read back after it (the switch path); an Intune assignment is prepared and written under its per-change write grant') + @(& $check 'ok' 'Checked live again' $script:EpsTgtWebLiveNote) }
        $who = $step -in 'migrate', 'back' -and $AppRole -ne 'SuperAdmin'
        if ($who) { $checks = @(& $check 'fail' 'Who' 'moving policies needs the Entra Policy Suite SuperAdmin role') + $checks }
        # 2.1.103 review B: steps 1 and 3 run in the TargetingSwitch job - while it is off, the request would only wait: said in the plan, not sent
        $swOff = $step -in 'twins', 'migrate', 'back' -and "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'TargetingSwitch.Enabled' -Default 'false')".Trim().ToLowerInvariant() -ne 'true'
        if ($swOff) { $checks = @(& $check 'fail' 'Switched off' 'the setting "Run the operators'' switch, roll back and Intune link requests" (TargetingSwitch.Enabled) is off - a SuperAdmin switches it on in Settings') + $checks }
        $objs = @($pl.Items | Where-Object { $_.Kind -ne 'skip' } | ForEach-Object {
            $bf = switch ($_.Kind) { 'twin' { 'no Assigned twin' } 'resume' { 'rule paused' } 'switchback' { 'the Assigned twin' } default { "$($_.Name) ($($_.Slot))" } }
            $af = switch ($_.Kind) { 'twin' { 'its Assigned twin, used by nothing' } 'resume' { 'rule On' } 'switchback' { "$($_.Name)" } default { "$($_.TwinName) ($($_.Slot))" } }
            [ordered]@{ name = $(if ($_.TargetName) { "$($_.TargetName)" } else { $_.Name }); before = $bf; after = $af; note = "$($_.Text)" } })
        $sum = switch ($step) { 'twins' { 'Step 1: creates the Assigned twins.' } 'migrate' { $(if ($onePol) { 'Uses the EPS groups here: each Entra dynamic group below is replaced by its twin, which Entra Policy Suite fills.' } else { 'Step 3: switches each policy and Intune assignment to the twin.' }) } 'back' { 'Uses the Entra dynamic groups here again: each EPS group below is replaced by its Entra dynamic group.' } default { 'Rollback: the rule resumed and each policy back on the Dynamic group.' } }
        # 2.1.133 CA-SWITCH-SCOPE-1: the users in scope now and after (Scope), and who gains or loses the policy by name (People) - so the
        # preview never says "nobody gains or loses" when the groups hold different people
        $sc = $pl.Scope; $ppl = @()
        if ($sc -and $sc.known -and -not $sc.same) {
            $tn = if ($onePol) { "$(@($pl.Items | Where-Object { $_.TargetName } | Select-Object -First 1 | ForEach-Object { $_.TargetName }))" } else { '' }
            $ex = $sc.measure -eq 'excluded'
            $ty = if ($tk -eq 'CA') { 'user' } else { '' }
            $ppl = @(@($sc.moreNames | ForEach-Object { [ordered]@{ name = "$_"; type = $ty; change = $(if ($ex) { 'now excluded' } else { 'gains it' }); what = $tn } }) +
                     @($sc.fewerNames | ForEach-Object { [ordered]@{ name = "$_"; type = $ty; change = $(if ($ex) { 'no longer excluded' } else { 'loses it' }); what = $tn } }))
        }
        return @{ Ok = ($pl.Ok -and -not $who -and -not $swOff); Reason = (@(@($pl.Reasons) + @(if ($swOff) { 'TargetingSwitch.Enabled is off - a SuperAdmin switches it on in Settings' })) -join '; '); Expected = $pl.Expected; Checks = $checks; Objects = $objs; Summary = "$sum $tenant"; Scope = $sc; People = $ppl }
    }
    @{ Ok = $false; Reason = "unknown plan '$Action'"; Checks = @(& $check 'fail' 'Can it be done' "unknown plan '$Action'") }
}

# ==== 2.1.110 part C: TGT-UNUSED-DELETE-1, TGT-USED-IS-MANAGED-1 (rename to the standard name), TGT-TWINS-ALL-1 =================
#   TGT-UNUSED-DELETE-1 (owner 2026-12-09: "it would be nice for a multiselect delete group option if it is not used anymore the group
#   nor linked to any ca policy or intune" / "view should be refined into unmanaged not linked, can be deleted"): a SuperAdmin deletes
#   unmanaged groups nothing uses - the plan, a reason, the typed confirmation; the engine reads each group again just before (a group
#   linked since, or role-assignable, is refused), saves its name / description / type / rule / member ids FIRST (eps.TgtDeletedGroup:
#   Entra security groups have no recycle bin), deletes, reads back; "Restore ..." makes it again for 30 days. Audited.
#   TGT-USED-IS-MANAGED-1 ("Rename to the standard name" is an optional button): the plan names the standard name; the engine renames
#   by a displayName PATCH and reads back - policies and Intune name groups by their id, so nothing they target changes.
#   TGT-TWINS-ALL-1 (owner 2026-12-09: "just create them + cverify" / "they are side by side and impacts none"): while EPS fills groups
#   is on, the engine's targeting membership run creates every missing Assigned twin itself and verifies each pair right after.

$script:EpsTgtRestoreDays = 30

function Get-EpsTgtUnlinkedRows {
    # SQL READ. The snapshot rows of -GroupIds with what the not-linked delete needs -> id -> row
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$GroupIds = @())
    $ids = @($GroupIds | Where-Object { Test-EpsTgtWebGuid $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $out = @{}; if (-not $ids.Count) { return $out }
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($ids) -Compress) } -Query @'
SELECT CONVERT(NVARCHAR(36), g.ObjectId) AS ObjectId, g.DisplayName, g.PackageId, g.GroupType, g.MemberCount, g.Unmanaged, g.RoleAssignable, g.AdoptedBy,
       (SELECT COUNT(*) FROM eps.TgtLinkSnap l WHERE l.ObjectId = g.ObjectId) AS Links
FROM eps.TgtGroupSnap g WHERE g.ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))
'@)) {
        $k = "$($r.ObjectId)".ToLowerInvariant()
        $out[$k] = @{ Id = $k; Name = "$($r.DisplayName)"; PackageId = $(if ($r.PackageId -is [string]) { "$($r.PackageId)" } else { '' }); GroupType = "$($r.GroupType)"
            Members = $(if ($r.MemberCount -is [int]) { [int]$r.MemberCount } else { $null }); Unmanaged = ($r.Unmanaged -eq $true); RoleAssignable = ($r.RoleAssignable -eq $true); Links = [int]$r.Links }
    }
    $out
}

function Get-EpsTgtUnlinkedDeletePlan {
    <# SQL READ (the web's plan AND the engine's check again). Deleting -GroupObjectIds from "Not linked - can be deleted": each must be
       an unmanaged group (its name does not follow a package), used by NOTHING in the last read, not role-assignable, not the
       break-glass group. All or nothing (the page offers only the rows that can go). -> @{ Ok; Reasons; Items; Expected; ConfirmText } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$GroupObjectIds, [int]$Total = 0)
    $ids = @($GroupObjectIds | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $why = [System.Collections.Generic.List[string]]::new()
    if (-not $ids.Count -or $ids.Count -gt $script:EpsTgtOpsMax) { $why.Add("1 to $script:EpsTgtOpsMax groups at once") }
    $g = Get-EpsTgtUnlinkedRows -ConnectionString $ConnectionString -GroupIds $ids
    $items = @(foreach ($id in $ids) {
        $r = $g[$id]; $no = $null
        if (-not $r) { $no = 'not in the last read of the targeting groups - read them again' }
        elseif (-not $r.Unmanaged) { $no = 'a managed group - delete it from its package''s groups' }
        elseif ($r.Links) { $no = "used by $($r.Links) Conditional Access polic$(if ($r.Links -eq 1) { 'y' } else { 'ies' }) or Intune assignment(s) in the last read" }
        elseif ($r.RoleAssignable) { $no = 'a role-assignable group is never deleted here' }
        elseif ((Get-EpsTgtGroupProtection -ConnectionString $ConnectionString -GroupObjectId $id).BreakGlass) { $no = 'the break-glass group is never deleted here' }
        @{ Id = $id; Name = $(if ($r) { $r.Name } else { $id }); Ok = -not $no; Reason = "$no"; Type = $(if ($r) { $r.GroupType } else { '' }); Members = $(if ($r) { $r.Members } else { $null }); PackageId = $(if ($r) { $r.PackageId } else { '' }) }
    })
    foreach ($i in $items) { if (-not $i.Ok) { $why.Add("$($i.Name): $($i.Reason)") } }
    @{ Ok = -not $why.Count; Reasons = @($why); Items = $items; Expected = (Get-EpsTgtOpsHash -Lines @(@($items | ForEach-Object { "unlinked|$($_.Id)|$($_.Name)" }) + @(if (Test-EpsTgtPartTotal -Total $Total -Count @($items).Count) { "total|$Total" })))
       ConfirmText = $(if (Test-EpsTgtPartTotal -Total $Total -Count @($items).Count) { "delete $Total groups" } else { Get-EpsTgtDeleteConfirmText -Names @($items | ForEach-Object { "$($_.Name)" }) }) }
}

function Invoke-EpsTgtUnlinkedDelete {
    <# ENGINE (POST /api/targeting/groups/delete-unlinked, a SuperAdmin's signed request). The plan again (-Expected, -Confirm), then ONE
       group at a time: the package role, read LIVE by id (same name, not role-assignable, not a Microsoft 365 group), no Conditional
       Access policy and no Intune assignment names it NOW (a group linked since is refused and skipped - the others go on), nor is it
       nested in another group, assigning licences or holding app role assignments (Get-EpsTgtGroupOtherUse; review round 1), its
       members and owners read, SAVED FIRST (eps.TgtDeletedGroup + the journal: no save, no delete), the DELETE (Set-EpsTargetingGroupObject),
       the read back (not found), the snapshot rows dropped, journaled. A real failure stops. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string[]]$GroupObjectIds, [Parameter(Mandatory)][string]$Confirm, [Parameter(Mandatory)][string]$Expected,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation, [int]$ConfirmTotal = 0, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a group is deleted only in the engine, from a signed request' } }
    if ($AppRole -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'deleting a group needs the Entra Policy Suite SuperAdmin role' } }
    if (-not "$Reason".Trim()) { $Reason = 'no reason given' }   # 2.1.111 NO-REASON-1 (owner 2026-12-09): a reason is never required; the audit stores "no reason given"
    $pl = Get-EpsTgtUnlinkedDeletePlan -ConnectionString $ConnectionString -GroupObjectIds $GroupObjectIds -Total $ConfirmTotal
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    if ("$Expected" -ne "$($pl.Expected)") { return @{ Result = 'changed'; Reason = 'the groups are not the ones in your plan any more' } }
    # review round 1 (LOW 7): the PERSON's typing is checked for this part (a plan sent in parts: "delete <whole count> groups")
    if (-not (Test-EpsTgtDeleteConfirm -Typed $Confirm -Want "$($pl.ConfirmText)" -Count @($pl.Items).Count)) { return @{ Result = 'refused'; Reason = "the confirmation does not match (type: $($pl.ConfirmText))" } }
    $done = [System.Collections.Generic.List[string]]::new(); $skipped = [System.Collections.Generic.List[string]]::new()
    foreach ($it in @($pl.Items)) {
        $stop = $null; $skip = $null
        try {
            $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'group.delete' -GroupObjectId $it.Id -AppRole $AppRole
            if (-not $chk.Allowed) { $stop = $chk.Reason }
            else {
                $g = Get-EpsGroupReadBackById -Id $it.Id -Waits @()
                if ("$($g.displayName)" -cne "$($it.Name)") { $skip = "it is named $($g.displayName) in the tenant now - read the groups again" }
                elseif ($g.isAssignableToRole -eq $true) { $skip = 'it is role-assignable in the tenant now - never deleted here' }
                elseif (@($g.groupTypes) -contains 'Unified') { $skip = 'a Microsoft 365 group - delete it in Microsoft Entra (it has its own recycle bin)' }
                else {
                    $uses = @(Get-EpsTgtCaPoliciesUsingGroup -Id $it.Id)
                    if ($uses.Count) { $skip = "a Conditional Access policy uses it now: $($uses -join ', ')" }
                    elseif (-not ($iu = Get-EpsTgtIntuneUsingGroup -Id $it.Id).Read) { $stop = "its Intune assignments could not be read now ($($iu.Reason)) - a group is deleted only when nothing uses it, read live" }
                    elseif (@($iu.Uses).Count) { $skip = "an Intune assignment uses it now: $(@($iu.Uses | Select-Object -First 10) -join ', ')" }
                    elseif ($ou = Get-EpsTgtGroupOtherUse -Id $it.Id) { $skip = $ou }   # 2.1.110 review round 1 (MEDIUM 3): nested in a group, licences, app roles
                    else {
                        $mem = @(Invoke-EpsGraph -Path "v1.0/groups/$($it.Id)/members?`$select=id" -All | ForEach-Object { "$($_.id)" } | Where-Object { $_ })
                        # review round 1 (MEDIUM 3): the owners are saved too, and put back on Restore
                        $own = @(Invoke-EpsGraph -Path "v1.0/groups/$($it.Id)/owners?`$select=id" -All | ForEach-Object { "$($_.id)" } | Where-Object { $_ })
                        $isDyn = @($g.groupTypes) -contains 'DynamicMembership'
                        $gj = [ordered]@{ mailNickname = "$($g.mailNickname)"; groupTypes = @($g.groupTypes); securityEnabled = $true; mailEnabled = $false; membershipRule = "$($g.membershipRule)"; membershipRuleProcessingState = "$($g.membershipRuleProcessingState)"; owners = @($own) }
                        # SAVED FIRST (no save, no delete): the group as it is - eps.TgtDeletedGroup (Restore for 30 days) and the journal
                        $p0 = @{ o = $it.Id; n = "$($g.displayName)"; ds = $(if ("$($g.description)") { "$($g.description)" } else { [DBNull]::Value }); t = $(if ($isDyn) { 'Dynamic' } else { 'Assigned' }); pk = $(if ($it.PackageId) { $it.PackageId } else { [DBNull]::Value })
                                gj = ($gj | ConvertTo-Json -Compress -Depth 4); m = (ConvertTo-Json -InputObject @($mem) -Compress); mc = $mem.Count; by = $Actor; r = "$Reason".Substring(0, [math]::Min(400, "$Reason".Length)) } +
                              (New-EpsJournalParameters -Actor $Actor -Entity 'TgtGroup' -Key $it.Id -Action 'Backup' -Before ([ordered]@{ id = $it.Id; displayName = "$($g.displayName)"; group = $gj; members = $mem } | ConvertTo-Json -Compress -Depth 5) -After ([ordered]@{ before = 'delete (not linked)'; reason = $Reason } | ConvertTo-Json -Compress))
                        $bid = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p0 -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
INSERT INTO eps.TgtDeletedGroup (ObjectId, DisplayName, Description, GroupType, PackageId, GroupJson, MemberIds, MemberCount, DeletedBy, Reason)
VALUES (TRY_CONVERT(UNIQUEIDENTIFIER, @o), LEFT(@n, 256), LEFT(@ds, 1024), @t, @pk, @gj, @m, @mc, @by, @r);
DECLARE @id INT = SCOPE_IDENTITY();
$(Get-EpsJournalSql)
COMMIT;
SELECT @id;
"@
                        if (-not "$bid") { throw 'the group could not be saved before the delete - nothing deleted' }
                        & $Log 'Info' "delete not-linked group $($it.Name) ($($it.Id)), $($mem.Count) member(s) saved first, requested by $Actor"
                        Set-EpsTargetingGroupObject -Id $it.Id -Delete   # THE PIN: the Graph write lives in EPS-GroupWrite.ps1
                        if (-not (Test-EpsTgtGroupGone -Id $it.Id)) { $stop = 'read back: the group is still there' }
                        else {
                            $p1 = @{ g = $it.Id } + (New-EpsJournalParameters -Actor $Actor -Entity 'TgtGroup' -Key $it.Id -Action 'Delete' -Before ([ordered]@{ displayName = "$($g.displayName)"; members = $mem.Count; saved = "$bid" } | ConvertTo-Json -Compress) -After ([ordered]@{ deleted = $true; reason = $Reason } | ConvertTo-Json -Compress))
                            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p1 -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.TgtMemberSnap WHERE GroupObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g);
DELETE FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g);
$(Get-EpsJournalSql)
COMMIT;
"@)
                            $done.Add("$($it.Name)$(if ($iu.NoIntune) { " ($($iu.Reason))" })")
                        }
                    }
                }
            }
        } catch { $e = (("$($_.Exception.Message)") -split '->')[-1].Trim(); if ($e -match '(?i)403|Authorization_RequestDenied|privilege') { $e += ' (the engine needs Group.ReadWrite.All - run the install again to grant it)' }; $stop = $e }
        if ($skip) { & $Log 'Warning' "delete $($it.Name): refused - $skip"; $skipped.Add("$($it.Name): $skip"); continue }
        if ($stop) {
            & $Log 'Warning' "delete $($it.Name): $stop - stopped"
            $left = @($pl.Items | Select-Object -Skip ($done.Count + $skipped.Count + 1) | ForEach-Object { $_.Name })
            $txt = "$(if ($done.Count) { "Deleted and read back: $($done -join '; '). " })$(if ($skipped.Count) { "Refused: $($skipped -join '; '). " })Stopped at $($it.Name): $stop.$(if ($left.Count) { " Not deleted: $($left -join ', ')." })"
            return @{ Result = $(if ($done.Count) { 'partial' } else { 'failed' }); Text = $txt; Reason = "$($it.Name): $stop" }
        }
    }
    $txt = "$(if ($done.Count) { "Deleted and read back: $($done -join '; '). Each group can be restored for $script:EpsTgtRestoreDays days (Deleted groups)." })$(if ($skipped.Count) { " Refused (used or changed since the plan): $($skipped -join '; ')." })".Trim()
    if (-not $done.Count) { return @{ Result = 'refused'; Reason = ($skipped -join '; '); Text = $txt } }
    @{ Result = $(if ($skipped.Count) { 'partial' } else { 'ok' }); Text = $txt; Reason = ($skipped -join '; '); After = @{ deleted = @($done); refused = @($skipped) } }
}

function Get-EpsTgtDeletedGroups {
    # SQL READ (GET /api/targeting/unmanaged's "Deleted groups"): the groups deleted from "Not linked - can be deleted", newest first,
    # each with whether it can still be restored (30 days, not restored yet)
    param([Parameter(Mandatory)][string]$ConnectionString)
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = $script:EpsTgtRestoreDays } -Query @'
SELECT TOP (500) DeletedId, CONVERT(NVARCHAR(36), ObjectId) AS ObjectId, DisplayName, GroupType, PackageId, MemberCount, DeletedAtUtc, DeletedBy, Reason, RestoredAtUtc, RestoredBy,
       CONVERT(NVARCHAR(36), RestoredObjectId) AS RestoredObjectId, RestoreText, CAST(CASE WHEN RestoredAtUtc IS NULL AND DeletedAtUtc >= DATEADD(day, -@d, SYSUTCDATETIME()) THEN 1 ELSE 0 END AS BIT) AS CanRestore
FROM eps.TgtDeletedGroup ORDER BY DeletedAtUtc DESC
'@ | ForEach-Object { [pscustomobject]@{ deletedId = [int]$_.DeletedId; objectId = "$($_.ObjectId)"; name = "$($_.DisplayName)"; groupType = "$($_.GroupType)"; packageId = "$($_.PackageId)"; members = [int]$_.MemberCount
        deletedAtUtc = $_.DeletedAtUtc; deletedBy = "$($_.DeletedBy)"; reason = "$($_.Reason)"; restoredAtUtc = $(if ($_.RestoredAtUtc -is [datetime]) { $_.RestoredAtUtc }); restoredBy = "$($_.RestoredBy)"
        restoredObjectId = "$($_.RestoredObjectId)"; restoreText = "$($_.RestoreText)"; canRestore = ($_.CanRestore -eq $true) } })
}

function Get-EpsTgtRestorePlan {
    # SQL READ (the web's plan AND the engine's check again). Restore one deleted group (-DeletedId): kept, not restored yet, within
    # 30 days, its name not taken in the last read. -> @{ Ok; Reasons; Row; Expected }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$DeletedId)
    $why = [System.Collections.Generic.List[string]]::new()
    $r = if ("$DeletedId" -match '^\d{1,9}$') { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = [int]$DeletedId } -Query 'SELECT DeletedId, CONVERT(NVARCHAR(36), ObjectId) AS ObjectId, DisplayName, Description, GroupType, PackageId, GroupJson, MemberIds, MemberCount, DeletedAtUtc, RestoredAtUtc FROM eps.TgtDeletedGroup WHERE DeletedId = @i')[0] }
    if (-not $r) { $why.Add('no such deleted group') }
    elseif ($r.RestoredAtUtc -is [datetime]) { $why.Add("$($r.DisplayName) was restored already") }
    elseif (([datetime]::UtcNow - [datetime]::SpecifyKind([datetime]$r.DeletedAtUtc, 'Utc')).TotalDays -gt $script:EpsTgtRestoreDays) { $why.Add("$($r.DisplayName) was deleted more than $script:EpsTgtRestoreDays days ago - it is not restored any more") }
    elseif ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = "$($r.DisplayName)" } -Query 'SELECT COUNT(*) FROM eps.TgtGroupSnap WHERE DisplayName = @n')) { $why.Add("a group named $($r.DisplayName) exists again") }
    @{ Ok = -not $why.Count; Reasons = @($why); Row = $r; Expected = $(if ($r) { Get-EpsTgtOpsHash -Lines @("restore|$($r.DeletedId)|$($r.DisplayName)|$($r.MemberCount)") } else { '' }) }
}

function Invoke-EpsTgtGroupRestore {
    <# ENGINE (POST /api/targeting/deleted/{id}/restore, a SuperAdmin's signed request). The plan again (-Expected), the name looked up
       LIVE (never made twice), the group made again with the same name, description, type and rule (New-EpsTargetingGroupObject),
       read back by id, an Assigned group's saved members added back (Add-EpsTargetingGroupMembers; a member that is gone is said),
       the record marked restored, journaled. The new group has a NEW object id: a policy that used the old one never used it here. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$DeletedId, [Parameter(Mandatory)][string]$Expected,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a group is restored only in the engine, from a signed request' } }
    if ($AppRole -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'restoring a group needs the Entra Policy Suite SuperAdmin role' } }
    $pl = Get-EpsTgtRestorePlan -ConnectionString $ConnectionString -DeletedId $DeletedId
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    if ("$Expected" -ne "$($pl.Expected)") { return @{ Result = 'changed'; Reason = 'the deleted group is not as in your plan any more' } }
    $r = $pl.Row; $name = "$($r.DisplayName)"
    $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'group.delete' -PackageIds @(@("$($r.PackageId)") | Where-Object { $_ }) -AppRole $AppRole
    if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    try {
        if (Get-EpsGroupByName -DisplayName $name) { return @{ Result = 'changed'; Reason = "a group named $name is in the tenant now - nothing was created" } }
        $gj = "$($r.GroupJson)" | ConvertFrom-Json -AsHashtable
        $isDyn = "$($r.GroupType)" -eq 'Dynamic'
        # 2.1.117 (review D L1): a Dynamic group made again counts against the tenant's 15,000 too (item 20; fail closed when not read)
        if ($isDyn) { $quota = Test-EpsTgtDynamicQuota -Needed 1; if ($quota) { return @{ Result = 'refused'; Reason = $quota } } }
        $nick = if ("$($gj.mailNickname)"){ "$($gj.mailNickname)" } else { (Test-EpsTgtNameLimits -Name $name).MailNickname }
        $body = [ordered]@{ displayName = $name; mailNickname = $nick; mailEnabled = $false; securityEnabled = $true; groupTypes = @() }
        if ($r.Description -is [string] -and "$($r.Description)") { $body.description = "$($r.Description)" }
        if ($isDyn) { $body.groupTypes = @('DynamicMembership'); $body.membershipRule = "$($gj.membershipRule)"; $body.membershipRuleProcessingState = $(if ("$($gj.membershipRuleProcessingState)" -in 'On', 'Paused') { "$($gj.membershipRuleProcessingState)" } else { 'On' }) }
        & $Log 'Info' "restore group $name (deleted $($r.DeletedAtUtc)), requested by $Actor"
        $made = New-EpsTargetingGroupObject -Body $body   # THE PIN: the Graph write lives in EPS-GroupWrite.ps1
        $g = Get-EpsGroupReadBackById -Id "$($made.id)"
        if ("$($g.displayName)" -cne $name) { throw "read back: the group is named $($g.displayName)" }
        $add = @{ Added = 0; Failed = @(); Gone = @(); Errors = @() }
        $ids = @("$($r.MemberIds)" | ConvertFrom-Json | Where-Object { $_ })
        if (-not $isDyn -and $ids.Count) { $add = Add-EpsTargetingGroupMembers -Id "$($g.id)" -MemberIds $ids }
        # 2.1.110 review round 1 (MEDIUM 3): the saved owners put back (a group deleted before this version has none saved)
        $oids = @(@($gj.owners) | Where-Object { $_ } | ForEach-Object { "$_" })
        $own = @{ Added = 0; Failed = @(); Gone = @(); Errors = @() }
        if ($oids.Count) { $own = Add-EpsTargetingGroupOwners -Id "$($g.id)" -OwnerIds $oids }
        # LOW 14: gone from the tenant (404) is told apart from "could not add: <reason>" (403 / 429 / 5xx)
        $notAdded = { param($res, $what)
            $o = @(); if (@($res.Gone).Count) { $o += "$(@($res.Gone).Count) $what gone from the tenant" }
            foreach ($grp in @(@($res.Errors) | Group-Object { "$($_.Reason)" })) { $o += "$($grp.Count) $what could not be added: $($grp.Name)" }
            if ($o.Count) { " ($($o -join '; '))" } else { '' } }
        $txt = "$name made again as a NEW group (new object id) with the saved name$(if ($isDyn) { ' and rule (Entra fills its members again)' } else { ", $($add.Added) of $($ids.Count) member(s)$(& $notAdded $add 'member(s)')" }), $($own.Added) of $($oids.Count) owner(s)$(& $notAdded $own 'owner(s)')"
        $p = @{ i = [int]$r.DeletedId; by = $Actor; o = "$($g.id)"; t = $txt.Substring(0, [math]::Min(400, $txt.Length)) } +
             (New-EpsJournalParameters -Actor $Actor -Entity 'TgtGroup' -Key "$($g.id)" -Action 'Create' -Before ([ordered]@{ deletedId = [int]$r.DeletedId; oldId = "$($r.ObjectId)" } | ConvertTo-Json -Compress) -After ([ordered]@{ restored = $name; members = $add.Added; owners = $own.Added; reason = $Reason } | ConvertTo-Json -Compress))
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.TgtDeletedGroup SET RestoredAtUtc = SYSUTCDATETIME(), RestoredBy = @by, RestoredObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @o), RestoreText = @t WHERE DeletedId = @i AND RestoredAtUtc IS NULL;
$(Get-EpsJournalSql)
COMMIT;
"@)
        $nf = @($add.Failed).Count + @($own.Failed).Count
        @{ Result = $(if ($nf) { 'partial' } else { 'ok' }); Text = "Restored and read back: $txt. It is a NEW group with a new object id - a policy or assignment that named the old id does not name it; the targeting sync reads it at its next run."
           Reason = $(if ($nf) { "$(@($add.Failed).Count) member(s) and $(@($own.Failed).Count) owner(s) not added back" }); After = @{ objectId = "$($g.id)"; members = $add.Added; owners = $own.Added } }
    } catch { $e = (("$($_.Exception.Message)") -split '->')[-1].Trim(); if ($e -match '(?i)403|Authorization_RequestDenied|privilege') { $e += ' (the engine needs Group.ReadWrite.All - run the install again to grant it)' }; @{ Result = 'failed'; Text = "Not restored: $e"; Reason = $e } }
}

function Get-EpsTgtStandardNamePlan {
    <# SQL READ (the web's plan AND the engine's check again). "Rename to the standard name ..." of ONE group whose name does not follow
       its package (managed by its use, or unmanaged): the proposed name (Get-EpsTgtStandardName), or -NewName the person typed - it
       must parse as a name of the group's package, keep the rules for a name (no '-', Entra's limits) and be free. Never automatic.
       -> @{ Ok; Reasons; Id; Name; NewName; Expected } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId, [string]$NewName)
    $id = "$GroupObjectId".ToLowerInvariant(); $why = [System.Collections.Generic.List[string]]::new()
    $r = if (Test-EpsTgtWebGuid $id) { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $id } -Query 'SELECT CONVERT(NVARCHAR(36), ObjectId) AS ObjectId, DisplayName, PackageId, GroupType, Role, Unmanaged, AdoptedBy FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')[0] }
    $name = if ($r) { "$($r.DisplayName)" } else { $id }; $new = "$NewName".Trim()
    if (-not $r) { $why.Add('not in the last read of the targeting groups - read them again') }
    elseif (-not ($r.PackageId -is [string] -and "$($r.PackageId)")) { $why.Add('the group is in no targeting package') }
    elseif (-not ($r.Unmanaged -eq $true -or "$($r.AdoptedBy)" -eq 'use')) { $why.Add('its name follows the naming already') }
    elseif ((Get-EpsTgtGroupProtection -ConnectionString $ConnectionString -GroupObjectId $id).BreakGlass) { $why.Add('the break-glass group keeps its name (Conditional Access finds it by its name)') }
    else {
        $c = Get-EpsTgtContent -ConnectionString $ConnectionString
        $pk = $c.Packages["$($r.PackageId)"]
        if (-not $pk) { $why.Add("the package $($r.PackageId) does not exist") }
        else {
            if (-not $new) { $sn = Get-EpsTgtStandardName -Name $name -Package $pk -Role "$($r.Role)" -GroupType "$($r.GroupType)" -Content $c; if ($sn.Ok) { $new = $sn.Name } else { $why.Add("$($sn.Reason)") } }
            if ($new) {
                $np = Test-EpsTgtNamePart -Text $new; if (-not $np.Ok) { $why.Add($np.Reason) }
                $p = ConvertFrom-EpsTgtName -Name $new -Package $pk -Content $c; if (-not $p.Parsed) { $why.Add("$new is not a $($pk.Id) name: $($p.Reason)") }
                elseif ("$($p.GroupType)" -and "$($p.GroupType)" -ne "$($r.GroupType)") { $why.Add("the name says $($p.GroupType), the group is $($r.GroupType)") }
                foreach ($w in @((Test-EpsTgtNameLimits -Name $new).Reasons)) { $why.Add("$w") }
                if ($new -ceq $name) { $why.Add('the new name is the name it has') }
                elseif ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $new } -Query 'SELECT COUNT(*) FROM eps.TgtGroupSnap WHERE DisplayName = @n')) { $why.Add("a group named $new exists") }
            }
        }
    }
    @{ Ok = -not $why.Count; Reasons = @($why); Id = $id; Name = $name; NewName = $new; Expected = (Get-EpsTgtOpsHash -Lines @("stdname|$id|$name|$new")) }
}

function Invoke-EpsTgtGroupStandardRename {
    <# ENGINE (POST /api/targeting/groups/standard-name, a SuperAdmin's signed request). The plan again (-Expected), the package role,
       read LIVE by id (still the old name), the new name free (Get-EpsGroupByName), the displayName PATCH (Set-EpsTargetingGroupObject),
       the read back by id, the snapshot name updated (the next sync reads it by its new name), journaled. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId, [string]$NewName, [Parameter(Mandatory)][string]$Expected,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a group is renamed only in the engine, from a signed request' } }
    if ($AppRole -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'renaming a group needs the Entra Policy Suite SuperAdmin role' } }
    $pl = Get-EpsTgtStandardNamePlan -ConnectionString $ConnectionString -GroupObjectId $GroupObjectId -NewName $NewName
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    if ("$Expected" -ne "$($pl.Expected)") { return @{ Result = 'changed'; Reason = 'the name is not the one in your plan any more - open the plan again' } }
    try {
        $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'group.rename' -GroupObjectId $pl.Id -AppRole $AppRole
        if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
        $g = Get-EpsGroupReadBackById -Id $pl.Id -Waits @()
        if ("$($g.displayName)" -cne "$($pl.Name)") { return @{ Result = 'changed'; Reason = "it is named $($g.displayName) in the tenant now - read the groups again" } }
        if (Get-EpsGroupByName -DisplayName "$($pl.NewName)") { return @{ Result = 'changed'; Reason = "a group named $($pl.NewName) is in the tenant now" } }
        & $Log 'Info' "rename group $($pl.Name) -> $($pl.NewName) (the standard name, requested by $Actor)"
        Set-EpsTargetingGroupObject -Id $pl.Id -Patch ([ordered]@{ displayName = "$($pl.NewName)" })   # THE PIN
        $b = Get-EpsGroupReadBackById -Id $pl.Id -Waits @()
        if ("$($b.displayName)" -cne "$($pl.NewName)") { return @{ Result = 'failed'; Text = "read back: the group is named $($b.displayName)"; Reason = "read back: $($b.displayName)" } }
        $p = @{ g = $pl.Id; n = "$($pl.NewName)" } + (New-EpsJournalParameters -Actor $Actor -Entity 'TgtGroup' -Key $pl.Id -Action 'Update' -Before (@{ displayName = $pl.Name } | ConvertTo-Json -Compress) -After ([ordered]@{ displayName = $pl.NewName; why = 'the standard name'; reason = $Reason } | ConvertTo-Json -Compress))
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.TgtGroupSnap SET DisplayName = LEFT(@n, 256) WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g);
$(Get-EpsJournalSql)
COMMIT;
"@)
        @{ Result = 'ok'; Text = "Renamed and read back: $($pl.Name) -> $($pl.NewName). Conditional Access policies and Intune assignments name a group by its object id: nothing they target changed. The next targeting sync reads it by its new name."; Before = @{ displayName = $pl.Name }; After = @{ displayName = $pl.NewName } }
    } catch { $e = (("$($_.Exception.Message)") -split '->')[-1].Trim(); if ($e -match '(?i)403|Authorization_RequestDenied|privilege') { $e += ' (the engine needs Group.ReadWrite.All - run the install again to grant it)' }; @{ Result = 'failed'; Text = "Not renamed: $e"; Reason = $e } }
}

function Get-EpsTgtGroupOps110Preview {
    # SQL READ. The plan route's answer for the 2.1.110 actions: unlinkeddelete | restore | standardname -> @{ Ok; Reason; Summary; Expected; Checks; Objects; ConfirmText; NewName }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Action, [hashtable]$Query = @{}, [string]$AppRole)
    $check = { param($state, $name, $text) [ordered]@{ state = $state; name = $name; text = $text } }
    $who = if ($AppRole -ne 'SuperAdmin') { @(& $check 'fail' 'Who' 'this needs the Entra Policy Suite SuperAdmin role') } else { @() }
    if ($Action -eq 'unlinkeddelete') {
        $ids = @("$($Query.groupObjectIds)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { Test-EpsTgtWebGuid $_ })
        $pl = Get-EpsTgtUnlinkedDeletePlan -ConnectionString $ConnectionString -GroupObjectIds $ids -Total $(if ("$($Query.total)" -match '^\d{1,6}$') { [int]"$($Query.total)" } else { 0 })
        $checks = @($who) + @($pl.Items | ForEach-Object { & $check $(if ($_.Ok) { 'ok' } else { 'fail' }) $_.Name $(if ($_.Ok) { 'not linked to any Conditional Access policy or Intune assignment in the last read' } else { $_.Reason }) }) +
            @(& $check 'info' 'Kept first' "each group's name, description, type, rule and members are saved before it is deleted - Restore makes it again for $script:EpsTgtRestoreDays days (Entra security groups have no recycle bin)") +
            @(& $check 'info' 'Checked live again' 'just before each delete the engine reads the group, every Conditional Access policy and every Intune assignment again - a group used since, or role-assignable, is refused')
        return @{ Ok = ($pl.Ok -and -not $who.Count); Reason = (@(@($pl.Reasons) + @($who | ForEach-Object { $_.text })) -join '; '); Expected = $pl.Expected; ConfirmText = $pl.ConfirmText; Checks = $checks
            Objects = @($pl.Items | ForEach-Object { [ordered]@{ name = $_.Name; before = "$($_.Type) group, $(if ($null -ne $_.Members) { "$($_.Members) member(s)" } else { 'members unknown' })"; after = 'deleted (restorable)'; note = $(if ($_.Ok) { 'saved first' } else { $_.Reason }) } })
            Summary = "Deletes $(@($pl.Items).Count) group(s) nothing uses. Type $(if (@($pl.Items).Count -eq 1) { 'its name' } else { "'$($pl.ConfirmText)'" }) to confirm." }
    }
    if ($Action -eq 'restore') {
        $pl = Get-EpsTgtRestorePlan -ConnectionString $ConnectionString -DeletedId "$($Query.deletedId)"
        $r = $pl.Row
        $checks = @($who) + @(if ($pl.Ok) { & $check 'ok' "$($r.DisplayName)" "made again with its name, description, type and $(if ("$($r.GroupType)" -eq 'Dynamic') { 'rule' } else { "$($r.MemberCount) saved member(s)" })" } else { foreach ($x in $pl.Reasons) { & $check 'fail' 'Restore' "$x" } }) +
            @(& $check 'info' 'A new object id' 'the restored group has a new object id - nothing was linked to the deleted one when it went')
        return @{ Ok = ($pl.Ok -and -not $who.Count); Reason = (@(@($pl.Reasons) + @($who | ForEach-Object { $_.text })) -join '; '); Expected = $pl.Expected; Checks = $checks
            Objects = @(if ($r) { [ordered]@{ name = "$($r.DisplayName)"; before = "deleted $($r.DeletedAtUtc)"; after = "$($r.GroupType) group"; note = "$($r.MemberCount) member(s) saved" } })
            Summary = "Makes $(if ($r) { $r.DisplayName } else { 'the group' }) again." }
    }
    $pl = Get-EpsTgtStandardNamePlan -ConnectionString $ConnectionString -GroupObjectId "$($Query.groupObjectId)" -NewName "$($Query.newName)"
    $checks = @($who) + @(if ($pl.Ok) { & $check 'ok' $pl.Name "-> $($pl.NewName)" } else { foreach ($x in $pl.Reasons) { & $check 'fail' 'The new name' "$x" } }) +
        @(& $check 'info' 'Policies' 'Conditional Access policies and Intune assignments name a group by its object id, never by its name: a rename changes no policy and no assignment.')
    @{ Ok = ($pl.Ok -and -not $who.Count); Reason = (@(@($pl.Reasons) + @($who | ForEach-Object { $_.text })) -join '; '); Expected = $pl.Expected; Checks = $checks; NewName = $pl.NewName
       Objects = @([ordered]@{ name = $pl.Name; before = $pl.Name; after = $pl.NewName; note = 'the same group (object id), a new name' })
       Summary = "Renames $($pl.Name) to the standard name $($pl.NewName)." }
}

# ---- TGT-TWINS-ALL-1: the engine's own twins + verify ------------------------------------------------------------------------
$script:EpsTgtAutoTwinsMax = 200   # at most this many twins per run (the rest the next run); verify takes the pairs last verified more than 24 h ago
$script:EpsTgtAutoTwinsKey = 'targeting.move.autotwins'   # the last run's result per group (the move page reads it) - ENGINE STATE, not a setting a person sets: a lower-case row name like 'guard.strict' / 'proof-start.app', outside the catalog; the Settings page lists it under "Engine state" (2.1.110 gate round 3)
$script:EpsTgtAutoTwinsVerifyMax = 50   # 2.1.110 review round 1 (LOW 15): at most this many pairs verified per run (a forced request too)

function Invoke-EpsTgtAutoTwins {
    <# ENGINE (the TargetingMembership run, after the membership engine; and its "Create missing twins and verify now" request). Owner
       2026-12-09: "just create them + cverify" / "they are side by side and impacts none". ONLY while EPS fills groups is on: every
       managed Dynamic group with a definition and no Assigned twin gets its twin through the EXISTING create (Invoke-EpsTgtGroupCreate
       -EngineTwin: the names looked up live, the POST, the read back, journaled as the engine), in batches of 50, part A's guard set
       asked first; a group that cannot be made (a right, a name taken) is said and the others go on. Then the EXISTING verify
       (Invoke-EpsTgtMoveVerify) for every pair made now or last verified more than 24 h ago. Nothing is linked to a policy; no policy changes.
       The result per group is stored in the engine-state row targeting.move.autotwins (the move page). -> @{ Ran; Created; Failed; Verified; Text } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [switch]$Force, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" })
    $out = @{ Ran = $false; Created = 0; Failed = 0; Verified = 0; Text = '' }
    if (-not (Get-EpsTgtFillsGroups -ConnectionString $ConnectionString)) { $out.Text = 'EPS fills groups is off - no twin is created'; & $Log 'Info' "twins: $($out.Text)"; return $out }
    $out.Ran = $true
    $actor = 'Entra Policy Suite engine'
    $conf = @{ Allow = $true; Verified = $true; Identity = $actor; Text = 'the engine''s own twin (TGT-TWINS-ALL-1, EPS fills groups on)' }
    $rows = @(Get-EpsTgtMoveRows -ConnectionString $ConnectionString)
    $todo = @($rows | Where-Object { $_.step -eq 'build' } | Select-Object -First $script:EpsTgtAutoTwinsMax)
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache
    $res = [ordered]@{}; $made = [System.Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt $todo.Count; $i += 50) {
        $batch = @($todo[$i..([math]::Min($todo.Count, $i + 50) - 1)])
        $h = Get-EpsTgtFillGuardHook -ConnectionString $ConnectionString -GroupObjectIds @($batch | ForEach-Object { $_.objectId }) -Action 'twins.create'
        if ($h) { foreach ($b in $batch) { $res[$b.objectId] = [ordered]@{ name = $b.name; result = 'held'; text = "held by the guard set: $h"; atUtc = [datetime]::UtcNow.ToString('o') } }; & $Log 'Warning' "twins: $($batch.Count) held by the guard set - $h"; continue }
        # 2.1.116 GROUP-CREATE-BATCH-1: the twins of these 50 through ONE batched create (the same checks per twin; the look-ups,
        # creates and read-backs 20 per Graph $batch call) - 199 groups in about 2-3 min instead of 37 min one by one
        $pre = @{}; $reqs = [System.Collections.Generic.List[object]]::new()
        foreach ($b in $batch) {
            try {
                $d = $c.Definitions["$($b.definitionId)"]
                if (-not $d) { $pre["$($b.objectId)"] = 'its definition is not there'; continue }
                $cp = Get-EpsTgtCreatePlan -ConnectionString $ConnectionString -Definition $d -Content $c -GroupTypes @('Assigned')
                if (-not $cp.Ok) { $pre["$($b.objectId)"] = (@($cp.Reasons) -join '; '); continue }
                $reqs.Add(@{ Key = "$($b.objectId)"; DefinitionId = "$($b.definitionId)"; GroupTypes = @('Assigned'); Expected = "$($cp.Expected)"; Reason = "the Assigned twin of $($b.name) (EPS fills groups is on)" })
            } catch { $pre["$($b.objectId)"] = (("$($_.Exception.Message)") -split '->')[-1].Trim() }
        }
        $crs = @{}
        if ($reqs.Count) {
            try { $crs = Invoke-EpsTgtGroupCreateBatch -ConnectionString $ConnectionString -Requests $reqs.ToArray() -Actor $actor -AppRole 'SuperAdmin' -Confirmation $conf -EngineTwin -Log $Log }
            catch { $e0 = (("$($_.Exception.Message)") -split '->')[-1].Trim(); foreach ($q in $reqs) { $pre[$q.Key] = $e0 } }
        }
        foreach ($b in $batch) {
            $why = $pre["$($b.objectId)"]; $cr = $crs["$($b.objectId)"]
            if (-not $why -and -not $cr) { $why = 'no answer from the create' }
            if (-not $why -and "$($cr.Result)" -ne 'ok') { $why = "$(if ($cr.Reason) { $cr.Reason } else { $cr.Text })" }
            if ($why) { $out.Failed++; $res[$b.objectId] = [ordered]@{ name = $b.name; result = 'failed'; text = "not created: $why"; atUtc = [datetime]::UtcNow.ToString('o') }; & $Log 'Warning' "twins: $($b.name) - not created: $why (the others go on)"; continue }
            $out.Created++; $made.Add("$($b.objectId)"); $res[$b.objectId] = [ordered]@{ name = $b.name; result = 'created'; text = "$($cr.Text)"; atUtc = [datetime]::UtcNow.ToString('o') }
        }
    }
    # the verify: every pair made now, and every pair with no verify in the last 24 h (Invoke-EpsTgtMoveVerify, 50 at a time)
    $old = @($rows | Where-Object { $_.twinObjectId -and (-not $_.verifiedAtUtc -or $Force -or (([datetime]::UtcNow - ([datetime]"$($_.verifiedAtUtc)").ToUniversalTime()).TotalHours -ge 24)) } | ForEach-Object { "$($_.objectId)" })
    $ver = @(@($made) + @($old) | Select-Object -Unique)
    # 2.1.110 review round 1 (LOW 15): at most $script:EpsTgtAutoTwinsVerifyMax pairs verified per run (the ones made now first) - a
    # person's request (-Force) may take pairs verified less than 24 h ago, still capped; the rest the next run
    if ($ver.Count -gt $script:EpsTgtAutoTwinsVerifyMax) { & $Log 'Info' "twins: $($ver.Count) pair(s) to verify - $($script:EpsTgtAutoTwinsVerifyMax) now, the rest at the next run"; $ver = @($ver | Select-Object -First $script:EpsTgtAutoTwinsVerifyMax) }
    for ($i = 0; $i -lt $ver.Count; $i += 50) {
        $vb = @($ver[$i..([math]::Min($ver.Count, $i + 50) - 1)])
        try { $v = Invoke-EpsTgtMoveVerify -ConnectionString $ConnectionString -GroupObjectIds $vb -Actor $actor -AppRole 'SuperAdmin' -Reason 'the engine''s verify of the twins (TGT-TWINS-ALL-1)' -Confirmation $conf -Log $Log; $out.Verified += $vb.Count }
        catch { & $Log 'Warning' "twins: the verify of $($vb.Count) pair(s) failed - $((("$($_.Exception.Message)") -split "`n")[0])" }
    }
    $out.Text = "$($out.Created) twin(s) created, $($out.Failed) not created, $($out.Verified) pair(s) verified"
    if ($res.Count) { try { Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name $script:EpsTgtAutoTwinsKey -Value ([ordered]@{ atUtc = [datetime]::UtcNow.ToString('o'); groups = $res } | ConvertTo-Json -Compress -Depth 5) -Actor $actor -Reason $out.Text } catch { & $Log 'Warning' "twins: the result could not be stored - $((("$($_.Exception.Message)") -split "`n")[0])" } }
    & $Log $(if ($out.Failed) { 'Warning' } else { 'Info' }) "twins: $($out.Text)"
    $out
}
