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
if (-not (Get-Command Get-EpsBreakGlassGroupSql -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'EPS-DeployReady.ps1') }   # 2.1.146: the break-glass groups under every name, the CA number in a name

# the GUI's report names (EPS-WebApi $script:EpsWebTgtReports) -> WRITE's report ids (EPS-TgtReports $script:EpsTgtReports)
$script:EpsTgtWebReportIds = [ordered]@{
    CaPilot = 'ca-pilot'; CaGuidanceGaps = 'ca-guidance-gaps'; CaWrongTargeting = 'ca-wrong-targeting'; CaBreakGlass = 'ca-breakglass'
    IntunePilot = 'intune-pilot'; IntuneUnassigned = 'intune-unassigned'; CoverageGap = 'coverage-gap' }
# CORE's Intune object type (the sync part name in eps.TgtIntuneSnap / TgtLinkSnap) -> WRITE's assignable collection key
$script:EpsTgtWebIntuneTypes = @{
    configurationPolicy = 'configurationPolicies'; deviceConfiguration = 'deviceConfigurations'; deviceCompliancePolicy = 'deviceCompliancePolicies'
    intent = 'intents'; deviceManagementScript = 'deviceManagementScripts'; deviceHealthScript = 'deviceHealthScripts'
    enrollmentConfiguration = 'deviceEnrollmentConfigurations'; mobileApp = 'mobileApps'
    # 2.1.151 INTUNE-ALL-KINDS-1: the other kinds a group is linked to (policy sets stay read only: changed in Intune)
    iosManagedAppProtection = 'iosManagedAppProtections'; androidManagedAppProtection = 'androidManagedAppProtections'; windowsManagedAppProtection = 'windowsManagedAppProtections'
    mobileAppConfiguration = 'mobileAppConfigurations'; targetedManagedAppConfiguration = 'targetedManagedAppConfigurations'
    windowsFeatureUpdateProfile = 'windowsFeatureUpdateProfiles'; windowsQualityUpdateProfile = 'windowsQualityUpdateProfiles'; windowsDriverUpdateProfile = 'windowsDriverUpdateProfiles'
    deviceShellScript = 'deviceShellScripts'; deviceCustomAttributeShellScript = 'deviceCustomAttributeShellScripts'; autopilotProfile = 'windowsAutopilotDeploymentProfiles' }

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
        'ok' { return @{ Result = 'ok'; Text = $(if ($why -and (Get-EpsTgtWebValue $Value @('NotShown')) -eq $true) { $why } elseif ($why) { "$Done $why" } else { $Done }); Reason = $why; NotShown = ((Get-EpsTgtWebValue $Value @('NotShown')) -eq $true); Unclear = ((Get-EpsTgtWebValue $Value @('Unclear')) -eq $true); Partial = ((Get-EpsTgtWebValue $Value @('Partial')) -eq $true); End = (Get-EpsTgtWebValue $Value @('End')); Before = (Get-EpsTgtWebValue $Value @('Before')); After = (Get-EpsTgtWebValue $Value @('After')) } }
        'awaitingapproval' { return @{ Result = 'pending'; Text = 'Waiting for a second approver of this package: another package Manager approves it (Administration > People & roles > Package access).'; Reason = $why } }
        'needsdelegation' { return @{ Result = 'pending'; Text = "Prepared, not applied yet: Intune is written only under a write right granted for this one change. $why"; Reason = $why } }
        'missing' { return @{ Result = 'refused'; Reason = $(if ($why) { $why } else { 'it is not there (any more)' }) } }
        # State (2.1.159): different | unsure - the change was sent; a page never says "Not changed" for it
        { $_ -in 'refused', 'changed', 'failed', 'dryrun', 'partial', 'pending' } { return @{ Result = $res; Text = $why; Reason = $why; State = "$(Get-EpsTgtWebValue $Value @('State'))" } }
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
    # -ProofOf (2.1.138 BATCH-PROOF-1): the Config request this engine run is applying - the proof is judged at its time
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RequestId, [string]$ProofOf = '')
    if (-not (Test-EpsTgtWebGuid $RequestId)) { return @{ Result = 'pending'; Reason = 'the request is queued; the engine applies it' } }
    $q = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = [guid]$RequestId } -Query @'
UPDATE eps.JobRequest SET Status = 'Running', UpdatedAtUtc = SYSUTCDATETIME(), SignedToken = NULL
OUTPUT INSERTED.RequestId, INSERTED.Job, INSERTED.Mode, INSERTED.Scope, INSERTED.RequestedBy, DELETED.SignedToken, INSERTED.SignedVerifiedAtUtc, INSERTED.CorrelationId
WHERE RequestId = @id AND Job = 'TargetingSwitch' AND Status IN ('Pending', 'Dispatched')
'@)[0]
    if (-not $q) { return @{ Result = 'pending'; Reason = 'the request is queued; the engine applies it' } }
    $res = try { Invoke-EpsTgtSwitchJob -ConnectionString $ConnectionString -Request $q -ProofOf $ProofOf -Log { param($l, $m) Write-Host "  [targeting] $l $m" } } catch { @{ Result = 'failed'; Reason = "$((("$($_.Exception.Message)") -split "`n")[0])" } }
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

# 2.1.147 HELD-CONTEXT-1: a held change in words - who, what changed, which groups wait, what letting it through does
$script:EpsTgtAttrWords = @{ accountEnabled = 'account'; userType = 'user type'; department = 'department'; companyName = 'company'; employeeType = 'employee type'; operatingSystem = 'operating system'; trustType = 'join type'
    enrollmentProfileName = 'enrollment profile'; managementType = 'management type'; profileType = 'profile type'; mdmAppId = 'device management app' }
function Get-EpsTgtChangeWords {
    # PURE. One stored change (@{ a; o; n }) in words; -Tags: attribute (lower case) -> the tag type's name
    param([Parameter(Mandatory)]$Change, [hashtable]$Tags = @{})
    $k = "$($Change.a)"; $o = "$($Change.o)"; $n = "$($Change.n)"
    if ($k -eq '@removed') { return 'deleted in Entra' }
    if ($k -eq 'accountEnabled') { return $(if ($n -match '^(?i)false$') { 'account disabled' } else { 'account enabled' }) }
    $w = if ($Tags[$k.ToLowerInvariant()]) { $Tags[$k.ToLowerInvariant()] } elseif ($script:EpsTgtAttrWords[$k]) { $script:EpsTgtAttrWords[$k] } else { $k }
    $by = if ("$($Change.b)") { " by $($Change.b)" } else { '' }
    if ($o -and $n) { "$w changed from ""$o"" to ""$n""$by" } elseif ($n) { "$w set to ""$n""$by" } else { "$w ""$o"" removed$by" }
}
function Get-EpsTgtStopSentence {
    # PURE. "BGA 0 was deleted in Entra" - up to 10 people by name, then "and n more". A break-glass account first, named as one
    param([object[]]$Who = @(), [int]$Total = 0)
    if (-not $Who.Count) { return '' }
    $s = @(foreach ($p in @($Who | Select-Object -First 10)) {
        $nm = "$(if ($p.breakGlass) { 'Break-glass account ' })$($p.name)"; $c = @($p.changes | ForEach-Object { "$($_.text)" } | Select-Object -Unique)
        if (-not $c.Count) { "$nm no longer fits the rules of its groups" } elseif ($c -contains 'deleted in Entra') { "$nm was deleted in Entra" } else { "$($nm): $($c -join ', ')" } })
    $more = [math]::Max($Total, $Who.Count) - [math]::Min(10, $Who.Count)
    "$($s -join '; ')$(if ($more -gt 0) { " and $more more" })"
}
function Get-EpsTgtStopPeople {
    # PURE. The people of the waiting groups as a plan's people rows
    param([object[]]$Rows = @())
    @(foreach ($x in $Rows) { foreach ($g in @($x.waits)) { foreach ($p in @($g.people)) { [ordered]@{ name = "$(if ($p.breakGlass) { 'Break-glass account ' })$($p.name)"; type = "$($p.type)"; change = "$($p.change)"; what = "$($g.group)" } } } })
}
function Add-EpsTgtStopContextRows {
    <# SQL READ (ONE read). The rows of Get-EpsTgtStopRows + people (who / whoTotal), happened, waits (the groups with the people who would
       leave or join each), waitsState (known | next = the next membership run works it out), waitsText, whyShort, releaseText. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Rows = @(), [hashtable]$Details = @{})
    if (-not $Rows.Count) { return }
    $ids = @(foreach ($d in $Details.Values) { if ($d) { @($d.who) | Where-Object { $_ } | ForEach-Object { "$($_.i)" } } })
    $all = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($ids | Select-Object -Unique) -Compress) } -Query @'
WITH pl AS (
  SELECT p.GroupObjectId, p.RunId, p.AtUtc, CASE WHEN ISJSON(p.PlanJson) = 1 THEN p.PlanJson ELSE N'{}' END AS J FROM eps.TgtMembershipPlan p),
mem AS (
  SELECT pl.GroupObjectId, N'leave' AS K, TRY_CONVERT(UNIQUEIDENTIFIER, h.value) AS Oid FROM pl CROSS APPLY OPENJSON(pl.J, '$.heldRemoveIds') h WHERE TRY_CONVERT(INT, h.[key]) < 200
  UNION ALL SELECT pl.GroupObjectId, N'leave', TRY_CONVERT(UNIQUEIDENTIFIER, h.value) FROM pl CROSS APPLY OPENJSON(pl.J, '$.removeIds') h WHERE JSON_VALUE(pl.J, '$.status') = N'stopped' AND TRY_CONVERT(INT, h.[key]) < 200
  UNION ALL SELECT pl.GroupObjectId, N'join', TRY_CONVERT(UNIQUEIDENTIFIER, h.value) FROM pl CROSS APPLY OPENJSON(pl.J, '$.addIds') h WHERE JSON_VALUE(pl.J, '$.status') = N'stopped' AND TRY_CONVERT(INT, h.[key]) < 200)
SELECT N'group' AS CtxKind, CONVERT(NVARCHAR(36), pl.GroupObjectId) AS Gid, CONVERT(NVARCHAR(36), NULL) AS Oid, COALESCE(g.DisplayName, CONVERT(NVARCHAR(36), pl.GroupObjectId)) AS Name, g.PackageId AS Extra, CONVERT(NVARCHAR(36), pl.RunId) AS RunId, pl.AtUtc,
       COALESCE(TRY_CONVERT(INT, JSON_VALUE(pl.J, '$.heldRemoves')), 0) + CASE WHEN JSON_VALUE(pl.J, '$.status') = N'stopped' THEN COALESCE(TRY_CONVERT(INT, JSON_VALUE(pl.J, '$.removes')), 0) ELSE 0 END AS N1,
       CASE WHEN JSON_VALUE(pl.J, '$.status') = N'stopped' THEN COALESCE(TRY_CONVERT(INT, JSON_VALUE(pl.J, '$.adds')), 0) ELSE 0 END AS N2
FROM pl LEFT JOIN eps.TgtGroupSnap g ON g.ObjectId = pl.GroupObjectId
UNION ALL
SELECT mem.K, CONVERT(NVARCHAR(36), mem.GroupObjectId), CONVERT(NVARCHAR(36), mem.Oid), NULL, NULL, NULL, NULL, 0, 0 FROM mem WHERE mem.Oid IS NOT NULL
UNION ALL
SELECT N'person', NULL, CONVERT(NVARCHAR(36), o.ObjectId), COALESCE(NULLIF(o.DisplayName, N''), CASE WHEN ISJSON(o.AttrJson) = 1 THEN JSON_VALUE(o.AttrJson, '$.userPrincipalName') END), o.ObjectType, NULL, NULL,
       CASE WHEN EXISTS (SELECT 1 FROM eps.BreakGlassAccount b WHERE b.ObjectId = o.ObjectId OR (ISJSON(o.AttrJson) = 1 AND b.UserPrincipalName = JSON_VALUE(o.AttrJson, '$.userPrincipalName'))) THEN 1 ELSE 0 END, 0
FROM eps.TgtObject o WHERE o.ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j) UNION SELECT Oid FROM mem)
UNION ALL
SELECT N'tag', NULL, NULL, t.Name, t.Attribute, NULL, NULL, 0, 0 FROM eps.TagType t WHERE t.Enabled = 1;
'@ | Where-Object { $_ -and $_.CtxKind })
    $ppl = @{}; $tags = @{}; $mem = @{}
    foreach ($r in $all) {
        switch ("$($r.CtxKind)") {
            'person' { $ppl["$($r.Oid)".ToLowerInvariant()] = @{ name = "$($r.Name)"; type = "$($r.Extra)"; breakGlass = [int]$r.N1 -eq 1 } }
            'tag' { if (-not $tags["$($r.Extra)".ToLowerInvariant()]) { $tags["$($r.Extra)".ToLowerInvariant()] = "$($r.Name)" } }
            { $_ -in 'leave', 'join' } { $g = "$($r.Gid)".ToLowerInvariant(); if (-not $mem[$g]) { $mem[$g] = [System.Collections.Generic.List[object]]::new() }; $mem[$g].Add(@{ i = "$($r.Oid)".ToLowerInvariant(); k = "$($r.CtxKind)" }) }
        }
    }
    $person = { param($i, $ty) $p = $ppl[$i]; @{ name = $(if ($p -and $p.name) { $p.name } else { $i }); type = $(if ($p -and $p.type) { $p.type } else { "$ty" }); breakGlass = [bool]($p -and $p.breakGlass) } }
    $first = { param($l) @(@($l | Where-Object { $_.breakGlass }) + @($l | Where-Object { -not $_.breakGlass })) }
    foreach ($x in $Rows) {
        $d = $Details["$($x.id)"]; $has = $d -and $null -ne $d.PSObject.Properties['who']
        $who = & $first @(foreach ($q in @(if ($has) { $d.who }) | Where-Object { $_ }) { $p = & $person "$($q.i)" "$($q.t)"
            [ordered]@{ name = $p.name; type = $p.type; breakGlass = $p.breakGlass; changes = @($q.c | Where-Object { $_ } | ForEach-Object { [ordered]@{ text = (Get-EpsTgtChangeWords -Change $_ -Tags $tags); atUtc = $(if ($_.at -is [datetime]) { $_.at.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") } else { "$($_.at)" }) } }) } })
        $x.people = @($who); $x.peopleTotal = $(if ($has) { [math]::Max([int]$d.whoTotal, @($who).Count) } else { 0 })
        $x.happened = $(if (@($who).Count) { Get-EpsTgtStopSentence -Who $who -Total $x.peopleTotal } elseif ($has) { 'No single change is on record for it.' } else { 'Who and what changed is added at the next membership run.' })
        # a plan of the run that raised it, or a later one, says what waits; an older one does not know this stop
        $at = if ($x.atUtc -is [datetime]) { $x.atUtc } else { [datetime]::MinValue }
        $gs = @($all | Where-Object { "$($_.CtxKind)" -eq 'group' -and (("$($_.RunId)" -and "$($_.RunId)" -ieq "$($x.runId)") -or ($_.AtUtc -is [datetime] -and $_.AtUtc -ge $at)) -and ($x.scope -eq 'Tenant' -or ($x.scope -eq 'Group' -and "$($_.Gid)" -ieq "$($x.groupObjectId)") -or ($x.scope -eq 'Package' -and "$($_.Extra)" -eq "$($x.scopeKey)")) })
        $x.waitsState = $(if ($gs.Count) { 'known' } else { 'next' })
        $x.waits = @(foreach ($g in @($gs | Sort-Object { "$($_.Name)" })) {
            $lv = [int]$g.N1; $jn = $(if ($x.scope -eq 'Tenant') { 0 } else { [int]$g.N2 }); if (-not ($lv + $jn)) { continue }
            $ps = & $first @(@($mem["$($g.Gid)".ToLowerInvariant()] | Where-Object { $_ -and ($_.k -eq 'leave' -or $jn) }) | ForEach-Object { $p = & $person $_.i ''; [ordered]@{ name = $p.name; type = $p.type; breakGlass = $p.breakGlass; change = $(if ($_.k -eq 'join') { 'joins the group' } else { 'leaves the group' }) } })
            [ordered]@{ group = "$($g.Name)"; packageId = $(if ($g.Extra -is [string]) { "$($g.Extra)" } else { '' }); leave = $lv; join = $jn; people = @($ps) } })
        $holdAll = "$($x.kind)" -eq 'BreakGlass'
        $x.waitsText = $(if ($x.waits.Count) { @($x.waits | ForEach-Object { $g0 = $_; $nl = @($g0.people | Select-Object -First 10 | ForEach-Object { "$(if ($_.breakGlass) { 'break-glass account ' })$($_.name)" }); $mo = $g0.leave + $g0.join - $nl.Count
                "$($g0.group): $(@(if ($g0.leave) { "$($g0.leave) would leave" }; if ($g0.join) { "$($g0.join) would join" }) -join ', ')$(if ($nl.Count) { " ($($nl -join ', ')$(if ($mo -gt 0) { " and $mo more" }))" })" }) -join '; ' }
            elseif ($x.waitsState -eq 'known') { 'Nothing waits right now: nobody is to be taken out of a group.' } else { 'The next membership run works out which groups wait.' })
        $x.releaseText = $(if ($holdAll) { 'If you let it through, the next run writes these changes to the group. Nothing is written to this group meanwhile.' }
            elseif ($x.waits.Count) { 'If you let it through, these people are taken out and the group is empty. New members are still added meanwhile.' }
            else { 'If you let it through, the next run may leave the group empty. New members are still added meanwhile.' })
        $short = @([regex]::Matches("$($x.why)", '(\d+ of \d+ (?:user|device)s changed in 24 h \([^)]*\)) - above ([\d.,]+ %)') | ForEach-Object { "$($_.Groups[1].Value), limit $($_.Groups[2].Value)" })
        $x.whyShort = $(if ($short.Count) { $short -join '; ' } else { "$($x.why)" })
    }
}

function Get-EpsTgtStopRows {
    # WRITE's Get-EpsTgtStops (@{ Frozen; FrozenPackages; Tenant; Groups; Text }) -> one row per open stop, for the page:
    # @{ id; scope; scopeKey; packageId; groupObjectId; groupName; kind; why; atUtc; planned } + who, what and which groups (Add-EpsTgtStopContextRows)
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$PackageId)
    $s = Get-EpsTgtStops -ConnectionString $ConnectionString
    $raw = @(@($s.Tenant) + @($s.Groups) + @($s.Packages) | Where-Object { $_ })
    $seen = @{}; $list = [System.Collections.Generic.List[object]]::new(); $dets = @{}
    foreach ($r in $raw) {
        $id = "$(Get-EpsTgtWebValue $r @('StopId', 'Id'))"; if (-not $id -or $seen[$id]) { continue }; $seen[$id] = $true
        $scope = "$(Get-EpsTgtWebValue $r @('Scope'))"; $key = "$(Get-EpsTgtWebValue $r @('ScopeKey'))"
        if ($scope -match '^(?i)group:(.+)$') { $key = $Matches[1]; $scope = 'Group' } elseif ($scope -match '^(?i)tenant$') { $scope = 'Tenant'; if (-not $key) { $key = 'tenant' } }
        $det = $null; $dj = "$(Get-EpsTgtWebValue $r @('DetailJson'))"; if ($dj) { $det = try { $dj | ConvertFrom-Json } catch { $null } }; $dets[$id] = $det
        $list.Add([ordered]@{ id = $id; scope = $scope; scopeKey = $key; packageId = $(if ($scope -eq 'Package') { $key } else { '' }); groupObjectId = $(if ($scope -eq 'Group') { $key } else { '' }); groupName = ''
            kind = "$(Get-EpsTgtWebValue $r @('Kind'))"; why = "$(Get-EpsTgtWebValue $r @('Reason'))"; atUtc = (Get-EpsTgtWebValue $r @('RaisedAtUtc', 'FiredAtUtc'))
            planned = $(if ($det -and ($null -ne $det.adds -or $null -ne $det.removes)) { [int]$det.adds + [int]$det.removes } else { $null })
            # 2.1.96 review B1: the engine's note on a stop a 2.1.95 first read raised ("safe to release") - shown with the release
            note = $(if ($det -and "$($det.baselineNote)") { "$($det.baselineNote)" } else { '' })
            runId = "$(Get-EpsTgtWebValue $r @('RunId'))".ToLowerInvariant() })   # 2.1.111 review B: the run that raised it (the run page lists ITS stops)
    }
    $names = Get-EpsTgtWebGroupNames -ConnectionString $ConnectionString -GroupIds @($list | ForEach-Object { $_.groupObjectId })
    foreach ($x in $list) { if ($x.groupObjectId) { $n = $names["$($x.groupObjectId)".ToLowerInvariant()]; if ($n) { $x.groupName = $n.Name; $x.packageId = $n.PackageId } } elseif ($x.scope -eq 'Tenant') { $x.groupName = 'all groups Entra Policy Suite fills' } }
    Add-EpsTgtStopContextRows -ConnectionString $ConnectionString -Rows $list.ToArray() -Details $dets
    @($list | Where-Object { -not $PackageId -or -not $_.packageId -or $_.packageId -eq $PackageId })
}

# every Intune kind EPS can assign, in words (2.1.157): an id alone says nothing to the person who gives a right
$script:EpsTgtIntuneKindWords = @{ configurationPolicies = 'settings catalog policy'; deviceConfigurations = 'configuration profile'; deviceCompliancePolicies = 'compliance policy'; intents = 'endpoint security policy'
    deviceManagementScripts = 'platform script'; deviceHealthScripts = 'remediation script'; deviceShellScripts = 'shell script'; deviceCustomAttributeShellScripts = 'custom attribute script'
    deviceEnrollmentConfigurations = 'enrollment profile'; windowsAutopilotDeploymentProfiles = 'Autopilot profile'; mobileApps = 'app'; iosManagedAppProtections = 'app protection policy (iOS)'; androidManagedAppProtections = 'app protection policy (Android)'
    windowsManagedAppProtections = 'app protection policy (Windows)'; mobileAppConfigurations = 'app configuration (devices)'; targetedManagedAppConfigurations = 'app configuration (apps)'
    windowsFeatureUpdateProfiles = 'feature update profile'; windowsQualityUpdateProfiles = 'quality update profile'; windowsDriverUpdateProfiles = 'driver update profile' }

function Get-EpsTgtIntuneChangeNames {
    <# SQL READ. What each Intune change is, in words: SwitchId -> @{ What = "link the group X, exclude the group Y"; Object = "remediation script Z" }.
       -Rows: eps.TgtSwitch rows (SwitchId, TargetKind or Kind, TargetType, TargetId, TargetName); other rows are left out. The names come from the last
       sync (eps.TgtIntuneSnap, eps.TgtGroupSnap) - never a Graph call. A name that is not known: the kind and the id, never only the id. Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Rows = @())
    $out = @{}; $mine = @($Rows | Where-Object { $_ -and ("$($_.TargetKind)" -eq 'Intune' -or "$($_.Kind)" -in 'Intune', 'IntuneAssign', 'IntuneBaseline') -and "$($_.SwitchId)" -match '^\d{1,18}$' }); if (-not $mine.Count) { return $out }
    $by = @{}; try { foreach ($q in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($mine | ForEach-Object { "$($_.SwitchId)" }) -Compress) } -Query "SELECT s.SwitchId AS LinkSwitchId, s.Kind AS LinkKind, s.TargetId, s.TargetName AS LinkTargetName, s.RequestJson, CASE WHEN s.Kind = N'IntuneBaseline' THEN s.PreviewJson END AS LinkPlan, CONVERT(NVARCHAR(36), s.FromObjectId) AS LinkFrom, CONVERT(NVARCHAR(36), s.ToObjectId) AS LinkTo, n.Name AS LinkObjectName FROM eps.TgtSwitch s LEFT JOIN eps.TgtIntuneSnap n ON n.ObjectId = s.TargetId WHERE s.SwitchId IN (SELECT TRY_CONVERT(BIGINT, value) FROM OPENJSON(@j))" | Where-Object { $_ })) { $by["$($q.LinkSwitchId)"] = $q } } catch { $by = @{} }
    $val = { param($v) if ($v -is [string]) { $v.Trim() } else { '' } }
    $plans = @{}; $gids = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $mine) {
        $q = $by["$($r.SwitchId)"]; $jq = try { ConvertFrom-Json "$(if ($q) { $q.RequestJson })" } catch { $null }
        $do = [System.Collections.Generic.List[object]]::new(); $kind = "$(if ($q -and (& $val $q.LinkKind)) { $q.LinkKind } elseif ("$($r.Action)" -eq 'rollback') { 'Rollback' } else { $r.Kind })"
        foreach ($a in @($jq.add | Where-Object { $_ })) { $do.Add(@{ Verb = $(if ("$($a.Role)" -eq 'exclude') { 'exclude' } else { 'link' }); Id = "$($a.GroupId)" }) }
        foreach ($d in @($jq.remove | Where-Object { $_ })) { $do.Add(@{ Verb = 'take off'; Id = "$d" }) }
        foreach ($a in @($jq.restore | Where-Object { $_ -and "$($_.target.groupId)" })) { $do.Add(@{ Verb = $(if ("$($a.target.'@odata.type')" -match 'exclusionGroup') { 'put back as excluded' } else { 'put back' }); Id = "$($a.target.groupId)" }) }
        foreach ($g in @($jq.policies | Where-Object { $_ } | ForEach-Object { $_.groups } | Where-Object { $_ } | Select-Object -Unique)) { $do.Add(@{ Verb = 'link'; Id = "$g" }) }
        if ($q -and $kind -in 'Switch', 'Rollback', 'Intune') { if (& $val $q.LinkFrom) { $do.Add(@{ Verb = 'take off'; Id = $q.LinkFrom }) }; if (& $val $q.LinkTo) { $do.Add(@{ Verb = 'link'; Id = $q.LinkTo }) } }
        foreach ($x in $do) { $gids.Add($x.Id) }; $plans["$($r.SwitchId)"] = @{ Row = $r; Sql = $q; Kind = $kind; Do = $do; Restore = [bool]($jq -and $jq.PSObject.Properties['restore']) }
    }
    $gn = try { Get-EpsTgtWebGroupNames -ConnectionString $ConnectionString -GroupIds @($gids) } catch { @{} }
    foreach ($id in $plans.Keys) {
        $p = $plans[$id]; $q = $p.Sql; $tt = "$($p.Row.TargetType)"
        $parts = @(foreach ($x in $p.Do) { $k = "$($x.Id)".ToLowerInvariant(); $n0 = if ($gn[$k]) { "$($gn[$k].Name)".Trim() } else { '' }; "$($x.Verb) the group $(if ($n0) { $n0 } else { "with id $($x.Id) (name not known)" })" })
        $what = if ($parts.Count) { $parts -join ', ' } elseif ($p.Restore) { 'take off every group (as it was before)' } else { 'change the groups' }
        if ($p.Restore -or $p.Kind -eq 'Rollback') { $what = "roll back: $what" }
        if ($tt -eq 'intuneBaseline') {
            $pn = @(try { ConvertFrom-Json "$(if ($q) { $q.LinkPlan })" | ForEach-Object { $_ } | Where-Object { "$($_.action)" -eq 'create' } | ForEach-Object { "$($_.displayName)" } } catch { })
            $out[$id] = @{ What = "create policies$(if ($parts.Count) { " and $what" })"; Object = $(if ($pn.Count) { "Intune baseline: $(@($pn | Select-Object -First 10) -join ', ')$(if ($pn.Count -gt 10) { " and $($pn.Count - 10) more" })" } elseif (& $val $p.Row.TargetName) { "$($p.Row.TargetName)" } else { "Intune baseline (change $id)" }) }; continue
        }
        $word = if ($script:EpsTgtIntuneKindWords[$tt]) { $script:EpsTgtIntuneKindWords[$tt] } elseif ($tt) { "Intune object of the kind $tt" } else { 'Intune object' }
        $name = @((& $val $(if ($q) { $q.LinkObjectName })), (& $val $(if ($q) { $q.LinkTargetName })), (& $val $p.Row.TargetName) | Where-Object { $_ })[0]
        $out[$id] = @{ What = $what; Object = $(if ($name) { "$word $name" } else { "$word with id $($p.Row.TargetId) (name not known)" }) }
    }
    $out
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
    # 2.1.157: which Intune object and which group(s), in words (Get-EpsTgtIntuneChangeNames - Pending changes shows the same)
    $linkOf = Get-EpsTgtIntuneChangeNames -ConnectionString $ConnectionString -Rows @($rows | Where-Object { "$($_.Status)" -in 'AwaitingApproval', 'NeedsDelegation' })
    @(foreach ($r in $rows) {
        if ("$($r.Status)" -notin 'AwaitingApproval', 'NeedsDelegation') { continue }
        $ng = "$($r.Status)" -eq 'NeedsDelegation'
        $pk = "$(Get-EpsTgtWebValue $r @('PackageId'))"; if (-not $pk) { $pk = $(if ("$($r.Kind)" -eq 'CA') { 'CA' } else { 'Intune' }) }
        if ($PackageId -and $pk -ne $PackageId) { continue }
        $what = switch ("$($r.Action)") { 'rollback' { 'Roll back a switch' } 'assign' { 'Link a group' } 'create' { 'Create targeting group(s)' } default { 'Switch to the EPS-assigned group' } }
        if ("$($r.TargetType)" -eq 'authRegistration') { $what = 'Apply Entra Policy Suite authentication settings' }   # 2.1.152 AUTHREG-1
        if ("$($r.TargetType)" -in 'authRegTap', 'authRegTapBreakGlass') { $what = 'Authentication registration: Temporary Access Pass (made on its own page after the grant)' }   # 2.1.156 AUTHREG-TAP-1
        $tn = "$(Get-EpsTgtWebValue $r @('TargetName', 'TargetId'))"
        if ("$($r.TargetType)" -eq 'authRegTapBreakGlass') { $tn = 'one break-glass account' }   # 2.1.157: this list is open to Readers - never the account's name
        $lk = $linkOf["$($r.SwitchId)"]
        if ($lk) { $tn = $lk.Object; $what = 'Intune, ' + $lk.What }
        [pscustomobject]@{ id = "$($r.SwitchId)"; atUtc = (Get-EpsTgtWebValue $r @('CreatedAtUtc', 'RequestedAtUtc')); packageId = $pk; by = "$($r.RequestedBy)"; kind = $(if ("$($r.Action)" -eq 'create') { 'create' } else { 'switch' })
            title = "$($what): $tn$(if ($ng) { " (waiting for its $(if ("$($r.TargetType)" -in 'authRegistration', 'authRegTap', 'authRegTapBreakGlass') { 'sign-in methods' } else { 'Intune' }) write grant)" })"; summary = "$($what) in $tn$(if ("$($r.Slot)") { " ($("$($r.Slot)".ToLowerInvariant()) slot)" })$(if ("$($r.Reason)") { " - $($r.Reason)" })$(if ($ng) { '. A SuperAdmin records the write grant of this one change; then the requester runs it.' })"; status = $(if ($ng) { 'needsgrant' } else { 'waiting' })
            pass = "$($r.TargetType)" -in 'authRegTap', 'authRegTapBreakGlass'   # never "Run it now": the passes are made on their own page
            rights = @(if ($ng) { Get-EpsTgtGrantRights -ConnectionString $ConnectionString -Row $r }) }
    })
}

function Get-EpsTgtPackageSettings {
    # a package's settings for the page header and its settings dialog, from WRITE's settings:
    # @{ mode = Off | DryRun | Live; killSwitch; epsFillsGroups; managersCreateGroups; the name prefixes and tokens }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PackageId)
    $s = Get-EpsTgtMembershipSettings -ConnectionString $ConnectionString -PackageId $PackageId
    $kill = ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.Membership.Freeze' -Default 'false')" -eq 'true')
    # 2.1.103 GUARDS-NOT-SWITCHES-1: the mode follows the ONE switch (Live = EPS fills groups, DryRun = Entra fills; computed and shown)
    [ordered]@{ mode = $(if ($s.Live) { 'Live' } elseif (-not $s.Enabled) { 'Off' } else { 'DryRun' }); killSwitch = $kill; epsFillsGroups = [bool]$s.FillsGroups
        secondApprover = [bool](Get-EpsTgtSecondApproverOn -ConnectionString $ConnectionString -PackageId $PackageId)
        # review M item 3: the safety settings that hold for every package, shown (and changed) here, never on the Settings page
        resumeMaxMinutes = $s.ResumeMaxMinutes; partitionAbove = $s.PartitionAbove
        managersCreateGroups = ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.GroupCreate.Managers.CA' -Default 'false')" -eq 'true')   # 2.1.99
        acceptedPrefixes = @($(switch ($PackageId) { 'CA' { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.Prefixes.CA' -Default 'EPS_Entra_CA_,Entra-CA-,Entra-SSPR-')" -split '\s*,\s*' } 'Intune' { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.Prefixes.Intune' -Default 'EPS_Intune_,Intune_,Intune-')" -split '\s*,\s*' } }) | Where-Object { $_ })
        targetPrefix = $(switch ($PackageId) { 'CA' { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.TargetPrefix.CA' -Default 'EPS_Entra_CA_')" } 'Intune' { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.TargetPrefix.Intune' -Default 'EPS_Intune_')" } default { $null } })
        nameTokens = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name "Targeting.Tokens.$PackageId" -Default '')"   # 2.1.116 item 33
        infoKeys = (Get-EpsTgtPackageInfoKeys -PackageId $PackageId) }
}

function Get-EpsTgtPackageInfoKeys {
    <# PURE (2.1.142 SETTING-INFO-1): the settings catalog key(s) behind each field of Package settings, so the dialog's "More
       info" shows the catalog's own text (the page names no setting by hand). A package with no catalog entries of its own
       (a custom package) gets the Conditional Access package's, which hold the same text. #>
    param([Parameter(Mandatory)][string]$PackageId)
    $p = if ($PackageId -eq 'Intune') { 'Intune' } else { 'CA' }
    # (2.1.148 GUARD-LIMITS-ONE-PLACE-1: the guard limits stand in Settings > Guards only)
    [ordered]@{ managersCreateGroups = @('Targeting.GroupCreate.Managers.CA')
        acceptedPrefixes = @("Targeting.Prefixes.$p"); targetPrefix = @("Targeting.TargetPrefix.$p"); nameTokens = @("Targeting.Tokens.$p") }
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
function Get-EpsTgtPlanPreviews {
    <# SQL READ. 2.1.159: the previews of many policies (or Intune objects) of one package's switch in ONE request: each is exactly Get-EpsTgtPlanPreview's answer; what
       they read alike - the groups, the names, the break-glass accounts, a group's members - is read once. The engine plans again, live, before each change.
       -Plans @(@{ PolicyId; Groups }) -> [ordered] policy id -> the preview #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('migrate', 'moveback')][string]$Action, [object[]]$Plans = @(), [hashtable]$Query = @{}, [Parameter(Mandatory)][string]$Identity, [string]$ObjectId, [string]$AppRole)
    $out = [ordered]@{}; $keepReads = $script:EpsTgtPlanReads; $script:EpsTgtPlanReads = @{}
    try {
        foreach ($p in @($Plans | Where-Object { $_ -and $_.PolicyId })) {
            $q1 = $Query.Clone(); [void]$q1.Remove('plans'); $q1.policyId = "$($p.PolicyId)"; $q1.groupObjectIds = @($p.Groups) -join ','
            $out["$($p.PolicyId)".ToLowerInvariant()] = try { Get-EpsTgtPlanPreview -ConnectionString $ConnectionString -Action $Action -Query $q1 -Identity $Identity -ObjectId $ObjectId -AppRole $AppRole }
                catch { Write-Host "  [targeting] plan $($p.PolicyId): $($_.Exception.Message)"; @{ Ok = $false; Reason = 'it could not be looked at now - open the list again'; Checks = @() } }
        }
    } finally { $script:EpsTgtPlanReads = $keepReads }
    $out
}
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
            if (-not (Test-EpsTgtWebGuid $tid) -or -not (Test-EpsTgtWebGuid $gid) -or -not (Test-EpsTgtWebGuid $twin)) { return (& $no 'the policy or Intune object, the group in the slot now and its other group are needed') }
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
            $checks = @(foreach ($x in @($pv.Reasons)) { & $check 'fail' 'Switch rules' "$x" }); if (-not $checks.Count) { $checks = @(& $check 'ok' 'Switch rules' 'the group in the slot now and its other group are in sync') }
            # a switch replaces a group by its TWIN of the other type (Dynamic <-> Assigned), never by just any group
            $np = Test-EpsTgtWebTwinPair -Names $nm -GroupObjectId $gid -TwinObjectId $twin
            if ($np) { $checks = @(& $check 'fail' 'Twins' $np) + @($checks) }
            $rdy = Get-EpsTgtIntuneReady -ConnectionString $ConnectionString -Module $kind -Groups @(@{ GroupId = $twin; Role = $ln.Slot })   # 2.1.146 DEPLOY-READY-1
            $rw = if (-not $rdy.Ok) { "$($rdy.Reason)" }; if ($rw) { $checks = @(& $check 'fail' 'Names, type and groups' $rw) + @($checks) }
            $checks = @($checks) + @(& $check 'ok' 'Checked live again' $script:EpsTgtWebLiveNote)
            return @{ Deploy = (ConvertTo-EpsTgtDeployView $rdy); Ok = ([bool]$pv.Ok -and -not $np -and -not $rw); Reason = (@(@($rw) + @($np) + @($pv.Reasons) | Where-Object { $_ }) -join '; '); Expected = $pv.Expected; Checks = $checks; People = $people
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
            # 2.1.147 ROLLBACK-TOGETHER-1: the groups one switch changed go back together - each named, with what it is now and what it becomes
            $gs = @($d.Groups | Where-Object { $_ }); $lf = @($d.Left | Where-Object { $_ })
            $nmB = Get-EpsTgtWebGroupNames -ConnectionString $ConnectionString -GroupIds @(@($gs) + @($lf) + @($d.Later | Where-Object { $_ }) | ForEach-Object { $_.FromGroupId; $_.ToGroupId })
            $gn = { param($id) $n = if ($nmB) { $nmB["$id".ToLowerInvariant()] }; if ($n -and "$($n.Name)") { "$($n.Name)" } else { "$id" } }
            $checks = @($checks) + @(foreach ($x in @($gs | ForEach-Object { $_.Preview.ParityNotes } | Select-Object -Unique)) { & $check 'info' 'Members (for information - it never holds a rollback)' "$x" })
            $checks = @($checks) + @(foreach ($x in $lf) { & $check 'warn' 'Left as it is' "$(& $gn $x.FromGroupId) was switched in the same step, but its place in the policy was changed since" })
            $checks = @($checks) + @(& $check 'ok' 'Checked live again' $script:EpsTgtWebLiveNote)
            # (an exclude group works the other way round: who is only in the group that goes out is no longer excluded)
            $people = @(foreach ($x in $gs) { $ex = "$($x.Slot)" -ieq 'exclude'; $w = "$($pv.TargetName)"
                foreach ($y in @($x.Preview.Affected.Missing)) { [ordered]@{ name = "$y"; type = ''; change = $(if ($ex) { 'no longer excluded' } else { 'loses it' }); what = $w } }
                foreach ($y in @($x.Preview.Affected.Extra)) { [ordered]@{ name = "$y"; type = ''; change = $(if ($ex) { 'now excluded' } else { 'gains it' }); what = $w } } })
            $sumB = if ($gs.Count -gt 1) { "The $($gs.Count) groups of this switch are put back together in $($pv.TargetName), in one change: $(@($gs | ForEach-Object { "$(& $gn $_.ToGroupId) ($("$($_.Slot)".ToLowerInvariant()))" }) -join ', ')." } else { "The group that was there before the switch is put back in the $("$($d.Slot)".ToLowerInvariant()) slot of $($pv.TargetName): $(& $gn $d.ToGroupId)." }
            $lt = @($d.Later | Where-Object { $_ })
            if ($lt.Count) { $sumB += " A second approver is on, so the groups of this switch go back one at a time. Still to roll back after this one: $(@($lt | ForEach-Object { "$(& $gn $_.ToGroupId) ($("$($_.Slot)".ToLowerInvariant()))" }) -join ', ')." }
            return @{ Ok = [bool]$pv.Ok; Reason = (@($pv.Reasons) -join '; '); Expected = $d.Expected; Checks = $checks; People = $people
                Objects = @($gs | ForEach-Object { $sl = "$($_.Slot)".ToLowerInvariant(); [ordered]@{ name = "$($pv.TargetName)"; before = "$(& $gn $_.FromGroupId) ($sl)"; after = "$(& $gn $_.ToGroupId) ($sl)"; note = 'nothing else in it changes' } })
                Summary = $sumB
                NeedsSecondApprover = [bool](Get-EpsTgtSecondApproverOn -ConnectionString $ConnectionString -PackageId "$($d.Kind)") }
        }
        'assign' {
            $ids = @("$($Query.objectIds)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $gid = "$($Query.groupObjectId)"; $slot = "$($Query.slot)"
            if (@($ids | Where-Object { Test-EpsTgtIntuneDefault $_ }).Count) { return (& $no $script:EpsTgtIntuneDefaultWhy) }   # 2.1.146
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
            $rdy = Get-EpsTgtIntuneReady -ConnectionString $ConnectionString -Groups @(@{ GroupId = $gid; Role = $slot })   # 2.1.146 DEPLOY-READY-1
            if (-not $rdy.Ok) { $checks.Add((& $check 'fail' 'Names, type and groups' "$($rdy.Reason)")) }
            if (-not @($checks | Where-Object { $_.state -eq 'fail' }).Count) { $checks.Add((& $check 'ok' 'Intune objects' "$($objs.Count) object(s) can be linked")) }
            $people = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = [guid]$gid } -Query 'SELECT TOP (500) DisplayName, MemberType FROM eps.TgtMemberSnap WHERE GroupObjectId = @g ORDER BY DisplayName' | ForEach-Object { [ordered]@{ name = "$($_.DisplayName)"; type = "$($_.MemberType)"; change = $(if ($slot -eq 'Exclude') { 'now excluded' } else { 'gains it' }); what = "$($objs.Count) Intune object(s)" } })
            $fail = @($checks | Where-Object { $_.state -eq 'fail' })
            return @{ Deploy = (ConvertTo-EpsTgtDeployView $rdy); Ok = -not $fail.Count; Reason = (@($fail | ForEach-Object { $_.text }) -join '; '); Expected = (ConvertTo-Json -InputObject $exp -Compress); Checks = @($checks); People = $people; Objects = @($objs)
                Summary = "$gname is linked to $($objs.Count) Intune object(s) as an $($slot.ToLowerInvariant()). Intune is written only under a write right granted for this change."
                NeedsSecondApprover = [bool](Get-EpsTgtSecondApproverOn -ConnectionString $ConnectionString -PackageId 'Intune') }
        }
        'members' {
            $gid = "$($Query.groupObjectId)"; if (-not (Test-EpsTgtWebGuid $gid)) { return (& $no 'the group is needed') }
            $g = Get-EpsTgtGroup -ConnectionString $ConnectionString -ObjectId $gid
            if (-not $g) { return (& $no 'the group is not in the last sync - read the targeting groups again') }
            $add = @("$($Query.add)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }); $rem = @("$($Query.remove)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $checks = [System.Collections.Generic.List[object]]::new()
            if ("$($g.groupType)" -ne 'Assigned') { $checks.Add((& $check 'fail' 'Group type' 'only an EPS-assigned group''s members are changed by hand - an Entra dynamic group follows its rule')) }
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
        # (2.1.147 HELD-CONTEXT-1: who and what, the groups and people that wait, and what letting it through does - a SuperAdmin's plan names them)
        'release' {
            $sid = "$($Query.stopId)"; if ($sid -notmatch '^\d{1,18}$') { return (& $no 'the stop is needed') }
            $st = @(Get-EpsTgtStopRows -ConnectionString $ConnectionString | Where-Object { "$($_.id)" -eq $sid })[0]
            if (-not $st) { return (& $no 'no such stop, or it was released already') }
            $checks = @(if ($AppRole -ne 'SuperAdmin') { & $check 'fail' 'Who releases' 'only a SuperAdmin releases a safety stop' } else { & $check 'ok' 'Who releases' 'a SuperAdmin, with a reason' })
            return @{ Ok = $AppRole -eq 'SuperAdmin'; Reason = $(if ($AppRole -ne 'SuperAdmin') { 'only a SuperAdmin releases a safety stop' }); Expected = "stop:$sid"; Checks = $checks; People = @(if ($AppRole -eq 'SuperAdmin') { Get-EpsTgtStopPeople -Rows @($st) })
                Objects = @([ordered]@{ name = $(if ($st.groupName) { $st.groupName } else { $st.scopeKey }); before = "held: $($st.whyShort)"; after = 'membership writes may run again at the next run, within the stops'; note = "$(if ($null -ne $st.planned) { "$($st.planned) change(s) held" })" })
                Summary = $(if ($AppRole -eq 'SuperAdmin') { "What happened: $($st.happened.TrimEnd('.')). What waits: $($st.waitsText.TrimEnd('.')). $($st.releaseText)" } else { "$($st.whyShort). $($st.releaseText)" }) }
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
                Checks = @($checks); People = @(if ($AppRole -eq 'SuperAdmin') { Get-EpsTgtStopPeople -Rows $rows })
                Objects = @(foreach ($x in $rows) { [ordered]@{ name = $(if ($x.groupName) { $x.groupName } else { $x.scopeKey }); before = "stopped: $($x.whyShort)"; after = 'written at the next run, within the stops'; note = "$(if ($null -ne $x.planned) { "$($x.planned) change(s) waiting" })" } })
                Summary = $(if ($rows.Count -eq 1 -and $AppRole -eq 'SuperAdmin') { "What happened: $($rows[0].happened.TrimEnd('.')). What waits: $($rows[0].waitsText.TrimEnd('.')). $($rows[0].releaseText)" }
                    else { "$($rows.Count) safety stop(s) let through once: $held waiting change(s) are written at the next run, within the stops.$(if ($AppRole -eq 'SuperAdmin') { @($rows | Select-Object -First 10 | ForEach-Object { " $($_.groupName): $($_.happened.TrimEnd('.')); waits: $($_.waitsText.TrimEnd('.'))." }) -join '' })" }) }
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
                -ManagersMayCreate ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.GroupCreate.Managers.CA' -Default 'false')" -eq 'true') -Exclude ("$($d.role)" -eq 'Exclude') -BreakGlass ("$(Get-EpsTgtPropValue $d.dims 'Persona')" -eq 'BreakGlassAccounts')
            $checks.Add((& $check $(if ($who.Allowed) { 'ok' } else { 'fail' }) 'Who creates it' "$($who.Reason)"))
            $two = [bool](Get-EpsTgtSecondApproverOn -ConnectionString $ConnectionString -PackageId "$($d.package)")
            if ($two) { $checks.Add((& $check 'info' 'Second approver' "the $($d.package) package needs a second approver: the create waits until another package Manager or a SuperAdmin approves it (never you), then it is created")) }
            $e = Get-EpsTgtExpectedPreview -ConnectionString $ConnectionString -Definition $pl.Definition -Content $c
            $checks.Add((& $check 'info' 'Expected members' $(if ($e.Computed) { "$($e.Count) by Entra Policy Suite's own evaluation$(if (@($e.Sample).Count -lt $e.Count) { " - the first $(@($e.Sample).Count) by name below" })" } elseif ($e.Note) { "$($e.Note)" } else { "$($e.Reason)" })))
            $checks.Add((& $check 'ok' 'Checked live again' 'before anything is created the engine looks each name up in the tenant (a group made by hand meanwhile is adopted, never made twice)'))
            $fail = @($checks | Where-Object { $_.state -eq 'fail' })
            $mode = if (@($types) -contains 'Assigned') { "$(if ("$($d.assignmentMode)" -in 'AutoReport', 'AutoEnforce', 'AutoAllowManual', 'Manual') { $d.assignmentMode } else { 'AutoReport' })" }
            return @{ Ok = -not $fail.Count; Reason = (@($fail | ForEach-Object { $_.text }) -join '; '); Expected = $pl.Expected; Checks = @($checks)
                People = @(@($e.Sample) | ForEach-Object { [ordered]@{ name = "$($_.name)"; type = "$($_.type)"; change = 'expected member'; what = "$did" } })
                Objects = @(foreach ($it in @($pl.Items)) { [ordered]@{ name = "$($it.Name)"; before = 'not in the tenant'; after = $(if ($it.Type -eq 'Dynamic') { "Entra dynamic group, rule: $($it.Rule)" } else { "EPS-assigned group, filled by Entra Policy Suite ($mode) once the package is Live" }); note = "description EPS:$did" } })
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
                $checks = @($checks) + @(& $check 'warn' 'Groups' "the $($pv.Definition.package) package is Live: the next membership run ADDS and REMOVES members of $($autoG.Count) EPS-assigned group(s) to match the saved definition - $gl; $exTxt. A definition that expects nobody by attributes changes none of them (set such a group to Manual)")
            } else {
                $checks = @($checks) + @(& $check 'info' 'Groups' 'saving changes no group in the tenant; an Entra dynamic group''s rule changes only by a person, after the impact preview')
            }
            return @{ Ok = [bool]$pv.Ok; Reason = (@($pv.Reasons) -join '; '); Expected = "$($pv.Version)"; Checks = $checks
                People = @(@($pv.Preview.sample) | ForEach-Object { [ordered]@{ name = "$($_.name)"; type = "$($_.type)"; change = 'expected member'; what = "$($pv.Id)" } })
                Objects = @(foreach ($k in @($pv.Preview.names.Keys)) { [ordered]@{ name = "$k group"; before = $(if ($pv.Before) { "$($pv.BeforeNames[$k])" } else { 'new' }); after = "$($pv.Preview.names[$k])"; note = $(if ($k -eq 'Dynamic') { "rule: $($pv.Preview.rule)" } else { '' }) } })
                Summary = "$(switch ("$($Query.mode)") { 'edit' { 'Saves your change of' } 'duplicate' { 'Saves a copy as' } default { 'Saves the new definition' } }) $($pv.Id)$(if ($null -ne $pv.Preview.expected) { " - $($pv.Preview.expected) expected member(s)" } elseif ($pv.Preview.expectedNote) { " - $($pv.Preview.expectedNote)" })." }
        }
        'package' {
            # 2.1.99 TGT-CUSTOM-PACKAGE-1: a custom package (Pro, SuperAdmin) - previewed like a dimension change. 2.1.142 PUB-6: the
            # preview is the Pro package's (Get-EpsTgtCustomPackagePreview, pro/engine/EPS-ProTgtPackage.ps1); without it there is none
            if (-not (Get-Command Get-EpsTgtCustomPackagePreview -CommandType Function -ErrorAction SilentlyContinue)) { return (& $no 'custom packages are a Pro feature') }
            return (Get-EpsTgtCustomPackagePreview -ConnectionString $ConnectionString -Query $Query -AppRole $AppRole)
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
    $have = @($Definition.groupTypes | Where-Object { $_ } | ForEach-Object { "$_" })
    $add = @($GroupTypes | Where-Object { $have -notcontains $_ })
    $def = if ($add.Count) { ConvertTo-EpsTgtDefinitionObject -InputObject ([pscustomobject]@{ groupTypes = @($have + $add) }) -PackageId $pkId -Base $Definition } else { $Definition }
    $chk = Test-EpsTgtDefinitionInput -Definition $def -Content $Content -Mode 'edit' -Before $Definition
    foreach ($r in @($chk.Reasons)) { $why.Add("$r") }
    $snap = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = "$($Definition.id)" } -Query 'SELECT DisplayName, GroupType FROM eps.TgtGroupSnap WHERE DefinitionId = @d')
    $items = [System.Collections.Generic.List[object]]::new()
    # 2.1.146 NEW-NAMES-1: a group of the definition with an OLD name (v1's, beside this one) never stands in the way of the new one
    $tpx = "$($Content.Packages[$pkId].TargetPrefix)"
    if ($tpx) { $snap = @($snap | Where-Object { Test-EpsTgtNewName -Name "$($_.DisplayName)" -Prefix $tpx }) }
    foreach ($t in $GroupTypes) {
        $n = $chk.Names[$t]; if (-not ($n -is [string])) { continue }
        if (@($snap | Where-Object { "$($_.GroupType)" -eq $t }).Count) { $why.Add("the definition has a $t group already ($(@($snap | Where-Object { "$($_.GroupType)" -eq $t } | ForEach-Object { $_.DisplayName }) -join ', '))") }
        if ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $n } -Query 'SELECT COUNT(*) FROM eps.TgtGroupSnap WHERE DisplayName = @n')) { $why.Add("a group named $n exists - it is adopted by its name at the next sync, nothing to create") }
        $rule = if ($t -eq 'Dynamic') { $chk.Rule } else { $null }
        if ($t -eq 'Dynamic' -and -not $rule) { $why.Add('an Entra dynamic group needs a rule and this definition gives none') }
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

function Get-EpsTgtAnybodyTagged {
    # SQL READ. Has any user a value in an attribute the tag types use - whoever writes it -> $true | $false | $null (the users were not read
    # yet, or not readable). Kept 5 minutes: with nobody tagged the question reads every stored user
    param([Parameter(Mandatory)][string]$ConnectionString)
    $k0 = $script:EpsTgtTaggedMemo; if ($k0 -and $k0.Cs -ceq $ConnectionString -and ([datetime]::UtcNow - $k0.At).TotalSeconds -lt 300) { return $k0.Value }
    $v = try {
        $x = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query @"
SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM eps.TgtObject WHERE ObjectType = N'user' AND Deleted = 0) THEN -1
  WHEN EXISTS (SELECT 1 FROM eps.TgtObject o JOIN eps.TagType t ON t.ObjectType = N'User' AND o.AttrJson LIKE N'%"' + t.Attribute + N'":"[^"]%' WHERE o.ObjectType = N'user' AND o.Deleted = 0) THEN 1 ELSE 0 END
"@
        switch ("$x") { '1' { $true } '0' { $false } default { $null } }
    } catch { $null }
    $script:EpsTgtTaggedMemo = @{ Cs = $ConnectionString; At = [datetime]::UtcNow; Value = $v }
    $v
}

function Get-EpsTgtGroupLight {
    <# PURE. The light of ONE group: does it have the expected people -> @{ Light = green | yellow | red | gray; Word; Text }. Always a word, and
       never green on something that is not known.
         -State ready | missing | check | unknown (the check before a deployment); -Members / -Expected (counts), -Missing / -Extra (people, by
         person; $null = not known); -HandFilled: no expected list, a person fills it; -HandOk: people added by hand are allowed (counted in the text), so nobody is
         "extra"; -New: made less than a day ago; -Waiting: a fill is planned; -Evaluating: Entra still works on the rule; -Exclude #>
    param([string]$State, $Members, $Expected, $Missing, $Extra, [switch]$HandFilled, [switch]$HandOk, [switch]$New, [switch]$Waiting, [switch]$Evaluating, [switch]$Exclude, [string]$Why, [int]$MaxListed = 5000)
    $r = { param($l, $w, $t) @{ Light = $l; Word = $w; Text = "$t" } }
    if ($State -eq 'missing') { return (& $r 'gray' 'Missing' '') }
    if ($State -eq 'check') { return (& $r 'red' 'Check it' $Why) }
    if ($State -ne 'ready') { return (& $r 'gray' 'Not read yet' $Why) }
    $n = if ($null -eq $Members) { $null } else { [int]$Members }
    # an empty exclusion group leaves out nobody: never green
    if ($HandFilled) {
        if ($null -eq $n) { return (& $r 'gray' 'Not read yet' 'its members were not counted yet') }
        return (& $r 'gray' 'Filled by hand' $(if (-not $n) { 'nobody is in it yet' }))   # nobody can say who should be in it: neutral
    }
    if ($null -eq $Missing -or $null -eq $Extra) {
        # over the limit of a stored member list nobody can be compared by person: said so, the page shows the two counts - never "not read", never
        # green, and asked before "new" (a new large group would wait for a read that never comes)
        if ($null -ne $n -and $n -gt $MaxListed) { return (& $r 'gray' 'Too large to compare by person' '') }
        if ($New -or $Evaluating) { return (& $r 'yellow' 'Filling' 'new - its members are read at the next read') }
        return (& $r 'gray' 'Not read yet' $(if ($null -eq $Expected) { 'who should be in it is not known yet' } elseif ($null -eq $n) { 'its members were not counted yet' } else { 'its member list was not read yet' }))
    }
    $x = if ($HandOk) { 0 } else { [int]$Extra }; $hd = if ($HandOk -and [int]$Extra) { "$([int]$Extra) added by hand" } else { '' }
    if (-not [int]$Missing -and -not $x) { if ($n -eq 0) { return (& $r 'green' 'Ready, empty' '') }; return (& $r 'green' 'Ready' $hd) }
    $t = @($(if ([int]$Missing) { "$([int]$Missing) missing" }), $(if ($x) { "$x extra" }), $hd | Where-Object { $_ }) -join ', '
    if ([int]$Missing -and ($New -or $Waiting -or $Evaluating)) { return (& $r 'yellow' 'Filling' $t) }
    & $r 'yellow' 'Differs' $t
}

function Add-EpsTgtGroupUse {
    <# SQL READ. 2.1.148 (owner 2026-12-17: "why not use word like entra dynamic vs. eps assigned ... could be great to see if it is linked"):
       each grid row gets filledBy (eps | entra | hand), uses (@{ kind; text; off }: a policy by its number, an Intune object by its name;
       off = the policy is off), usedOff (only policies that are off use it) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Rows = @())
    $uses = @{}; $content = $null
    foreach ($l in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT DISTINCT LOWER(CONVERT(NVARCHAR(36), l.ObjectId)) AS UseGroupId, l.TargetKind AS UseKind, l.TargetId AS UseTargetId, l.TargetName AS UseName, c.Number AS UseNumber, c.State AS UseState FROM eps.TgtLinkSnap l LEFT JOIN eps.TgtCaSnap c ON l.TargetKind = N''CA'' AND c.PolicyId = l.TargetId')) {
        if (-not $l.UseGroupId) { continue }
        $k = "$($l.UseGroupId)"; if (-not $uses[$k]) { $uses[$k] = [System.Collections.Generic.List[object]]::new() }
        $uses[$k].Add([ordered]@{ kind = "$($l.UseKind)"; text = $(if ("$($l.UseNumber)") { "$($l.UseNumber)" } else { "$($l.UseName)" }); off = ("$($l.UseState)" -eq 'disabled') })
    }
    foreach ($r in $Rows) {
        $id = "$($r.objectId)".ToLowerInvariant(); $asg = "$($r.groupType)" -ne 'Dynamic'; $mode = "$($r.assignMode)"
        $hand = $asg -and ($mode -eq 'Manual' -or -not "$($r.definitionId)")
        if ($asg -and -not $hand -and -not $mode) { if (-not $content) { $content = Get-EpsTgtContent -ConnectionString $ConnectionString }; $d = $content.Definitions["$($r.definitionId)"]; $hand = -not $d -or (Test-EpsTgtHandOnly -Definition $d -Content $content) }
        $u = if ($uses.ContainsKey($id)) { @($uses[$id] | Sort-Object { "$($_.kind)" }, { "$($_.text)" }) } else { @() }; $u = @($u)
        $add = [ordered]@{ filledBy = $(if (-not $asg) { 'entra' } elseif ($hand) { 'hand' } else { 'eps' }); handFilled = [bool]$hand; uses = $u; usedOff = [bool]($u.Count -and -not @($u | Where-Object { -not $_.off }).Count) }
        $pr = $r.PSObject.Properties; foreach ($k in $add.Keys) { $ex = $pr[$k]; if ($ex) { $ex.Value = $add[$k] } else { $pr.Add([psnoteproperty]::new($k, $add[$k])) } }
    }
}

function Get-EpsTgtOlderCompare {
    <# SQL READ. Two groups each, person by person, from the stored member lists: -Pairs @(@{ A = new id; B = older id }) ->
       "<a>|<b>" -> @{ OnlyNew; OnlyOld } ; a pair whose lists are not both complete is left out (said as "not read yet", never as 0) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Pairs = @())
    $o = @{}; $p = @($Pairs | Where-Object { $_.A -and $_.B } | ForEach-Object { [ordered]@{ a = "$($_.A)"; b = "$($_.B)" } }); if (-not $p.Count) { return $o }
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject $p -Compress) } -Query @"
SELECT LOWER(CONVERT(NVARCHAR(36), p.a)) AS NewId, LOWER(CONVERT(NVARCHAR(36), p.b)) AS OldId, ga.MemberCount AS NewCount, gb.MemberCount AS OldCount,
  (SELECT COUNT(*) FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = p.a) AS NewListed, (SELECT COUNT(*) FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = p.b) AS OldListed,
  (SELECT COUNT(*) FROM eps.TgtMemberSnap m JOIN eps.TgtMemberSnap n ON n.GroupObjectId = p.b AND n.MemberId = m.MemberId WHERE m.GroupObjectId = p.a) AS InBoth,
  (SELECT COUNT(*) FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = p.a AND m.SeenAtUtc < ga.SeenAtUtc) AS NewOlder, (SELECT COUNT(*) FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = p.b AND m.SeenAtUtc < gb.SeenAtUtc) AS OldOlder
FROM (SELECT DISTINCT TRY_CONVERT(UNIQUEIDENTIFIER, x.a) AS a, TRY_CONVERT(UNIQUEIDENTIFIER, x.b) AS b FROM OPENJSON(@j) WITH (a NVARCHAR(40) '`$.a', b NVARCHAR(40) '`$.b') AS x) AS p
JOIN eps.TgtGroupSnap ga ON ga.ObjectId = p.a JOIN eps.TgtGroupSnap gb ON gb.ObjectId = p.b
"@)) {
        # a list from an earlier read than the count is not used; a group with no member needs no list
        if ($null -eq $r.NewCount -or $null -eq $r.OldCount) { continue }
        $nc = [int]$r.NewCount; $oc = [int]$r.OldCount
        if (($nc -and ($nc -ne [int]$r.NewListed -or [int]$r.NewOlder)) -or ($oc -and ($oc -ne [int]$r.OldListed -or [int]$r.OldOlder))) { continue }
        $bo = if ($nc -and $oc) { [int]$r.InBoth } else { 0 }
        $o["$($r.NewId)|$($r.OldId)"] = @{ OnlyNew = $nc - $bo; OnlyOld = $oc - $bo }
    }
    $o
}

function ConvertTo-EpsTgtUsedId {
    # PURE. The definition a group stands for: a policy's pilot group of the old manual method (Pilot1 / 2 / 3) is now ONE pilot group whose stage is
    # stored; a pilot group per persona has no place in it ('')
    param([string]$DefinitionId)
    $d = $DefinitionId -replace '^(CA\d{3}_Pilot)[123]$', '$1'; if ($d -match '^Pilot[123]_') { '' } else { $d }
}

function Get-EpsTgtUsedIds {
    <# SQL READ (the managed templates). The definitions this install uses, for the Groups page and for the count in Get Started -> @{ Used = ordered id -> 1;
       Need = id -> the managed templates that need it; Lib = the ids of the Conditional Access templates }.
       The WHOLE package, always - used or not, with members or not (owner 2026-12-17: "ALL groups in the package must be created even though they have
       0 members"); the pilot and the exclusion group of every shipped policy; and what a policy or an Intune object uses (-Linked).
       -NoNeed: Need stays empty; what the templates need is in the whole package already (Test-EpsReadyCount.ps1 checks it), so Used is the same #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Package, [Parameter(Mandatory)]$Content, [string[]]$Linked = @(), [switch]$NoNeed)
    $used = [ordered]@{}; $need = @{}; $lib = @{}
    if ($Package -eq 'CA') {
        $cat = Get-EpsCaTemplateCatalog
        foreach ($k in @(@($cat.groupRoles.Keys) + @($cat.templates | ForEach-Object { "$($_.id)_Pilot"; "$($_.id)_Excluded" }))) { $lib["$k"] = 1 }
        foreach ($k in "$($cat.breakGlassGroupRole)", 'SSPR_All') { $used[$k] = 1 }
        foreach ($t in @(if (-not $NoNeed) { (Get-EpsCaManagedTemplates -ConnectionString $ConnectionString).All | Sort-Object })) {
            $tl = $cat.ById["$t"]; if (-not $tl) { continue }
            foreach ($k in @(@(Get-EpsCaTemplateNeeds -Template $tl -Catalog $cat | ForEach-Object { "$($_.DefinitionId)" }) + @(Get-EpsCaTemplateRoles -TemplateIds @("$t") -Catalog $cat) | Select-Object -Unique)) { $used[$k] = 1; $need[$k] = @(@($need[$k]) + "$t" | Where-Object { $_ } | Select-Object -Unique) }
        }
    }
    foreach ($x in $Content.Definitions.Values) { if ("$($x.package)" -eq $Package -and "$($x.role)" -ne 'Exclude' -and "$($x.lifecycle)" -notlike 'Pilot*') { $used["$($x.id)"] = 1 } }
    foreach ($k in $lib.Keys) { $used["$k"] = 1 }
    foreach ($d in $Linked) { $k = ConvertTo-EpsTgtUsedId -DefinitionId $d; if ($k) { $used[$k] = 1 } }
    @{ Used = $used; Need = $need; Lib = $lib }
}

function Get-EpsTgtReadyCount {
    <# SQL READ. How many of the groups this install uses have the expected people -> @{ ready; total; missing; unitsReady; unitsTotal } ($null when the type is
       not chosen yet): the same numbers as the Groups page (Get-EpsTgtTypeView: ready / total / missing of the package part, its units), for Get Started.
       2.1.159: it built that whole page to keep five numbers - on 2,500 groups 51 s and more than 512 MiB, and the engine's check was killed. Now only the
       package's own definitions are looked at, the database hands over one row per definition and one per wanted name, and no text, older
       group, comparison or plan is worked out. The state is still the check before a deployment (Get-EpsDeployReady) and the light still the page's
       (Get-EpsTgtGroupLight), so the two cannot differ; Test-EpsReadyCount.ps1 compares them. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('CA', 'Intune')][string]$Package)
    $gt = Get-EpsPackageGroupType -ConnectionString $ConnectionString -Package $Package; if (-not $gt) { return $null }
    # $free: in the engine's small job what is no longer used goes at once after each larger step (nothing in the web app)
    $free = { if (Get-Command Clear-EpsUnusedMemory -ErrorAction SilentlyContinue) { Clear-EpsUnusedMemory } }
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString; $nz = { param($v) if ($v -is [DBNull]) { $null } else { $v } }; & $free
    $inT = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $Package } -Query "SELECT x.DefinitionId, MAX(x.Used) AS InUse FROM (SELECT g.DefinitionId, CASE WHEN EXISTS (SELECT 1 FROM eps.TgtLinkSnap l WHERE l.ObjectId = g.ObjectId AND l.TargetKind IN (N'CA', N'Intune')) THEN 1 ELSE 0 END AS Used FROM eps.TgtGroupSnap g WHERE g.PackageId = @p AND g.Unmanaged = 0 AND g.DefinitionId <> N'') x GROUP BY x.DefinitionId")
    $used = (Get-EpsTgtUsedIds -ConnectionString $ConnectionString -Package $Package -Content $c -NoNeed -Linked @($inT | Where-Object { [int]$_.InUse } | ForEach-Object { "$($_.DefinitionId)" })).Used
    # the groups of each policy are the page's second part: not in these numbers
    $part = { param($k) $k -and $k -notmatch '^CA\d{3}_(Pilot|Excluded)$' }
    $cand = @(@($used.Keys) + @($inT | ForEach-Object { ConvertTo-EpsTgtUsedId -DefinitionId "$($_.DefinitionId)" }) | Where-Object { & $part $_ } | Select-Object -Unique)
    $want = Get-EpsWantedGroups -ConnectionString $ConnectionString -Ids $cand -GroupType $gt -Content $c
    & $free
    $by = @{}; $names = @($want.Values | ForEach-Object { $_.Name } | Where-Object { $_ } | Select-Object -Unique)
    if ($names.Count) {
        foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $Package; j = (ConvertTo-Json -InputObject $names -Compress) } -Query 'SELECT LOWER(CONVERT(NVARCHAR(36), g.ObjectId)) AS ReadyId, g.DisplayName, g.DefinitionId, g.GroupType, g.MemberCount, g.ExpectedCount, g.MissingCount, g.ExtraCount, i.AssignmentMode AS GroupMode FROM eps.TgtGroupSnap g LEFT JOIN eps.TgtGroupInstance i ON i.ObjectId = g.ObjectId WHERE g.PackageId = @p AND g.Unmanaged = 0 AND g.DefinitionId <> N'''' AND g.DisplayName IN (SELECT value FROM OPENJSON(@j)) ORDER BY g.DisplayName')) {
            $k = "$($x.DisplayName)".ToLowerInvariant(); if ($by[$k]) { $by[$k].N++ } else { $by[$k] = @{ Row = $x; N = 1 } } }
    }
    $ids = @($want.Keys | Where-Object { $want[$_].Name -and ($used.Contains($_) -or $by["$($want[$_].Name)".ToLowerInvariant()]) })
    $rd = Get-EpsDeployReady -ConnectionString $ConnectionString -Module $Package -GroupType $gt -Needs @($ids | ForEach-Object { @{ DefinitionId = $_; Role = $(if ("$($want[$_].Definition.role)" -eq 'Exclude') { 'exclude' } else { 'include' }) } })
    $st = @{}; foreach ($g in @($rd.Groups)) { $st["$($g.DefinitionId)"] = $g }
    $n = @{ ready = 0; total = $ids.Count; missing = 0; unitsReady = 0; unitsTotal = 0 }; & $free; $seenN = 0
    foreach ($k in $ids) {
        $seenN++; if ($seenN % 10 -eq 0) { & $free }
        $w = $want[$k]; $g = $st[$k]; $h = $by["$($w.Name)".ToLowerInvariant()]
        if ("$($g.State)" -eq 'missing' -and -not ($h -and $h.N -gt 1)) { $n.missing++; continue }
        if ("$($g.State)" -ne 'ready' -or ($h -and $h.N -gt 1)) { continue }   # several groups with this name = check
        $mem = if ($h) { & $nz $h.Row.MemberCount }; if ($null -eq $mem) { $mem = $g.Members }; if ($g.Stale) { $mem = $null }
        $asg = $w.Type -eq 'Assigned'; $mode = ''
        if ($h) { $mode = if ("$($h.Row.GroupType)" -eq 'Dynamic') { '' } elseif ("$(& $nz $h.Row.GroupMode)") { "$($h.Row.GroupMode)" } else { "$($c.Definitions["$($h.Row.DefinitionId)"].assignmentMode)" } }
        $gap = $h -and $null -ne (& $nz $h.Row.MissingCount) -and $null -ne (& $nz $h.Row.ExtraCount)   # both or none, as the page
        $ok = { param([bool]$hand) $lt = Get-EpsTgtGroupLight -State 'ready' -Members $mem -Missing $(if ($gap) { $h.Row.MissingCount }) -Extra $(if ($gap) { $h.Row.ExtraCount }) -HandFilled:$hand -HandOk:($asg -and $mode -eq 'AutoAllowManual')
            $lt.Light -eq 'green' -or ($lt.Word -eq 'Filled by hand' -and [int]$mem -gt 0) }
        $auto = & $ok $false; $byHand = if ($asg) { & $ok $true } else { $auto }
        # who fills it is worked out only where the answer depends on it (New-EpsTgtFilter is the dear part)
        $yes = if ($auto -eq $byHand) { $auto } elseif ($mode -eq 'Manual' -or $(try { $null -eq (New-EpsTgtFilter -Definition $w.Definition -Stage 'Pilot1' -Content $c) } catch { $false })) { $byHand } else { $auto }
        if ($yes) { $n.ready++ }
    }
    if ($Package -eq 'CA' -and (Get-EpsNameRoot -ConnectionString $ConnectionString).Chosen) {
        $seen = @{}; foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Name, Found FROM eps.ManagedGroup WHERE Name LIKE N'au:%'")) { $seen["$($x.Name)"] = $x.Found }
        foreach ($u in @(Get-EpsWantedUnits -ConnectionString $ConnectionString)) { $n.unitsTotal++; $f = $seen["au:$($u.Name)"]; if ($u.State -eq 'ready' -and -not ($u.ObjectId -and $f -is [bool] -and -not $f)) { $n.unitsReady++ } }
    }
    $n
}
function Get-EpsTgtTypeView {
    <# SQL READ (no Graph). 2.1.146, the Groups page of one package (owner 2026-12-17: "if i selected eps assigned then it should show the
       groups, their state with create options"): ONE row per definition this install uses, as the group of the CHOSEN type, under the name it
       has or will get (Get-EpsWantedGroups) - also when it is not in the tenant. The state is the check before a deployment
       (Get-EpsDeployReady), so this page and a deployment always say the same.
         used = Conditional Access: what the chosen / adopted policies need, the break-glass and the registration group; both packages: the
                definitions whose group (either type, any name) a policy or an Intune object uses, and a group of the chosen type that is there
       part = package (every group of the package, always) | policy (the pilot and the exclusion group of each shipped policy); ready / total / missing
       count the package, policy = @{ ready; total; missing } the second part; starter = nothing is deployed yet
       -Rows: the package's grid rows (Get-EpsTgtGroups). -> groupType, typeChosen, namesChosen, rows, otherIds (every other group: shown
       apart), managedOlder (Conditional Access: the groups managed under older names with their state, rule and actions), units (unitsLegacy = the older
       ones, while no type is chosen), tagged ($null = not known), inUse, checkedAtUtc, problem.
       A row: light + word + lightText (Get-EpsTgtGroupLight), state ready | missing | check | unknown, stateText; older = the group of the same
       definition whose name does not start with the chosen prefix (the one in use, else the one with most members): @{ objectId; name; members;
       count; onlyNew; onlyOld } ($null = none; onlyNew $null = not read yet); older (the summary) = $null when the tenant has none; create = ca (POST /api/groups/create) | twin (the move's "make the EPS groups", from
       createFrom) | one (POST /api/targeting/groups/create) | '' (createWhy; renameFrom = the older group that does the job) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('CA', 'Intune')][string]$Package, [object[]]$Rows = @(), [ValidateSet('', 'EntraDynamic', 'EpsAssigned')][string]$GroupType)
    $mode = Get-EpsPackageGroupType -ConnectionString $ConnectionString -Package $Package; $gt = if ($GroupType) { $GroupType } else { $mode }   # -GroupType: the groups of that mode, also long before a switch
    $nm = Get-EpsNameRoot -ConnectionString $ConnectionString
    $o = [ordered]@{ groupType = $gt; mode = $mode; newGroups = @(); typeChosen = [bool]$gt; namesChosen = [bool]$nm.Chosen; nameRoot = $nm.Root; rows = @(); otherIds = @($Rows | ForEach-Object { "$($_.objectId)" }); units = @(); unitsLegacy = $false; managedOlder = @(); ready = 0; total = 0; missing = 0; policy = $null; starter = $false; older = $null; tagged = $null; inUse = $false; checkedAtUtc = $null; problem = '' }
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString
    # the groups this install manages that are not in the list above (older names, or no type chosen yet): their state in the tenant, their rule and
    # what may be done with them - exactly what the group actions offer, so an update takes no function away
    $keepOld = { param($Overview, [string[]]$Shown)
        $shownSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); foreach ($x in $Shown) { [void]$shownSet.Add("$x") }
        $o.managedOlder = @(foreach ($x in @($Overview.Rows)) {
            if (-not $x -or $shownSet.Contains("$($x.name)")) { continue }
            $did = if ($x.kind -eq 'pilot') { "$(@($x.templates)[0])_Pilot" } elseif ($x.kind -eq 'exclude') { "$(@($x.templates)[0])_Excluded" } elseif ($x.kind -eq 'breakglass') { 'BreakGlassAccounts_All' } elseif ($x.kind -eq 'sspr') { 'SSPR_All' } else { "$($x.role)" }
            $xd = if ($did) { $c.Definitions[$did] }; $x.what = if ($xd) { Get-EpsTgtPurposeText -Definition $xd -Content $c } else { "$($x.description)" }; $x })
        if (-not $gt) {
            $o.unitsLegacy = $true
            $o.units = @(foreach ($u in @($Overview.AdminUnits)) { $un = "$($u.name)"; [ordered]@{ purpose = "$($u.purpose)"; name = $un; inTenant = "$($u.inTenant)"; error = $u.error; groups = @($Overview.Rows | Where-Object { $_.adminUnit -eq $un -and $_.inAdminUnit -eq $true }).Count } })
        } }
    if (-not $gt) {
        if ($Package -eq 'CA') { $ov = Get-EpsGroupOverview -ConnectionString $ConnectionString; $o.checkedAtUtc = $ov.CheckedAtUtc; . $keepOld $ov @() }
        return $o
    }
    $mine = @($Rows | Where-Object { -not $_.unmanaged -and "$($_.definitionId)" })
    # a policy's pilot group of the old manual method (Pilot1 / 2 / 3) is now ONE pilot group whose stage is stored; a pilot group per persona has no place in it
    # 2.1.159 (owner 2026-12-19: the page waited 25-47 s): what every row needs of the others is looked up by key - the groups by the definition they stand
    # for, and by name -, never searched through all groups again for each row
    $idMemo = @{}; $idOf = { param($d) $d = "$d"; if (-not $idMemo.ContainsKey($d)) { $idMemo[$d] = ConvertTo-EpsTgtUsedId -DefinitionId $d }; $idMemo[$d] }
    $idRow = [System.Collections.Generic.List[string]]::new(); $byDef = @{}; $byName = @{}; $linked = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $mine) {
        $k = & $idOf $r.definitionId; $idRow.Add($k); $n = "$($r.name)".ToLowerInvariant()
        if ($k) { if (-not $byDef.ContainsKey($k)) { $byDef[$k] = [System.Collections.Generic.List[object]]::new() }; $byDef[$k].Add($r) }
        if (-not $byName.ContainsKey($n)) { $byName[$n] = [System.Collections.Generic.List[object]]::new() }; $byName[$n].Add($r)
        if ([int]$r.usedByCa + [int]$r.usedByIntune) { $linked.Add("$($r.definitionId)") }
    }
    $us0 = Get-EpsTgtUsedIds -ConnectionString $ConnectionString -Package $Package -Content $c -Linked $linked.ToArray(); $used = $us0.Used; $need = $us0.Need; $lib = $us0.Lib
    $starter = if ($Package -eq 'CA') { -not $need.Count } else { -not $linked.Count }
    $o.starter = $starter
    $want = Get-EpsWantedGroups -ConnectionString $ConnectionString -Ids @(@($used.Keys) + @($byDef.Keys) | Where-Object { $_ } | Select-Object -Unique) -GroupType $gt -Content $c
    $ids = @($want.Keys | Where-Object { $want[$_].Name -and ($used.Contains($_) -or $byName["$($want[$_].Name)".ToLowerInvariant()]) } | Sort-Object)
    $rd = Get-EpsDeployReady -ConnectionString $ConnectionString -Module $Package -GroupType $gt -Needs @($ids | ForEach-Object { @{ DefinitionId = $_; Role = $(if ("$($want[$_].Definition.role)" -eq 'Exclude') { 'exclude' } else { 'include' }) } })
    if ($ids.Count -and -not @($rd.Groups).Count) { $o.problem = "$($rd.Reason)" }
    $st = @{}; foreach ($g in @($rd.Groups)) { $st["$($g.DefinitionId)"] = $g }
    # what the Conditional Access group actions know of these groups: the rule as set, the administrative unit
    $man = @{}
    if ($Package -eq 'CA') {
        $ov = Get-EpsGroupOverview -ConnectionString $ConnectionString -Names @($ids | ForEach-Object { $want[$_].Name }) -GroupType $gt
        foreach ($x in @($ov.Rows)) { $man["$($x.name)"] = $x }; $o.checkedAtUtc = $ov.CheckedAtUtc
        $unitN = @{}; foreach ($k in $ids) { $x = $man["$($want[$k].Name)"]; if ($x -and $x.inAdminUnit -eq $true) { $unitN["$($x.adminUnit)"] = 1 + [int]$unitN["$($x.adminUnit)"] } }
        . $keepOld $ov @($ids | ForEach-Object { "$($want[$_].Name)" })
        $us = Get-EpsManagedGroupState -ConnectionString $ConnectionString
        if ($nm.Chosen) { $o.units = @(foreach ($u in @(Get-EpsWantedUnits -ConnectionString $ConnectionString)) { $s1 = $us["au:$($u.Name)"]; $gone = $u.ObjectId -and $s1 -and $s1.Found -is [bool] -and -not $s1.Found
            [ordered]@{ purpose = "$($u.Kind)"; name = "$($u.Name)"; inTenant = $(if ($gone) { 'missing' } elseif ($u.State -eq 'ready') { 'yes' } else { "$($u.State)" }); error = $(if ($u.State -eq 'check') { 'A unit with this name exists, and Entra Policy Suite did not make it. Rename or delete it in Microsoft Entra.' }); groups = [int]$unitN["$($u.Name)"] } }) }
    }
    # what the light needs: how new an EPS-filled group is, and whether a fill is planned (the last run's plan, when Entra Policy Suite fills)
    $inst = @{}; $plan = @{}; $there = @($ids | ForEach-Object { "$($st[$_].ObjectId)" } | Where-Object { $_ })
    if ($there.Count) {
        $tj = ConvertTo-Json -InputObject $there -Compress
        foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $tj } -Query 'SELECT LOWER(CONVERT(NVARCHAR(36), ObjectId)) AS NewGroupId, CASE WHEN AdoptedAtUtc > DATEADD(hour, -24, SYSUTCDATETIME()) THEN 1 ELSE 0 END AS IsNew FROM eps.TgtGroupInstance WHERE ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))')) { if ($x.NewGroupId) { $inst["$($x.NewGroupId)"] = [bool][int]$x.IsNew } }
        foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $tj } -Query "SELECT LOWER(GroupObjectId) AS PlanGroupId FROM eps.TgtMembershipPlan WHERE GroupObjectId IN (SELECT value FROM OPENJSON(@j)) AND ISJSON(PlanJson) = 1 AND JSON_VALUE(PlanJson, '$.status') = N'ok' AND JSON_VALUE(PlanJson, '$.dryRun') = N'false' AND TRY_CONVERT(INT, JSON_VALUE(PlanJson, '$.adds')) > 0")) { if ($x.PlanGroupId) { $plan["$($x.PlanGroupId)"] = 1 } }
    }
    # the older groups: the same definition, another start of the name
    $old = @{}; foreach ($k in $byDef.Keys) { foreach ($r in $byDef[$k]) { if (-not $r.newName) { if (-not $old.ContainsKey($k)) { $old[$k] = [System.Collections.Generic.List[object]]::new() }; $old[$k].Add($r) } } }
    $pickMemo = @{}; $pickOld = { param($k) if (-not $old.ContainsKey($k)) { return $null }; if ($old[$k].Count -eq 1) { return $old[$k][0] }; if (-not $pickMemo.ContainsKey($k)) { $pickMemo[$k] = & $pickOne $k }; $pickMemo[$k] }
    $pickOne = { param($k) @($old[$k] | Sort-Object @{ Expression = { [int]([int]$_.usedByCa + [int]$_.usedByIntune -gt 0) }; Descending = $true }, @{ Expression = { if ($null -eq $_.actual) { -1 } else { [int]$_.actual } }; Descending = $true }, @{ Expression = { "$($_.name)" } })[0] }
    $cmp = Get-EpsTgtOlderCompare -ConnectionString $ConnectionString -Pairs @(foreach ($k in $ids) { $ol = & $pickOld $k; $ne = @($byName["$($want[$k].Name)".ToLowerInvariant()])[0]; if ($ol -and $ne -and "$($ne.objectId)" -ne "$($ol.objectId)") { @{ A = "$($ne.objectId)"; B = "$($ol.objectId)" } } })
    $taken = @{}
    $o.rows = @(foreach ($k in $ids) {
        $w = $want[$k]; $g = $st[$k]; $def = $w.Definition; $hit = @($byName["$($w.Name)".ToLowerInvariant()] | Where-Object { $_ }); $m = $man["$($w.Name)"]
        foreach ($h in $hit) { $taken["$($h.objectId)"] = 1 }
        $r = [ordered]@{}; if ($hit.Count) { foreach ($x in $hit[0].PSObject.Properties) { $r[$x.Name] = $x.Value } }
        else {
            $dm = [ordered]@{}; foreach ($x in @($def.dims.PSObject.Properties)) { $pd = $c.Packages[$Package].Dims[$x.Name]; $v = if ($pd) { @($pd.values | Where-Object { "$($_.id)" -eq "$($x.Value)" })[0] }; $dm[$x.Name] = $(if ($v -and "$($v.display)") { "$($v.display)" } else { "$($x.Value)" }) }
            $r.objectId = "$($g.ObjectId)"; $r.name = $w.Name; $r.packageId = $Package; $r.purpose = Get-EpsTgtPurposeText -Definition $def -Content $c; $r.purposeLong = $r.purpose
            $r.lifecycle = "$($def.lifecycle)"; $r.role = "$($def.role)"; $r.target = "$($def.target)"; $r.dims = $dm; $r.groupType = $w.Type; $r.mode = $w.Type
            $r.usedByCa = 0; $r.usedByIntune = 0; $r.actual = $null; $r.expected = $null
            foreach ($x in @($byDef[$k])) { if ($x -and "$($x.name)" -ine $w.Name -and $null -ne $x.expected -and $x.expected -isnot [DBNull]) { $r.expected = $x.expected; break } }   # its other group says how many it should have
        }
        $r.definitionId = $k; $r.state = $(switch ("$($g.State)") { 'ready' { 'ready' } 'missing' { 'missing' } 'wrong' { 'check' } default { 'unknown' } }); $r.stateText = "$($g.Reason)"
        if ($hit.Count -gt 1) { $r.state = 'check'; $r.stateText = "$($hit.Count) groups have this name - keep one, delete the others in Microsoft Entra" }
        if (($null -eq $r.actual -or $r.actual -is [DBNull]) -and $r.state -eq 'ready') { $r.actual = $g.Members }
        if ($g.Stale) { $r.actual = $null; $r.stale = $true }
        $r.countedAtUtc = $g.CountedAtUtc   # 2.1.150: how old the count is, shown beside it   # 2.1.150: a count older than Entra Policy Suite's last write is not shown (being counted)
        # 2.1.150 BG-LIST-FILL-1: under EPS-assigned the break-glass groups are Assigned, filled from the break-glass list (fillsFrom says it)
        $r.fixedType = [bool]($k -like 'BreakGlassAccounts*' -and $gt -ne 'EpsAssigned')   # 2.1.151 SSPR-FOLLOWS-MODE-1: the SSPR group follows the choice
        $r.fillsFrom = $(if (Test-EpsBreakGlassListFill -DefinitionId $k -GroupType $gt) { 'Filled only from the break-glass list (Get Started > Break-glass accounts) - a member added or removed by hand is put back on the next run, and an alert goes out. A policy that still uses the Entra dynamic break-glass group keeps it until the switch on this page moves it; the Entra dynamic group is not deleted.' } else { '' })
        $r.part = $(if ($k -match '^CA\d{3}_(Pilot|Excluded)$') { 'policy' } else { 'package' })
        $r.neededBy = @($need[$k] | Where-Object { $_ }); $r.create = ''; $r.createWhy = ''; $r.createFrom = ''; $r.renameFrom = $null
        if ($r.state -eq 'missing') {
            if ($lib[$k]) { $r.create = 'ca' }
            else { $r.create = 'one' }
        }
        $r.managed = $m
        $gid = "$($r.objectId)".ToLowerInvariant(); $asg = $w.Type -eq 'Assigned'
        $hand = $asg -and ("$($r.assignMode)" -eq 'Manual' -or (Test-EpsTgtHandOnly -Definition $def -Content $c))
        $r.filledBy = $(if (-not $asg) { 'entra' } elseif ($hand) { 'hand' } else { 'eps' }); if (-not $r.Contains('uses')) { $r.uses = @() }
        $lt = Get-EpsTgtGroupLight -State $r.state -Why $r.stateText -Members $r.actual -Expected $r.expected -Missing $r.missing -Extra $r.extra -HandFilled:($asg -and $hand) -HandOk:($asg -and "$($r.assignMode)" -eq 'AutoAllowManual') `
            -New:([bool]$inst[$gid]) -Waiting:($asg -and [bool]$plan[$gid]) -Evaluating:(-not $asg -and "$($r.processingState)" -notin '', 'On', 'Paused') -Exclude:("$($def.role)" -eq 'Exclude')
        $r.light = $lt.Light; $r.word = $lt.Word; $r.lightText = $lt.Text; $r.handFilled = [bool]($asg -and $hand); $r.ok = $lt.Light -eq 'green' -or ($lt.Word -eq 'Filled by hand' -and [int]$r.actual -gt 0)
        $ol = & $pickOld $k; $r.older = $null
        if ($ol -and "$($ol.name)" -ine "$($r.name)") {
            $cp = $cmp["$gid|$("$($ol.objectId)".ToLowerInvariant())"]
            $r.older = [ordered]@{ objectId = "$($ol.objectId)"; name = "$($ol.name)"; members = $ol.actual; count = @($old[$k]).Count; onlyNew = $(if ($cp) { $cp.OnlyNew }); onlyOld = $(if ($cp) { $cp.OnlyOld }) }
        }
        [pscustomobject]$r
    })
    # ready = the expected people, or filled by a person and not empty
    $cnt = { param($part) $pr = @($o.rows | Where-Object { $_.part -eq $part }); [ordered]@{ ready = @($pr | Where-Object { $_.ok }).Count; total = $pr.Count; missing = @($pr | Where-Object { $_.state -eq 'missing' }).Count } }
    $n1 = & $cnt 'package'; $o.ready = $n1.ready; $o.total = $n1.total; $o.missing = $n1.missing; $o.policy = & $cnt 'policy'
    # groups a new version brought, and that are not created yet (the package against the tenant; the stored list only says which ones are "new")
    $nw = @("$(Get-EpsSetting -ConnectionString $ConnectionString -Name "Targeting.NewGroups.$Package" -Default '')" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $o.newGroups = @(if ($nw.Count) { $o.rows | Where-Object { $_.state -eq 'missing' -and $nw -contains $_.definitionId } | ForEach-Object { $_.name } })
    $wo = @($o.rows | Where-Object { $_.older })
    if ($wo.Count) {
        $cd = @($wo | Where-Object { $null -ne $_.older.onlyNew }); $sm = @($cd | Where-Object { -not ($_.older.onlyNew + $_.older.onlyOld) }).Count; $no = @($wo | Where-Object { $_.state -eq 'missing' }).Count
        $o.older = [ordered]@{ same = $sm; differ = $cd.Count - $sm; notCreated = $no; notRead = $wo.Count - $cd.Count - $no }
    }
    $o.otherIds = @($Rows | Where-Object { -not $taken["$($_.objectId)"] } | ForEach-Object { "$($_.objectId)" })
    $o.inUse = [bool]@($o.rows | Where-Object { [int]$_.usedByCa + [int]$_.usedByIntune }).Count
    $o.tagged = Get-EpsTgtAnybodyTagged -ConnectionString $ConnectionString
    $oh = Get-EpsTgtOldHolds -ConnectionString $ConnectionString; $op = @($oh.people | Where-Object { $_ })   # OLD-HOLDS-1
    $o.oldHolds = if ($oh -and "$($oh.status)" -eq 'open' -and $op.Count) { [ordered]@{ people = @($op | ForEach-Object { [ordered]@{ person = "$($_.person)"; group = "$($_.name)"; groupId = "$($_.group)" } }); expected = (Get-EpsTgtOldHoldsHash -People $op) } }
    if ($Package -eq 'CA') { $o.nameOrder = [ordered]@{ todo = @((Get-EpsTgtOrderPlan -ConnectionString $ConnectionString).Items).Count; back = @((Get-EpsTgtOrderPlan -ConnectionString $ConnectionString -Back).Items).Count } }   # NAME-ORDER-1
    $o.run = Get-EpsTgtGroupsRun -ConnectionString $ConnectionString -Package $Package
    # 2.1.150 review B3: EPS-assigned chosen, but filling was STORED off - the page says so and offers "Start filling" (nothing starts by itself)
    $o.fillsOff = [bool]($gt -eq 'EpsAssigned' -and -not (Get-EpsTgtFillsGroups -ConnectionString $ConnectionString))   # stored off, or nothing stored after an import
    # how many policies (Intune objects) still use a group of the other kind: a switch that is not finished
    $offG = @(for ($ix = 0; $ix -lt $mine.Count; $ix++) { $w = if ($idRow[$ix]) { $want[$idRow[$ix]] }; if ($w -and "$($mine[$ix].groupType)" -ne $w.Type) { "$($mine[$ix].objectId)" } })
    # a policy Entra Policy Suite does not manage keeps its groups: not in the number; 2.1.159: their ids (usedOtherApart), so the switch's window counts as this page does
    $usersOf = { param($ids) if (@($ids).Count) { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($ids) -Compress); k = $Package } -Query "SELECT DISTINCT l.TargetId AS OtherTargetId, CASE WHEN @k = N'Intune' OR EXISTS (SELECT 1 FROM eps.CaAdoption a WHERE a.PolicyId = TRY_CONVERT(UNIQUEIDENTIFIER, l.TargetId) AND a.Status = N'Adopted') THEN 1 ELSE 0 END AS Ours FROM eps.TgtLinkSnap l WHERE l.TargetKind = @k AND l.ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))" } }
    $offT = @(& $usersOf $offG)
    $o.links = Get-EpsTgtLinksState -ConnectionString $ConnectionString -Package $Package   # 2.1.161 SWITCH-TRUTH-1: when the count below was read from the tenant
    $o.usedOtherMode = @($offT | Where-Object { [int]$_.Ours }).Count; $o.usedOtherApart = @($offT | Where-Object { -not [int]$_.Ours } | ForEach-Object { "$($_.OtherTargetId)".ToLowerInvariant() })
    # 2.1.160: a switch that stopped half way goes the way it was going (the page offers to go on, and the way back beside it)
    if ($o.usedOtherMode -and "$gt" -eq "$mode" -and ($way = Get-EpsTgtSwitchWay -ConnectionString $ConnectionString -Package $Package -Mode "$mode")) {
        $onG = @(for ($ix = 0; $ix -lt $mine.Count; $ix++) { $w = if ($idRow[$ix]) { $want[$idRow[$ix]] }; if ($w -and "$($mine[$ix].groupType)" -eq $w.Type) { "$($mine[$ix].objectId)" } })
        $o.switchTo = $way; $o.usedThisMode = @(@(& $usersOf $onG) | Where-Object { [int]$_.Ours }).Count
    }
    $o
}

function Invoke-EpsTgtGroupCreate {
    <#
      ENGINE (POST /api/targeting/groups/create, the operator's signed request; Principle 0): creates a definition's Dynamic group
      (EPS's generated rule), its Assigned group, or both - the package naming, the description "EPS:<definition id>" (TARGETING-
      DISCOVERY Q8). The writer pattern of EPS-GroupWrite.ps1 / EPS-TgtSwitch.ps1: the plan made again (the preview's Expected
      must still hold), who may (Test-EpsTgtGroupCreateAllowed), each name looked up LIVE first (never made twice), the POST with a
      look-up-by-name on a 503 / 504 (Invoke-EpsGraph -Lookup), read back (name, type, rule), the snapshot row written at once
      (eps.TgtGroupSnap) and an Assigned group's mode (eps.TgtGroupInstance: the definition's, else AutoReport) - the membership
      engine fills it once the package is Live -, journaled. Behind no setting (2.1.148, owner 2026-12-17). Group.ReadWrite.All
      (already the engine's, the CA groups) - no new right.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$DefinitionId, [Parameter(Mandatory)][string[]]$GroupTypes, [Parameter(Mandatory)][string]$Expected,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" },
          # 2.1.99: -ApprovedBy = the second approver who approved this create (Invoke-EpsTgtProposal): it then runs instead of waiting
          [string]$ApprovedBy,
          # 2.1.110 TGT-TWINS-ALL-1 (owner 2026-12-09: "just create them + cverify" / "they are side by side and impacts none"): the
          # engine's OWN creation of a missing twin (Invoke-EpsTgtAutoTwins, only while EPS fills groups is on) - one group type
          # whose other type exists; no second-approver wait (nothing is linked to a policy)
          [switch]$EngineTwin,
          # 2.1.116 GROUP-CREATE-BATCH-1 (Invoke-EpsTgtGroupCreateBatch): -CheckOnly = only the checks (the signed request, who may,
          # the plan and -Expected, the second approver's wait) -> @{ Result = 'ready'; Ready } or the answer; the batch makes the
          # groups. -Content: the content the batch read once (else read here)
          [switch]$CheckOnly, $Content)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a group is created only in the engine, from a signed request' } }
    if ($EngineTwin -and @($GroupTypes).Count -ne 1) { return @{ Result = 'refused'; Reason = 'the engine creates one other group at a time' } }
    $c = if ($Content) { $Content } else { Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache }
    $d = $c.Definitions[$DefinitionId]; if (-not $d) { return @{ Result = 'refused'; Reason = 'no such definition (or it was removed)' } }
    $pkId = "$($d.package)"
    $who = Test-EpsTgtGroupCreateAllowed -RoleCheck (Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'group.create' -PackageIds @($pkId) -AppRole $AppRole) -AppRole $AppRole `
        -ManagersMayCreate ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.GroupCreate.Managers.CA' -Default 'false')" -eq 'true') -Exclude ("$($d.role)" -eq 'Exclude') -BreakGlass ("$(Get-EpsTgtPropValue $d.dims 'Persona')" -eq 'BreakGlassAccounts')
    if (-not $who.Allowed) { return @{ Result = 'refused'; Reason = $who.Reason } }
    $pl = Get-EpsTgtCreatePlan -ConnectionString $ConnectionString -Definition $d -Content $c -GroupTypes $GroupTypes
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    # 2.1.148: a plan that differs from the preview (a group made meanwhile) does not stop a create: every name is looked up live and never made
    # twice, and what is made now is new, empty and used by nothing
    if ("$Expected" -ne "$($pl.Expected)") { & $Log 'Info' "create ${DefinitionId}: the groups to make changed since the preview - the ones still missing are made" }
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
        $live = try { Get-EpsGroupByName -DisplayName "$($it.Name)" } catch { if ("$_" -match 'groups have this name') { return @{ Result = 'refused'; Reason = "$($it.Name): $($_.Exception.Message)" } }; return @{ Result = 'failed'; Reason = "the tenant could not be read for $($it.Name): $((("$($_.Exception.Message)") -split '->')[-1].Trim())" } }
        if ($live) { return @{ Result = 'changed'; Reason = "a group named $($it.Name) is in the tenant now - it is adopted at the next sync, nothing was created" } }
    }
    $rd = @{ D = $d; C = $c; PkId = $pkId; Pl = $pl }
    $ty = Set-EpsTgtGroupCreateTypes -ConnectionString $ConnectionString -Ready $rd -DefinitionId $DefinitionId -Actor $Actor -Reason $Reason; if ($ty) { return $ty }
    $mode = Get-EpsTgtGroupCreateMode -Definition $d
    $done = [System.Collections.Generic.List[string]]::new(); $used = [System.Collections.Generic.List[string]]::new(); $bad = [System.Collections.Generic.List[string]]::new(); $after = [ordered]@{}
    foreach ($it in @($pl.Items)) {
        $body = New-EpsTgtGroupCreateBody -Item $it -Definition $d -DefinitionId $DefinitionId
        try {
            & $Log 'Info' "create $($it.Type) group $($it.Name) for $DefinitionId (requested by $Actor)"
            $made = New-EpsTargetingGroupObject -Body $body -ConnectionString $ConnectionString   # THE PIN: the Graph write lives in EPS-GroupWrite.ps1 (with the last guard: never a second group with the name)
            # 2.1.99 (engine review 2): read back BY THE ID of the created group (or of the group the 503 / 504 look-up found) -
            # a display-name search right after the create is eventually consistent and may find nothing
            $g = Get-EpsGroupReadBackById -Id "$($made.id)"
            $was = [bool]$made.epsExisting   # GROUP-SAME-NAME-1: there already = checked the same way and used, never said to be created
            Save-EpsTgtCreatedGroup -ConnectionString $ConnectionString -Ready $rd -Item $it -Group $g -DefinitionId $DefinitionId -Mode $mode -Actor $Actor -Reason $Reason -Existing:$was
            $tx = "$($it.Name) ($($it.Type)$(if ($it.Type -eq 'Assigned') { ", $mode" }))"; $after["$($it.Type)"] = "$($g.id)"
            if ($was) { $used.Add($tx); & $Log 'Info' "$($it.Name): already there, used" } else { $done.Add($tx); Add-EpsRunItem -Kind 'groupCreated' -Name "$($it.Name)" }
        } catch {
            $e = (("$($_.Exception.Message)") -split '->')[-1].Trim()
            if ($e -match '(?i)403|Authorization_RequestDenied|privilege') { $e += ' (the engine needs Group.ReadWrite.All - run the install again to grant it)' }
            $bad.Add("$($it.Name): $e"); & $Log 'Warning' "create $($it.Name): $e"; Add-EpsRunItem -Kind 'groupFailed' -Name "$($it.Name)"
        }
    }
    Format-EpsTgtGroupCreateResult -Items @($pl.Items) -Done @($done) -Used @($used) -Bad @($bad) -After $after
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
          [string]$Mode, [string]$Actor, [string]$Reason, [switch]$Existing)   # -Existing: it was there already - journaled as an update
    $it = $Item; $g = $Group; $c = $Ready.C; $mode = $Mode
    if ("$($g.displayName)" -cne "$($it.Name)") { throw "read back: the group is named $($g.displayName)" }
    $isDyn = @($g.groupTypes) -contains 'DynamicMembership'
    if ($isDyn -ne ($it.Type -eq 'Dynamic')) { throw "read back: the group is $(if ($isDyn) { 'Dynamic' } else { 'Assigned' })" }
    if ($it.Type -eq 'Dynamic' -and (ConvertTo-EpsTgtCanonical (ConvertFrom-EpsTgtRule -Rule "$($g.membershipRule)")) -ne (ConvertTo-EpsTgtCanonical (ConvertFrom-EpsTgtRule -Rule "$($it.Rule)"))) { throw "read back: its rule is $($g.membershipRule)" }
    if ("$($g.description)" -notmatch "\bEPS:$([regex]::Escape($DefinitionId))\b") { throw 'read back: the description has no EPS: tag' }
    $row = ConvertTo-EpsTgtGroupSnapRow -Group $g -Content $c -MemberCount 0
    $jp = @{ j = (ConvertTo-Json -InputObject @($row) -Depth 5 -Compress); gid = "$($g.id)"; d = $DefinitionId; n = "$($it.Name)"; t = "$($it.Type)"; m = $(if ($it.Type -eq 'Assigned') { $mode } else { [DBNull]::Value }); a = $Actor } +
          (New-EpsJournalParameters -Actor $Actor -Entity 'TgtGroup' -Key "$($g.id)" -Action $(if ($Existing) { 'Update' } else { 'Create' }) -Before $null -After ([ordered]@{ alreadyThere = [bool]$Existing; name = "$($it.Name)"; type = "$($it.Type)"; definition = $DefinitionId; rule = "$($it.Rule)"; mode = $(if ($it.Type -eq 'Assigned') { $mode }); reason = $Reason } | ConvertTo-Json -Compress))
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
    # (-Used: the ones that were there already)
    param([object[]]$Items = @(), [string[]]$Done = @(), [string[]]$Bad = @(), $After = [ordered]@{}, [string[]]$Used = @())
    $txt = "$(if ($Done.Count) { "Created and read back: $($Done -join '; ')." } else { '' })$(if ($Used.Count) { " Already there, used: $($Used -join '; ')." })$(if ($Bad.Count) { " Not created: $($Bad -join '; ')." })$(if (@($Items | Where-Object { $_.Type -eq 'Assigned' }).Count -and $Done.Count) { ' Entra Policy Suite fills the EPS-assigned group from its own evaluation once the package is Live (Package settings).' })".Trim()
    if (-not $Done.Count -and -not $Used.Count) { return @{ Result = 'failed'; Text = $txt; Reason = ($Bad -join '; ') } }
    if ($Bad.Count) { return @{ Result = 'partial'; Text = $txt; Reason = ($Bad -join '; '); After = $After } }
    @{ Result = 'ok'; Text = $txt; After = $After }
}

# ---- 2.1.116 item 20 (TARGETING-ADJUSTMENTS v5: "dynamic-group tenant quota checked before building twins"): Entra allows at most
# 15,000 dynamic membership groups in one tenant. Before EPS makes a Dynamic group (one create, or a batch), the tenant's count is
# read and the create is refused when it would pass the limit - or when the count cannot be read (fail closed, item 8).
$script:EpsTgtDynamicGroupMax = 15000
function Get-EpsTgtDynamicQuotaVerdict {
    # PURE. -Count: the tenant's dynamic groups ($null = not read: nothing is held by it); -Needed: the Dynamic groups to make.
    # -> $null (room) or the reason nothing Dynamic is made
    param($Count, [int]$Needed, [int]$Limit = $script:EpsTgtDynamicGroupMax, [string]$ReadError)
    if ($Needed -le 0) { return $null }
    # 2.1.148: not readable = go on; Entra itself refuses a group above its limit
    if ($null -eq $Count -or "$Count" -notmatch '^\d+$') { return $null }
    if ([int]$Count + $Needed -gt $Limit) { return "the tenant has $Count dynamic groups and Entra allows $Limit - $Needed more would pass the limit, so no Entra dynamic group was made (an EPS-assigned group is not counted)" }
    $null
}
function Test-EpsTgtDynamicQuota {
    # ENGINE. -Needed Dynamic groups against the tenant's count (Graph $count, eventual consistency) -> $null or the reason
    param([int]$Needed)
    if ($Needed -le 0) { return $null }
    $n = $null; $err = ''
    try { $n = "$(Invoke-EpsGraph -Path "groups/`$count?`$filter=$([uri]::EscapeDataString("groupTypes/any(c:c eq 'DynamicMembership')"))" -Eventual)".Trim() }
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
            elseif (@($f.Hits).Count -gt 1) { $why = @{ Result = 'refused'; Reason = "$($it.Name): $(Get-EpsSameNameText -Count @($f.Hits).Count): $($script:EpsSameNameFix)" } }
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
    $made = if ($bodies.Count) { New-EpsGroupObjectBatch -Bodies $bodies.ToArray() -ConnectionString $ConnectionString } else { @() }   # THE PIN: the Graph writes live in EPS-GroupWrite.ps1
    $per = @{}
    for ($i = 0; $i -lt $owner.Count; $i++) {
        $r = $owner[$i].R; $it = $owner[$i].It; $m = $made[$i]; $key = "$($r.Rq.Key)"
        if (-not $per.ContainsKey($key)) { $per[$key] = @{ R = $r; Done = [System.Collections.Generic.List[string]]::new(); Used = [System.Collections.Generic.List[string]]::new(); Bad = [System.Collections.Generic.List[string]]::new(); After = [ordered]@{} } }
        $p = $per[$key]; $mode = Get-EpsTgtGroupCreateMode -Definition $r.Rd.D
        try {
            if ($m.Error) { throw "$($m.Error)" }
            if (-not $m.Group) { throw 'read back: the group was not read back' }
            Save-EpsTgtCreatedGroup -ConnectionString $ConnectionString -Ready $r.Rd -Item $it -Group $m.Group -DefinitionId "$($r.Rq.DefinitionId)" -Mode $mode -Actor $Actor -Reason "$($r.Rq.Reason)" -Existing:([bool]$m.Existing)
            $tx = "$($it.Name) ($($it.Type)$(if ($it.Type -eq 'Assigned') { ", $mode" }))"; $p.After["$($it.Type)"] = "$($m.Group.id)"
            if ($m.Existing) { $p.Used.Add($tx); & $Log 'Info' "$($it.Type) group $($it.Name) for $($r.Rq.DefinitionId): already there, used" }
            else { $p.Done.Add($tx); Add-EpsRunItem -Kind 'groupCreated' -Name "$($it.Name)"; & $Log 'Info' "created $($it.Type) group $($it.Name) for $($r.Rq.DefinitionId) (read back)" }
        } catch {
            $e = (("$($_.Exception.Message)") -split '->')[-1].Trim()
            if ($e -match '(?i)403|Authorization_RequestDenied|privilege') { $e += ' (the engine needs Group.ReadWrite.All - run the install again to grant it)' }
            $p.Bad.Add("$($it.Name): $e"); & $Log 'Warning' "create $($it.Name): $e"; Add-EpsRunItem -Kind 'groupFailed' -Name "$($it.Name)"
        }
    }
    foreach ($key in $per.Keys) { $p = $per[$key]; $res[$key] = Format-EpsTgtGroupCreateResult -Items @($p.R.Rd.Pl.Items) -Done @($p.Done) -Used @($p.Used) -Bad @($p.Bad) -After $p.After }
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

# 2.1.142 PUB-6 points 1-4: Save-EpsTgtCustomPackage and Remove-EpsTgtCustomPackage (the engine's writes of a custom package, its
# licence check included) moved to the Pro package (pro/engine/EPS-ProTgtPackageWrite.ps1); without it the change is not available

function Remove-EpsTgtFormerCustomPackage {
    # review 2.1.142 (PUB-6): REMOVING a custom package needs no licence - an install that was Pro and is Community now can still
    # take away a custom package it made (making, changing and previewing one stay Pro). ENGINE only, from a SuperAdmin's signed
    # request (Invoke-EpsWebTgtChange uses it when the Pro package's own remove is not loaded). The same rules as the Pro remove: a
    # custom package with no group and no definition is switched off (journaled); one with groups or definitions is refused; a
    # shipped package never.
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
    "a switch replaces a group by its other group of the other type (Dynamic or Assigned) - here $(if ($ft) { $ft } else { 'unknown' }) and $(if ($tt) { $tt } else { 'unknown' })"
}

function Invoke-EpsTgtWebSwitch {
    # a switch to the twin (CA or Intune): Dynamic -> Assigned, or back Assigned -> Dynamic (TGT-SWITCH-MENU-1, 2.1.99): the slot
    # from the last sync, the two groups a twin pair, WRITE's request (roles, preview, the operator's Expected), then WRITE's
    # engine half at once (read live, refused if changed since the preview, backup, write, read back). -Ctx: the
    # route context the engine runs the handler with.
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][ValidateSet('CA', 'Intune')][string]$TargetKind, [Parameter(Mandatory)][string]$TargetId,
          [Parameter(Mandatory)][string]$GroupObjectId, [Parameter(Mandatory)][string]$TwinObjectId, [Parameter(Mandatory)][string]$Expected, $Confirmation,
          # 2.1.138 ONE-PATCH-1: the other groups of the same Conditional Access policy, @(@{ From; To }) - all of them in ONE change
          [object[]]$Also = @())
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a switch runs only in the engine, from a signed request' } }
    $cs = $Ctx.Ctx.ConnectionString
    $ln = Get-EpsTgtWebLink -ConnectionString $cs -Kind $TargetKind -TargetId $TargetId -GroupObjectId $GroupObjectId
    if (-not $ln) { return @{ Result = 'changed'; Reason = 'the group is not linked there any more' } }
    if ($ln.Error) { return @{ Result = 'refused'; Reason = $ln.Error } }
    $tt = if ($TargetKind -eq 'Intune') { Get-EpsTgtWebIntuneType $ln.TargetType } else { $null }
    if ($TargetKind -eq 'Intune' -and -not $tt) { return @{ Result = 'refused'; Reason = 'this kind of Intune object cannot be switched by Entra Policy Suite' } }
    $nm = Get-EpsTgtWebGroupNames -ConnectionString $cs -GroupIds @($GroupObjectId, $TwinObjectId)
    if ($np = Test-EpsTgtWebTwinPair -Names $nm -GroupObjectId $GroupObjectId -TwinObjectId $TwinObjectId) { return @{ Result = 'refused'; Reason = $np } }
    $back = "$(if ($nm[$GroupObjectId.ToLowerInvariant()]) { $nm[$GroupObjectId.ToLowerInvariant()].GroupType })" -eq 'Assigned'
    $ids = [System.Collections.Generic.List[string]]::new()
    # a group that cannot be prepared: the ones stored before it are closed (nothing was asked or written)
    $cancel = { param($why) foreach ($cid in $ids) { try { Save-EpsTgtSwitchResult -ConnectionString $cs -SwitchId $cid -Status 'Refused' -Text "not run: $why" -Row ([pscustomobject]@{ Kind = 'CA'; Action = 'switch'; TargetId = $TargetId; RequestedBy = "$($Ctx.Caller.identity)" }) } catch { } } }
    foreach ($o in @($Also | Where-Object { $_ })) {
        $l2 = Get-EpsTgtWebLink -ConnectionString $cs -Kind $TargetKind -TargetId $TargetId -GroupObjectId "$($o.From)"
        $r2 = if ($TargetKind -ne 'CA') { @{ Result = 'refused'; Reason = 'only a Conditional Access policy is switched for several groups at once' } } elseif (-not $l2) { @{ Result = 'changed'; Reason = 'a group is not linked there any more' } } elseif ($l2.Error) { @{ Result = 'refused'; Reason = $l2.Error } }
              else { $n2 = Test-EpsTgtWebTwinPair -Names (Get-EpsTgtWebGroupNames -ConnectionString $cs -GroupIds @("$($o.From)", "$($o.To)")) -GroupObjectId "$($o.From)" -TwinObjectId "$($o.To)"
                     if ($n2) { @{ Result = 'refused'; Reason = $n2 } } else { New-EpsTgtSwitchRequest -Ctx $Ctx -Kind 'CA' -TargetId $TargetId -Slot $l2.Slot -FromGroupId "$($o.From)" -ToGroupId "$($o.To)" -Expected $Expected -RunsAtOnce -NoQueue } }
        if ("$($r2.Result)" -ne 'prepared') { & $cancel "$($r2.Reason)"; return (ConvertTo-EpsTgtWebResult $r2 '') }
        $ids.Add("$($r2.SwitchId)")
    }
    $r = New-EpsTgtSwitchRequest -Ctx $Ctx -Kind $TargetKind -TargetId $TargetId -TargetType $tt -Slot $ln.Slot -FromGroupId $GroupObjectId -ToGroupId $TwinObjectId -Expected $Expected -RunsAtOnce -AlsoSwitchIds @($ids)
    if ("$($r.Result)" -ne 'queued') { & $cancel "$($r.Reason)" }
    if ("$($r.Result)" -eq 'queued') { $r = Invoke-EpsTgtWebRunRequest -ConnectionString $cs -RequestId "$($r.RequestId)" -ProofOf "$($Confirmation.RequestId)" }
    ConvertTo-EpsTgtWebResult $r $(if ($back) { 'Switched back to the Entra dynamic group and read back.' } else { 'Switched to the EPS-assigned group and read back.' })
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
    # 2.1.147 ROLLBACK-TOGETHER-1: the other groups of the same switch are stored first and run with this one - one signed request, one write
    $exp = if ($Expected) { $Expected } else { "$($d.Expected)" }; $ids = [System.Collections.Generic.List[string]]::new(); $more = @(@($d.Groups | Where-Object { $_ }) | Select-Object -Skip 1)
    $cancel = { param($why) foreach ($cid in $ids) { try { Save-EpsTgtSwitchResult -ConnectionString $cs -SwitchId $cid -Status 'Refused' -Text "not run: $why" -Row ([pscustomobject]@{ Kind = 'CA'; Action = 'rollback'; TargetId = $TargetId; RequestedBy = "$($Ctx.Caller.identity)" }) } catch { } } }
    foreach ($g in $more) {
        $r2 = New-EpsTgtSwitchRequest -Ctx $Ctx -Kind $TargetKind -TargetId $TargetId -Slot ("$($g.Slot)".ToLowerInvariant()) -FromGroupId "$($g.FromGroupId)" -ToGroupId "$($g.ToGroupId)" -Expected $exp -RollbackOf "$($g.SwitchId)" -NoQueue
        if ("$($r2.Result)" -ne 'prepared') { & $cancel "$($r2.Reason)"; return (ConvertTo-EpsTgtWebResult $r2 '') }
        $ids.Add("$($r2.SwitchId)")
    }
    $r = New-EpsTgtSwitchRequest -Ctx $Ctx -Kind $TargetKind -TargetId $TargetId -TargetType "$($d.TargetType)" -Slot ("$($d.Slot)".ToLowerInvariant()) -FromGroupId "$($d.FromGroupId)" -ToGroupId "$($d.ToGroupId)" -Expected $exp -RollbackOf "$($d.RollbackOf)" -AlsoSwitchIds @($ids)
    if ("$($r.Result)" -ne 'queued') { & $cancel "$($r.Reason)" }
    if ("$($r.Result)" -eq 'queued') { $r = Invoke-EpsTgtWebRunRequest -ConnectionString $cs -RequestId "$($r.RequestId)" -ProofOf "$($Confirmation.RequestId)" }
    ConvertTo-EpsTgtWebResult $r $(if ($ids.Count) { "Rolled back and read back: the $($ids.Count + 1) groups of this switch, in one change." } else { 'Rolled back and read back.' })
}

function Invoke-EpsTgtWebIntuneAssign {
    # the linking wizard's apply: WRITE's New-EpsTgtIntuneAssignRequest per object (role check, validity, a prepared request);
    # Intune is written only under a write right granted for that change, so each object answers "prepared" until then
    # 2.1.111 INTUNE-STAGES-1: -RemoveGroupIds = groups unassigned in the same change (a stage move); -GroupObjectId may be empty then (an unassign)
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string[]]$ObjectIds, [AllowEmptyString()][string]$GroupObjectId = '', [ValidateSet('Include', 'Exclude')][string]$Slot = 'Include',
          [string]$FilterId, [string]$FilterMode, $NewFilter, [string]$Intent, [string]$Expected, $Confirmation, [string[]]$RemoveGroupIds = @())
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a link runs only in the engine, from a signed request' } }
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
    $w = @(Get-EpsTgtProposals -ConnectionString $cs | Where-Object { "$($_.id)" -eq "$ProposalId" })[0]
    # a waiting create needs no setting; the other kinds wait for it
    # 2.1.161 (owner 2026-12-20, live: "Run it now" on a sign-in methods change answered "dimension and naming proposals are not available"): a number that is a
    # prepared change is that change - it runs through its own path when it waits, else its real state is said; never the words of another kind
    if (-not $w -and "$ProposalId" -match '^\d{1,18}$') {
        $sw = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [long]$ProposalId } -Query 'SELECT SwitchId, Status, ResultText, TargetType FROM eps.TgtSwitch WHERE SwitchId = @i')[0]
        if ($sw -and "$($sw.Status)" -in 'AwaitingApproval', 'NeedsDelegation', 'Prepared') { $w = [pscustomobject]@{ id = "$ProposalId"; kind = 'switch'; status = $(if ("$($sw.Status)" -eq 'NeedsDelegation') { 'needsgrant' } else { 'waiting' }) } }
        elseif ($sw) {
            $was = switch ("$($sw.Status)") { 'Applied' { 'it is done' } 'Failed' { 'it failed' } 'Refused' { 'it was refused' } 'RolledBack' { 'it was rolled back' } 'Applying' { 'it is running now' } default { "it is $("$($sw.Status)".ToLowerInvariant())" } }
            $rt = if ($sw.ResultText -is [string]) { (("$($sw.ResultText)" -split "`n")[0]).Trim() } else { '' }
            return @{ Result = 'refused'; Reason = "change $ProposalId does not wait any more: $was$(if ($rt) { " - $rt" }). Read the page again" }
        }
    }
    if (-not $w) { return @{ Result = 'refused'; Reason = 'nothing is waiting under this number - read the page again' } }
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
    if ("$($r.Result)" -eq 'queued') { $r = Invoke-EpsTgtWebRunRequest -ConnectionString $cs -RequestId "$($r.RequestId)" -ProofOf "$($Confirmation.RequestId)" }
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
      the second approver through Set-EpsTgtSecondApprover (needs two eligible approvers). Full syncs with matching members before a
      switch = Targeting.SwitchSyncs.<package> (2.1.145: saved; a guide for the people who switch, no switch waits on it).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PackageId, [Parameter(Mandatory)][System.Collections.IDictionary]$Settings,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason)
    # 2.1.103 GUARDS-NOT-SWITCHES-1: EpsFillsGroups (the ONE switch, every package) replaces Mode / MembershipEnabled / LinkedGroups /
    # SecondApprover (SUPERSEDED: the per-package live switch, the linked-groups switch and the per-package second approver)
    foreach ($old in 'Mode', 'MembershipEnabled', 'LinkedGroups', 'SecondApprover', 'EpsFillsGroups') { if ($Settings.Contains($old)) { return @{ Result = 'refused'; Reason = "$old is retired in 2.1.103 / 2.1.148 - who fills the groups is one choice in Get Started" } } }
    $act = 'mode.set'
    $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action $act -PackageIds @($PackageId) -AppRole $AppRole
    if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    $done = [System.Collections.Generic.List[string]]::new(); $notes = [System.Collections.Generic.List[string]]::new(); $after = [ordered]@{}
    $set = { param($n, $v) Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name $n -Value "$v" -Actor $Actor -Reason $Reason; $after[$n] = "$v" }
    # review M item 3: the Targeting safety settings are changed ONLY here (and by the kill switch route) - never on the generic
    # settings route - so each value is checked against the catalog here, and the ones that hold for every package need the
    # EPS SuperAdmin role whatever the package role says
    $bad = [System.Collections.Generic.List[string]]::new()
    $valid = { param($n, $v) $e = if (Get-Command Get-EpsSettingEntry -ErrorAction SilentlyContinue) { Get-EpsSettingEntry $n }; if (-not $e) { return @{ Ok = $true; Value = $(if ($v -is [bool]) { "$v".ToLowerInvariant() } else { "$v" }) } }; ConvertTo-EpsSettingValue -Entry $e -Value $v }
    # (2.1.148: the removal limits, the first-fill review, the group types, the tuning numbers and the second switch are gone)
    # the name prefixes of the package's groups (owner 2026-12-06: new groups get the EPS- / EPS_ prefix; groups under the older
    # prefixes keep working): the accepted list and the one new groups get - only CA and Intune have them
    $pfx = @{ CA = @{ Accepted = 'Targeting.Prefixes.CA'; Target = 'Targeting.TargetPrefix.CA' }; Intune = @{ Accepted = 'Targeting.Prefixes.Intune'; Target = 'Targeting.TargetPrefix.Intune' } }
    $cur = if ($pfx[$PackageId]) { Get-EpsTgtPackageSettings -ConnectionString $ConnectionString -PackageId $PackageId }
    if (($Settings.Contains('AcceptedPrefixes') -or $Settings.Contains('TargetPrefix')) -and -not $pfx[$PackageId]) { $bad.Add("the $PackageId package has no name prefixes") }
    elseif ($Settings.Contains('AcceptedPrefixes') -or $Settings.Contains('TargetPrefix')) {
        if ($AppRole -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'the name prefixes of a package need the Entra Policy Suite SuperAdmin role' } }
        $acc = if ($Settings.Contains('AcceptedPrefixes')) { @($Settings.AcceptedPrefixes | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique) } else { @($cur.acceptedPrefixes) }
        $tgt = if ($Settings.Contains('TargetPrefix')) { "$($Settings.TargetPrefix)".Trim() } else { "$($cur.targetPrefix)" }
        # 2.1.146: the prefix new names had until now stays accepted - what it named is still read and guarded
        $tChg = $Settings.Contains('TargetPrefix') -and "$($cur.targetPrefix)" -and $tgt -cne "$($cur.targetPrefix)"
        if ($tChg) { $acc = @(@($acc) + @("$($cur.targetPrefix)") | Where-Object { $_ } | Select-Object -Unique) }
        $pe = Test-EpsTgtPrefixes -Accepted $acc -Target $tgt
        if (-not $pe.Ok) { $bad.Add("name prefixes not changed: $($pe.Reason)") }
        else {
            if ($Settings.Contains('AcceptedPrefixes') -or $tChg) { & $set $pfx[$PackageId].Accepted ($acc -join ',') }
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
                $done.Add('the name tokens'); $notes.Add('new names use them; a name with the old token still reads; a group''s name changes only through the rename preview, an Entra dynamic group''s rule only through its preview')
            }
        }
    }
    $refused = $null
    # 2.1.145 SETTING-INFO-1: full syncs with matching members before a switch - saved per package, checked against the catalog
    # (a custom package by the Conditional Access package's entry, the same text)
    # 2.1.99 TGT-GROUP-CREATE-1: whether the package's Managers may create its groups in the tenant (off = a SuperAdmin only). 2.1.148: one
    # question for Conditional Access and Intune; what each one has stored stays until a SuperAdmin answers it (an update never gives a right)
    if ($Settings.Contains('ManagersCreateGroups')) {
        if ($AppRole -ne 'SuperAdmin') { $bad.Add('who may create groups is set by a SuperAdmin') }
        else { foreach ($p0 in @(@('CA', 'Intune') + @($PackageId) | Select-Object -Unique)) { & $set "Targeting.GroupCreate.Managers.$p0" $(if ($Settings.ManagersCreateGroups) { 'true' } else { 'false' }) }; $done.Add("Managers $(if ($Settings.ManagersCreateGroups) { 'may' } else { 'may not' }) create groups") }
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
                    $gs = @(Get-EpsGroupsNamed -Name $who)
                    if ($gs.Count -gt 1) { 'MANY' } elseif ($gs.Count -eq 1) { "$($gs[0].id)" } else { '' }
                }
                else { "$((Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString($who))?`$select=id").id)" }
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
    if ("$SwitchId" -notmatch '^\d{1,18}$') { return @{ Result = 'refused'; Reason = 'no such prepared change' } }
    $row = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [long]$SwitchId } -Query "SELECT SwitchId, TargetKind, TargetType, Status, RequestedBy FROM eps.TgtSwitch WHERE SwitchId = @i")[0]
    # 2.1.156 AUTHREG-TAP-1: a prepared Temporary Access Pass change needs ONE grant (UserAuthMethod-TAP.ReadWrite.All) for this one
    # change. It is only RECORDED here - never run: the passes are made from the page of the person who asked (the browser's one-time key)
    if ($row -and "$($row.TargetType)" -in 'authRegTap', 'authRegTapBreakGlass') {
        $tr = 'UserAuthMethod-TAP.ReadWrite.All'
        if ("$($row.Status)" -ne 'NeedsDelegation') { return @{ Result = 'refused'; Reason = "this change is $($row.Status) - it does not wait for a write grant" } }
        if ($Right -and $Right -ne $tr) { return @{ Result = 'refused'; Reason = "this change needs $tr, not $Right" } }
        $mn = [math]::Max(5, [math]::Min(240, $Minutes))
        $g = Add-EpsTgtWriteGrant -ConnectionString $cs -OperationId $SwitchId -Right $tr -Actor $who -ActorObjectId $oid -Minutes $mn -Reason "$($Ctx.Body.reason)"
        if ("$($g.Result)" -ne 'ok') { return @{ Result = 'refused'; Reason = "$($g.Reason)" } }
        [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ i = [long]$SwitchId; t = "write grant recorded by $who ($tr, $mn minutes) - $($row.RequestedBy) makes the passes on the page now" } -Query 'UPDATE eps.TgtSwitch SET ResultText = @t WHERE SwitchId = @i')
        return @{ Result = 'ok'; Text = "The write grant for change $SwitchId is recorded ($tr, $mn minutes). $($row.RequestedBy) makes the passes on the page now - they are encrypted for that browser only."; After = @{ grantId = "$($g.GrantId)"; switchId = $SwitchId } }
    }
    # 2.1.152 AUTHREG-1: a prepared authentication registration change needs ONE grant (Policy.ReadWrite.AuthenticationMethod) for this
    # one change; the requester runs it once it is granted (a SuperAdmin who is the requester: at once, here)
    if ($row -and "$($row.TargetType)" -eq 'authRegistration') {
        $ar = 'Policy.ReadWrite.AuthenticationMethod'
        if ("$($row.Status)" -ne 'NeedsDelegation') { return @{ Result = 'refused'; Reason = "this change is $($row.Status) - it does not wait for a write grant" } }
        if ($Right -and $Right -ne $ar) { return @{ Result = 'refused'; Reason = "this change needs $ar, not $Right" } }
        $mn = [math]::Max(5, [math]::Min(240, $Minutes))
        $g = Add-EpsTgtWriteGrant -ConnectionString $cs -OperationId $SwitchId -Right $ar -Actor $who -ActorObjectId $oid -Minutes $mn -Reason "$($Ctx.Body.reason)"
        if ("$($g.Result)" -ne 'ok') { return @{ Result = 'refused'; Reason = "$($g.Reason)" } }
        $txt = "The write grant for change $SwitchId is recorded ($ar, $mn minutes)."
        if ("$($row.RequestedBy)" -ieq $who) {
            $r = Approve-EpsTgtSwitchRequest -Ctx $Ctx -SwitchId $SwitchId
            if ("$($r.Result)" -eq 'queued') { $r = Invoke-EpsTgtWebRunRequest -ConnectionString $cs -RequestId "$($r.RequestId)" -ProofOf "$($Confirmation.RequestId)" }
            $x = ConvertTo-EpsTgtWebResult $r 'Applied - the report is on Conditional Access > Authentication methods.'
            $x.Text = $(if ("$($x.State)") { "$($x.Text) $txt" } else { "$txt $($x.Text)" }); $x.After = @{ grantId = "$($g.GrantId)"; switchId = $SwitchId }
            # 2.1.161: what was not made is said in its own plain words (Get-EpsArStrengthNotMadeText) - no grant details before it
            if ((Get-EpsTgtWebValue $r @('Plain')) -eq $true) { $x.Text = "$(Get-EpsTgtWebValue $r @('Reason'))"; $x.Reason = $x.Text }
            # 2.1.161 STRENGTH-IN-PLACE-1 (Invardia's option A, condition 2): what the run made and READ BACK from Graph beta (its id), as data for the dialog that
            # asked - "created" only with the read-back; accepted and not shown yet is said as that
            $rp = @(@(Get-EpsTgtWebValue (Get-EpsTgtWebValue $r @('After')) @('report')) | Where-Object { $_ })
            if ($rp.Count) { $x.End = @{ switchId = $SwitchId; made = @($rp | ForEach-Object { [ordered]@{ name = "$(Get-EpsTgtWebValue $_ @('name'))"; id = "$(Get-EpsTgtWebValue $_ @('id'))"; result = "$(Get-EpsTgtWebValue $_ @('result'))"; reason = "$(Get-EpsTgtWebValue $_ @('reason'))" } }) } }
            return $x
        }
        return @{ Result = 'ok'; Text = "$txt $($row.RequestedBy) runs it now on Administration > People & roles > Package access."; After = @{ grantId = "$($g.GrantId)"; switchId = $SwitchId } }
    }
    if (-not $row -or "$($row.TargetKind)" -ne 'Intune') { return @{ Result = 'refused'; Reason = 'no such prepared Intune change' } }
    if ("$($row.Status)" -ne 'NeedsDelegation') { return @{ Result = 'refused'; Reason = "this change is $($row.Status) - it does not wait for a write grant" } }
    # 2.1.152 INTUNE-BASELINE-1: a prepared [INV] baseline deploy needs one grant per Intune write right it uses (at most three), each for
    # this one change; -Right names one, else the first that is missing. The requester runs it once every right is granted
    if ("$($row.TargetType)" -eq 'intuneBaseline') {
        $br = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [long]$SwitchId } -Query "SELECT SwitchId, RequestJson FROM eps.TgtSwitch WHERE SwitchId = @i AND Kind = N'IntuneBaseline'")[0]
        if (-not $br) { return @{ Result = 'refused'; Reason = 'no such prepared baseline change' } }
        $gr0 = Get-EpsIbGrantRights -ConnectionString $cs -Row $br
        $rt = if ($Right) { $Right } else { @($gr0.Missing)[0] }
        if (-not $rt -or $gr0.Need -notcontains $rt) { return @{ Result = 'refused'; Reason = "this change needs $(@($gr0.Need) -join ', ')$(if ($Right) { ", not $Right" })" } }
        $mn = [math]::Max(5, [math]::Min(240, $Minutes))
        $g = Add-EpsTgtWriteGrant -ConnectionString $cs -OperationId $SwitchId -Right $rt -Actor $who -ActorObjectId $oid -Minutes $mn -Reason "$($Ctx.Body.reason)"
        if ("$($g.Result)" -ne 'ok') { return @{ Result = 'refused'; Reason = "$($g.Reason)" } }
        $left = @((Get-EpsIbGrantRights -ConnectionString $cs -Row $br).Missing)
        $txt = "The write grant for change $SwitchId is recorded ($rt, $mn minutes)."
        if ($left.Count) { return @{ Result = 'ok'; Text = "$txt It still needs: $($left -join ', ')."; After = @{ grantId = "$($g.GrantId)"; switchId = $SwitchId; missing = $left } } }
        if ("$($row.RequestedBy)" -ieq $who) {
            $r = Approve-EpsTgtSwitchRequest -Ctx $Ctx -SwitchId $SwitchId
            if ("$($r.Result)" -eq 'queued') { $r = Invoke-EpsTgtWebRunRequest -ConnectionString $cs -RequestId "$($r.RequestId)" -ProofOf "$($Confirmation.RequestId)" }
            $x = ConvertTo-EpsTgtWebResult $r 'The baseline deploy ran - its report is on Intune > Baseline.'
            $x.Text = $(if ("$($x.State)") { "$($x.Text) $txt" } else { "$txt $($x.Text)" }); $x.After = @{ grantId = "$($g.GrantId)"; switchId = $SwitchId }; return $x
        }
        return @{ Result = 'ok'; Text = "$txt $($row.RequestedBy) runs it now on Administration > People & roles > Package access."; After = @{ grantId = "$($g.GrantId)"; switchId = $SwitchId } }
    }
    $col = $script:EpsTgtIntuneCollections["$($row.TargetType)"]
    if (-not $col) { return @{ Result = 'refused'; Reason = "$($row.TargetType) is not an Intune object type EPS can assign" } }
    if ($Right -and $Right -ne $col.Right) { return @{ Result = 'refused'; Reason = "this change needs $($col.Right), not $Right" } }
    $g = Add-EpsTgtWriteGrant -ConnectionString $cs -OperationId $SwitchId -Right $col.Right -Actor $who -ActorObjectId $oid -Minutes ([math]::Max(5, [math]::Min(240, $Minutes))) -Reason "$($Ctx.Body.reason)"
    if ("$($g.Result)" -ne 'ok') { return @{ Result = 'refused'; Reason = "$($g.Reason)" } }
    $txt = "The write grant for change $SwitchId is recorded ($($col.Right), $([math]::Max(5, [math]::Min(240, $Minutes))) minutes)."
    if ("$($row.RequestedBy)" -ieq $who) {
        $r = Approve-EpsTgtSwitchRequest -Ctx $Ctx -SwitchId $SwitchId
        if ("$($r.Result)" -eq 'queued') { $r = Invoke-EpsTgtWebRunRequest -ConnectionString $cs -RequestId "$($r.RequestId)" -ProofOf "$($Confirmation.RequestId)" }
        $x = ConvertTo-EpsTgtWebResult $r 'Linked and read back.'
        $x.Text = $(if ("$($x.State)") { "$($x.Text) $txt" } else { "$txt $($x.Text)" }); $x.After = @{ grantId = "$($g.GrantId)"; switchId = $SwitchId }; return $x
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
        $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = "$GroupObjectId" } -Query @"
SELECT (SELECT COUNT(*) FROM eps.TgtLinkSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g) AND Role = N'Exclude') AS Excl,
       (SELECT COUNT(*) FROM eps.TgtLinkSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g) AND Role = N'Include') AS Incl,
       (SELECT COUNT(*) FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g) AND $(Get-EpsBreakGlassGroupSql -ConnectionString $ConnectionString)) AS Bg
"@)[0]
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
    # ENGINE. The read back of a delete Microsoft accepted: the group is not found by its id any more ($true); still shown after the read-back waits = $false:
    # not shown yet, never a failure (SHOWN-LATER-1)
    param([Parameter(Mandatory)][string]$Id)
    -not @(Get-EpsTgtGroupsStillShown -Groups @(@{ Id = $Id; Name = $Id })).Count
}
function Get-EpsTgtGroupsStillShown {
    # ENGINE (reads only). Many deletes Microsoft took, read back TOGETHER: the names of those it still shows after the one wait. -Groups @{ Id; Name }
    param([object[]]$Groups = @())
    $sg = @{ Open = @($Groups | Where-Object { $_ -and $_.Id }) }; if (-not $sg.Open.Count) { return }
    [void](Wait-EpsWriteShows -Read {
        $sg.Open = @(foreach ($y in $sg.Open) { try { [void](Get-EpsGroupReadBackById -Id "$($y.Id)" -Waits @()); $y } catch { if ("$_" -notmatch '(?i)404|ResourceNotFound|does not exist|not found') { $y } } })
        , @($sg.Open) } -Shown { param($z) -not @($z).Count })
    $sg.Open | ForEach-Object { "$($_.Name)" }
}
function Get-EpsTgtLagText {
    # PURE. What is said of changes Microsoft accepted and does not show yet ('' = none)
    param([string[]]$Names = @())
    $n = @($Names | Where-Object { $_ }); if (-not $n.Count) { return '' }
    " Microsoft accepted the change but has not shown it yet: $(@($n | Select-Object -First 10) -join ', ')$(if ($n.Count -gt 10) { " and $($n.Count - 10) more" }). $script:EpsNextCheckText"
}
function Get-EpsTgtSeenText {
    # PURE. "<Word>: a; b.<Note><the ones not shown yet>" - only what Microsoft shows is called done (SHOWN-LATER-1). -Done: "name", "name (..)", "name: .." or "old -> name"
    param([string]$Word, [string[]]$Done = @(), [string[]]$Lag = @(), [string]$Note = '')
    $seen = @($Done | Where-Object { $d = "$_"; $d -and -not @($Lag | Where-Object { $_ -and ($d -ceq $_ -or $d.StartsWith("$_ (") -or $d.StartsWith("$_`: ") -or $d.EndsWith(" -> $_")) }).Count })
    "$(if ($seen.Count) { "$Word`: $($seen -join '; ').$Note" })$(Get-EpsTgtLagText $Lag)".Trim()
}

function Get-EpsTgtCaPoliciesUsingGroup {
    # ENGINE (Graph READ). The Conditional Access policies that name -Id in an include / exclude group list NOW (the live check of a delete)
    param([Parameter(Mandatory)][string]$Id)
    @(Invoke-EpsGraph -Path 'identity/conditionalAccess/policies?$select=id,displayName,conditions' -All | Where-Object {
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
    try { Test-EpsTgtNoIntunePlan -Skus @(Invoke-EpsGraph -Path 'subscribedSkus?$select=skuPartNumber,servicePlans' -All) } catch { $false }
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
            # 2.1.151 review A1: an optional kind the tenant does not have (400 / 403 / 404, as the targeting sync: EPS-TgtSync) cannot assign the
            # group - it is skipped; a kind that is not optional stays fail closed (the delete stops)
            if ($p0.Optional -and $st -in 400, 403, 404) { continue }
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
    try { $mo = @(Invoke-EpsGraph -Path "groups/$Id/memberOf?`$select=id,displayName" -All | Where-Object { $_ }) } catch { return (& $why 'group memberships' $_) }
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
    try { $lic = @((Invoke-EpsGraph -Path "groups/$Id`?`$select=id,assignedLicenses").assignedLicenses | Where-Object { $_ }) } catch { return (& $why 'licences' $_) }
    if ($lic.Count) { return "it assigns $($lic.Count) licence(s) to its members" }
    try { $ara = @(Invoke-EpsGraph -Path "groups/$Id/appRoleAssignments?`$select=id,resourceDisplayName" -All | Where-Object { $_ }) } catch { return (& $why 'app role assignments' $_) }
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
    $done = [System.Collections.Generic.List[string]]::new(); $sentD = [System.Collections.Generic.List[object]]::new()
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
                        $mem = @(Invoke-EpsGraph -Path "groups/$($it.Id)/members?`$select=id" -All | ForEach-Object { "$($_.id)" })
                        $bk = [ordered]@{ id = "$($g.id)"; displayName = "$($g.displayName)"; description = "$($g.description)"; mailNickname = "$($g.mailNickname)"; groupTypes = @($g.groupTypes)
                            membershipRule = "$($g.membershipRule)"; membershipRuleProcessingState = "$($g.membershipRuleProcessingState)"; members = $mem }
                        # the BACKUP first (no backup, no delete): the group as it is, journaled
                        $p0 = New-EpsJournalParameters -Actor $Actor -Entity 'TgtGroup' -Key $it.Id -Action 'Backup' -Before ($bk | ConvertTo-Json -Compress -Depth 5) -After ([ordered]@{ before = 'delete'; reason = $Reason } | ConvertTo-Json -Compress)
                        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p0 -Query (Get-EpsJournalSql))
                        & $Log 'Info' "delete group $($it.Name) ($($it.Id)), requested by $Actor"
                        Set-EpsTargetingGroupObject -Id $it.Id -Delete   # THE PIN: the Graph write lives in EPS-GroupWrite.ps1
                        $sentD.Add(@{ Id = $it.Id; Name = "$($it.Name)" }); Write-EpsRequestProgress -Step 'Deleting' -Done $sentD.Count -Total @($pl.Items).Count
                        & {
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
            $lagD = @(if ($done.Count) { Get-EpsTgtGroupsStillShown -Groups @($sentD) })
            $txt = "$(if ($done.Count) { "$(Get-EpsTgtSeenText 'Deleted' $done $lagD) " })Stopped at $($it.Name): $stop.$(if ($left.Count) { " Not deleted: $($left -join ', ')." })"
            return @{ Result = $(if ($done.Count) { 'partial' } else { 'failed' }); NotShown = [bool]$lagD.Count; Text = $txt; Reason = "$($it.Name): $stop" }
        }
    }
    $lagD = @(Get-EpsTgtGroupsStillShown -Groups @($sentD))
    @{ Result = 'ok'; NotShown = [bool]$lagD.Count; Text = (Get-EpsTgtSeenText 'Deleted' $done $lagD " Each group's definition and members are kept in the change journal."); After = @{ deleted = @($done) } }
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
        else { $no = 'a group filled by hand: nobody but a person fills it - nothing to pause' }
        @{ Id = $id; Name = $(if ($r) { $r.Name } else { $id }); How = $(if ($no) { 'refused' } else { $how }); Ok = -not $no; Reason = "$no"; Before = $before; After = $(if ($no) { $before } else { $State }); Used = $(if ($r) { Get-EpsTgtLinkText $r.Links } else { '' }) }
    })
    # 2.1.148: one group that cannot be changed does not stop the others - it is named (Left) and left as it is
    $left = @($items | Where-Object { -not $_.Ok } | ForEach-Object { "$($_.Name): $($_.Reason)" }); $do = @($items | Where-Object { $_.How -in 'rule', 'fill' }).Count
    if (-not $do) { foreach ($x in $left) { $why.Add($x) } }
    if (-not $do -and -not $why.Count) { $why.Add("every group is $(if ($State -eq 'Paused') { 'paused' } else { 'running' }) already - nothing to change") }
    @{ Ok = -not $why.Count; Reasons = @($why); Left = $left; Items = $items; Expected = (Get-EpsTgtOpsHash -Lines @($items | ForEach-Object { "pause|$($_.Id)|$($_.How)|$($_.Before)|$State" })) }
}

function Invoke-EpsTgtGroupPause {
    <# ENGINE (POST /api/targeting/groups/pause, an Admin's signed request; the move's step 4 with -RequireUnused). The plan again
       (-Expected), then ONE group at a time: the package role ('group.pause' = Manager), a Dynamic group's rule processing PATCHed
       (Set-EpsTargetingGroupObject) and read back by id, or EPS's filling of an Assigned group switched (Targeting.Fill.Paused.<group>,
       journaled; the membership engine's Get-EpsTgtKillReason holds a paused group's writes). A resume of the filling asks part A's
       guard set first (Get-EpsTgtFillGuardHook). Journaled. A group that fails is named and the others go on (2.1.148). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string[]]$GroupObjectIds, [Parameter(Mandatory)][ValidateSet('Paused', 'On')][string]$State, [Parameter(Mandatory)][string]$Expected, [bool]$RequireUnused,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a group is paused or resumed only in the engine, from a signed request' } }
    $pl = Get-EpsTgtGroupPausePlan -ConnectionString $ConnectionString -GroupObjectIds $GroupObjectIds -State $State -AppRole $AppRole -RequireUnused $RequireUnused
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    # 2.1.148: changed since the preview is no reason to stop - each group is set to the state the person asked for, and that can be undone
    $fill = @($pl.Items | Where-Object { $_.How -eq 'fill' } | ForEach-Object { $_.Id })
    if ($State -eq 'On' -and $fill.Count) { $h = Get-EpsTgtFillGuardHook -ConnectionString $ConnectionString -GroupObjectIds $fill -Action 'fill.resume'; if ($h) { return @{ Result = 'refused'; Reason = "the guard set holds it: $h" } } }
    $done = [System.Collections.Generic.List[string]]::new(); $bad = [System.Collections.Generic.List[string]]::new(); $sent = [System.Collections.Generic.List[object]]::new()
    foreach ($it in @($pl.Items | Where-Object { $_.How -in 'rule', 'fill' })) {
        $stop = $null
        try {
            $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'group.pause' -GroupObjectId $it.Id -AppRole $AppRole
            if (-not $chk.Allowed) { $stop = $chk.Reason }
            elseif ($it.How -eq 'rule') {
                & $Log 'Info' "group $($it.Name): rule processing $($it.Before) -> $State (requested by $Actor)"
                Set-EpsTargetingGroupObject -Id $it.Id -Patch ([ordered]@{ membershipRuleProcessingState = $State })   # THE PIN
                # SHOWN-LATER-1: accepted = stored and journaled at once; all of them are read back together below
                $p = @{ g = $it.Id; s = $State } + (New-EpsJournalParameters -Actor $Actor -Entity 'TgtGroup' -Key $it.Id -Action 'Update' -Before (@{ membershipRuleProcessingState = $it.Before } | ConvertTo-Json -Compress) -After ([ordered]@{ membershipRuleProcessingState = $State; reason = $Reason } | ConvertTo-Json -Compress))
                [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query "SET XACT_ABORT ON; BEGIN TRAN; UPDATE eps.TgtGroupSnap SET ProcessingState = @s WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g); $(Get-EpsJournalSql) COMMIT;")
                $sent.Add(@{ Id = $it.Id; Name = "$($it.Name)"; Want = @{ membershipRuleProcessingState = $State } }); $done.Add("$($it.Name): rule $(if ($State -eq 'Paused') { 'paused' } else { 'resumed' })")
            } else {
                Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name "Targeting.Fill.Paused.$($it.Id)" -Value $(if ($State -eq 'Paused') { 'true' } else { 'false' }) -Actor $Actor -Reason $Reason
                $done.Add("$($it.Name): Entra Policy Suite $(if ($State -eq 'Paused') { 'stopped' } else { 'starts' }) filling it")
            }
        } catch { $e = (("$($_.Exception.Message)") -split '->')[-1].Trim(); if ($e -match '(?i)403|Authorization_RequestDenied|privilege') { $e += ' (the engine needs Group.ReadWrite.All - run the install again to grant it)' }; $stop = $e }
        if ($stop) { & $Log 'Warning' "pause $($it.Name): $stop"; $bad.Add("$($it.Name): $stop") }
    }
    $seenP = Wait-EpsGroupsShow -Items @($sent); $lagP = @($sent | Where-Object { -not $seenP["$($_.Id)"] } | ForEach-Object { $_.Name }); $doneP = Get-EpsTgtSeenText 'Done' $done $lagP
    $leftT = "$(if (@($pl.Left).Count) { " Left as they are: $(@($pl.Left) -join '; ')." })"
    if ($bad.Count) { return @{ Result = $(if ($done.Count) { 'partial' } else { 'failed' }); NotShown = [bool]$lagP.Count; Text = "$(if ($doneP) { "$doneP " })Not changed: $($bad -join '; ').$leftT"; Reason = ($bad -join '; ') } }
    @{ Result = 'ok'; NotShown = [bool]$lagP.Count; Text = "$doneP$leftT$(if ($State -eq 'On' -and @($pl.Items | Where-Object { $_.How -eq 'rule' }).Count) { ' Entra evaluates a resumed rule again: its members can change over the next hours.' })"; After = @{ state = $State; groups = @($done) } }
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
    $done = [System.Collections.Generic.List[string]]::new(); $sent = [System.Collections.Generic.List[object]]::new()
    $lagR = @{ N = @() }; $lagOf = { $sn = Wait-EpsGroupsShow -Items @($sent); $lagR.N = @($sent | Where-Object { -not $sn["$($_.Id)"] } | ForEach-Object { $_.Name }); Get-EpsTgtSeenText 'Renamed' $done $lagR.N }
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
                    # SHOWN-LATER-1: accepted = stored and journaled at once; all of them are read back together at the end
                    & {
                        $p = @{ g = $it.Id; n = "$($it.NewName)"; px = "$($it.NewPrefix)" } + (New-EpsJournalParameters -Actor $Actor -Entity 'TgtGroup' -Key $it.Id -Action 'Update' -Before (@{ displayName = $it.Name } | ConvertTo-Json -Compress) -After ([ordered]@{ displayName = $it.NewName; reason = $Reason } | ConvertTo-Json -Compress))
                        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.TgtGroupSnap SET DisplayName = LEFT(@n, 256), Prefix = NULLIF(LEFT(@px, 40), N'') WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g);
UPDATE eps.TgtGroupInstance SET CurrentName = @n WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g);
$(Get-EpsJournalSql)
COMMIT;
"@)
                        $done.Add("$($it.Name) -> $($it.NewName)"); $sent.Add(@{ Id = $it.Id; Name = "$($it.NewName)"; Want = @{ displayName = "$($it.NewName)" } })
                    }
                }
            }
        } catch { $e = (("$($_.Exception.Message)") -split '->')[-1].Trim(); if ($e -match '(?i)403|Authorization_RequestDenied|privilege') { $e += ' (the engine needs Group.ReadWrite.All - run the install again to grant it)' }; $stop = $e }
        if ($stop) { & $Log 'Warning' "rename $($it.Name): $stop - stopped"; return @{ Result = $(if ($done.Count) { 'partial' } else { 'failed' }); Text = "$(if ($done.Count) { "$(& $lagOf) " })Stopped at $($it.Name): $stop."; NotShown = [bool]$lagR.N.Count; Reason = "$($it.Name): $stop" } }
    }
    @{ Result = 'ok'; Text = "$(& $lagOf) $($pl.Note)"; NotShown = [bool]$lagR.N.Count; After = @{ renamed = @($done) } }
}

# ---- NAME-ORDER-1 (owner 2026-12-17: who it is for first, then the policy number) ----------------------------------------------
function Get-EpsTgtOrderPlan {
    <# SQL READ. The pilot and exclusion groups Entra Policy Suite made with the policy number first, each old -> new name; -Back: the ones it renamed, back
       to the name they had. Told by the group's stored id and its definition, never by a name that only looks like it. Left = the ones that keep their
       name, with the reason. A group with an older name (Entra-CA-...) and a group somebody else made are not touched. The break-glass groups have no
       policy number: never in it. -GroupObjectIds: only these (a batch) - a group that has the new name already counts as done, so the same request
       runs twice without harm. -> @{ Items = @(@{ Id; Name; NewName; DefinitionId; GroupType; Done }); Left; Batches = @(@{ ids; expected }); Expected } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$GroupObjectIds = @(), [switch]$Back)
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString; $pk = $c.Packages['CA']
    $o = @{ Items = @(); Left = @(); Batches = @(); Expected = ''; Back = [bool]$Back }
    if (-not $pk -or -not "$($pk.Raw.policyRefAfter)") { return $o }
    $only = @($GroupObjectIds | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() })
    $snap = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT CONVERT(NVARCHAR(40), ObjectId) AS OrderId, DisplayName, DefinitionId, GroupType, Unmanaged FROM eps.TgtGroupSnap WHERE PackageId = N'CA' AND DefinitionId IS NOT NULL")
    $on = Get-EpsTgtOrderNames -Content $c; $taken = @{}; foreach ($x in $snap) { $taken["$($x.DisplayName)".ToLowerInvariant()] = 1 }
    $rows = @(foreach ($x in $snap) {
        $d = $c.Definitions["$($x.DefinitionId)"]; if (-not $d -or -not "$($d.policyRef)" -or "$($d.id)" -like 'BreakGlassAccounts*' -or $x.Unmanaged -eq $true) { continue }
        $id = "$($x.OrderId)".ToLowerInvariant(); if ($only.Count -and $only -notcontains $id) { continue }
        $e = $on["$($d.id)|$($x.GroupType)"]; if (-not $e) { continue }; $n1 = $e.Old; $n2 = $e.New
        $from = if ($Back) { $n2 } else { $n1 }; $to = if ($Back) { $n1 } else { $n2 }; $now = "$($x.DisplayName)"
        if ($now -cne $from -and -not ($only.Count -and $now -ceq $to)) { continue }
        @{ Id = $id; Name = $from; NewName = $to; DefinitionId = "$($d.id)"; GroupType = "$($x.GroupType)"; Done = ($now -ceq $to) }
    })
    if (-not $rows.Count) { return $o }
    # what Entra Policy Suite made (its journal, by id) - and for the way back what it renamed
    $j = ConvertTo-Json -InputObject @($rows | ForEach-Object { $_.Id }) -Compress; $ok = @{}
    $q = if ($Back) { "SELECT DISTINCT LOWER(c.EntityKey) AS OrderId FROM eps.ConfigChange c WHERE c.Entity = N'TgtGroup' AND c.Action = 'Update' AND c.EntityKey IN (SELECT value FROM OPENJSON(@j)) AND ISJSON(c.AfterJson) = 1 AND JSON_VALUE(c.AfterJson, '$.nameOrder') = N'who first'" }
         else { "SELECT DISTINCT j.value AS OrderId FROM OPENJSON(@j) j JOIN eps.ConfigChange c ON c.Action = 'Create' AND ((c.Entity = 'TgtGroup' AND c.EntityKey = j.value) OR (c.Entity = 'Group' AND CASE WHEN ISJSON(c.AfterJson) = 1 THEN JSON_VALUE(c.AfterJson, '$.after.id') END = j.value))" }
    foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $j } -Query $q)) { $ok["$($x.OrderId)".ToLowerInvariant()] = 1 }
    $items = [System.Collections.Generic.List[object]]::new(); $left = [System.Collections.Generic.List[object]]::new()
    foreach ($x in @($rows | Sort-Object { $_.Name })) {
        if (-not $ok[$x.Id]) { if (-not $Back) { $left.Add(@{ Name = $x.Name; Reason = 'Entra Policy Suite did not make it' }) }; continue }
        if (-not $x.Done -and $taken[$x.NewName.ToLowerInvariant()]) { $left.Add(@{ Name = $x.Name; Reason = 'a group with the new name is there already' }); continue }
        $items.Add($x)
    }
    $hash = { param($l) Get-EpsTgtOpsHash -Lines @($l | ForEach-Object { "order|$($_.Id)|$($_.NewName)" }) }
    $o.Items = @($items); $o.Left = @($left); $o.Expected = & $hash $items
    $o.Batches = @(for ($i = 0; $i -lt $items.Count; $i += 25) { $part = @($items[$i..([math]::Min($items.Count, $i + 25) - 1)]); @{ ids = @($part | ForEach-Object { $_.Id }); expected = (& $hash $part) } })
    $o
}

function Invoke-EpsTgtOrderRename {
    <# ENGINE (POST /api/targeting/names/order, a SuperAdmin's signed request, one batch of the list the person saw). Per group: read live by its id (it has
       the name of the list), the new name is free, the name written; once Microsoft accepted it the stored names follow at once, in one step with the
       journal (Save-EpsTgtOrderName). Then all of them are read back together (SHOWN-LATER-1: an old name = not shown yet, never a failure). Members,
       rule and id stay; a policy names a group by its id. Stops only for a real error (refused, no right, the name taken, somebody else's name); the
       same request again goes on with the rest. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$GroupObjectIds = @(), [Parameter(Mandatory)][string]$Expected, [switch]$Back,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'groups are renamed only in the engine, from a signed request' } }
    if ($AppRole -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'renaming groups needs the Entra Policy Suite SuperAdmin role' } }
    if (-not $GroupObjectIds.Count) { return @{ Result = 'refused'; Reason = 'no group was named' } }
    $pl = Get-EpsTgtOrderPlan -ConnectionString $ConnectionString -GroupObjectIds $GroupObjectIds -Back:$Back
    if ("$Expected" -ne "$($pl.Expected)") { return @{ Result = 'changed'; Reason = 'the groups are not the ones in the list any more' } }
    $n = 0; $had = @($pl.Items | Where-Object { $_.Done }).Count; $todo = @($pl.Items | Where-Object { -not $_.Done }); $sent = [System.Collections.Generic.List[object]]::new(); $stop = $null
    foreach ($it in $todo) {
        try {
            Write-EpsRequestProgress -Step 'Renaming' -Done $n -Total $todo.Count
            $g = Get-EpsGroupReadBackById -Id $it.Id -Waits @(); $now = "$($g.displayName)"
            if ($now -cne $it.Name -and $now -cne $it.NewName) { $stop = "$($it.Name) has another name in Microsoft Entra now ($now)" }
            elseif ($now -cne $it.NewName) {
                $tk = Get-EpsGroupByName -DisplayName $it.NewName
                if ($tk -and "$($tk.id)" -ine $it.Id) { $stop = "another group is named $($it.NewName) already" }
                else {
                    & $Log 'Info' "rename group $($it.Name) -> $($it.NewName) (requested by $Actor)"
                    Set-EpsTargetingGroupObject -Id $it.Id -Patch ([ordered]@{ displayName = $it.NewName })
                }
            }
            if (-not $stop) { Save-EpsTgtOrderName -ConnectionString $ConnectionString -Id $it.Id -From $it.Name -To $it.NewName -Back:$Back -Actor $Actor -Reason $Reason; $sent.Add(@{ Id = $it.Id; Want = @{ displayName = $it.NewName } }); $n++ }
        } catch { $e = (("$($_.Exception.Message)") -split '->')[-1].Trim(); $stop = "$($it.Name): $e$(if ($e -match '(?i)403|Authorization_RequestDenied|privilege') { ' (the engine needs Group.ReadWrite.All - run the install again to grant it)' })" }
        if ($stop) { & $Log 'Warning' "rename: $stop - stopped"; break }
    }
    if ($n) { Write-EpsRequestProgress -Step 'Renaming' -Done $todo.Count -Total $todo.Count }
    $seenN = Wait-EpsGroupsShow -Items @($sent); $lagN = @($sent | Where-Object { -not $seenN["$($_.Id)"] }).Count
    $lagT = if ($lagN) { & $Log 'Info' "rename: $lagN of $n new names are not shown by Microsoft yet"; " Microsoft accepted the new names but has not shown every new name yet. $script:EpsNextCheckText" } else { '' }
    $af = @{ renamed = $n; notShown = $lagN; nameOrder = $(if ($Back) { 'policy first' } else { 'who first' }) }
    if ($stop) { return @{ Result = $(if ($n) { 'partial' } else { 'failed' }); Text = "$n of $($todo.Count) groups have their new names.$lagT Stopped: $stop."; NotShown = [bool]$lagN; End = @{ done = $n; total = $todo.Count; why = $stop }; Reason = $stop; After = $af } }
    @{ Result = 'ok'; Text = "$n groups have their new names$(if ($had) { ", $had had them already" }). They keep their members, and the policies still work.$lagT"; NotShown = [bool]$lagN; End = @{ done = $todo.Count; total = $todo.Count }; After = $af }
}

function Save-EpsTgtOrderName {
    # ENGINE. A rename Microsoft accepted: the stored names follow in one step with the journal - the group list, the last tenant check, a rule set by hand -, and the
    # id the last create or rename of this name left, so a check that does not find the new name by a search yet finds the group by its id. Twice = no harm
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][string]$From, [Parameter(Mandatory)][string]$To, [switch]$Back, [string]$Actor, [string]$Reason)
    & {
                $p = @{ g = $Id; n = $To; o = $From; mn = (Get-EpsCreateMarkName -Name $To); mo = (Get-EpsCreateMarkName -Name $From) } + (New-EpsJournalParameters -Actor $Actor -Entity 'TgtGroup' -Key $Id -Action 'Update' -Before (@{ displayName = $From } | ConvertTo-Json -Compress) -After ([ordered]@{ displayName = $To; nameOrder = $(if ($Back) { 'policy first' } else { 'who first' }); reason = $Reason } | ConvertTo-Json -Compress))
                [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.TgtGroupSnap SET DisplayName = LEFT(@n, 256) WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g);
UPDATE eps.TgtGroupInstance SET CurrentName = @n WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g);
DELETE FROM eps.ManagedGroup WHERE Name = @n AND EXISTS (SELECT 1 FROM eps.ManagedGroup WHERE Name = @o);
INSERT INTO eps.ManagedGroup (Name, ObjectId, Found, Dynamic, RuleInTenant, Processing, Members, AdminUnit, Error, CheckedAtUtc) SELECT @n, ObjectId, Found, Dynamic, RuleInTenant, Processing, Members, AdminUnit, Error, CheckedAtUtc FROM eps.ManagedGroup WHERE Name = @o;
DELETE FROM eps.ManagedGroup WHERE Name = @o;
INSERT INTO eps.GroupRuleOverride (Name, MembershipRule, SetBy, Reason, SetAtUtc) SELECT @n, MembershipRule, SetBy, Reason, SetAtUtc FROM eps.GroupRuleOverride WHERE Name = @o AND NOT EXISTS (SELECT 1 FROM eps.GroupRuleOverride WHERE Name = @n);
DELETE FROM eps.GroupRuleOverride WHERE Name = @o;
UPDATE eps.UplinkState SET Value = N'', UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @mo;
UPDATE eps.UplinkState SET Value = @g, UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @mn;
IF @@ROWCOUNT = 0 INSERT INTO eps.UplinkState (Name, Value) VALUES (@mn, @g);
$(Get-EpsJournalSql)
COMMIT;
"@)
    }
}

function Repair-EpsTgtOrderNames {
    <# ENGINE (SQL only; the end of every read of the groups). A group Entra Policy Suite made that Microsoft shows under its other name, while the journal does not say
       that it was renamed (a rename whose answer was taken for a failure before 2.1.159, or a run that ended in between): the stored names and the journal
       follow, so "Put the earlier names back" finds it and a rule set by hand stays with it. A name that went back less than an hour after a rename is
       left alone: Microsoft may still show the older one. -> how many #>
    param([Parameter(Mandatory)][string]$ConnectionString, $Content, [scriptblock]$Log = { param($l, $m) })
    $c = if ($Content) { $Content } else { Get-EpsTgtContent -ConnectionString $ConnectionString }
    $on = Get-EpsTgtOrderNames -Content $c; if (-not $on.Count) { return 0 }
    $cand = @{}
    foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT LOWER(CONVERT(NVARCHAR(40), ObjectId)) AS FixId, DisplayName, DefinitionId, GroupType FROM eps.TgtGroupSnap WHERE PackageId = N'CA' AND DefinitionId IS NOT NULL AND Unmanaged = 0")) {
        $e = $on["$($x.DefinitionId)|$($x.GroupType)"]; if (-not $e) { continue }
        if ("$($x.DisplayName)" -ceq $e.New) { $cand["$($x.FixId)"] = @{ Now = $e.New; Other = $e.Old; New = $true } } elseif ("$($x.DisplayName)" -ceq $e.Old) { $cand["$($x.FixId)"] = @{ Now = $e.Old; Other = $e.New; New = $false } }
    }
    if (-not $cand.Count) { return 0 }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($cand.Keys) -Compress) } -Query @'
SELECT j.value AS FixId, m.MadeName, o.NameOrder, DATEDIFF(MINUTE, o.AtUtc, SYSUTCDATETIME()) AS OrderMinutes
FROM OPENJSON(@j) j
CROSS APPLY (SELECT TOP (1) CASE WHEN c.Entity = N'Group' THEN c.EntityKey WHEN ISJSON(c.AfterJson) = 1 THEN JSON_VALUE(c.AfterJson, '$.name') END AS MadeName FROM eps.ConfigChange c
             WHERE c.Action = 'Create' AND ((c.Entity = 'TgtGroup' AND c.EntityKey = j.value) OR (c.Entity = 'Group' AND CASE WHEN ISJSON(c.AfterJson) = 1 THEN JSON_VALUE(c.AfterJson, '$.after.id') END = j.value)) ORDER BY c.Entity DESC) m
OUTER APPLY (SELECT TOP (1) JSON_VALUE(c.AfterJson, '$.nameOrder') AS NameOrder, c.AtUtc FROM eps.ConfigChange c WHERE c.Entity = 'TgtGroup' AND c.Action = 'Update' AND c.EntityKey = j.value AND ISJSON(c.AfterJson) = 1 AND JSON_VALUE(c.AfterJson, '$.nameOrder') IS NOT NULL ORDER BY c.AtUtc DESC) o
'@)
    $fixed = 0
    foreach ($r in $rows) {
        $x = $cand["$($r.FixId)".ToLowerInvariant()]; if (-not $x) { continue }
        $was = if ("$($r.NameOrder)") { "$($r.NameOrder)" -eq 'who first' } elseif ("$($r.MadeName)" -ceq $x.Now) { $x.New } elseif ("$($r.MadeName)" -ceq $x.Other) { -not $x.New } else { $x.New }
        if ($was -eq $x.New -or ("$($r.NameOrder)" -and [int]$r.OrderMinutes -lt 60)) { continue }
        Save-EpsTgtOrderName -ConnectionString $ConnectionString -Id "$($r.FixId)".ToLowerInvariant() -From $x.Other -To $x.Now -Back:(-not $x.New) -Actor 'Entra Policy Suite' -Reason 'it has this name in Microsoft Entra: the stored names follow'; $fixed++
    }
    if ($fixed) { & $Log 'Info' "names: $fixed group(s) renamed in Microsoft Entra - the stored names and the journal follow" }
    $fixed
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
    $asg = @{}; foreach ($a in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT CONVERT(NVARCHAR(36), ObjectId) AS ObjectId, DisplayName, DefinitionId, MemberCount, GroupType FROM eps.TgtGroupSnap WHERE GroupType = N'Assigned' AND Unmanaged = 0 AND DefinitionId IS NOT NULL")) { $k = "$($a.DefinitionId)"; if (-not $asg[$k]) { $asg[$k] = [System.Collections.Generic.List[object]]::new() }; $asg[$k].Add($a) }
    # 2.1.146 NEW-NAMES-1: the EPS group a policy or Intune object goes to is the one with the chosen prefix, only that one
    $pfx = @{}; foreach ($pk in @($dyn | ForEach-Object { "$($_.PackageId)" } | Where-Object { $_ } | Select-Object -Unique)) { $pfx[$pk] = "$((Get-EpsTgtPrefixes -ConnectionString $ConnectionString -Package $pk).Target)" }
    $links = @{}; foreach ($l in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(36), ObjectId) AS ObjectId, TargetKind, TargetName, Role FROM eps.TgtLinkSnap')) { $k = "$($l.ObjectId)".ToLowerInvariant(); if (-not $links[$k]) { $links[$k] = [System.Collections.Generic.List[object]]::new() }; $links[$k].Add(@{ Kind = "$($l.TargetKind)"; Name = "$($l.TargetName)"; Slot = "$($l.Role)".ToLowerInvariant() }) }
    $moved = @{}; foreach ($s in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT CONVERT(NVARCHAR(36), s.FromObjectId) AS FromId, s.Status FROM eps.TgtSwitch s WHERE s.Kind = N'Switch' AND s.Status IN (N'Applied', N'NeedsDelegation', N'Prepared', N'AwaitingApproval') AND NOT EXISTS (SELECT 1 FROM eps.TgtSwitch r WHERE r.RollbackOfId = s.SwitchId AND r.Status = N'Applied')")) { $k = "$($s.FromId)".ToLowerInvariant(); if (-not $moved[$k]) { $moved[$k] = @{ Applied = 0; Waiting = 0 } }; if ("$($s.Status)" -eq 'Applied') { $moved[$k].Applied++ } else { $moved[$k].Waiting++ } }
    $rec = Get-EpsTgtMoveRecord -ConnectionString $ConnectionString
    # 2.1.110 TGT-TWINS-ALL-1: the engine's last own twin run, per group (created / not created and why / held)
    $auto = @{}; try { $aj = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $script:EpsTgtAutoTwinsKey -Default '')"; if ($aj) { $ax = $aj | ConvertFrom-Json -AsHashtable; foreach ($k in @($ax.groups.Keys)) { $auto["$k".ToLowerInvariant()] = $ax.groups[$k] } } } catch { }
    # 2.1.148 HELD-LIVE-1: a stored "held" shows only while something holds it now
    $hx = @($auto.Keys | Where-Object { "$($auto[$_].result)" -in 'held', 'queued' })
    if ($hx.Count) { $hNow = "$(Get-EpsTgtFillGuardHook -ConnectionString $ConnectionString -Action 'twins.create')"; foreach ($k in $hx) { $r0 = Get-EpsTgtHeldNow -ConnectionString $ConnectionString -Result "$($auto[$k].result)" -Text "$($auto[$k].text)" -AtUtc "$(if ($auto[$k].atUtc -is [datetime]) { $auto[$k].atUtc.ToUniversalTime().ToString('o') } else { $auto[$k].atUtc })" -Hold $hNow; $auto[$k].result = $r0.Result; $auto[$k].text = $r0.Text } }
    @(foreach ($d in $dyn) {
        $id = "$($d.ObjectId)".ToLowerInvariant(); $v = if ($rec[$id]) { $rec[$id].Verify }; $ac = if ($rec[$id]) { $rec[$id].Accept }
        $all = @($asg["$($d.DefinitionId)"] | Where-Object { $_ }); $tw = Select-EpsTgtOfType -Groups $all -Type 'Assigned' -Prefix "$($pfx["$($d.PackageId)"])" -NewOnly:($script:EpsTgtNewNamesOnly -contains "$($d.PackageId)")
        $ready = Test-EpsTgtMoveReady -Verify $v -Accept $ac; $lk = @($links[$id] | Where-Object { $_ }); $mv = $moved[$id]
        $paused = "$($d.ProcessingState)" -eq 'Paused'
        # a group nothing uses, with an old-name EPS group beside it, needs no new one: it stays at pause / done as before 2.1.146
        $step = if (-not $tw -and ($lk.Count -or -not $all.Count)) { 'build' } elseif (-not $ready -and $lk.Count) { 'verify' } elseif ($lk.Count) { 'migrate' } elseif (-not $paused) { 'pause' } else { 'done' }
        [pscustomobject]@{ objectId = $id; name = "$($d.DisplayName)"; packageId = "$($d.PackageId)"; definitionId = "$($d.DefinitionId)"; processingState = $(if ("$($d.ProcessingState)") { "$($d.ProcessingState)" } else { 'On' })
            members = $(if ($d.MemberCount -is [int]) { [int]$d.MemberCount }); expected = $(if ($d.ExpectedCount -is [int]) { [int]$d.ExpectedCount })
            twinObjectId = $(if ($tw) { "$($tw.ObjectId)".ToLowerInvariant() } else { '' }); twinName = $(if ($tw) { "$($tw.DisplayName)" } else { '' }); twinMembers = $(if ($tw -and $tw.MemberCount -is [int]) { [int]$tw.MemberCount })
            # every EPS group of the definition, old names too (the way back starts from the one in use)
            assigned = @($all | ForEach-Object { [pscustomobject]@{ id = "$($_.ObjectId)".ToLowerInvariant(); name = "$($_.DisplayName)"; members = $(if ($_.MemberCount -is [int]) { [int]$_.MemberCount }) } })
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
    $vN = @($GroupObjectIds | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique).Count; $vI = 0
    foreach ($id in @($GroupObjectIds | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)) {
        Write-EpsRequestProgress -Step 'Comparing the members of the groups' -Done $vI -Total $vN; $vI++
        $r = $g[$id]
        if (-not $r -or $r.GroupType -ne 'Dynamic') { $lines.Add("$(if ($r) { $r.Name } else { $id }): not a managed Entra dynamic group - skipped"); continue }
        $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'preview' -GroupObjectId $id -AppRole $AppRole
        if (-not $chk.Allowed) { $lines.Add("$($r.Name): $($chk.Reason)"); continue }
        $def = $c.Definitions["$($r.DefinitionId)"]
        $tgt = if ($def -and "$($def.target)" -eq 'Device') { 'Device' } elseif ($def -and "$($def.target)" -eq 'Both') { 'Mixed' } else { 'User' }
        $rec = [ordered]@{ atUtc = [datetime]::UtcNow.ToString('o'); by = $Actor; computed = $false; equal = $false; eps = $null; entra = $null; missing = $null; extra = $null; missingSample = @(); extraSample = @(); hash = ''; reason = '' }
        try {
            $rule = "$((Invoke-EpsGraph -Path "groups/$id`?`$select=membershipRule").membershipRule)"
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
        $lines.Add("$($r.Name): $(if (-not $rec.computed) { "not computed - $($rec.reason)" } elseif ($rec.equal) { "the same $($rec.eps) member(s) - ready" } else { "Entra Policy Suite $($rec.eps), Entra $($rec.entra): $($rec.missing) only in Entra Policy Suite's, $($rec.extra) only in the Entra dynamic group" })")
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
    @{ Result = 'ok'; Text = "Accepted: $($v.missing) member(s) only in Entra Policy Suite's list and $($v.extra) only in the Entra dynamic group. The group is ready to move."; After = @{ hash = "$($v.hash)" } }
}

function Get-EpsTgtMoveBreakGlassLive {
    <# ENGINE. 2.1.138 SWITCH-SPEED-1: the break-glass context read live for the PLAN checks of a move - the same for every policy of a
       batch, so it is read once and used for at most two minutes (the engine's queue forgets it after any other change). Kept only when
       every break-glass group and account was read. The check that counts - on the LIVE policy, right before its write
       (the edit in EPS-CaWrite.ps1) - reads the break-glass accounts again every time, never from here. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [hashtable]$Names, $Catalog)
    $c = $script:EpsTgtBgLive
    if ($c -and $c.Cs -ceq $ConnectionString -and ([datetime]::UtcNow - $c.At).TotalSeconds -lt 120) { return $c.Ctx }
    $ctx = Get-EpsCaContext -ConnectionString $ConnectionString -Names $Names -Catalog $Catalog
    $whole = $ctx.BreakGlass -and @($ctx.BreakGlass.Accounts).Count -and -not @($ctx.BreakGlass.UnreadGroups | Where-Object { $_ }).Count -and -not @($ctx.BreakGlass.Accounts | Where-Object { -not $_.Id }).Count
    $script:EpsTgtBgLive = if ($whole) { @{ At = [datetime]::UtcNow; Cs = $ConnectionString; Ctx = $ctx } } else { $null }
    $ctx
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
    $names = @(Get-EpsTgtPlanRead "names" { $nmAll = @{}; foreach ($n in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(36), ObjectId) AS ObjectId, DisplayName FROM eps.TgtGroupSnap')) { $nmAll["group|$("$($n.ObjectId)".ToLowerInvariant())"] = @{ Kind = 'group'; Name = "$($n.DisplayName)" } }; $nmAll })[0]
    $cat = @(Get-EpsTgtPlanRead "catalog" { Get-EpsCaTemplateCatalog })[0]
    # 2.1.128 BG-ID-STORE-1 v2 (review A BLOCKER): -Live (the engine's plan again and its check right before each switch) reads the
    # break-glass ids live; without it (the web app's plan) the stored ids
    $ctx = if ($Live) { Get-EpsTgtMoveBreakGlassLive -ConnectionString $ConnectionString -Names $names -Catalog $cat } else { @(Get-EpsTgtPlanRead "context" { Get-EpsCaContext -ConnectionString $ConnectionString -Names $names -Catalog $cat -NoGraph })[0] }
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
       A slot that cannot switch refuses the plan; a twin that cannot be made is left out (2.1.150). -> @{ Ok; Reasons; Items; Expected }
       -PolicyId (CA-MOVE-ACTION-1, 2.1.110: a CA policy row's "Move to its EPS group ..."): migrate only THAT Conditional Access
       policy's slots of the groups - the same checks, the same switch path; the policy must use the group. #>
    # 2.1.111 CA-USE-EPS-GROUPS-1 (owner 2026-12-09: "it must be possible to swtich easy between eps assigned vs. entra dynamics groups in
    # fx ca policy and intune config"): -TargetKind Intune = -PolicyId is an Intune object's id (its slots of the groups); -Step back = the
    # way back for ONE policy / Intune object (-PolicyId required): each EPS-filled twin in its slots replaced by its Dynamic group again -
    # the same switch preview (the Dynamic group's members against the twin's), the break-glass guard on a CA policy, refused while the
    # Dynamic group's rule is paused (it would hold stale members)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('twins', 'migrate', 'back')][string]$Step, [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$GroupObjectIds, [string]$PolicyId,
          [ValidateSet('CA', 'Intune')][string]$TargetKind = 'CA', [switch]$Live,
          # 2.1.150 review A1: ONLY the switch of a whole package (the Groups page) takes the package switch's three stops; a per-policy migrate or back keeps the strict checks
          [switch]$PackageSwitch)
    # 2.1.162 CA-MOVE-1 (DESIGN 24.7): -PackageSwitch no longer relaxes a single rule (the package-mode rules are gone); it is kept so the Intune window's call still reads
    $mode0 = $script:EpsTgtModeTo; $script:EpsTgtModeTo = $(if ($Step -eq 'twins') { $mode0 } else { @{ $TargetKind = $(if ($Step -eq 'back') { 'EntraDynamic' } else { 'EpsAssigned' }) } })   # 2.1.148: checked against the mode it goes to
    try {
    $onlyPolicy = "$PolicyId".Trim().ToLowerInvariant()
    $ids = @($GroupObjectIds | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $why = [System.Collections.Generic.List[string]]::new(); $items = [System.Collections.Generic.List[object]]::new()
    # 2.1.133 CA-SWITCH-SCOPE-1: the slots of THIS policy being switched (@{ Slot; From; To }), for its users in scope before / after
    $pairs = [System.Collections.Generic.List[object]]::new(); $allAccepted = $true
    $needG = [System.Collections.Generic.List[object]]::new()   # 2.1.146 DEPLOY-READY-1: the groups that come into an Intune object
    # 2.1.161 SWITCH-TRUTH-1: a slot that holds the group it goes to and no longer the one it leaves is moved already: an item of its own (Kind done),
    # out of the users-in-scope compare; a policy whose slots are all done is Moved (never "needs a look", never moved again)
    $doneSlot = { param($l, $from0, $to0, $fromName0, $toName0)
        $sl0 = "$($l.Slot)".ToLowerInvariant(); $f0 = "$from0".ToLowerInvariant(); $t0 = "$to0".ToLowerInvariant()
        foreach ($p0 in @($pairs | Where-Object { $_.Slot -eq $sl0 -and "$($_.From)".ToLowerInvariant() -eq $f0 -and "$($_.To)".ToLowerInvariant() -eq $t0 })) { [void]$pairs.Remove($p0) }
        $items.Add(@{ Kind = 'done'; Group = $f0; Name = $fromName0; Twin = $t0; TwinName = $toName0; TargetId = $l.TargetId; TargetName = $l.Name; Slot = $l.Slot; From = $f0; To = $t0; Expected = ''
            Text = "$($l.Kind) $($l.Name): $($l.Slot) $fromName0 -> $toName0" }) }
    if (-not $ids.Count -or $ids.Count -gt $script:EpsTgtOpsMax) { $why.Add("1 to $script:EpsTgtOpsMax groups at once") }
    $rows = @{}; foreach ($r in @(Get-EpsTgtPlanRead "rows" { Get-EpsTgtMoveRows -ConnectionString $ConnectionString })) { $rows["$($r.objectId)"] = $r }
    $g = Get-EpsTgtOpsGroups -ConnectionString $ConnectionString -GroupIds $ids
    $c = if ($Step -eq 'twins') { Get-EpsTgtContent -ConnectionString $ConnectionString }
    # 2.1.138: a policy that is not adopted is never changed by Entra Policy Suite - said here, in the plan, not only when the engine would write
    if ($Step -in 'migrate', 'back' -and $onlyPolicy -and $TargetKind -eq 'CA') {
        $ad = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = $onlyPolicy } -Query 'SELECT Status FROM eps.CaAdoption WHERE PolicyId = TRY_CONVERT(UNIQUEIDENTIFIER, @p)')"
        if ($ad -ne 'Adopted') { $why.Add('this policy is not adopted, so Entra Policy Suite does not change it - adopt it first') }
    }
    foreach ($id in $ids) {
        $r = $rows[$id]
        if (-not $r) { $why.Add("$(if ($g[$id]) { $g[$id].Name } else { $id }): not a managed Entra dynamic group with a definition"); continue }
        # 2.1.146: the break-glass groups are always Entra dynamic (DESIGN 15.2): they stay in the policy as they are (2.1.151 SSPR-FOLLOWS-MODE-1:
        # the registration group no longer - it moves like every other group)
        # 2.1.150 BG-LIST-FILL-1: under EPS-assigned a policy's break-glass group moves to the list-filled one by the policy's own switch (migrate);
        # its group is made on Groups (never a twin here); under Entra dynamic it stays as it is
        $bgList = "$($r.definitionId)" -like 'BreakGlassAccounts*' -and "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CA.GroupType' -Default '')".Trim().Trim('"') -eq 'EpsAssigned'
        if ($Step -eq 'twins' -and $bgList) { $items.Add(@{ Kind = 'skip'; Group = $id; Name = $r.name; Text = 'its EPS group is made on Groups and filled only from the break-glass list' }); continue }
        # 2.1.151 SSPR-FOLLOWS-MODE-1: the SSPR registration group moves like every other group (its twin, the policy's own switch)
        if ($Step -in 'twins', 'migrate' -and -not $bgList -and "$($r.definitionId)" -match '^BreakGlassAccounts') { $items.Add(@{ Kind = 'skip'; Group = $id; Name = $r.name; Text = 'stays as it is: this group is always filled by Microsoft Entra' }); continue }
        if ($Step -eq 'twins') {
            if ($r.twinObjectId) { $items.Add(@{ Kind = 'skip'; Group = $id; Name = $r.name; Text = "has its other group $($r.twinName)" }); continue }
            # 2.1.146: ONE EPS group per definition, also when several old groups share it
            $same = @($items | Where-Object { $_.Kind -eq 'twin' -and $_.DefinitionId -eq "$($r.definitionId)" })[0]
            if ($same) { $items.Add(@{ Kind = 'skip'; Group = $id; Name = $r.name; Text = "shares the EPS-assigned group of $($same.Name)" }); continue }
            # 2.1.150 (blockers row 51): a group whose other group cannot be made is left out with why; the others are made
            $d = $c.Definitions["$($r.definitionId)"]; if (-not $d) { $items.Add(@{ Kind = 'skip'; Group = $id; Name = $r.name; Text = 'left out: its definition is not there' }); continue }
            $cp = Get-EpsTgtCreatePlan -ConnectionString $ConnectionString -Definition $d -Content $c -GroupTypes @('Assigned')
            if (-not $cp.Ok) { $items.Add(@{ Kind = 'skip'; Group = $id; Name = $r.name; Text = "left out: $(@($cp.Reasons) -join '; ')" }); continue }
            $items.Add(@{ Kind = 'twin'; Group = $id; Name = $r.name; DefinitionId = "$($r.definitionId)"; Expected = "$($cp.Expected)"; TwinName = (@($cp.Items | ForEach-Object { "$($_.Name)" }) -join ', '); Text = "creates $(@($cp.Items | ForEach-Object { $_.Name }) -join ', ') (Assigned, filled by Entra Policy Suite, used by nothing)" })
        } elseif ($Step -eq 'migrate') {
            # MIGRATE-PER-POLICY-ONLY-1 (2.1.116): a migrate is planned for ONE policy or Intune object only
            if (-not $onlyPolicy) { $why.Add('moving to the EPS-assigned groups is done per policy or Intune object (its Actions menu: Use EPS-assigned groups ...)'); break }
            if ($onlyPolicy) { foreach ($l in @($g[$id].Links | Where-Object { $_ -and $_.Kind -eq $TargetKind -and "$($_.TargetId)".ToLowerInvariant() -eq $onlyPolicy })) { $needG.Add(@{ GroupId = "$($r.twinObjectId)"; DefinitionId = "$($r.definitionId)"; Role = "$($l.Slot)" }) } }
            if (-not $r.twinObjectId) { $why.Add("$($r.name): no EPS-assigned group yet - create it on Groups"); continue }
            if (-not $r.ready) { $why.Add("$($r.name): not ready yet - verify its members or accept the differences"); continue }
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
                $pv = Get-EpsTgtSwitchPreview -ConnectionString $ConnectionString -Kind $l.Kind -TargetId $l.TargetId -TargetType $tt -Slot $l.Slot -FromGroupId $id -ToGroupId $r.twinObjectId -FromSnapshot -PicksApart
                # 2.1.161 SWITCH-TRUTH-1: this slot is moved already - done, never a reason (and not in the users-in-scope compare)
                if ($pv.Done -eq $true) { & $doneSlot $l $id "$($r.twinObjectId)" "$($r.name)" "$($r.twinName)"; continue }
                if (-not $pv.Ok) { $why.Add("$($r.name) in $($l.Name): $(@($pv.Reasons) -join '; ')"); continue }
                $bgText = ''
                if ($l.Kind -eq 'CA') { $bg = Test-EpsTgtMoveBreakGlass -ConnectionString $ConnectionString -PolicyId $l.TargetId -Slot $l.Slot -FromGroupId $id -ToGroupId $r.twinObjectId -Live:$Live; if (-not $bg.Ok) { $why.Add("$($r.name) in $($l.Name): $($bg.Text)"); continue }; $bgText = "$($bg.Text)" }
                $items.Add(@{ Kind = $l.Kind; Group = $id; Name = $r.name; Twin = $r.twinObjectId; TwinName = $r.twinName; TargetId = $l.TargetId; TargetName = $l.Name; Slot = $l.Slot; Expected = "$($pv.Expected)"; BreakGlass = $bgText
                    From = $id; To = $r.twinObjectId; Text = "$($l.Kind) $($l.Name): $($l.Slot) $($r.name) -> $($r.twinName)" })
            }
        } elseif ($Step -eq 'back') {
            # 2.1.111: the way back for ONE policy / Intune object - its EPS-filled twin replaced by the Dynamic group again
            if (-not $onlyPolicy) { $why.Add('going back to the Entra dynamic groups is done per policy or Intune object'); break }
            # 2.1.146: the EPS group this policy uses now - with an old name too (the way back is never held by the name it leaves)
            $cand = @($r.assigned | Where-Object { $_ -and "$($_.id)" }); if (-not $cand.Count -and $r.twinObjectId) { $cand = @([pscustomobject]@{ id = "$($r.twinObjectId)"; name = "$($r.twinName)"; members = $r.twinMembers }) }
            if (-not $cand.Count) { $why.Add("$($r.name): it has no EPS-assigned group (twin) - nothing to go back from"); continue }
            # (the switch of the Intune package starts a paused rule again itself, Invoke-EpsTgtMoveBack)
            if ("$($r.processingState)" -eq 'Paused' -and -not $PackageSwitch) { $why.Add("needs: the rule of $($r.name) resumed (it is paused, so its members are not kept) - Resume it on Groups first"); continue }
            $tg = Get-EpsTgtOpsGroups -ConnectionString $ConnectionString -GroupIds @($cand | ForEach-Object { "$($_.id)" })
            $lk = @()
            foreach ($cx in $cand) {
                $lk = @(@($tg["$($cx.id)"].Links) | Where-Object { $_ -and $_.Kind -eq $TargetKind -and "$($_.TargetId)".ToLowerInvariant() -eq $onlyPolicy })
                if ($lk.Count) { $r = $r | Select-Object *; $r | Add-Member -Force -NotePropertyMembers @{ twinObjectId = "$($cx.id)"; twinName = "$($cx.name)"; twinMembers = $cx.members }; $rows[$id] = $r; break }
            }
            if ($onlyPolicy) { foreach ($l in $lk) { $needG.Add(@{ GroupId = $id; DefinitionId = "$($r.definitionId)"; Role = "$($l.Slot)" }) } }
            if (-not $lk.Count) { $why.Add("$($r.twinName): this $(if ($TargetKind -eq 'CA') { 'policy' } else { 'Intune object' }) does not use the EPS-assigned group (read the policies again)"); continue }
            if ($TargetKind -eq 'CA') { $on = Get-EpsTgtOldNameWhy -ConnectionString $ConnectionString -GroupId $id; if ($on) { $why.Add("$on. To undo a switch, use Roll back in its Actions menu"); continue } }   # 2.1.146 NEW-NAMES-1
            if (-not $r.accepted) { $allAccepted = $false }; foreach ($l in $lk) { $pairs.Add(@{ Slot = "$($l.Slot)".ToLowerInvariant(); From = "$($r.twinObjectId)".ToLowerInvariant(); To = $id }) }
            foreach ($l in $lk) {
                $tt = if ($l.Kind -eq 'Intune') { Get-EpsTgtWebIntuneType $l.TargetType } else { $null }
                if ($l.Kind -eq 'Intune' -and -not $tt) { $why.Add("$($r.twinName) in $($l.Name): this kind of Intune object cannot be switched by Entra Policy Suite"); continue }
                $ln = Get-EpsTgtWebLink -ConnectionString $ConnectionString -Kind $l.Kind -TargetId $l.TargetId -GroupObjectId $r.twinObjectId
                if ($ln -and $ln.Error) { $why.Add("$($r.twinName) in $($l.Name): $($ln.Error)"); continue }
                $pv = Get-EpsTgtSwitchPreview -ConnectionString $ConnectionString -Kind $l.Kind -TargetId $l.TargetId -TargetType $tt -Slot $l.Slot -FromGroupId $r.twinObjectId -ToGroupId $id -FromSnapshot -PicksApart
                if ($pv.Done -eq $true) { & $doneSlot $l "$($r.twinObjectId)" $id "$($r.twinName)" "$($r.name)"; continue }   # 2.1.161: back already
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
        }
        # 2.1.138 PILOT-MEMBERS-1: the people added by hand to an EPS group are named, and accepted by a person in this same dialog; they are
        # the only difference accepted this way - anything else waits as before
        $pk = if ($scope.known) { Get-EpsTgtMovePicks -ConnectionString $ConnectionString -Step $Step -Pairs @($pairs) -Counts $cnt -Names $nms } else { @{ Same = $false; Groups = @() } }
        $onlyPicks = [bool](@($pk.Groups).Count -and $pk.Same); if ($onlyPicks) { $scope.onlyPicks = $true }
        if ($Step -eq 'migrate' -and @($pk.Groups).Count) {
            # an include slot: they get the policy, and a person accepts them here. An EXCLUDE slot: they would be left out of it - never accepted,
            # never offered, also when the differences of a verify were accepted (that verify does not know them)
            $scope.picks = @($pk.Groups | Where-Object { $_.slot -ne 'exclude' }); $scope.excludePicks = @($pk.Groups | Where-Object { $_.slot -eq 'exclude' })
            foreach ($x in @($scope.excludePicks)) { $why.Add("$($x.name): $(Get-EpsTgtPicksExcludeText -Names @($x.names))") }
            foreach ($x in @($scope.picks | Where-Object { -not $_.accepted })) { $why.Add("$(if ($x.count -eq 1) { '1 person was' } else { "$($x.count) people were" }) added by hand to $($x.name) and get this policy too: $(Get-EpsTgtNameList -Names @($x.names)). Accept them here to go on") }
        } elseif (@($pk.Groups).Count) {
            $scope.losePicks = @($pk.Groups)
            foreach ($x in @($pk.Groups)) { $why.Add((Get-EpsTgtPicksLoseText -Names @($x.names) -Slot $x.slot)) }   # never lost silently, also when a verify's differences were accepted
        }
        if ($scope.known -and -not $scope.same -and -not $allAccepted -and -not $onlyPicks) {
            $what = if ($scope.measure -eq 'excluded') { 'excluded people' } else { 'users in scope' }
            # the stuck case (review B): the last verify found NO difference (so Move to EPS groups has nothing to accept) but the stored
            # lists differ - reading the members again is then the only way out, and it is said
            $canAccept = [bool]@($ids | Where-Object { $rows[$_] -and $rows[$_].verifyComputed -and -not $rows[$_].verifyEqual }).Count
            $acc = if ($canAccept) { ' - or accept the differences on Move to EPS groups' } else { ' (accepting is not offered: the last verify found no difference to accept, so reading the members again is the way out)' }
            $why.Add("the $what are not the same people: $($scope.before) now, $($scope.after) after ($($scope.more) more / $($scope.fewer) fewer) - it waits until both groups hold the same people: $readAgain$acc")
        }
    }

    # 2.1.161 EXACT-1 (owner "100% certainty"): the Intune window's words - members not known / not the same = cannot move yet (an added line; every other reason stays)
    if ($onlyPolicy -and $pairs.Count -and $PackageSwitch -and $scope) {
        if (-not $scope.known) { $why.Add("cannot move yet: members not known - $(if ($scope.readFailed) { 'the member lists could not be read' } else { "the users in scope are $($scope.why)" })") }
        elseif (-not $scope.same) { $why.Add("cannot move yet: not the same members - $($scope.before) now, $($scope.after) after ($($scope.more) more / $($scope.fewer) fewer). It moves when both groups hold exactly the same members") }
    }
    # 2.1.161 SWITCH-TRUTH-1: every slot of this policy is moved already = Moved: said as that, nothing else is asked of it (not even the deploy check)
    $doneN = @($items | Where-Object { $_.Kind -eq 'done' })
    $moved = [bool]($Step -in 'migrate', 'back' -and $onlyPolicy -and -not $why.Count -and $doneN.Count -and -not @($items | Where-Object { $_.Kind -notin 'skip', 'done' }).Count)
    $rdy = if ($needG.Count -and -not $moved) { Get-EpsTgtIntuneReady -ConnectionString $ConnectionString -Module $TargetKind -Groups @($needG) }   # the engine asks the same, live, right before the write
    if ($rdy -and -not $rdy.Ok) { $why.Insert(0, "$($rdy.Reason)") }
    if ($moved) { $why.Add("moved already: $(@($doneN | ForEach-Object { "$($_.Slot) $($_.Name) -> $($_.TwinName)" }) -join '; '). Its groups do not hold the group being replaced - they hold the group that replaces it") }
    if (-not $why.Count -and -not @($items | Where-Object { $_.Kind -notin 'skip', 'done' }).Count) { $why.Add('nothing to do for these groups') }
    @{ Ok = -not $why.Count; Moved = $moved; Reasons = @($why); Items = @($items); Scope = $scope; Deploy = (ConvertTo-EpsTgtDeployView $rdy); Expected = (Get-EpsTgtOpsHash -Lines @($items | ForEach-Object { "$Step|$($_.Kind)|$($_.Group)|$($_.TargetId)|$($_.Slot)|$($_.ChangeId)|$($_.Expected)" })) }
    } finally { $script:EpsTgtModeTo = $mode0 }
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
    $short = [System.Collections.Generic.List[string]]::new(); $shortWhy = [System.Collections.Generic.List[object]]::new(); $allZero = [bool]$Counts
    if ($Counts) {
        foreach ($gr in @(Get-EpsTgtScopeGroups -Pairs @($Pairs) -Names $Names)) {
            $c = $Counts[$gr.id]; $n = if ($Members.ContainsKey($gr.id)) { @($Members[$gr.id] | Where-Object { $_ }).Count } else { -1 }
            if ($null -eq $c -or "$c" -notmatch '^\d+$' -or ([int]"$c" -gt 0 -and $n -ne [int]"$c")) { $short.Add($gr.name); $shortWhy.Add([ordered]@{ name = "$($gr.name)"; why = $(if ("$c" -match '^\d+$' -and [int]"$c" -gt 5000) { 'tooMany' } else { 'notRead' }) }) }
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
        why = $why; short = @($shortWhy); groups = @(Get-EpsTgtScopeGroups -Pairs @($Pairs) -Names $Names) }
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
    # -Without (2.1.138 PILOT-MEMBERS-1): group id -> member ids left out of the compare (their count too): the people added by hand
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Pairs = @(), [hashtable]$Counts, [hashtable]$Names = @{}, [hashtable]$Without = @{})
    $mem = @{}
    foreach ($p in @($Pairs)) { foreach ($gid in @("$($p.From)".ToLowerInvariant(), "$($p.To)".ToLowerInvariant())) { if ($gid -and -not $mem.ContainsKey($gid)) { $mem[$gid] = @(Get-EpsTgtSnapMembers -ConnectionString $ConnectionString -GroupObjectId $gid) } } }
    if ($Without.Count) {
        if ($Counts) { $Counts = $Counts.Clone() }
        foreach ($g in @($Without.Keys | Where-Object { $mem.ContainsKey($_) })) {
            $n0 = @($mem[$g]).Count; $mem[$g] = @($mem[$g] | Where-Object { "$($_.Id)".ToLowerInvariant() -notin @($Without[$g]) })
            if ($Counts -and "$($Counts[$g])" -match '^\d+$') { $Counts[$g] = [int]"$($Counts[$g])" - ($n0 - @($mem[$g]).Count) }
        }
    }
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
        -Requests @(for ($i = 0; $i -lt $tw.Count; $i++) { @{ Key = "$i"; DefinitionId = $tw[$i].DefinitionId; GroupTypes = @('Assigned'); Expected = $tw[$i].Expected; Reason = "EPS-assigned group of $($tw[$i].Name). $Reason" } })
    $bad = [System.Collections.Generic.List[string]]::new(); $kinds = [System.Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt $tw.Count; $i++) {
        $it = $tw[$i]; $r = $all["$i"]; $res = "$($r.Result)"
        if ($res -eq 'ok') { $done.Add("$($it.Name): $($r.Text)"); $made.Add("$(if ($it.TwinName) { $it.TwinName } else { "$($it.Name) (EPS-assigned group)" })"); continue }
        if ($res -eq 'awaitingapproval') { $wait.Add("$($it.Name): $($r.Text)"); continue }
        if ($res -eq 'partial') { $made.Add("$(if ($it.TwinName) { $it.TwinName } else { "$($it.Name) (EPS-assigned group)" })") }
        $kinds.Add($res); $bad.Add("$($it.Name): $(if ($r.Reason) { $r.Reason } else { $r.Text })")
    }
    if ($bad.Count) {
        $res0 = if ($done.Count -or $wait.Count -or $made.Count) { 'partial' } elseif (@($kinds | Select-Object -Unique).Count -eq 1 -and $kinds[0] -in 'changed', 'refused') { $kinds[0] } else { 'failed' }
        return @{ Result = $res0; Text = "$(if ($made.Count) { "EPS-assigned groups created: $($made -join ', '). " })$(if ($done.Count) { "$($done -join ' ') " })Not created: $($bad -join '; ').$(if ($wait.Count) { " Waiting for a second approver: $($wait -join ' ')" })"; Reason = ($bad -join '; '); After = @{ created = $done.Count; waiting = $wait.Count; failed = $bad.Count; names = @($made) } }
    }
    @{ Result = 'ok'; Text = "$(if ($made.Count) { "EPS-assigned groups created: $($made -join ', '). " })$($done -join ' ')$(if ($wait.Count) { " Waiting for a second approver: $($wait -join ' ')" }) Next: verify the members."; After = @{ created = $done.Count; waiting = $wait.Count; names = @($made) } }
}

function Start-EpsTgtFillNow {
    # ENGINE, after groups were made: the member run goes on when this request ends, in the same engine process - new groups never wait for the
    # hourly one. 2.1.150 GO-ON-1: no eps.JobRequest row (a person's path, where only a verified proof runs) - Request-EpsTgtGoOn. Never throws
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Actor)
    try {
        if (-not (Get-EpsTgtFillsGroups -ConnectionString $ConnectionString)) { return $false }
        Request-EpsTgtGoOn -Why 'Fill the new groups' -Actor $Actor
    } catch { $false }
}

function Get-EpsTgtSwitchWay {
    <# SQL READ. 2.1.160: a switch of the whole package that was begun and is not finished: the way it was going ('EpsAssigned' | 'EntraDynamic'), '' = none. The
       newest move the Groups page made (packageSwitch) in the last 30 days counts, unless who fills the groups was chosen after it. Asked only while policies
       use groups of the other kind #>
    param([Parameter(Mandatory)][string]$ConnectionString, [ValidateSet('CA', 'Intune')][string]$Package = 'CA', [string]$Mode = '')
    $p = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ k = $Package; s = "/api/settings/$Package.GroupType" } -Query "SELECT TOP 1 x.SwitchPath FROM (SELECT RequestedAtUtc, CASE WHEN ISJSON(Scope) = 1 THEN JSON_VALUE(Scope, '$.path') END AS SwitchPath, CASE WHEN ISJSON(Scope) = 1 THEN JSON_VALUE(Scope, '$.body.packageSwitch') END AS Whole, CASE WHEN ISJSON(Scope) = 1 THEN ISNULL(JSON_VALUE(Scope, '$.body.targetKind'), N'CA') END AS Kind FROM eps.JobRequest WHERE Job = N'Config' AND Status = N'Done' AND RequestedAtUtc > DATEADD(DAY, -30, SYSUTCDATETIME())) x WHERE x.SwitchPath = @s OR (x.SwitchPath IN (N'/api/targeting/move/migrate', N'/api/targeting/move/back') AND x.Whole = N'true' AND x.Kind = @k) ORDER BY x.RequestedAtUtc DESC")"
    $to = switch ($p) { '/api/targeting/move/migrate' { 'EpsAssigned' } '/api/targeting/move/back' { 'EntraDynamic' } default { '' } }
    if ($to -eq $Mode) { '' } else { $to }
}

function Get-EpsTgtGroupsRun {
    <# SQL READ. What runs for the groups of a package now, or ended in the last 15 minutes - for everybody who opens the page, also after leaving it:
       -> $null | @{ what = create | fill | switch; state = waiting | running | done | failed; text; sinceUtc } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [ValidateSet('CA', 'Intune')][string]$Package = 'CA')
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $(if ($Package -eq 'CA') { '/api/groups/create' } else { '/api/targeting/groups/prepare' }) } -Query "SELECT TOP 1 Status AS RunStatus, StatusText, RequestedAtUtc, UpdatedAtUtc FROM eps.JobRequest WHERE Job = N'Config' AND RequestedAtUtc > DATEADD(hour, -2, SYSUTCDATETIME()) AND ISJSON(Scope) = 1 AND JSON_VALUE(Scope, '$.path') = @p ORDER BY RequestedAtUtc DESC")[0]
    # 2.1.150 GO-ON-1: the fill the engine goes on with itself is a membership run (its Scope says go-on), never a request row
    $f = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP 1 CASE Status WHEN N'Running' THEN N'Running' WHEN N'Failed' THEN N'Failed' ELSE N'Done' END AS RunStatus, ISNULL(HeldReason, N'') AS StatusText, StartedAtUtc AS RequestedAtUtc, ISNULL(EndedAtUtc, StartedAtUtc) AS UpdatedAtUtc FROM eps.Run WHERE Job = N'TargetingMembership' AND Scope LIKE N'%""trigger"":""go-on""%' AND StartedAtUtc > DATEADD(hour, -2, SYSUTCDATETIME()) ORDER BY StartedAtUtc DESC")[0]
    $of = { param($x, $what) if (-not $x -or -not "$($x.RunStatus)") { return $null }
        $st = switch -Regex ("$($x.RunStatus)") { '^Pending$|^Dispatched$' { 'waiting' } '^Running$' { 'running' } '^Done$' { 'done' } default { 'failed' } }
        if ($st -in 'done', 'failed' -and ([datetime]::UtcNow - [datetime]$x.UpdatedAtUtc).TotalMinutes -gt 15) { return $null }
        [ordered]@{ what = $what; state = $st; text = "$($x.StatusText)"; sinceUtc = [datetime]::SpecifyKind([datetime]$x.RequestedAtUtc, 'Utc').ToString('o') } }
    $c = & $of $r 'create'; $g = & $of $f 'fill'
    if ($c -and $c.state -in 'waiting', 'running') { return $c }
    if ($g -and $g.state -in 'waiting', 'running') { return $g }
    if ($c -and $c.state -eq 'failed') { return $c }
    if ($c) { return $c }
    $null
}

function Invoke-EpsTgtGroupPrepare {
    <# ENGINE (POST /api/targeting/groups/prepare, the operator's signed request). 2.1.148: the missing groups of ONE package, of either type, in one go -
       through the batched create (the same checks per group as one by one). A group whose name is not the one the person saw is not made; one that cannot be
       made is said and the others go on. -Groups: @(@{ DefinitionId; Type; Name }) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PackageId, [Parameter(Mandatory)][object[]]$Groups, [string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'groups are made only in the engine, from a signed request' } }
    if ($AppRole -ne 'SuperAdmin' -and "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.GroupCreate.Managers.CA' -Default 'false')" -ne 'true') { return @{ Result = 'refused'; Reason = 'creating groups needs the Entra Policy Suite SuperAdmin role' } }
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache
    $bad = [System.Collections.Generic.List[string]]::new(); $rq = [System.Collections.Generic.List[object]]::new()
    foreach ($g in $Groups) {
        $d = $c.Definitions["$($g.DefinitionId)"]; if (-not $d -or "$($d.package)" -ne $PackageId) { $bad.Add("$($g.Name): not a group of this package"); continue }
        $pl = Get-EpsTgtCreatePlan -ConnectionString $ConnectionString -Definition $d -Content $c -GroupTypes @("$($g.Type)")
        if (-not $pl.Ok) { $bad.Add("$($g.Name): $(@($pl.Reasons) -join '; ')"); continue }
        if ("$(@($pl.Items)[0].Name)" -cne "$($g.Name)") { $bad.Add("$($g.Name): its name is now $(@($pl.Items)[0].Name) - open the page again"); continue }
        $rq.Add(@{ Key = "$($g.Name)"; DefinitionId = "$($g.DefinitionId)"; GroupTypes = @("$($g.Type)"); Expected = "$($pl.Expected)"; Reason = $Reason })
    }
    $hold = Get-EpsTgtFillGuardHook -ConnectionString $ConnectionString -Action 'twins.create'; if ($hold) { return @{ Result = 'refused'; Reason = "$hold" } }
    $res = if ($rq.Count) { Invoke-EpsTgtGroupCreateBatch -ConnectionString $ConnectionString -Requests $rq.ToArray() -Actor $Actor -ActorObjectId $ActorObjectId -AppRole $AppRole -Confirmation $Confirmation -Log $Log } else { @{} }
    $made = @($rq | Where-Object { "$($res[$_.Key].Result)" -eq 'ok' } | ForEach-Object { $_.Key }); $wait = @($rq | Where-Object { "$($res[$_.Key].Result)" -eq 'awaitingapproval' } | ForEach-Object { $_.Key })
    foreach ($q in $rq) { $x = $res[$q.Key]; if ("$($x.Result)" -notin 'ok', 'awaitingapproval') { $bad.Add("$($q.Key): $(if ($x.Reason) { $x.Reason } elseif ($x.Text) { $x.Text } else { 'no answer from the create' })") } }
    # EPS-assigned groups are filled from the moment they are there, whatever mode the package is on
    if (@($rq | Where-Object { $made -contains $_.Key -and $_.GroupTypes -contains 'Assigned' }).Count -and -not (Get-EpsTgtFillsGroups -ConnectionString $ConnectionString)) { Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name $script:EpsTgtFillsKey -Value 'true' -Actor $Actor -Reason 'groups prepared' }
    if (@($rq | Where-Object { $made -contains $_.Key -and $_.GroupTypes -contains 'Assigned' }).Count) { [void](Start-EpsTgtFillNow -ConnectionString $ConnectionString -Actor $Actor) }
    $txt = "$(if ($made.Count) { "$($made.Count) group(s) created: $($made -join ', '). " })$(if ($wait.Count) { "Waiting for a second approver: $($wait -join ', '). " })$(if ($bad.Count) { "Not created: $($bad -join '; ')." })".Trim()
    @{ Result = $(if (-not $bad.Count) { 'ok' } elseif ($made.Count -or $wait.Count) { 'partial' } else { 'refused' }); Text = $txt; Reason = ($bad -join '; '); After = @{ created = $made.Count; waiting = $wait.Count; failed = $bad.Count; names = $made } }
}

function Join-EpsTgtMoveSlots {
    <# PURE. 2.1.138 ONE-PATCH-1 (agreed with Invardia 2026-12-15): the slots of a move in the order they are written - the EXCLUDE side first,
       always - and every slot of ONE Conditional Access policy joined to its first item (Also), so they are ONE change: one backup, one
       PATCH, one read back, and never a policy that is half switched. Intune objects stay one slot at a time. #>
    param([object[]]$Items = @())
    $all = @($Items | Where-Object { $_.Kind -in 'CA', 'Intune' })
    # the objects in the plan's order; within each one the exclude side first
    $todo = @(foreach ($k0 in @($all | ForEach-Object { "$($_.Kind)|$($_.TargetId)".ToLowerInvariant() } | Select-Object -Unique)) { $of = @($all | Where-Object { "$($_.Kind)|$($_.TargetId)".ToLowerInvariant() -eq $k0 }); @($of | Where-Object { "$($_.Slot)" -eq 'exclude' }) + @($of | Where-Object { "$($_.Slot)" -ne 'exclude' }) })
    $first = @{}
    @(foreach ($it in $todo) {
        $k = "$($it.TargetId)".ToLowerInvariant()
        if ($it.Kind -eq 'CA' -and $first[$k]) { $first[$k].Also.Add($it); $first[$k].Text = "$($first[$k].Text); $($it.Text)"; continue }
        $c = @{}; foreach ($n in @($it.Keys)) { $c[$n] = $it[$n] }; $c.Also = [System.Collections.Generic.List[object]]::new(); if ($it.Kind -eq 'CA') { $first[$k] = $c }
        $c })
}

function Get-EpsTgtMoveStopText {
    # PURE. 2.1.159: a move of one policy or object that stops on the way always says what is moved, what was accepted and is not shown yet, what is prepared, where it stopped
    # and what is not moved
    param([string[]]$Done = @(), [string[]]$Lag = @(), [string[]]$Wait = @(), [string[]]$All = @(), [string]$At, [string]$Why, [string]$Word = 'Switched and read back', [string[]]$Unsure = @(), [string]$State = '')
    # -State (different | unsure): the step it stopped at was sent - it has its own group, never "Not moved"; with nothing before it the words of the state come first
    $had = @(@($Done) + @($Lag) + @(if ($State) { $At }) | Where-Object { $_ }); $lead = if ($State) { "$($script:EpsTgtStateLead[$State])." }; $front = $lead -and -not (@($Done).Count + @($Lag).Count + @($Wait).Count)
    if ($front -and "$Why".StartsWith($lead, [StringComparison]::Ordinal)) { $Why = "$Why".Substring($lead.Length).Trim() }; $left = @($All | Where-Object { $x = $_; $x -and $had -cnotcontains $x -and -not @($Wait | Where-Object { $_ -and $_.StartsWith($x, [StringComparison]::Ordinal) }).Count })
    "$(if ($front) { "$lead " })$(if (@($Done).Count) { "$Word`: $($Done -join '; '). " })$(if (@($Lag).Count) { "Accepted, not shown yet: $($Lag -join '; '). " })$(if (@($Wait).Count) { "Prepared: $($Wait -join '; '). " })Stopped at $At`: $("$Why".TrimEnd('.')).$(if (@($Unsure).Count) { " Intune did not answer clearly for $($Unsure -join '; '), so it is not certain: both groups may be assigned." })$(if ($State) { " $(if ($State -eq 'different') { 'Accepted, but different' } else { 'Not certain' }): $At." })$(if ($left.Count) { " Not moved: $($left -join '; ')." })"
}

function Get-EpsTgtMoveEnd {
    # PURE. 2.1.160: how a move of one policy or object ended, as data: each of its groups (-All) with what became of it - moved, notShown (accepted, not shown
    # yet), unsure (no clear answer), different, prepared, left (not moved) - and -Why it stopped. The page reads this, not the sentence
    param([string[]]$All = @(), [string[]]$Done = @(), [string[]]$Lag = @(), [string[]]$Wait = @(), [string[]]$Unsure = @(), [string]$At = '', [string]$Why = '', [string]$State = '')
    $parts = @(foreach ($n in @($All | Where-Object { $_ })) {
        $s = if ($Done -ccontains $n) { 'moved' } elseif ($Unsure -ccontains $n) { 'unsure' } elseif ($Lag -ccontains $n) { 'notShown' } elseif ($State -and $n -ceq $At) { $State }
             elseif (@($Wait | Where-Object { $_ -and $_.StartsWith($n, [StringComparison]::Ordinal) }).Count) { 'prepared' } else { 'left' }
        @{ n = $n; s = $s } })
    # 2.1.161: short = the one plain line the page says after the policy's name (never the policy and its groups again)
    @{ parts = $parts; why = $Why; short = $(if ("$Why$State") { Get-EpsTgtMoveShort -Why $Why -State $State } else { '' }) }
}

function Get-EpsTgtMoveLagText {
    # PURE. 2.1.159: the first words of a move's answer for what Intune accepted and does not show yet (the words of the state come before the names: a long answer is cut at
    # its end); -Unsure: those Intune did not answer clearly
    param([string[]]$Lag = @(), [string[]]$Unsure = @())
    $sure = @($Lag | Where-Object { $_ -and $Unsure -cnotcontains $_ })
    "$(if (@($Unsure).Count) { "$script:EpsIntuneUnclearText It is about: $($Unsure -join '; '). " })$(if ($sure.Count) { "$script:EpsIntuneNotShownText It is about: $($sure -join '; '). " })"
}

function Get-EpsTgtLinksState {
    <# SQL READ. 2.1.161 SWITCH-TRUTH-1 (owner 2026-12-20: "people must have 100% updated view in such a critical move or they make decission on wrong data"): when the
       policies (Intune objects) of a package and their groups were last read from the tenant, whether that read went well, and whether a read of them runs now
       (a "Read the policies again" of the switch, or the sync). -ExceptRequestId (2.1.161 review, the engine's own read request): only a read that RUNS and was
       asked for before that one counts - never itself, never a later one (two at once: the earlier one reads, the later one returns it).
       2.1.161 review N1: a running TargetingSync counts only while its own read of this package's part is due (its last good read older than
       $script:EpsTgtSnapshotHours h, or none) - otherwise that run does not read the policies, and a read now goes ahead (the read-start stamp keeps the
       two side by side safe).
       -> [ordered]@{ readAtUtc; ok; reading; startedUtc } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [ValidateSet('CA', 'Intune')][string]$Package = 'CA', [string]$ExceptRequestId = '')
    $iso = { param($v) if ($v -and $v -isnot [DBNull]) { [datetime]::SpecifyKind([datetime]$v, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") } }
    $part = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $(if ($Package -eq 'CA') { 'ca' } else { 'intune' }) } -Query 'SELECT LastRunUtc, Result FROM eps.TgtSyncState WHERE Part = @p' } catch { @() })[0]
    $run = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ k = $Package; x = "$ExceptRequestId"; p = $(if ($Package -eq 'CA') { 'ca' } else { 'intune' }); h = $(if ($script:EpsTgtSnapshotHours) { [int]$script:EpsTgtSnapshotHours } else { 4 }) } -Query @"
SELECT TOP (1) x.StartedUtc FROM (
  SELECT r.RequestedAtUtc AS StartedUtc FROM eps.JobRequest r WHERE r.Job = N'Config' AND r.Status IN (N'Pending', N'Dispatched', N'Running') AND r.RequestedAtUtc > DATEADD(MINUTE, -30, SYSUTCDATETIME()) AND ISJSON(r.Scope) = 1 AND JSON_VALUE(r.Scope, '$.path') = N'/api/targeting/links/read' AND JSON_VALUE(r.Scope, '$.body.package') = @k
    AND (@x = N'' OR (r.Status = N'Running' AND r.RequestId <> TRY_CONVERT(UNIQUEIDENTIFIER, @x) AND EXISTS (SELECT 1 FROM eps.JobRequest o WHERE o.RequestId = TRY_CONVERT(UNIQUEIDENTIFIER, @x) AND (r.RequestedAtUtc < o.RequestedAtUtc OR (r.RequestedAtUtc = o.RequestedAtUtc AND r.RequestId < o.RequestId)))))
  UNION ALL SELECT StartedAtUtc FROM eps.Run WHERE Job = N'TargetingSync' AND Status = N'Running' AND StartedAtUtc > DATEADD(HOUR, -2, SYSUTCDATETIME())
    AND NOT EXISTS (SELECT 1 FROM eps.TgtSyncState s WHERE s.Part = @p AND s.Result = N'ok' AND s.LastRunUtc > DATEADD(HOUR, -@h, SYSUTCDATETIME()))) x ORDER BY x.StartedUtc
"@ } catch { @() })[0]
    [ordered]@{ readAtUtc = $(if ($part) { & $iso $part.LastRunUtc }); ok = [bool]($part -and "$($part.Result)" -eq 'ok'); reading = [bool]$run; startedUtc = $(if ($run) { & $iso $run.StartedUtc }) }
}

function Get-EpsTgtMoveShort {
    # PURE. 2.1.161 (owner 2026-12-20 on a stop message that named the same policy and groups three times): the ONE plain line of why a policy did not move -
    # the page puts the policy's name before it
    param([string]$Why = '', [string]$State = '')
    $w = "$Why".Trim()
    if ($w -match '(?i)not changed \(Microsoft error, read back\)') { return 'not changed (Microsoft error, read back)' }
    if ($w -match '(?i)not known - read the policies again') { return 'not known - read the policies again' }
    if ($w -match '(?i)^the read-back differs from the plan') { return 'moved, but the read-back differs from the plan - look at it first' }
    if ($State -eq 'unsure') { return "$(if ($script:EpsTgtStateLead.unsure) { $script:EpsTgtStateLead.unsure } else { 'It is not certain whether this was changed' }) - read the policies again" }
    if ($State -eq 'different') { return "$(if ($script:EpsTgtStateLead.different) { $script:EpsTgtStateLead.different } else { 'Microsoft accepted the change, but shows something else' }) - look at it first" }
    # the first sentence of the reason (the reason never names the policy and its groups: the page names the policy)
    $w = @($w -split '(?<=\.)\s|;\s')[0].Trim().TrimEnd('.')
    if ($w.Length -gt 240) { $w = $w.Substring(0, 237) + '...' }
    if ($w) { "not moved: $w" } else { 'not moved' }
}

function Test-EpsTgtMovedReadBack {
    # PURE. 2.1.161: the read-back of ONE policy / object after its move against the plan. -Links: @(@{ Slot; GroupId }) as read back; -Pairs: @(@{ Slot; From; To }).
    # Each pair's slot holds the group it goes to and no longer the one it leaves -> @{ Ok; Why }
    param([object[]]$Links = @(), [object[]]$Pairs = @())
    $bad = @(foreach ($p in @($Pairs | Where-Object { $_ })) {
        $sl = "$($p.Slot)".ToLowerInvariant(); $in = @($Links | Where-Object { $_ -and "$($_.Slot)".ToLowerInvariant() -eq $sl } | ForEach-Object { "$($_.GroupId)".ToLowerInvariant() })
        $hasTo = $in -contains "$($p.To)".ToLowerInvariant(); $hasFrom = $in -contains "$($p.From)".ToLowerInvariant()
        if (-not $hasTo -or $hasFrom) { "$sl $(if ($hasTo) { 'holds both the old and the new group' } elseif ($hasFrom) { 'still holds the old group' } else { 'holds neither the old nor the new group' })" } })
    @{ Ok = -not $bad.Count; Why = $(if ($bad.Count) { "the read-back differs from the plan: $($bad -join '; ')" } else { '' }) }
}

function Sync-EpsTgtMovedTarget {
    <# ENGINE. 2.1.161 SWITCH-TRUTH-1 (owner 2026-12-20: "after each move, it must read back and cache the result before moving"): right after ONE policy / Intune
       object was moved - read it back from Graph beta, store that read-back as EPS's stored copy (Save-EpsTgtCaPolicySnap / Save-EpsTgtIntuneObjectSnap), compare
       it with the plan (Test-EpsTgtMovedReadBack). Not Ok = the run stops there. A read that fails stores nothing and is "not known". -NoCompare: stored only
       (Intune accepted it and does not show it yet). -> @{ Ok; Why; Stored } #>
    # 2.1.161 review (both reviewers, a false "different" after a move):
    #   -ReadBack (CA): the body the policy edit itself read back and checked (the CA edit, EPS-CaWrite.ps1) - stored and compared as it is, with NO second GET (a second
    #     read a moment later can still show the policy as it was). Without it (never on the move path) the policy is read once.
    #   a failed SQL store is said on its own (Note, StoreFailed): the move IS read back and as planned - "moved; the stored copy is not updated - read again",
    #     never "not certain" about the move.
    #   -NoCompare on Intune ("accepted, not shown yet"): nothing is read or stored - that read would store the object as it was; the next read stores it.
    # -> @{ Ok; Read; Stored; StoreFailed; Why; Note }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('CA', 'Intune')][string]$Kind, [Parameter(Mandatory)][string]$TargetId, [string]$TargetType,
          [object[]]$Pairs = @(), [switch]$NoCompare, $ReadBack, [scriptblock]$Log = { param($l, $m) })
    if ($NoCompare -and $Kind -eq 'Intune') { return @{ Ok = $true; Read = $false; Stored = $false; StoreFailed = $false; Why = ''; Note = '' } }
    $links = @(); $pol = $null; $as = @()
    try {
        if ($Kind -eq 'CA') {
            $pol = if ($ReadBack) { $ReadBack } else { Get-EpsCaLivePolicy -PolicyId $TargetId }
            if (-not $pol) { return @{ Ok = $false; Read = $false; Stored = $false; StoreFailed = $false; Note = ''; Why = 'not known - read the policies again (the policy could not be read back: it is not found)' } }
            $links = @(foreach ($s in 'include', 'exclude') { foreach ($g in @($pol.conditions.users."$($s)Groups")) { if ("$g") { @{ Slot = $s; GroupId = "$g" } } } })
        } else {
            $col = $script:EpsTgtIntuneCollections[$TargetType]
            if (-not $col) { return @{ Ok = $false; Read = $false; Stored = $false; StoreFailed = $false; Note = ''; Why = "not known - read the policies again ($TargetType is not an Intune object type EPS can read back)" } }
            $as = @(Invoke-EpsGraph -Path "$($col.Path)/$TargetId/assignments" -All)
            $links = @($as | Where-Object { $_ } | ForEach-Object { $t0 = ConvertTo-EpsTgtAssignmentTuple $_; if ($t0.GroupId) { @{ Slot = "$($t0.Role)"; GroupId = "$($t0.GroupId)" } } })
        }
    } catch {
        $w = ((("$($_.Exception.Message)") -split "`n")[0]).Trim()
        & $Log 'Warning' "read back: $w"
        return @{ Ok = $false; Read = $false; Stored = $false; StoreFailed = $false; Note = ''; Why = "not known - read the policies again (the read-back could not be read: $w)" }
    }
    $stored = $true; $note = ''
    try { if ($Kind -eq 'CA') { [void](Save-EpsTgtCaPolicySnap -ConnectionString $ConnectionString -Policy $pol) } else { [void](Save-EpsTgtIntuneObjectSnap -ConnectionString $ConnectionString -ObjectId $TargetId -Assignments $as) } }
    catch { $stored = $false; $note = 'moved; the stored copy is not updated - read again'; & $Log 'Warning' "store the read-back: $((("$($_.Exception.Message)") -split "`n")[0])" }
    if ($NoCompare) { return @{ Ok = $true; Read = $true; Stored = $stored; StoreFailed = -not $stored; Why = ''; Note = $note } }
    $c = Test-EpsTgtMovedReadBack -Links $links -Pairs $Pairs
    @{ Ok = $c.Ok; Read = $true; Stored = $stored; StoreFailed = -not $stored; Why = "$($c.Why)"; Note = $(if ($c.Ok) { $note } else { '' }) }
}

function Get-EpsTgtMoveReadBackBody {
    # 2.1.161 review: the body the CA edit of THIS policy read back and checked just now ($script:EpsCaEditReadBack, set by the CA edit in EPS-CaWrite.ps1) - $null for
    # another policy, for Intune, or when the edit did not read it back
    param([string]$Kind, [string]$TargetId)
    $rb = $script:EpsCaEditReadBack
    if ($Kind -ne 'CA' -or -not $rb -or "$($rb.PolicyId)" -ne "$TargetId".ToLowerInvariant()) { return $null }
    $rb.Policy
}

function Invoke-EpsTgtMoveGranted {
    <# ENGINE. 2.1.148 INTUNE-LIST-CONFIRM-1 - SECURITY CHANGE, reviewed as one. A person confirms the switch of the Intune objects of a list in one click; the
       right does not change: each object comes as its OWN signed request of a SuperAdmin, bound to what the list showed (-Expected of that object, checked by the
       caller), and gets its OWN write grant here - one change, one right, for a limited time that starts now, used once (Invoke-EpsTgtWebIntuneGrant, the same
       check of who may record it, the same second approver, the same journal row). Nothing is granted for an object that is not in this request. The engine holds
       no standing Intune right: without it the write is not made, and it is said. -> the switch's answer #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$ObjectId, [Parameter(Mandatory)][string]$FromGroupId, [Parameter(Mandatory)][string]$ToGroupId, $Confirmation, $Answer)
    $cs = $Ctx.Ctx.ConnectionString
    $sid = Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ t = $ObjectId; f = $FromGroupId; g = $ToGroupId; w = "$($Ctx.Caller.identity)" } -Query "SELECT TOP 1 SwitchId FROM eps.TgtSwitch WHERE TargetKind = N'Intune' AND TargetId = @t AND FromObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @f) AND ToObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g) AND Status = N'NeedsDelegation' AND RequestedBy = @w ORDER BY SwitchId DESC"
    if (-not $sid -or $sid -is [DBNull]) { return $Answer }   # it waits for something else (a second approver): as it is
    $r = Invoke-EpsTgtWebIntuneGrant -Ctx $Ctx -SwitchId "$sid" -Minutes 60 -Confirmation $Confirmation
    if ("$($r.Result)" -eq 'pending') { return @{ Result = 'refused'; Reason = "Entra Policy Suite has no right to change Intune right now. $(if ($r.Reason) { $r.Reason } else { $r.Text })" } }
    $r
}

function Invoke-EpsTgtMoveMigrate {
    <# ENGINE (POST /api/targeting/move/migrate, a SuperAdmin's signed request) - "Use EPS groups ..." on ONE Conditional Access
       policy or Intune object (-PolicyId, -TargetKind): the plan again (-Expected: every slot checked by its switch preview and the
       break-glass guard), then ONE slot at a time through the EXISTING switch path (Invoke-EpsTgtWebSwitch: the roles, the switch
       rules on the members read LIVE, the policy's backup, ONE PATCH, the read back; Intune: prepared under its per-change write
       grant). A policy switched earlier in this run is previewed again from its fresh record before its next slot. Stops at the
       first problem; what was switched stays switched (Roll back in its Actions menu puts it back).
       MIGRATE-PER-POLICY-ONLY-1 (owner 2026-12-09: "i have not accepted any migration and it will alwats be per policy"): no
       -PolicyId = refused; the bulk migrate of every policy of the groups and its one-click rollback are gone (2.1.116). #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string[]]$GroupObjectIds, [Parameter(Mandatory)][string]$Expected, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" }, [string]$PolicyId,
          [ValidateSet('CA', 'Intune')][string]$TargetKind = 'CA', [switch]$Grant, [switch]$PackageSwitch)   # -Grant: INTUNE-LIST-CONFIRM-1; -PackageSwitch: the Groups page's switch of the package (review A1)
    # -PolicyId (CA-MOVE-ACTION-1, 2.1.110; required since 2.1.116): only that Conditional Access policy's slots (the plan was made the same way)
    # -TargetKind Intune (2.1.111 CA-USE-EPS-GROUPS-1): -PolicyId is an Intune object - only its slots
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a migrate runs only in the engine, from a signed request' } }
    if (-not "$PolicyId".Trim()) { return @{ Result = 'refused'; Reason = 'moving to the EPS-assigned groups is done per policy or Intune object (its Actions menu: Use EPS-assigned groups ...)' } }
    if ("$($Ctx.Role)" -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'moving Conditional Access policies and Intune assignments needs the Entra Policy Suite SuperAdmin role' } }

    $mode0 = $script:EpsTgtModeTo; $script:EpsTgtModeTo = @{ $TargetKind = 'EpsAssigned' }   # 2.1.148: checked against the mode it goes to
    try {
    $cs = $Ctx.Ctx.ConnectionString
    $pl = Get-EpsTgtMovePlan -ConnectionString $cs -Step 'migrate' -GroupObjectIds $GroupObjectIds -PolicyId $PolicyId -TargetKind $TargetKind -Live -PackageSwitch:$PackageSwitch
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    if ("$Expected" -ne "$($pl.Expected)") { return @{ Result = 'changed'; Reason = 'the policies or groups are not as in your plan any more - open the plan again' } }
    $touched = @{}; $done = [System.Collections.Generic.List[string]]::new(); $wait = [System.Collections.Generic.List[string]]::new(); $lagM = [System.Collections.Generic.List[string]]::new(); $unsM = [System.Collections.Generic.List[string]]::new()   # $lagM: accepted, not shown yet; $unsM: of those, the ones Intune did not answer clearly
    $notes = [System.Collections.Generic.List[string]]::new()   # 2.1.161: moved although Microsoft answered with an error (the read-back shows it)
    $slots = @(Join-EpsTgtMoveSlots -Items @($pl.Items))
    $endM = { param($at0 = '', $why0 = '', $state0 = '') Get-EpsTgtMoveEnd -All @($slots | ForEach-Object { "$($_.Text)" }) -Done $done -Lag $lagM -Wait $wait -Unsure $unsM -At $at0 -Why $why0 -State $state0 }
    $stopAt = { param($it, $why0, $state0 = '') @{ State = "$state0"; NotShown = [bool]$lagM.Count; End = (& $endM "$($it.Text)" "$why0" "$state0"); Result = $(if ($done.Count -or $wait.Count -or $lagM.Count) { 'partial' } else { 'refused' }); Text = "$(Get-EpsTgtMoveStopText -Done $done -Unsure $unsM -Lag $lagM -Wait $wait -All @($slots | ForEach-Object { "$($_.Text)" }) -At "$($it.Text)" -Why $why0 -State "$state0")$(if (-not $state0) { " Roll back in the Actions menu of the $(if ($TargetKind -eq 'Intune') { 'object' } else { 'policy' }) puts it back." })"; Reason = "$($it.Text): $why0" } }
    foreach ($it in $slots) {
        $exp = $it.Expected
        if ($touched["$($it.Kind)|$($it.TargetId)"]) {
            $tt = if ($it.Kind -eq 'Intune') { Get-EpsTgtWebIntuneType "$((Get-EpsTgtWebLink -ConnectionString $cs -Kind $it.Kind -TargetId $it.TargetId -GroupObjectId $it.Group).TargetType)" } else { $null }
            $exp = "$((Get-EpsTgtSwitchPreview -ConnectionString $cs -Kind $it.Kind -TargetId $it.TargetId -TargetType $tt -Slot $it.Slot -FromGroupId $it.Group -ToGroupId $it.Twin -FromSnapshot).Expected)"
        }
        # framework GUARD-1.6: the break-glass guard on the policy as it would be - again right before its switch (and once more on the
        # LIVE policy inside the switch path, in the CA edit)
        if ($it.Kind -eq 'CA') { foreach ($s in @($it) + @($it.Also)) { $bg = Test-EpsTgtMoveBreakGlass -ConnectionString $cs -PolicyId $s.TargetId -Slot $s.Slot -FromGroupId $s.Group -ToGroupId $s.Twin -Live; if (-not $bg.Ok) { return (& $stopAt $it $bg.Text) } } }
        & $Log 'Info' "move: $($it.Text)"
        $tt0 = if ($it.Kind -eq 'Intune') { Get-EpsTgtWebIntuneType "$((Get-EpsTgtWebLink -ConnectionString $cs -Kind $it.Kind -TargetId $it.TargetId -GroupObjectId $it.Group).TargetType)" } else { $null }   # (for its read-back)
        $script:EpsCaEditReadBack = $null   # (only this move's own read-back is stored and compared)
        $r = Invoke-EpsTgtWebSwitch -Ctx $Ctx -TargetKind $it.Kind -TargetId $it.TargetId -GroupObjectId $it.Group -TwinObjectId $it.Twin -Expected $exp -Confirmation $Confirmation -Also @($it.Also | ForEach-Object { @{ From = $_.Group; To = $_.Twin } })
        if ($Grant -and $it.Kind -eq 'Intune' -and "$($r.Result)" -eq 'pending') { $r = Invoke-EpsTgtMoveGranted -Ctx $Ctx -ObjectId $it.TargetId -FromGroupId $it.Group -ToGroupId $it.Twin -Confirmation $Confirmation -Answer $r }
        $touched["$($it.Kind)|$($it.TargetId)"] = $true
        $res = "$($r.Result)"
        if ($res -eq 'ok') {
            # 2.1.161 SWITCH-TRUTH-1 (owner 2026-12-20: "after each move, it must read back and cache the result before moving"): read back from Graph beta, stored as
            # EPS's copy of this policy / object, compared with the plan - a read-back that fails or differs stops the run here; nothing after it moves
            $sy = Sync-EpsTgtMovedTarget -ConnectionString $cs -Kind $it.Kind -TargetId $it.TargetId -TargetType $tt0 -Pairs @(@($it) + @($it.Also) | ForEach-Object { @{ Slot = "$($_.Slot)"; From = "$($_.Group)"; To = "$($_.Twin)" } }) -NoCompare:($r.NotShown -eq $true) -ReadBack (Get-EpsTgtMoveReadBackBody -Kind $it.Kind -TargetId $it.TargetId) -Log $Log
            if ($r.NotShown -eq $true) { $lagM.Add($it.Text); if ($r.Unclear -eq $true) { $unsM.Add($it.Text) }; continue }
            if (-not $sy.Ok) { $x = & $stopAt $it "$($sy.Why)" $(if ($sy.Read) { 'different' } else { 'unsure' }); if ($x.Result -eq 'refused') { $x.Result = 'failed' }; return $x }   # it was written: never "not changed"
            $done.Add($it.Text); if ("$($r.Reason)" -match 'read-back shows the change is there') { $notes.Add("$($it.Text): $($r.Reason)") }; if ($sy.Note) { $notes.Add("$($it.Text): $($sy.Note)") }; continue
        }
        if ($res -eq 'pending') { $wait.Add("$($it.Text) ($($r.Text))"); continue }
        $x = & $stopAt $it "$(if ($r.Reason) { $r.Reason } else { $r.Text })" "$($r.State)"
        if (-not ($done.Count -or $wait.Count -or $lagM.Count) -and $res -notin 'changed', 'refused') { $x.Result = 'failed' }
        return $x
    }
    @{ Result = 'ok'; Text = "$(Get-EpsTgtMoveLagText -Lag $lagM -Unsure $unsM)$(if ($done.Count) { "Switched and read back: $($done -join '; '). " })$(if ($notes.Count) { "$($notes -join '. '). " })$(if ($wait.Count) { "Prepared (Intune is written under its write grant): $($wait -join '; '). " })Each policy was backed up before its change. Next: pause the Entra dynamic groups once nothing uses them."; NotShown = [bool]$lagM.Count; End = $(if ($lagM.Count) { & $endM }); After = @{ switched = $done.Count; prepared = $wait.Count } }
    } finally { $script:EpsTgtModeTo = $mode0 }
}

function Invoke-EpsTgtMoveBack {
    <# ENGINE (POST /api/targeting/move/back, a SuperAdmin's signed request) - 2.1.111 CA-USE-EPS-GROUPS-1, "Use Entra dynamic groups ..." on
       ONE Conditional Access policy or Intune object (-PolicyId, -TargetKind): the plan again (-Expected: Get-EpsTgtMovePlan -Step back),
       then ONE slot at a time through the EXISTING switch path (Invoke-EpsTgtWebSwitch: Assigned -> its Dynamic twin, the switch rules on
       the members read LIVE, the backup, ONE PATCH / assign, the read back; the break-glass guard on the CA policy as it would be). #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string[]]$GroupObjectIds, [Parameter(Mandatory)][string]$Expected, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" },
          [Parameter(Mandatory)][string]$PolicyId, [ValidateSet('CA', 'Intune')][string]$TargetKind = 'CA', [switch]$Grant, [switch]$PackageSwitch)   # -Grant: INTUNE-LIST-CONFIRM-1; -PackageSwitch: the Groups page's switch of the package (review A1)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a switch back runs only in the engine, from a signed request' } }
    if ("$($Ctx.Role)" -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'switching Conditional Access policies and Intune assignments back to the Entra dynamic groups needs the Entra Policy Suite SuperAdmin role' } }

    $mode0 = $script:EpsTgtModeTo; $script:EpsTgtModeTo = @{ $TargetKind = 'EntraDynamic' }   # 2.1.148: checked against the mode it goes to
    try {
    $cs = $Ctx.Ctx.ConnectionString
    $pl = Get-EpsTgtMovePlan -ConnectionString $cs -Step 'back' -GroupObjectIds $GroupObjectIds -PolicyId $PolicyId -TargetKind $TargetKind -Live -PackageSwitch:$PackageSwitch
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    if ("$Expected" -ne "$($pl.Expected)") { return @{ Result = 'changed'; Reason = 'the policy or its groups are not as in your plan any more - open the plan again' } }
    # 2.1.148: a group with a paused rule has old members - the switch starts the rule again itself (a person asked for these groups)
    $psd = @(@(Invoke-EpsSql -ConnectionString $cs -Parameters @{ j = (ConvertTo-Json -InputObject @($pl.Items | ForEach-Object { "$($_.To)" } | Where-Object { $_ } | Select-Object -Unique) -Compress) } -Query "SELECT CONVERT(NVARCHAR(40), ObjectId) AS PausedId FROM eps.TgtGroupSnap WHERE GroupType = N'Dynamic' AND ProcessingState = N'Paused' AND ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))") | ForEach-Object { "$($_.PausedId)" } | Where-Object { $_ })
    if ($psd.Count) {
        $rs = Invoke-EpsTgtGroupPause -ConnectionString $cs -GroupObjectIds $psd -State 'On' -Expected 'the switch' -Actor "$($Ctx.Caller.identity)" -ActorObjectId "$($Ctx.Caller.objectId)" -AppRole "$($Ctx.Role)" -Reason 'the package switches to these groups' -Confirmation $Confirmation -Log $Log
        if ("$($rs.Result)" -ne 'ok') { return @{ Result = 'refused'; Reason = "the rule of the new group is paused and could not be started: $($rs.Reason)" } }
    }
    $touched = $false; $done = [System.Collections.Generic.List[string]]::new(); $wait = [System.Collections.Generic.List[string]]::new(); $lagM = [System.Collections.Generic.List[string]]::new(); $unsM = [System.Collections.Generic.List[string]]::new()   # $lagM: accepted, not shown yet; $unsM: of those, the ones Intune did not answer clearly
    $notes = [System.Collections.Generic.List[string]]::new()   # 2.1.161: moved although Microsoft answered with an error (the read-back shows it)
    $slots = @(Join-EpsTgtMoveSlots -Items @($pl.Items)); $stopT = { param($it, $why0, $state0 = '') Get-EpsTgtMoveStopText -State "$state0" -Done $done -Unsure $unsM -Lag $lagM -Wait $wait -All @($slots | ForEach-Object { "$($_.Text)" }) -At "$($it.Text)" -Why $why0 -Word 'Switched back and read back' }
    $endB = { param($at0 = '', $why0 = '', $state0 = '') Get-EpsTgtMoveEnd -All @($slots | ForEach-Object { "$($_.Text)" }) -Done $done -Lag $lagM -Wait $wait -Unsure $unsM -At $at0 -Why $why0 -State $state0 }
    foreach ($it in $slots) {
        $exp = $it.Expected
        if ($touched) {
            $tt = if ($it.Kind -eq 'Intune') { Get-EpsTgtWebIntuneType "$((Get-EpsTgtWebLink -ConnectionString $cs -Kind $it.Kind -TargetId $it.TargetId -GroupObjectId $it.From).TargetType)" } else { $null }
            $exp = "$((Get-EpsTgtSwitchPreview -ConnectionString $cs -Kind $it.Kind -TargetId $it.TargetId -TargetType $tt -Slot $it.Slot -FromGroupId $it.From -ToGroupId $it.To -FromSnapshot).Expected)"
        }
        if ($it.Kind -eq 'CA') { foreach ($s in @($it) + @($it.Also)) { $bg = Test-EpsTgtMoveBreakGlass -ConnectionString $cs -PolicyId $s.TargetId -Slot $s.Slot -FromGroupId $s.From -ToGroupId $s.To -Live; if (-not $bg.Ok) { return @{ Result = $(if ($done.Count -or $wait.Count -or $lagM.Count) { 'partial' } else { 'refused' }); Text = (& $stopT $it "$($bg.Text)"); NotShown = [bool]$lagM.Count; End = (& $endB "$($it.Text)" "$($bg.Text)"); Reason = "$($it.Text): $($bg.Text)" } } } }
        & $Log 'Info' "back: $($it.Text)"
        $tt0 = if ($it.Kind -eq 'Intune') { Get-EpsTgtWebIntuneType "$((Get-EpsTgtWebLink -ConnectionString $cs -Kind $it.Kind -TargetId $it.TargetId -GroupObjectId $it.From).TargetType)" } else { $null }   # (for its read-back)
        $script:EpsCaEditReadBack = $null   # (only this move's own read-back is stored and compared)
        $r = Invoke-EpsTgtWebSwitch -Ctx $Ctx -TargetKind $it.Kind -TargetId $it.TargetId -GroupObjectId $it.From -TwinObjectId $it.To -Expected $exp -Confirmation $Confirmation -Also @($it.Also | ForEach-Object { @{ From = $_.From; To = $_.To } })
        if ($Grant -and $it.Kind -eq 'Intune' -and "$($r.Result)" -eq 'pending') { $r = Invoke-EpsTgtMoveGranted -Ctx $Ctx -ObjectId $it.TargetId -FromGroupId $it.From -ToGroupId $it.To -Confirmation $Confirmation -Answer $r }
        $touched = $true
        $res = "$($r.Result)"
        if ($res -eq 'ok') {
            # 2.1.161 SWITCH-TRUTH-1: read back, stored as EPS's copy, compared with the plan - before anything else moves
            $sy = Sync-EpsTgtMovedTarget -ConnectionString $cs -Kind $it.Kind -TargetId $it.TargetId -TargetType $tt0 -Pairs @(@($it) + @($it.Also) | ForEach-Object { @{ Slot = "$($_.Slot)"; From = "$($_.From)"; To = "$($_.To)" } }) -NoCompare:($r.NotShown -eq $true) -ReadBack (Get-EpsTgtMoveReadBackBody -Kind $it.Kind -TargetId $it.TargetId) -Log $Log
            if ($r.NotShown -eq $true) { $lagM.Add($it.Text); if ($r.Unclear -eq $true) { $unsM.Add($it.Text) }; continue }
            if ($sy.Ok -and $sy.Note) { $notes.Add("$($it.Text): $($sy.Note)") }
            if (-not $sy.Ok) { $st0 = $(if ($sy.Read) { 'different' } else { 'unsure' }); return @{ Result = $(if ($done.Count -or $wait.Count -or $lagM.Count) { 'partial' } else { 'failed' }); State = $st0; Text = (& $stopT $it "$($sy.Why)" $st0); NotShown = [bool]$lagM.Count; End = (& $endB "$($it.Text)" "$($sy.Why)" $st0); Reason = "$($it.Text): $($sy.Why)" } }
            $done.Add($it.Text); if ("$($r.Reason)" -match 'read-back shows the change is there') { $notes.Add("$($it.Text): $($r.Reason)") }; continue
        }
        if ($res -eq 'pending') { $wait.Add("$($it.Text) ($($r.Text))"); continue }
        $why0 = "$(if ($r.Reason) { $r.Reason } else { $r.Text })"
        return @{ Result = $(if ($done.Count -or $wait.Count -or $lagM.Count) { 'partial' } elseif ($res -in 'changed', 'refused') { $res } else { 'failed' }); State = "$($r.State)"; Text = (& $stopT $it $why0 "$($r.State)"); NotShown = [bool]$lagM.Count; End = (& $endB "$($it.Text)" $why0 "$($r.State)"); Reason = "$($it.Text): $why0" }
    }
    @{ Result = 'ok'; Text = "$(Get-EpsTgtMoveLagText -Lag $lagM -Unsure $unsM)$(if ($done.Count) { "Switched back to the Entra dynamic groups and read back: $($done -join '; '). " })$(if ($notes.Count) { "$($notes -join '. '). " })$(if ($wait.Count) { "Prepared (Intune is written under its write grant): $($wait -join '; '). " })It was backed up before the change."; NotShown = [bool]$lagM.Count; End = $(if ($lagM.Count) { & $endB }); After = @{ switchedBack = $done.Count; prepared = $wait.Count } }
    } finally { $script:EpsTgtModeTo = $mode0 }
}

# ---- 2.1.111 INTUNE-STAGES-1 (owner 2026-12-09: "i'm missing the same action opportunity in intune with pilot, switch to other groups etc" /
# "does the intune package not support pilot 1,2,3 - then we need to create that support similar to ca"): an Intune object's include
# assignment moved to a stage (Pilot1 / Pilot2 / Pilot3 = the Intune package's ring-set groups; Prod = an Intune Prod include group the
# person picks), or a group unassigned. SQL only (the web's plan AND the shape the engine checks again); the write is the EXISTING
# Intune assign request (New-EpsTgtIntuneAssignRequest, now with -Remove): the per-change write grant, the live read, the backup of
# the assignments, ONE assign, the read back (2.1.159: nothing is put back by itself).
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
    $out = @{ Ok = $false; Reasons = $why; Warnings = $warn; Name = ''; ObjectType = ''; Add = $null; Remove = @(); Kept = @(); Needs = $null; Intent = ''; FilterId = ''; FilterMode = ''; Losing = @(); LosingCount = 0; LeavesNone = $false; IntuneHash = ''; Expected = ''; Deploy = $null }
    if (Test-EpsTgtIntuneDefault $ObjectId) { $why.Add($script:EpsTgtIntuneDefaultWhy); return $out }   # 2.1.146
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
        # 2.1.146 DEPLOY-READY-1 (gap walk row 25): the stage group has the chosen prefix and the chosen type - never the type or the name
        # of the group the object uses today
        $want = Get-EpsTgtChosenType -ConnectionString $ConnectionString -Package 'Intune'; $npx = "$((Get-EpsTgtPrefixes -ConnectionString $ConnectionString -Package 'Intune').Target)"
        $to = $null; $needDef = ''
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
                $needDef = "$defId"
                if ($want) { $want = Get-EpsWantedGroupType -Definition $c.Definitions["$defId"] -GroupType $(if ($want -eq 'Assigned') { 'EpsAssigned' } else { 'EntraDynamic' }) }
                $to = if ($want) { Select-EpsTgtOfType -Groups $gs -Type $want -Prefix $npx -NewOnly }
                if (-not $to -and $want) { $out.Needs = [ordered]@{ kind = 'create'; package = 'Intune'; definitionId = "$defId"; types = @($want); label = "the $sw group" }; $why.Add("needs: the $sw group (definition $defId) - it is not made yet: create it first") }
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
            if ($sets0.Count -gt 1) { $why.Add("the groups it replaces have different intents or assignment filters ($(@($rmRows | ForEach-Object { "$(& $nm $_): $(if (& $sv $_.Intent) { "intent $(& $sv $_.Intent)" } else { 'no intent' }), $(if (& $sv $_.FilterId) { "filter $(& $sv $_.FilterId) ($(& $sv $_.FilterMode))" } else { 'no filter' })" }) -join '; ')) - move them one at a time (Unassign, then Assign to a group)") }
            elseif ($sets0.Count -eq 1) { $p0 = "$($sets0[0])".Split('|'); $out.Intent = $p0[0]; $out.FilterId = $p0[1]; $out.FilterMode = $p0[2] }
            if ($out.Intent -eq 'uninstall') { $why.Add('the groups it replaces UNINSTALL this app - an uninstall assignment is never moved to a stage; change it by hand') }
            if ($isApp -and $out.Add -and -not $out.Intent -and -not $sets0.Count) { $why.Add('an app assignment needs its intent: no stage group is replaced to take it from - use Assign to a group (the intent picked there)') }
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
    # the three things, for the group that comes in or the stage's group that is not there yet; an unassign never asks
    if (-not $Unassign -and ($out.Add -or -not $to)) {
        $rdy = Get-EpsTgtIntuneReady -ConnectionString $ConnectionString -Groups @(if ($out.Add) { @{ GroupId = $out.Add.Id; Role = 'include' } } elseif ($needDef) { @{ DefinitionId = $needDef; Role = 'include' } })
        $out.Deploy = ConvertTo-EpsTgtDeployView $rdy
        if (-not $rdy.Ok -and -not ($out.Needs -and $rdy.PrefixChosen -and $rdy.TypeChosen)) { $why.Insert(0, "$($rdy.Reason)") }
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
    $checks.Add((& $check 'info' 'Backup and read back' 'the assignments are read live, backed up before the change, written in ONE assign and read back. If Intune shows something else then, it is said with the names, and nothing is put back by itself. Intune is written only under a write right granted for this one change; "Roll back the last change" puts the backup back.'))
    $objs = @(@(if ($pl.Add) { [ordered]@{ name = "$($pl.Add.Name)"; before = 'not assigned'; after = 'included'; note = $(if ($un) { '' } else { "the $sw group" }) } }) + @($pl.Remove | ForEach-Object { [ordered]@{ name = "$($_.Name)"; before = "$($_.Slot)d"; after = 'not assigned'; note = '' } }))
    $people = @($pl.Losing | ForEach-Object { [ordered]@{ name = "$_"; type = ''; change = 'loses it'; what = "$($pl.Name)" } })
    @{ Ok = ([bool]$pl.Ok -and $AppRole -eq 'SuperAdmin'); Reason = (@(@($pl.Reasons) + @(if ($AppRole -ne 'SuperAdmin') { 'a SuperAdmin moves stages and unassigns' })) -join '; '); Expected = "$($pl.Expected)"; Checks = @($checks); Objects = $objs; People = $people; Needs = $pl.Needs; Deploy = $pl.Deploy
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
    # 2.1.146 -WithObjectId: an older group of the SAME definition, any type: it is then the "Dynamic" side and -GroupObjectId the "Assigned" one
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId, [string]$WithObjectId)
    if (-not (Test-EpsTgtWebGuid $GroupObjectId)) { return @{ Ok = $false; Reason = 'the group' } }
    if ($WithObjectId -and -not (Test-EpsTgtWebGuid $WithObjectId)) { return @{ Ok = $false; Reason = 'the group to compare with' } }
    $me = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = "$GroupObjectId" } -Query 'SELECT CONVERT(NVARCHAR(36), ObjectId) AS Id, DisplayName, GroupType, DefinitionId, PackageId, MemberCount FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')[0]
    if (-not $me) { return @{ Ok = $false; Reason = 'the group is not in the last read' } }
    if (-not "$($me.DefinitionId)") { return @{ Ok = $false; Reason = 'the group has no definition, so it has no other group' } }
    $pair = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = "$($me.DefinitionId)" } -Query "SELECT CONVERT(NVARCHAR(36), ObjectId) AS Id, DisplayName, GroupType, MemberCount, SeenAtUtc FROM eps.TgtGroupSnap WHERE DefinitionId = @d AND Unmanaged = 0 AND GroupType IN (N'Dynamic', N'Assigned')")
    # 2.1.146: the group asked for, and its twin with the chosen prefix first
    $pxC = if ("$($me.PackageId)") { "$((Get-EpsTgtPrefixes -ConnectionString $ConnectionString -Package "$($me.PackageId)").Target)" } else { '' }
    $pick = { param($t) if ("$($me.GroupType)" -eq $t) { @($pair | Where-Object { "$($_.Id)" -ieq "$($me.Id)" })[0] } else { Select-EpsTgtOfType -Groups $pair -Type $t -Prefix $pxC } }
    $dyn = & $pick 'Dynamic'; $asg = & $pick 'Assigned'
    if ($WithObjectId) {
        $asg = @($pair | Where-Object { "$($_.Id)" -ieq $GroupObjectId })[0]; $dyn = @($pair | Where-Object { "$($_.Id)" -ieq $WithObjectId })[0]
        if (-not $dyn -or -not $asg) { return @{ Ok = $false; Reason = 'the two groups are not of the same definition' } }
    }
    if (-not $dyn -or -not $asg) { return @{ Ok = $false; Reason = "$($me.DisplayName) has no other group yet (an Entra dynamic group and an EPS-assigned group of the same definition)" } }
    $side = { param($g) [ordered]@{ objectId = "$($g.Id)".ToLowerInvariant(); name = "$($g.DisplayName)"; members = $(if ($g.MemberCount -is [int]) { [int]$g.MemberCount } else { $null }) } }
    $dm = @(Get-EpsTgtSnapMembers -ConnectionString $ConnectionString -GroupObjectId "$($dyn.Id)"); $am = @(Get-EpsTgtSnapMembers -ConnectionString $ConnectionString -GroupObjectId "$($asg.Id)")
    if ($WithObjectId) {
        if (-not (Get-EpsTgtOlderCompare -ConnectionString $ConnectionString -Pairs @(@{ A = $GroupObjectId; B = $WithObjectId })).Count) { return @{ Ok = $false; Reason = 'the member list of one of the two groups was not read together with its count - press Read the groups'; Dynamic = (& $side $dyn); Assigned = (& $side $asg) } }
        if ([int]$dyn.MemberCount -eq 0) { $dm = @() }; if ([int]$asg.MemberCount -eq 0) { $am = @() }
    }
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
        if ($st -eq 'On') { $checks += @(& $check 'warn' 'Resume' 'Entra evaluates a resumed rule again; an EPS-assigned group is filled again within the safety stops') }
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
        $pl = Get-EpsTgtMovePlan -ConnectionString $ConnectionString -Step $step -GroupObjectIds $ids -PolicyId $onePol -TargetKind $tk -PackageSwitch:("$($Query.packageSwitch)" -in '1', 'true')
        # 2.1.161 SWITCH-TRUTH-1: a policy that is moved already is said as Moved, never as a check that fails
        $checks = @(@($pl.Reasons | ForEach-Object { & $check $(if ($pl.Moved) { 'info' } else { 'fail' }) $(if ($pl.Moved) { 'Moved' } else { 'Can it be done' }) "$_" }) + @($pl.Items | ForEach-Object { & $check $(if ($_.Kind -in 'skip', 'done') { 'info' } else { 'ok' }) $_.Name "$($_.Text)$(if ($_.Kind -eq 'done') { ': moved already' })$(if ($_.BreakGlass) { " - break-glass: $($_.BreakGlass)" })" }))
        if ($step -in 'migrate', 'back') { $checks += @(& $check 'info' 'Backup and read back' 'each policy is backed up before its change and read back after it (the switch path); an Intune assignment is prepared and written under its per-change write grant') + @(& $check 'ok' 'Checked live again' $script:EpsTgtWebLiveNote) }
        $who = $step -in 'migrate', 'back' -and $AppRole -ne 'SuperAdmin'
        if ($who) { $checks = @(& $check 'fail' 'Who' 'moving policies needs the Entra Policy Suite SuperAdmin role') + $checks }
        # 2.1.103 review B: steps 1 and 3 run in the TargetingSwitch job - while it is off, the request would only wait: said in the plan, not sent
        $objs = @($pl.Items | Where-Object { $_.Kind -ne 'skip' } | ForEach-Object {
            $ob = $_   # 2.1.138: inside a switch $_ is the value switched on - the group names came out empty, "()"
            $bf = switch ($_.Kind) { 'twin' { 'no EPS-assigned group' } 'resume' { 'rule paused' } 'switchback' { 'the EPS-assigned group' } default { "$($ob.Name) ($($ob.Slot))" } }
            $af = switch ($_.Kind) { 'twin' { 'its EPS-assigned group, used by nothing' } 'resume' { 'rule On' } 'switchback' { "$($ob.Name)" } default { "$($ob.TwinName) ($($ob.Slot))" } }
            [ordered]@{ name = $(if ($_.TargetName) { "$($_.TargetName)" } else { $_.Name }); before = $bf; after = $af; note = "$($_.Text)" } })
        $sum = switch ($step) { 'twins' { 'Step 1: creates the EPS-assigned groups.' } 'migrate' { $(if ($onePol) { 'Uses the EPS-assigned groups here: each Entra dynamic group below is replaced by its other group, which Entra Policy Suite fills.' } else { 'Step 3: switches each policy and Intune assignment to the twin.' }) } 'back' { 'Uses the Entra dynamic groups here again: each EPS-assigned group below is replaced by its Entra dynamic group.' } default { 'Rollback: the rule resumed and each policy back on the Entra dynamic group.' } }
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
        return @{ Ok = ($pl.Ok -and -not $who); Moved = [bool]$pl.Moved; Reason = (@(@($pl.Reasons)) -join '; '); Expected = $pl.Expected; Checks = $checks; Objects = $objs; Summary = "$sum $tenant"; Scope = $sc; People = $ppl; Deploy = $pl.Deploy }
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
    $done = [System.Collections.Generic.List[string]]::new(); $skipped = [System.Collections.Generic.List[string]]::new(); $sentD = [System.Collections.Generic.List[object]]::new()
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
                        $mem = @(Invoke-EpsGraph -Path "groups/$($it.Id)/members?`$select=id" -All | ForEach-Object { "$($_.id)" } | Where-Object { $_ })
                        # review round 1 (MEDIUM 3): the owners are saved too, and put back on Restore
                        $own = @(Invoke-EpsGraph -Path "groups/$($it.Id)/owners?`$select=id" -All | ForEach-Object { "$($_.id)" } | Where-Object { $_ })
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
                        $sentD.Add(@{ Id = $it.Id; Name = "$($it.Name)" }); Write-EpsRequestProgress -Step 'Deleting' -Done $sentD.Count -Total @($pl.Items).Count
                        & {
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
            $lagD = @(if ($done.Count) { Get-EpsTgtGroupsStillShown -Groups @($sentD) })
            $txt = "$(if ($done.Count) { "$(Get-EpsTgtSeenText 'Deleted' $done $lagD) " })$(if ($skipped.Count) { "Refused: $($skipped -join '; '). " })Stopped at $($it.Name): $stop.$(if ($left.Count) { " Not deleted: $($left -join ', ')." })"
            return @{ Result = $(if ($done.Count) { 'partial' } else { 'failed' }); NotShown = [bool]$lagD.Count; Text = $txt; Reason = "$($it.Name): $stop" }
        }
    }
    $lagD = @(if ($done.Count) { Get-EpsTgtGroupsStillShown -Groups @($sentD) })
    $txt = "$(if ($done.Count) { Get-EpsTgtSeenText 'Deleted' $done $lagD " Each group can be restored for $script:EpsTgtRestoreDays days (Deleted groups)." })$(if ($skipped.Count) { " Refused (used or changed since the plan): $($skipped -join '; ')." })".Trim()
    if (-not $done.Count) { return @{ Result = 'refused'; Reason = ($skipped -join '; '); Text = $txt } }
    @{ Result = $(if ($skipped.Count) { 'partial' } else { 'ok' }); NotShown = [bool]$lagD.Count; Text = $txt; Reason = ($skipped -join '; '); After = @{ deleted = @($done); refused = @($skipped) } }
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
        $made = New-EpsTargetingGroupObject -Body $body -ConnectionString $ConnectionString -NoAdopt   # THE PIN: the Graph write lives in EPS-GroupWrite.ps1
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
        # SHOWN-LATER-1: accepted = stored and journaled at once; the read back only says whether Microsoft shows it yet
        $p = @{ g = $pl.Id; n = "$($pl.NewName)" } + (New-EpsJournalParameters -Actor $Actor -Entity 'TgtGroup' -Key $pl.Id -Action 'Update' -Before (@{ displayName = $pl.Name } | ConvertTo-Json -Compress) -After ([ordered]@{ displayName = $pl.NewName; why = 'the standard name'; reason = $Reason } | ConvertTo-Json -Compress))
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.TgtGroupSnap SET DisplayName = LEFT(@n, 256) WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g);
$(Get-EpsJournalSql)
COMMIT;
"@)
        $seenS = Wait-EpsGroupsShow -Items @(@{ Id = $pl.Id; Want = @{ displayName = "$($pl.NewName)" } })
        @{ Result = 'ok'; NotShown = -not $seenS["$($pl.Id)"]; Text = "$(if ($seenS["$($pl.Id)"]) { "Renamed: $($pl.Name) -> $($pl.NewName)." } else { "$($pl.Name) -> $($pl.NewName): $script:EpsNotShownText $script:EpsNextCheckText" }) Conditional Access policies and Intune assignments name a group by its object id: nothing they target changed."; Before = @{ displayName = $pl.Name }; After = @{ displayName = $pl.NewName } }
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
# ---- 2.1.148 HELD-LIVE-1 / RELEASED-RUNS-1 (owner 2026-12-17: "a release in guards should reflect immediately in all views so it doesnt show
# old data"): whether something is held is read from the open stops NOW, never from a text an earlier run stored -------------------------
function Get-EpsTgtHeldNow {
    <# SQL READ. The ONE function a page asks before it shows a stored "held" result (also one 2.1.146 / 2.1.147 stored). -Result / -Text /
       -AtUtc: what is stored; -Action / -GroupObjectIds: as Get-EpsTgtFillGuardHold; -Hold: that answer when the caller has it already.
       held = the hold as it is now, or nothing when nothing holds it any more; queued (released, its run was started) = for an hour;
       every other result as stored. -> @{ Result; Text } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Result, [string]$Text, [string]$AtUtc, [string]$Action = 'twins.create', [string[]]$GroupObjectIds = @(), $Hold)
    if ($Result -eq 'queued') {
        $t = [datetime]::MinValue; $ok = [datetime]::TryParse($AtUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal', [ref]$t)
        return @{ Result = $(if ($ok -and ([datetime]::UtcNow - $t).TotalMinutes -lt 60) { 'queued' } else { '' }); Text = $(if ($ok -and ([datetime]::UtcNow - $t).TotalMinutes -lt 60) { $Text } else { '' }) }
    }
    if ($Result -ne 'held') { return @{ Result = $Result; Text = $Text } }
    $h = if ($PSBoundParameters.ContainsKey('Hold')) { "$Hold" } else { "$(Get-EpsTgtFillGuardHook -ConnectionString $ConnectionString -GroupObjectIds $GroupObjectIds -Action $Action)" }
    if ($h) { @{ Result = 'held'; Text = $h } } else { @{ Result = ''; Text = '' } }
}
function Get-EpsTgtRequestHeldText {
    <# PURE. 2.1.151 PENDING-QUEUE-1: what of a person's membership request is held -> the words for its request row, or '' (nothing held).
       -Result: Invoke-EpsTgtMembership's result (Held / HeldReason / PartlyHeld); -Twins: Invoke-EpsTgtAutoTwins' result (Held / HeldText). #>
    param($Result, $Twins)
    $p = [System.Collections.Generic.List[string]]::new()
    if ($Result -and $Result.Held) { $p.Add("Held: $(if ("$($Result.HeldReason)") { "$($Result.HeldReason)" } else { 'a safety stop holds the writes' })") }
    elseif ($Result -and "$($Result.PartlyHeld)") { $p.Add("$($Result.PartlyHeld)") }
    if ($Twins -and [int]$Twins.Held -gt 0) { $p.Add("$([int]$Twins.Held) EPS group(s) held$(if ("$($Twins.HeldText)") { ": $($Twins.HeldText)" })") }
    $t = ($p -join '; ').Trim()
    if ($t.Length -gt 900) { $t = $t.Substring(0, 900) }
    $t
}
function Start-EpsTgtHeldAgain {
    <# ENGINE. -MarkReleased = after a SuperAdmin's verified Guards release (the ONLY caller that passes it): the EPS groups a person asked for,
       stored as held, are marked "Released" and made in the go-on run, and the person's requests that ended Held are marked Done ("Let through
       by ..."). Without it (2.1.151 PENDING-QUEUE-1: after an approval or a setting change) only the go-on run starts: no held group is made,
       no request changes - a request stays Held while a stop still holds it. The run writes only what every scheduled run writes, inside the
       stops (2.1.150 GO-ON-1, no request row). Never throws. -> the sentence for the page #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Actor, [switch]$MarkReleased)   # 2.1.151: -MarkReleased ONLY from a Guards release
    try {
        if (-not (Get-EpsTgtFillsGroups -ConnectionString $ConnectionString)) { return '' }
        $n = 0; $aj = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $script:EpsTgtAutoTwinsKey -Default '')"
        if ($MarkReleased -and $aj -and -not (Get-EpsTgtFillGuardHook -ConnectionString $ConnectionString -Action 'twins.create')) {
            $ax = try { $aj | ConvertFrom-Json -AsHashtable } catch { $null }
            if ($ax -and $ax.groups) {
                foreach ($k in @($ax.groups.Keys)) { if ("$($ax.groups[$k].result)" -eq 'held') { $ax.groups[$k].result = 'queued'; $ax.groups[$k].text = 'Released - it is being made now'; $ax.groups[$k].atUtc = [datetime]::UtcNow.ToString('o'); $n++ } }
                if ($n) { Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name $script:EpsTgtAutoTwinsKey -Value ($ax | ConvertTo-Json -Compress -Depth 5) -Actor $Actor -Reason "released: $n EPS group(s) are made now" }
            }
        }
        # 2.1.150 GO-ON-1: no eps.JobRequest row (a person's path, where only a verified proof runs - REQ-SIGNED-1): the engine goes on itself
        # when this verified release ends, in this process (Request-EpsTgtGoOn -> Invoke-EpsConfigQueue -> Invoke-EpsTgtGoOnNow)
        # 2.1.151 PENDING-QUEUE-1 (owner 2026-12-18: "and then it redo the queue"): the person's requests that ended Held are carried on by
        # THIS release (a SuperAdmin's verified click) - each once only (only a Held row moves); Pending changes shows who let it through
        # 2.1.151 review B: ONLY a Guards release (-MarkReleased) marks them; after an approval or a setting change the go-on run starts and
        # the request stays Held (a stop may still hold it)
        if ($MarkReleased) { try {
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ t = "Let through by $Actor - what was held runs again now" } `
                -Query "UPDATE eps.JobRequest SET Status = N'Done', StatusText = @t, UpdatedAtUtc = SYSUTCDATETIME() WHERE Job = N'TargetingMembership' AND Status = N'Held'")
        } catch { } }
        [void](Request-EpsTgtGoOn -Why $(if ($MarkReleased) { 'Write what was held (released on Guards)' } else { 'Write what was held (after an approval or a setting change)' }) -Actor $Actor -CreateTwins:([bool]$n))
        "What was held runs now$(if ($n) { " ($n EPS group(s) to make)" })."
    } catch { "It runs at the next scheduled run (it could not be started now: $((("$($_.Exception.Message)") -split "`n")[0]))." }
}
$script:EpsTgtAutoTwinsVerifyMax = 50   # 2.1.110 review round 1 (LOW 15): at most this many pairs verified per run (a forced request too)

function Invoke-EpsTgtAutoTwins {
    <# ENGINE (the TargetingMembership run, after the membership engine). 2.1.146 (DESIGN 15.2b, owner 2026-12-17: a group comes only from a
       person's click; SUPERSEDES 2026-12-09 "just create them + cverify" for the create): a run by itself creates NO group, it only checks
       the pairs that exist. -Create = a person clicked "Make the missing EPS groups and check all now" on Move to EPS groups (-RequestedBy):
       ONE EPS group per definition, also when several old groups share it. ONLY while EPS fills groups is on: every managed Dynamic group with a definition and no Assigned twin gets its twin through the EXISTING create (Invoke-EpsTgtGroupCreate
       -EngineTwin: the names looked up live, the POST, the read back, journaled as the engine), in batches of 50, part A's guard set
       asked first; a group that cannot be made (a right, a name taken) is said and the others go on. Then the EXISTING verify
       (Invoke-EpsTgtMoveVerify) for every pair made now or last verified more than 24 h ago. Nothing is linked to a policy; no policy changes.
       The result per group is stored in the engine-state row targeting.move.autotwins (the move page). -> @{ Ran; Created; Failed; Verified; Text } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [switch]$Force, [switch]$Create, [string]$RequestedBy, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" })
    $out = @{ Ran = $false; Created = 0; Failed = 0; Verified = 0; Held = 0; HeldText = ''; Text = '' }
    if (-not (Get-EpsTgtFillsGroups -ConnectionString $ConnectionString)) { $out.Text = 'EPS fills groups is off - no other group is created'; & $Log 'Info' "EPS-assigned groups: $($out.Text)"; return $out }
    # 2.1.135 D9 (DESIGN §15.2): the automatic EPS copies run only under EPS-assigned - an install that chose Entra dynamic gets none; one
    # that has not chosen yet (from before 2.1.135, EPS fills groups on) keeps them as before
    $gtA = "$(Get-EpsTgtSettingOr -ConnectionString $ConnectionString -Name 'CA.GroupType' -Default '')".Trim()
    if ($gtA -eq 'EntraDynamic' -and $Create) { $out.Text = 'Groups is set to Entra dynamic - no other group is created'; & $Log 'Info' "EPS-assigned groups: $($out.Text)"; return $out }
    $out.Ran = $true
    $actor = 'Entra Policy Suite engine'
    $conf = @{ Allow = $true; Verified = $true; Identity = $actor; Text = 'the engine''s own twin (EPS fills groups is on)' }
    $rows = @(Get-EpsTgtMoveRows -ConnectionString $ConnectionString)
    $todo = @(); $shares = @{}
    if ($Create) {
        $seenD = @{}
        $todo = @(foreach ($rw in @($rows | Where-Object { $_.step -eq 'build' -and "$($_.definitionId)" -notmatch '^BreakGlassAccounts' }))   # the break-glass groups are never twinned here (as the plan of a switch says); 2.1.151: the SSPR group is, like the others
            { $dk = "$($rw.definitionId)"; if ($seenD.ContainsKey($dk)) { $shares["$($seenD[$dk])"] = @($shares["$($seenD[$dk])"] | Where-Object { $_ }) + @($rw); continue }; $seenD[$dk] = "$($rw.objectId)"; $rw })
        if ($todo.Count -gt $script:EpsTgtAutoTwinsMax) { & $Log 'Warning' "EPS-assigned groups: $($todo.Count) EPS-assigned groups to make - $($script:EpsTgtAutoTwinsMax) now; click again for the rest"; $todo = @($todo | Select-Object -First $script:EpsTgtAutoTwinsMax) }
    }
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache
    $res = [ordered]@{}; $made = [System.Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt $todo.Count; $i += 50) {
        $batch = @($todo[$i..([math]::Min($todo.Count, $i + 50) - 1)])
        $h = Get-EpsTgtFillGuardHook -ConnectionString $ConnectionString -GroupObjectIds @($batch | ForEach-Object { $_.objectId }) -Action 'twins.create'
        if ($h) { $out.Held += $batch.Count; $out.HeldText = "$h"; foreach ($b in $batch) { $res[$b.objectId] = [ordered]@{ name = $b.name; result = 'held'; text = "$h"; atUtc = [datetime]::UtcNow.ToString('o') } }; & $Log 'Warning' "EPS-assigned groups: $($batch.Count) held by the guard set - $h"; continue }
        # 2.1.116 GROUP-CREATE-BATCH-1: the twins of these 50 through ONE batched create (the same checks per twin; the look-ups,
        # creates and read-backs 20 per Graph $batch call) - 199 groups in about 2-3 min instead of 37 min one by one
        $pre = @{}; $reqs = [System.Collections.Generic.List[object]]::new()
        foreach ($b in $batch) {
            try {
                $d = $c.Definitions["$($b.definitionId)"]
                if (-not $d) { $pre["$($b.objectId)"] = 'its definition is not there'; continue }
                $cp = Get-EpsTgtCreatePlan -ConnectionString $ConnectionString -Definition $d -Content $c -GroupTypes @('Assigned')
                if (-not $cp.Ok) { $pre["$($b.objectId)"] = (@($cp.Reasons) -join '; '); continue }
                $reqs.Add(@{ Key = "$($b.objectId)"; DefinitionId = "$($b.definitionId)"; GroupTypes = @('Assigned'); Expected = "$($cp.Expected)"; Reason = "the EPS-assigned group of $($b.name), asked for$(if ($RequestedBy) { " by $RequestedBy" }) on Move to EPS groups" })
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
            if ($why) { $out.Failed++; $res[$b.objectId] = [ordered]@{ name = $b.name; result = 'failed'; text = "not created: $why"; atUtc = [datetime]::UtcNow.ToString('o') }; & $Log 'Warning' "EPS-assigned groups: $($b.name) - not created: $why (the others go on)"; continue }
            $out.Created++; $made.Add("$($b.objectId)"); $res[$b.objectId] = [ordered]@{ name = $b.name; result = 'created'; text = "$($cr.Text)"; atUtc = [datetime]::UtcNow.ToString('o') }
        }
    }
    # the other old groups of a definition share the one EPS group: the same result, and checked too
    foreach ($k in @($shares.Keys)) { if ($res.Contains($k)) { foreach ($sx in @($shares[$k])) { $res["$($sx.objectId)"] = [ordered]@{ name = $sx.name; result = $res[$k].result; text = $res[$k].text; atUtc = $res[$k].atUtc }; if ($made.Contains($k)) { $made.Add("$($sx.objectId)") } } } }
    # the verify: every pair made now, and every pair with no verify in the last 24 h (Invoke-EpsTgtMoveVerify, 50 at a time)
    $old = @($rows | Where-Object { ($_.twinObjectId -or @($_.assigned | Where-Object { $_ }).Count) -and (-not $_.verifiedAtUtc -or $Force -or (([datetime]::UtcNow - ([datetime]"$($_.verifiedAtUtc)").ToUniversalTime()).TotalHours -ge 24)) } | ForEach-Object { "$($_.objectId)" })
    $ver = @(@($made) + @($old) | Select-Object -Unique)
    # 2.1.110 review round 1 (LOW 15): at most $script:EpsTgtAutoTwinsVerifyMax pairs verified per run (the ones made now first) - a
    # person's request (-Force) may take pairs verified less than 24 h ago, still capped; the rest the next run
    if ($ver.Count -gt $script:EpsTgtAutoTwinsVerifyMax) { & $Log 'Info' "EPS-assigned groups: $($ver.Count) pair(s) to verify - $($script:EpsTgtAutoTwinsVerifyMax) now, the rest at the next run"; $ver = @($ver | Select-Object -First $script:EpsTgtAutoTwinsVerifyMax) }
    for ($i = 0; $i -lt $ver.Count; $i += 50) {
        $vb = @($ver[$i..([math]::Min($ver.Count, $i + 50) - 1)])
        try { $v = Invoke-EpsTgtMoveVerify -ConnectionString $ConnectionString -GroupObjectIds $vb -Actor $actor -AppRole 'SuperAdmin' -Reason 'the engine''s verify of the pairs' -Confirmation $conf -Log $Log; $out.Verified += $vb.Count }
        catch { & $Log 'Warning' "EPS-assigned groups: the verify of $($vb.Count) pair(s) failed - $((("$($_.Exception.Message)") -split "`n")[0])" }
    }
    $out.Text = "$($out.Created) EPS-assigned group(s) created, $($out.Failed) not created, $($out.Verified) pair(s) verified"
    if ($res.Count) { try { Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name $script:EpsTgtAutoTwinsKey -Value ([ordered]@{ atUtc = [datetime]::UtcNow.ToString('o'); groups = $res } | ConvertTo-Json -Compress -Depth 5) -Actor $actor -Reason $out.Text } catch { & $Log 'Warning' "EPS-assigned groups: the result could not be stored - $((("$($_.Exception.Message)") -split "`n")[0])" } }
    & $Log $(if ($out.Failed) { 'Warning' } else { 'Info' }) "EPS-assigned groups: $($out.Text)"
    $out
}

# ==== 2.1.138 PILOT-MEMBERS-1 ==================================================================================================
#   Owner 2026-12-15: "i need an easy way to confiure the members of pilot groups so i can choose them as eps-assigned also, instead of
#   entra dynamic" / "it must support both eps-assigned with extension attibutes + manually assigned" / "build the one pilot members
#   dialog" (decision dea3a32c). DESIGN 15.14. Get-EpsTgtPilotView = what the dialog shows AND the preview of a change (SQL only; the
#   engine makes it again before it writes: -Expected); Invoke-EpsTgtPilotSave = the engine's change of ONE group from the signed request,
#   through the EXISTING mode change (Set-EpsTgtAssignMode) and member change (Invoke-EpsTgtManualMembership: roles, stops, break-glass,
#   never empty, journal); Set-EpsTgtMovePicksAccept = the people added by hand accepted for "Use EPS groups ...".
function Get-EpsTgtMovePicks {
    # SQL READ. The people added by hand among the differences of a move's pairs (EPS group = To on migrate, From on back) -> @{ Same = is
    # everything else the same people; Groups = @(@{ groupObjectId; name; slot; count; names; accepted (never in an exclude slot); hash }) }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Step, [object[]]$Pairs = @(), [hashtable]$Counts, [hashtable]$Names = @{})
    $out = @{ Same = $false; Groups = @() }; $wo = @{}; $gl = [System.Collections.Generic.List[object]]::new()
    $all = Get-EpsTgtPicks -ConnectionString $ConnectionString -GroupObjectIds @($Pairs | ForEach-Object { "$(if ($Step -eq 'back') { $_.From } else { $_.To })" } | Select-Object -Unique)
    if (-not $all.Count) { return $out }
    foreach ($p in @(@($Pairs | Where-Object { "$($_.Slot)" -eq 'exclude' }) + @($Pairs | Where-Object { "$($_.Slot)" -ne 'exclude' }))) {   # a group in both slots counts as excluded
        $ex = "$($p.Slot)" -eq 'exclude'
        $asg = "$(if ($Step -eq 'back') { $p.From } else { $p.To })".ToLowerInvariant(); $dyn = "$(if ($Step -eq 'back') { $p.To } else { $p.From })".ToLowerInvariant()
        if (-not $asg -or $wo.ContainsKey($asg) -or -not $all.ContainsKey($asg)) { continue }
        $d = Get-EpsTgtPickDiff -ConnectionString $ConnectionString -ToGroupId $asg -From @(Get-EpsTgtSnapMembers -ConnectionString $ConnectionString -GroupObjectId $dyn) -To @(Get-EpsTgtSnapMembers -ConnectionString $ConnectionString -GroupObjectId $asg)
        if (-not @($d.Ids).Count) { continue }
        $wo[$asg] = @($d.Ids)
        $gl.Add([ordered]@{ groupObjectId = $asg; name = $(if ("$($Names[$asg])") { "$($Names[$asg])" } else { $asg }); slot = $(if ($ex) { 'exclude' } else { 'include' }); count = @($d.Ids).Count; names = @($d.Names); accepted = (-not $ex -and -not @($d.Open).Count); hash = "$($d.Hash)" })
    }
    if (-not $gl.Count) { return $out }
    $s = Get-EpsTgtMoveScope -ConnectionString $ConnectionString -Pairs @($Pairs) -Counts $Counts -Names $Names -Without $wo
    $out.Same = [bool]($s.known -and $s.same); $out.Groups = @($gl); $out
}

function Set-EpsTgtMovePicksAccept {
    <# ENGINE (POST /api/targeting/move/accept-picks, an Admin's signed request): the people added by hand to ONE EPS group are accepted as
       its difference from the Entra dynamic group - exactly these people (-Expected = the hash of the plan); someone added later needs
       a new accept. Recorded as the verify's accept is (Targeting.Move.Picks.<group>, journaled). Nothing in the tenant changes.
       A group that policies only EXCLUDE is refused here (never trust the page): its people would be left out of them. #>
    # -Until (2.1.162 GROUP-PAIRS-1, DESIGN 24.2 / 24.10 "people added by hand with an end date"): the accept counts until that date (yyyy-MM-dd = through that
    # day); none = as long as the people are added by hand. The difference is worked out IN SQL on the stored lists (Get-EpsGroupPairCompare), at any size
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId, [Parameter(Mandatory)][string]$Expected,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Confirmation, [string]$Until = '')
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'an accept is recorded only in the engine, from a signed request' } }
    if (-not "$Reason".Trim()) { $Reason = 'no reason given' }
    $id = "$GroupObjectId".ToLowerInvariant()
    $untilUtc = $null
    if ("$Until".Trim()) { $uu = ConvertTo-EpsTgtPickUntil -Value "$Until"; if (-not $uu.Ok) { return @{ Result = 'refused'; Reason = "the end date: $($uu.Reason)" } }; $untilUtc = ([datetime]$uu.Utc).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'move.accept' -GroupObjectId $id -AppRole $AppRole
    if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    $r = @(Get-EpsTgtMoveRows -ConnectionString $ConnectionString | Where-Object { "$($_.twinObjectId)" -eq $id })[0]
    if (-not $r) { return @{ Result = 'refused'; Reason = 'not the EPS-assigned group of a managed Entra dynamic group' } }
    $pk = Get-EpsTgtPicks -ConnectionString $ConnectionString -GroupObjectIds @($id)
    $cmp = Get-EpsGroupPairCompare -ConnectionString $ConnectionString -FromGroupId "$($r.objectId)" -ToGroupId $id -PicksTo @(if ($pk[$id]) { $pk[$id].Keys })
    $d = Split-EpsGroupPairPicks -GroupId $id -List @($cmp.PdList) -Total $cmp.PdN
    # 2.1.162 review A M2: over 5,000 people added by hand cannot be accepted one by one - the accept would record only part of them
    if ($d.Cut) { return @{ Result = 'refused'; Reason = "over 5,000 people were added by hand to $($r.twinName) - too many to accept one by one; take them out, or give them the tag that brings them into the Entra dynamic group" } }
    if (-not @($d.Ids).Count) { return @{ Result = 'refused'; Reason = 'nobody added by hand makes the two groups differ - nothing to accept' } }
    $og = Get-EpsTgtOpsGroups -ConnectionString $ConnectionString -GroupIds @("$($r.objectId)", $id)
    $sl = @(@($og.Values | ForEach-Object { $_.Links } | ForEach-Object { "$($_.Slot)" }) | Select-Object -Unique)
    if ($sl -notcontains 'include' -and ($sl -contains 'exclude' -or @($og.Values | Where-Object { "$($_.Role)" -eq 'Exclude' }).Count)) { return @{ Result = 'refused'; Reason = "not accepted: $($r.twinName) is an exclude group. $(Get-EpsTgtPicksExcludeText -Names @($d.Names))" } }
    if ("$Expected" -ne "$($d.Hash)") { return @{ Result = 'changed'; Reason = 'the people added by hand are not the ones you looked at any more - open the plan again' } }
    $rec = [ordered]@{ hash = "$($d.Hash)"; ids = @($d.Ids); names = @($d.Names); by = $Actor; atUtc = [datetime]::UtcNow.ToString('o'); reason = $Reason }
    if ($untilUtc) { $rec.untilUtc = $untilUtc }
    Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name "Targeting.Move.Picks.$id" -Value ($rec | ConvertTo-Json -Compress -Depth 3) -Actor $Actor -Reason $Reason
    # 2.1.162 GROUP-PAIRS-1: the Group pairs lamp follows at once (amber: the same people apart from those accepted)
    if (Get-Command Update-EpsGroupPairState -ErrorAction SilentlyContinue) { try { [void](Update-EpsGroupPairState -ConnectionString $ConnectionString -GroupIds @("$($r.objectId)", $id)) } catch { } }
    # 2.1.161 review: said plainly - since 2.1.161 any member difference stops a switch of the whole package, also these accepted people
    @{ Result = 'ok'; Text = "Accepted for $($r.twinName): $(@($d.Names) -join ', ') - added by hand, not in the Entra dynamic group$(if ($untilUtc) { ", until $($untilUtc.Substring(0, 10))" }). Nothing in your tenant changed. A switch of the whole package still stops while the two groups do not hold exactly the same members, also for people accepted here."; After = @{ names = @($d.Names); untilUtc = $untilUtc } }
}

function Get-EpsTgtMembershipOrder {
    <# ENGINE (job entry). 2.1.149 REQ-SIGNED-1: what a person's request for the membership run may do. The request's signature is checked as the
       Config job checks it (Confirm-EpsJobRequest, always as a change: the run writes members whatever the request's Mode); WHAT to do is read
       only from its Scope, which the database hash covers - never from its Reason or any other text:
         no Scope                    a plain run (Run now)
         { "createMissing": true }   the click "Make the missing EPS groups and check all now" (Mode Apply)
       Anything else is refused. -> @{ Allow; Text; Create } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Request)
    $no = { param($t) @{ Allow = $false; Text = $t; Create = $false } }
    $raw = if ($Request.Scope -is [string]) { "$($Request.Scope)".Trim() } else { '' }; $sc = $null
    if ($raw) { $sc = try { $raw | ConvertFrom-Json -AsHashtable } catch { $null }; if ($sc -isnot [System.Collections.IDictionary]) { return (& $no 'refused: what this request asks cannot be read') } }
    $keys = @(if ($sc) { $sc.Keys | ForEach-Object { "$_" } | Sort-Object })
    $kind = switch ($keys -join ',') { '' { 'plain' } 'createMissing' { 'create' } default { '' } }
    if (-not $kind -or ($kind -eq 'create' -and $sc.createMissing -isnot [bool])) { return (& $no 'refused: this request asks for something the membership run does not know') }
    $g = Confirm-EpsJobRequest -Request $Request -ConnectionString $ConnectionString -ChangesOutside -NeedRole 'Admin'
    if (-not $g.Allow -or -not $g.Verified) { return (& $no "$($g.Text)") }
    @{ Allow = $true; Text = "$($g.Text)"; Create = [bool]($kind -eq 'create' -and $sc.createMissing -and "$($Request.Mode)" -ceq 'Apply') }
}

function Get-EpsTgtPilotModeText {
    # PURE. An EPS group's mode in plain words
    param([string]$Mode)
    switch ($Mode) {
        'AutoEnforce' { 'only people with the tag; everyone else is taken out' }
        'AutoReport' { 'people with the tag come in by themselves' }
        'AutoAllowManual' { 'people with the tag come in by themselves, and the people you add stay' }
        default { 'only the people you add; the tag brings nobody in' }
    }
}

function Get-EpsTgtPilotModeChange {
    # PURE. What changes for the group when it is to hold both kinds - said before the confirm
    param([string]$From)
    switch ($From) {
        'AutoEnforce' { 'Until now everyone without the tag was taken out. From now on the people you add stay too.' }
        'AutoReport' { 'The people you add stay in the pilot, next to the people with the tag.' }
        default { 'Until now only the people you added were in. From now on the Pilot tag brings people in too.' }
    }
}

function Get-EpsTgtPilotView {
    <# SQL READ (the dialog, its preview, and the engine's check again). The EPS (Assigned) pilot groups of -PolicyIds (the pilot groups a
       Conditional Access policy includes; none = the pilot group made for it) and of -GroupIds (a pilot group, or its Entra dynamic
       twin), each group ONCE: who the tag brings in per stage, who a person added, who else is in it, its mode. -Add @(@{ User; Until }),
       -Remove @(member ids), -FromTag (a Manual group: also fill it from the tag) = the change previewed per group (plan).
       -> @{ Fills; Groups; LeftOut = @(@{ name; why; release }) } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$PolicyIds = @(), [string[]]$GroupIds = @(), [object[]]$Add = @(), [string[]]$Remove = @(), [bool]$FromTag,
          [string]$Identity, [string]$ObjectId, [string]$AppRole)
    $out = [System.Collections.Generic.List[object]]::new(); $sel = [ordered]@{}
    $rows = @{}; $asg = @{}; $dyn = @{}; $links = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @'
SELECT CONVERT(NVARCHAR(36), g.ObjectId) AS PilotRowId, g.DisplayName, g.DefinitionId, g.PackageId, g.GroupType, g.Lifecycle, g.Role, g.Target, g.PolicyRef, g.RoleAssignable, g.MemberCount, m.AssignmentMode
FROM eps.TgtGroupSnap g LEFT JOIN eps.TgtGroupInstance m ON m.ObjectId = g.ObjectId
WHERE g.Unmanaged = 0 AND g.DefinitionId IS NOT NULL AND g.Lifecycle LIKE N'Pilot%' ORDER BY g.DisplayName
'@ | Where-Object { $_ -and $_.PilotRowId })) {
        $k = "$($r.PilotRowId)".ToLowerInvariant(); $rows[$k] = $r
        $t0 = if ("$($r.GroupType)" -eq 'Assigned') { $asg } else { $dyn }; if (-not $t0["$($r.DefinitionId)"]) { $t0["$($r.DefinitionId)"] = $k }
    }
    foreach ($l in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT CONVERT(NVARCHAR(36), l.ObjectId) AS LinkGroupId, l.TargetKind, l.TargetId, l.TargetName, l.Role FROM eps.TgtLinkSnap l JOIN eps.TgtGroupSnap g ON g.ObjectId = l.ObjectId WHERE g.Lifecycle LIKE N'Pilot%' ORDER BY l.TargetName" | Where-Object { $_ -and $_.LinkGroupId })) {
        $k = "$($l.LinkGroupId)".ToLowerInvariant(); if (-not $links[$k]) { $links[$k] = [System.Collections.Generic.List[object]]::new() }
        $links[$k].Add(@{ Kind = "$($l.TargetKind)"; Id = "$($l.TargetId)".ToLowerInvariant(); Name = "$($l.TargetName)"; Role = "$($l.Role)" })
    }
    # one group (by its definition) taken into the list, with the policies chosen for it
    $take = { param($k, $policy, $linked)
        $d = "$($rows[$k].DefinitionId)"; if (-not $sel.Contains($d)) { $sel[$d] = @{ Def = $d; Policies = [System.Collections.Generic.List[string]]::new(); Linked = $false } }
        if ($policy -and $sel[$d].Policies -notcontains $policy) { $sel[$d].Policies.Add($policy) }; if ($linked) { $sel[$d].Linked = $true } }
    $wantPol = @($PolicyIds | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    if ($wantPol.Count) {
        $pn = @{}; foreach ($p in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject $wantPol -Compress) } -Query 'SELECT CONVERT(NVARCHAR(36), PolicyId) AS PilotPolicyId, DisplayName FROM eps.CaPolicy WHERE PolicyId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))' | Where-Object { $_ -and $_.PilotPolicyId })) { $pn["$($p.PilotPolicyId)".ToLowerInvariant()] = "$($p.DisplayName)" }
        foreach ($p in $wantPol) {
            $name = $pn[$p]; if (-not $name) { $out.Add([ordered]@{ name = $p; why = 'The policy is not in the last read'; release = 'Read the policy list again' }); continue }
            $mine = @($rows.Keys | Where-Object { $links[$_] -and @($links[$_] | Where-Object { $_.Kind -eq 'CA' -and $_.Id -eq $p -and $_.Role -eq 'Include' }).Count } | Sort-Object { "$($rows[$_].DisplayName)" })
            $used = [bool]$mine.Count
            if (-not $used) {
                $ref = if ($name -match '(?<![A-Za-z0-9])(CA\d{3})(?!\d)') { $Matches[1] } else { '' }
                $c0 = @(if ($ref) { $rows.Keys | Where-Object { "$($rows[$_].PolicyRef)" -eq $ref } | Sort-Object { "$($rows[$_].DisplayName)" } })
                $w0 = @($c0 | Where-Object { "$($rows[$_].Lifecycle)" -eq 'Pilot' }); $mine = if ($w0.Count) { $w0 } else { $c0 }
            }
            if (-not @($mine).Count) {
                $hasDef = [bool]($ref -and (Get-EpsTgtContent -ConnectionString $ConnectionString).Definitions["$($ref)_Pilot"])
                $out.Add([ordered]@{ name = $name; why = $(if ($hasDef) { 'It has no pilot group yet' } else { 'It is not from a template, so it has no pilot' }); release = $(if ($hasDef) { 'Make it on the Groups page: Create the missing groups' } else { 'Nothing to do' }) }); continue }
            foreach ($k in @($mine)) { & $take $k $name $used }
        }
    }
    foreach ($x in @($GroupIds | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)) {
        if ($rows[$x]) { & $take $x $null $true } else { $out.Add([ordered]@{ name = $x; why = 'Not a pilot group Entra Policy Suite manages'; release = 'Read the groups again' }) }
    }
    $ids = @($sel.Values | ForEach-Object { $asg[$_.Def] } | Where-Object { $_ })
    $picks = if ($ids.Count) { Get-EpsTgtPicks -ConnectionString $ConnectionString -GroupObjectIds $ids } else { @{} }
    $mem = @{}
    if ($ids.Count) {
        foreach ($m in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject $ids -Compress) } -Query 'SELECT CONVERT(NVARCHAR(36), GroupObjectId) AS InGroupId, CONVERT(NVARCHAR(36), MemberId) AS MemberId, DisplayName, MemberType FROM eps.TgtMemberSnap WHERE GroupObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))' | Where-Object { $_ -and $_.InGroupId })) {
            $k = "$($m.InGroupId)".ToLowerInvariant(); if (-not $mem[$k]) { $mem[$k] = @{} }; $mem[$k]["$($m.MemberId)".ToLowerInvariant()] = @{ Name = "$($m.DisplayName)"; Type = "$($m.MemberType)" }
        }
    }
    # the people of the change and of the picks by name (one read): the stored people by user principal name or id
    $adds = @($Add | Where-Object { $_ -and "$($_.User)".Trim() } | ForEach-Object { @{ User = "$($_.User)".Trim().ToLowerInvariant(); Until = "$($_.Until)".Trim() } })
    $rem = @($Remove | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $want = @(@($adds | ForEach-Object { $_.User }) + @($picks.Values | ForEach-Object { $_.Keys }) + $rem | Where-Object { $_ } | Select-Object -Unique)
    $who = @{}; $nameOf = @{}
    if ($want.Count) {
        foreach ($o in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject $want -Compress) } -Query @'
SELECT CONVERT(NVARCHAR(36), o.ObjectId) AS PersonId, o.DisplayName, JSON_VALUE(o.AttrJson, '$.userPrincipalName') AS Upn FROM eps.TgtObject o
WHERE o.ObjectType = N'user' AND o.Deleted = 0 AND (o.ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))
  OR JSON_VALUE(o.AttrJson, '$.userPrincipalName') IN (SELECT value FROM OPENJSON(@j)) OR (o.DisplayName LIKE N'%@%' AND o.DisplayName IN (SELECT value FROM OPENJSON(@j))))
'@ | Where-Object { $_ -and $_.PersonId })) {
            $k = "$($o.PersonId)".ToLowerInvariant(); $nameOf[$k] = "$($o.DisplayName)"; $who[$k] = $k
            if ($o.Upn -is [string] -and $o.Upn) { $who["$($o.Upn)".ToLowerInvariant()] = $k }; if ("$($o.DisplayName)" -match '@') { $who["$($o.DisplayName)".ToLowerInvariant()] = $k }
        }
    }
    # a break-glass account is never put into an include group: left out, said (the engine checks the live accounts again)
    $bg = @{}
    if ($adds.Count) { foreach ($b in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT UserPrincipalName AS BgUpn, CONVERT(NVARCHAR(36), ObjectId) AS BgId FROM eps.BreakGlassAccount WHERE Enabled = 1')) { if ($b) { if ($b.BgUpn -is [string]) { $bg["$($b.BgUpn)".ToLowerInvariant()] = 1 }; if ($b.BgId -is [string]) { $bg["$($b.BgId)".ToLowerInvariant()] = 1 } } } }
    $okAdds = [System.Collections.Generic.List[object]]::new()
    foreach ($a in $adds) {
        if ($bg[$a.User] -or ($who[$a.User] -and $bg[$who[$a.User]])) { $out.Add([ordered]@{ name = $a.User; why = 'A break-glass account is never added to a pilot'; release = 'Nothing to do' }); continue }
        $u = if ($a.Until) { ConvertTo-EpsTgtPickUntil -Value $a.Until } else { @{ Ok = $true; Utc = $null } }
        if (-not $u.Ok) { $out.Add([ordered]@{ name = $a.User; why = "$($u.Reason)"; release = 'Pick another end date' }); continue }
        $okAdds.Add(@{ User = $a.User; Until = $a.Until; Utc = $u.Utc; Id = "$($who[$a.User])" })
    }
    $fills = [bool](Get-EpsTgtFillsGroups -ConnectionString $ConnectionString)
    $cache = @{}; $groups = [System.Collections.Generic.List[object]]::new()
    $endKey = { param($d) if ($d -is [datetime]) { $d.ToUniversalTime().ToString('yyyyMMddHHmm') } else { '' } }
    foreach ($e in @($sel.Values)) {
        $k = $asg[$e.Def]; $dk = $dyn[$e.Def]; $row = if ($k) { $rows[$k] } else { $rows[$dk] }
        $lk = [System.Collections.Generic.List[object]]::new(); foreach ($i in @($k, $dk)) { if ($i -and $links[$i]) { foreach ($l in $links[$i]) { $lk.Add($l) } } }
        $g = [ordered]@{ groupObjectId = "$k"; dynamicObjectId = "$dk"; name = "$($row.DisplayName)"; package = "$($row.PackageId)"; lifecycle = "$($row.Lifecycle)"; missing = -not $k; readOnly = ''; linked = [bool]$e.Linked
            policies = @($e.Policies); usedBy = @($lk | ForEach-Object { $_.Name } | Select-Object -Unique)
            # the policies that still use the Entra dynamic group: people added by hand reach them only after "Use EPS groups ..."
            onEntra = @(if ($dk -and $links[$dk]) { $links[$dk] | Where-Object { $_.Role -eq 'Include' } | ForEach-Object { $_.Name } | Select-Object -Unique })
            mode = ''; modeText = ''; stage = ''; tagOk = $false; tagWhy = ''; tag = @(); picks = @(); others = @(); expected = ''; plan = $null }
        $groups.Add($g)
        if (-not $k) { continue }
        $g.mode = if ("$($row.AssignmentMode)" -in 'AutoReport', 'AutoEnforce', 'AutoAllowManual') { "$($row.AssignmentMode)" } else { 'Manual' }; $g.modeText = "$(Get-EpsTgtPilotModeText $g.mode)"
        $g.readOnly = if ($row.RoleAssignable -eq $true) { 'a role-assignable group is never changed by Entra Policy Suite - change it in Entra' }
            elseif ("$($row.Target)" -match '(?i)dev|both|mixed') { 'a group with devices - Pilot members is for people' }
            elseif ("$($row.Role)" -match '(?i)^exclu' -or ($links[$k] -and @($links[$k] | Where-Object { $_.Role -eq 'Exclude' }).Count)) { 'the group is excluded from a policy - use Add / remove members (a SuperAdmin)' } else { '' }
        $tp = Get-EpsTgtTagPeople -ConnectionString $ConnectionString -GroupObjectId $k -Cache $cache
        $g.tagOk = [bool]$tp.Ok; $g.tagWhy = "$($tp.Reason)"; $g.stage = "$($tp.Stage)"
        $inG = if ($mem[$k]) { $mem[$k] } else { @{} }; $mine = if ($picks[$k]) { $picks[$k] } else { @{} }
        $auto = $g.mode -ne 'Manual'
        $g.tag = @(foreach ($s in @($tp.Stages)) { if (-not $s) { continue }
            [ordered]@{ stage = "$($s.Stage)"; now = (-not "$($tp.Stage)" -or "$($s.Stage)" -le "$($tp.Stage)"); people = @($s.People | ForEach-Object { [ordered]@{ id = $_.Id; name = $_.Name; inGroup = $inG.ContainsKey($_.Id); picked = $mine.ContainsKey($_.Id) } }) } })
        $nm = { param($id) if ($inG[$id] -and $inG[$id].Name) { $inG[$id].Name } elseif ($nameOf[$id]) { $nameOf[$id] } else { $id } }
        $g.picks = @($mine.Values | ForEach-Object { [ordered]@{ id = $_.Id; name = "$(& $nm $_.Id)"; untilUtc = $(if ($_.UntilUtc) { $_.UntilUtc.ToString('o') }); by = $_.By; alsoTag = $tp.Now.ContainsKey($_.Id); inGroup = $inG.ContainsKey($_.Id) } } | Sort-Object { $_.name })
        $g.others = @($inG.Keys | Where-Object { -not $mine.ContainsKey($_) -and -not $tp.Now.ContainsKey($_) } | ForEach-Object { [ordered]@{ id = $_; name = "$(& $nm $_)"; type = $inG[$_].Type } } | Sort-Object { $_.name })
        $g.expected = Get-EpsTgtOpsHash -Lines @(@("mode|$($g.mode)", "stage|$($g.stage)", "ro|$($g.readOnly)") + @($mine.Values | ForEach-Object { "p|$($_.Id)|$(& $endKey $_.UntilUtc)" }))
        # ---- the change asked for, as it would be in THIS group
        $pa = @(foreach ($a in $okAdds) { $old = if ($a.Id) { $mine[$a.Id] }
            $same = [bool]$old -and (& $endKey $old.UntilUtc) -eq (& $endKey $a.Utc) -and $inG.ContainsKey($a.Id)
            [ordered]@{ user = $a.User; until = $a.Until; already = $same; alsoTag = [bool]($a.Id -and $tp.Now.ContainsKey($a.Id)); newEnd = ([bool]$old -and -not $same) } })
        $pr = @(foreach ($x in $rem) { $isPick = $mine.ContainsKey($x); $tagged = $tp.Now.ContainsKey($x)
            if ($isPick -or ($inG.ContainsKey($x) -and -not $tagged)) { [ordered]@{ id = $x; name = "$(& $nm $x)"; staysByTag = ($tagged -and ($auto -or $FromTag)) } } })
        $new = @($pa | Where-Object { -not $_.already }); $left = $mine.Count + @($new | Where-Object { -not $_.newEnd }).Count - @($pr | Where-Object { $mine.ContainsKey($_.id) }).Count
        $to = if ($g.mode -eq 'AutoAllowManual') { '' } elseif ($auto -and $left -gt 0) { 'AutoAllowManual' } elseif (-not $auto -and $FromTag) { 'AutoAllowManual' } else { '' }
        $no = ''; $note = ''
        if ($g.readOnly) { $no = $g.readOnly } elseif (-not $fills) { $no = 'EPS fills groups is off - Entra Policy Suite writes no member (Package settings)' }
        if (-not $no -and $to) {
            $may = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $(if ($Identity) { $Identity } else { '-' }) -ObjectId $ObjectId -Action 'mode.set' -GroupObjectId $k -AppRole $AppRole
            if (-not $may.Allowed) {
                # AutoReport keeps hand-picked people too: the change goes without the new mode
                if ($g.mode -eq 'AutoReport') { $to = ''; $note = 'The people you add stay in the group.' }
                else { $no = "this group holds $($g.modeText). To change that you need the Manager role in the package" }
            }
        }
        if (-not $no -and $pr.Count -and -not $tp.Ok) { $no = "who the tag brings in cannot be told now: $($tp.Reason)" }
        if (-not $no -and -not ($new.Count + $pr.Count) -and -not $to) { $no = 'nothing to change' }
        $come = @(if (-not $auto -and $to -and $tp.Ok) { $tp.Now.Keys | Where-Object { -not $inG.ContainsKey($_) } | ForEach-Object { $tp.Now[$_] } | Sort-Object })
        $g.plan = [ordered]@{ ok = -not $no; why = $no; note = $note; add = $pa; remove = $pr; modeTo = $to
            modeText = $(if ($to) { Get-EpsTgtPilotModeChange -From $g.mode } else { '' }); comeIn = $come }
    }
    @{ Fills = $fills; Groups = @($groups); LeftOut = @($out) }
}

function Invoke-EpsTgtPilotSave {
    <# ENGINE (POST /api/targeting/pilot, the operator's signed request): the previewed change of ONE EPS pilot group. The view again
       (-Expected: the mode, the stage and the people added by hand as the person saw them), then the mode when the group is to hold both
       kinds (Set-EpsTgtAssignMode: its own role check; put back when no member could be written), then the people through
       Invoke-EpsTgtManualMembership - the added ones per end date, then the removed ones. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId, [object[]]$Add = @(), [string[]]$Remove = @(), [bool]$FromTag, [Parameter(Mandatory)][string]$Expected,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, [string]$RequestId, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'pilot members are changed only in the engine, from a signed request' } }
    $v = Get-EpsTgtPilotView -ConnectionString $ConnectionString -GroupIds @($GroupObjectId) -Add $Add -Remove $Remove -FromTag $FromTag -Identity $Actor -ObjectId $ActorObjectId -AppRole $AppRole
    $g = @($v.Groups | Where-Object { "$($_.groupObjectId)" -ieq $GroupObjectId })[0]
    if (@($v.LeftOut).Count) { return @{ Result = 'refused'; Reason = "$($v.LeftOut[0].name): $($v.LeftOut[0].why)" } }
    if (-not $g) { return @{ Result = 'refused'; Reason = 'not a pilot group Entra Policy Suite fills' } }
    if ("$($g.expected)" -ne "$Expected") { return @{ Result = 'changed'; Reason = "$($g.name) is not as in your preview any more - open Pilot members again" } }
    if (-not $g.plan.ok) { return @{ Result = 'refused'; Reason = "$($g.name): $($g.plan.why)" } }
    $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'members.manual' -GroupObjectId $GroupObjectId -AppRole $AppRole -Target @{ LinkRoles = @('Include'); Op = 'add'; MemberIds = @() }
    if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    $lines = [System.Collections.Generic.List[string]]::new(); $bad = [System.Collections.Generic.List[object]]::new(); $good = 0
    if ($g.plan.modeTo) {
        $m = Set-EpsTgtAssignMode -ConnectionString $ConnectionString -GroupObjectId $GroupObjectId -Mode $g.plan.modeTo -Actor $Actor -ActorObjectId $ActorObjectId -AppRole $AppRole -Reason $Reason
        if ("$($m.Result)" -ne 'ok') { return @{ Result = 'refused'; Reason = "$($g.name): $($m.Reason)" } }
        $lines.Add("the mode is $($g.plan.modeTo) now (was $($g.mode))")
    }
    $common = @{ ConnectionString = $ConnectionString; GroupObjectId = $GroupObjectId; Actor = $Actor; ActorObjectId = $ActorObjectId; AppRole = $AppRole; Reason = $Reason; RequestId = $RequestId; Log = $Log }
    $runs = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($b in @($g.plan.add | Where-Object { -not $_.already } | Group-Object { "$($_.until)" })) { $x = @{ Add = @($b.Group | ForEach-Object { $_.user }) }; if ($b.Name) { $x.Until = $b.Name }; $runs.Add($x) }
    if (@($g.plan.remove).Count) { $runs.Add(@{ Remove = @($g.plan.remove | ForEach-Object { $_.id }) }) }
    foreach ($x in $runs) {
        $r = Invoke-EpsTgtManualMembership @common @x
        if ("$($r.Result)" -in 'ok', 'partial') { $good++ }
        if ("$($r.Result)" -ne 'ok') { $bad.Add($r) }
        $lines.Add(("$($r.Text)" -replace "^$([regex]::Escape($g.name))[:;] ", ''))
    }
    if ($bad.Count -and -not $good) {
        if ($g.plan.modeTo) {
            $mb = Set-EpsTgtAssignMode -ConnectionString $ConnectionString -GroupObjectId $GroupObjectId -Mode $g.mode -Actor $Actor -ActorObjectId $ActorObjectId -AppRole $AppRole -Reason 'no member was written - the mode is put back'
            if ("$($mb.Result)" -ne 'ok') { return @{ Result = 'partial'; Text = "$($g.name): no member was written ($($bad[0].Reason)); its mode is $($g.plan.modeTo) now"; Reason = "$($bad[0].Reason)" } }
        }
        return @{ Result = "$($bad[0].Result)"; Reason = "$($g.name): $($bad[0].Reason)"; Text = "$($g.name): $($bad[0].Reason)" }
    }
    @{ Result = $(if ($bad.Count) { 'partial' } else { 'ok' }); Text = "$($g.name): $($lines -join '; ')."; Reason = $(if ($bad.Count) { "$(@($bad | ForEach-Object { $_.Reason }) -join '; ')" })
       Before = [ordered]@{ group = $g.name; mode = $g.mode; addedByHand = @($g.picks | ForEach-Object { $_.name }) }
       After = [ordered]@{ mode = $(if ($g.plan.modeTo) { $g.plan.modeTo } else { $g.mode }); added = @($g.plan.add | Where-Object { -not $_.already } | ForEach-Object { $_.user }); removed = @($g.plan.remove | ForEach-Object { $_.name }) } }
}
