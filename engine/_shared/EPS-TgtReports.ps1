# EntraPolicySuite -- Targeting Packages: the six reports + the coverage gap (build spec "Reporting"; TARGETING-ADJUSTMENTS
# item 30; owner 2026-12-06 scope "all must go in").
#
#   Each report = an HTML summary + a CSV, sent with Send-EpsMail AND kept as a file in EPS's own store (eps.TgtReportFile -
#   SQL is EPS's storage; no blob / file share). Each report is scheduled on its own: Targeting.Report.<id>.Schedule = Off
#   (the default) | Daily | Weekly | Monthly. Reports only READ CORE's snapshot tables - they change nothing.
#   item 35 (k): a report holds personal data, so the GUI's read is filtered by the caller's package Viewer role.

Set-StrictMode -Off

$script:EpsTgtReports = [ordered]@{
    'ca-pilot'          = @{ Package = 'CA'; Title = 'Conditional Access policies in pilot'; Flag = 'an include group is in Pilot1, Pilot2 or Pilot3' }
    'ca-guidance-gaps'  = @{ Package = 'CA'; Title = 'Conditional Access guidance gaps'; Flag = 'a Minimum or Recommended policy is off, report-only or still in pilot' }
    'ca-wrong-targeting' = @{ Package = 'CA'; Title = 'Conditional Access wrong targeting'; Flag = 'a linked group has a type that is not allowed, is unmanaged, or is a Dynamic group whose Assigned twin is ready to switch' }
    'ca-breakglass'     = @{ Package = 'CA'; Title = 'Conditional Access break-glass exclusions'; Flag = 'an enabled or report-only policy does not exclude the break-glass group or accounts' }
    'intune-pilot'      = @{ Package = 'Intune'; Title = 'Intune objects in pilot'; Flag = 'an include group is in Pilot1, Pilot2 or Pilot3' }
    'intune-unassigned' = @{ Package = 'Intune'; Title = 'Intune objects without assignments'; Flag = 'a policy, profile, baseline or app has no assignment' }
    'coverage-gap'      = @{ Package = 'CA'; Title = 'Coverage gap'; Flag = 'a user is in no Minimum CA policy, a device in no compliance policy, or a device has no tier' }
}
$script:EpsTgtPilotRings = @('Pilot1', 'Pilot2', 'Pilot3', 'Pilot')
# the report's KEY in setting names and in the GUI's routes (a setting key is Feature.Name words: Targeting.Report.<Key>.Schedule)
$script:EpsTgtReportKeys = [ordered]@{ 'ca-pilot' = 'CaPilot'; 'ca-guidance-gaps' = 'CaGuidanceGaps'; 'ca-wrong-targeting' = 'CaWrongTargeting'; 'ca-breakglass' = 'CaBreakGlass'
    'intune-pilot' = 'IntunePilot'; 'intune-unassigned' = 'IntuneUnassigned'; 'coverage-gap' = 'CoverageGap' }

function ConvertTo-EpsTgtReportKey {
    # PURE. 'ca-pilot' -> 'CaPilot' ($null for an unknown report)
    param([string]$Report)
    $script:EpsTgtReportKeys["$Report"]
}

function ConvertFrom-EpsTgtReportKey {
    # PURE. 'CaPilot' (any case) or 'ca-pilot' -> 'ca-pilot' ($null for an unknown name)
    param([string]$Name)
    if ($script:EpsTgtReportKeys.Contains("$Name")) { return "$Name" }
    foreach ($k in $script:EpsTgtReportKeys.Keys) { if ($script:EpsTgtReportKeys[$k] -ieq "$Name") { return $k } }
    $null
}

function ConvertTo-EpsTgtCsv {
    # PURE. RFC 4180 CSV, safe in Excel: a cell that starts with = + - @ (or a tab / CR) gets a leading ' (names are
    # directory values someone else wrote). Kept here on purpose (the engine does not load the web API's helper).
    param([object[]]$Rows = @(), [string[]]$Columns)
    $esc = { param($v) $s = if ($null -eq $v) { '' } elseif ($v -is [datetime]) { $v.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0}', $v) }
        if ($s -match '^[=+\-@\t\r]') { $s = "'" + $s }
        if ($s -match '[",\r\n]') { '"' + $s.Replace('"', '""') + '"' } else { $s } }
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add((@($Columns | ForEach-Object { & $esc $_ }) -join ','))
    foreach ($r in $Rows) { $lines.Add((@($Columns | ForEach-Object { & $esc $r.$_ }) -join ',')) }
    $lines -join "`r`n"
}

function Get-EpsTgtLinkedLifecycles {
    # PURE. target id -> the lifecycles of its INCLUDE groups
    param([object[]]$Links = @(), [hashtable]$GroupsById = @{}, [string]$Kind)
    $out = @{}
    foreach ($l in @($Links | Where-Object { "$($_.TargetKind)" -eq $Kind -and "$($_.Role)" -eq 'Include' })) {
        $g = $GroupsById["$($l.ObjectId)".ToLowerInvariant()]; $k = "$($l.TargetId)".ToLowerInvariant()
        if (-not $out.ContainsKey($k)) { $out[$k] = [System.Collections.Generic.List[string]]::new() }
        if ($g -and "$($g.Lifecycle)") { $out[$k].Add("$($g.Lifecycle)") }
    }
    $out
}

function Get-EpsTgtReportRows {
    <#
      PURE. One report's rows from the snapshot -Data @{ Ca (TgtCaSnap rows); Links (TgtLinkSnap); Groups (TgtGroupSnap);
      Intune (TgtIntuneSnap); Members (TgtMemberSnap); Users / Devices (@{ Id; Name }); CaBodies (policy id -> body: who
      a policy includes); AllowedTypes @{ CA = @('Dynamic','Assigned'); Intune = ... }; TwinParity @{ dynamicId = colour } }.
      Returns @{ Report; Title; Columns; Rows; Summary }.
    #>
    param([Parameter(Mandatory)][string]$Report, [Parameter(Mandatory)][hashtable]$Data)
    $def = $script:EpsTgtReports[$Report]
    if (-not $def) { throw "no report named '$Report'" }
    $gById = @{}; foreach ($g in @($Data.Groups)) { if ($g) { $gById["$($g.ObjectId)".ToLowerInvariant()] = $g } }
    $stateText = { param($s) switch ("$s") { 'enabled' { 'On' } 'disabled' { 'Off' } 'enabledForReportingButNotEnforced' { 'Report-only' } default { "$s" } } }
    $rows = [System.Collections.Generic.List[object]]::new(); $cols = @()
    switch ($Report) {
        'ca-pilot' {
            $cols = 'Policy', 'State', 'Guidance', 'PilotGroups'
            $lc = Get-EpsTgtLinkedLifecycles -Links $Data.Links -GroupsById $gById -Kind 'CA'
            foreach ($p in @($Data.Ca)) {
                $pil = @($lc["$($p.PolicyId)".ToLowerInvariant()] | Where-Object { $_ -in $script:EpsTgtPilotRings } | Select-Object -Unique)
                if ($pil.Count) { $rows.Add([pscustomobject]@{ Policy = "$($p.DisplayName)"; State = (& $stateText $p.State); Guidance = "$($p.Guidance)"; PilotGroups = ($pil -join ', ') }) }
            }
        }
        'ca-guidance-gaps' {
            $cols = 'Policy', 'Guidance', 'State', 'Lifecycle', 'Gap'
            $lc = Get-EpsTgtLinkedLifecycles -Links $Data.Links -GroupsById $gById -Kind 'CA'
            foreach ($p in @($Data.Ca | Where-Object { "$($_.Guidance)" -in 'Minimum', 'Recommended' })) {
                $pil = @($lc["$($p.PolicyId)".ToLowerInvariant()] | Where-Object { $_ -in $script:EpsTgtPilotRings } | Select-Object -Unique)
                $gap = if ("$($p.State)" -eq 'disabled') { 'off' } elseif ("$($p.State)" -eq 'enabledForReportingButNotEnforced') { 'report-only' } elseif ($pil.Count) { 'still in pilot' }
                if ($gap) { $rows.Add([pscustomobject]@{ Policy = "$($p.DisplayName)"; Guidance = "$($p.Guidance)"; State = (& $stateText $p.State); Lifecycle = $(if ($pil.Count) { $pil -join ', ' } else { 'Prod' }); Gap = $gap }) }
            }
        }
        'ca-wrong-targeting' {
            $cols = 'Policy', 'Group', 'Role', 'GroupType', 'Finding'
            $allowed = @($(if ($Data.AllowedTypes -and $Data.AllowedTypes.CA) { $Data.AllowedTypes.CA } else { 'Dynamic', 'Assigned' }))
            $pol = @{}; foreach ($p in @($Data.Ca)) { $pol["$($p.PolicyId)".ToLowerInvariant()] = $p }
            foreach ($l in @($Data.Links | Where-Object { "$($_.TargetKind)" -eq 'CA' })) {
                $g = $gById["$($l.ObjectId)".ToLowerInvariant()]; $p = $pol["$($l.TargetId)".ToLowerInvariant()]
                $find = [System.Collections.Generic.List[string]]::new()
                if (-not $g -or $g.Unmanaged -eq $true) { $find.Add('unmanaged group') }
                elseif ("$($g.GroupType)" -notin $allowed) { $find.Add("group type $($g.GroupType) is not allowed for CA") }
                if ($g -and "$($g.GroupType)" -eq 'Dynamic' -and $Data.TwinParity -and "$($Data.TwinParity["$($g.ObjectId)".ToLowerInvariant()])" -eq 'green') { $find.Add('its Assigned twin is green - ready to switch') }
                if ($find.Count) { $rows.Add([pscustomobject]@{ Policy = $(if ($p) { "$($p.DisplayName)" } else { "$($l.TargetName)" }); Group = $(if ($g) { "$($g.DisplayName)" } else { "$($l.ObjectId)" }); Role = "$($l.Role)"; GroupType = $(if ($g) { "$($g.GroupType)" } else { '' }); Finding = ($find -join '; ') }) }
            }
        }
        'ca-breakglass' {
            $cols = 'Policy', 'State', 'BreakGlass'
            foreach ($p in @($Data.Ca | Where-Object { "$($_.State)" -in 'enabled', 'enabledForReportingButNotEnforced' -and "$($_.BreakGlass)" -ne 'ok' })) { $rows.Add([pscustomobject]@{ Policy = "$($p.DisplayName)"; State = (& $stateText $p.State); BreakGlass = 'missing' }) }
        }
        'intune-pilot' {
            $cols = 'Object', 'ObjectType', 'Platform', 'PilotGroups'
            $lc = Get-EpsTgtLinkedLifecycles -Links $Data.Links -GroupsById $gById -Kind 'Intune'
            foreach ($o in @($Data.Intune)) {
                $pil = @($lc["$($o.ObjectId)".ToLowerInvariant()] | Where-Object { $_ -in $script:EpsTgtPilotRings } | Select-Object -Unique)
                if ($pil.Count) { $rows.Add([pscustomobject]@{ Object = "$($o.Name)"; ObjectType = "$($o.ObjectType)"; Platform = "$($o.Platform)"; PilotGroups = ($pil -join ', ') }) }
            }
        }
        'intune-unassigned' {
            $cols = 'Object', 'ObjectType', 'Platform', 'LastModified'
            $has = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); foreach ($l in @($Data.Links | Where-Object { "$($_.TargetKind)" -eq 'Intune' })) { [void]$has.Add("$($l.TargetId)") }
            foreach ($id in @($Data.IntuneAssignedAll)) { [void]$has.Add("$id") }   # objects assigned to All users / All devices only
            foreach ($o in @($Data.Intune | Where-Object { $_.Readable -ne $false -and $_.Readable -ne 0 })) { if (-not $has.Contains("$($o.ObjectId)")) { $rows.Add([pscustomobject]@{ Object = "$($o.Name)"; ObjectType = "$($o.ObjectType)"; Platform = "$($o.Platform)"; LastModified = $o.LastModifiedUtc }) } }
        }
        'coverage-gap' {
            $cols = 'Kind', 'Name', 'Gap'
            $members = @{}; foreach ($m in @($Data.Members)) { $k = "$($m.GroupObjectId)".ToLowerInvariant(); if (-not $members.ContainsKey($k)) { $members[$k] = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase) }; [void]$members[$k].Add("$($m.MemberId)") }
            $unknown = [System.Collections.Generic.List[string]]::new()
            # users in no enabled Minimum policy (a policy that includes All users covers everyone; its include groups' members otherwise)
            $minIds = @($Data.Ca | Where-Object { "$($_.Guidance)" -eq 'Minimum' -and "$($_.State)" -eq 'enabled' } | ForEach-Object { "$($_.PolicyId)".ToLowerInvariant() })
            $allUsers = $false; $covered = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($pid1 in $minIds) {
                $b = if ($Data.CaBodies) { $Data.CaBodies[$pid1] } else { $null }
                if ($b -and @($b.conditions.users.includeUsers) -contains 'All') { $allUsers = $true }
                foreach ($u in @($b.conditions.users.includeUsers | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' })) { [void]$covered.Add("$u") }
                foreach ($l in @($Data.Links | Where-Object { "$($_.TargetKind)" -eq 'CA' -and "$($_.TargetId)".ToLowerInvariant() -eq $pid1 -and "$($_.Role)" -eq 'Include' })) {
                    $s = $members["$($l.ObjectId)".ToLowerInvariant()]; if ($s) { foreach ($x in $s) { [void]$covered.Add($x) } } else { $unknown.Add("$($l.ObjectId)") }
                }
            }
            if (-not $allUsers) { foreach ($u in @($Data.Users)) { if (-not $covered.Contains("$($u.Id)")) { $rows.Add([pscustomobject]@{ Kind = 'user'; Name = "$($u.Name)"; Gap = 'in no enabled Minimum CA policy' }) } } }
            # devices in no compliance policy
            $comp = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $allDev = $false
            $compIds = @($Data.Intune | Where-Object { "$($_.ObjectType)" -match '(?i)compliance' } | ForEach-Object { "$($_.ObjectId)".ToLowerInvariant() })
            if (@($Data.IntuneAssignedAll | Where-Object { $compIds -contains "$_".ToLowerInvariant() }).Count) { $allDev = $true }
            foreach ($l in @($Data.Links | Where-Object { "$($_.TargetKind)" -eq 'Intune' -and "$($_.Role)" -eq 'Include' -and $compIds -contains "$($_.TargetId)".ToLowerInvariant() })) { $s = $members["$($l.ObjectId)".ToLowerInvariant()]; if ($s) { foreach ($x in $s) { [void]$comp.Add($x) } } else { $unknown.Add("$($l.ObjectId)") } }
            if (-not $allDev) { foreach ($d in @($Data.Devices)) { if (-not $comp.Contains("$($d.Id)")) { $rows.Add([pscustomobject]@{ Kind = 'device'; Name = "$($d.Name)"; Gap = 'in no compliance policy' }) } } }
            # devices with no tier: in no group whose definition carries a Tier dimension value
            $tiered = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($g in @($Data.Groups | Where-Object { "$($_.Dims)" -match '(?i)"Tier[0-9]?"|Tier[0-3]' })) { $s = $members["$($g.ObjectId)".ToLowerInvariant()]; if ($s) { foreach ($x in $s) { [void]$tiered.Add($x) } } }
            foreach ($d in @($Data.Devices)) { if (-not $tiered.Contains("$($d.Id)")) { $rows.Add([pscustomobject]@{ Kind = 'device'; Name = "$($d.Name)"; Gap = 'has no tier' }) } }
            $Data.Unknown = @($unknown | Select-Object -Unique)
        }
    }
    $sum = "$($rows.Count) finding(s): $($def.Flag)."
    if ($Report -eq 'coverage-gap' -and @($Data.Unknown).Count) { $sum += " $(@($Data.Unknown).Count) linked group(s) have no stored member list yet - refresh their members for a complete answer." }
    @{ Report = $Report; Title = $def.Title; Package = $def.Package; Columns = @($cols); Rows = $rows.ToArray(); Summary = $sum }
}

function Get-EpsTgtReportData {
    # the snapshot the reports read (CORE's tables + the stored CA bodies + the directory store) - read only
    param([Parameter(Mandatory)][string]$ConnectionString, [switch]$WithPeople)
    $q = { param($sql) @(Invoke-EpsSql -ConnectionString $ConnectionString -Query $sql) }
    $d = @{
        Ca = & $q 'SELECT PolicyId, Number, DisplayName, State, Guidance, GuidanceSource, BreakGlass FROM eps.TgtCaSnap'
        Links = & $q 'SELECT ObjectId, TargetKind, TargetId, TargetName, TargetType, Role, FilterId, FilterMode, Intent FROM eps.TgtLinkSnap'
        Groups = & $q 'SELECT ObjectId, DisplayName, DefinitionId, PackageId, GroupType, Lifecycle, Role, Target, Dims, MemberCount, Unmanaged FROM eps.TgtGroupSnap'
        Intune = @(& $q 'SELECT ObjectId, Name, ObjectType, Platform, LastModifiedUtc, Readable FROM eps.TgtIntuneSnap' | Where-Object { -not (Test-EpsTgtIntuneDefault "$($_.ObjectId)") })   # 2.1.146: never Microsoft's own defaults
        AllowedTypes = @{ CA = @("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.AllowedTypes.CA' -Default 'Dynamic,Assigned')" -split '\s*,\s*' | Where-Object { $_ }) }
    }
    # a Dynamic group's twin parity by counts (the member-level parity is the switch preview's)
    $tp = @{}; $pfx = @{}
    foreach ($grp in @($d.Groups | Where-Object { "$($_.GroupType)" -eq 'Dynamic' -and $_.DefinitionId -is [string] })) {
        # 2.1.146 NEW-NAMES-1: the Assigned group with the chosen prefix first
        $pkT = "$($grp.PackageId)"; if (-not $pfx.ContainsKey($pkT)) { $pfx[$pkT] = if ($pkT) { "$((Get-EpsTgtPrefixes -ConnectionString $ConnectionString -Package $pkT).Target)" } else { '' } }
        $twin = Select-EpsTgtOfType -Type 'Assigned' -Prefix $pfx[$pkT] -Groups @($d.Groups | Where-Object { "$($_.DefinitionId)" -eq "$($grp.DefinitionId)" })
        if ($twin -and $grp.MemberCount -is [int] -and $twin.MemberCount -is [int]) {
            $diff = [math]::Abs([int]$grp.MemberCount - [int]$twin.MemberCount); $base = [math]::Max([int]$grp.MemberCount, [int]$twin.MemberCount)
            $tp["$($grp.ObjectId)".ToLowerInvariant()] = $(if ($diff -le $script:EpsTgtParity.GreenAbsolute -or ($base -and 100.0 * $diff / $base -le $script:EpsTgtParity.GreenPercent)) { 'green' } else { 'other' })
        }
    }
    $d.TwinParity = $tp
    if ($WithPeople) {
        $d.Members = & $q 'SELECT GroupObjectId, MemberId, MemberType FROM eps.TgtMemberSnap'
        $d.Users = @(& $q "SELECT ObjectId, COALESCE(Principal, DisplayName) AS Name FROM eps.DirectoryObject WHERE Kind = N'user'" | ForEach-Object { @{ Id = "$($_.ObjectId)"; Name = "$($_.Name)" } })
        $d.Devices = @(& $q "SELECT ObjectId, DisplayName AS Name FROM eps.DirectoryObject WHERE Kind = N'device'" | ForEach-Object { @{ Id = "$($_.ObjectId)"; Name = "$($_.Name)" } })
        $bodies = @{}; foreach ($b in (& $q 'SELECT PolicyId, BodyJson FROM eps.CaPolicy')) { try { $bodies["$($b.PolicyId)".ToLowerInvariant()] = ($b.BodyJson | ConvertFrom-Json -Depth 30) } catch { } }
        $d.CaBodies = $bodies
    }
    $d
}

function Get-EpsTgtReport {
    <#
      The GUI's read of one report (item 35 k: the caller needs the Viewer role in the report's package). Returns the rows
      (Get-EpsTgtReportRows) or @{ Refused; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Report, [Parameter(Mandatory)][string]$Identity, [string]$ObjectId, [string]$AppRole)
    $def = $script:EpsTgtReports[$Report]
    if (-not $def) { return @{ Refused = $true; Reason = "no report named '$Report'" } }
    $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Identity -ObjectId $ObjectId -Action 'report' -PackageIds @($def.Package) -AppRole $AppRole
    if (-not $chk.Allowed) { return @{ Refused = $true; Reason = $chk.Reason } }
    Get-EpsTgtReportRows -Report $Report -Data (Get-EpsTgtReportData -ConnectionString $ConnectionString -WithPeople:($Report -eq 'coverage-gap'))
}

function New-EpsTgtReportHtml {
    # the mail body: the summary + the first rows (the CSV carries all of them)
    param([Parameter(Mandatory)]$Result, $Footer = @{}, [int]$MaxRows = 50)
    $rows = @($Result.Rows | Select-Object -First $MaxRows)
    if (Get-Command New-EpsMailBody -ErrorAction SilentlyContinue) {
        return (New-EpsMailBody -Summary "$($Result.Title): $($Result.Summary)$(if (@($Result.Rows).Count -gt $MaxRows) { " The first $MaxRows are shown; the attached CSV has all $(@($Result.Rows).Count)." })" -Rows $rows -Columns $Result.Columns `
            -WhatToDo 'Open Targeting for the details and the actions.' -ButtonText 'Open Targeting' -ButtonPage 'targeting' -Footer $Footer)
    }
    $enc = { param($v) [System.Net.WebUtility]::HtmlEncode("$v") }
    "<h2>$(& $enc $Result.Title)</h2><p>$(& $enc $Result.Summary)</p><table><tr>$(@($Result.Columns | ForEach-Object { "<th>$(& $enc $_)</th>" }) -join '')</tr>$(@($rows | ForEach-Object { $r = $_; "<tr>$(@($Result.Columns | ForEach-Object { "<td>$(& $enc $r.$_)</td>" }) -join '')</tr>" }) -join '')</table>"
}

function Invoke-EpsTgtReportRun {
    <#
      ENGINE: one report made, kept (eps.TgtReportFile: the HTML + the CSV) and mailed (Send-EpsMail, the CSV attached).
      A failed mail never loses the report: it is kept with the mail's outcome. Returns @{ Report; Rows; FileId; Mail }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Report, [string]$RequestedBy = 'schedule', [switch]$NoMail, [hashtable]$Data)
    # review M: a person's "Send now" (the bridge, or the TargetingReports job's request) respects TargetingReports.Enabled -
    # refused with the switched-off text, nothing made or mailed (the schedule runs only while the job is on anyway)
    if ($RequestedBy -ne 'schedule') {
        $off = Get-EpsTgtFeatureOff -ConnectionString $ConnectionString -Key 'TargetingReports.Enabled' -What 'Sending a targeting report'
        if ($off) { return @{ Report = $Report; Rows = 0; FileId = $null; Mail = "not made: $off"; Refused = $true; Reason = $off } }
    }
    if (-not $Data) { $Data = Get-EpsTgtReportData -ConnectionString $ConnectionString -WithPeople:($Report -eq 'coverage-gap') }
    $r = Get-EpsTgtReportRows -Report $Report -Data $Data
    $cfg = if (-not $NoMail) { Get-EpsMailConfig -ConnectionString $ConnectionString }
    $footer = if ($cfg) { @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId } } else { @{} }
    # MAI-01: the mail's body is built by New-EpsMailBody in this function (one layout); the stored file keeps the same HTML
    $max = 50
    $html = New-EpsMailBody -Summary "$($r.Title): $($r.Summary)$(if (@($r.Rows).Count -gt $max) { " The first $max are shown; the attached CSV has all $(@($r.Rows).Count)." })" -Rows @($r.Rows | Select-Object -First $max) -Columns $r.Columns `
        -WhatToDo 'Open Targeting for the details and the actions.' -ButtonText 'Open Targeting' -ButtonPage 'targeting' -Footer $footer
    $csv = ConvertTo-EpsTgtCsv -Rows $r.Rows -Columns $r.Columns
    $mail = 'not sent'
    if (-not $NoMail) {
        $m = Send-EpsMail -PrefType 'report' -Config $cfg -Subject (New-EpsMailSubject -Environment $cfg.Environment -What "$($r.Title): $(@($r.Rows).Count) finding(s)") -Html $html -Attachments @(@{ Name = "$Report-$([datetime]::UtcNow.ToString('yyyyMMdd')).csv"; Bytes = [Text.Encoding]::UTF8.GetBytes($csv); ContentType = 'text/csv' })
        $mail = "$(if ($m.Sent) { 'sent' } else { 'not sent' }): $($m.Reason)"
    }
    # CORE's eps.TgtReportFile: one row per run - Kind = the report, Content = the CSV, Html = the mail body
    $id = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ r = $Report; f = "$Report-$([datetime]::UtcNow.ToString('yyyyMMdd-HHmm')).csv"; n = @($r.Rows).Count; h = $html; c = $csv; m = $mail.Substring(0, [math]::Min(400, $mail.Length)); b = $RequestedBy } -Query @'
INSERT INTO eps.TgtReportFile (Kind, FileName, Format, RowsFlagged, Content, Html, MailResult, RequestedBy) OUTPUT INSERTED.FileId VALUES (@r, @f, N'csv', @n, @c, @h, @m, @b);
'@
    # keep 90 days of files per report
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $Report } -Query 'DELETE FROM eps.TgtReportFile WHERE Kind = @r AND CreatedAtUtc < DATEADD(day, -90, SYSUTCDATETIME())')
    @{ Report = $Report; Rows = @($r.Rows).Count; FileId = $id; Mail = $mail }
}

function Test-EpsTgtReportDue {
    # PURE. Is a scheduled report due now? Off never; Daily = none in the last 23 h; Weekly = none in the last 6 days 23 h
    # and it is Monday (UTC); Monthly = none this calendar month (UTC)
    param([string]$Schedule = 'Off', [Nullable[datetime]]$LastUtc, [datetime]$NowUtc = [datetime]::UtcNow)
    switch ("$Schedule") {
        'Daily' { return (-not $LastUtc -or ($NowUtc - [datetime]$LastUtc).TotalHours -ge 23) }
        'Weekly' { return ($NowUtc.DayOfWeek -eq 'Monday' -and (-not $LastUtc -or ($NowUtc - [datetime]$LastUtc).TotalHours -ge 167)) }
        'Monthly' { return (-not $LastUtc -or ([datetime]$LastUtc).Year -ne $NowUtc.Year -or ([datetime]$LastUtc).Month -ne $NowUtc.Month) }
        default { return $false }
    }
}

function Invoke-EpsTgtReportSchedule {
    <#
      ENGINE (the scheduler's tick, job TargetingReports): every report whose schedule is due is made, kept and mailed once.
      The schedule per report: Targeting.Report.<id>.Schedule (Off by default). Returns one @{ Report; Due; Result } per report.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    $data = $null; $out = [System.Collections.Generic.List[object]]::new()
    foreach ($id in $script:EpsTgtReports.Keys) {
        $sch = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name "Targeting.Report.$(ConvertTo-EpsTgtReportKey $id).Schedule" -Default 'Weekly')"
        $last = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ r = $id } -Query "SELECT MAX(CreatedAtUtc) FROM eps.TgtReportFile WHERE Kind = @r AND RequestedBy = N'schedule'"
        $due = Test-EpsTgtReportDue -Schedule $sch -LastUtc $(if ($last -is [datetime]) { [datetime]::SpecifyKind($last, 'Utc') }) -NowUtc $NowUtc
        if (-not $due) { $out.Add(@{ Report = $id; Due = $false; Schedule = $sch }); continue }
        if (-not $data) { $data = Get-EpsTgtReportData -ConnectionString $ConnectionString -WithPeople }
        $res = try { Invoke-EpsTgtReportRun -ConnectionString $ConnectionString -Report $id -RequestedBy 'schedule' -Data $data } catch { @{ Report = $id; Error = "$($_.Exception.Message)" } }
        $out.Add(@{ Report = $id; Due = $true; Schedule = $sch; Result = $res })
    }
    , $out.ToArray()
}

function Get-EpsTgtReportFiles {
    # the kept report files (the GUI's list + download), newest first - the caller's Viewer role per package applies
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Identity, [string]$ObjectId, [string]$Report, [long]$FileId, [string]$AppRole)
    $vis = @(Get-EpsTgtVisiblePackages -ConnectionString $ConnectionString -Identity $Identity -ObjectId $ObjectId)
    $ids = @($script:EpsTgtReports.Keys | Where-Object { $vis -contains $script:EpsTgtReports[$_].Package -and (-not $Report -or $_ -eq $Report) })
    if (-not $ids.Count) { return @() }
    if ($FileId) { return @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = $FileId; j = (ConvertTo-Json -InputObject $ids -Compress) } -Query 'SELECT FileId AS Id, Kind AS Report, FileName, CreatedAtUtc, RowsFlagged AS [Rows], Html, Content AS Csv, MailResult, RequestedBy FROM eps.TgtReportFile WHERE FileId = @i AND Kind IN (SELECT value FROM OPENJSON(@j))') }
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject $ids -Compress) } -Query 'SELECT TOP (200) FileId AS Id, Kind AS Report, FileName, CreatedAtUtc, RowsFlagged AS [Rows], MailResult, RequestedBy FROM eps.TgtReportFile WHERE Kind IN (SELECT value FROM OPENJSON(@j)) ORDER BY CreatedAtUtc DESC')
}
