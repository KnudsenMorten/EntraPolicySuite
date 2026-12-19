# EntraPolicySuite -- the people store, ENGINE side (framework PEOPLE-SEARCH-1 §12.4d), and the daily "Get Started not
# completed" mail (WIZARD-1). Loaded by the engine only - the web app never loads this file (it makes no Graph call).
#
#   * Update-EpsDirectoryStore - the SCOPED collect, once a day on the engine check's existing schedule: only the principals
#     EPS's own rows name (alert and report recipients, the exclude lists, the access list, the break-glass accounts, the
#     tamper allow list and the API applications, the groups the rule conditions name) plus the tenant's verified domains.
#     Never a whole-directory crawl.
#   * Invoke-EpsDirectoryLookups - the TARGETED lookups the web app queued (eps.DirectoryLookup: kind + key, validated
#     again here); the Graph path is built HERE (Get-EpsDirectoryGraphPath), never taken from the request.
#   * the rights: only what the engine holds always (engine/rights/eps-rights.json): User.Read.All, Device.Read.All,
#     Group.ReadWrite.All (read), Application.Read.All, Organization.Read.All - no new right.
#   * Send-EpsGetStartedReminder - once a day while a required Get Started step is open, to the alert recipients, through
#     the one mail path (Send-EpsMail); audited (mail.getstarted); stops by itself when every required step is done.
# Dot-source EPS-SqlStore, EPS-Graph, EPS-Scheduler, EPS-Audit, EPS-Mail, EPS-Onboarding and EPS-Wizard first.

Set-StrictMode -Off
$script:EpsDirectoryCollectMax = 150   # keys per collect (each one small Graph read)
$script:EpsDirectoryLookupBatch = 10   # lookups answered per engine check

function Get-EpsDirectoryGraphPath {
    <#
      PURE. A validated key (Test-EpsDirectoryKey) -> the ONE Graph v1.0 read that answers it, built here from fixed text;
      the key is the only value in it (single quotes doubled, then URL-escaped). $null for a key that is not valid.
    #>
    # -Tags (2.1.148): a user or device is read with what the tags need (on / off, synced from AD, the extension attributes) - the same
    # read and the same right (User.Read.All, Device.Read.All)
    param([Parameter(Mandatory)]$Key, [int]$Top = 25, [switch]$Tags)
    if (-not $Key -or -not $Key.Ok) { return $null }
    $e = [uri]::EscapeDataString(("$($Key.Key)").Replace("'", "''"))
    $sel = @{ user = 'id,displayName,userPrincipalName,mail'; group = 'id,displayName,mail'; device = 'id,deviceId,displayName,operatingSystem'; application = 'id,appId,displayName' }[$Key.Kind]
    if ($Tags) { $sel += switch ("$($Key.Kind)") { 'user' { ',accountEnabled,onPremisesSyncEnabled,onPremisesExtensionAttributes' } 'device' { ',accountEnabled,extensionAttributes' } default { '' } } }
    switch ("$($Key.Kind)|$($Key.KeyType)") {
        'user|id'          { return "users/$e`?`$select=$sel" }
        'user|upn'         { return "users?`$filter=userPrincipalName eq '$e' or mail eq '$e'&`$select=$sel&`$top=$Top" }
        'user|prefix'      { return "users?`$filter=startswith(displayName,'$e') or startswith(userPrincipalName,'$e') or startswith(mail,'$e')&`$select=$sel&`$top=$Top" }
        'group|id'         { return "groups/$e`?`$select=$sel" }
        'group|upn'        { return "groups?`$filter=mail eq '$e'&`$select=$sel&`$top=$Top" }
        'group|prefix'     { return "groups?`$filter=startswith(displayName,'$e') or startswith(mail,'$e')&`$select=$sel&`$top=$Top" }
        'device|id'        { return "devices?`$filter=deviceId eq '$e'&`$select=$sel&`$top=$Top" }
        'device|prefix'    { return "devices?`$filter=startswith(displayName,'$e')&`$select=$sel&`$top=$Top" }
        'application|id'   { return "servicePrincipals?`$filter=appId eq '$e'&`$select=$sel&`$top=$Top" }
        'application|prefix' { return "servicePrincipals?`$filter=startswith(displayName,'$e')&`$select=$sel&`$top=$Top" }
        'domain|prefix'    { return 'organization?$select=verifiedDomains' }
    }
    $null
}

function ConvertTo-EpsDirectoryRows {
    # PURE. Graph's answer for one kind -> store rows @{ k; i; n; p; m; d } (a domain answer: the organization's verified
    # domains, those matching -Filter when given)
    param([Parameter(Mandatory)][string]$Kind, $Answer, [string]$Filter)
    $items = if ($null -eq $Answer) { @() }
             elseif (($Answer -is [System.Collections.IDictionary] -and $Answer.Contains('value')) -or ($Answer -isnot [System.Collections.IDictionary] -and $Answer.PSObject.Properties.Name -contains 'value')) { @($Answer.value) }
             else { @($Answer) }
    $s = { param($v) if ($null -eq $v) { $null } else { "$v" } }
    @(foreach ($x in $items) {
        if ($null -eq $x) { continue }
        switch ($Kind) {
            'user'        { if ($x.id) { @{ k = 'user'; i = "$($x.id)"; n = (& $s $x.displayName); p = (& $s $x.userPrincipalName); m = (& $s $x.mail); d = $null } } }
            'group'       { if ($x.id) { @{ k = 'group'; i = "$($x.id)"; n = (& $s $x.displayName); p = $null; m = (& $s $x.mail); d = $null } } }
            'device'      { if ($x.id) { @{ k = 'device'; i = "$($x.id)"; n = (& $s $x.displayName); p = (& $s $x.deviceId); m = $null; d = (& $s $x.operatingSystem) } } }
            'application' { if ($x.id) { @{ k = 'application'; i = "$($x.id)"; n = (& $s $x.displayName); p = (& $s $x.appId); m = $null; d = $null } } }
            'domain' {
                foreach ($d in @($x.verifiedDomains)) {
                    $nm = "$($d.name)".Trim().TrimEnd('.').ToLowerInvariant(); if (-not $nm) { continue }
                    if ($Filter -and $nm.IndexOf($Filter.ToLowerInvariant()) -lt 0) { continue }
                    @{ k = 'domain'; i = $nm; n = $nm; p = $nm; m = $null; d = $(if ($d.isDefault) { 'default' } elseif ($d.isInitial) { 'initial' } else { $null }) }
                }
            }
        }
    })
}

function ConvertTo-EpsDirectoryTagAnswer {
    # PURE. 2.1.148. Graph's answer of a -Tags read -> the JSON the page shows: @( { id; name; upn; os; on; synced; x: { extensionAttributeN:
    # value } } ), at most 10; empty attributes left out. '' for a kind without tags
    param([Parameter(Mandatory)][string]$Kind, $Answer)
    if ($Kind -notin 'user', 'device') { return '' }
    $items = if ($null -eq $Answer) { @() } elseif ($Answer -is [System.Collections.IDictionary]) { if ($Answer.Contains('value')) { @($Answer.value) } else { @($Answer) } } elseif ($Answer.PSObject.Properties['value']) { @($Answer.value) } else { @($Answer) }
    $out = @(foreach ($o in @($items | Where-Object { $_ -and $_.id } | Select-Object -First 10)) {
        $e = if ($Kind -eq 'user') { $o.onPremisesExtensionAttributes } else { $o.extensionAttributes }
        $x = [ordered]@{}; foreach ($i in 1..15) { $v = if ($e) { "$($e."extensionAttribute$i")" } else { '' }; if ($v) { $x["extensionAttribute$i"] = $v } }
        [ordered]@{ id = "$($o.id)".ToLowerInvariant(); name = "$($o.displayName)"; upn = "$($o.userPrincipalName)"; os = "$($o.operatingSystem)"; on = ($o.accountEnabled -ne $false); synced = ($o.onPremisesSyncEnabled -eq $true); x = $x }
    })
    ConvertTo-Json -InputObject $out -Compress -Depth 4
}

function Save-EpsDirectoryObjects {
    # the engine: upsert the rows (a collected entry stays 'collect'); returns how many
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Rows = @(), [ValidateSet('collect', 'lookup')][string]$Source = 'lookup')
    $r = @($Rows | Where-Object { $_ -and $_.k -and $_.i })
    if (-not $r.Count) { return 0 }
    $j = ConvertTo-Json -InputObject @($r) -Compress -Depth 4
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $j; src = $Source } -Query @'
MERGE eps.DirectoryObject AS t
USING (SELECT k, i, LEFT(n, 400) AS n, LEFT(p, 320) AS p, LEFT(m, 320) AS m, LEFT(d, 400) AS d FROM OPENJSON(@j) WITH (k NVARCHAR(20) '$.k', i NVARCHAR(100) '$.i', n NVARCHAR(MAX) '$.n', p NVARCHAR(MAX) '$.p', m NVARCHAR(MAX) '$.m', d NVARCHAR(MAX) '$.d')) AS x
ON t.Kind = x.k AND t.ObjectId = x.i
WHEN MATCHED THEN UPDATE SET DisplayName = x.n, Principal = x.p, Mail = x.m, Detail = x.d, Source = CASE WHEN @src = 'collect' THEN 'collect' ELSE t.Source END, SeenAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (Kind, ObjectId, DisplayName, Principal, Mail, Detail, Source) VALUES (x.k, x.i, x.n, x.p, x.m, x.d, @src);
'@)
    $r.Count
}

function Read-EpsDirectoryKey {
    # the engine: ONE key read from Graph -> store rows. Throws Graph's message on an error (the caller records it).
    # -All (the collect's domain read): every verified domain; a typed domain lookup keeps those that contain the text
    param([Parameter(Mandatory)]$Key, [switch]$All)
    $path = Get-EpsDirectoryGraphPath -Key $Key
    if (-not $path) { throw "not a key the engine reads: $($Key.Error)" }
    $ans = Invoke-EpsGraph -Path $path
    @(ConvertTo-EpsDirectoryRows -Kind $Key.Kind -Answer $ans -Filter $(if ($Key.Kind -eq 'domain' -and -not $All) { $Key.Key }))
}

function Invoke-EpsDirectoryLookups {
    <#
      The engine (every engine check and wake-up): answers the oldest pending lookups (at most 10), each key validated
      AGAIN here; a key that does not pass is Failed with the reason, never read. Never throws. @{ Done; Failed; Lines }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $out = @{ Done = 0; Failed = 0; Lines = [System.Collections.Generic.List[string]]::new() }
    try {
        $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = $script:EpsDirectoryLookupBatch } -Query "SELECT TOP (@n) LookupId, Kind, KeyType, KeyText FROM eps.DirectoryLookup WHERE Status = 'Pending' ORDER BY LookupId")
    } catch { $out.Lines.Add("people store: the lookups could not be read ($($_.Exception.Message))"); return $out }
    foreach ($q in $rows) {
        $st = 'Done'; $found = 0; $err = $null; $tagJson = ''
        $key = Test-EpsDirectoryKey -Kind "$($q.Kind)" -Text "$($q.KeyText)"
        if (-not $key.Ok -or $key.KeyType -ne "$($q.KeyType)") { $st = 'Failed'; $err = "refused: $(if ($key.Error) { $key.Error } else { 'the key type does not match the key' })" }
        else {
            try {
                if ($key.Kind -in 'user', 'device') {
                    # 2.1.148: ONE read gives the name list its rows and the page the tag values as they are in Entra now
                    $path = Get-EpsDirectoryGraphPath -Key $key -Tags; if (-not $path) { throw "not a key the engine reads: $($key.Error)" }
                    $ans = Invoke-EpsGraph -Path $path; $tagJson = ConvertTo-EpsDirectoryTagAnswer -Kind $key.Kind -Answer $ans
                    $found = Save-EpsDirectoryObjects -ConnectionString $ConnectionString -Rows @(ConvertTo-EpsDirectoryRows -Kind $key.Kind -Answer $ans) -Source 'lookup'
                } else { $found = Save-EpsDirectoryObjects -ConnectionString $ConnectionString -Rows (Read-EpsDirectoryKey -Key $key) -Source 'lookup' }
            }
            catch { $st = 'Failed'; $err = "$($_.Exception.Message)"; if ($err.Length -gt 380) { $err = $err.Substring(0, 377) + '...' } }
        }
        # the tag values in a statement of their own, before the answer is marked: a database that does not have the column yet keeps answering
        if ($st -eq 'Done' -and $tagJson) {
            try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [long]$q.LookupId; a = $tagJson } -Query 'UPDATE eps.DirectoryLookup SET AnswerJson = @a WHERE LookupId = @id') }
            catch { $out.Lines.Add("people store: the tag values of lookup $($q.LookupId) could not be stored ($($_.Exception.Message))") }
        }
        try {
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [long]$q.LookupId; s = $st; f = $found; e = $(if ($err) { $err } else { [DBNull]::Value }) } -Query 'UPDATE eps.DirectoryLookup SET Status = @s, AnsweredAtUtc = SYSUTCDATETIME(), Found = @f, Error = @e WHERE LookupId = @id')
        } catch { $out.Lines.Add("people store: lookup $($q.LookupId) could not be marked ($($_.Exception.Message))") }
        if ($st -eq 'Done') { $out.Done++ } else { $out.Failed++ }
        $out.Lines.Add("people store: lookup $($q.LookupId) ($($q.Kind) $($q.KeyType)) - $st$(if ($st -eq 'Done') { ", $found found" } else { ": $err" })")
    }
    $out
}

function Get-EpsDirectoryCollectKeys {
    <#
      PURE. What EPS's own rows name -> the keys of the scoped collect (Test-EpsDirectoryKey shapes, at most -Max):
      mail addresses of the alert / report recipients (a user or a group with that mail), user principal names in the
      exclude lists, the access list, the break-glass list and the allow list, application ids of the allow list and the
      API applications, device names of the device exclude list, group names of the rule conditions, and the domains.
      A wildcard pattern is never collected.
    #>
    param([hashtable]$Settings = @{}, [string[]]$Principals = @(), [string[]]$GroupNames = @(), [int]$Max = $script:EpsDirectoryCollectMax)
    $list = { param($k) @(ConvertFrom-EpsWizardList -Value "$($Settings[$k])") }
    $keys = [System.Collections.Generic.List[object]]::new(); $seen = @{}
    $add = { param($kind, $text) if ($keys.Count -ge $Max) { return }; $t = "$text".Trim(); if (-not $t -or $t -match '[*?]') { return }
        $k = Test-EpsDirectoryKey -Kind $kind -Text $t; if (-not $k.Ok) { return }
        $id = "$($k.Kind)|$($k.KeyType)|$($k.Key)"; if ($seen.ContainsKey($id)) { return }; $seen[$id] = 1; $keys.Add($k) }
    & $add 'domain' 'all domains'   # the verified domains (one read of the organization, every domain kept)
    foreach ($a in @(& $list 'Mail.Recipients') + @(& $list 'IdentityReport.MailRecipients')) { & $add 'user' $a; & $add 'group' $a }
    foreach ($a in @(& $list 'UserTagging.ExcludeObjects') + @(& $list 'IdentityReport.ExcludeObjects') + @($Principals)) { if ("$a" -match '@') { & $add 'user' $a } }
    foreach ($a in @(& $list 'TamperMonitor.AllowList')) { if ("$a" -match '@') { & $add 'user' $a } else { & $add 'application' $a } }
    foreach ($a in @(& $list 'Security.ApiApps')) { & $add 'application' ("$a" -split ':', 2)[0] }
    foreach ($a in @(& $list 'DeviceTagging.ExcludeObjects')) { if ("$a" -notmatch '@') { & $add 'device' $a } }
    foreach ($g in @($GroupNames)) { & $add 'group' $g }
    @($keys)
}

function Update-EpsDirectoryStore {
    <#
      The engine: the scoped collect, at most once a day (eps.UplinkState 'directory.collect' = when it last ran); old
      entries pruned (a collected one not seen for 7 days, a looked-up one after 30 days, lookups after 7 days). Never
      throws. @{ Ran; Keys; Saved; Failed; Lines }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$Force)
    $out = @{ Ran = $false; Keys = 0; Saved = 0; Failed = 0; Lines = [System.Collections.Generic.List[string]]::new() }
    try {
        $last = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = 'directory.collect'"
        $lastAt = [datetime]::MinValue; if ($last -and $last -isnot [DBNull]) { [void][datetime]::TryParse("$last", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$lastAt) }
        if (-not $Force -and ($NowUtc - $lastAt).TotalHours -lt 20) { return $out }
        $set = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Name, Value FROM eps.Setting')) { $set["$($r.Name)"] = $(if ($r.Value -is [DBNull]) { '' } else { "$($r.Value)" }) }
        $pr = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Principal FROM eps.WebAccess UNION SELECT UserPrincipalName FROM eps.BreakGlassAccount WHERE Directory = 'Entra'" | ForEach-Object { "$($_.Principal)" })
        $gn = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT DISTINCT TOP (200) x.Target FROM (SELECT Target FROM eps.UserTagRuleCondition WHERE ConditionType LIKE 'MemberOfGroup%' UNION ALL SELECT Target FROM eps.DeviceTagRuleCondition WHERE ConditionType LIKE 'MemberOfGroup%') AS x WHERE x.Target IS NOT NULL" | ForEach-Object { "$($_.Target)" })
        $keys = @(Get-EpsDirectoryCollectKeys -Settings $set -Principals $pr -GroupNames $gn)
        $out.Ran = $true; $out.Keys = $keys.Count
        foreach ($k in $keys) {
            try { $out.Saved += Save-EpsDirectoryObjects -ConnectionString $ConnectionString -Rows (Read-EpsDirectoryKey -Key $k -All:($k.Kind -eq 'domain')) -Source 'collect' }
            catch { $out.Failed++; if ($out.Failed -le 3) { $out.Lines.Add("people store: $($k.Kind) '$($k.Key)' could not be read: $((("$($_.Exception.Message)") -split "`n")[0])") } }
        }
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query @"
DELETE FROM eps.DirectoryObject WHERE (Source = 'collect' AND SeenAtUtc < DATEADD(DAY, -7, SYSUTCDATETIME())) OR (Source = 'lookup' AND SeenAtUtc < DATEADD(DAY, -30, SYSUTCDATETIME()));
DELETE FROM eps.DirectoryLookup WHERE RequestedAtUtc < DATEADD(DAY, -7, SYSUTCDATETIME());
"@)
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') } -Query "MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT N'directory.collect' AS Name) AS s ON t.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'directory.collect', @v);")
        # 2.1.104 HEARTBEAT-FIELDS ScopedDirectory: what this collect read (counts only) and, when it read every key, its time
        try {
            $res = @{ atUtc = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ'); keys = $keys.Count; failed = $out.Failed; groups = @($gn | Select-Object -Unique).Count } | ConvertTo-Json -Compress
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $res } -Query "MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT N'directory.collect.result' AS Name) AS s ON t.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'directory.collect.result', @v);")
            if (-not $out.Failed) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') } -Query "MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT N'directory.collect.complete' AS Name) AS s ON t.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'directory.collect.complete', @v);") }
        } catch { }
        $out.Lines.Insert(0, "people store: collected $($out.Saved) entr$(if ($out.Saved -eq 1) { 'y' } else { 'ies' }) for $($keys.Count) name(s) EPS's own settings and lists use$(if ($out.Failed) { "; $($out.Failed) could not be read" })")
    } catch { $out.Lines.Add("people store: the collect stopped: $($_.Exception.Message)") }
    $out
}

function Get-EpsGetStartedInstallMark {
    <#
      The engine: did this install exist BEFORE the release that brought the 17-step Get Started? Decided ONCE, at the
      engine's first look (Test-EpsInstallExistedBefore over the oldest run), and kept in eps.UplinkState
      'getstarted.install' ({ existedBefore; atUtc }) - later runs never change it. @{ ExistedBefore; AtUtc; New }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = 'getstarted.install'"
    # AtUtc as read (ConvertFrom-Json makes the ISO text a [datetime]) - never re-formatted to text in this culture
    if ($v -and $v -isnot [DBNull]) { try { $m = "$v" | ConvertFrom-Json; return @{ ExistedBefore = [bool]$m.existedBefore; AtUtc = $m.atUtc; New = $false } } catch { } }
    $oldest = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT MIN(StartedAtUtc) FROM eps.Run'
    $ex = Test-EpsInstallExistedBefore -OldestRunUtc $oldest -NowUtc $NowUtc
    $val = [ordered]@{ existedBefore = [bool]$ex; atUtc = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') } | ConvertTo-Json -Compress
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $val } -Query "MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT N'getstarted.install' AS Name) AS s ON t.Name = s.Name WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'getstarted.install', @v);")
    @{ ExistedBefore = [bool]$ex; AtUtc = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ'); New = $true }
}

function Send-EpsNonManagedNoticeMail {
    <#
      2.1.135 owner decision e8f81315 A: ONE private mail per install to its alert recipients (Mail.Recipients) while the non-managed users
      are not approved for the all-users / non-managed groups - which Conditional Access policies and assignments use those groups, how
      many non-managed users they do not cover, and that a SuperAdmin approves on Conditional Access > Groups. Install time 07-19; a failed
      send is tried again after 6 hours; once sent (eps.UplinkState 'nonmanaged.notice'), never again. Audited as mail.nonmanaged. Never
      throws. Never part of a public text (release notes, docs, the website). @{ Sent; Lines }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $out = @{ Sent = $false; Lines = [System.Collections.Generic.List[string]]::new() }
    if (-not (Get-Command Get-EpsNonManagedPreview -ErrorAction SilentlyContinue)) { return $out }
    if (-not (Test-EpsNonManagedOpen)) { return $out }   # off: no mail, and no mark that would stop a later one
    try {
        $mark = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'nonmanaged.notice'"
        $m = $null; if ($mark -and $mark -isnot [DBNull]) { try { $m = "$mark" | ConvertFrom-Json } catch { $m = $null } }
        # fail closed: a mark that cannot be read counts as sent (never a mail every hour)
        if ($mark -and $mark -isnot [DBNull] -and "$mark".Trim() -and (-not $m -or $m.sentUtc)) { return $out }
        if ($m -and $m.triedUtc -and ($NowUtc - [datetime]$m.triedUtc).TotalHours -lt 6) { return $out }
        $p = Get-EpsNonManagedPreview -ConnectionString $ConnectionString -Top 0
        if (-not (Test-EpsNonManagedAffected -Preview $p)) { return $out }   # an affected install only (the same rule as Home and Groups)
        $tz = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Platform.TimeZone' -Default 'UTC')"
        $local = try { [TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind($NowUtc, 'Utc'), [TimeZoneInfo]::FindSystemTimeZoneById($tz)) } catch { $NowUtc }
        if ($local.Hour -lt 7 -or $local.Hour -ge 19) { return $out }
        $cfg = Get-EpsMailConfig -ConnectionString $ConnectionString
        if ($cfg.Mode -eq 'none' -or -not @($cfg.Recipients).Count) { $out.Lines.Add('Non-managed notice: not mailed (alert mail is not set up) - it shows on Home and Conditional Access > Groups'); return $out }
        if (-not $Version) { $Version = try { ([IO.File]::ReadAllText((Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'VERSION'))).Trim() } catch { '' } }
        $pol = @($p.Policies)
        $rows = @(if ($pol.Count) { $pol | Select-Object -First 50 | ForEach-Object { [pscustomobject]@{ Policy = "$($_.name)"; Where = "$($_.kind)" } } } else { @($p.Groups | Select-Object -First 50 | ForEach-Object { [pscustomobject]@{ Policy = "(group) $($_.name)"; Where = 'not used by a policy in the last read' } }) })
        $subj = New-EpsMailSubject -Environment $cfg.Environment -What 'Your choice: should your all-users groups include non-managed users?'
        $html = New-EpsMailBody -Summary "$(Get-EpsNonManagedUsersText $p.UserCount) Your all-users and non-managed groups do not include them$(if ($pol.Count) { ', so the policies below do not reach them through these groups' } else { '. No policy uses these groups in the last read' }). You decide whether they should. Nothing changes until a SuperAdmin approves it." `
            -Rows $rows -Columns 'Policy', 'Where' -WhatToDo 'If these groups should include them: a SuperAdmin opens Conditional Access > Groups, presses "See who and approve", checks who would be added, and approves once. From then on the policies that use these groups also apply to them. If not, you do not need to do anything. This mail comes once.' `
            -ButtonText 'Open Conditional Access > Groups' -ButtonPage 'targeting/ca' -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; Version = $Version }
        $now = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
        # the mark is stored BEFORE the send: a job that ends in between can never mail twice (no mark stored = no mail). A send that fails
        # takes the mark back, with the time of the try: again after 6 hours
        $setMark = { param($SentUtc) $val = [ordered]@{ sentUtc = $SentUtc; triedUtc = $now } | ConvertTo-Json -Compress
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $val } -Query "MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT N'nonmanaged.notice' AS Name) AS s ON t.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'nonmanaged.notice', @v);") }
        & $setMark $now
        # review 2.1.142 (MAIL-2): its type on the Notifications page (Conditional Access findings), so it follows each recipient's settings
        $r = try { Send-EpsMail -Config $cfg -Subject $subj -Html $html -PrefType 'ca' -Severity 'warning' } catch { [pscustomobject]@{ Sent = $false; Reason = (("$($_.Exception.Message)") -split "`n")[0] } }
        # 2.1.145: not mailed to anyone (the alert level, or every recipient switched it off) = not told: the one-time mark is taken
        # back, no audit row and no "mailed" line; it goes when it may be mailed (asked again after 6 hours)
        if ($r.Skipped) { & $setMark $null; $out.Lines.Add("Non-managed notice: $($r.Reason) - it shows on Home and Conditional Access > Groups"); return $out }
        if (-not $r.Sent) { & $setMark $null }
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'mail.nonmanaged' -Actor 'engine' -ActorSource 'job' -Target 'Mail|Non-managed users' -Outcome $(if ($r.Sent) { 'ok' } else { 'error' }) -OutcomeText "$($r.Reason)" -After @{ groups = @($p.Groups).Count; policies = $pol.Count; users = $p.UserCount; recipients = @($cfg.Recipients).Count })
        $out.Sent = [bool]$r.Sent
        $out.Lines.Add("Non-managed notice: $(if ($r.Sent) { 'mailed once to the alert recipients' } else { "NOT mailed ($($r.Reason)) - tried again in 6 hours" })")
    } catch { $out.Lines.Add("Non-managed notice: $($_.Exception.Message)") }
    $out
}

$script:EpsHomeStandInMinutes = 60   # Home's numbers this old (or missing) are worked out by the engine's check itself: no other job has done it for an hour

function Get-EpsHousekeepingPart {
    <# PURE. 2.1.159: the engine's check does AT MOST ONE larger part after its decisions - both in one process came over the memory of its small job ->
         hourly  the steps of the hour (they have not run in this clock hour yet)
         home    Home's numbers: only as the STAND-IN, when they are missing or 60 minutes old. Every work job stores them when it ends (about 1,000 times a
                 day at the installations measured on 2026-12-19, this check 0 to 2 times), and those jobs have far more memory. Numbers stored by another
                 version are no reason: the next work job replaces them within minutes
         ''      neither is due
       Neither starves the other: Home's numbers go first when both are due, the hourly steps then come in the next check.
       A try of Home's numbers counts whether it worked or not (-HomeTriedMinutes since the last one, -LastWasHome = it was the last larger part): numbers that
       always fail, or a check that always dies in them, are tried once an hour and never keep the hourly steps from running. #>
    param([bool]$HourlyDue, [bool]$HomeMissing, [int]$HomeAgeMinutes = 0, [int]$HomeTriedMinutes = 1000000, [bool]$LastWasHome)
    $homeDue = $HomeTriedMinutes -ge $script:EpsHomeStandInMinutes -and ($HomeMissing -or $HomeAgeMinutes -ge $script:EpsHomeStandInMinutes)
    if ($HourlyDue -and ($LastWasHome -or -not $homeDue)) { return 'hourly' }
    if ($homeDue) { 'home' } else { '' }
}
function Select-EpsHousekeepingPart {
    # ENGINE (SQL). The larger part THIS check does (Get-EpsHousekeepingPart). The hourly steps are taken by the first check that writes the hour
    # (eps.UplinkState 'engine.hourly'), so two checks at once never both run them. A try of Home's numbers is noted BEFORE it starts ('engine.home'), so a check
    # that dies in it counts too. Never throws: nothing could be read = no larger part now
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $hour = $NowUtc.ToString('yyyy-MM-ddTHH', [Globalization.CultureInfo]::InvariantCulture)
        $h = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT COUNT(*) AS N, ISNULL(MAX(DATEDIFF(MINUTE, ComputedAtUtc, SYSUTCDATETIME())), 0) AS Age, (SELECT TOP (1) Value FROM eps.UplinkState WHERE Name = N'engine.hourly') AS Hourly, ISNULL((SELECT TOP (1) DATEDIFF(MINUTE, UpdatedAtUtc, SYSUTCDATETIME()) FROM eps.UplinkState WHERE Name = N'engine.home'), 1000000) AS Tried, (SELECT COUNT(*) FROM eps.UplinkState x WHERE x.Name = N'engine.home' AND NOT EXISTS (SELECT 1 FROM eps.UplinkState y WHERE y.Name = N'engine.hourly' AND y.UpdatedAtUtc >= x.UpdatedAtUtc)) AS LastHome FROM eps.HomeCache")[0]
        $part = Get-EpsHousekeepingPart -HourlyDue ("$($h.Hourly)" -cne $hour) -HomeMissing ([int]$h.N -lt $script:EpsHomeCacheParts.Count) -HomeAgeMinutes ([int]$h.Age) -HomeTriedMinutes ([int]$h.Tried) -LastWasHome ([int]$h.LastHome -gt 0)
        if ($part -eq 'hourly') {
            $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ h = $hour } -Query "DECLARE @n INT = 0; UPDATE eps.UplinkState SET Value = @h, UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = N'engine.hourly' AND Value <> @h; SET @n = @@ROWCOUNT; IF @n = 0 BEGIN INSERT INTO eps.UplinkState (Name, Value) SELECT N'engine.hourly', @h WHERE NOT EXISTS (SELECT 1 FROM eps.UplinkState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'engine.hourly'); SET @n = @@ROWCOUNT; END; SELECT @n")
            if (-not $n) { return '' }
        } elseif ($part -eq 'home') {
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query "MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT N'engine.home' AS Name) AS s ON t.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = N'tried', UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'engine.home', N'tried');")
        }
        $part
    } catch { '' }
}
function Send-EpsGetStartedReminder {
    <#
      WIZARD-1 (owner via Invardia 2026-12-04): once a day while a required Get Started step is open, ONE mail to the alert
      recipients (Mail.Recipients) naming the open steps, with a button to Get Started; nothing once every required step is
      done. Through Send-EpsMail (its outcome recorded for the heartbeat) and audited as mail.getstarted (sent or failed).
      When it is due: Get-EpsGetStartedReminderPlan. Never throws. @{ Sent; Lines }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $out = @{ Sent = $false; Lines = [System.Collections.Generic.List[string]]::new() }
    # 2.1.135 owner decision e8f81315 A: the PRIVATE notice mail, once per install (its own mark; never in a public text)
    try { $nm = Send-EpsNonManagedNoticeMail -ConnectionString $ConnectionString -Version $Version -NowUtc $NowUtc; foreach ($l in @($nm.Lines)) { $out.Lines.Add($l) } } catch { $out.Lines.Add("Non-managed notice: $($_.Exception.Message)") }
    try {
        # 2.1.159: the steps as they are NOW, never a stored state: a step done a minute ago is not named. Only the steps - the numbers of the groups
        # are no part of the mail, and they were most of this work
        $state = Get-EpsWizardState -ConnectionString $ConnectionString -StepsOnly
        # the HOLD (Invardia 2026-12-04): on an install that existed before the release that introduced a step, that step
        # neither makes the mail due nor appears in it until 14 days after the release reached the install (the Overview bar
        # and the badge count it from the first day)
        $inst = Get-EpsGetStartedInstallMark -ConnectionString $ConnectionString -NowUtc $NowUtc
        if ($inst.New) { $out.Lines.Add("Get Started reminder: this install $(if ($inst.ExistedBefore) { "existed before this release - the steps new in it join the mail after $($script:EpsGetStartedMailHoldDays) days" } else { 'is new - every required step counts for the mail' })") }
        $open = @(Get-EpsGetStartedMailSteps -Steps @($state.steps) -ExistedBefore $inst.ExistedBefore -MarkedAtUtc $inst.AtUtc -NowUtc $NowUtc)
        $mark = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = 'getstarted.reminder'"
        $m = $null; if ($mark -and $mark -isnot [DBNull]) { try { $m = "$mark" | ConvertFrom-Json } catch { $m = $null } }
        # 2.1.110 mail rate limit FAIL CLOSED: the mark is the once-a-day limit - a stored mark that cannot be read would mail
        # every hour; no mail instead, said (a read ERROR already stops here: the catch below)
        # The unreadable mark is replaced by one that counts today as the mailed day (unreadable = true), so the reminder comes
        # back tomorrow instead of never
        if ($mark -and $mark -isnot [DBNull] -and "$mark".Trim() -and -not $m) {
            $out.Lines.Add('Get Started reminder: NOT mailed - its once-a-day limit could not be read (fail closed); it starts again tomorrow')
            $nowS = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
            try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = ([ordered]@{ sentUtc = $nowS; triedUtc = $nowS; unreadable = $true } | ConvertTo-Json -Compress) } -Query "UPDATE eps.UplinkState SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = N'getstarted.reminder'") } catch { }
            return $out
        }
        $tz = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Platform.TimeZone' -Default 'UTC')"
        $local = try { [TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind($NowUtc, 'Utc'), [TimeZoneInfo]::FindSystemTimeZoneById($tz)) } catch { $NowUtc }
        $plan = Get-EpsGetStartedReminderPlan -RequiredOpen $open.Count -LastSentUtc $(if ($m -and $m.sentUtc) { [datetime]$m.sentUtc }) -LastTriedUtc $(if ($m -and $m.triedUtc) { [datetime]$m.triedUtc }) -NowUtc $NowUtc -LocalHour $local.Hour
        if (-not $plan.Send) { return $out }
        $cfg = Get-EpsMailConfig -ConnectionString $ConnectionString
        if ($cfg.Mode -eq 'none' -or -not @($cfg.Recipients).Count) { $out.Lines.Add("Get Started reminder: $($open.Count) required step(s) open - not mailed (alert mail is not set up; that is one of the open steps)"); return $out }
        if (-not $Version) { $Version = try { ([IO.File]::ReadAllText((Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'VERSION'))).Trim() } catch { '' } }
        $rows = @($open | ForEach-Object { [pscustomobject]@{ Step = "$($_.n). $($_.title)"; 'What is open' = "$($_.why)" } })
        # 2.1.119 MAIL-2 points 1 + 2: each recipient's Notifications settings - "Get Started not completed" switched off = left
        # out; the rest grouped by the page their button opens. No settings = ONE mail to every recipient, exactly as before.
        $sp = Split-EpsMailRecipients -To @($cfg.Recipients) -Prefs $cfg.RecipientPrefs -Type 'getstarted'
        $subj = New-EpsMailSubject -Environment $cfg.Environment -What "Get Started not completed: $($open.Count) required step$(if ($open.Count -ne 1) { 's' }) open"
        $r = @{ Sent = $false; Reason = 'every alert recipient switched this mail off on the Notifications page' }
        $reasons = [System.Collections.Generic.List[string]]::new()
        foreach ($sg in @($sp.Groups)) {
            $abtn = Get-EpsMailAudienceButton -Audience "$($sg.Audience)"
            $c1 = if (@($sp.Groups).Count -eq 1 -and -not @($sp.Dropped).Count) { $cfg } else { $x = $cfg.PSObject.Copy(); $x.Recipients = @($sg.To); $x }
            $html = New-EpsMailBody -Summary "Get Started is not completed in Entra Policy Suite: $($open.Count) required step$(if ($open.Count -ne 1) { 's are' } else { ' is' }) still open. Until they are done, parts of Entra Policy Suite cannot do their work for you." `
                -Rows $rows -Columns 'Step', 'What is open' -WhatToDo 'Open Get Started and finish the open steps. This mail comes once a day while a required step is open and stops by itself when they are all done.' `
                -ButtonText $(if ($abtn) { $abtn.Text } else { 'Open Get Started' }) -ButtonPage $(if ($abtn) { $abtn.Page } else { 'start' }) -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; Version = $Version }
            $r1 = Send-EpsMail -Config $c1 -Subject $subj -Html $html
            $reasons.Add("$($r1.Reason)")
            if ($r1.Sent) { $r = @{ Sent = $true; Reason = "$($r1.Reason)" } } elseif (-not $r.Sent) { $r = @{ Sent = $false; Reason = "$($r1.Reason)" } }
        }
        if (@($sp.Groups).Count -gt 1) { $r.Reason = ($reasons -join '; ') }
        # every recipient switched it off: nothing sent, and counted as today's mail in the once-a-day mark (not tried every hour)
        $allOff = -not @($sp.Groups).Count
        if ($allOff) {
            $nowA = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = ([ordered]@{ sentUtc = $nowA; triedUtc = $nowA } | ConvertTo-Json -Compress) } -Query "MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT N'getstarted.reminder' AS Name) AS s ON t.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'getstarted.reminder', @v);")
            $out.Lines.Add("Get Started reminder: $($open.Count) required step(s) open - not mailed: every alert recipient switched it off on the Notifications page")
            return $out
        }
        $now = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
        $val = [ordered]@{ sentUtc = $(if ($r.Sent) { $now } elseif ($m) { $m.sentUtc }); triedUtc = $now } | ConvertTo-Json -Compress
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $val } -Query "MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT N'getstarted.reminder' AS Name) AS s ON t.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'getstarted.reminder', @v);")
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'mail.getstarted' -Actor 'engine' -ActorSource 'job' -Target 'Mail|Get Started not completed' `
            -Outcome $(if ($r.Sent) { 'ok' } else { 'error' }) -OutcomeText "$($r.Reason)" -After @{ open = $open.Count; steps = @($open | ForEach-Object { $_.key }); held = @(@($state.openRequired | ForEach-Object { $_.key }) | Where-Object { $_ -notin @($open | ForEach-Object { $_.key }) }); existedBefore = [bool]$inst.ExistedBefore; recipients = @($cfg.Recipients).Count })
        $out.Sent = [bool]$r.Sent
        $out.Lines.Add("Get Started reminder: $($open.Count) required step(s) open - $(if ($r.Sent) { 'mailed' } else { "NOT mailed ($($r.Reason))" })")
    } catch { $out.Lines.Add("Get Started reminder: $($_.Exception.Message)") }
    $out
}
