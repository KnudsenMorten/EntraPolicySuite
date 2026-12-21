# EntraPolicySuite -- the stored passkey state, READ from SQL in pages (PASSKEY-SCALE-1; the state itself: EPS-PasskeyState.ps1). Loaded by the
# web app and the engine. No Microsoft Graph and no write in this file; no list of people is ever held whole.
#
# ONE rule for what a person is, as SQL (Get-EpsPasskeyStateSql), the same as Get-EpsArwPersonState says it for one person in memory:
#   unread  not read yet, or the change log names a change that is not read yet - left as it is in every group, never "no passkey"
#   none    no passkey of the kind        active  one used or registered in the last N days        stale  one, but not used that long

Set-StrictMode -Off
$script:EpsPkPageSize = 200

function Get-EpsPasskeyStateSql {
    # PURE. The state of the store's row -Alias for -Kind, as a CASE expression; @from = the start of the active window
    param([Parameter(Mandatory)][ValidateSet('PasskeyDeviceBound', 'PasskeySynced')][string]$Kind, [string]$Alias = 's')
    $has = if ($Kind -eq 'PasskeyDeviceBound') { 'PkBound' } else { 'PkAny' }; $at = if ($Kind -eq 'PasskeyDeviceBound') { 'PkBoundAtUtc' } else { 'PkAnyAtUtc' }
    "(CASE WHEN $Alias.PkSource IS NULL OR $Alias.PkDue = 1 THEN N'unread' WHEN $Alias.PkAny = 0 THEN N'none' WHEN $Alias.PkReadAtUtc IS NULL THEN N'unread' WHEN ISNULL($Alias.$has, 0) = 0 THEN N'none' WHEN $Alias.$at >= @from THEN N'active' ELSE N'stale' END)"
}

function Get-EpsPasskeyStateTextSql {
    # PURE. The same state in words, for the waves' people (kind: any passkey)
    param([string]$Alias = 's')
    $st = Get-EpsPasskeyStateSql -Kind PasskeySynced -Alias $Alias
    "(CASE $st WHEN N'unread' THEN N'not read' WHEN N'none' THEN N'no passkey of this kind' WHEN N'active' THEN CASE WHEN $Alias.PkLastUsedUtc >= @from THEN N'used ' + CONVERT(NVARCHAR(10), $Alias.PkLastUsedUtc, 23) ELSE N'registered ' + CONVERT(NVARCHAR(10), $Alias.PkAnyAtUtc, 23) END ELSE CONCAT(N'passkey not used for ', ISNULL(CONVERT(NVARCHAR(10), DATEDIFF(HOUR, $Alias.PkAnyAtUtc, SYSUTCDATETIME()) / 24), N'a long time, more than 30'), N' days - maybe a new phone') END)"
}

function Get-EpsPasskeyMark {
    # SQL READ. The change log's row -> @{ State; MarkUtc; ...; Failing; Text } - Text is what a page says about it
    param([Parameter(Mandatory)][string]$ConnectionString)
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT State, MarkUtc, ReadRunId, ReadStartedAtUtc, ReadEndedAtUtc, ReportAtUtc, LastOkAtUtc, LastErrorAtUtc, LastError, LastText, SeenDeletedAtUtc, (SELECT t.LastText FROM eps.ChangeLogMark t WHERE t.LogName = N'authentication-methods.times') AS TimesText FROM eps.ChangeLogMark WHERE LogName = N'authentication-methods'")[0]
    if (-not $r) { return [pscustomobject]@{ State = ''; MarkUtc = $null; SeenDeletedAtUtc = $null; Failing = $false; LastError = ''; Text = 'Who has a passkey has not been read for the whole tenant yet.' } }
    $bad = $null -ne $r.LastErrorAtUtc -and ($null -eq $r.LastOkAtUtc -or $r.LastErrorAtUtc -gt $r.LastOkAtUtc)
    $at = { param($d) if ($d) { ([datetime]$d).ToString('yyyy-MM-dd HH:mm') + ' UTC' } else { 'never' } }
    $t = switch ("$($r.State)") {
        'reading' { "Everybody's sign-in methods are read for the first time since $(& $at $r.ReadStartedAtUtc). Until a person is read, nothing changes for that person." }
        'repair' { 'Microsoft Entra''s change log was not read for too long, so everybody is read again. Nobody is taken out of a group meanwhile.' }
        default { "Changes are taken from Microsoft Entra's audit log, read up to $(& $at $r.MarkUtc).$(if ($r.TimesText -is [string]) { " $($r.TimesText)" })" }
    }
    if ($bad -and -not $r.MarkUtc) { $t = "Microsoft Entra could not be read at $(& $at $r.LastErrorAtUtc): $($r.LastError). It is tried again; until a person is read, nothing changes for that person." }
    elseif ($bad) { $t = "Microsoft Entra's audit log could not be read at $(& $at $r.LastErrorAtUtc): $($r.LastError). Changes since $(& $at $r.MarkUtc) may be missing here; they are read as soon as the log answers. $(if ($r.State -ne 'live') { $t })".Trim() }
    $r | Add-Member -NotePropertyName Failing -NotePropertyValue $bad -PassThru | Add-Member -NotePropertyName Text -NotePropertyValue $t -PassThru
}

function Get-EpsPasskeyPage {
    # PURE. A page number from a web address -> the rows to leap over
    param([string]$Page)
    $n = 0; if (-not [int]::TryParse("$Page", [ref]$n) -or $n -lt 1) { $n = 1 }
    @{ Page = $n; Skip = [long]($n - 1) * $script:EpsPkPageSize; Take = $script:EpsPkPageSize }
}

function Get-EpsPasskeyWaveCounts {
    # SQL READ. The numbers of every wave, counted in SQL -> wave id -> @{ members; registered; stale; notRead }
    param([Parameter(Mandatory)][string]$ConnectionString)
    $o = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT WaveId, COUNT(*) AS Members, SUM(CASE WHEN State = N'active' THEN 1 ELSE 0 END) AS Registered, SUM(CASE WHEN State = N'stale' THEN 1 ELSE 0 END) AS Stale, SUM(CASE WHEN State IS NULL OR State = N'unread' THEN 1 ELSE 0 END) AS NotRead FROM eps.AuthRegWaveMember GROUP BY WaveId")) {
        $o["$($r.WaveId)"] = @{ members = [int]$r.Members; registered = [int]$r.Registered; stale = [int]$r.Stale; notRead = [int]$r.NotRead }
    }
    $o
}

function Get-EpsPasskeyWavePeople {
    # SQL READ. One page of a wave's people who are not registered
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$WaveId, [string]$Page = '1')
    $p = Get-EpsPasskeyPage $Page
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = [int]$WaveId; s = $p.Skip; t = $p.Take } -Query "SELECT CONVERT(NVARCHAR(40), UserId) AS UserId, DisplayName, State, StateText FROM eps.AuthRegWaveMember WHERE WaveId = @i AND (State IS NULL OR State <> N'active') ORDER BY DisplayName, UserId OFFSET @s ROWS FETCH NEXT @t ROWS ONLY" | Where-Object { $_ } | ForEach-Object {
        [ordered]@{ userId = "$($_.UserId)".ToLowerInvariant(); user = $(if ($_.DisplayName) { "$($_.DisplayName)" } else { "$($_.UserId)" }); state = $(if ($_.State) { "$($_.State)" } else { 'unread' }); text = "$($_.StateText)"
            hint = $(if ("$($_.State)" -eq 'stale') { 'Maybe a new phone: give this one person a Temporary Access Pass (usable once) so they can register a passkey again.' } else { '' }) } })
}

function Get-EpsPasskeyRollout {
    <# SQL READ. The rollout of the registration groups (-Groups @( @{ id; name; level } )), counted in SQL, and one page each of: who has no passkey,
       each person's passkeys. -GroupId: the lists of one group only; -Wave: only the people with this tag value. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Groups = @(), [string]$GroupId = '', [string]$Wave = '', [string]$MissingPage = '1', [string]$PeoplePage = '1')
    $by = @{}; $j = [System.Collections.Generic.List[object]]::new()
    foreach ($g in @($Groups | Where-Object { $_ })) { $by["scope:$("$($g.id)".ToLowerInvariant())"] = $g; $j.Add([ordered]@{ s = "scope:$("$($g.id)".ToLowerInvariant())"; l = "$($g.level)" }) }
    $out = @{ Groups = @(); Missing = @(); MissingTotal = 0; People = @(); PeopleTotal = 0 }
    if (-not $j.Count) { return $out }
    $prm = @{ g = (ConvertTo-Json -InputObject $j.ToArray() -Compress); w = "$Wave" }
    $from = "FROM OPENJSON(@g) WITH (s NVARCHAR(60), l NVARCHAR(40)) g JOIN eps.AuthRegScope c ON c.ScopeId = g.s LEFT JOIN eps.UserSignInMethods s ON s.UserId = c.UserId WHERE (@w = N'' OR c.TagValue = @w)"
    $n = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $prm -Timeout 300 -Query @"
SELECT g.s AS S, COUNT(*) AS Members, SUM(CASE WHEN s.PkBound = 1 THEN 1 ELSE 0 END) AS Bound, SUM(CASE WHEN s.PkSynced = 1 THEN 1 ELSE 0 END) AS Synced,
       SUM(CASE WHEN s.PkAny = 0 AND ISNULL(s.PkDue, 0) <> 1 THEN 1 ELSE 0 END) AS NoneOf, SUM(CASE WHEN s.PkSource IS NULL OR s.PkDue = 1 OR (s.PkAny = 1 AND s.PkReadAtUtc IS NULL) THEN 1 ELSE 0 END) AS NotRead
$from GROUP BY g.s
"@)) { $n["$($r.S)"] = $r }
    $out.Groups = @(foreach ($k in $by.Keys) { $g = $by[$k]; $r = $n[$k]; [ordered]@{ id = "$($g.id)"; group = "$($g.name)"; level = "$($g.level)"; members = [int]"0$($r.Members)"; deviceBound = [int]"0$($r.Bound)"; synced = [int]"0$($r.Synced)"; none = [int]"0$($r.NoneOf)"; notRead = [int]"0$($r.NotRead)" } })
    $pick = @($out.Groups | Where-Object { -not $GroupId -or $_.id -ieq $GroupId })
    $out.MissingTotal = [long]($pick | Where-Object { $_.level -ne 'MFA' } | ForEach-Object { $_.none } | Measure-Object -Sum).Sum; $out.PeopleTotal = [long]($pick | ForEach-Object { $_.members } | Measure-Object -Sum).Sum
    $prm.k = $(if ($GroupId) { "scope:$($GroupId.ToLowerInvariant())" } else { '' })
    $p = Get-EpsPasskeyPage $MissingPage; $prm.s = $p.Skip; $prm.t = $p.Take
    $out.Missing = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $prm -Timeout 300 -Query "SELECT g.s AS S, c.UserId, c.DisplayName $from AND (@k = N'' OR g.s = @k) AND g.l <> N'MFA' AND s.PkAny = 0 AND ISNULL(s.PkDue, 0) <> 1 ORDER BY c.DisplayName, c.UserId, g.s OFFSET @s ROWS FETCH NEXT @t ROWS ONLY" | Where-Object { $_ } | ForEach-Object {
        $g = $by["$($_.S)"]; [ordered]@{ group = "$($g.name)"; level = "$($g.level)"; userId = "$($_.UserId)"; user = $(if ($_.DisplayName) { "$($_.DisplayName)" } else { "$($_.UserId)" }) } })
    $p = Get-EpsPasskeyPage $PeoplePage; $prm.s = $p.Skip; $prm.t = $p.Take
    $out.People = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $prm -Timeout 300 -Query "SELECT g.s AS S, c.UserId, c.DisplayName, s.PkSource, s.PkAny, s.PkReadAtUtc, s.PkDue, s.PkDetail $from AND (@k = N'' OR g.s = @k) ORDER BY c.DisplayName, c.UserId, g.s OFFSET @s ROWS FETCH NEXT @t ROWS ONLY" | Where-Object { $_ } | ForEach-Object {
        $g = $by["$($_.S)"]; $who = $(if ($_.DisplayName) { "$($_.DisplayName)" } else { "$($_.UserId)" }); $x = $_
        $unread = -not $x.PkSource -or "$($x.PkDue)" -eq '1' -or ($x.PkAny -eq $true -and -not $x.PkReadAtUtc)
        $pk = @(if (-not $unread -and $x.PkDetail) { ConvertFrom-Json "$($x.PkDetail)" | Where-Object { $_ } })
        if (-not $pk.Count) { [ordered]@{ group = "$($g.name)"; level = "$($g.level)"; userId = "$($x.UserId)"; user = $who; passkeyType = ''; attestationLevel = ''; aaGuid = ''; model = ''; flag = $(if ($unread) { 'unread' } elseif ($g.level -eq 'MFA') { '' } else { 'none' }) } }
        foreach ($m in $pk) {
            [ordered]@{ group = "$($g.name)"; level = "$($g.level)"; userId = "$($x.UserId)"; user = $who; passkeyType = "$($m.passkeyType)"; attestationLevel = "$($m.attestationLevel)"; aaGuid = "$($m.aaGuid)"; model = "$($m.model)"
                flag = $(if ($g.level -eq 'PasskeyDeviceBound' -and ("$($m.passkeyType)" -ieq 'synced' -or "$($m.attestationLevel)" -ieq 'notAttested')) { 'red' } else { '' }) }
        } })
    $out
}

function Get-EpsPasskeySyncedOutside {
    <# SQL READ. The people of the whole tenant with a synced passkey who are in none of -InGroups (the PasskeySynced groups): how many, one page of
       them, and whether everybody is known (a passkey whose type is not read yet, or a tenant not read yet = not all known). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$InGroups = @(), [string]$Page = '1', [int]$Take = 0)
    $p = Get-EpsPasskeyPage $Page; if ($Take -gt 0) { $p.Take = $Take }
    $prm = @{ g = (ConvertTo-Json -InputObject @($InGroups | ForEach-Object { "scope:$("$_".ToLowerInvariant())" }) -Compress); s = $p.Skip; t = $p.Take }
    $w = "FROM eps.UserSignInMethods s WHERE s.PkAny = 1 AND s.PkSynced = 1 AND NOT EXISTS (SELECT 1 FROM eps.AuthRegScope c JOIN OPENJSON(@g) g ON c.ScopeId = g.value WHERE c.UserId = s.UserId)"
    $c = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $prm -Timeout 300 -Query "SELECT (SELECT COUNT(*) $w) AS N, (SELECT COUNT(*) FROM eps.UserSignInMethods WHERE PkAny = 1 AND PkSynced IS NULL) AS Open1, (SELECT COUNT(*) FROM eps.UserSignInMethods WHERE PkDue = 1) AS Open2, (SELECT State FROM eps.ChangeLogMark WHERE LogName = N'authentication-methods') AS State")[0]
    @{ Total = [int]$c.N; Known = ("$($c.State)" -eq 'live' -and [int]$c.Open1 -eq 0 -and [int]$c.Open2 -eq 0); NotKnown = [int]$c.Open1 + [int]$c.Open2
       People = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $prm -Timeout 300 -Query "SELECT s.UserId, s.DisplayName, s.Upn $w ORDER BY s.UserId OFFSET @s ROWS FETCH NEXT @t ROWS ONLY" | Where-Object { $_ } | ForEach-Object { [ordered]@{ userId = "$($_.UserId)"; user = $(if ($_.DisplayName) { "$($_.DisplayName)" } elseif ($_.Upn) { "$($_.Upn)" } else { "$($_.UserId)" }) } }) }
}
