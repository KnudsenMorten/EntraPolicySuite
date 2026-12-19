# EntraPolicySuite -- the database setup job caj-eps-dbinit (SEC-08 plan A, framework §0 "no person needs database admin
# rights at an install", Invardia DESIGN ch 12; the same shape as PIM's ca-pim-dbinit). The job runs the engine image as
# its OWN identity id-eps-dbinit, a member of the SQL server's Entra admin group grp-eps-sql-admins (Invardia decided (b)
# 2026-11-03: group-as-admin, the job identity a member). It makes the schema, the component roles and grants, the
# managed identities' database users and - for ONE execution, when the installer asks - the
# first SuperAdmin; it removes a retired identity's user when asked. Every decision is made HERE, from the image's own
# files (sql/eps-schema.sql, sql/eps-grants.json) and a few checked inputs; the job only connects, executes and reads
# back. Exit 0 only when every principal is read back as asked.
#
# Inputs (environment of the job; the per-execution ones are set only on that one start):
#   EPS_SQL_CONNECTION          the database (the job's identity signs in - EPS_ManagedIdentityClientId names it, else
#                               the platform would hand out another identity's token)
#   EPS_DBINIT_PRINCIPALS       JSON [{ "name": "id-eps-engine", "clientId": "<guid>", "role": "eps_engine" }, ...]
#   EPS_DBINIT_WEB_USER         the web identity's user (owner of schema signin)
#   EPS_DBINIT_SUPERADMIN       per execution: "<upn>|<object id>" - the first SuperAdmin (only when there is none)
#   EPS_DBINIT_DROP             per execution: database user names to remove (comma separated; never one in the list)
#   EPS_DBINIT_SUPPORT_QUERY    '<client id of id-eps-support-read>' (2.1.119, PRIVATE-SUPPORT-READ-1 v2; the install id comes from eps.LicensePull): the
#                               support query's journal, views and read identity (EPS-SupportQuery.ps1, dot-sourced first)
#   EPS_DBINIT_IMAGE_REPORT     '<database user name>|<client id>' of the update identity (2.1.159): the user in the role eps_imagereport,
#                               which reads the support link's switch for the image-update job. An input of its own, not a line of
#                               EPS_DBINIT_PRINCIPALS: an older image (a roll back) refuses a list with a role it does not know
# Dot-source EPS-SqlStore and EPS-Install (Get-EpsGrantList / Get-EpsGrantScript / Get-EpsSqlUserScript /
# ConvertTo-EpsSqlSid) and EPS-InstallWeb (Get-EpsSigninDropSql / Get-EpsFirstSuperAdminSql) first.

Set-StrictMode -Off
. (Join-Path $PSScriptRoot 'EPS-ArmList.ps1')   # 2.1.125: Get-EpsArmList - every page of an ARM list

$script:EpsDbInitNamePattern = '^[A-Za-z0-9-]{1,128}$'
$script:EpsDbInitBanned = @('db_owner', 'db_datareader', 'db_datawriter', 'db_ddladmin')
$script:EpsDbInitRetiredRoles = @()   # a role of the grant list no longer made (none: SUP-02's eps_supportread stays until the support query proved itself, 2.1.119)

function Read-EpsDbInitInput {
    <#
      PURE. The job's inputs, checked. Returns @{ Ok; Reason; Principals; WebUser; SuperAdmin; Drop }. Refused: a name or
      role outside the patterns, a role the grant list does not have, a client id that is not a GUID, a web user that is
      not one of the principals, a drop that names a principal the list keeps, a SuperAdmin that is not "<upn>|<guid>".
    #>
    # -DropSignin (2.1.40): the web app runs NO sign-in front (Microsoft's built-in sign-in) - its old schema signin goes
    param([string]$PrincipalsJson, [string]$WebUser, [string]$SuperAdmin, [string]$Drop, [Parameter(Mandatory)][string[]]$Roles, [string]$DropSignin,
          # a role renamed in the grant list (renamedFrom): a job set up before the rename still names the old one
          [hashtable]$RoleAliases = @{})
    $no = { param($r) @{ Ok = $false; Reason = $r } }
    if (-not "$PrincipalsJson".Trim()) { return (& $no 'EPS_DBINIT_PRINCIPALS is not set') }
    $list = try { @($PrincipalsJson | ConvertFrom-Json -Depth 5) } catch { return (& $no "EPS_DBINIT_PRINCIPALS is not JSON: $($_.Exception.Message)") }
    if (-not $list.Count) { return (& $no 'EPS_DBINIT_PRINCIPALS lists nobody') }
    $p = [System.Collections.Generic.List[object]]::new()
    foreach ($x in $list) {
        $name = "$($x.name)"; $cid = "$($x.clientId)"; $role = "$($x.role)"; if ($RoleAliases.ContainsKey($role)) { $role = $RoleAliases[$role] }
        # 2.1.118 (PRIVATE-SUPPORT-READ-1 v2): a principal of a RETIRED role (a job set up before 2.1.118 still lists SUP-02's
        # id-eps-support in eps_supportread) is skipped - the retire batch removes that role and user
        if ($role -in $script:EpsDbInitRetiredRoles) { continue }
        if ($name -notmatch $script:EpsDbInitNamePattern) { return (& $no "unsafe database user name '$name'") }
        $g = [guid]::Empty
        if (-not [guid]::TryParse($cid, [ref]$g) -or $g -eq [guid]::Empty) { return (& $no "the client id of $name is not a GUID") }
        if ($role -notin $Roles) { return (& $no "role '$role' of $name is not in the grant list ($($Roles -join ', '))") }
        $same = @($p | Where-Object { $_.Name -eq $name })
        if (@($same | Where-Object { $_.ClientId -ne $g.ToString() }).Count) { return (& $no "$name is listed with two different client ids") }
        if (-not @($same | Where-Object { $_.Role -eq $role }).Count) { $p.Add([pscustomobject]@{ Name = $name; ClientId = $g.ToString(); Role = $role }) }
    }
    if ("$WebUser" -notmatch $script:EpsDbInitNamePattern) { return (& $no "unsafe web user name '$WebUser'") }
    if (-not @($p | Where-Object Name -eq $WebUser).Count) { return (& $no "the web user $WebUser is not one of the principals") }
    $sa = $null
    if ("$SuperAdmin".Trim()) {
        $parts = "$SuperAdmin".Split('|')
        $o = [guid]::Empty
        if ($parts.Count -ne 2 -or -not [guid]::TryParse($parts[1], [ref]$o) -or $parts[0] -notmatch '^[^@\s''"\]\[|]+@[^@\s''"\]\[|]+\.[^@\s''"\]\[|]+$') { return (& $no 'EPS_DBINIT_SUPERADMIN is not "<upn>|<object id>"') }
        $sa = @{ Upn = $parts[0]; ObjectId = $o.ToString() }
    }
    $d = @(foreach ($x in "$Drop".Split(',')) { $t = $x.Trim(); if ($t) { $t } })
    foreach ($x in $d) {
        if ($x -notmatch $script:EpsDbInitNamePattern) { return (& $no "unsafe database user name to remove '$x'") }
        if (@($p | Where-Object Name -eq $x).Count) { return (& $no "$x is to be removed AND kept - refused") }
    }
    @{ Ok = $true; Reason = ''; Principals = @($p); WebUser = $WebUser; SuperAdmin = $sa; Drop = @($d); DropSignin = ("$DropSignin" -eq '1') }
}

function Read-EpsDbInitSettings {
    <#
      PURE. SEC-08 row 9: per execution, settings a setup script asks the job to write (EPS_DBINIT_SETTINGS, a JSON object).
      ONLY these keys, each checked: Mail.Mode (sharedMailbox | smtp | none), Mail.Sender (one mail address), Mail.ProbeMailbox,
      the relay's Mail.SmtpServer / SmtpPort / SmtpUseTls / SmtpUser / SmtpCredentialSecret, Mail.Recipients (a
      JSON list of 1-20 mail addresses), Platform.EnvironmentName (plain text, at most 120), IdentityReport.LogAnalytics.Target
      (Test-EpsLaTarget), Platform.WebAppAlwaysOn (true | false - the installer's -WebAppAlwaysOn). Anything else refuses
      the whole input. Returns @{ Ok; Reason; Settings (ordered) }.
    #>
    param([AllowEmptyString()][string]$Json)
    if (-not "$Json".Trim()) { return @{ Ok = $true; Reason = ''; Settings = [ordered]@{} } }
    $o = try { $Json | ConvertFrom-Json -AsHashtable -Depth 5 } catch { return @{ Ok = $false; Reason = 'EPS_DBINIT_SETTINGS is not JSON' } }
    if ($o -isnot [System.Collections.IDictionary]) { return @{ Ok = $false; Reason = 'EPS_DBINIT_SETTINGS is not an object' } }
    $mail = '^[^@\s''"<>;,]{1,64}@[^@\s''"<>;,]{1,190}\.[A-Za-z]{2,24}$'
    $s = [ordered]@{}
    foreach ($k in @($o.Keys)) {
        $v = $o[$k]
        switch ($k) {
            # ONE-SENDER-1 A (2.1.72): Initialize-EpsMailSender is the ONE writer of the sender - for a shared mailbox and for
            # an SMTP relay (-SmtpRelay): smtp mode and the relay's settings come through here too
            'Mail.Mode' { if ("$v" -notin 'sharedMailbox', 'smtp', 'none') { return @{ Ok = $false; Reason = "Mail.Mode '$v' is not sharedMailbox, smtp or none" } }; $s[$k] = "$v" }
            'Mail.Sender' { if ("$v" -notmatch $mail) { return @{ Ok = $false; Reason = 'Mail.Sender is not a mail address' } }; $s[$k] = "$v" }
            'Mail.ProbeMailbox' { if ("$v" -and "$v" -notmatch $mail) { return @{ Ok = $false; Reason = 'Mail.ProbeMailbox is not a mail address' } }; $s[$k] = "$v" }
            'Mail.SmtpServer' { if ("$v" -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,251}$') { return @{ Ok = $false; Reason = 'Mail.SmtpServer is not a host name' } }; $s[$k] = "$v" }
            'Mail.SmtpPort' { if ("$v" -notmatch '^\d{1,5}$' -or [int]"$v" -notin 1..65535) { return @{ Ok = $false; Reason = 'Mail.SmtpPort is not a port (1-65535)' } }; $s[$k] = "$([int]"$v")" }
            'Mail.SmtpUseTls' { if ("$v" -notin 'true', 'false') { return @{ Ok = $false; Reason = 'Mail.SmtpUseTls is not true or false' } }; $s[$k] = "$v" }
            # the relay's SIGN-IN user name - a credential, never a From (Invardia 2026-11-25); empty = the relay is anonymous
            'Mail.SmtpUser' { if ("$v" -notmatch '^[^\x00-\x1f\s<>''";,]{0,320}$') { return @{ Ok = $false; Reason = 'Mail.SmtpUser is not a user name of at most 320 characters' } }; $s[$k] = "$v" }
            'Mail.SmtpCredentialSecret' { if ("$v" -and "$v" -notmatch '^https://[A-Za-z0-9-]{3,24}\.vault\.azure\.net/secrets/[A-Za-z0-9-]{1,127}(/[0-9a-f]{32})?/?$') { return @{ Ok = $false; Reason = 'Mail.SmtpCredentialSecret is not a Key Vault secret address' } }; $s[$k] = "$v" }
            'Mail.Recipients' {
                $l = @($v | ForEach-Object { "$_" }); if (-not $l.Count -or $l.Count -gt 20 -or @($l | Where-Object { $_ -notmatch $mail }).Count) { return @{ Ok = $false; Reason = 'Mail.Recipients is not a list of 1-20 mail addresses' } }
                $s[$k] = (ConvertTo-Json -InputObject @($l) -Compress)
            }
            'Platform.EnvironmentName' { if ("$v" -notmatch '^[^\x00-\x1f<>''"]{1,120}$') { return @{ Ok = $false; Reason = 'Platform.EnvironmentName is not plain text of at most 120 characters' } }; $s[$k] = "$v" }
            # WEBAPP-ONDEMAND-1 (2.1.89): the installer's -WebAppAlwaysOn (true / false only; the update job applies it)
            'Platform.WebAppAlwaysOn' { if ("$v" -notin 'true', 'false') { return @{ Ok = $false; Reason = 'Platform.WebAppAlwaysOn is not true or false' } }; $s[$k] = "$v" }
            # V1-PARITY P11: Initialize-EpsLogAnalytics.ps1's target (the workspace, the endpoint, the rule, the stream's
            # columns) - checked whole by Test-EpsLaTarget (EPS-LogAnalytics.ps1, loaded by the job's entry)
            'IdentityReport.LogAnalytics.Target' {
                $j = if ($v -is [string]) { "$v" } else { ConvertTo-Json -InputObject $v -Compress -Depth 6 }
                if ($j.Length -gt 8000) { return @{ Ok = $false; Reason = 'IdentityReport.LogAnalytics.Target is longer than 8000 characters' } }
                if (-not (Get-Command Test-EpsLaTarget -ErrorAction SilentlyContinue)) { return @{ Ok = $false; Reason = 'IdentityReport.LogAnalytics.Target cannot be checked here (EPS-LogAnalytics.ps1 is not loaded)' } }
                $t = Test-EpsLaTarget -Json $j
                if (-not $t.Ok) { return @{ Ok = $false; Reason = "IdentityReport.LogAnalytics.Target: $($t.Reason)" } }
                $s[$k] = $j
            }
            default { return @{ Ok = $false; Reason = "setting '$k' may not be written by the setup job" } }
        }
    }
    @{ Ok = $true; Reason = ''; Settings = $s }
}

function Get-EpsDbInitSettingsSql {
    # PURE. The checked settings as MERGEs + ONE audit row (setting.change, by the setup job for the named person)
    param([Parameter(Mandatory)]$Settings, [string]$By = 'setup script')
    $q = { param($x) "N'$("$x".Replace("'", "''"))'" }
    $lines = @(foreach ($k in $Settings.Keys) { "MERGE eps.Setting AS d USING (SELECT $(& $q $k) AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = $(& $q $Settings[$k]), UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = $(& $q $By) WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES ($(& $q $k), $(& $q $k.Split('.')[0]), $(& $q $Settings[$k]), $(& $q $By));" })
    $after = (@{} + $Settings | ConvertTo-Json -Compress).Replace("'", "''")
    $lines += "INSERT INTO eps.AuditEvent (Action, Actor, ActorSource, Target, Reason, Outcome, AfterJson) VALUES ('setting.change', $(& $q $By), 'setup', N'Setting|$(($Settings.Keys) -join ',')', N'written by the database setup job for a setup script (SEC-08)', 'ok', N'$after');"
    $lines -join "`n"
}

function Get-EpsUplinkStateMergeSql {
    # PURE. One eps.UplinkState row (name and value already checked by the caller's patterns)
    param([Parameter(Mandatory)][ValidatePattern('^[a-z][a-z0-9.-]{1,60}$')][string]$Name, [Parameter(Mandatory)][ValidatePattern('^[0-9A-Za-z.+:| -]{1,100}$')][string]$Value)
    "MERGE eps.UplinkState AS t USING (SELECT N'$Name' AS Name) AS s ON t.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = N'$Value', UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'$Name', N'$Value');"
}

function Get-EpsDbInitPlan {
    # PURE. The batches the job runs, in order (after the schema): the component roles + grants (they need the tables),
    # each principal as a user in its role, the sign-in front's schema (its owner must exist), the first SuperAdmin, the
    # removals. Each batch @{ Name; Sql }.
    # -Version: the job's own VERSION - recorded as setup.dbjob (TEL-03: the heartbeat's setup step 'db-job')
    param([Parameter(Mandatory)]$DbInput, [Parameter(Mandatory)]$GrantList, [string]$Version)
    $b = [System.Collections.Generic.List[object]]::new()
    $b.Add(@{ Name = 'roles and grants (sql/eps-grants.json)'; Sql = (Get-EpsGrantScript -GrantList $GrantList) })
    $b.Add(@{ Name = "database users ($(@($DbInput.Principals | ForEach-Object { "$($_.Name) in $($_.Role)" }) -join ', '))"
              Sql = (@(foreach ($x in $DbInput.Principals) { Get-EpsSqlUserScript -Name $x.Name -ClientId $x.ClientId -Role $x.Role }) -join "`n") })
    # 2.1.40 (owner 2026-11-14, Microsoft's built-in sign-in; Invardia 2026-11-15 "least privilege"): the old sign-in front's
    # schema signin is no longer made; where the web app runs no front (-DropSignin) it is DROPPED with its tables, and the
    # web user's CREATE TABLE goes - idempotent, read back. Without the flag it is left as it is (an install still on the front).
    if ($DbInput.DropSignin) { $b.Add(@{ Name = "the old sign-in front's schema signin dropped (+ the web user's CREATE TABLE)"; Sql = (Get-EpsSigninDropSql -WebUser $DbInput.WebUser) }) }
    if ($DbInput.SuperAdmin) { $b.Add(@{ Name = "the first SuperAdmin $($DbInput.SuperAdmin.Upn) (only when there is none)"; Sql = (Get-EpsFirstSuperAdminSql -Upn $DbInput.SuperAdmin.Upn -ObjectId $DbInput.SuperAdmin.ObjectId) }) }
    # 2.1.96: a drop may carry the user's client id ('<name>|<client id>') - then a user with that SID under another name goes too
    foreach ($x in $DbInput.Drop) { $dn, $dc = "$x" -split '\|', 2; $b.Add(@{ Name = "remove the database user $dn"; Sql = (Get-EpsSqlDropUserScript -Name $dn -ClientId "$dc") }) }
    if ("$Version" -match '^[0-9A-Za-z.+]{1,50}$') { $b.Add(@{ Name = "the setup job's record (setup.dbjob = $Version)"; Sql = (Get-EpsUplinkStateMergeSql -Name 'setup.dbjob' -Value "$Version") }) }
    @($b)
}

$script:EpsDbInitReadBackSql = @'
SELECT dp.name AS Name, CONVERT(VARCHAR(200), dp.sid, 1) AS Sid, r.name AS RoleName
FROM sys.database_principals dp
LEFT JOIN sys.database_role_members m ON m.member_principal_id = dp.principal_id
LEFT JOIN sys.database_principals r ON r.principal_id = m.role_principal_id
WHERE dp.type IN ('E', 'X', 'S', 'U')
UNION ALL SELECT N'#signin-owner', NULL, USER_NAME(principal_id) FROM sys.schemas WHERE name = N'signin'
UNION ALL SELECT N'#superadmins', NULL, CONVERT(NVARCHAR(20), COUNT(*)) FROM eps.WebAccess WHERE Role = 'SuperAdmin'
UNION ALL SELECT N'#schema', NULL, CONVERT(NVARCHAR(20), MAX(Version)) FROM eps.SchemaVersion
UNION ALL SELECT N'#web-claim-insert', NULL, CONVERT(NVARCHAR(20), COUNT(*)) FROM sys.database_permissions p WHERE p.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'eps_web') AND p.class = 1 AND p.major_id = OBJECT_ID(N'eps.SignedTokenUse') AND p.minor_id = 0 AND p.permission_name = N'INSERT' AND p.state IN ('G', 'W')
'@

function Test-EpsDbInitReadBack {
    <#
      PURE. The verdict from the read-back rows: every principal is a user with ITS sid (from the client id) and a member
      of its role, and of no broad db_* role; every removed user is gone; schema signin is owned by the web user; a
      SuperAdmin exists when one was asked for; the schema has a version. Returns @{ Ok; Problems; Lines }.
    #>
    param([Parameter(Mandatory)]$DbInput, [object[]]$Rows = @())
    $problems = [System.Collections.Generic.List[string]]::new(); $lines = [System.Collections.Generic.List[string]]::new()
    $byName = @{}
    foreach ($r in $Rows) { $k = "$($r.Name)"; if (-not $byName.ContainsKey($k)) { $byName[$k] = [System.Collections.Generic.List[object]]::new() }; $byName[$k].Add($r) }
    foreach ($name in @($DbInput.Principals | ForEach-Object Name | Select-Object -Unique)) {
        $want = @($DbInput.Principals | Where-Object Name -eq $name)
        $sid = (ConvertTo-EpsSqlSid $want[0].ClientId).ToUpperInvariant()
        $have = if ($byName.ContainsKey($name)) { @($byName[$name]) } else { @() }
        # 2.1.96: a user with this identity's SID under another name (made by an admin) IS its user - accepted, never renamed
        $shown = $name
        if (-not $have.Count) { $alt = @($Rows | Where-Object { "$($_.Sid)".ToUpperInvariant() -eq $sid -and "$($_.Name)" -notlike '#*' })[0]; if ($alt) { $shown = "$($alt.Name)"; $have = @($byName[$shown]) } }
        if (-not $have.Count) { $problems.Add("$name is not a database user"); continue }
        if ("$($have[0].Sid)".ToUpperInvariant() -ne $sid) { $problems.Add("$name has another sid ($($have[0].Sid)) than its client id gives"); continue }
        $roles = @($have | ForEach-Object { "$($_.RoleName)" } | Where-Object { $_ })
        foreach ($w in $want) { if ($roles -notcontains $w.Role) { $problems.Add("$name is not a member of $($w.Role)") } }
        $broad = @($roles | Where-Object { $_ -in $script:EpsDbInitBanned })
        if ($broad.Count) { $problems.Add("$name is still in $($broad -join ', ')") }
        $lines.Add("read back: $name (sid ok) in $(@($want | ForEach-Object Role) -join ', ')$(if ($shown -ne $name) { " - the identity is the existing database user $shown" })")
    }
    foreach ($x in $DbInput.Drop) {
        $dn, $dc = "$x" -split '\|', 2
        $bySid = if ($dc) { $ds = (ConvertTo-EpsSqlSid $dc).ToUpperInvariant(); @($Rows | Where-Object { "$($_.Sid)".ToUpperInvariant() -eq $ds -and "$($_.Name)" -notlike '#*' } | ForEach-Object { "$($_.Name)" } | Select-Object -Unique) } else { @() }
        if ($byName.ContainsKey($dn)) { $problems.Add("$dn is still a database user") } elseif ($bySid.Count) { $problems.Add("$($bySid -join ', ') (the same identity) is still a database user") } else { $lines.Add("read back: $dn is gone") }
    }
    $owner = if ($byName.ContainsKey('#signin-owner')) { "$(@($byName['#signin-owner'])[0].RoleName)" } else { '' }
    if ($DbInput.DropSignin) { if ($owner) { $problems.Add("schema signin is still there (owned by '$owner') after the drop") } else { $lines.Add('read back: schema signin removed / none') } }
    else { $lines.Add("read back: schema signin $(if ($owner) { "left as it is (owned by $owner - the web app may still run the old sign-in front)" } else { 'none' })") }
    $sa = if ($byName.ContainsKey('#superadmins')) { [int]"0$(@($byName['#superadmins'])[0].RoleName)" } else { 0 }
    if ($DbInput.SuperAdmin -and $sa -lt 1) { $problems.Add('no SuperAdmin after the first SuperAdmin was asked for') }
    $ver = if ($byName.ContainsKey('#schema')) { "$(@($byName['#schema'])[0].RoleName)" } else { '' }
    if (-not $ver) { $problems.Add('the schema has no version') } else { $lines.Add("read back: schema version $ver; SuperAdmins $sa") }
    # 2.1.118 (Invardia §12.32 L3): the web app records each change's sign-in proof (eps_web INSERT on eps.SignedTokenUse). This
    # job runs BEFORE the web app is rolled to the new version (the update's 'migrate' step, then 'apply'), so a missing grant
    # stops the update here - never a web app that answers every change 503. (A read-back of an older job has no such row.)
    if ($byName.ContainsKey('#web-claim-insert')) {
        $wc = [int]"0$(@($byName['#web-claim-insert'])[0].RoleName)"
        if ($wc -lt 1) { $problems.Add("the web app's role cannot record a change's sign-in proof (eps_web has no INSERT on eps.SignedTokenUse) - the web app is not moved until it has") }
        else { $lines.Add('read back: eps_web may record sign-in proofs (INSERT on eps.SignedTokenUse)') }
    }
    @{ Ok = -not $problems.Count; Problems = @($problems); Lines = @($lines) }
}

# SUPPORT-APP-DB-1 points 1 + 4 (framework; 2.1.122): the database setup job reads - READ ONLY, never a change - what the
# Invardia Support app's database user holds, and logs ONE line 'SUPPORT-APP-DB-1 database: <ok|missing|unknown> - <reason>'.
# The install reads that line at its end (Get-EpsSupportSqlStandingProof); an update run's job logs it the same way. The users
# and their roles come from the job's own read-back rows; this query adds only the recorded Support app and the open grants.
$script:EpsSupportAppDbProofSql = @'
SELECT (SELECT TOP (1) CONVERT(NVARCHAR(100), s.AppId) FROM eps.SupportAccess s WHERE s.Id = 1) AS AppId,
       (SELECT COUNT(*) FROM eps.SupportJitMarker m WHERE m.RevokedUtc IS NULL AND m.PreExisting = 0 AND m.RoleName = N'db_owner' AND m.ExpiresUtc > SYSUTCDATETIME()) AS OpenJit
'@

function Get-EpsSupportAppDbStanding {
    <#
      PURE. SUPPORT-APP-DB-1 point 1 ("standing = read-only only ... never db_owner") + point 2 (admin only in a just-in-time
      grant): from the setup job's read-back rows (Name, Sid, RoleName) - the Support app's database user, found by its SID
      (from -AppId) or by its name invardia-support - and -OpenJit (open just-in-time grants that ADDED a role, not expired).
      ok = no user, or a user in the read-only role only (db_owner only while a grant is open); missing = any other role
      membership outside an open grant (named); unknown = the rows say nothing. Reports only - nothing is removed here.
      -> @{ State; Reason }
    #>
    param([object[]]$Rows = @(), [string]$AppId = '', [int]$OpenJit = 0)
    $user = if ($script:EpsSupportUser) { $script:EpsSupportUser } else { 'invardia-support' }
    $read = if ($script:EpsSupportRole) { $script:EpsSupportRole } else { 'eps_support_read' }
    if (-not @($Rows | Where-Object { $_ -and "$($_.Name)" -notlike '#*' }).Count) { return @{ State = 'unknown'; Reason = 'the database read-back returned no users - the Support app''s user was not read' } }
    $sid = if ("$AppId".Trim() -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { (ConvertTo-EpsSqlSid "$AppId".Trim()).ToUpperInvariant() } else { '' }
    $mine = @($Rows | Where-Object { $_ -and "$($_.Name)" -notlike '#*' -and ("$($_.Name)" -eq $user -or ($sid -and "$($_.Sid)".ToUpperInvariant() -eq $sid)) })
    if (-not $mine.Count) { return @{ State = 'ok'; Reason = 'the Invardia Support app has no database user - no standing database right' } }
    $names = @($mine | ForEach-Object { "$($_.Name)" } | Select-Object -Unique)
    $roles = @($mine | ForEach-Object { "$($_.RoleName)" } | Where-Object { $_ } | Select-Object -Unique)
    $other = @($roles | Where-Object { $_ -ne $read })
    if ($OpenJit -gt 0) { $other = @($other | Where-Object { $_ -ne 'db_owner' }) }
    if ($other.Count) { return @{ State = 'missing'; Reason = "the Invardia Support app's database user $($names -join ', ') is in $($other -join ', ') outside an open just-in-time grant - a standing database right; Invardia support removes it (nothing is removed by this check)" } }
    $jit = if ($OpenJit -gt 0 -and $roles -contains 'db_owner') { "; db_owner only inside an open just-in-time grant (it ends by itself)" } else { '' }
    @{ State = 'ok'; Reason = "the Invardia Support app's database user $($names -join ', ') is $(if ($roles -contains $read) { "in the read-only role $read" } else { 'in no role' })$jit - no standing admin" }
}

function Get-EpsSchemaFileVersion {
    # PURE. The schema version a release's sql/eps-schema.sql brings: its highest INSERT INTO eps.SchemaVersion
    param([Parameter(Mandatory)][string]$Text)
    $v = @([regex]::Matches($Text, '(?i)INSERT INTO eps\.SchemaVersion \(Version[^)]*\) VALUES \((\d+)') | ForEach-Object { [int]$_.Groups[1].Value })
    if ($v.Count) { ($v | Measure-Object -Maximum).Maximum } else { 0 }
}

function Test-EpsDbInitGrantsOnly {
    <#
      PURE. DBINIT-GRANTS-ONLY (framework §8.18, Invardia 39254c83, 2026-11-06): EPS_DBINIT_STEPS = grants may run BESIDE a
      pipeline run because it changes no table or column a run uses - only the roles and grants, the identities' users and
      their role membership, and create-if-missing objects that are already there. So it refuses: a database whose schema
      is older than this release's (the grants may name what is not there yet - that needs the full run between runs), and
      every input that writes data or removes something (a first SuperAdmin, users to remove, a worker removed, settings,
      the Support app's starting level). EPS signs no procedure, so the re-sign rule (no open Support session) never applies.
      @{ Ok; Reason }.
    #>
    param([Parameter(Mandatory)]$DbInput, [int]$DatabaseVersion, [int]$FileVersion, [string]$Worker, [string]$Seed, [int]$SettingCount)
    $no = @()
    if ($DatabaseVersion -lt $FileVersion) { $no += "the database is at schema $DatabaseVersion and this release brings $FileVersion - the full setup runs between runs" }
    if ($DbInput.SuperAdmin) { $no += 'a first SuperAdmin (a data row)' }
    if (@($DbInput.Drop).Count) { $no += "removing users ($(@($DbInput.Drop) -join ', '))" }
    if ("$Worker" -match '^remove(:|$)') { $no += 'removing the hybrid worker''s user' }
    if ("$Seed") { $no += 'the Support app''s starting level (a data row)' }
    if ($SettingCount -gt 0) { $no += 'settings (data rows)' }
    if ($no.Count) { return @{ Ok = $false; Reason = "grants only, but this is not only grants: $($no -join '; ')" } }
    @{ Ok = $true; Reason = "grants only: schema $DatabaseVersion is this release's; roles, grants and users only" }
}

function Get-EpsDbInitRefusalText {
    <#
      PURE. 2.1.97 (fix requests 596a967e / fbdc2667, SUP-2026-00943): the log line of a database setup step that failed. A
      step SQL REFUSED (a SqlException anywhere in the chain: its error number) = "failed: SQL refused the step '<step>' (SQL
      error <n>): <message>" - the uplink classes it sql with its own code eps-run-0104 (Get-EpsUplinkErrorClass /
      Get-EpsRunFallbackCode). Anything else keeps "failed: <message>".
    #>
    param([string]$Step, $Exception)
    $msg = "$(if ($Exception) { $Exception.Message })"
    $num = $null; $x = $Exception; $guard = 0
    while ($x -and $guard++ -lt 10) {
        if ($x.GetType().Name -eq 'SqlException' -and $x.PSObject.Properties['Number']) { $num = [int]$x.Number; $msg = (("$($x.Message)") -split "`r?`n")[0]; break }
        $x = $x.InnerException
    }
    if ($null -ne $num -and "$Step") { return "failed: SQL refused the step '$Step' (SQL error $num): $msg" }
    if ($null -ne $num) { return "failed: SQL refused a step (SQL error $num): $msg" }
    "failed: $msg"
}

function Invoke-EpsDbInit {
    <#
      The job's run. -Log { param($m) } prints a line. Returns the exit code: 0 = everything read back, 1 = a step or the
      read-back failed, 2 = misconfigured (refused inputs). A refused login (the group membership is new, or still
      replicating) is retried for up to ~5 minutes with a fresh token each time.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$Log, [hashtable]$Env = @{},
          [string]$SolutionRoot = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), [int]$LoginTries = 16, [int]$LoginWaitSeconds = 20,
          # 2.1.146 JOB-PROGRESS: { param($done, $total) } - the schema, each part of the plan and the read-back; never fails the run
          [scriptblock]$Progress)
    $pgAt = 0; $pg = { param($done, $total) if ($Progress) { try { & $Progress $done $total } catch { } } }
    $e = { param($k) if ($Env.ContainsKey($k)) { "$($Env[$k])" } else { [Environment]::GetEnvironmentVariable($k) } }
    $gl = Get-EpsGrantList -SolutionRoot $SolutionRoot
    $ver = try { (Get-Content -LiteralPath (Join-Path $SolutionRoot 'VERSION') -Raw).Trim() } catch { '' }
    $in = Read-EpsDbInitInput -PrincipalsJson (& $e 'EPS_DBINIT_PRINCIPALS') -WebUser (& $e 'EPS_DBINIT_WEB_USER') -SuperAdmin (& $e 'EPS_DBINIT_SUPERADMIN') -Drop (& $e 'EPS_DBINIT_DROP') -Roles @($gl.roles.Keys) -RoleAliases $($al = @{}; foreach ($k in $gl.roles.Keys) { if ($gl.roles[$k].renamedFrom) { $al["$($gl.roles[$k].renamedFrom)"] = $k } }; $al) -DropSignin (& $e 'EPS_DBINIT_DROP_SIGNIN')
    if (-not $in.Ok) { & $Log "refused: $($in.Reason)"; return 2 }
    # SEC-08 row 7: per execution, the hybrid worker's identity as the database user eps-hybrid-worker in eps_worker
    # (EPS_DBINIT_WORKER = its client id), or 'remove' - the person who adds a worker needs no SQL right
    $wk = "$(& $e 'EPS_DBINIT_WORKER')".Trim().ToLowerInvariant()
    if ($wk) {
        if ($wk -eq 'remove') { $in.Drop = @(@($in.Drop) + 'eps-hybrid-worker') }
        # 2.1.96: 'remove:<client id>' - by its SID too (a worker user made under another name goes as well)
        elseif ($wk -match '^remove:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$') { $in.Drop = @(@($in.Drop) + "eps-hybrid-worker|$($Matches[1])") }
        elseif ($wk -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' -and $gl.roles.Contains('eps_worker')) { $in.Principals = @(@($in.Principals) + [pscustomobject]@{ Name = 'eps-hybrid-worker'; ClientId = $wk; Role = 'eps_worker' }) }
        else { & $Log "refused: EPS_DBINIT_WORKER is not a client id or 'remove'"; return 2 }
    }
    # 2.1.159 IMAGE-STATUS-15MIN-1: the update identity as a user in eps_imagereport (SELECT on the view eps.ImageReportSwitch: on or off, nothing else)
    $ir = "$(& $e 'EPS_DBINIT_IMAGE_REPORT')".Trim()
    if ($ir) {
        $irN, $irC = $ir -split '\|', 2; $irG = [guid]::Empty
        if ("$irN" -notmatch $script:EpsDbInitNamePattern -or -not [guid]::TryParse("$irC", [ref]$irG) -or $irG -eq [guid]::Empty) { & $Log "refused: EPS_DBINIT_IMAGE_REPORT is not '<user name>|<client id>'"; return 2 }
        if (@($in.Principals | Where-Object { $_.Name -eq $irN -or $_.ClientId -eq $irG.ToString() }).Count) { & $Log "refused: EPS_DBINIT_IMAGE_REPORT names $irN, which already has another role"; return 2 }
        $in.Principals = @(@($in.Principals) + [pscustomobject]@{ Name = $irN; ClientId = $irG.ToString(); Role = 'eps_imagereport' })
    }
    # the install's -SupportAppId (as SI / PIM): the Support app's STARTING level, written only when no level is there yet;
    # the support job then applies it until the customer's level from the Invardia portal arrives
    $seed = "$(& $e 'EPS_DBINIT_SUPPORT')".Trim().ToLowerInvariant()
    $seedSql = ''
    if ($seed) {
        if ($seed -notmatch '^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\|(setup|troubleshoot|read|none)$') { & $Log "refused: EPS_DBINIT_SUPPORT is not '<client id>|setup|troubleshoot|read|none'"; return 2 }
        $seedSql = "IF NOT EXISTS (SELECT 1 FROM eps.SupportAccess) INSERT INTO eps.SupportAccess (Id, Level, AppId, Applied) VALUES (1, N'$($Matches[2])', N'$($Matches[1])', N'the starting level from the install (-SupportAppId)');"
    }
    $set = Read-EpsDbInitSettings -Json (& $e 'EPS_DBINIT_SETTINGS')
    if (-not $set.Ok) { & $Log "refused: $($set.Reason)"; return 2 }
    # PRIVATE-SUPPORT-READ-1 v2 (2.1.118): '<client id of id-eps-support-read>|<install id>' - the support query's database side
    $sqIn = "$(& $e 'EPS_DBINIT_SUPPORT_QUERY')".Trim()
    $sq = $null
    if ($sqIn) {
        # (a value set by a 2.1.118 build carried '|<install id>' after it - ignored: the install id is the licence pull's, read in SQL)
        if ($sqIn -notmatch '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(\|[A-Za-z0-9-]{3,64})?$') { & $Log "refused: EPS_DBINIT_SUPPORT_QUERY is not '<client id>'"; return 2 }
        $sq = @{ ClientId = $Matches[1].ToLowerInvariant() }
    }
    $by = "$(& $e 'EPS_DBINIT_BY')".Trim(); if ($by -notmatch '^[^\x00-\x1f<>''"]{1,200}$') { $by = 'setup script' }
    $steps = "$(& $e 'EPS_DBINIT_STEPS')".Trim().ToLowerInvariant()
    if ($steps -notin '', 'all', 'grants') { & $Log "refused: EPS_DBINIT_STEPS is '$steps' (all or grants)"; return 2 }
    $grantsOnly = $steps -eq 'grants'
    & $Log "principals: $(@($in.Principals | ForEach-Object { "$($_.Name)=$($_.Role)" }) -join ', '); web user $($in.WebUser)$(if ($in.SuperAdmin) { "; first SuperAdmin $($in.SuperAdmin.Upn)" })$(if ($in.Drop.Count) { "; remove $($in.Drop -join ', ')" })"
    # the login first: the job's identity is the admin only through the group
    $ok = $false
    for ($i = 1; $i -le $LoginTries; $i++) {
        try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT 1'); $ok = $true; break }
        catch {
            $m = "$($_.Exception.Message)"
            if ($m -notmatch '(?i)Login failed|18456|40615|not allowed to access|token-identified principal') { & $Log "SQL could not be reached: $m"; return 1 }
            & $Log "login refused (try $i of $LoginTries) - the identity's membership of the SQL admin group may still be replicating: $m"
            $script:EpsSqlToken = $null
            if ($i -lt $LoginTries) { Start-Sleep -Seconds $LoginWaitSeconds }
        }
    }
    if (-not $ok) { & $Log "the job's identity could not sign in to SQL as the admin group's member after $LoginTries tries"; return 1 }
    # 2.1.119 (Invardia's plan): SUP-02's read path stays until the support query PROVED itself - a journal row the read identity
    # committed for a completed query; then (and only then) its role and user go and the proof is recorded for the updater
    # 2.1.119 review D L4: a GRANTS-ONLY run checks the proof too (the recorded one, supportquery.proven, or the journal row) - after
    # the proof it never makes SUP-02's role and user again; the retire itself (and its record) stays with the full run
    $sqProven = (Test-EpsSupportQueryProven -ConnectionString $ConnectionString) -or (Test-EpsSupportQueryProvenRecorded -ConnectionString $ConnectionString)
    if ($sqProven) {
        $gl.roles.Remove($script:EpsSupportReadOld.Role)
        $in.Principals = @($in.Principals | Where-Object { $_.Role -ne $script:EpsSupportReadOld.Role })
        & $Log "the support query has proved itself: SUP-02's role $($script:EpsSupportReadOld.Role) and user $($script:EpsSupportReadOld.User) $(if ($grantsOnly) { 'are not made again (grants only)' } else { 'are removed' })"
    }
    $step = $null   # 2.1.97 (SUP-2026-00943): the step SQL is running, so a refusal names it
    try {
        if ($grantsOnly) {
            $step = 'the schema version read'
            # DBINIT-GRANTS-ONLY: no schema change - the database must already be at this release's schema
            $dbv = [int]"0$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT MAX(Version) FROM eps.SchemaVersion')"
            $fv = Get-EpsSchemaFileVersion -Text (Get-Content -LiteralPath (Join-Path $SolutionRoot 'sql\eps-schema.sql') -Raw)
            $go = Test-EpsDbInitGrantsOnly -DbInput $in -DatabaseVersion $dbv -FileVersion $fv -Worker $wk -Seed $seed -SettingCount @($set.Settings.Keys).Count
            if (-not $go.Ok) { & $Log "refused: $($go.Reason)"; return 2 }
            & $Log $go.Reason
            # only the roles and grants and the users (create-if-missing); no record rows
            $plan = @(Get-EpsDbInitPlan -DbInput $in -GrantList $gl | Where-Object { $_.Name -like 'roles and grants*' -or $_.Name -like 'database users*' })
        } else {
        $step = 'the schema (eps-schema.sql)'
        $v = Install-EpsSchema -ConnectionString $ConnectionString -SchemaPath (Join-Path $SolutionRoot 'sql\eps-schema.sql')
        & $Log "schema: version $v"
        $plan = @(Get-EpsDbInitPlan -DbInput $in -GrantList $gl -Version $ver)
        # PRIVATE-SUPPORT-READ-1 v2 (2.1.118): the shared journal, the views and the read identity's exact rights - with the
        # schema run only (new objects); SUP-02's role and user are removed on every full run
        if ($sq) { $plan += @(Get-EpsSupportQueryDeployPlan -ClientId $sq.ClientId -SolutionRoot $SolutionRoot) }
        if ($sqProven) { $plan += @{ Name = "SUP-02's role $($script:EpsSupportReadOld.Role) and user $($script:EpsSupportReadOld.User) removed (the support query proved itself)"; Sql = (Get-EpsSupportReadRetireSql) } }
        }
        if ($seedSql) { $plan += @{ Name = "the Support app's starting level (only when none is set)"; Sql = $seedSql } }
        if ($set.Settings.Count) { $plan += @{ Name = "settings for a setup script: $(@($set.Settings.Keys) -join ', ') (by $by)"; Sql = (Get-EpsDbInitSettingsSql -Settings $set.Settings -By $by) } }
        $pgAt = [int](-not $grantsOnly); $pgAll = $pgAt + @($plan).Count + 1; & $pg $pgAt $pgAll
        foreach ($b in $plan) {
            $step = "$($b.Name)"
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query $b.Sql)
            $pgAt++; & $pg $pgAt $pgAll
            & $Log "done: $($b.Name)"
        }
        $step = 'the read-back'
        $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query $script:EpsDbInitReadBackSql)
        & $pg $pgAll $pgAll
    } catch {
        # 2.1.97 (fix requests 596a967e / fbdc2667, SUP-2026-00943): a step SQL REFUSED (a SqlException: its error number) is
        # said as such, with the step - the uplink gives it class sql and its own catalogue code (eps-run-0104), never
        # "unclassified" (Get-EpsDbInitRefusalText)
        & $Log (Get-EpsDbInitRefusalText -Step $step -Exception $_.Exception)
        [void](Write-EpsDbInitAudit -ConnectionString $ConnectionString -DbInput $in -By $by -Version $ver -Worker $wk -SupportSeed $seed -SettingKeys @($set.Settings.Keys) -Outcome 'error' -OutcomeText "$($_.Exception.Message)")
        return 1
    }
    $t = Test-EpsDbInitReadBack -DbInput $in -Rows $rows
    # PRIVATE-SUPPORT-READ-1 v2: the support query's deploy read-back (journal + views exactly as shipped, the reader's exact
    # rights, every pack query's view hash) - its problems fail the run like a principal that did not read back ONCE the support
    # query has proved itself; 2.1.119 review D L3: until then they are WARNINGS (logged, in the audit row) - the new path must
    # never stop the setup run while SUP-02's old path still carries support
    $sqWarn = @()
    if ($sq -and -not $grantsOnly) {
        $sqr = try { Test-EpsSupportQueryReadBack -ConnectionString $ConnectionString -SolutionRoot $SolutionRoot -OldGone:$sqProven } catch { @{ Ok = $false; Problems = @("the support query read-back failed: $((("$($_.Exception.Message)") -split "`n")[0])"); Lines = @() } }
        if ($sqr.Ok -or $sqProven) { $t = @{ Ok = ($t.Ok -and $sqr.Ok); Problems = @(@($t.Problems) + @($sqr.Problems)); Lines = @(@($t.Lines) + @($sqr.Lines)) } }
        else { $t = @{ Ok = $t.Ok; Problems = @($t.Problems); Lines = @(@($t.Lines) + @($sqr.Lines)) }; $sqWarn = @($sqr.Problems) }
    }
    foreach ($l in $t.Lines) { & $Log $l }
    foreach ($p in $t.Problems) { & $Log "NOT OK: $p" }
    # SUPPORT-APP-DB-1 points 1 + 4 (2.1.122): the Support app's database user, READ ONLY - one line, never fails the run
    $sdApp = if ($seed -match '^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\|') { $Matches[1] } else { '' }
    $sd = try {
        $sx = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query $script:EpsSupportAppDbProofSql)[0]
        if (-not $sdApp -and $sx -and $sx.AppId -isnot [DBNull]) { $sdApp = "$($sx.AppId)".Trim() }
        Get-EpsSupportAppDbStanding -Rows $rows -AppId $sdApp -OpenJit $(if ($sx -and $sx.OpenJit -isnot [DBNull]) { [int]"0$($sx.OpenJit)" } else { 0 })
    } catch { @{ State = 'unknown'; Reason = "the Support app's database user could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
    & $Log "SUPPORT-APP-DB-1 database: $($sd.State) - $($sd.Reason)"
    foreach ($w in $sqWarn) { & $Log "WARNING (the support query has not proved itself yet - this does not fail the setup run): $w" }
    $sqWarnText = if ($sqWarn.Count) { "; support query read-back warnings (not proved yet): $($sqWarn -join '; ')" } else { '' }
    # AUD-01: the job's change is in the trail, with its read-back verdict (the job's log alone is not the durable store)
    $au = Write-EpsDbInitAudit -ConnectionString $ConnectionString -DbInput $in -By $by -Version $ver -Worker $wk -SupportSeed $seed -SettingKeys @($set.Settings.Keys) `
        -Outcome $(if ($t.Ok) { 'ok' } else { 'error' }) -OutcomeText $(if ($t.Ok) { "every principal read back$sqWarnText" } else { "$($t.Problems -join '; ')$sqWarnText" })
    & $Log "audit: setup.database.apply $(if ($au) { 'recorded' } else { 'NOT recorded (see the warning)' })"
    if (-not $t.Ok) { return 1 }
    & $Log "verdict: every principal read back$(if ($sqWarn.Count) { " - with $($sqWarn.Count) support query warning(s)" })"
    0
}

function Write-EpsDbInitAudit {
    # AUD-01 (framework AUDIT-1.2 items 1 + 3): ONE audit row for the setup job's run - who asked (the setup script's
    # person, else the install), what it set up (users and roles, the hybrid worker added / removed, the first SuperAdmin,
    # removals, the Support app's starting level, the setting keys) and the read-back verdict. Never throws.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$DbInput, [string]$By, [string]$Version, [string]$Worker, [string]$SupportSeed,
          [string[]]$SettingKeys = @(), [ValidateSet('ok', 'error')][string]$Outcome = 'ok', [string]$OutcomeText)
    $after = [ordered]@{
        appliedBy = 'caj-eps-dbinit'; version = $Version
        users = @($DbInput.Principals | ForEach-Object { "$($_.Name)=$($_.Role)" })
        removed = @($DbInput.Drop)
        firstSuperAdmin = $(if ($DbInput.SuperAdmin) { "$($DbInput.SuperAdmin.Upn) (only when there was none)" })
        hybridWorker = $(if ($Worker -match '^remove(:|$)') { 'removed' } elseif ($Worker) { "added ($Worker)" })
        supportStartingLevel = $(if ($SupportSeed) { ($SupportSeed -split '\|')[-1] })
        settings = @($SettingKeys)
    }
    try {
        Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'setup.database.apply' -Actor $(if ("$By".Trim()) { $By } else { 'setup script' }) -ActorSource 'setup' `
            -Target 'Database' -Outcome $Outcome -OutcomeText $OutcomeText -After $after
    } catch { Write-Warning "[audit] setup.database.apply could not be written: $($_.Exception.Message)"; $false }
}

# ======================================================================================================================
# The INSTALLER's side (EPS-Install.ps1 dot-sources this file): the SQL admin group with the job's identity in it, the
# job, one execution and its verdict. The person who installs needs NO SQL right and opens NO firewall window.
# ======================================================================================================================

function Get-EpsDbInitPrincipals {
    # PURE. The users the job makes: each install identity in the role the grant list gives it (the scheduler runs as
    # the engine identity, so id-eps-engine gets eps_engine AND eps_schedule).
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)]$GrantList)
    $n = $Ctx.Names
    $roleOf = @{}; foreach ($r in $GrantList.roles.Keys) { $roleOf["$($GrantList.roles[$r].identity)"] = $r }
    # SUP-02 (2.0.101): + SUP-02's read identity id-eps-support (eps_supportread) - only where the install still has it; kept
    # until the support query proved itself (2.1.119). The support query's own identity id-eps-support-read is never a role
    # member: its user and exact rights come from EPS_DBINIT_SUPPORT_QUERY (Get-EpsSupportQueryDeployPlan)
    @(foreach ($k in @('EngineIdentity', 'TickIdentity', 'WebIdentity') + @(if ($Ctx.Identities.LegacySupportReadIdentity.ClientId) { 'LegacySupportReadIdentity' })) {
        if (-not $Ctx.Identities[$k].ClientId) { throw "the client id of $($n[$k]) is not known - run the identities step" }
        [ordered]@{ name = $n[$k]; clientId = "$($Ctx.Identities[$k].ClientId)"; role = $roleOf[$k] }
    })
}

function Get-EpsDbInitImageReport {
    # PURE. EPS_DBINIT_IMAGE_REPORT: '<name>|<client id>' of the update identity where the install has the image-update job (Pro, trial, and
    # a Community install that said yes to Invardia); '' everywhere else - the identity then gets no database user.
    # -Ctx: the installer's (Edition, ConnectInvardia, UpdaterIdentity) or the update job's facts (Identities.ImageReportIdentity, set only where wanted)
    param([Parameter(Mandatory)]$Ctx)
    $m = $Ctx.Identities.ImageReportIdentity
    if (-not $m -and (Get-Command Test-EpsImageUpdateWanted -ErrorAction SilentlyContinue) -and "$($Ctx.Edition)" -and (Test-EpsImageUpdateWanted -Edition "$($Ctx.Edition)" -ConnectInvardia "$($Ctx.ConnectInvardia)")) { $m = $Ctx.Identities.UpdaterIdentity }
    if ("$($m.ClientId)" -match '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$' -and "$($Ctx.Names.UpdaterIdentity)") { "$($Ctx.Names.UpdaterIdentity)|$($m.ClientId)" } else { '' }
}

function Get-EpsDbInitJobBody {
    # PURE. caj-eps-dbinit: MANUAL trigger (the installer / the updater start it; never the tick, never a queue), the
    # engine image, its OWN identity id-eps-dbinit (the only identity in the SQL admin group), no secret.
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Image, [Parameter(Mandatory)]$GrantList)
    $n = $Ctx.Names
    $mi = $Ctx.Identities.DbInitIdentity
    $miId = if ($mi.Id) { $mi.Id } else { "(the $($n.DbInitIdentity) identity, created by the install)" }
    $cs = "Server=tcp:$($n.SqlServer).database.windows.net,1433;Database=$($n.Database);Encrypt=True;TrustServerCertificate=False;Connection Timeout=30"
    $pr = if ($Ctx.Identities.EngineIdentity.ClientId) { ConvertTo-Json -InputObject @(Get-EpsDbInitPrincipals -Ctx $Ctx -GrantList $GrantList) -Compress -Depth 5 } else { '(the identities, created by the install)' }
    [ordered]@{
        Name = $n.DbInitJob
        Body = [ordered]@{
            location = $Ctx.Location; tags = @{ product = 'EntraPolicySuite'; job = 'DbInit' }
            identity = @{ type = 'UserAssigned'; userAssignedIdentities = @{ $miId = @{} } }
            properties = [ordered]@{
                environmentId = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.App/managedEnvironments/$($n.Environment)"
                workloadProfileName = 'Consumption'
                configuration = [ordered]@{ triggerType = 'Manual'; replicaTimeout = 604800; replicaRetryLimit = 0
                    manualTriggerConfig = @{ parallelism = 1; replicaCompletionCount = 1 }
                    registries = @(@{ server = "$($n.Registry).azurecr.io"; identity = $miId }) }
                template = @{ containers = @(@{ name = 'eps'; image = $Image; resources = @{ cpu = [double]0.5; memory = '1Gi' }
                    env = @(
                        @{ name = 'EPS_JOB'; value = 'DbInit' }
                        @{ name = 'EPS_SQL_CONNECTION'; value = $cs }
                        @{ name = 'EPS_TENANT_ID'; value = $Ctx.TenantId }
                        @{ name = 'EPS_ManagedIdentityClientId'; value = "$($mi.ClientId)" }
                        @{ name = 'EPS_DBINIT_PRINCIPALS'; value = $pr }
                        @{ name = 'EPS_DBINIT_WEB_USER'; value = $n.WebIdentity }) + @(
                        # PRIVATE-SUPPORT-READ-1 v2 (2.1.118): the support query's read identity (its client id) and the
                        # install id - the job deploys the journal, the views and exactly that identity's rights
                        if ("$($Ctx.Identities.SupportReadIdentity.ClientId)" -match '^[0-9a-fA-F-]{36}$') { @{ name = 'EPS_DBINIT_SUPPORT_QUERY'; value = "$($Ctx.Identities.SupportReadIdentity.ClientId)" } }) + @(
                        # 2.1.159: only where the image-update job is set up (Get-EpsDbInitImageReport)
                        $irV = Get-EpsDbInitImageReport -Ctx $Ctx; if ($irV) { @{ name = 'EPS_DBINIT_IMAGE_REPORT'; value = $irV } }) }) }
            }
        }
    }
}

function Get-EpsSupportJobBody {
    # PURE. caj-eps-support (OPEN-01): every 5 minutes, as id-eps-dbinit (the SQL admin group's member), the engine image,
    # EPS_JOB SupportAccess; the vault NAME for the install key (Key Vault Secrets User on uplink-key only). No secret.
    # JOB-RUN-LIMIT timer-job exception (framework 12.24, 2026-12-08): a timer job with no customer data - its run limit is
    # just under the 5 minutes (Get-EpsJobRunLimitSeconds, EPS-Scheduler.ps1), the value every update's roll converges to.
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Image)
    $n = $Ctx.Names; $mi = $Ctx.Identities.DbInitIdentity
    $cs = "Server=tcp:$($n.SqlServer).database.windows.net,1433;Database=$($n.Database);Encrypt=True;TrustServerCertificate=False;Connection Timeout=30"
    $rl = if (Get-Command Get-EpsJobRunLimitSeconds -ErrorAction SilentlyContinue) { Get-EpsJobRunLimitSeconds -Key 'caj-eps-support' } else { 270 }
    [ordered]@{
        Name = $n.SupportJob
        Body = [ordered]@{
            location = $Ctx.Location; tags = @{ product = 'EntraPolicySuite'; job = 'SupportAccess' }
            identity = @{ type = 'UserAssigned'; userAssignedIdentities = @{ "$($mi.Id)" = @{} } }
            properties = [ordered]@{
                environmentId = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.App/managedEnvironments/$($n.Environment)"
                workloadProfileName = 'Consumption'
                configuration = [ordered]@{ triggerType = 'Schedule'; replicaTimeout = $rl; replicaRetryLimit = 0
                    scheduleTriggerConfig = @{ cronExpression = '*/5 * * * *'; parallelism = 1; replicaCompletionCount = 1 }
                    registries = @(@{ server = "$($n.Registry).azurecr.io"; identity = "$($mi.Id)" }) }
                template = @{ containers = @(@{ name = 'eps'; image = $Image; resources = @{ cpu = [double]0.25; memory = '0.5Gi' }
                    env = @(
                        @{ name = 'EPS_JOB'; value = 'SupportAccess' }
                        @{ name = 'EPS_SQL_CONNECTION'; value = $cs }
                        @{ name = 'EPS_TENANT_ID'; value = $Ctx.TenantId }
                        @{ name = 'EPS_KEY_VAULT'; value = $n.KeyVault }
                        @{ name = 'EPS_ManagedIdentityClientId'; value = "$($mi.ClientId)" }) }) }
            }
        }
    }
}

# ---- framework SQLADMIN-SUPPORT-NEVER-1 (Invardia 2026-12-17, decision 2e3e8e43; 2.1.147): the Invardia Support app is never the
# SQL server's administrator and never a member or an owner of its admin group - not standing, not during an install ----------
function Test-EpsSignedInApp {
    # PURE. Is setup signed in as an application? (Only the Invardia Support app is accepted as one, owner decision e05da3df.)
    param($Person)
    "$($Person.PrincipalType)" -in 'Application', 'ServicePrincipal'
}

function Get-EpsDbStepsAppLine([string]$Job = 'caj-eps-dbinit', [string]$Identity = 'id-eps-dbinit') {
    "Setup stopped: the database steps run only in the job $Job, never as the Support app. Make a group that holds $Identity the SQL server's administrator, then run setup again."
}

function Get-EpsSupportAppPrincipals {
    <# The Invardia Support app's service principal(s) in this tenant: @(@{ Id; AppId }). Signed in as the app = itself; else the one
       named with -SupportAppId and every one that carries the InvardiaSupport tag. None = empty. THROWS when the directory does not
       answer - never "none". Reads only. #>
    param([Parameter(Mandatory)]$Ctx)
    if ((Test-EpsSignedInApp $Ctx.Person) -and "$($Ctx.Person.ObjectId)") { return @(@{ Id = "$($Ctx.Person.ObjectId)"; AppId = "$($Ctx.Person.Sid)" }) }
    $hit = [ordered]@{}; $sel = '$select=id,appId'
    $take = { param($rows) foreach ($x in @($rows | Where-Object { "$($_.id)" })) { $hit["$($x.id)".ToLowerInvariant()] = @{ Id = "$($x.id)"; AppId = "$($x.appId)" } } }
    $ids = [System.Collections.Generic.List[string]]::new()
    foreach ($a in "$($Ctx.SupportSeed.AppId)", $(if (Test-EpsSignedInApp $Ctx.Person) { "$($Ctx.Person.Sid)" })) { if ("$a" -match '^[0-9a-fA-F-]{36}$') { $ids.Add("$a") } }
    & $take (Invoke-EpsGraph -Path "servicePrincipals?`$filter=tags/any(t:t eq 'InvardiaSupport')&$sel" -All)
    foreach ($a in @(Invoke-EpsGraph -Path "applications?`$filter=tags/any(t:t eq 'InvardiaSupport')&`$select=appId" -All)) { if ("$($a.appId)") { $ids.Add("$($a.appId)") } }
    foreach ($a in @($ids | Select-Object -Unique)) { & $take (Invoke-EpsGraph -Path "servicePrincipals?`$filter=appId eq '$a'&$sel" -All) }
    @($hit.Values)
}

function Test-EpsSupportAppOwnsGroup {
    # A DIRECT owner of the group? Read from the app's side (ownedObjects): Microsoft Graph's own list of a group's owners leaves
    # service principals out (documented on GET /groups/{id}/owners, v1.0), so it would always read "no". Throws on a refused read.
    param([Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$GroupId)
    @(Invoke-EpsGraph -Path "servicePrincipals/$PrincipalId/ownedObjects?`$select=id" -All | Where-Object { "$($_.id)" -eq $GroupId }).Count -gt 0
}

function Get-EpsSupportGroupAccess {
    <# What the Support app holds on one group: @{ Found = @('member', 'owner', 'member eligible' ...); Unknown = @(reasons) }. Reads
       only, never throws. -NoPim: a group this very run made - nobody can have given it a schedule, and Graph may not know it yet. #>
    param([Parameter(Mandatory)][object[]]$Principals, [Parameter(Mandatory)][string]$GroupId, [switch]$NoPim)
    $found = [System.Collections.Generic.List[string]]::new(); $unk = [System.Collections.Generic.List[string]]::new()
    $why = { param($e) (("$($e.Exception.Message)") -split "`n")[0] }
    foreach ($p in $Principals) {
        try { if (Test-EpsGroupMember -PrincipalId $p.Id -GroupId $GroupId) { $found.Add('member') } } catch { $unk.Add("its membership could not be read ($(& $why $_))") }
        try { if (Test-EpsSupportAppOwnsGroup -PrincipalId $p.Id -GroupId $GroupId) { $found.Add('owner') } } catch { $unk.Add("its ownership could not be read ($(& $why $_))") }
        if ($NoPim) { continue }
        $pim = Get-EpsSupportAppPimSchedules -GroupIds @($GroupId) -SupportSpId $p.Id
        # a tenant without the license for PIM for Groups has no schedules at all: that is an answer, not a failed read
        if ($pim.Checked) { foreach ($h in @($pim.Hits)) { $found.Add("$h (PIM for Groups)") } } elseif ("$($pim.Reason)" -notmatch '(?i)PremiumLicenseRequired|Entra (Premium )?ID (P2|Governance)[^.]*licen[sc]e|(AAD|Azure AD) Premium[^.]*licen[sc]e') { $unk.Add("$($pim.Reason)") }
    }
    @{ Found = @($found | Select-Object -Unique); Unknown = @($unk | Select-Object -Unique) }
}

function Assert-EpsSupportNotSqlAdmin {
    <#
      SQLADMIN-SUPPORT-NEVER-1, the stop BEFORE a write: setup never goes on with a SQL server or an admin group the Invardia Support
      app has access to. READ ONLY; nothing is removed from a group - the customer does that. It looks at the admin an existing
      server has, else the group a new server would get (-SqlAdminGroupId, else the standard name). Throws 'Setup stopped: ...'.
        - the app is the server's administrator, a member (also through another group), an owner, or has a PIM for Groups
          schedule on the group: stopped, whoever is signed in;
        - signed in as the app and the server's administrator is not a group: stopped (the database steps would run as the app);
        - a read that fails: signed in as the app = stopped (not known is not proven); a person = a warning, setup goes on (a person
          may install without the right to read PIM schedules, as before).
      With -ReplaceSqlAdminGroup the old, not role-assignable group is on its way out: its replacement is checked instead, and
      Invoke-EpsSqlAdminGroupReplace never copies the app. -InStep: setup has made other things already, the line says so.
    #>
    param([Parameter(Mandatory)]$Ctx, [switch]$InStep)
    $n = $Ctx.Names; $isApp = Test-EpsSignedInApp $Ctx.Person
    $none = if ($InStep) { 'Nothing was changed on it.' } else { 'Nothing was changed.' }
    $unknown = { param($name, $reason)
        if ($isApp) { throw "Setup stopped: it could not be checked that the Invardia Support app has no access to $name - $reason. Setup does not go on as the Support app without that check. $none Give the app the right to read it, or run setup as an administrator of yours, then run setup again." }
        if (-not $Ctx.SupportGuardSaid) { $Ctx.SupportGuardSaid = @{} }
        if (-not $Ctx.SupportGuardSaid["$name|$reason"]) { $Ctx.SupportGuardSaid["$name|$reason"] = $true; Write-Host "  WARNING  it could not be checked that the Invardia Support app has no access to $name - $reason. Setup goes on." -ForegroundColor Yellow } }
    $one = { param($e) (("$($e.Exception.Message)") -split "`n")[0] }
    $sps = try { @(Get-EpsSupportAppPrincipals -Ctx $Ctx) } catch { & $unknown 'the SQL server' "the app could not be looked up ($(& $one $_))"; return }
    if (-not $sps.Count) { return }   # no Support app in this tenant
    $srv = try { Invoke-EpsArm -Path "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.Sql/servers/$($n.SqlServer)" -ApiVersion $script:EpsApi.sql -AllowNotFound } catch { & $unknown "the SQL server $($n.SqlServer)" "its administrator could not be read ($(& $one $_))"; return }
    $a = if ($srv) { $srv.properties.administrators }
    $g = $null
    if ($a -and "$($a.sid)") {
        if (@($sps | Where-Object { "$($a.sid)" -in $_.Id, $_.AppId }).Count) { throw "Setup stopped: the Invardia Support app is the administrator of the SQL server '$($n.SqlServer)'. It must never be that. $none Make a group that holds $($n.DbInitIdentity) the SQL server's administrator, then run setup again." }
        $grp = $null
        if ("$($a.principalType)" -in 'Group', '') {
            $grp = try { Invoke-EpsGraph -Path "groups/$($a.sid)?`$select=id,displayName,isAssignableToRole" } catch { if (Test-EpsGraphNotFound $_) { $null } else { & $unknown "the SQL admin group '$($a.login)'" "the group could not be read ($(& $one $_))"; return } }
        }
        if (-not $grp) { if ($isApp) { throw (Get-EpsDbStepsAppLine -Job $n.DbInitJob -Identity $n.DbInitIdentity) }; return }
        $g = @{ ObjectId = "$($grp.id)"; Name = "$($grp.displayName)" }
        if ($Ctx.ReplaceSqlAdminGroup -and $grp.isAssignableToRole -ne $true) {
            $old = $g.ObjectId; $g = $null
            $new = try { @(Invoke-EpsGraph -Path "groups?`$filter=$([uri]::EscapeDataString("displayName eq '$("$($n.SqlAdminGroup)".Replace("'", "''"))'"))&`$select=id,displayName,isAssignableToRole" -All | Where-Object { "$($_.id)" -ne $old -and $_.isAssignableToRole -eq $true })[0] } catch { & $unknown "the SQL admin group '$($n.SqlAdminGroup)'" "the group could not be read ($(& $one $_))"; return }
            if ($new) { $g = @{ ObjectId = "$($new.id)"; Name = "$($new.displayName)" } }
        }
    } elseif ($Ctx.SqlAdminGroup -and $Ctx.SqlAdminGroup.ObjectId) { $g = $Ctx.SqlAdminGroup }
    else { $g = try { Find-EpsSqlAdminGroup -Ctx $Ctx } catch { & $unknown "the SQL admin group '$($n.SqlAdminGroup)'" (& $one $_); return } }
    if (-not $g) { return }   # no group yet: setup makes it, without the app
    $acc = Get-EpsSupportGroupAccess -Principals $sps -GroupId $g.ObjectId -NoPim:([bool]($Ctx.SqlGroupMadeNow -and $Ctx.SqlGroupMadeNow -eq $g.ObjectId))
    if (@($acc.Found).Count) { throw "Setup stopped: the Invardia Support app has access to the SQL admin group '$($g.Name)' ($(@($acc.Found) -join ', ')). It must never have that. $none Remove it from the group, then run setup again." }
    if (@($acc.Unknown).Count) { & $unknown "the SQL admin group '$($g.Name)'" (@($acc.Unknown) -join '; ') }
}

function Remove-EpsSupportGroupOwner {
    <# Only for a group THIS run just made while signed in as the Support app: whoever makes a group through Graph can become its
       owner. Listed as an owner = removed and read back; not removed, or not readable = setup stops (the group is then named). A
       group setup only found is never changed here - Assert-EpsSupportNotSqlAdmin stops on it. Returns a note ('' = nothing done). #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][string]$Name)
    if (-not (Test-EpsSignedInApp $Ctx.Person)) { return '' }
    $fix = "Make sure the app is not an owner of the group, then run setup again."
    try {
        $sp = @(Get-EpsSupportAppPrincipals -Ctx $Ctx)[0]
        if (-not $sp) { throw 'the app was not found in the directory' }
        if (-not (Test-EpsSupportAppOwnsGroup -PrincipalId $sp.Id -GroupId $GroupId)) { return '' }
        Invoke-EpsWithRetry { [void](Invoke-EpsGraph -Method DELETE -Path "groups/$GroupId/owners/$($sp.Id)/`$ref") }
        $left = Test-EpsSupportAppOwnsGroup -PrincipalId $sp.Id -GroupId $GroupId
        foreach ($w in 10, 20, 30) { if (-not $left) { break }; Start-Sleep -Seconds $(if ($null -ne $script:EpsRetrySeconds) { $script:EpsRetrySeconds } else { $w }); $left = Test-EpsSupportAppOwnsGroup -PrincipalId $sp.Id -GroupId $GroupId }
    } catch { throw "Setup stopped: it could not be made sure that the Invardia Support app is not an owner of the new SQL admin group '$Name' ($((("$($_.Exception.Message)") -split "`n")[0])). $fix" }
    if ($left) { throw "Setup stopped: the Invardia Support app is still an owner of the new SQL admin group '$Name' after it was removed. $fix" }
    'the Invardia Support app, which made the group, is not its owner (removed, read back)'
}

function Find-EpsSqlAdminGroup {
    # The group by its standard name (grp-eps-sql-admins); several with that name = refused (never a guess).
    param([Parameter(Mandatory)]$Ctx)
    $name = $Ctx.Names.SqlAdminGroup
    $g = @(Invoke-EpsGraph -Path "groups?`$filter=$([uri]::EscapeDataString("displayName eq '$("$name".Replace("'", "''"))'"))&`$select=id,displayName,isAssignableToRole,description" -All)   # 2.1.96: quoted + URL-encoded
    if ($g.Count -gt 1) { throw "$($g.Count) groups are named $name - say which with -SqlAdminGroupId" }
    if ($g.Count) { return @{ ObjectId = "$($g[0].id)"; Name = "$($g[0].displayName)"; RoleAssignable = ($g[0].isAssignableToRole -eq $true); Description = "$($g[0].description)" } }
    $null
}

function Get-EpsSqlAdminGroupMark([Parameter(Mandatory)]$Ctx) { "Install: $($Ctx.Names.Suffix)." }   # a group has no tags: the mark is in its description

function Confirm-EpsOwnSqlGroup {
    <#
      OWN-RESOURCE-1 (2.1.139): a group found only by its NAME is proven this install's own before it becomes a new SQL server's
      admin and gets a member: its description is the one Entra Policy Suite writes (and names no other install) AND the setup
      record says setup made it, or the install's own database setup identity is in it already. Else the person types its name
      once (who and when goes into the setup log); an unattended run stops.
      Always allowed: naming the group on purpose (-SqlAdminGroupId) - then nothing is searched.
    #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)]$Group)
    $id = "/groups/$($Group.ObjectId)"; $mark = Get-EpsSqlAdminGroupMark -Ctx $Ctx; $desc = "$($Group.Description)"
    if ($Ctx.OwnOk -and $Ctx.OwnOk[$id]) { return }
    $others = $desc -match 'Install: [0-9a-z]+\.' -and -not $desc.Contains($mark)
    if ($desc -like 'Entra Policy Suite: the Azure SQL server admin*' -and -not $others) {
        if (@($Ctx.Made) -contains $id) { return }
        $sp = "$($Ctx.Identities.DbInitIdentity.PrincipalId)"
        if ($sp -and (Test-EpsGroupMember -PrincipalId $sp -GroupId $Group.ObjectId)) { return }
    }
    $why = if ($others) { 'it was made by another Entra Policy Suite install' } else { 'nothing on it shows that this install made it' }
    $chg = "make it the administrator of this install's new SQL server and add $($Ctx.Names.DbInitIdentity) to it"
    if ($Ctx.AskTyped) {
        $ans = & $Ctx.AskTyped "The security group '$($Group.Name)' ($($Group.ObjectId)) is already in this tenant, and $why.`nSetup will $chg. Every member of the group then administers the database." $Group.Name
        if ("$ans".Trim() -ceq $Group.Name) {
            Add-EpsConfirmed -Ctx $Ctx -Id $id -Kind 'security group' -Why $why -Changes $chg
            if (-not $Ctx.OwnOk) { $Ctx.OwnOk = @{} }; $Ctx.OwnOk[$id] = @{ Own = $true; Case = 'confirmed'; Why = 'confirmed by the person who runs setup' }
            return
        }
    }
    throw "the security group '$($Group.Name)' ($($Group.ObjectId)) $($script:EpsOwnStopText): $why. Nothing was changed on it (setup would $chg). If it is the group to use, run setup again with -SqlAdminGroupId $($Group.ObjectId); else give another group there."
}

function Get-EpsPimGroupMaxAssignment {
    # The longest ACTIVE member assignment the group's PIM-for-Groups policy allows (its rule Expiration_Admin_Assignment,
    # an ISO 8601 duration such as P180D) - read when the caller may read it, else the default P180D.
    param([Parameter(Mandatory)][string]$GroupId)
    try {
        $a = @(Invoke-EpsGraph -Path "policies/roleManagementPolicyAssignments?`$filter=scopeId eq '$GroupId' and scopeType eq 'Group' and roleDefinitionId eq 'member'&`$expand=policy(`$expand=rules)" -All)
        $d = "$(@(@($a | ForEach-Object { $_.policy.rules }) | Where-Object { "$($_.id)" -eq 'Expiration_Admin_Assignment' })[0].maximumDuration)"
        if ($d -match '^P') { return $d }
    } catch { }
    'P180D'
}

function Add-EpsDbInitToGroup {
    # the install's caller of the shared G3 order (framework §4.5 SQL-ADMIN-GROUP G2/G3): the database setup identity
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$GroupId)
    $sp = "$($Ctx.Identities.DbInitIdentity.PrincipalId)"
    if (-not $sp) { throw "the principal of $($Ctx.Names.DbInitIdentity) is not known - run the identities step" }
    Add-EpsSqlAdminMember -PrincipalId $sp -Who $Ctx.Names.DbInitIdentity -GroupId $GroupId -By 'setup'
}

function Test-EpsGroupMember {
    <#
      ROLE-GROUP-READ-1 (2.1.89, framework SUPPORT-SQL-JIT-1 "from the member's side", Invardia 2026-12-04): is -PrincipalId a
      member of -GroupId? On a ROLE-ASSIGNABLE group GET /groups/{id}/members can read 0 entries although the member IS there
      (live 2026-12-04: grp-eps-sql-admins read empty at 3 installs while checkMemberGroups showed id-eps-dbinit in it at all
      4), so membership is ALWAYS read from the member's side: POST /<collection>/{id}/checkMemberGroups (a read - it changes
      nothing), and when that call is refused, the member's own memberOf. Never /groups/{id}/members.
      Returns $true / $false; throws only when neither read answers.
    #>
    param([Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$GroupId, [ValidateSet('servicePrincipals', 'users', 'groups')][string]$Collection = 'servicePrincipals')
    $gid = "$GroupId".ToLowerInvariant()
    $r = $null; $ok = $false
    try { $r = Invoke-EpsGraph -Method POST -Path "$Collection/$PrincipalId/checkMemberGroups" -Body @{ groupIds = @($GroupId) }; $ok = $true } catch { $ok = $false }
    if ($ok) {
        $ids = @(@(if ($null -ne $r -and $null -ne $r.value) { $r.value } else { $r }) | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() })
        return ($ids -contains $gid)
    }
    @(Invoke-EpsGraph -Path "$Collection/$PrincipalId/memberOf?`$select=id" -All | Where-Object { "$($_.id)".ToLowerInvariant() -eq $gid }).Count -gt 0
}

function Find-EpsSupportAppPrincipal {
    # The Invardia Support app's service principal in this tenant (the InvardiaSupport tag - Set-EpsApiAuth's rule): exactly
    # one, else $null. Reads only.
    $sel = '$select=id,appId,displayName,tags'
    $t = @(Invoke-EpsGraph -Path "servicePrincipals?`$filter=tags/any(t:t eq 'InvardiaSupport')&$sel" -All)
    if (-not $t.Count) { foreach ($a in @(Invoke-EpsGraph -Path "applications?`$filter=tags/any(t:t eq 'InvardiaSupport')&`$select=appId" -All)) { $t += @(Invoke-EpsGraph -Path "servicePrincipals?`$filter=appId eq '$($a.appId)'&$sel" -All) } }
    if ($t.Count -eq 1) { $t[0] } else { $null }
}

function Add-EpsSqlAdminMember {
    <#
      A principal in the SQL admin group, READ BACK before anything depends on it (spec point 7: membership first, then the
      first start - a managed identity's token is cached). Framework §4.5 SQL-ADMIN-GROUP G2 / G3 (owner 2026-11-05 via SI:
      "it must be in setup"; "both setup and upd"): the product's code makes the membership - the install (-By setup) AND
      the update job (-By update) - never a hand: members/$ref first; refused -> an ACTIVE PIM-for-Groups member
      assignment, permanent first, time-limited only when the group's PIM policy refuses permanent (and then said, with the
      end date); both refused -> one error naming both, so the dependent job never starts. Idempotent. Returns how it was
      made; throws 'EPS-GROUP-ADD: ...' on a refusal or a read-back that never shows it.
    #>
    param([Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$Who, [Parameter(Mandatory)][string]$GroupId, [ValidateSet('setup', 'update')][string]$By = 'setup',
          # where the member's own memberOf is read: a managed identity is a service principal; the replace step (G3a) also
          # copies people and groups
          [ValidateSet('servicePrincipals', 'users', 'groups')][string]$Collection = 'servicePrincipals')
    $sp = $PrincipalId
    $redo = if ($By -eq 'update') { 'the update job renews it on its next run, or run the install again' } else { 'run the install again before that date to renew it' }
    # read from the IDENTITY's side (memberOf): a group's /members silently leaves service principals out for a caller
    # without directory read rights (found live at internal 2026-11-04: the member was there, the list showed only a user);
    # an ACTIVE PIM-for-Groups member shows there too. ROLE-GROUP-READ-1 (2.1.89): checkMemberGroups first, memberOf after
    $isIn = { Test-EpsGroupMember -PrincipalId $sp -GroupId $GroupId -Collection $Collection }
    if (& $isIn) { return 'already a member' }
    $how = $null; $refRefused = $null
    try { Invoke-EpsWithRetry { [void](Invoke-EpsGraph -Method POST -Path "groups/$GroupId/members/`$ref" -Body @{ '@odata.id' = (Get-EpsGraphUri -Path "directoryObjects/$sp") }) }; $how = 'added (members/$ref)' }
    catch { if ("$_" -match '(?i)already exist') { $how = 'added (members/$ref)' } else { $refRefused = (("$($_.Exception.Message)") -split "`n")[0] } }
    if (-not $how) {
        # an ACTIVE PIM-for-Groups member assignment (the caller needs PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup)
        $pim = { param($exp) Invoke-EpsGraph -Method POST -Path 'identityGovernance/privilegedAccess/group/assignmentScheduleRequests' -Body @{
            accessId = 'member'; principalId = $sp; groupId = $GroupId; action = 'adminAssign'
            justification = "Entra Policy Suite $(if ($By -eq 'update') { 'update job' } else { 'setup' }): $Who in the SQL admin group (framework 4.5)"
            scheduleInfo = @{ startDateTime = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); expiration = $exp } } }
        try { [void](& $pim @{ type = 'noExpiration' }); $how = 'added by a permanent PIM-for-Groups member assignment (members/$ref was refused)' }
        catch {
            $pimErr = (("$($_.Exception.Message)") -split "`n")[0]
            if ($pimErr -match '(?i)ExpirationRule|expiration|PolicyValidation|maximum') {
                # the group's PIM policy refuses permanent: the longest it allows - a renewal date someone must own
                $dur = Get-EpsPimGroupMaxAssignment -GroupId $GroupId
                $end = [datetime]::UtcNow.Add([System.Xml.XmlConvert]::ToTimeSpan($dur))
                try { [void](& $pim @{ type = 'afterDuration'; duration = $dur }); $how = "added by a TIME-LIMITED PIM-for-Groups member assignment until $($end.ToString('yyyy-MM-dd HH:mm'))Z (the group's PIM policy refuses permanent; members/`$ref was refused) - $redo" }
                catch { $pimErr = "$pimErr; then time-limited ($dur): $((("$($_.Exception.Message)") -split "`n")[0])" }
            }
            if (-not $how) {
                $fix = if ($By -eq 'update') { "The update job ($Who's membership) needs PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup on its own identity (framework §4.5 G5 - the install grants it): run the install again" } else { "Run the install as someone who may add members to that group (an owner of it, or Group.ReadWrite.All / GroupMember.ReadWrite.All), or who may assign PIM-for-Groups members (PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup), then run it again" }
                throw "EPS-GROUP-ADD: $Who could not be put into the group $GroupId - members/`$ref: $refRefused; PIM-for-Groups member assignment: $pimErr. The database setup job is NOT started. $fix"
            }
        }
    }
    for ($i = 0; $i -lt 9; $i++) {
        if (& $isIn) { return "$how, read back" }
        Start-Sleep -Seconds $(if ($null -ne $script:EpsGraphReadBackSeconds) { $script:EpsGraphReadBackSeconds } else { 15 })
    }
    throw "EPS-GROUP-ADD: $Who is still not a member of the group $GroupId after it was $($how -replace '^added ', 'added ') - the database setup job is NOT started; run the install again"
}

function Get-EpsPimMemberSchedule {
    # The principal's ACTIVE PIM-for-Groups member assignment in the group (framework §4.5 G3 read-back / G4): $null when
    # there is none (a direct member, or not a member); else @{ Permanent; End }.
    param([Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][string]$PrincipalId)
    $i = @(Invoke-EpsGraph -Path "identityGovernance/privilegedAccess/group/assignmentScheduleInstances?`$filter=groupId eq '$GroupId' and principalId eq '$PrincipalId'" -All | Where-Object { "$($_.accessId)" -eq 'member' })
    if (-not $i.Count) { return $null }
    $ends = @($i | ForEach-Object {
        $e = $_.endDateTime
        if ($e -is [datetime]) { $e.ToUniversalTime() }
        elseif ("$e") { [datetime]::Parse("$e", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) }
        else { [datetime]::MaxValue } })
    $end = ($ends | Measure-Object -Maximum).Maximum
    @{ Permanent = ($end -eq [datetime]::MaxValue); End = $(if ($end -eq [datetime]::MaxValue) { $null } else { $end }) }
}

function Update-EpsSqlAdminMemberRenewal {
    <#
      framework §4.5 G4: a TIME-LIMITED PIM-for-Groups member assignment that ends within -Days (30) is renewed by the
      update job - permanent first (adminUpdate, noExpiration), else extended for the group policy's maximum (adminExtend) -
      and read back. NEVER throws: a failed renewal is a WARNING with the end date, never a failed update.
      Returns @{ State = none|permanent|ok|renewed|failed; Text; End }.
    #>
    param([Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$Who, [int]$Days = 30, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $s = Get-EpsPimMemberSchedule -GroupId $GroupId -PrincipalId $PrincipalId
        if (-not $s) { return @{ State = 'none'; Text = "$Who is a direct member (no PIM-for-Groups assignment to renew)" } }
        if ($s.Permanent) { return @{ State = 'permanent'; Text = "$Who holds a permanent PIM-for-Groups member assignment" } }
        if ($s.End -gt $NowUtc.AddDays($Days)) { return @{ State = 'ok'; End = $s.End; Text = "$Who's time-limited PIM-for-Groups member assignment ends $($s.End.ToString('yyyy-MM-dd HH:mm'))Z - renewed when it is within $Days days" } }
        $req = { param($action, $exp) Invoke-EpsGraph -Method POST -Path 'identityGovernance/privilegedAccess/group/assignmentScheduleRequests' -Body @{
            accessId = 'member'; principalId = $PrincipalId; groupId = $GroupId; action = $action
            justification = "Entra Policy Suite update job: renew $Who in the SQL admin group (framework 4.5 G4)"
            scheduleInfo = @{ startDateTime = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ'); expiration = $exp } } }
        $how = $null; $errs = @()
        try { [void](& $req 'adminUpdate' @{ type = 'noExpiration' }); $how = 'made permanent' } catch { $errs += "permanent: $((("$($_.Exception.Message)") -split "`n")[0])" }
        if (-not $how) {
            $dur = Get-EpsPimGroupMaxAssignment -GroupId $GroupId
            try { [void](& $req 'adminExtend' @{ type = 'afterDuration'; duration = $dur }); $how = "extended by $dur (the group's PIM policy refuses permanent)" } catch { $errs += "extend ($dur): $((("$($_.Exception.Message)") -split "`n")[0])" }
        }
        if (-not $how) { return @{ State = 'failed'; End = $s.End; Text = "WARNING: $Who's PIM-for-Groups member assignment ends $($s.End.ToString('yyyy-MM-dd HH:mm'))Z and could NOT be renewed ($($errs -join '; ')) - the update goes on; renew it before that date (run the install again)" } }
        $n = Get-EpsPimMemberSchedule -GroupId $GroupId -PrincipalId $PrincipalId
        if ($n -and ($n.Permanent -or $n.End -gt $s.End)) { return @{ State = 'renewed'; End = $n.End; Text = "$Who's PIM-for-Groups member assignment $how, read back: $(if ($n.Permanent) { 'permanent' } else { 'ends ' + $n.End.ToString('yyyy-MM-dd HH:mm') + 'Z' })" } }
        @{ State = 'failed'; End = $s.End; Text = "WARNING: $Who's PIM-for-Groups member assignment was $how but does not read back renewed (it still ends $($s.End.ToString('yyyy-MM-dd HH:mm'))Z) - the update goes on; the next run tries again" }
    } catch { @{ State = 'failed'; Text = "WARNING: $Who's PIM-for-Groups member assignment could not be read for its renewal: $((("$($_.Exception.Message)") -split "`n")[0]) - the update goes on" } }
}

function Get-EpsTokenRoles {
    # The application roles in the caller's OWN access token for -Resource (the 'roles' claim) - how the update job sees
    # which Graph rights its identity holds without any directory read right. $null when the token is not a readable JWT.
    param([string]$Resource = 'https://graph.microsoft.com')
    try {
        $t = "$(Get-EpsToken -Resource $Resource)"; $p = @($t -split '\.')
        if ($p.Count -lt 2) { return $null }
        $b = $p[1].Replace('-', '+').Replace('_', '/'); $b += '=' * ((4 - $b.Length % 4) % 4)
        @(([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)) | ConvertFrom-Json).roles)
    } catch { $null }
}

function Invoke-EpsSqlAdminGroupConverge {
    <#
      framework §4.5 SQL-ADMIN-GROUP G2 / G4 / G5, the UPDATE JOB's side (the owner: "both setup and upd"), run as
      id-eps-updater on every update run and again right before the database setup job of an update:
        - G5: the updater's own Graph roles (its token's 'roles' claim) - a missing one is REPORTED (the install grants
          it; the update job never grants itself a right);
        - G1: the group the SQL server names as its Entra admin; not role-assignable = a FINDING, never moved;
          a server admin that is not a group, or no group = said, nothing to converge (creating the group is setup's);
        - G3: id-eps-dbinit in that group (memberOf) - else the shared order (members/$ref, else PIM for Groups,
          permanent first), read back; both refused THROWS 'EPS-GROUP-ADD: ...' (the caller does not start the job);
        - G4: a time-limited assignment ending within 30 days renewed - a failed renewal is a warning only.
      Returns @{ Ok; Lines; Finding; Renewal; MissingRoles } (Ok = the membership is there or there is nothing to converge).
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [datetime]$NowUtc = [datetime]::UtcNow)
    $lines = [System.Collections.Generic.List[string]]::new()
    $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
    $roles = Get-EpsTokenRoles
    $missing = @()
    if ($null -eq $roles) { $lines.Add("G5: the update job's Graph roles could not be read from its token - this run could not check them") }
    else {
        $missing = @($script:EpsUpdaterGraphRoles | Where-Object { $roles -notcontains $_ })
        if ($missing.Count) { $lines.Add("WARNING G5: $($n.UpdaterIdentity) lacks $($missing -join ', ') - run the install again (it grants them; the update job never grants itself a right)") }
        else { $lines.Add("G5: $($n.UpdaterIdentity) holds $($script:EpsUpdaterGraphRoles -join ', ')") }
        # G5a (2.1.38): a standing updater holding any PIM-for-Groups write / schedule right is a SECURITY finding (SEC-09)
        foreach ($nv in @($script:EpsUpdaterNeverGraphRoles | Where-Object { $roles -contains $_ })) { $lines.Add("WARNING G5a: $($n.UpdaterIdentity) holds $nv, which framework G5a does not give a standing updater - remove it (Invardia support)") }
    }
    $srv = Invoke-EpsArm -Path "$rg/providers/Microsoft.Sql/servers/$($n.SqlServer)" -ApiVersion $script:EpsApi.sql -AllowNotFound
    $a = if ($srv) { $srv.properties.administrators }
    if (-not $a -or -not "$($a.sid)") { $lines.Add("no SQL server admin to converge ($(if ($srv) { 'the server names no Entra admin' } else { "no server $($n.SqlServer)" }))"); return @{ Ok = $true; Lines = @($lines); MissingRoles = $missing } }
    if ("$($a.principalType)" -notin 'Group', '') { $lines.Add("the SQL server's Entra admin is $($a.login) ($($a.principalType)), not a group - nothing to converge (making grp-eps-sql-admins the admin is a setup step)"); return @{ Ok = $true; Lines = @($lines); MissingRoles = $missing } }
    $g = Invoke-EpsGraph -Path "groups/$($a.sid)?`$select=id,displayName,isAssignableToRole"
    $finding = $null
    if ($g.isAssignableToRole -ne $true) { $finding = "FINDING (framework §4.5 G1): $($g.displayName) is not role-assignable - replacing it with a role-assignable group is an owner decision, not done by this run"; $lines.Add($finding) }
    $mi = Invoke-EpsArm -Path "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n.DbInitIdentity)" -ApiVersion $script:EpsApi.mi -AllowNotFound
    if (-not $mi) { $lines.Add("no $($n.DbInitIdentity) yet - nothing to converge (an install run makes it)"); return @{ Ok = $true; Lines = @($lines); Finding = $finding; MissingRoles = $missing } }
    $sp = "$($mi.properties.principalId)"
    # G5a (2.1.38): READ ONLY - the membership read from the identity's side (memberOf); missing = DRIFT, reported (the
    # caller does not start the database setup job), never added or renewed by the updater (Invardia re-converges it)
    # ROLE-GROUP-READ-1 (2.1.89): from the member's side (checkMemberGroups, memberOf when refused) - never the group's /members
    $in = Test-EpsGroupMember -PrincipalId $sp -GroupId "$($g.id)"
    # SUPPORT-SQL-JIT-1 point 1 (report only): the Invardia Support app must hold NO standing membership of the SQL admin group -
    # its admin is the database's just-in-time, marked db_owner (SECAUDIT-1a 4c). Read from the Support app's side too.
    $support = $null
    try {
        $sa = Find-EpsSupportAppPrincipal
        if ($sa) {
            $support = [bool](Test-EpsGroupMember -PrincipalId "$($sa.id)" -GroupId "$($g.id)")
            $lines.Add($(if ($support) { "WARNING SUPPORT-SQL-JIT-1: the Invardia Support app ($($sa.appId)) is a member of $($g.displayName) - standing SQL admin outside a support session; Invardia support removes it (its admin is the database's just-in-time grant)" } else { "SUPPORT-SQL-JIT-1: the Invardia Support app is not a member of $($g.displayName) (read from its own side)" }))
        }
    } catch { $lines.Add("SUPPORT-SQL-JIT-1: the Support app's membership could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run reads it again") }
    # its PIM-for-Groups schedules (member / owner, active / eligible) need a PIM schedule read this update job does NOT hold
    # (framework G5a) - the ENGINE reads them once a day (Get-EpsSupportSqlAdminCheck, the backup job) and reports a hit on
    # the heartbeat; no right is added here
    $lines.Add('SUPPORT-SQL-JIT-1: the Support app''s PIM-for-Groups schedules on the group are read by the engine''s daily check (this update job holds no PIM schedule read, framework G5a)')
    if (-not $in) {
        $lines.Add("WARNING G5a: $($n.DbInitIdentity) is NOT a member of $($g.displayName) - membership drift; the updater no longer adds it (framework G5a): Invardia support or one install run puts it back as a direct permanent member")
        return @{ Ok = $false; Lines = @($lines); Finding = $finding; Drift = $true; MissingRoles = $missing; SupportAppInGroup = $support }
    }
    $lines.Add("G5a: $($n.DbInitIdentity) is a member of $($g.displayName) (read only)")
    @{ Ok = $true; Lines = @($lines); Finding = $finding; Drift = $false; MissingRoles = $missing; SupportAppInGroup = $support }
}

# ---- framework §4.5 SQL-ADMIN-GROUP G3a: moving the SQL server's admin to a (new) group ---------------------------------
# EPS internal 2026-11-05: the admin was moved to a new role-assignable group with id-eps-dbinit in it (read back), and the
# setup job still failed 16 sign-ins in 5 minutes - its managed identity's cached token kept the OLD group claims. So: the
# members first; the admin moves only once they have been in the new group for 24 h (the time is kept in the group's
# own description, where every later run reads it); right after the move the setup job runs; if it cannot sign in, the
# admin moves BACK and is read back. Never a store without a working admin path.
$script:EpsSqlAdminMoveWaitHours = 24
$script:EpsMembersAddedTag = 'Members added'

function Get-EpsGroupMembersAddedUtc {
    # the time the replace step last added a member, from the group's description ('... Members added 2026-11-05T21:00:00Z.')
    param([string]$Description)
    if ("$Description" -match "$([regex]::Escape($script:EpsMembersAddedTag)) (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)") {
        return [datetime]::ParseExact($Matches[1], "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
    }
    $null
}

function Get-EpsSqlServerAdminSid {
    # the SQL server's Entra admin as its own sub-resource (where a move is written and read back)
    param([Parameter(Mandatory)][string]$ServerPath)
    $x = Invoke-EpsArm -Path "$ServerPath/administrators/ActiveDirectory" -ApiVersion $script:EpsApi.sql -AllowNotFound
    "$($x.properties.sid)"
}

function Move-EpsSqlServerAdmin {
    <#
      framework §4.5 G3a, the move itself - called only when the members have been in -To for 24 h. The admin PUT to -To,
      read back; then the database setup job starts AT ONCE: it signs in through the new group, or the admin is moved BACK
      to -Back and read back, and this THROWS 'EPS-SQLADMIN-MOVE: ...' naming both outcomes. Returns @{ State = 'moved'; Text }.
    #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)]$To, [Parameter(Mandatory)]$Back)
    $n = $Ctx.Names
    $srv = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.Sql/servers/$($n.SqlServer)"
    $put = { param($login, $sid, $tenant) [void](Invoke-EpsArm -Method PUT -Path "$srv/administrators/ActiveDirectory" -ApiVersion $script:EpsApi.sql -PollSeconds ($Ctx.PollSeconds ?? 10) -Body @{ properties = @{ administratorType = 'ActiveDirectory'; login = $login; sid = $sid; tenantId = $tenant } }) }
    $tenant = if ("$($Back.tenantId)") { "$($Back.tenantId)" } else { "$($Ctx.TenantId)" }
    & $put $To.Name $To.Id $tenant
    $now = Get-EpsSqlServerAdminSid -ServerPath $srv
    if ($now -ne $To.Id) { throw "EPS-SQLADMIN-MOVE: the SQL server's admin did not read back as $($To.Name) (it reads $now) - nothing else was done; the admin is still $($Back.login)" }
    try {
        $j = Invoke-EpsDbInitJob -Ctx $Ctx
        @{ State = 'moved'; Text = "the SQL server's admin is now $($To.Name) (role-assignable), read back; $($n.DbInitJob) ($($j.Execution)) signed in through it at once (framework §4.5 G3a)" }
    } catch {
        $why = (("$($_.Exception.Message)") -split "`n")[0]
        $backOk = $false; $backErr = ''
        try { & $put "$($Back.login)" "$($Back.sid)" $tenant; $backOk = ((Get-EpsSqlServerAdminSid -ServerPath $srv) -eq "$($Back.sid)") } catch { $backErr = (("$($_.Exception.Message)") -split "`n")[0] }
        throw "EPS-SQLADMIN-MOVE: the database setup job could NOT sign in through $($To.Name) right after the move ($why) - the admin was moved BACK to $($Back.login): $(if ($backOk) { 'read back, the store has its old admin path again' } else { "NOT read back$(if ($backErr) { " ($backErr)" }) - set the server's Entra admin to $($Back.login) yourself now" }). The members stay in $($To.Name); run the install with -ReplaceSqlAdminGroup again later"
    }
}

function Invoke-EpsSqlAdminGroupReplace {
    <#
      framework §4.5 G1 / G3a: the operator's STEP (install -ReplaceSqlAdminGroup) that replaces a NON-role-assignable SQL
      admin group - a run never starts it by itself (G1: a plain group is a finding, never moved by a run). Two runs:
        1. the old group renamed '<name>-old' (kept, never deleted); a new ROLE-ASSIGNABLE group with the standard name made
           (or the one an earlier run made); every member of the old group (and id-eps-dbinit) copied into it in the G3
           order, the FIRST add retried (Graph can refuse an add right after the group is made); the time the members were
           added written into the new group's description; the admin is NOT moved yet ('waiting', with the time);
        2. once that time is 24 h old: Move-EpsSqlServerAdmin (move, the setup job at once, moved back on a failed sign-in).
      -NowUtc is the test seam. Returns @{ State = none|done|refused|waiting|moved; Text }. A refusal THROWS.
    #>
    param([Parameter(Mandatory)]$Ctx, [datetime]$NowUtc = [datetime]::UtcNow)
    $n = $Ctx.Names
    Assert-EpsSupportNotSqlAdmin -Ctx $Ctx -InStep   # SQLADMIN-SUPPORT-NEVER-1 (2.1.147)
    $srv = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.Sql/servers/$($n.SqlServer)"
    $s = Invoke-EpsArm -Path $srv -ApiVersion $script:EpsApi.sql -AllowNotFound
    $a = if ($s) { $s.properties.administrators }
    if (-not $a -or -not "$($a.sid)") { return @{ State = 'none'; Text = 'no SQL server admin to replace (a new server gets a role-assignable group when it is made)' } }
    if ("$($a.principalType)" -notin 'Group', '') { return @{ State = 'refused'; Text = "the SQL server's admin is $($a.login) ($($a.principalType)), not a group - this step replaces a group only (moving a person / application admin is your own step)" } }
    $old = Invoke-EpsGraph -Path "groups/$($a.sid)?`$select=id,displayName,isAssignableToRole,description"
    if ($old.isAssignableToRole -eq $true) { return @{ State = 'done'; Text = "$($old.displayName) is role-assignable - nothing to replace" } }
    $name = $n.SqlAdminGroup
    # the replacement an earlier run made: role-assignable, the standard name, not the old group
    $new = @(Invoke-EpsGraph -Path "groups?`$filter=$([uri]::EscapeDataString("displayName eq '$("$name".Replace("'", "''"))'"))&`$select=id,displayName,isAssignableToRole,description" -All | Where-Object { "$($_.id)" -ne "$($old.id)" -and $_.isAssignableToRole -eq $true })[0]
    # OWN-RESOURCE-1 (2.1.139): found by its name only - it is the one an earlier run made when it says so; else nothing is moved into it
    if ($new -and ("$($new.description)" -notlike 'Entra Policy Suite: the Azure SQL server admin*' -or ("$($new.description)" -match 'Install: [0-9a-z]+\.' -and -not "$($new.description)".Contains((Get-EpsSqlAdminGroupMark -Ctx $Ctx))))) { throw "the security group '$name' ($($new.id)) $($script:EpsOwnStopText): its description does not say that this install made it. Nothing was changed. Rename it, then run setup again." }
    # SQLADMIN-SUPPORT-NEVER-1 (2.1.147): who would be copied is read BEFORE the first write. The Invardia Support app is left out;
    # a group in the old group that holds it would bring it along, so that stops; and the app not looked up = stopped for everybody
    $mem = @(Invoke-EpsGraph -Path "groups/$($old.id)/members?`$select=id,displayName" -All | ForEach-Object {
        $t = "$($_.'@odata.type')"; @{ Id = "$($_.id)"; Who = $(if ("$($_.displayName)") { "$($_.displayName)" } else { "$($_.id)" }); Collection = $(if ($t -like '*user') { 'users' } elseif ($t -like '*group') { 'groups' } else { 'servicePrincipals' }) } })
    $leftOut = $false
    try {
        $sps = @(Get-EpsSupportAppPrincipals -Ctx $Ctx)
        foreach ($p in $sps) { if (Test-EpsGroupMember -PrincipalId $p.Id -GroupId "$($old.id)") { $leftOut = $true } }
        $via = @(foreach ($m in @($mem | Where-Object { $_.Collection -eq 'groups' })) { foreach ($p in $sps) { if (Test-EpsGroupMember -PrincipalId $p.Id -GroupId $m.Id) { $m.Who } } })
    } catch { throw "Setup stopped: it could not be checked whether the Invardia Support app is in the SQL admin group '$($old.displayName)' ($((("$($_.Exception.Message)") -split "`n")[0])), so its members are not copied. Nothing was changed on it. Run setup again as someone who may read the group." }
    if ($via.Count) { throw "Setup stopped: the Invardia Support app has access to the SQL admin group '$($old.displayName)' through the group '$($via[0])'. It must never have that. Nothing was changed on it. Remove it from the group, then run setup again." }
    $mem = @($mem | Where-Object { $_.Id -notin @($sps | ForEach-Object { $_.Id }) })
    $oldName = "$($old.displayName)"
    if ($oldName -eq $name) {
        $oldName = "$name-old"
        [void](Invoke-EpsGraph -Method PATCH -Path "groups/$($old.id)" -Body @{ displayName = $oldName; description = "Entra Policy Suite: the previous SQL server admin group (not role-assignable), replaced by a role-assignable $name - kept, never deleted" })
    }
    if (-not $new) {
        $new = Invoke-EpsGraph -Method POST -Path 'groups' -Body @{ displayName = $name; mailEnabled = $false; mailNickname = "$name-ra"; securityEnabled = $true; isAssignableToRole = $true
            description = "Entra Policy Suite: the Azure SQL server admin (role-assignable). Members: the database setup job identity only. $(Get-EpsSqlAdminGroupMark -Ctx $Ctx)" } -Lookup { Get-EpsGroupByName -DisplayName $name -MailNickname "$name-ra" }   # 2.1.96 A-M2
        [void](Invoke-EpsWithRetry { Invoke-EpsGraph -Path "groups/$($new.id)?`$select=id" })
        $Ctx.SqlGroupMadeNow = "$($new.id)"
        [void](Remove-EpsSupportGroupOwner -Ctx $Ctx -GroupId "$($new.id)" -Name $name)
    }
    # the members: everyone in the old group but the Invardia Support app, and id-eps-dbinit whatever the old group holds
    $said = if ($leftOut) { "; the Invardia Support app was NOT copied - it must never be in the SQL admin group. Remove it from the old group '$oldName' too" } else { '' }
    $dbi = "$($Ctx.Identities.DbInitIdentity.PrincipalId)"
    if ($dbi -and -not @($mem | Where-Object { $_.Id -eq $dbi }).Count) { $mem += @{ Id = $dbi; Who = $n.DbInitIdentity; Collection = 'servicePrincipals' } }
    $added = 0; $first = $true
    foreach ($m in $mem) {
        $try = 0
        while ($true) {
            try { $how = Add-EpsSqlAdminMember -PrincipalId $m.Id -Who $m.Who -GroupId "$($new.id)" -By 'setup' -Collection $m.Collection; break }
            catch {
                $e = "$($_.Exception.Message)"
                # the first add right after the group is made can be refused while Graph has not seen the group everywhere
                if ($first -and $try -lt 4 -and $e -match '(?i)not ?found|does not exist|Request_ResourceNotFound|404') { $try++; Start-Sleep -Seconds $(if ($null -ne $script:EpsGraphReadBackSeconds) { $script:EpsGraphReadBackSeconds } else { 15 }); continue }
                throw "EPS-SQLADMIN-REPLACE: $($m.Who) could not be put into the new group $name ($(($e -split "`n")[0])) - the server's admin was NOT moved; it is still $($a.login)"
            }
        }
        $first = $false
        if ($how -notmatch '^already a member') { $added++ }
    }
    $since = Get-EpsGroupMembersAddedUtc -Description "$($new.description)"
    if ($added -or -not $since) {
        $since = $NowUtc
        [void](Invoke-EpsGraph -Method PATCH -Path "groups/$($new.id)" -Body @{ description = "Entra Policy Suite: the Azure SQL server admin (role-assignable). $($script:EpsMembersAddedTag) $($since.ToString('yyyy-MM-ddTHH:mm:ssZ'))." })
    }
    $ready = $since.AddHours($script:EpsSqlAdminMoveWaitHours)
    if ($NowUtc -lt $ready) {
        return @{ State = 'waiting'; Text = "the members are in the new role-assignable group $name ($(@($mem).Count), $added added now; the old group is '$oldName', kept); the server's admin moves after $($ready.ToString('yyyy-MM-dd HH:mm'))Z - a managed identity's token keeps its old groups up to $($script:EpsSqlAdminMoveWaitHours) h (framework §4.5 G3a): run the install with -ReplaceSqlAdminGroup again after that time$said" }
    }
    $mv = Move-EpsSqlServerAdmin -Ctx $Ctx -To @{ Id = "$($new.id)"; Name = $name } -Back $a
    $Ctx.SqlAdminGroup = @{ ObjectId = "$($new.id)"; Name = $name; RoleAssignable = $true }
    $mv.Text = "$($mv.Text); the old group '$oldName' is kept$said"
    $mv
}

function Get-EpsSqlAdminReplacePlan {
    # -WhatIf for the replace step: READS only, says what the run would do (framework §4.5 G1 / G3a)
    param([Parameter(Mandatory)]$Ctx, [datetime]$NowUtc = [datetime]::UtcNow)
    $n = $Ctx.Names
    $srv = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.Sql/servers/$($n.SqlServer)"
    $s = Invoke-EpsArm -Path $srv -ApiVersion $script:EpsApi.sql -AllowNotFound
    $a = if ($s) { $s.properties.administrators }
    if (-not $a -or -not "$($a.sid)") { return 'replace the SQL admin group: no server admin yet - nothing to replace' }
    if ("$($a.principalType)" -notin 'Group', '') { return "replace the SQL admin group: the admin is $($a.login) ($($a.principalType)), not a group - not this step" }
    $old = Invoke-EpsGraph -Path "groups/$($a.sid)?`$select=id,displayName,isAssignableToRole"
    if ($old.isAssignableToRole -eq $true) { return "replace the SQL admin group: $($old.displayName) is role-assignable - nothing to replace" }
    $new = @(Invoke-EpsGraph -Path "groups?`$filter=$([uri]::EscapeDataString("displayName eq '$("$($n.SqlAdminGroup)".Replace("'", "''"))'"))&`$select=id,isAssignableToRole,description" -All | Where-Object { "$($_.id)" -ne "$($old.id)" -and $_.isAssignableToRole -eq $true })[0]
    $since = if ($new) { Get-EpsGroupMembersAddedUtc -Description "$($new.description)" }
    if ($since -and $NowUtc -ge $since.AddHours($script:EpsSqlAdminMoveWaitHours)) { return "replace the SQL admin group: MOVE the server's admin from $($old.displayName) to $($n.SqlAdminGroup) (members in it since $($since.ToString('yyyy-MM-dd HH:mm'))Z), start $($n.DbInitJob) at once, move back if it cannot sign in (framework §4.5 G3a)" }
    "replace the SQL admin group: rename $($old.displayName) to '$($old.displayName)-old' (kept), $(if ($new) { "use the role-assignable $($n.SqlAdminGroup) an earlier run made" } else { "make a role-assignable $($n.SqlAdminGroup)" }), copy the members (never the Invardia Support app); the admin moves on a run 24 h after the members are in (framework §4.5 G3a)"
}

function Initialize-EpsSqlAdminGroup {
    <#
      SEC-03 / SEC-08 row 5: the SQL server's Entra admin is a GROUP and the job's identity is in it. Which group:
        - an EXISTING server keeps its admin (a re-run never takes the customer's admin away): a group admin gets the
          job's identity added; a person / application admin cannot hold a member, so the database steps run as the
          signed-in person, said plainly (to stop that: make grp-eps-sql-admins the admin);
        - a new server: the customer's group (-SqlAdminGroupId), else grp-eps-sql-admins (found, else created).
      A group it cannot find or make returns @{ Use = $false; Why } (the install goes on the old way); the job's identity
      refused by BOTH members/$ref and PIM-for-Groups (framework §4.5 point 5) THROWS 'EPS-GROUP-ADD: ...' - the step
      fails, both errors named, and nothing that needs the membership (the database setup job) starts.
      Sets $Ctx.SqlAdminGroup (the 'sql' step names it as a new server's admin) and $Ctx.DbJob.
    #>
    param([Parameter(Mandatory)]$Ctx, [switch]$NoCreate)
    $n = $Ctx.Names
    Assert-EpsSupportNotSqlAdmin -Ctx $Ctx -InStep   # SQLADMIN-SUPPORT-NEVER-1 (2.1.147): before any write here; its stop is never 'the database steps run as you'
    $srv = Invoke-EpsArm -Path "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.Sql/servers/$($n.SqlServer)" -ApiVersion $script:EpsApi.sql -AllowNotFound
    $a = if ($srv) { $srv.properties.administrators }
    $res = $null
    try {
        if ($a -and "$($a.sid)") {
            if ("$($a.principalType)" -notin 'Group', '') { $res = @{ Use = $false; Why = "the SQL server's Entra admin is $($a.login) ($($a.principalType)), not a group - the database steps run as you; make $($n.SqlAdminGroup) the admin to stop that" } }
            else {
                $g = try { Invoke-EpsGraph -Path "groups/$($a.sid)?`$select=id,displayName,isAssignableToRole" } catch { $null }
                if (-not $g) { $res = @{ Use = $false; Why = "the SQL server's Entra admin $($a.login) is not a group - the database steps run as you" } }
                else {
                    $how = Add-EpsDbInitToGroup -Ctx $Ctx -GroupId "$($g.id)"
                    $Ctx.SqlAdminGroup = @{ ObjectId = "$($g.id)"; Name = "$($g.displayName)" }
                    # framework §4.5 point 1 (owner 2026-11-05 "i propose that it is role assign grp" / "i agree. safer"): an
                    # existing group that is NOT role-assignable is REPORTED, never moved here - moving it is an owner decision
                    $fnd = if ($g.isAssignableToRole -ne $true) { "; FINDING (framework §4.5 point 1): $($g.displayName) is not role-assignable - any Groups / User Administrator or its owner could change who administers the database; replacing it with a role-assignable group is an owner decision, not done by this run" } else { '' }
                    $res = @{ Use = $true; Why = "$($n.DbInitIdentity) in the server's admin group $($g.displayName) ($how)$fnd" }
                }
            }
        } else {
            $grp = if ($Ctx.SqlAdminGroup -and $Ctx.SqlAdminGroup.ObjectId) { $Ctx.SqlAdminGroup } else { $fg = Find-EpsSqlAdminGroup -Ctx $Ctx; if ($fg) { Confirm-EpsOwnSqlGroup -Ctx $Ctx -Group $fg }; $fg }
            if (-not $grp -and -not $NoCreate) {
                # framework §4.5 point 1 (owner 2026-11-05 "i propose that it is role assign grp" / "i agree. safer"): a
                # product's SQL admin group IS role-assignable - only a Privileged Role / Global Administrator (or
                # RoleManagement.ReadWrite.Directory) can change its members, so a Groups / User Administrator cannot take
                # over the database. Said explicitly, never left to a default. Adding a member then needs that right; the
                # §4.5 point 5 order names it when refused.
                $c = Invoke-EpsGraph -Method POST -Path 'groups' -Body @{ displayName = $n.SqlAdminGroup; mailEnabled = $false; mailNickname = $n.SqlAdminGroup; securityEnabled = $true; isAssignableToRole = $true
                    description = "Entra Policy Suite: the Azure SQL server admin. Members: the database setup job identity only. $(Get-EpsSqlAdminGroupMark -Ctx $Ctx)" } -Lookup { Get-EpsGroupByName -DisplayName $n.SqlAdminGroup -MailNickname $n.SqlAdminGroup }   # 2.1.96 A-M2
                $grp = @{ ObjectId = "$($c.id)"; Name = "$($c.displayName)"; RoleAssignable = $true }
                Add-EpsMade -Ctx $Ctx -Id "/groups/$($c.id)"
                [void](Invoke-EpsWithRetry { Invoke-EpsGraph -Path "groups/$($grp.ObjectId)?`$select=id" })
                $Ctx.SqlGroupMadeNow = "$($c.id)"
                $ownNote = Remove-EpsSupportGroupOwner -Ctx $Ctx -GroupId "$($c.id)" -Name $grp.Name   # SQLADMIN-SUPPORT-NEVER-1
            }
            if (-not $grp) { $res = @{ Use = $false; Why = "no $($n.SqlAdminGroup) group" } }
            else {
                $how = Add-EpsDbInitToGroup -Ctx $Ctx -GroupId $grp.ObjectId
                $Ctx.SqlAdminGroup = $grp
                $fnd = if ($grp.ContainsKey('RoleAssignable') -and $grp.RoleAssignable -ne $true) { "; FINDING (framework §4.5 point 1): $($grp.Name) is not role-assignable - replacing it with a role-assignable group is an owner decision, not done by this run" } else { '' }
                $res = @{ Use = $true; Why = "$($n.DbInitIdentity) in $($grp.Name) ($how) - the new server's admin$(if ($ownNote) { "; $ownNote" })$fnd" }
            }
        }
    } catch {
        # framework §4.5 point 5: the job's identity could not be put into the group by setup - stop here; the database
        # steps never fall back to running as the signed-in person for this (SEC-08)
        if ("$($_.Exception.Message)" -like 'EPS-GROUP-ADD:*' -or "$($_.Exception.Message)" -like 'Setup stopped:*' -or "$($_.Exception.Message)".Contains($script:EpsOwnStopText)) { throw }   # OWN-RESOURCE-1: a stop, never 'the database steps run as you'
        $res = @{ Use = $false; Why = "the SQL admin group could not be set up ($($_.Exception.Message)) - the database steps run as you; the next run tries again" }
    }
    $Ctx.DbJob = $res
    $res
}

function Wait-EpsAcaJobExecution {
    # ARM: the execution's own status until it ends (Succeeded / Failed / Stopped / Degraded). Returns @{ Status; Seconds }.
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][string]$Execution, [int]$TimeoutSeconds = 1200, [int]$PollSeconds = 15)
    $p = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($Ctx.Names.ResourceGroup)/providers/Microsoft.App/jobs/$Job/executions/$Execution"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        $e = Invoke-EpsArm -Path $p -ApiVersion $script:EpsApi.acajob -AllowNotFound
        $st = "$($e.properties.status)"
        if ($st -in 'Succeeded', 'Failed', 'Stopped', 'Degraded') { return @{ Status = $st; Seconds = [int]$sw.Elapsed.TotalSeconds } }
        Start-Sleep -Seconds $PollSeconds
    }
    @{ Status = 'TimedOut'; Seconds = [int]$sw.Elapsed.TotalSeconds }
}

$script:EpsDbInitStaleRunHours = 24   # review U: PIM's Get-PimSchemaQuiesceStaleRunHours - an unfinished setup older than this is presumed hung

function Get-EpsDbArmAll {
    # Every item of an ARM list, following nextLink (2.1.123; a local copy of EPS-UpdateApply's Get-EpsArmAll - the installer does
    # not load that file). Throws when a page fails or the list does not end; -AllowNotFound: a missing list = none.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ApiVersion, [switch]$AllowNotFound)
    $out = [System.Collections.Generic.List[object]]::new(); $p = $Path; $pages = 0
    while ($p) {
        if (++$pages -gt 50) { throw "the list $Path did not end after 50 pages" }
        $b = Invoke-EpsArm -Path $p -ApiVersion $ApiVersion -AllowNotFound:$AllowNotFound
        foreach ($x in @($b.value)) { if ($x) { $out.Add($x) } }
        $nl = "$($b.nextLink)".Trim()   # 2.1.123 review: only ARM itself - a nextLink to any other host THROWS (never followed, never read as the end)
        $p = if (-not $nl) { $null } elseif ($nl -match '^https://management\.azure\.com/') { [regex]::Replace($nl, '([?&])api-version=[^&]*&?', '$1').TrimEnd('?', '&') } else { throw "the list $($Path) gave a next page on another host - refused" }
    }
    @($out)
}

function Invoke-EpsDbInitJob {
    <#
      The job made (PUT - the same body every run), started ONCE with this run's inputs (the first SuperAdmin, users to
      remove), waited for; the verdict = the execution's own status (the entry exits 0 only when every principal was
      read back). A failure names the execution and where its lines are.
    #>
    param([Parameter(Mandatory)]$Ctx, $SuperAdmin, [string[]]$Drop = @(), [switch]$DropSignin, [switch]$UseExisting, [System.Collections.IDictionary]$Settings, [string]$By, [string]$Worker, $SupportSeed,
          # DBINIT-GRANTS-ONLY (framework §8.18): 'grants' = only roles, grants and users - may run beside a pipeline run
          [ValidateSet('', 'all', 'grants')][string]$Steps = '',
          # review U: where the busy check says a presumed-hung database setup out loud (NO-SILENT-ACTION-1); none = the console
          [scriptblock]$Log)
    $n = $Ctx.Names; $rg = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)"
    # scoped read F S4 / review Q: NEVER a second database setup beside one that has not finished - any execution not in an
    # ended state (Running, Processing / starting, Unknown, no status) is busy, and an executions read that FAILED is busy too
    # (never a second one on doubt); nothing started, said - the next run finds it ended and goes on
    $exP = "$rg/providers/Microsoft.App/jobs/$($n.DbInitJob)/executions"
    $exR = try { @{ Ok = $true; Value = @(@(Get-EpsDbArmAll -Path $exP -ApiVersion $script:EpsApi.acajob -AllowNotFound) | Where-Object { $_ }) } } catch { @{ Ok = $false; Why = ((("$($_.Exception.Message)") -split "`n")[0]) } }
    if (-not $exR.Ok) { throw "the database setup job's executions could not be read ($($exR.Why)) - no database setup is started on that doubt; the next run tries again" }
    # review U (as PIM's schema quiesce, Get-PimSchemaQuiesceStaleRunHours): an unfinished execution that started more than
    # $script:EpsDbInitStaleRunHours h ago is PRESUMED HUNG - it no longer blocks (said plainly in the run log) and is never
    # stopped for it; an Unknown one with no start time does not block either (as PIM). Every other unfinished one is busy.
    $now = [datetime]::UtcNow
    $open = @($exR.Value | Where-Object { "$($_.properties.status)" -notin 'Succeeded', 'Failed', 'Stopped', 'Degraded' })
    $busy = [System.Collections.Generic.List[object]]::new()
    foreach ($x in $open) {
        $sd = [datetime]::MinValue
        $hasSt = [datetime]::TryParse("$($x.properties.startTime)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$sd)
        if ($hasSt -and ($now - $sd).TotalHours -ge $script:EpsDbInitStaleRunHours) {
            $msg = "the database setup execution $($x.name) ($("$($x.properties.status)")) started $($sd.ToString('u')) - more than $($script:EpsDbInitStaleRunHours) h ago: presumed hung, it no longer blocks the database setup (it is not stopped)"
            if ($Log) { & $Log 'Warning' $msg } else { Write-Host "  WARNING: $msg" -ForegroundColor Yellow }
            continue
        }
        if ("$($x.properties.status)" -eq 'Unknown' -and -not $hasSt) { continue }
        $busy.Add($x)
    }
    if ($busy.Count) { throw "the database setup job $($n.DbInitJob) has not finished ($($busy[0].name): $(if ("$($busy[0].properties.status)") { "$($busy[0].properties.status)" } else { 'no status' })) - a second one is never started beside it; the next run tries again" }
    # -UseExisting: start the job the install made, as it is (a setup script: the person may start it, nothing else)
    if ($UseExisting) { $j = @{ Name = $n.DbInitJob } } else {
    $gl = Get-EpsGrantList -SolutionRoot $Ctx.SolutionRoot
    $j = Get-EpsDbInitJobBody -Ctx $Ctx -Image "$($n.Registry).azurecr.io/$($n.Image):$($Ctx.Version)" -GrantList $gl
    # 2.1.124 (found live on internal 2026-12-13): the re-put keeps the job's invardia-* tags (the shared image-update job groups
    # by them) - invardia-code-version moves to this version. A read that fails puts the body as made (the converge re-tags it).
    if (Get-Command Merge-EpsKeptIuTags -ErrorAction SilentlyContinue) {
        $dbHad = try { Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$($j.Name)" -ApiVersion $script:EpsApi.acajob -AllowNotFound } catch { $null }
        # 2.1.125: the update's re-put moves caj-eps-dbinit to the new image - its invardia-image / invardia-code-version are set
        # in the SAME PUT (also where it had none yet), read back together with the image below
        $j.Body = Merge-EpsKeptIuTags -Body $j.Body -Existing $dbHad -IuTags:(-not $script:EpsImageUpdateOff)
    }
    [void](Invoke-EpsArm -Method PUT -Path "$rg/providers/Microsoft.App/jobs/$($j.Name)" -ApiVersion $script:EpsApi.acajob -Body $j.Body)
    # 2.1.125: the image and its code tag read back TOGETHER (one read); a tag that did not take is said (the image-update converge
    # after the roll puts it right) - the setup itself goes on
    if (-not $script:EpsImageUpdateOff -and $j.Body.tags -and $j.Body.tags.Contains('invardia-code-version')) {
        $dbBack = try { Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$($j.Name)" -ApiVersion $script:EpsApi.acajob -AllowNotFound } catch { $null }
        $bImg = "$(@(@($dbBack.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0].image)"
        $bCode = if ($dbBack -and $dbBack.tags) { "$(if ($dbBack.tags -is [System.Collections.IDictionary]) { $dbBack.tags['invardia-code-version'] } else { $dbBack.tags.'invardia-code-version' })" } else { '' }
        $wImg = "$(@(@($j.Body.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0].image)"
        if ($bImg -ne $wImg -or $bCode -ne "$($j.Body.tags['invardia-code-version'])") {
            $dbMsg = "$($j.Name): the image and its code tag do not read back together ($(("$bImg" -replace '^.*/', '')) / '$bCode') - the image-update converge after the update puts the tags right"
            if ($Log) { & $Log 'Warning' $dbMsg } else { Write-Host "  WARNING: $dbMsg" -ForegroundColor Yellow }
        }
    } }
    $env = @{}
    if ($SuperAdmin) { $env.EPS_DBINIT_SUPERADMIN = "$($SuperAdmin.Upn)|$($SuperAdmin.ObjectId)" }
    if (@($Drop).Count) { $env.EPS_DBINIT_DROP = (@($Drop) -join ',') }
    if ($DropSignin) { $env.EPS_DBINIT_DROP_SIGNIN = '1' }
    if ($Worker) { $env.EPS_DBINIT_WORKER = $Worker }
    if ($Steps) { $env.EPS_DBINIT_STEPS = $Steps }
    if ($SupportSeed -and $SupportSeed.AppId) { $env.EPS_DBINIT_SUPPORT = "$($SupportSeed.AppId)|$($SupportSeed.Level)" }
    if ($Settings -and $Settings.Count) { $env.EPS_DBINIT_SETTINGS = ($Settings | ConvertTo-Json -Compress -Depth 5); if ($By) { $env.EPS_DBINIT_BY = $By } }
    $s = Start-EpsAcaJob -SubscriptionId $Ctx.SubscriptionId -ResourceGroup $n.ResourceGroup -Name $j.Name -Env $env -Waits @(0, 15, 30, 60)
    if (-not $s.Ok) { throw "the database setup job $($j.Name) could not be started: $($s.Reason)" }
    $w = Wait-EpsAcaJobExecution -Ctx $Ctx -Job $j.Name -Execution $s.Execution -PollSeconds ($Ctx.PollSeconds ?? 15)
    # review Q (JOB-RUN-LIMIT §12.24: no run-time cap chosen by a product): a wait that timed out is NOT a reason to stop the
    # database setup - the migrate step fails with the reason (below) and the execution runs on; the busy check above starts no
    # second one beside it, and the next update finds it ended and goes on
    if ($w.Status -eq 'TimedOut') { throw "the database setup job ($($s.Execution)) has not ended after $($w.Seconds) s - it is NOT stopped (it runs on); no second one is started beside it, and the next update goes on once it has ended - its lines are in $($n.Logs) (ContainerAppConsoleLogs_CL, ContainerJobName_s = '$($j.Name)')" }
    if ($w.Status -ne 'Succeeded') { throw "the database setup job ($($s.Execution)) ended '$($w.Status)' after $($w.Seconds) s - its lines are in $($n.Logs) (ContainerAppConsoleLogs_CL, ContainerJobName_s = '$($j.Name)'); fix the cause and run the install again" }
    @{ Execution = $s.Execution; Seconds = $w.Seconds }
}

# ---- SQL-AUDIT (2.1.89, framework SECURITY-BASELINE-1 "SQL auditing"; owner 2026-12-04 via SI: "most important is that we can
# troubleshoot in full and can show who made wht change") -------------------------------------------------------------------
# The install AND the updater set the SQL server's auditing to the install's OWN Log Analytics workspace (log-eps; no second
# target): the ONE form - PUT extendedAuditingSettings/default (the only place the filter exists) with the framework's 10 groups
# and THE ONE FILTER (2.1.90, framework SECURITY-BASELINE-1, proven live by SI 2026-12-05):
#   (server_principal_name <> '<engine clientId>@<tenant>' AND server_principal_name <> '<web clientId>@<tenant>')
#     OR (action_id <> 541934402 AND action_id <> 541934418)
# - only the engine's and the web app's BATCH / RPC COMPLETED events are left out; their sign-ins, rights and schema changes (the
# support sweep's DROP MEMBER) and everything every other identity and person does stay audited. action_id is an INTEGER (the
# code's bytes: BCM 541934402, RCM 541934418). Any other filter (2.1.89's none, an older principal-only one) is REPLACED. Read
# back after every change. No new right: the install's person is
# Owner, the updater holds Contributor on the resource group (the server, its master database's diagnostic setting and the
# workspace are all in it); an allowed updater convergence under framework §12.23 P8.
$script:EpsSqlAuditGroups = @('SUCCESSFUL_DATABASE_AUTHENTICATION_GROUP', 'FAILED_DATABASE_AUTHENTICATION_GROUP', 'BATCH_COMPLETED_GROUP',
    'DATABASE_ROLE_MEMBER_CHANGE_GROUP', 'DATABASE_PERMISSION_CHANGE_GROUP', 'DATABASE_PRINCIPAL_CHANGE_GROUP',
    'SCHEMA_OBJECT_PERMISSION_CHANGE_GROUP', 'DATABASE_OBJECT_CHANGE_GROUP', 'SCHEMA_OBJECT_CHANGE_GROUP',
    # 2026-12-04 (framework SECURITY-BASELINE-1, the 10th): who changed or turned off the audit itself
    'AUDIT_CHANGE_GROUP')
$script:EpsSqlAuditDiagName = 'eps-sql-audit'
$script:EpsSqlAuditDiagApi = '2021-05-01-preview'
$script:EpsSqlAuditTableApi = '2022-10-01'   # Log Analytics workspaces / tables (the audit table's retention)
$script:EpsSqlAuditRetentionDays = 90   # owner 2026-12-05: "90 days for every product" (raised, never lowered)

function Get-EpsSqlAuditRetentionDays {
    <# PURE. A Log Analytics table's (or workspace's) retentionInDays read safely: a whole number >= 0, else -1 (missing, -1 =
       the default, text). #>
    param($Table)
    $v = if ($Table -and $Table.properties) { $Table.properties.retentionInDays } else { $null }
    $d = -1
    if ($null -eq $v -or -not [int]::TryParse("$v", [ref]$d) -or $d -lt 0) { return -1 }
    $d
}

function Get-EpsSqlAuditActionId {
    <# PURE (as SI's Get-SISqlAuditActionId). A server-audit action code ('BCM ', 'RCM ': 4 characters, space padded) as the
       INTEGER a predicate's action_id compares with: the code's ASCII bytes read little-endian ('BCM ' = 541934402). #>
    param([Parameter(Mandatory)][ValidatePattern('^[A-Z ]{1,4}$')][string]$Code)
    [int64][BitConverter]::ToUInt32([Text.Encoding]::ASCII.GetBytes($Code.PadRight(4)), 0)
}

function Get-EpsSqlAuditPredicate {
    <# PURE. THE ONE FILTER (framework SECURITY-BASELINE-1; SI's Get-SISqlAuditPredicate): PRINCIPAL **AND** ACTION, never the
       principal alone - (server_principal_name <> '<a>' AND ...) OR (action_id <> 541934402 AND action_id <> 541934418). One term
       per excluded identity ('<clientId>@<tenantId>', lower case); only GUIDs go in; -KeepClientIds (the updater, the database
       setup, any identity that must stay audited) are never left out, even when an excluded id is the same. None = $null (a full
       audit). #>
    param([string[]]$ClientIds = @(), [Parameter(Mandatory)][string]$TenantId, [string[]]$KeepClientIds = @())
    $rx = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    if ("$TenantId" -notmatch $rx) { throw "SQL audit: '$TenantId' is not a tenant id" }
    if (@($ClientIds | Where-Object { "$_" -and "$_" -notmatch $rx }).Count) { throw 'SQL audit: an excluded identity is not a client id' }
    $keep = @($KeepClientIds | Where-Object { "$_" -match $rx } | ForEach-Object { "$_".ToLowerInvariant() })
    $ids = @($ClientIds | Where-Object { "$_" -match $rx } | ForEach-Object { "$_".ToLowerInvariant() } | Where-Object { $keep -notcontains $_ } | Select-Object -Unique)
    if (-not $ids.Count) { return $null }
    '({0}) OR (action_id <> {1} AND action_id <> {2})' -f (@($ids | ForEach-Object { "server_principal_name <> '$_@$("$TenantId".ToLowerInvariant())'" }) -join ' AND '), (Get-EpsSqlAuditActionId 'BCM '), (Get-EpsSqlAuditActionId 'RCM ')
}

function Get-EpsSqlAuditPredicateShape {
    <#
      PURE (as SI's Get-SISqlAuditPredicateShape): a predicate as Azure returns it -> @{ form ('none' | 'eps' = THE ONE FILTER:
      the principals OR the batch / RPC completed actions | 'other' = anything else, a principal-only filter included);
      principals (sorted, lower case; the 'eps' form only); empty }. Spaces, brackets and N'..' as Azure may write them.
    #>
    param([AllowNull()][string]$Predicate)
    $p = [regex]::Replace("$Predicate", '\s+', ' ').Trim()
    if (-not $p) { return @{ form = 'none'; principals = @(); empty = $true } }
    $p = $p.Replace('[', '').Replace(']', '')
    $m = [regex]::Match($p, "(?i)^\((?<p>[^()]*)\) OR \(action_id ?<> ?(?<a>\d+) AND action_id ?<> ?(?<b>\d+)\)$")
    if (-not $m.Success) { return @{ form = 'other'; principals = @(); empty = $false } }
    $acts = (@([int64]$m.Groups['a'].Value, [int64]$m.Groups['b'].Value) | Sort-Object) -join ','
    if ($acts -ne ((@((Get-EpsSqlAuditActionId 'BCM '), (Get-EpsSqlAuditActionId 'RCM ')) | Sort-Object) -join ',')) { return @{ form = 'other'; principals = @(); empty = $false } }
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($term in ([regex]::Split($m.Groups['p'].Value, '(?i) AND '))) {
        $tm = [regex]::Match($term, "(?i)^ ?server_principal_name ?(<>|!=) ?N?'([^']+)' ?$")
        if (-not $tm.Success) { return @{ form = 'other'; principals = @(); empty = $false } }
        $n = $tm.Groups[2].Value.Trim().ToLowerInvariant(); if (-not $names.Contains($n)) { $names.Add($n) }
    }
    @{ form = 'eps'; principals = @($names | Sort-Object); empty = $false }
}

function Test-EpsSqlAuditPredicateSame {
    <# PURE. Do two predicates say the same: both empty (a full audit), or both THE ONE FILTER leaving out the same principals.
       A filter in any other form (a principal-only one, a customer's) is never the same - it is replaced. #>
    param([AllowNull()][string]$Have, [AllowNull()][string]$Want)
    $h = Get-EpsSqlAuditPredicateShape -Predicate $Have; $w = Get-EpsSqlAuditPredicateShape -Predicate $Want
    if ($h.empty -or $w.empty) { return [bool]($h.empty -and $w.empty) }
    [bool]($h.form -eq 'eps' -and $w.form -eq 'eps' -and ((@($h.principals) -join ',') -eq (@($w.principals) -join ',')))
}
function Get-EpsSqlAuditPlan {
    <# PURE. -Current: the server's extendedAuditingSettings/default (properties; $null = never set). -> @{ Keep; Reason;
       Changed; Body }. Keep = a storage target the customer set is there: it is KEPT, nothing is written (a PUT without its
       key would end it; the framework: no second target). Changed = what differs from the wanted form. #>
    param($Current, [AllowNull()][string]$Predicate)
    $p = if ($Current -and $Current.properties) { $Current.properties } else { $null }
    if ($p -and "$($p.state)" -eq 'Enabled' -and "$($p.storageEndpoint)".Trim()) {
        return @{ Keep = $true; Reason = "the server's own audit to a storage account ($($p.storageEndpoint)) is kept - not changed (no second target)"; Changed = @() }
    }
    $have = @($(if ($p) { $p.auditActionsAndGroups }) | ForEach-Object { "$_" })
    $ch = [System.Collections.Generic.List[string]]::new()
    if ("$($p.state)" -ne 'Enabled') { $ch.Add('auditing on') }
    if ($p.isAzureMonitorTargetEnabled -ne $true) { $ch.Add('to Log Analytics') }
    # review H B4 (as PIM): a group the customer ADDED is kept - only the missing ones of the 10 are added (a union, never a drop)
    $miss = @($script:EpsSqlAuditGroups | Where-Object { $have -notcontains $_ })
    if ($miss.Count) { $ch.Add("the 10 groups (missing $($miss -join ', '))") }
    $groups = @(@($script:EpsSqlAuditGroups) + @($have | Where-Object { $_ -and $script:EpsSqlAuditGroups -notcontains $_ }) | Select-Object -Unique)
    if (-not (Test-EpsSqlAuditPredicateSame -Have "$(if ($p) { $p.predicateExpression })" -Want "$Predicate")) { $ch.Add($(if ("$Predicate".Trim()) { 'the filter (only the engine''s and the web app''s batch / RPC completed events left out)' } else { 'the filter removed (a full audit, nothing left out)' })) }
    # SECURITY-BASELINE-1 (PIM's reviewers): a PUT resets every property it omits - so the body STARTS from every property just
    # read (isDevopsAuditEnabled, queueDelayMs, retentionDays, ...) and changes only state, isAzureMonitorTargetEnabled,
    # auditActionsAndGroups and predicateExpression. Never a storage key (GET never returns one; none is invented). A storage
    # target left on a DISABLED audit is not sent back (as PIM, review round 2 B1): turning the audit on would revive the
    # customer's old target (no second target); a LIVE storage target is kept above and nothing is written at all.
    $props = [ordered]@{}
    if ($p) { foreach ($pr in @($p.PSObject.Properties | Where-Object { $_.MemberType -eq 'NoteProperty' }) + @($(if ($p -is [System.Collections.IDictionary]) { $p.Keys | ForEach-Object { [pscustomobject]@{ Name = "$_"; Value = $p[$_] } } }))) { if ($pr.Name -and $pr.Name -ne 'storageAccountAccessKey') { $props[$pr.Name] = $pr.Value } } }
    if ("$($props['storageEndpoint'])".Trim() -or $props.Contains('storageAccountSubscriptionId')) { foreach ($sk in 'storageEndpoint', 'storageAccountSubscriptionId', 'isStorageSecondaryKeyInUse', 'isManagedIdentityInUse') { $props.Remove($sk) } }
    $props['state'] = 'Enabled'; $props['isAzureMonitorTargetEnabled'] = $true; $props['auditActionsAndGroups'] = @($groups)
    # 2.1.93 (framework SECURITY-BASELINE-1, Invardia 2026-12-05, found by PIM live): Azure REFUSES an empty filter (400
    # BlobAuditingPredicateExpressionEmpty - the whole PUT fails). No filter = predicateExpression LEFT OUT of the body (also
    # the one copied from the read above): a PUT resets what it omits, so an earlier filter is still cleared; the read-back
    # proves "no filter"
    if ("$Predicate".Trim()) { $props['predicateExpression'] = $Predicate } else { [void]$props.Remove('predicateExpression') }
    @{ Keep = $false; Reason = ''; Changed = @($ch); Body = @{ properties = $props } }
}

function Test-EpsSqlAuditReadBack {
    <# PURE. Is the server audited the ONE way? -Current as above, -Diag: the master database's diagnostic settings,
       -WorkspaceId: the install's workspace. Ok = on, to Log Analytics, exactly the 10 groups, the filter as wanted, and a
       diagnostic setting that sends SQLSecurityAuditEvents to a workspace. -> @{ Ok; Missing; Ours (the target is log-eps) } #>
    param($Current, [AllowNull()][string]$Predicate, $Diag, [string]$WorkspaceId)
    $p = if ($Current -and $Current.properties) { $Current.properties } else { $null }
    $miss = [System.Collections.Generic.List[string]]::new()
    if (-not $p -or "$($p.state)" -ne 'Enabled') { $miss.Add('auditing is off') }
    if (-not $p -or $p.isAzureMonitorTargetEnabled -ne $true) { $miss.Add('not to Log Analytics') }
    $have = @($(if ($p) { $p.auditActionsAndGroups }) | ForEach-Object { "$_" })
    if (@($script:EpsSqlAuditGroups | Where-Object { $have -notcontains $_ }).Count) { $miss.Add('not all of the 10 groups') }   # a superset (the customer's own groups) is fine
    if (-not (Test-EpsSqlAuditPredicateSame -Have "$(if ($p) { $p.predicateExpression })" -Want "$Predicate")) { $miss.Add($(if ("$Predicate".Trim()) { 'not the filter' } else { 'a filter is still set (the audit must leave nothing out)' })) }
    $to = @(@($Diag) | Where-Object { $_ -and "$($_.properties.workspaceId)" -and @($_.properties.logs | Where-Object { "$($_.category)" -eq 'SQLSecurityAuditEvents' -and $_.enabled -eq $true }).Count })
    if (-not $to.Count) { $miss.Add('no diagnostic setting sends SQLSecurityAuditEvents to a workspace') }
    @{ Ok = (-not $miss.Count); Missing = @($miss); Ours = [bool]@($to | Where-Object { "$($_.properties.workspaceId)".ToLowerInvariant() -eq "$WorkspaceId".ToLowerInvariant() }).Count }
}

function Test-EpsSqlAuditDiagSends {
    <# PURE. Does one diagnostic setting send SQLSecurityAuditEvents to ANY target (a workspace, an event hub, a storage account)? #>
    param($Setting)
    $pp = $Setting.properties
    if (-not $pp) { return $false }
    $target = "$($pp.workspaceId)" -or "$($pp.eventHubAuthorizationRuleId)" -or "$($pp.eventHubName)" -or "$($pp.storageAccountId)" -or "$($pp.marketplacePartnerId)"
    [bool]($target -and @($pp.logs | Where-Object { ("$($_.category)" -eq 'SQLSecurityAuditEvents' -or "$($_.categoryGroup)" -in 'audit', 'allLogs') -and $_.enabled -eq $true }).Count)
}

function Test-EpsSqlAuditDiagIsOurs {
    <# PURE. Is this diagnostic setting EPS's own - its name (eps-sql-audit) or its destination this install's log-eps workspace? #>
    param($Setting, [string]$WorkspaceId = '')
    if ("$($Setting.name)" -eq $script:EpsSqlAuditDiagName -or "$($Setting.id)" -match "/diagnosticSettings/$([regex]::Escape($script:EpsSqlAuditDiagName))$") { return $true }
    $ws = "$($Setting.properties.workspaceId)".Trim().ToLowerInvariant()
    [bool]("$WorkspaceId".Trim() -and $ws -and $ws -eq "$WorkspaceId".Trim().ToLowerInvariant())
}

function Get-EpsSqlAuditDiagTargetName {
    <# PURE. The customer's target in plain words: the setting's name, else the last part of its destination. #>
    param($Setting)
    $pp = $Setting.properties
    $dest = @("$($pp.workspaceId)", "$($pp.eventHubAuthorizationRuleId)", "$($pp.storageAccountId)", "$($pp.marketplacePartnerId)") | Where-Object { $_ } | Select-Object -First 1
    $n = "$($Setting.name)".Trim(); if (-not $n -and "$($Setting.id)") { $n = ("$($Setting.id)" -split '/')[-1] }
    $d = if ($dest) { ($dest -split '/')[-1] } else { '' }
    if ($n -and $d) { "$n -> $d" } elseif ($n) { $n } elseif ($d) { $d } else { 'a diagnostic setting' }
}
function Invoke-EpsSqlAuditConverge {
    <#
      The install's and the updater's step: the SQL server's auditing as the ONE form, read back. 2.1.90 (framework
      SECURITY-BASELINE-1): THE ONE FILTER leaving out only -ExcludeClientIds' (the engine, the web app) batch / RPC completed
      events; -KeepClientIds (the updater, the database setup) are never left out; no client id = a full audit. Any other filter
      is replaced. NEVER throws: @{ Ok; State (set | unchanged | kept | failed);
      Lines }. Review J S3-S5: the install's log-eps workspace must be known (else nothing is written); a live classic storage audit
      or ANY diagnostic setting of the customer's that sends the audit elsewhere = the customer's audit: nothing written; EPS's own
      setting (eps-sql-audit) is made or moved to log-eps; the audit table keeps at least 90 days (raised, never lowered, read back).
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$ServerName,
          [Parameter(Mandatory)][string]$TenantId, [string]$WorkspaceId = '', [string[]]$ExcludeClientIds = @(), [string[]]$KeepClientIds = @(), [int]$PollSeconds = 10)
    $lines = [System.Collections.Generic.List[string]]::new()
    $srv = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Sql/servers/$ServerName"
    $aPath = "$srv/extendedAuditingSettings/default"; $dPath = "$srv/databases/master/providers/Microsoft.Insights/diagnosticSettings"
    try {
        if ("$TenantId" -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { throw "SQL audit: '$TenantId' is not a tenant id" }
        $pred = Get-EpsSqlAuditPredicate -ClientIds $ExcludeClientIds -TenantId $TenantId -KeepClientIds $KeepClientIds   # 2.1.90: THE ONE FILTER
        # review J S4 (as PIM): the install's own log-eps workspace FIRST - not known / not readable = NOTHING is written (no audit is
        # switched on without its destination)
        if (-not "$WorkspaceId".Trim()) { $lines.Add('SQL audit: WARNING - the install''s Log Analytics workspace (log-eps) could not be read - nothing is changed this run; the next run tries again'); return @{ Ok = $false; State = 'failed'; Lines = @($lines) } }
        # review J S5 (as PIM / SI): the server's CLASSIC auditingSettings/default is read too - a live storage target there is the
        # customer's own audit: kept, nothing written
        $classic = Invoke-EpsArm -Path "$srv/auditingSettings/default" -ApiVersion $script:EpsApi.sql -AllowNotFound
        if ($classic -and $classic.properties -and "$($classic.properties.state)" -eq 'Enabled' -and "$($classic.properties.storageEndpoint)".Trim()) {
            $lines.Add("SQL audit: the server's own audit to a storage account ($($classic.properties.storageEndpoint)) is kept - not changed (no second target)"); return @{ Ok = $true; State = 'kept'; Lines = @($lines) }
        }
        $cur = Invoke-EpsArm -Path $aPath -ApiVersion $script:EpsApi.sql -AllowNotFound
        $plan = Get-EpsSqlAuditPlan -Current $cur -Predicate $pred
        if ($plan.Keep) { $lines.Add("SQL audit: $($plan.Reason)"); return @{ Ok = $true; State = 'kept'; Lines = @($lines) } }
        $diag = @(@(@(Get-EpsArmList -Path $dPath -ApiVersion $script:EpsSqlAuditDiagApi -AllowNotFound)) | Where-Object { $_ })
        # review H B5 (SECURITY-BASELINE-1 "no second target", as PIM): ANY diagnostic setting of the customer's that already sends
        # the audit somewhere (a workspace, an event hub, a storage account) = the audit is the customer's: NOTHING is written
        # EPS's OWN setting (its name eps-sql-audit, or its destination = this install's log-eps workspace) is EPS's - converged
        $theirs = @($diag | Where-Object { -not (Test-EpsSqlAuditDiagIsOurs -Setting $_ -WorkspaceId $WorkspaceId) -and (Test-EpsSqlAuditDiagSends -Setting $_) })
        if ($theirs.Count) { $lines.Add("SQL audit: it already goes to a target of your own ($(Get-EpsSqlAuditDiagTargetName -Setting $theirs[0])) - nothing is changed (no second target)"); return @{ Ok = $true; State = 'kept'; Lines = @($lines) } }
        $did = $false
        if ($plan.Changed.Count) { [void](Invoke-EpsArm -Method PUT -Path $aPath -ApiVersion $script:EpsApi.sql -Body $plan.Body -PollSeconds $PollSeconds); $did = $true; $lines.Add("SQL audit: set - $($plan.Changed -join ', ')") }
        # EPS's own setting sends to THIS install's log-eps - review J S3 (as PIM): an own setting on a wrong / old workspace is
        # EPS's and is corrected (moved to log-eps), never left as a "customer" target
        $toOurs = @($diag | Where-Object { "$($_.properties.workspaceId)".Trim().ToLowerInvariant() -eq "$WorkspaceId".Trim().ToLowerInvariant() -and (Test-EpsSqlAuditDiagSends -Setting $_) })
        if (-not $toOurs.Count) {
            $wasElsewhere = @($diag | Where-Object { "$($_.name)" -eq $script:EpsSqlAuditDiagName -and "$($_.properties.workspaceId)" }).Count
            [void](Invoke-EpsArm -Method PUT -Path "$dPath/$($script:EpsSqlAuditDiagName)" -ApiVersion $script:EpsSqlAuditDiagApi -Body @{ properties = @{ workspaceId = $WorkspaceId; logAnalyticsDestinationType = 'Dedicated'; logs = @(@{ category = 'SQLSecurityAuditEvents'; enabled = $true }) } })
            $did = $true; $lines.Add("SQL audit: the audit goes to the install's own workspace ($(($WorkspaceId -split '/')[-1]))$(if ($wasElsewhere) { ' - EPS''s own setting pointed elsewhere and is corrected' })")
        }
        # 2.1.90 RETENTION (owner 2026-12-05 "90 days for every product", framework SECURITY-BASELINE-1; as PIM / SI): the audit
        # table in log-eps keeps at least 90 days - RAISED, never lowered, read back. A table on the workspace's default (-1 /
        # missing) counts with the workspace's own retention (a workspace already keeping 90+ days is not touched). The table
        # appears with the first events: not there yet = said, set by the next run. Never throws.
        try {
            $tPath = "$WorkspaceId/tables/SQLSecurityAuditEvents"
            $tb = Invoke-EpsArm -Path $tPath -ApiVersion $script:EpsSqlAuditTableApi -AllowNotFound
            if (-not $tb) { $lines.Add("SQL audit: the audit table is not in the workspace yet (it appears with the first events) - the next update sets $($script:EpsSqlAuditRetentionDays) days") }
            else {
                $rd = Get-EpsSqlAuditRetentionDays -Table $tb
                $src = 'the table'
                if ($rd -lt 0) { $wsR = Invoke-EpsArm -Path $WorkspaceId -ApiVersion $script:EpsSqlAuditTableApi -AllowNotFound; $rd = Get-EpsSqlAuditRetentionDays -Table $wsR; $src = 'the workspace''s default' }
                if ($rd -ge $script:EpsSqlAuditRetentionDays) { $lines.Add("SQL audit: audit events kept $rd days ($src) - not changed (never lowered)") }
                else {
                    [void](Invoke-EpsArm -Method PATCH -Path $tPath -ApiVersion $script:EpsSqlAuditTableApi -Body @{ properties = @{ retentionInDays = $script:EpsSqlAuditRetentionDays } })
                    $did = $true
                    $rb2 = Get-EpsSqlAuditRetentionDays -Table (Invoke-EpsArm -Path $tPath -ApiVersion $script:EpsSqlAuditTableApi -AllowNotFound)
                    $lines.Add($(if ($rb2 -ge $script:EpsSqlAuditRetentionDays) { "SQL audit: audit events kept $($script:EpsSqlAuditRetentionDays) days (was $(if ($rd -ge 0) { $rd } else { 'unknown' }); read back)" } else { "SQL audit: WARNING - the $($script:EpsSqlAuditRetentionDays)-day retention was sent but reads back $(if ($rb2 -ge 0) { $rb2 } else { 'nothing' }) - the next run tries again" }))
                }
            }
        } catch { $lines.Add("SQL audit: WARNING - the audit table's retention could not be set ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again") }
        # read back after the change (and every run: drift is said)
        $back = Invoke-EpsArm -Path $aPath -ApiVersion $script:EpsApi.sql -AllowNotFound
        $diag2 = @(@(@(Get-EpsArmList -Path $dPath -ApiVersion $script:EpsSqlAuditDiagApi -AllowNotFound)) | Where-Object { $_ })
        $rb = Test-EpsSqlAuditReadBack -Current $back -Predicate $pred -Diag $diag2 -WorkspaceId $WorkspaceId
        if (-not $rb.Ok) { $lines.Add("SQL audit: WARNING - read back NOT as wanted: $($rb.Missing -join '; ')"); return @{ Ok = $false; State = 'failed'; Lines = @($lines) } }
        $lines.Add($(if ($pred) { 'SQL audit: read back - on, to Log Analytics, the 10 groups, the ONE filter (only the engine''s and the web app''s batch / RPC completed events left out; every sign-in, rights and schema change and every person audited)' } else { 'SQL audit: read back - on, to Log Analytics, the 10 groups, nothing left out (every person and every identity audited)' }))
        @{ Ok = $true; State = $(if ($did) { 'set' } else { 'unchanged' }); Lines = @($lines) }
    } catch { $lines.Add("SQL audit: WARNING - $((("$($_.Exception.Message)") -split "`n")[0]) - the next run tries again"); @{ Ok = $false; State = 'failed'; Lines = @($lines) } }
}