# EntraPolicySuite -- Security > Break-glass (2.1.152, owner 2026-12-18: "maybe we need to have a separate menu item for break glass
# specific" / "you have the design i see it"; the monitoring ask the same day: "i also was that eps can setup azure monitor sign-in
# monitoring"). ONE page for the break-glass accounts:
#   * the accounts BGA 0 / 1 / 2 ... of the break-glass list, each with its KIND: "Phone passkey (quick access)" (BGA 0) or
#     "Security key (safe)" (BGA 1+2); status (the BG-GONE-1 check), last sign-in, the Global Administrator role (permanent / active)
#   * the sign-in methods per account (Graph beta fido2Methods + the Authenticator methods), RED when the set is not as the kind says
#   * the break-glass policies CA091 / CA092 / CA098 / CA099, the older CA095-CA097 with "Move to ...", the exclusion check
#   * the external Azure Monitor alarm (EPS-AzureMonitor.ps1): its recipients (settings), the inputs last downloaded, the rules
#   * a Temporary Access Pass for ONE account to register a new key or phone - through the encrypted one-time return path of the
#     bulk TAP (branch eps-2.1.152-authreg): the TAP is never in this file, a log, the audit or an answer
#   * the weekly proof: accounts sign-in capable, excluded everywhere, methods as expected
# Loaded by the web app (reads SQL only) and the engine (the Graph reads, the TAP request). Graph BETA only (EPS-Graph.ps1).
#
# MERGE POINTS (named so the merge wires them):
#   * Get-EpsBreakGlassAccountKind  - (wired at the 2.1.152 merge) the kind is the break-glass list's own per-account field,
#     eps.BreakGlassAccount.AuthenticationMethod, the same one that fills the break-glass groups (EPS-DeployReady.ps1
#     $script:EpsBreakGlassListMethods: MFA = the phone passkey group BreakGlassAccounts_Mobile_All, FIDO = the security-key group).
#   * New-EpsAuthRegSealedTap       - branch eps-2.1.152-authreg: creates the TAP and seals it for the browser's RSA-OAEP 3072 key
#     (bound into the signed request); ciphertext only through SQL, deleted at first read and by a 1 h sweep. Until it is merged,
#     the TAP request is refused (409) BEFORE anything is created - there is no plain-text path.
#   * UserAuthMethod-TAP.ReadWrite.All - the per-change write grant of the authreg branch (no standing right is added here).

Set-StrictMode -Off

$script:EpsBgMethodsStateName = 'breakglass.methods'
$script:EpsBgProofStateName = 'breakglass.proof'
$script:EpsBgMethodsMinutes = 60          # the methods are read at most once an hour (inside an engine run that is going)
$script:EpsBgProofDays = 7                # the proof runs once a week
$script:EpsBgGlobalAdminRoleId = '62e90394-69f5-4237-9190-012177145e10'   # Global Administrator (role template id)
# Microsoft Authenticator's passkey AAGUIDs (iOS, Android): a passkey with one of these is a PHONE passkey
$script:EpsBgAuthenticatorAaGuids = @('90a3ccdf-635c-4729-a248-9b709135078f', 'de1e552d-db1d-4423-a619-566b625cdc84')
$script:EpsBgKindText = @{ Phone = 'Phone passkey (quick access)'; SecurityKey = 'Security key (safe)' }
$script:EpsBgTapDefaultMinutes = 60; $script:EpsBgTapMaxMinutes = 60   # 2.1.156 (Invardia's TAP design): a break-glass pass lives at most 1 hour
# the policy numbers of the page (CA091 / CA092: BGA 0, Authenticator passkey only; CA098 / CA099: BGA 1+2, security keys;
# CA095-CA097: the older ones, recommended to retire - their badges come from branch eps-2.1.152-passkey)
$script:EpsBgPolicyNumbers = [ordered]@{
    'CA091' = @{ For = 'Phone'; Role = 'current' }; 'CA092' = @{ For = 'Phone'; Role = 'current' }
    'CA098' = @{ For = 'SecurityKey'; Role = 'current' }; 'CA099' = @{ For = 'SecurityKey'; Role = 'current' }
    'CA095' = @{ For = ''; Role = 'retire'; MoveTo = 'CA091 / CA092 (the phone break-glass account) and CA098 / CA099 (the security-key break-glass accounts)' }
    'CA096' = @{ For = ''; Role = 'retire'; MoveTo = 'CA091' }; 'CA097' = @{ For = ''; Role = 'retire'; MoveTo = 'CA092' }   # the library and the design: BGA 0 moves to the phone passkey
}

# ---- the kind of an account --------------------------------------------------------------------------------------------------
function Get-EpsBreakGlassAccountKind {
    # PURE. The kind of one account on the break-glass list (an eps.BreakGlassAccount row): its AuthenticationMethod, the field that
    # also fills the break-glass groups - MFA = Phone (the passkey in Microsoft Authenticator, CA091 / CA092, group
    # BreakGlassAccounts_Mobile_All), FIDO = SecurityKey (CA098 / CA099). A row with no method yet: by its place on the list as the
    # design orders them (BGA 0 = Phone, every other = SecurityKey).
    param($Row, [int]$Index)
    $m = if ($Row -and $Row.PSObject.Properties.Name -contains 'AuthenticationMethod' -and $Row.AuthenticationMethod -is [string]) { "$($Row.AuthenticationMethod)".Trim() } else { '' }
    if ($m -ieq 'MFA') { return 'Phone' }
    if ($m -ieq 'FIDO') { return 'SecurityKey' }
    if ($Index -eq 0) { 'Phone' } else { 'SecurityKey' }
}
function Resolve-EpsBreakGlassPageKind {
    param($Row, [int]$Index)
    Get-EpsBreakGlassAccountKind -Row $Row -Index $Index
}

# ---- the sign-in methods of one account: what is RED --------------------------------------------------------------------------
function Test-EpsBreakGlassMethodSet {
    <# PURE. -Kind Phone | SecurityKey; -Methods @( @{ passkeyType; attestationLevel; aaGuid; model } ) (fido2Methods).
       -> @{ Level = good | bad | unknown; Phone (Authenticator passkeys); Keys (security keys); Reasons = @(...) }
       RED: a Phone account with fewer than 2 Authenticator passkeys; a SecurityKey account with fewer than 2 security keys; any synced
       or not-attested passkey; a passkey of the other kind (it does not match the account's kind). #>
    param([Parameter(Mandatory)][ValidateSet('Phone', 'SecurityKey')][string]$Kind, [object[]]$Methods = @(), [switch]$ReadFailed)
    if ($ReadFailed) { return @{ Level = 'unknown'; Phone = 0; Keys = 0; Reasons = @('the sign-in methods could not be read') } }
    $why = [System.Collections.Generic.List[string]]::new(); $phone = 0; $keys = 0
    foreach ($m in @($Methods | Where-Object { $_ })) {
        $aag = "$($m.aaGuid)".Trim().ToLowerInvariant(); $isPhone = $script:EpsBgAuthenticatorAaGuids -contains $aag
        $name = if ("$($m.model)") { "$($m.model)" } elseif ($isPhone) { 'Microsoft Authenticator' } else { 'a passkey' }
        if ("$($m.passkeyType)" -eq 'synced') { $why.Add("$name is a synced passkey - a break-glass account needs a device-bound one"); continue }
        if ("$($m.attestationLevel)" -ne 'attested') { $why.Add("$name is not attested - its maker is not proven"); continue }
        if ($isPhone) { $phone++; if ($Kind -eq 'SecurityKey') { $why.Add("$name is a phone passkey on a security-key account") } }
        else { $keys++; if ($Kind -eq 'Phone') { $why.Add("$name is a security key on a phone-passkey account") } }
    }
    if ($Kind -eq 'Phone' -and $phone -lt 2) { $why.Add("$phone phone passkey(s) in Microsoft Authenticator - keep at least 2") }
    if ($Kind -eq 'SecurityKey' -and $keys -lt 2) { $why.Add("$keys security key(s) - keep at least 2") }
    @{ Level = $(if ($why.Count) { 'bad' } else { 'good' }); Phone = $phone; Keys = $keys; Reasons = @($why) }
}

function ConvertTo-EpsBreakGlassGaText {
    # PURE. The Global Administrator state -> the page's words. A break-glass account must hold it PERMANENTLY (never only eligible)
    param([string]$State)
    switch ("$State") {
        'permanent' { @{ Level = 'good'; Text = 'Global Administrator - permanent' } }
        'active'    { @{ Level = 'bad'; Text = 'Global Administrator - active for a time only (make it permanent)' } }
        'eligible'  { @{ Level = 'bad'; Text = 'Global Administrator - eligible only (make it permanent: in an emergency nobody can approve)' } }
        'none'      { @{ Level = 'bad'; Text = 'No Global Administrator role' } }
        default     { @{ Level = 'unknown'; Text = 'Not known yet' } }
    }
}

# ---- ENGINE: read the methods, the role and the last sign-in (Graph beta, GET only) -------------------------------------------
function Request-EpsBreakGlassMethodsTurn {
    # ENGINE. $true = this run reads the methods now (one UPDATE / the first INSERT wins - two runs never both do it)
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$Minutes = $script:EpsBgMethodsMinutes)
    [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = "$script:EpsBgMethodsStateName.turn"; m = $Minutes } -Query @"
MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT @n AS Name) AS s ON t.Name = s.Name
WHEN MATCHED AND t.UpdatedAtUtc <= DATEADD(MINUTE, -@m, SYSUTCDATETIME()) THEN UPDATE SET UpdatedAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, N'{}');
"@) -eq 1
}

function Get-EpsBreakGlassAccountLive {
    <# ENGINE (GET only, Graph beta). ONE account -> @{ Ok; Error; Methods (fido2, at most 6, no secret); Authenticator (count);
       Ga = permanent | active | eligible | none | unknown; LastSignInUtc } - rights held: UserAuthenticationMethod.Read.All,
       RoleManagement.Read.Directory, AuditLog.Read.All (signInActivity) #>
    param([Parameter(Mandatory)][string]$ObjectId)
    $first = { param($e) (("$($e.Exception.Message)") -split "`n")[0] }
    $out = @{ Ok = $true; Error = ''; Methods = @(); Authenticator = $null; Ga = 'unknown'; LastSignInUtc = $null }
    try {
        $out.Methods = @(@(Invoke-EpsGraph -Path "users/$ObjectId/authentication/fido2Methods" -All) | Where-Object { $_ } | Select-Object -First 6 | ForEach-Object {
            [ordered]@{ passkeyType = "$($_.passkeyType)"; attestationLevel = "$($_.attestationLevel)"; aaGuid = "$($_.aaGuid)".ToLowerInvariant(); model = "$($_.model)".Substring(0, [Math]::Min(60, "$($_.model)".Length)) } })
    } catch { $out.Ok = $false; $out.Error = "the sign-in methods: $(& $first $_)" }
    try { $out.Authenticator = @(Invoke-EpsGraph -Path "users/$ObjectId/authentication/microsoftAuthenticatorMethods" -All | Where-Object { $_ }).Count } catch { }
    try {
        $f = [uri]::EscapeDataString("principalId eq '$ObjectId' and roleDefinitionId eq '$script:EpsBgGlobalAdminRoleId'")
        $act = @(Invoke-EpsGraph -Path "roleManagement/directory/roleAssignmentScheduleInstances?`$filter=$f" -All | Where-Object { $_ })
        $perm = @($act | Where-Object { "$($_.assignmentType)" -eq 'Assigned' -and -not "$($_.endDateTime)" })
        $out.Ga = if ($perm.Count) { 'permanent' } elseif ($act.Count) { 'active' }
                  elseif (@(Invoke-EpsGraph -Path "roleManagement/directory/roleEligibilityScheduleInstances?`$filter=$f" -All | Where-Object { $_ }).Count) { 'eligible' } else { 'none' }
    } catch { $out.Ga = 'unknown' }
    try {
        $s = (Invoke-EpsGraph -Path "users/$ObjectId`?`$select=id,signInActivity").signInActivity
        $t = @("$($s.lastSuccessfulSignInDateTime)", "$($s.lastSignInDateTime)", "$($s.lastNonInteractiveSignInDateTime)") | Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1
        if ($t) { $out.LastSignInUtc = $t }
    } catch { }
    $out
}

function Invoke-EpsBreakGlassMethodsCheck {
    <# ENGINE. Every enabled Entra account on the list: its methods, role and last sign-in, stored as eps.UplinkState 'breakglass.methods'
       (by account key, never a name; no secret). Once a week also the PROOF ('breakglass.proof'). -> @{ Accounts; Proof; Notes } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    $notes = [System.Collections.Generic.List[string]]::new(); $state = [ordered]@{}; $i = 0
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT * FROM eps.BreakGlassAccount WHERE Enabled = 1 AND Directory = 'Entra' ORDER BY UserPrincipalName" | Where-Object { $_ -and "$($_.UserPrincipalName)".Trim() })
    foreach ($r in $rows) {
        $kind = Resolve-EpsBreakGlassPageKind -Row $r -Index $i; $i++
        $key = Get-EpsBreakGlassUpnKey "$($r.UserPrincipalName)"
        $id = if ($r.ObjectId -and $r.ObjectId -isnot [DBNull]) { "$($r.ObjectId)".ToLowerInvariant() } else { '' }
        if (-not $id) { $state[$key] = [ordered]@{ at = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ'); kind = $kind; err = 'its object id is not known yet' }; continue }
        $x = Get-EpsBreakGlassAccountLive -ObjectId $id
        $t = Test-EpsBreakGlassMethodSet -Kind $kind -Methods $x.Methods -ReadFailed:(-not $x.Ok)
        $state[$key] = [ordered]@{ at = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ'); kind = $kind; lvl = $t.Level; why = @($t.Reasons); m = @($x.Methods); au = $x.Authenticator; ga = $x.Ga; last = $x.LastSignInUtc; err = $x.Error }
        if ($t.Level -eq 'bad') { $notes.Add("break-glass account (key $key): the sign-in methods are not as its kind says ($($t.Reasons.Count) point(s))") }
    }
    $json = ConvertTo-Json -InputObject $state -Compress -Depth 6
    if ($json.Length -gt 4000) { foreach ($k in @($state.Keys)) { $state[$k].m = @() }; $json = ConvertTo-Json -InputObject $state -Compress -Depth 6; $notes.Add('break-glass methods: the list was too long to store - only the counts are kept') }
    Save-EpsBreakGlassPageState -ConnectionString $ConnectionString -Name $script:EpsBgMethodsStateName -Value $json
    # 2.1.152: the alarm (Reader on each alarm rule and on the action group, resource scope; a 403 = not granted yet)
    try { $al = Get-EpsBreakGlassAlarmLive -ConnectionString $ConnectionString -NowUtc $NowUtc; Save-EpsBreakGlassPageState -ConnectionString $ConnectionString -Name $script:EpsBgAlarmStateName -Value (ConvertTo-Json -InputObject $al -Compress -Depth 4); if ("$($al.read)" -ne 'ok') { $notes.Add("break-glass alarm: not read ($($al.read))") } }
    catch { $notes.Add("break-glass alarm: the read did not complete ($((("$($_.Exception.Message)") -split "`n")[0]))") }
    $proof = $null
    $last = Get-EpsBreakGlassPageState -ConnectionString $ConnectionString -Name $script:EpsBgProofStateName
    $lastAt = if ($last -and "$($last.at)") { try { [datetime]::Parse("$($last.at)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal') } catch { $null } }
    if (-not $lastAt -or ($NowUtc - $lastAt).TotalDays -ge $script:EpsBgProofDays) {
        $proof = New-EpsBreakGlassProof -Alive (Get-EpsBreakGlassAliveState -ConnectionString $ConnectionString) -Methods $state -MissingExclusions @(Get-EpsBreakGlassMissingExclusions -ConnectionString $ConnectionString) -NowUtc $NowUtc
        Save-EpsBreakGlassPageState -ConnectionString $ConnectionString -Name $script:EpsBgProofStateName -Value (ConvertTo-Json -InputObject $proof -Compress -Depth 5)
        $notes.Add("break-glass weekly proof: $(if ($proof.ok) { 'passed' } else { "FAILED - $(@($proof.items | Where-Object { -not $_.ok }).Count) point(s)" })")
    }
    @{ Accounts = $state; Proof = $proof; Notes = @($notes) }
}

function New-EpsBreakGlassProof {
    <# PURE. The weekly proof: (1) every account sign-in capable (the BG-GONE-1 check says it works); (2) excluded from every other CA
       policy (the exclusion check misses none); (3) the methods as expected (every account green). -> @{ at; ok; items = @(@{ what; ok; text }) } #>
    param($Alive = @{}, $Methods = @{}, [object[]]$MissingExclusions = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $items = [System.Collections.Generic.List[object]]::new()
    $keys = @($Methods.Keys)
    $notOk = @($keys | Where-Object { "$(if ($Alive[$_]) { $Alive[$_].s })" -ne 'ok' })
    $items.Add([ordered]@{ what = 'accounts'; ok = ($keys.Count -gt 0 -and -not $notOk.Count); text = $(if (-not $keys.Count) { 'No break-glass account in use on the list' } elseif ($notOk.Count) { "$($notOk.Count) of $($keys.Count) account(s) cannot sign in or are not known" } else { "All $($keys.Count) account(s) can sign in" }) })
    $mx = @($MissingExclusions | Where-Object { $_ })
    $items.Add([ordered]@{ what = 'excluded'; ok = (-not $mx.Count); text = $(if ($mx.Count) { "$($mx.Count) policy(ies) do not leave the break-glass accounts out" } else { 'Left out of every other Conditional Access policy' }) })
    $bad = @($keys | Where-Object { "$($Methods[$_].lvl)" -ne 'good' })
    $items.Add([ordered]@{ what = 'methods'; ok = ($keys.Count -gt 0 -and -not $bad.Count); text = $(if ($bad.Count) { "$($bad.Count) account(s) do not have the sign-in methods their kind needs" } else { 'Every account has the sign-in methods its kind needs' }) })
    [ordered]@{ at = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ'); ok = (-not @($items | Where-Object { -not $_.ok }).Count); items = @($items) }
}

# ---- SQL (engine and web) ------------------------------------------------------------------------------------------------------
function Get-EpsBreakGlassPageState {
    # SQL READ. One stored state (JSON) -> hashtable, $null when none or unreadable
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Name)
    try { $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $Name } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n'
          if ($v -and $v -isnot [DBNull]) { return (ConvertFrom-Json -InputObject "$v" -AsHashtable) } } catch { }
    $null
}
function Save-EpsBreakGlassPageState {
    # ENGINE. Stores one state (JSON, at most 4000 characters - the column)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Value)
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $Name; v = $Value } -Query @"
MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT @n AS Name) AS s ON t.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v
WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);
"@)
}
function Get-EpsBreakGlassMissingExclusions {
    # SQL READ. The policies that do not leave the break-glass accounts out - the SAME rows as the existing exclusion check (Get started,
    # BREAKGLASS-FIX-1): the review's breakGlass.ok = false, enforced, and not one of the break-glass policies themselves
    param([Parameter(Mandatory)][string]$ConnectionString)
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (50) PolicyId, DisplayName FROM eps.CaPolicy WHERE JSON_VALUE(ReviewJson, '$.breakGlass.ok') = 'false' AND ISNULL(JSON_VALUE(ReviewJson, '$.breakGlass.enforced'), 'true') <> 'false' AND $(Get-EpsCaBreakGlassTargetSql) ORDER BY DisplayName" | Where-Object { $_ })
}

function Get-EpsBreakGlassPolicyNumber {
    # PURE. 'CA091' from a policy name (with or without the name root, e.g. EPS_CA091_...); '' when it is none of the page's numbers
    param([string]$DisplayName)
    if ("$DisplayName" -match '(?:^|[_\s-])(CA09[1-9])(?:[^0-9]|$)') { $n = $Matches[1].ToUpperInvariant(); if ($script:EpsBgPolicyNumbers.Contains($n)) { return $n } }
    ''
}
function ConvertTo-EpsBreakGlassPolicyRows {
    # PURE. eps.CaPolicy rows -> one row per page number: deployed or not, state, the retire badge and its "Move to" for CA095-CA097
    param([object[]]$Policies = @())
    foreach ($n in $script:EpsBgPolicyNumbers.Keys) {
        $d = $script:EpsBgPolicyNumbers[$n]
        $hit = @($Policies | Where-Object { $_ -and (Get-EpsBreakGlassPolicyNumber "$($_.DisplayName)") -eq $n })
        if ($d.Role -eq 'retire' -and -not $hit.Count) { continue }   # an older policy that is not there: nothing to show
        [ordered]@{ number = $n; forKind = $d.For; kindText = $(if ($d.For) { $script:EpsBgKindText[$d.For] } else { 'all break-glass accounts (older design)' })
            deployed = [bool]$hit.Count; policyId = $(if ($hit.Count) { "$($hit[0].PolicyId)" }); name = $(if ($hit.Count) { "$($hit[0].DisplayName)" }); state = $(if ($hit.Count) { "$($hit[0].State)" })
            retire = ($d.Role -eq 'retire'); badge = $(if ($d.Role -eq 'retire') { 'Recommended to retire' }); moveTo = $d.MoveTo }
    }
}

# the alarm's rules for the page (the names Get-EpsAzureMonitorRules builds; the three of 2.1.152 included)
$script:EpsBgAlarmRules = @(
    @{ Name = 'eps-bga-signin-interactive'; Text = 'A break-glass account signed in' }
    @{ Name = 'eps-bga-signin-noninteractive'; Text = 'A break-glass account signed in non-interactively' }
    @{ Name = 'eps-bga-acted'; Text = 'A break-glass account made a change in Entra' }
    @{ Name = 'eps-bga-phone-not-passkey'; Text = 'The phone break-glass account signed in without a passkey from Microsoft Authenticator' }
    @{ Name = 'eps-bga-key-not-securitykey'; Text = 'A security-key break-glass account signed in without a security key' }
    @{ Name = 'eps-bga-method-changed'; Text = 'A sign-in method was added to or removed from a break-glass account' }
    @{ Name = 'eps-bga-ad-activity'; Text = 'An AD break-glass account was used or changed (only with AD accounts)' }
)

function Get-EpsBreakGlassAlarmRecipients {
    # SQL READ. The trusted admins the alarm's action group sends to: BreakGlass.AlarmMail (addresses) + BreakGlass.AlarmSms ('+<cc> <number>')
    param([Parameter(Mandatory)][string]$ConnectionString)
    $rd = { param($v) $v = "$v".Trim(); if (-not $v) { return @() }; try { @(ConvertFrom-Json -InputObject $v | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) } catch { @() } }
    @{ Email = @(& $rd "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'BreakGlass.AlarmMail' -Default '[]')"); Sms = @(& $rd "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'BreakGlass.AlarmSms' -Default '[]')") }
}

function Get-EpsBreakGlassPage {
    <# SQL READ (web). The page: accounts (kind, status, methods, role, last sign-in), policies, alarm, the TAP's availability, the proof. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    $alive = Get-EpsBreakGlassAliveState -ConnectionString $ConnectionString
    $meth = Get-EpsBreakGlassPageState -ConnectionString $ConnectionString -Name $script:EpsBgMethodsStateName; if (-not $meth) { $meth = @{} }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT * FROM eps.BreakGlassAccount WHERE Enabled = 1 AND Directory = 'Entra' ORDER BY UserPrincipalName" | Where-Object { $_ })
    $i = 0
    $acc = @(foreach ($r in $rows) {
        $kind = Resolve-EpsBreakGlassPageKind -Row $r -Index $i
        $key = Get-EpsBreakGlassUpnKey "$($r.UserPrincipalName)"; $m = $meth[$key]
        $v = ConvertTo-EpsBreakGlassAliveView -Entry $alive[$key] -NowUtc $NowUtc
        $ga = ConvertTo-EpsBreakGlassGaText -State "$(if ($m) { $m.ga })"
        [ordered]@{ label = "BGA $i"; upn = "$($r.UserPrincipalName)"; displayName = "$($r.DisplayName)"; kind = $kind; kindText = $script:EpsBgKindText[$kind]
            status = $v.Text; statusLevel = $v.Level; checkedUtc = $v.AtUtc; lastSignInUtc = $(if ($m) { $m.last })
            role = $ga.Text; roleLevel = $ga.Level
            methodsLevel = $(if ($m -and "$($m.lvl)") { "$($m.lvl)" } else { 'unknown' }); methodsWhy = @(if ($m) { $m.why }); methods = @(if ($m) { @($m.m) | ForEach-Object { [ordered]@{ model = "$($_.model)"; type = "$($_.passkeyType)"; attested = ("$($_.attestationLevel)" -eq 'attested'); phone = ($script:EpsBgAuthenticatorAaGuids -contains "$($_.aaGuid)") } } })
            authenticatorPhones = $(if ($m) { $m.au }); methodsReadUtc = $(if ($m) { $m.at }); methodsError = "$(if ($m) { $m.err })" }
        $i++ })
    $pol = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT PolicyId, DisplayName, State FROM eps.CaPolicy WHERE DisplayName LIKE N'%CA09[1-9]%'" | Where-Object { $_ })
    $miss = @(Get-EpsBreakGlassMissingExclusions -ConnectionString $ConnectionString | ForEach-Object { [ordered]@{ policyId = "$($_.PolicyId)"; name = "$($_.DisplayName)" } })
    $inp = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) TsUtc, Actor FROM eps.AuditEvent WHERE Action = N'tamper.alarm-inputs.export' AND Outcome = N'ok' ORDER BY Id DESC" | Where-Object { $_ })[0]
    $chg = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) TsUtc FROM eps.AuditEvent WHERE Action IN (N'breakglass.change', N'onboarding.breakglass', N'breakglass.reuse.replace', N'setting.change') AND Outcome = N'ok' AND (Action <> N'setting.change' OR Target LIKE N'%BreakGlass.Alarm%') ORDER BY Id DESC" | Where-Object { $_ })[0]
    $rc = Get-EpsBreakGlassAlarmRecipients -ConnectionString $ConnectionString
    $iso = { param($d) if ($d -is [datetime]) { [datetime]::SpecifyKind($d, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } }
    $inAt = if ($inp) { & $iso $inp.TsUtc }; $chAt = if ($chg) { & $iso $chg.TsUtc }
    $last = @($acc | ForEach-Object { $_.lastSignInUtc } | Where-Object { $_ } | Sort-Object -Descending)[0]
    [ordered]@{
        accounts = @($acc)
        policies = @(ConvertTo-EpsBreakGlassPolicyRows -Policies $pol)
        missingExclusions = @($miss)
        alarm = [ordered]@{
            recipients = [ordered]@{ email = @($rc.Email); sms = @($rc.Sms) }
            inputsDownloadedUtc = $inAt; inputsDownloadedBy = "$(if ($inp) { $inp.Actor })"
            # the accounts or the recipients changed after the inputs were last downloaded = run the deploy again
            needsRedeploy = [bool]($chAt -and (-not $inAt -or $chAt -gt $inAt)) -or -not $inAt
            lastBreakGlassSignInUtc = $last
            # 2.1.152 (Invardia 2026-12-18): read by the engine with Reader on each alarm rule and on the action group (granted by the deploy script)
            live = (ConvertTo-EpsBreakGlassAlarmView -State (Get-EpsBreakGlassPageState -ConnectionString $ConnectionString -Name $script:EpsBgAlarmStateName))
            rules = @($script:EpsBgAlarmRules | ForEach-Object { [ordered]@{ name = $_.Name; text = $_.Text } })
            steps = @('Set the trusted admins (mail and SMS) above.', 'Download the alarm inputs (the button below).', 'Run Deploy-EpsAzureMonitorAlerts.ps1 -InputFile <the file> -WhatIf, read the plan, then run it again without -WhatIf.', 'Run it again after an account, its kind or a recipient changes - the rules are rebuilt from these settings.')
            script = 'https://invardia.com/support/eps/Deploy-EpsAzureMonitorAlerts.ps1'
        }
        tap = [ordered]@{ available = [bool](Get-Command New-EpsAuthRegSealedTap -ErrorAction SilentlyContinue); defaultMinutes = $script:EpsBgTapDefaultMinutes; maxMinutes = $script:EpsBgTapMaxMinutes }
        proof = (Get-EpsBreakGlassPageState -ConnectionString $ConnectionString -Name $script:EpsBgProofStateName)
    }
}

# ---- the TAP for ONE break-glass account (engine-applied, SuperAdmin) ----------------------------------------------------------
function Test-EpsBreakGlassTapRequest {
    # PURE. The request's own checks -> @{ Ok; Status; Reason; Minutes }
    param($Body)
    $mins = $script:EpsBgTapDefaultMinutes
    if ($Body -and "$($Body.lifetimeMinutes)") { $n = 0; if (-not [int]::TryParse("$($Body.lifetimeMinutes)", [ref]$n)) { return @{ Ok = $false; Status = 400; Reason = 'lifetimeMinutes: a whole number of minutes' } }; $mins = $n }
    if ($mins -lt 10 -or $mins -gt $script:EpsBgTapMaxMinutes) { return @{ Ok = $false; Status = 400; Reason = "lifetimeMinutes: from 10 to $script:EpsBgTapMaxMinutes (1 hour)" } }
    $upn = "$(if ($Body) { $Body.account })".Trim()
    if ($upn -notmatch '^[^@\s''"<>]{1,200}@[^@\s''"<>]{1,120}$') { return @{ Ok = $false; Status = 400; Reason = 'account: the break-glass account (its sign-in name)' } }
    # 2.1.156: the named confirm - the account's sign-in name typed again (one account at a time)
    if ("$(if ($Body) { $Body.confirm })".Trim() -ine $upn) { return @{ Ok = $false; Status = 400; Reason = 'confirm: type the account''s sign-in name to confirm this one account' } }
    if (-not "$(if ($Body) { $Body.publicKey })") { return @{ Ok = $false; Status = 400; Reason = 'publicKey: the browser''s one-time key (the page sends it)' } }
    @{ Ok = $true; Status = 200; Reason = ''; Minutes = $mins; Upn = $upn }
}

function Invoke-EpsBreakGlassTap {
    <# ENGINE. A Temporary Access Pass for ONE account on the break-glass list, usable once. The TAP is created AND sealed by the authreg
       path (New-EpsAuthRegSealedTap - branch eps-2.1.152-authreg) for the browser's key; this function never holds it. Not merged yet =
       refused before anything is created. -> @{ Ok; Status; Reason; Handle; ExpiresUtc; Journal = @{ user; lifetimeMinutes; issuer } } #>
    # 2.1.156: -Evidence (the signed request's ID token) and -ActorObjectId go to the sealed path, which checks them (Test-EpsTapRequestKey)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Body, [Parameter(Mandatory)][string]$Actor, [string]$RequestId = '', [string]$Evidence = '', [string]$ActorObjectId = '')
    $t = Test-EpsBreakGlassTapRequest -Body $Body; if (-not $t.Ok) { return $t }
    $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ u = $t.Upn } -Query "SELECT UserPrincipalName, CONVERT(NVARCHAR(40), ObjectId) AS ObjectId FROM eps.BreakGlassAccount WHERE UserPrincipalName = @u AND Enabled = 1 AND Directory = 'Entra'" | Where-Object { $_ })[0]
    if (-not $row) { return @{ Ok = $false; Status = 404; Reason = 'that account is not an Entra account in use on the break-glass list' } }
    if (-not "$($row.ObjectId)") { return @{ Ok = $false; Status = 409; Reason = 'the account''s object id is not known yet - wait for the next hourly read' } }
    if (-not (Get-Command New-EpsAuthRegSealedTap -ErrorAction SilentlyContinue)) { return @{ Ok = $false; Status = 409; Reason = 'the encrypted one-time return path is not in this version yet - nothing was created' } }
    $journal = [ordered]@{ user = "$($row.UserPrincipalName)"; lifetimeMinutes = $t.Minutes; usableOnce = $true; issuer = $Actor; count = 1 }
    $s = New-EpsAuthRegSealedTap -ConnectionString $ConnectionString -UserId "$($row.ObjectId)" -LifetimeMinutes $t.Minutes -UsableOnce -PublicKey "$($Body.publicKey)" -RequestId $RequestId -Actor $Actor -ActorObjectId $ActorObjectId -Evidence $Evidence -Upn "$($row.UserPrincipalName)"
    if (-not $s -or -not $s.Ok) { $journal.count = 0; return @{ Ok = $false; Status = $(if ($s -and $s.Status) { [int]$s.Status } else { 502 }); Reason = "$(if ($s) { $s.Reason } else { 'the pass could not be made' })"; Journal = $journal } }
    # 2.1.156: no write grant yet = the change was PREPARED (on Pending changes) and nothing was created - the journal counts no pass
    if (-not "$($s.Handle)") { $journal.count = 0; return @{ Ok = $true; Status = 200; Reason = "$($s.Reason)"; Handle = ''; ExpiresUtc = $null; SwitchId = "$($s.SwitchId)"; Journal = $journal } }
    @{ Ok = $true; Status = 200; Reason = "A pass for $($row.UserPrincipalName), usable once, for $($t.Minutes) minutes. Open it on this page now: it can be read once.$(if ("$($s.Reason)") { " $($s.Reason)" })"; Handle = "$($s.Handle)"; ExpiresUtc = $s.ExpiresUtc; Journal = $journal }
}

# ---- the web routes (EPS-WebApi.ps1 Get-EpsWebRoutes takes them) --------------------------------------------------------------
function Get-EpsBreakGlassPageWebRoutes {
    @(
        @{ Method = 'GET'; Pattern = '^/api/breakglass$'; Summary = 'The break-glass page: each account with its kind, state, sign-in methods, Global Administrator role and last sign-in; the break-glass policies; the external alarm; the weekly proof.'; Public = $false
           Role = 'Admin'; Mark = 'breakglass.view'; Handler = { param($c, $m) New-EpsWebResponse -Body (Get-EpsBreakGlassPage -ConnectionString $c.Ctx.ConnectionString) } }   # review A6: a sensitive read leaves a READ mark
        @{ Method = 'POST'; Pattern = '^/api/breakglass/tap$'; Summary = 'A one-time sign-in pass for ONE break-glass account: usable once, at most 1 hour, encrypted for this browser and read once.'; Body = 'account; confirm: the account again; lifetimeMinutes (10-60); publicKey'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'breakglass.tap.request'; SealKey = $true; Precheck = { param($c, $m)
            $t0 = Test-EpsBreakGlassTapRequest -Body $c.Body; if (-not $t0.Ok) { return (New-EpsWebResponse -Status $t0.Status -Body @{ error = $t0.Reason }) }
            if (Get-Command Get-EpsTapKeyInfo -ErrorAction SilentlyContinue) { $k0 = Get-EpsTapKeyInfo -PublicKey "$($c.Body.publicKey)"; if (-not $k0.Ok) { return (New-EpsWebResponse -Status 400 -Body @{ error = $k0.Reason }) } }
            $null }
           Handler = { param($c, $m)
            # 2.1.156: the key row is the signed request's (its RequestId, written by the web app beside it); the evidence is checked by the sealed path
            $r = Invoke-EpsBreakGlassTap -ConnectionString $c.Ctx.ConnectionString -Body $c.Body -Actor "$($c.Caller.identity)" -RequestId "$($c.Caller.requestId)" -Evidence "$($c.Caller.evidence)" -ActorObjectId "$($c.Caller.objectId)"
            # the journal: user, time (the audit row's own), lifetime, issuer - never the pass, never the key
            $j = if ($r.Journal) { $r.Journal } else { @{ user = "$($c.Body.account)" } }
            if (-not $r.Ok) { return New-EpsWebResponse -Status $r.Status -Body @{ error = $r.Reason } -Audit @{ Target = "BreakGlassAccount|$($j.user)"; Outcome = 'refused'; OutcomeText = $r.Reason; After = $j } }
            New-EpsWebResponse -Body @{ ok = $true; handle = $r.Handle; expiresUtc = $r.ExpiresUtc; text = $r.Reason } -Audit @{ Target = "BreakGlassAccount|$($j.user)"; After = $j } } }
    )
}

function Get-EpsBreakGlassKindMap {
    # SQL READ. upn (lower case) -> Phone | SecurityKey, in the page's order (the alarm inputs carry it: the rules per kind)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $map = @{}; $i = 0
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT * FROM eps.BreakGlassAccount WHERE Enabled = 1 AND Directory = 'Entra' ORDER BY UserPrincipalName" | Where-Object { $_ })) {
        $map["$($r.UserPrincipalName)".Trim().ToLowerInvariant()] = Resolve-EpsBreakGlassPageKind -Row $r -Index $i; $i++
    }
    $map
}

# ---- 2.1.152 the alarm's state (Invardia 2026-12-18, revised: NO Monitoring Reader): the built-in Reader role for the engine identity on
# EXACTLY the alarm's own resources - each eps-* scheduled query rule and the action group ag-eps-alarm, one assignment per resource,
# granted by Deploy-EpsAzureMonitorAlerts.ps1 after it deploys them (eps-rights.json, featureKey breakGlassAlarm). READ ONLY (ARM GET
# of each rule of the page by name, GET of the action group) - no list of the resource group, no alert history. A 403 = the right is
# not there (yet) for that resource. Stored as eps.UplinkState 'breakglass.alarm'.
$script:EpsBgAlarmStateName = 'breakglass.alarm'
$script:EpsBgAlarmApi = @{ Sqr = '2023-03-15-preview'; Ag = '2023-01-01' }

function Test-EpsBreakGlassArmDenied {
    # PURE. An ARM error that means "no right to read" (the grant is not there yet)
    param([string]$Message)
    [bool]("$Message" -match '(?i)\b403\b|AuthorizationFailed|does not have authorization|Forbidden')
}

function ConvertTo-EpsBreakGlassAlarmState {
    <# PURE. What ARM answered -> the stored state: @{ at; read = ok | noright | error; why; rules = @(names of the product's eps-* rules
       read); hidden = @(rule names the engine may not read - not deployed, or deployed before its grant); ag; email; sms }.
       -Rules: the rules the engine GOT (only those with the product tag count); -ActionGroup: ag-eps-alarm or $null #>
    param([object[]]$Rules = @(), $ActionGroup, [string[]]$Hidden = @(), [string]$Read = 'ok', [string]$Why = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $own = @($Rules | Where-Object { $_ -and "$($_.name)" -like 'eps-*' -and "$($_.tags.product)" -eq $script:EpsOwnProduct } | ForEach-Object { "$($_.name)" } | Sort-Object -Unique)
    $email = @(if ($ActionGroup) { @($ActionGroup.properties.emailReceivers) | Where-Object { $_ } | ForEach-Object { "$($_.emailAddress)" } })
    $sms = @(if ($ActionGroup) { @($ActionGroup.properties.smsReceivers) | Where-Object { $_ } | ForEach-Object { "+$($_.countryCode) $($_.phoneNumber)" } })
    [ordered]@{ at = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ'); read = $Read; why = $Why; rules = @($own); hidden = @($Hidden | Where-Object { $_ } | Sort-Object -Unique); ag = [bool]$ActionGroup; email = @($email); sms = @($sms) }
}

function Get-EpsBreakGlassAlarmLive {
    <# ENGINE (ARM GET only). Each rule of the page by name and the action group ag-eps-alarm, in the install's resource group (the deploy
       script's default) -> ConvertTo-EpsBreakGlassAlarmState. Nothing is listed: the engine's Reader is on those resources only. #>
    param([string]$ConnectionString = '', [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not (Get-Command Invoke-EpsArm -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'EPS-Arm.ps1') }
    $pl = if (Get-Command Get-EpsInstallPlace -ErrorAction SilentlyContinue) { Get-EpsInstallPlace -ConnectionString $ConnectionString } else { @{ SubscriptionId = "$env:EPS_SUBSCRIPTION_ID"; ResourceGroup = "$env:EPS_RESOURCE_GROUP" } }
    if (-not "$($pl.SubscriptionId)" -or -not "$($pl.ResourceGroup)") { return (ConvertTo-EpsBreakGlassAlarmState -Read 'error' -Why 'the install''s resource group is not known here' -NowUtc $NowUtc) }
    $rg = "/subscriptions/$($pl.SubscriptionId)/resourceGroups/$($pl.ResourceGroup)"
    $get = { param($p, $api) try { @{ Ok = $true; Body = (Invoke-EpsArm -Path $p -ApiVersion $api -AllowNotFound) } } catch { $m = (("$($_.Exception.Message)") -split "`n")[0]; @{ Ok = $false; Denied = (Test-EpsBreakGlassArmDenied $m); Why = $m } } }
    $agR = & $get "$rg/providers/Microsoft.Insights/actionGroups/ag-eps-alarm" $script:EpsBgAlarmApi.Ag
    $rules = [System.Collections.Generic.List[object]]::new(); $hidden = [System.Collections.Generic.List[string]]::new(); $err = ''
    foreach ($r in $script:EpsBgAlarmRules) {
        $x = & $get "$rg/providers/Microsoft.Insights/scheduledQueryRules/$($r.Name)" $script:EpsBgAlarmApi.Sqr
        if ($x.Ok) { if ($x.Body) { $rules.Add($x.Body) } } elseif ($x.Denied) { $hidden.Add($r.Name) } else { $err = $x.Why }
    }
    $ag = if ($agR.Ok) { $agR.Body } else { $null }
    if ($ag -and "$($ag.tags.product)" -ne $script:EpsOwnProduct) { $ag = $null }   # OWN-RESOURCE-1: somebody else's action group is not ours
    if (-not $agR.Ok -and -not $rules.Count) {
        $read = if ($agR.Denied) { 'noright' } else { 'error' }
        return (ConvertTo-EpsBreakGlassAlarmState -Read $read -Why $(if ($agR.Why) { $agR.Why } else { $err }) -Hidden @($hidden) -NowUtc $NowUtc)
    }
    ConvertTo-EpsBreakGlassAlarmState -Rules @($rules) -ActionGroup $ag -Hidden @($hidden) -NowUtc $NowUtc
}

function Get-EpsBreakGlassAlarmOn {
    # SQL READ. For the Optional components page: $true = the engine read the alarm, $false = none there or no right yet, $null = never read
    param([Parameter(Mandatory)][string]$ConnectionString)
    $s = Get-EpsBreakGlassPageState -ConnectionString $ConnectionString -Name $script:EpsBgAlarmStateName
    if (-not $s) { return $null }
    switch ("$($s.read)") { 'ok' { return [bool]@($s.rules).Count }; 'noright' { return $false }; default { return $null } }
}

function ConvertTo-EpsBreakGlassAlarmView {
    <# PURE. The stored state + the rules the page expects -> @{ deployedKnown; text; rules = @(@{ name; text; deployed; visible }); email; sms; lastFired; readUtc }
       (the last time a rule fired is not in what the engine may read: the page says where to see it - Azure Monitor) #>
    param($State, [object[]]$Expected = $script:EpsBgAlarmRules)
    $known = [bool]($State -and "$($State.read)" -eq 'ok')
    $have = @(if ($known) { @($State.rules) })
    [ordered]@{
        deployedKnown = $known; readUtc = $(if ($State) { $State.at })
        text = $(if ($known) { $(if ($have.Count) { 'Read from your Azure' } else { 'No alarm is deployed in the install''s resource group' }) }
                 elseif ($State -and "$($State.read)" -eq 'noright') { 'Entra Policy Suite cannot see the alarm yet: run Deploy-EpsAzureMonitorAlerts.ps1 again (as Owner or User Access Administrator of the resource group) - it gives the engine read-only access to the alarm''s rules and action group' }
                 elseif ($State -and "$($State.read)" -eq 'error') { "The alarm could not be read: $($State.why)" }
                 else { 'The alarm lives in your Azure, so this page cannot see whether it is deployed.' })
        rules = @(foreach ($r in $Expected) { $hid = $known -and @($State.hidden) -contains $r.Name; [ordered]@{ name = $r.Name; text = $r.Text; deployed = $(if ($known -and -not $hid) { $have -contains $r.Name } else { $null }); visible = -not $hid } })
        email = @(if ($known) { $State.email }); sms = @(if ($known) { $State.sms }); actionGroup = $(if ($known) { [bool]$State.ag } else { $null })
        lastFired = 'see Azure Monitor'
    }
}
