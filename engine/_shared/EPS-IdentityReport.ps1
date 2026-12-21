# EntraPolicySuite -- the identity report (DESIGN §5.4): v1's IdentityReporter.ps1 1:1 - the user list (one row per user:
# tags, MFA / passwordless / SSPR state, sign-in dates cloud + AD, licences and over-provisioning, AD validation, devices
# per platform), the Devices list and the views (no MFA, inactive 90 / 365 days, shared mailboxes with sign-in, ...).
#   collect (Graph, Exchange, the hybrid worker's AD snapshot) -> correlate (ConvertTo-EpsIdentityRows, pure)
#   -> views (Get-EpsIdentityViews, pure) -> workbook (ConvertTo-EpsXlsx, .NET only, no ImportExcel)
# READ ONLY: nothing in the tenant or in AD is changed.
#
# v1 bugs fixed here (D3), each covered by tests/Test-EpsIdentityReport.ps1:
#  B1 the licence variables were not reset per user: a user no licence rule matched inherited the previous user's
#     "minimum plan" and over-provisioning verdict;
#  B2 a shared mailbox's over-provisioning was computed and then thrown away (its empty "minimum plan" nulled both
#     verdicts), so over-licensed shared mailboxes were never reported;
#  B3 Shared_Device_User / Teams_Room compared the SKU part number EMSPREMIUM with service PLAN ids - never true, so
#     every one of them was reported as missing its licence; rules now match part numbers OR plan ids explicitly;
#  B4 v1's over-provisioned lists also held "Microsoft 365 E3" / "Microsoft 365 E5" (display names, never equal to a
#     part number) - dropped, they never matched;
#  B5 AD last logon: the "every DC" loop never passed -Server (the same DC N times) and read the replicated
#     LastLogonDate anyway; each synced user was then found by a Where-Object over all AD users (O(n^2)) by UPN, which
#     misses a user whose cloud UPN differs from AD's. Now: one AD snapshot by the worker, joined on the SID;
#  B6 MFA registration was joined by UPN (a renamed user lost it until the report refreshed): joined on the object id;
#  B7 IncompliantMFAAuth: an operator-precedence slip ("... -or IsSSPRRegistered -ne $true -or ...") put EVERY user
#     without SSPR in the view - guests, service accounts, rooms. Now the view holds only the MFA-tagged, non-guest
#     users, as its name and its sibling CompliantMFAAuth say (owner to confirm);
#  B8 Active_NoMFA: a hire-date attribute that is not a date threw inside the filter and the user silently fell out of
#     the view; now it counts as "no hire date" (the user is shown) and the row says so;
#  B9 sorted by "UserTypeTagValue", a property that does not exist (no order): sorted by display name.

Set-StrictMode -Off

$script:EpsIdTagColumns = [ordered]@{ AccountInfo = 'UserAccountInfo'; Classification = 'UserClassification'; Authentication = 'UserAuthMethodType'; Pilot = 'UserPilotInfo'; Company = 'Company' }
$script:EpsIdPlatforms = 'iPhone', 'iPad', 'Android', 'Windows'

function Get-EpsIdentityReportConfig {
    <#
    .SYNOPSIS
        The report's settings (catalog: IdentityReport.*) with v1's values as defaults, the licence rules and the user tag
        types (each a column). -Settings: name -> value text (what eps.Setting holds); missing = the default.
    #>
    param([hashtable]$Settings = @{}, [object[]]$TagTypes = @(), [string]$LicenseRulesPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'settings\identity-license-rules.json'))
    $g = { param($n, $d) if ($Settings.ContainsKey($n) -and "$($Settings[$n])" -ne '') { "$($Settings[$n])" } else { $d } }
    $list = { param($n, $d) @((& $g $n $d) | ConvertFrom-Json) }
    $tags = [System.Collections.Generic.List[object]]::new()
    foreach ($t in @($TagTypes | Where-Object { $_.ObjectType -eq 'User' -and $_.Attribute } | Sort-Object { $i = @($script:EpsIdTagColumns.Keys).IndexOf($_.Name); if ($i -lt 0) { 99 } else { $i } }, Name)) {
        $col = if ($script:EpsIdTagColumns.Contains($t.Name)) { $script:EpsIdTagColumns[$t.Name] } else { "Tag_$($t.Name -replace '[^A-Za-z0-9_]', '_')" }
        $tags.Add([pscustomobject]@{ TagType = $t.Name; Attribute = [string]$t.Attribute; Column = $col; ExportColumn = ('{0}_{1}' -f $col, ($t.Attribute -replace '^extensionAttribute', 'ext')) })
    }
    [pscustomobject]@{
        DeviceCountWindowDays = [int](& $g 'IdentityReport.DeviceCountWindowDays' '30')
        InactiveDays          = [int](& $g 'IdentityReport.InactiveDays' '90')
        LongInactiveDays      = [int](& $g 'IdentityReport.LongInactiveDays' '365')
        GuestInactiveDays     = [int](& $g 'IdentityReport.GuestInactiveDays' '90')
        NewHireGraceDays      = [int](& $g 'IdentityReport.NewHireGraceDays' '7')
        HireDateAttribute     = [string](& $g 'IdentityReport.HireDateAttribute' 'extensionAttribute2')
        AdOuUser              = [string](& $g 'IdentityReport.AdOu.User' '')
        AdOuServiceAccount    = [string](& $g 'IdentityReport.AdOu.ServiceAccount' '')
        AdOuSharedUser        = [string](& $g 'IdentityReport.AdOu.SharedUser' '')
        AdOuSharedMailbox     = [string](& $g 'IdentityReport.AdOu.SharedMailbox' '')
        ExcludeObjects        = @(& $list 'IdentityReport.ExcludeObjects' '["On-Premises Directory Synchronization Service Account"]')
        LicenseRules          = @((Get-Content -LiteralPath $LicenseRulesPath -Raw | ConvertFrom-Json).rules)
        Tags                  = $tags.ToArray()
    }
}

function Get-EpsIdentityUserSelect {
    # the user fields the report reads (Graph beta - owner 2026-12-17; signInActivity needs AuditLog.Read.All and Entra ID P1)
    'id', 'givenName', 'surname', 'userPrincipalName', 'displayName', 'accountEnabled', 'mail', 'mobilePhone', 'department', 'companyName',
    'usageLocation', 'userType', 'assignedLicenses', 'assignedPlans', 'onPremisesDistinguishedName', 'onPremisesSyncEnabled',
    'onPremisesSecurityIdentifier', 'onPremisesExtensionAttributes', 'passwordPolicies', 'signInActivity', 'createdDateTime'
}

function Read-EpsIdentitySources {
    <#
    .SYNOPSIS
        Everything the report correlates, read once per run (live; tests build the same hashtable by hand). AdUsers comes
        from the hybrid worker's snapshot (SID -> AD row) - $null when there is no worker: the AD columns then say so.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [hashtable]$AdUsers, [scriptblock]$Log = { param($l, $m) })
    & $Log 'Info' 'reading users (Graph)'
    $users = @(Invoke-EpsGraph -Path "users?`$select=$((Get-EpsIdentityUserSelect) -join ',')&`$top=$(Get-EpsGraphPageSize)" -All)
    & $Log 'Info' "$($users.Count) user(s); reading the MFA registration details"
    $reg = @(Invoke-EpsGraph -Path 'reports/authenticationMethods/userRegistrationDetails?$top=999' -All)
    & $Log 'Info' "$($reg.Count) registration row(s); reading the Intune managed devices"
    # the Intune devices need DeviceManagementManagedDevices.Read.All: without it (403) the report runs without devices and
    # says so - the device counts, the smartphone views and the device gaps stay empty, nothing else is lost
    $devices = @(); $noIntune = $null
    # 2.1.127 build (3) review B: an UNLICENSED tenant's Intune read usually answers 400 "Request not applicable to target tenant" -
    # kept aside here and taken as absent ONLY when the licences below agree (Test-EpsSourceUnlicensed); otherwise thrown as before
    $intuneNotApplicable = $null
    try { $devices = @(Invoke-EpsGraph -Path 'deviceManagement/managedDevices?$top=999' -All) }
    catch {
        if ("$_" -match '-> 400' -and "$_" -match '(?i)not applicable to target tenant') { $intuneNotApplicable = $_ }
        elseif ("$_" -notmatch '-> (401|403)') { throw }
        $why = "$_"; if ($why -match '"Message"\s*:\s*"([^"]+)"') { $why = $Matches[1] -replace ' - Operation ID.*$', '' } else { $why = $why -replace '^.*-> ', '' }
        $noIntune = "the Intune devices could not be read ($why) - the engine needs DeviceManagementManagedDevices.Read.All (a new grant can take up to 24 h to reach the engine's token)"
    }
    # TRUST-1 gap 5 (Invardia 2026-11-12): a 403 is "not applicable" ONLY when the Intune right is not in EPS's approved rights
    # list; it IS approved = a MISSING RIGHT (RIGHTS-LIVE-1 identity-rights-missing): the run is PARTIAL and the last complete
    # report stays (Invoke-EpsIdentityReportJob writes nothing) - 2.1.106 TRUST-1 pt 7: only the device part is held (kept from
    # its last read), the rest of the report is written
    # 2.1.127 build (2) review B (TRUST-1 v2 point 9): "absent by design" = the tenant has no Intune / Exchange Online service plan
    # (subscribedSkus, read once here - the same read the licence columns use below). Both rights ARE approved, so without this
    # an unlicensed source was always the missing-right path. A sku list that cannot be read = doubt = never absent.
    $skuList = $null; try { $skuList = @(Invoke-EpsGraph -Path 'subscribedSkus?$select=skuId,skuPartNumber,capabilityStatus,servicePlans' -All) } catch { $skuList = $null }
    $planNow = Get-EpsTenantServicePlanNames -Skus $skuList
    $intuneUnlicensed = [bool]($noIntune -and (Test-EpsSourceUnlicensed -Source intune -PlanNames $planNow))
    if ($intuneNotApplicable -and -not $intuneUnlicensed) { throw $intuneNotApplicable }   # (licensed, or the licences unread: as before)
    # build (3) review B: the unlicensed note says only what holds - no "the engine needs ..." grant sentence
    if ($intuneUnlicensed) { $noIntune = 'the Intune devices could not be read: Intune is not licensed for this tenant (no Intune service plan)' }
    $intunePartial = if ($noIntune -and -not $intuneUnlicensed) { (Get-EpsIntuneReadVerdict -Approved (Test-EpsRightApproved -Right 'DeviceManagementManagedDevices.Read.All')).Partial }
    # 2.1.106 review: the note says what THIS case does - the approved right missing = the device part is kept from its last read
    # (at most 7 days, then unknown); a right not on the approved list = the device columns are empty this run (not applicable)
    # 2.1.127 TRUST-1 v2 point 9: not licensed = absent by design - the devices of the last read are HELD (not known - not checked since
    # that read), never read as fixed; an install that never had them holds nothing. 2.1.128 (build (1) review B): not approved = not
    # applicable: the device columns are empty this run (nothing held)
    if ($noIntune) { $noIntune = "$noIntune; $(if ($intunePartial) { 'the device columns and the Devices list keep the values of their last read (with that date, at most 7 days, then listed as not checked since that read)' } elseif ($intuneUnlicensed) { 'the device columns and the Devices list are held from their last read (not known - not checked since that read), or empty when there was none; to read them again, license or switch on Intune for this tenant' } else { 'the device counts and device gaps are empty this run' })" }
    if ($intuneUnlicensed) { $noIntune = $noIntune.Replace('(no Intune service plan); ', '(no Intune service plan) - ') }
    & $Log 'Info' "$($devices.Count) managed device(s); reading the Exchange recipients"
    # 2.1.93: one log line per Exchange page; a failed read names its catalogue code (eps-src-0104) and still fails the run
    # (an incomplete recipient list never decides anything - the last complete report stays)
    # 2.1.105 (P1: 401 at two installs whose engine never got its Exchange right): a 401/403 is handled like
    # the Intune read above - the run does not fail; it names eps-src-0104, the reason and the grant, and TRUST-1 decides
    # partial (Get-EpsExchangeReadVerdict). ANY OTHER status still fails the run as before.
    $recipients = $null; $noExchange = $null
    try { $recipients = Get-EpsExchangeRecipients -TenantId $TenantId -Log $Log }
    catch {
        $xm = (("$($_.Exception.Message)") -split "`n")[0]
        if ($xm -notmatch 'Exchange Get-Recipient -> (401|403)') { & $Log 'Error' "eps-src-0104: the Exchange recipients were not read ($xm) - the identity report stops; the last complete report stays"; throw }
        $noExchange = "the Exchange recipients could not be read (Exchange Get-Recipient -> $($Matches[1])) - the engine needs Exchange.ManageAsApp and the Exchange Recipient Administrator role (a feature right: an update cannot grant it; an admin grants it with Grant-EpsEnginePermissions -Exchange)"
    }
    # (TRUST-1 v2 point 9: no Exchange Online service plan = absent by design. EPS has no Exchange switch of its own: the feature
    # right is needed whenever the identity report runs (eps-rights.json: IdentityReport.Enabled), so "feature off" never applies here)
    $exchangeUnlicensed = [bool]($noExchange -and (Test-EpsSourceUnlicensed -Source exchange -PlanNames $planNow))
    # (build (3) review B: the code knows no Exchange answer for an unlicensed tenant other than 401 / 403 - no new code is guessed)
    if ($exchangeUnlicensed) { $noExchange = 'the Exchange recipients could not be read: Exchange Online is not licensed for this tenant (no Exchange Online service plan)' }
    $exchangePartial = if ($noExchange -and -not $exchangeUnlicensed) { (Get-EpsExchangeReadVerdict -Approved (Test-EpsRightApproved -Right 'Exchange.ManageAsApp (Office 365 Exchange Online app role)' -When 'always', 'feature')).Partial }
    # 2.1.106 review: "kept" only where it is kept (the approved right missing); a right not approved = the column is empty this run
    if ($noExchange) {
        $noExchange = "$noExchange; $(if ($exchangePartial) { 'the mailbox type column keeps the values of its last read (with that date, at most 7 days, then listed as not checked since that read)' } elseif ($exchangeUnlicensed) { 'the mailbox type column is held from its last read (not known - not checked since that read), or empty when there was none; to read it again, license or switch on Exchange Online for this tenant' } else { 'the mailbox type column is empty this run' })"
        if ($exchangeUnlicensed) { $noExchange = $noExchange.Replace('(no Exchange Online service plan); ', '(no Exchange Online service plan) - ') }
        & $Log 'Warning' "eps-src-0104: $noExchange"
    }
    # the service plans' names too (Pro licence optimisation: a plan switched off for every holder of a licence) - the same
    # read, the same right (Organization.Read.All)
    $skus = @{}; $planNames = @{}
    # (2.1.127: the list read above for the licence facts; read again here only when that read failed - as before, a failure here fails the run)
    foreach ($s in $(if ($null -ne $skuList) { $skuList } else { Invoke-EpsGraph -Path 'subscribedSkus?$select=skuId,skuPartNumber,servicePlans' -All })) {
        $skus[[string]$s.skuId] = [string]$s.skuPartNumber
        foreach ($sp in @($s.servicePlans)) { if ($sp -and $sp.servicePlanId) { $planNames[[string]$sp.servicePlanId] = [string]$sp.servicePlanName } }
    }
    $admins = Get-EpsIdentityAdminMap -Log $Log
    @{ Users = $users; Registration = $reg; Devices = $devices; Recipients = $recipients; Skus = $skus; PlanNames = $planNames; SkuNames = (Get-EpsLicenseDisplayNames -Log $Log); AdUsers = $AdUsers; Admins = $admins.Map; Unexpanded = @($admins.Unexpanded); IntunePartial = $(if ($intunePartial) { "$noIntune" }); ExchangePartial = $(if ($exchangePartial) { "$noExchange" }); IntuneAbsent = $(if ($intuneUnlicensed) { "$noIntune" }); ExchangeAbsent = $(if ($exchangeUnlicensed) { "$noExchange" }); Notes = @(@($noIntune) + @($noExchange) + @($admins.Note) | Where-Object { $_ }) }
}

# the approved rights list, located when this file is dot-sourced (never from a parameter default)
$script:EpsIdentityRightsPath = if ($PSScriptRoot) { Join-Path (Split-Path -Parent $PSScriptRoot) 'rights\eps-rights.json' } else { '' }

# 2.1.160: the personas and their Classification tag values are defined in ONE place - the Conditional Access package in
# engine/targeting/packages.json (dimension Persona). No list in this file writes such a value by hand.
$script:EpsPersonaPath = if ($PSScriptRoot) { Join-Path (Split-Path -Parent $PSScriptRoot) 'targeting\packages.json' } else { '' }
$script:EpsPersonaTags = $null
function Get-EpsPersonaTagValues {
    <# The Classification tag values of the personas -Persona (ids of packages.json, e.g. ServiceAccounts). An id that is not there
       throws: a list never asks for a persona that does not exist. -WithSource adds the older form of the value with where the account
       comes from (Service_Account_AD_Synced, Service_Account_Cloud). #>
    param([Parameter(Mandatory)][string[]]$Persona, [switch]$WithSource, [string]$Path = $script:EpsPersonaPath)
    if ($null -eq $script:EpsPersonaTags) {
        $ca = @((Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 30).packages | Where-Object { $_.id -eq 'CA' })[0]
        $map = @{}; foreach ($p in @(@($ca.dimensions | Where-Object { $_.id -eq 'Persona' })[0].values)) { $map["$($p.id)"] = @($p.matchValues | ForEach-Object { "$_" }) }
        $script:EpsPersonaTags = $map
    }
    foreach ($id in $Persona) {
        if (-not $script:EpsPersonaTags.ContainsKey($id) -or -not @($script:EpsPersonaTags[$id]).Count) { throw "the persona '$id' has no tag value in engine/targeting/packages.json" }
        foreach ($v in $script:EpsPersonaTags[$id]) { $v; if ($WithSource) { "${v}_AD_Synced"; "${v}_Cloud" } }
    }
}

# 2.1.160: the number of the rules the views were worked out with, kept with each snapshot (ConfigJson.Rules; none = 1). When a rule
# changes a list gets longer or shorter without anything new in the tenant: the page shows no red "+N" for the views named here against a
# report made with the older rules, and a mail "when its rows change" takes the new list as its start (Test-EpsReportMailRuleStart)
$script:EpsIdentityRuleSet = 2
$script:EpsIdentityRuleChanges = @{
    2 = @('ActiveLastSign90DaysOrNoSignIn', 'ActiveLastSignXDaysOrNoSignIn', 'NeverSignedIn', 'ActiveOnlyADSignIn', 'GuestsNoSignInLast90Days', 'OnlyFailedSignIns', 'SharedUsers_AD_Validated', 'SharedUsers_AD_NoValidation',
          'SharedMailbox_AD_Validated', 'SharedMailbox_AD_NoValidation', 'SharedMailboxSignInEnabled', 'Admins_NoMfa', 'Admins_NotPhishingResistant', 'Active_NoMFA', 'CompliantMFAAuth', 'IncompliantMFAAuth', 'CompliantPasskeysAuth', 'IncompliantPasskeysAuth', 'OverProvisionedUsers', 'IncompliantUsers_LicenseMissing')
}
function Get-EpsIdentityRuleNumber {
    # PURE. The rule number of a stored report's settings (ConfigJson); none or not readable = 1 (a report from before 2.1.160)
    param([AllowNull()]$ConfigJson)
    $n = try { [int](("$ConfigJson" | ConvertFrom-Json -ErrorAction Stop).Rules) } catch { 0 }
    [math]::Max(1, $n)
}
function Get-EpsIdentityRuleChangedViews {
    # PURE. The views whose rule changed between two reports (-From the older one's number, -To the newer one's)
    param([int]$From, [int]$To)
    @(foreach ($k in @($script:EpsIdentityRuleChanges.Keys | Sort-Object)) { if ($k -gt $From -and $k -le $To) { $script:EpsIdentityRuleChanges[$k] } }) | Select-Object -Unique
}

function Get-EpsTenantServicePlanNames {
    <# PURE. 2.1.127 (TRUST-1 v2 point 9; build (3) review A: a DENY-list that defaults to licensed): the service plan names the
       tenant HAS - every plan of every subscribedSkus row, except a sku explicitly Deleted or a plan explicitly Disabled; any other
       or unknown status (Error, PendingInput, Suspended, Warning, a future value) counts as had, so a doubt never hides a missing
       right as "held". -Skus $null (the read failed) or no row at all = $null: unknown, never "none". #>
    param([AllowNull()][object[]]$Skus)
    if ($null -eq $Skus -or -not @($Skus | Where-Object { $_ }).Count) { return $null }   # (no sku row at all = doubt, never "nothing licensed")
    $n = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($s in @($Skus)) {
        if (-not $s) { continue }
        if ("$($s.capabilityStatus)" -eq 'Deleted') { continue }
        foreach ($p in @($s.servicePlans)) { if ($p -and "$($p.servicePlanName)" -and "$($p.provisioningStatus)" -ne 'Disabled') { [void]$n.Add("$($p.servicePlanName)") } }
    }
    , @($n)
}

function Test-EpsSourceUnlicensed {
    <# PURE. 2.1.127 (TRUST-1 v2 point 9): is -Source (exchange | intune) ABSENT BY DESIGN - the tenant has no service plan for it?
       Exchange Online: a plan named EXCHANGE_S_* / EXCHANGE_B_* / EXCHANGE_L_*; Intune: INTUNE_*. -PlanNames $null (not read) =
       $false: doubt is never "absent" (the missing-right path stays). #>
    param([Parameter(Mandatory)][ValidateSet('exchange', 'intune')][string]$Source, [AllowNull()][object[]]$PlanNames)
    if ($null -eq $PlanNames) { return $false }
    # (build (3) review A: + EXCHANGE_FOUNDATION_GOV and EOP_* - the safe direction: more names = licensed more often)
    $rx = if ($Source -eq 'exchange') { '^(EXCHANGE_(S|B|L)_|EXCHANGE_FOUNDATION_GOV|EOP_)' } else { '^INTUNE_' }
    -not @(@($PlanNames) | Where-Object { "$_" -match $rx }).Count
}

function Test-EpsRightApproved {
    # Is -Right in EPS's approved rights list (engine/rights/eps-rights.json) for an identity, "when" always? Never throws; an unreadable list = $true (fail closed, 2.1.105).
    # -When (2.1.105): the "when" values that count - 'feature' too for a feature right the caller's own feature needs (the
    # identity report runs = the feature that needs Exchange is on)
    param([Parameter(Mandatory)][string]$Right, [string]$Path = $script:EpsIdentityRightsPath, [string[]]$When = @('always'))   # $PSScriptRoot is empty in a parameter default (live 2026-11-10)
    # 2.1.105 review (TRUST-1, fail closed): a rights list that cannot be read never turns a 401/403 into "not applicable" -
    # unreadable = treated as APPROVED, so the run is partial (the image build checks the file is there: tools\eps-engine\Dockerfile)
    $j = $null
    try { if ("$Path".Trim()) { $j = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 30 } } catch { $j = $null }
    if ($null -eq $j) { return $true }
    $walk = { param($o) if ($o -is [System.Collections.IEnumerable] -and $o -isnot [string]) { foreach ($x in $o) { & $walk $x } } elseif ($o -is [pscustomobject]) { if ("$($o.right)" -eq $Right -and "$($o.when)" -in $When) { $script:__epsRightFound = $true }; foreach ($p in $o.PSObject.Properties) { & $walk $p.Value } } }
    $script:__epsRightFound = $false; & $walk $j; $f0 = [bool]$script:__epsRightFound; $script:__epsRightFound = $false
    $f0
}

function Get-EpsIntuneReadVerdict {
    # PURE. A 403 on the Intune devices: -Approved (the right is in the approved list) = a MISSING RIGHT, the run partial;
    # not approved = "not applicable" (the report runs without devices, said once).
    param([bool]$Approved)
    @{ Partial = $Approved; Kind = $(if ($Approved) { 'missing-right' } else { 'not-applicable' }) }
}

function Get-EpsExchangeReadVerdict {
    # PURE (2.1.105). A 401/403 on the Exchange recipients, the same TRUST-1 rule as the Intune read:
    # -Approved (Exchange.ManageAsApp is on the approved list for the feature that runs) = a MISSING RIGHT, the run partial
    # (the mailbox views would otherwise say "none" where the truth is unknown); not approved = not applicable.
    param([bool]$Approved)
    @{ Partial = $Approved; Kind = $(if ($Approved) { 'missing-right' } else { 'not-applicable' }) }
}

function Get-EpsIdentityAdminMap {
    <#
      IDREPORT-VALIDATE (owner 2026-11-09 "also looks wrong" on Admins without MFA = 0; the live check found the registration
      report's isAdmin missed 7 admins): who can reach a directory role - active AND eligible role assignments (PIM for
      Entra roles), a group principal expanded to its members (transitive). Rights the engine holds: RoleManagement.Read.
      Directory + GroupMember.Read.All. Not covered (said in the run note): members who are only ELIGIBLE for a role group
      through PIM for Groups - that needs PrivilegedEligibilitySchedule.Read.AzureADGroup (owner decision).
      Returns @{ Map = @{ userId = 'role, role' }; Note }. A read that fails leaves the map empty and says so.
    #>
    param([scriptblock]$Log = { param($l, $m) })
    $map = @{}; $note = $null
    try {
        $names = @{}; foreach ($d in @(Invoke-EpsGraph -Path 'roleManagement/directory/roleDefinitions?$select=id,displayName' -All)) { $names[[string]$d.id] = [string]$d.displayName }
        $rows = @(Invoke-EpsGraph -Path 'roleManagement/directory/roleAssignments?$select=principalId,roleDefinitionId' -All) +
                @(Invoke-EpsGraph -Path 'roleManagement/directory/roleEligibilitySchedules?$select=principalId,roleDefinitionId' -All)
        $add = { param($uid, $role) if (-not $map.ContainsKey($uid)) { $map[$uid] = [System.Collections.Generic.SortedSet[string]]::new() }; [void]$map[$uid].Add($role) }
        $groupMembers = @{}; $roleGroups = @{}; $unexpanded = [System.Collections.Generic.List[string]]::new()
        foreach ($r in $rows) {
            $pid0 = [string]$r.principalId; $role = $(if ($names[[string]$r.roleDefinitionId]) { $names[[string]$r.roleDefinitionId] } else { [string]$r.roleDefinitionId })
            # a principal is a user, a group (role-assignable) or a service principal: a group's members inherit the role
            # (cached per principal: each role group is expanded once per run)
            if (-not $groupMembers.ContainsKey($pid0)) {
                # a 404 = the principal is not a group (a user or a service principal); ANY OTHER failure = a role group whose
                # members are UNKNOWN (TRUST-1 point 3, 2.1.15): named in the note, never silently "nobody has the role"
                $groupMembers[$pid0] = try { @(Invoke-EpsGraph -Path "groups/$pid0/transitiveMembers/microsoft.graph.user?`$select=id" -All | ForEach-Object { [string]$_.id }) }
                                       catch { if ("$_" -notmatch '-> 404') { $unexpanded.Add("$pid0 ($role)") }; $null }
            }
            if ($null -ne $groupMembers[$pid0]) { if (-not $roleGroups[$pid0]) { $roleGroups[$pid0] = [System.Collections.Generic.List[string]]::new() }; $roleGroups[$pid0].Add($role); foreach ($u in $groupMembers[$pid0]) { & $add $u $role } } else { & $add $pid0 $role }
        }
        # PIM for Groups, as SecurityInsight does it (IdentityRoleFetcher.ps1 Get-SIRolesViaPimGroupChain): a user (or a group)
        # eligible / active for a group through PIM - nested chains walked, loop-safe - reaches the roles of every role group
        # on the chain. Needs PrivilegedEligibilitySchedule.Read.AzureADGroup + PrivilegedAssignmentSchedule.Read.AzureADGroup;
        # without them (403) the run says so and the rest stands.
        $pimNote = $null
        try {
            # IDREPORT-PIM400 (owner 2026-11-25, the Identity report: "PIM for Groups could not be read (... 400: The required
            # parameters GroupId or PrincipalId is missing.)"): Graph reads these schedules only BY GROUP (or by principal),
            # never for the whole tenant. So: per role group, and upward through nested groups - a group that is itself a
            # PIM member of a group on the chain is read the same way (each group once).
            # PIM-DELEGATION-1 (framework §12.28 point 3, 2.1.92): NO depth or group cap - the walk follows until no more
            # schedules, the cycle guard ($asked: each group read once) ends it; and a group OWNER (accessId 'owner', eligible
            # or active) is a path too - an owner can add members, so the owner reaches the group's chain.
            # Reads only; the rights are unchanged (the same two schedule reads carry both access kinds).
            $pim = @{}; $pimOwner = @{}; $isGroup = @{}
            $todo = [System.Collections.Generic.Queue[string]]::new(); foreach ($g in @($roleGroups.Keys)) { $todo.Enqueue([string]$g) }
            $asked = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            while ($todo.Count) {
                $g = $todo.Dequeue(); if (-not $asked.Add($g)) { continue }
                foreach ($kind in 'eligibilitySchedules', 'assignmentSchedules') {
                    foreach ($s in @(Invoke-EpsGraph -Path "identityGovernance/privilegedAccess/group/$($kind)?`$filter=groupId eq '$g'&`$select=principalId,groupId,accessId" -All)) {
                        $acc = "$($s.accessId)".ToLowerInvariant()
                        if ($acc -and $acc -notin 'member', 'owner') { continue }
                        $edges = if ($acc -eq 'owner') { $pimOwner } else { $pim }
                        $p = [string]$s.principalId; if (-not $edges[$p]) { $edges[$p] = [System.Collections.Generic.List[string]]::new() }; if (-not $edges[$p].Contains($g)) { $edges[$p].Add($g) }
                        # a principal that is a GROUP: its own PIM members reach this chain too - read it next
                        if (-not $isGroup.ContainsKey($p)) { $isGroup[$p] = $(if ($groupMembers.ContainsKey($p)) { $null -ne $groupMembers[$p] } else { try { [void](Invoke-EpsGraph -Path "groups/$($p)?`$select=id"); $true } catch { if ("$_" -match '-> 404') { $false } else { throw } } }) }
                        if ($isGroup[$p]) { $todo.Enqueue($p) }
                    }
                }
            }
            # the walk upward follows member AND owner hops (a group that owns a group on the chain reaches it too)
            $walk = $null
            $walk = { param([string[]]$gids, $seen, $found) foreach ($g in $gids) { if (-not $seen.Add($g)) { continue }; if ($roleGroups[$g]) { foreach ($x in $roleGroups[$g]) { [void]$found.Add($x) } }; if ($pim[$g]) { & $walk @($pim[$g]) $seen $found }; if ($pimOwner[$g]) { & $walk @($pimOwner[$g]) $seen $found } } }
            $viaPim = 0
            foreach ($p in @(@($pim.Keys) + @($pimOwner.Keys) | Select-Object -Unique)) {
                $found = [System.Collections.Generic.HashSet[string]]::new(); if ($pim[$p]) { & $walk @($pim[$p]) ([System.Collections.Generic.HashSet[string]]::new()) $found }
                # PIM-DELEGATION-1: a role reached ONLY as an owner of a group on the chain is said as such
                $foundOwner = [System.Collections.Generic.HashSet[string]]::new(); if ($pimOwner[$p]) { & $walk @($pimOwner[$p]) ([System.Collections.Generic.HashSet[string]]::new()) $foundOwner }
                $foundOwner.ExceptWith($found)
                if (-not $found.Count -and -not $foundOwner.Count) { continue }
                # the principal may itself be a group: its members get the chain's roles too
                $who = if ($groupMembers.ContainsKey($p) -and $null -ne $groupMembers[$p]) { $groupMembers[$p] } else { @(try { @(Invoke-EpsGraph -Path "groups/$p/transitiveMembers/microsoft.graph.user?`$select=id" -All | ForEach-Object { [string]$_.id }) } catch { $p }) }
                foreach ($u in $who) { foreach ($x in $found) { & $add $u "$x (eligible through PIM for Groups)" }; foreach ($x in $foundOwner) { & $add $u "$x (as owner of a group through PIM for Groups)" }; $viaPim++ }
            }
            $pimNote = "PIM for Groups read ($viaPim principal(s) reach a role through it)"
        } catch {
            $pimNote = $(if ("$_" -match '-> (401|403)') { 'a member who is only eligible for a role group through PIM for Groups is NOT seen: the engine needs PrivilegedEligibilitySchedule.Read.AzureADGroup and PrivilegedAssignmentSchedule.Read.AzureADGroup' } else { "PIM for Groups could not be read ($($_.Exception.Message))" })
        }
        & $Log 'Info' "$($map.Count) user(s) can reach a directory role (active or eligible, groups expanded); $pimNote"
        $note = "Admins: active and eligible directory role assignments, role groups expanded; $pimNote"
        if ($unexpanded.Count) {
            $u0 = "eps-src-0102: $($unexpanded.Count) role principal(s) could not be expanded ($(@($unexpanded | Select-Object -First 5) -join ', ')) - their members' Admin role is UNKNOWN in this report, not 'no role'"
            & $Log 'Warn' $u0; $note = "$note; $u0"
        }
    } catch { $map = @{}; $note = "the directory role assignments could not be read ($($_.Exception.Message)) - Admin falls back to the registration report's isAdmin" }
    $out = @{}; foreach ($k in $map.Keys) { $out[$k] = (@($map[$k]) -join ', ') }
    @{ Map = $out; Note = $note; Unexpanded = @($unexpanded) }
}

function Get-EpsLicenseDisplayNames {
    # skuId -> the product's display name, from Microsoft's published licensing CSV (as v1). Not reachable: an empty map,
    # the report then shows the part number instead - the run does not fail for a display name.
    param([string]$Uri = 'https://download.microsoft.com/download/e/3/e/e3e9faf2-f28b-490a-9ada-c6089a1fc5b0/Product%20names%20and%20service%20plan%20identifiers%20for%20licensing.csv', [scriptblock]$Log = { param($l, $m) })
    $map = @{}
    try {
        $csv = (Invoke-WebRequest -Uri $Uri -UseBasicParsing -TimeoutSec 60).Content
        if ($csv -is [byte[]]) { $csv = [Text.Encoding]::UTF8.GetString($csv) }
        # SEC-AUDIT-1 S11: a bounded, recognisable file only (it is Microsoft's, but it is fetched at run time)
        if ($csv.Length -gt 10MB) { throw "the file is $([math]::Round($csv.Length / 1MB)) MB - more than the 10 MB expected" }
        $head = ($csv.TrimStart([char]0xFEFF) -split "\r?\n", 2)[0]
        if ($head -notmatch '(^|,)"?GUID"?(,|$)' -or $head -notmatch 'Product_Display_Name') { throw 'the file does not have the GUID / Product_Display_Name columns' }
        foreach ($r in ($csv.TrimStart([char]0xFEFF) | ConvertFrom-Csv)) { if ($r.GUID -and -not $map.ContainsKey($r.GUID)) { $map[[string]$r.GUID] = [string]$r.Product_Display_Name } }
    } catch { & $Log 'Warn' "the licence display names could not be read ($($_.Exception.Message)) - part numbers are shown instead" }
    $map
}

function ConvertFrom-EpsGraphDate($v) {
    # Graph's ISO text (or a [datetime] ConvertFrom-Json made of it) -> UTC [datetime], or $null
    if ($null -eq $v -or "$v" -eq '') { return $null }
    if ($v -is [datetime]) { return $v.ToUniversalTime() }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$d)) { return $d }
    $null
}

function Get-EpsDevicePlatform([string]$OperatingSystem, [string]$Model) {
    if ($OperatingSystem -match 'Android') { return 'Android' }
    if ($OperatingSystem -match 'Windows') { return 'Windows' }
    if ($OperatingSystem -match 'iPadOS') { return 'iPad' }
    if ($OperatingSystem -match 'iOS') { if ($Model -match 'iPad') { return 'iPad' } else { return 'iPhone' } }
    $null
}

function Get-EpsMfaStrength([string]$Methods, [bool]$Known) {
    # the strongest method registered: Phishing-resistant (passkey / FIDO2 / Windows Hello for Business) > App (Authenticator,
    # OTP) > Phone / mail only > None; Unknown = no registration row for the user (e.g. a guest the report does not cover)
    if (-not $Known) { return 'Unknown' }
    if ($Methods -match 'passKey|fido2|windowsHello') { return 'Phishing-resistant' }
    if ($Methods -match 'microsoftAuthenticator|softwareOneTimePasscode|hardwareOneTimePasscode') { return 'App' }
    if ($Methods -match 'mobilePhone|officePhone|alternateMobilePhone|email') { return 'Phone or mail only' }
    'None'
}

function Get-EpsSignInRecency($Last, [datetime]$NowUtc) {
    if (-not $Last) { return 'Never' }
    $d = ($NowUtc - $Last).TotalDays
    if ($d -le 30) { return '0-30 days' }; if ($d -le 90) { return '31-90 days' }; if ($d -le 365) { return '91-365 days' }
    'Over a year'
}

function Test-EpsLikeAny([string]$Value, [object[]]$Patterns) {
    if (-not $Value) { return $false }
    foreach ($p in $Patterns) { if ($Value -like $p) { return $true } }
    $false
}

function Get-EpsLicenseVerdict {
    # B1-B4: a fresh verdict per user. @{ Minimum (label or $null); HasMinimum ($true/$false/$null); OverProvisioned }
    param([string]$Classification, [string[]]$SkuPartNumbers = @(), [string[]]$ServicePlanIds = @(), [object[]]$Rules = @())
    $rule = $Rules | Where-Object { Test-EpsLikeAny $Classification @($_.classifications) } | Select-Object -First 1
    if (-not $rule) { return @{ Minimum = $null; HasMinimum = $null; OverProvisioned = $null } }
    $min = $rule.minimum
    $needs = @($min.skuPartNumbers).Count -or @($min.servicePlanIds).Count
    $has = if (-not $needs) { $null } else {
        [bool](@($SkuPartNumbers | Where-Object { $_ -in @($min.skuPartNumbers) }).Count -or @($ServicePlanIds | Where-Object { $_ -in @($min.servicePlanIds) }).Count)
    }
    $over = if (@($rule.overProvisioned).Count) { [bool]@($SkuPartNumbers | Where-Object { $_ -in @($rule.overProvisioned) }).Count } else { $null }
    @{ Minimum = $(if ($needs) { [string]$min.label } else { 'none (no licence needed)' }); HasMinimum = $has; OverProvisioned = $over }
}

function ConvertTo-EpsIdentityRows {
    <#
    .SYNOPSIS
        The correlation (pure): one row per user in v1's columns and order, plus the Devices rows. Returns
        @{ Users; Devices; Notes }. -NowUtc fixes "now" for tests.
    #>
    param([Parameter(Mandatory)][hashtable]$Sources, [Parameter(Mandatory)]$Config, [datetime]$NowUtc = [datetime]::UtcNow)
    $notes = [System.Collections.Generic.List[string]]::new()
    foreach ($n in @($Sources.Notes)) { if ($n) { $notes.Add([string]$n) } }   # what the collection could not read
    $cutoff = $NowUtc.AddDays(-$Config.DeviceCountWindowDays)

    # registration details by object id (B6)
    $reg = @{}; foreach ($r in @($Sources.Registration)) { if ($r.id) { $reg[[string]$r.id] = $r } }

    # device counts per user (only devices synced inside the window count; the Devices list keeps every device)
    $counts = @{}; $deviceRows = [System.Collections.Generic.List[object]]::new()
    foreach ($d in @($Sources.Devices)) {
        $platform = Get-EpsDevicePlatform $d.operatingSystem $d.model
        $owner = if ($d.managedDeviceOwnerType -eq 'company') { 'Corp' } elseif ($d.managedDeviceOwnerType) { 'Personal' } else { $null }
        $sync = ConvertFrom-EpsGraphDate $d.lastSyncDateTime
        $upn = [string]$d.userPrincipalName
        if ($platform -and $owner -and $upn -and $sync -and $sync -ge $cutoff) {
            $k = $upn.ToLowerInvariant(); if (-not $counts.ContainsKey($k)) { $counts[$k] = @{} }
            $b = "DeviceCount_${platform}_$owner"; $counts[$k][$b] = 1 + [int]$counts[$k][$b]
        }
        $row = [ordered]@{
            Id = $d.id; UserPrincipalName = $d.userPrincipalName; UserDisplayName = $d.userDisplayName; DeviceName = $d.deviceName
            ManagedDeviceOwnerType = $d.managedDeviceOwnerType; OwnershipNormalized = $owner; OperatingSystem = $d.operatingSystem; OSVersion = $d.osVersion
            Model = $d.model; Manufacturer = $d.manufacturer; SerialNumber = $d.serialNumber; JoinType = $d.joinType; DeviceEnrollmentType = $d.deviceEnrollmentType
            ManagementState = $d.managementState; ManagementAgent = $d.managementAgent; ComplianceState = $d.complianceState
            DeviceCategoryDisplayName = $d.deviceCategoryDisplayName; LastSyncDateTime = $(if ($sync) { $sync.ToString('yyyy-MM-ddTHH:mm:ss') })
            EnrolledDateTime = $(if ($e = ConvertFrom-EpsGraphDate $d.enrolledDateTime) { $e.ToString('yyyy-MM-ddTHH:mm:ss') }); AzureAdDeviceId = $d.azureADDeviceId
            EmailAddress = $d.emailAddress; PhoneNumber = $d.phoneNumber; WiFiMacAddress = $d.wiFiMacAddress; EthernetMacAddress = $d.ethernetMacAddress
            PlatformNormalized = $(if ($platform) { $platform } else { $d.operatingSystem })
            CountSyncWindowDays = $Config.DeviceCountWindowDays; CountSyncCutoffUtc = $cutoff.ToString('yyyy-MM-ddTHH:mm:ssZ')
        }
        # v1 added every other property Graph returned, flattened to text
        foreach ($p in $d.PSObject.Properties) {
            $n = $p.Name.Substring(0, 1).ToUpperInvariant() + $p.Name.Substring(1)
            if ($n -like '@odata*' -or $row.Contains($n) -or $row.Contains($p.Name)) { continue }
            $row[$n] = ConvertTo-EpsCellText $p.Value
        }
        $deviceRows.Add([pscustomobject]$row)
    }

    $exclude = @($Config.ExcludeObjects)
    $haveAd = $null -ne $Sources.AdUsers
    if (-not $haveAd) { $notes.Add('no AD snapshot (no hybrid worker, or it has not read AD yet): the AD_* columns are empty and AD-only sign-ins are not seen') }
    $badHire = 0
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($u in @($Sources.Users)) {
        if ((Test-EpsLikeAny $u.displayName $exclude) -or (Test-EpsLikeAny $u.userPrincipalName $exclude)) { continue }
        $ext = $u.onPremisesExtensionAttributes
        $tagVal = @{}; foreach ($t in $Config.Tags) { $tagVal[$t.Column] = [string]$ext.($t.Attribute) }
        $cls = $tagVal['UserClassification']
        $ad = if ($haveAd -and $u.onPremisesSyncEnabled -and $u.onPremisesSecurityIdentifier) { $Sources.AdUsers[[string]$u.onPremisesSecurityIdentifier] }
        $a = $reg[[string]$u.id]
        $dn = [string]$u.onPremisesDistinguishedName
        $ouMatch = { param($rx) [bool]($rx -and $dn -and $dn -match $rx) }
        $parts = @($u.assignedLicenses | ForEach-Object { $Sources.Skus[[string]$_.skuId] } | Where-Object { $_ } | Sort-Object -Unique)
        $plans = @($u.assignedPlans | Where-Object { $_.capabilityStatus -ne 'Deleted' } | ForEach-Object { [string]$_.servicePlanId })
        $names = @($u.assignedLicenses | ForEach-Object { $s = [string]$_.skuId; if ($Sources.SkuNames -and $Sources.SkuNames[$s]) { $Sources.SkuNames[$s] } elseif ($Sources.Skus[$s]) { $Sources.Skus[$s] } else { $s } } | Sort-Object -Unique)
        $lic = Get-EpsLicenseVerdict -Classification $cls -SkuPartNumbers $parts -ServicePlanIds $plans -Rules $Config.LicenseRules
        $dc = $counts[([string]$u.userPrincipalName).ToLowerInvariant()]; if (-not $dc) { $dc = @{} }
        $hireText = [string]$ext.($Config.HireDateAttribute); $hire = $null
        if ($hireText) { $hire = ConvertFrom-EpsGraphDate $hireText; if (-not $hire) { $badHire++ } }   # B8
        $row = [ordered]@{
            Id = $u.id; GivenName = $u.givenName; SurName = $u.surname; UserPrincipalName = $u.userPrincipalName; DisplayName = $u.displayName
            Description_AD = $(if ($ad) { $ad.Description }); AccountEnabled = [bool]$u.accountEnabled
        }
        foreach ($t in $Config.Tags) { $row[$t.Column] = $tagVal[$t.Column] }
        $row.CompanyName = $u.companyName; $row.Mail = $u.mail; $row.UserType = $u.userType
        # IDREPORT-VALIDATE: the registration report's isAdmin missed admins (role groups, eligible roles) - an admin is also
        # anyone who can reach a directory role (Get-EpsIdentityAdminMap, read once per run, cached per principal)
        $row.IsAdmin = [bool]($a.isAdmin -eq $true -or ($Sources.Admins -and $Sources.Admins.ContainsKey([string]$u.id)))
        $row.MailType = $(if ($Sources.Recipients) { $Sources.Recipients[[string]$u.id] })
        $row.DefaultMfaMethod = $(if ($a.defaultMfaMethod) { $a.defaultMfaMethod } else { $a.userPreferredMethodForSecondaryAuthentication })   # beta has defaultMfaMethod (v1.0 had not); the fallback stays (IDREPORT-VALIDATE)
        $row.MethodsRegistered = $(if ($a) { @($a.methodsRegistered) -join ',' })
        foreach ($f in 'isMfaCapable', 'isMfaRegistered', 'isPasswordlessCapable', 'isSsprCapable', 'isSsprEnabled', 'isSsprRegistered', 'isSystemPreferredAuthenticationMethodEnabled') { $row[$f.Substring(0, 1).ToUpperInvariant() + $f.Substring(1)] = $a.$f }
        $row.AuthMethodsLastUpdatedDateTime = $(if ($x = ConvertFrom-EpsGraphDate $a.lastUpdatedDateTime) { $x })
        $row.HireDate = $hireText
        $row.HireDateValid = $(if ($hireText) { [bool]$hire })
        $row.Cloud_LastSignInDateTime = ConvertFrom-EpsGraphDate $u.signInActivity.lastSignInDateTime
        $row.Cloud_LastNonInteractiveSignInDateTime = ConvertFrom-EpsGraphDate $u.signInActivity.lastNonInteractiveSignInDateTime
        # 2.1.160: the two dates above are the last ATTEMPT, also a failed one; this one is the last sign-in that succeeded (Microsoft keeps
        # it since December 2023). The same property (signInActivity), the same right (AuditLog.Read.All)
        $row.Cloud_LastSuccessfulSignInDateTime = ConvertFrom-EpsGraphDate $u.signInActivity.lastSuccessfulSignInDateTime
        $row.AD_LastSignInDateTime = $(if ($ad) { ConvertFrom-EpsGraphDate $ad.LastLogon })
        $row.AD_Enabled = $(if ($ad) { $ad.Enabled }); $row.AD_LockedOut = $(if ($ad) { $ad.LockedOut })
        $row.AD_CannotChangePassword = $(if ($ad) { $ad.CannotChangePassword })
        $row.AD_AccountExpirationDate = $(if ($ad) { ConvertFrom-EpsGraphDate $ad.AccountExpires })
        $row.AD_OnPremisesSyncEnabled = $u.onPremisesSyncEnabled
        $row.Cloud_PasswordPolicies = $u.passwordPolicies
        $row.AD_PasswordNeverExpires = $(if ($ad) { $ad.PasswordNeverExpires })
        $row.UserIsADValidated = & $ouMatch $Config.AdOuUser
        $row.ServiceAccountIsADValidated = & $ouMatch $Config.AdOuServiceAccount
        $row.SharedUserIsADValidated = & $ouMatch $Config.AdOuSharedUser
        $row.SharedMailboxIsADValidated = & $ouMatch $Config.AdOuSharedMailbox
        $row.UserIsCloudValidated = [bool]($u.mobilePhone -and $u.department -and $u.usageLocation)
        $row.IsLicenseOverProvisioned = $lic.OverProvisioned; $row.HasMinimumNeededLicense = $lic.HasMinimum; $row.MinimumPlanNeeded = $lic.Minimum
        $row.ADDN = $dn; $row.UserLicenseList = $names -join ','
        # the licences as part numbers and, per licence, the service plans switched off for this user (Pro licence
        # optimisation reads these; 'PART:planName|planName;PART2:...')
        $row.SkuPartNumbers = $parts -join ','
        $row.SkuDisabledPlans = @(foreach ($al in @($u.assignedLicenses)) { $pn = $Sources.Skus[[string]$al.skuId]; if ($pn) { "${pn}:" + (@(@($al.disabledPlans) | Where-Object { $_ } | ForEach-Object { $x = [string]$_; if ($Sources.PlanNames -and $Sources.PlanNames[$x]) { $Sources.PlanNames[$x] } else { $x } }) -join '|') } }) -join ';'
        foreach ($p in $script:EpsIdPlatforms) { foreach ($o in 'Corp', 'Personal') { $row["DeviceCount_${p}_$o"] = [int]$dc["DeviceCount_${p}_$o"] } }
        $row.Device_SmartPhoneActive = ($row.DeviceCount_iPhone_Corp + $row.DeviceCount_iPhone_Personal + $row.DeviceCount_Android_Corp + $row.DeviceCount_Android_Personal) -gt 0
        $row.Device_SmartPhoneActive_CorpOnly = ($row.DeviceCount_iPhone_Corp + $row.DeviceCount_Android_Corp) -gt 0
        # new in v2 (the gap views and the pivots): how strong the registered methods are, how recent the last sign-in attempt is
        $row.CreatedDateTime = ConvertFrom-EpsGraphDate $u.createdDateTime
        $row.MfaStrength = Get-EpsMfaStrength $row.MethodsRegistered $(if ($a) { $true } else { $false })
        $last = @($row.Cloud_LastSignInDateTime, $row.Cloud_LastNonInteractiveSignInDateTime, $row.Cloud_LastSuccessfulSignInDateTime, $row.AD_LastSignInDateTime | Where-Object { $_ } | Sort-Object -Descending)[0]
        $row.LastSignInAny = $last
        $row.SignInRecency = Get-EpsSignInRecency $last $NowUtc
        $rows.Add([pscustomobject]$row)
    }
    Set-EpsIdentitySharedMailboxReason -Rows $rows
    if (-not (Test-EpsIdentitySuccessRead -Rows $rows) -and @($rows | Where-Object { $_.Cloud_LastSignInDateTime } | Select-Object -First 1).Count) { $notes.Add('Microsoft gave no date of a last successful sign-in for any account: the list "Only failed attempts in 90 days" is empty because this is not known') }
    if ($badHire) { $notes.Add("$badHire user(s) have a hire date in $($Config.HireDateAttribute) that is not a date - counted as 'no hire date' (shown in Active_NoMFA)") }
    @{ Users = @($rows | Sort-Object DisplayName, UserPrincipalName); Devices = @($deviceRows | Sort-Object UserPrincipalName, DeviceName); Notes = $notes.ToArray() }   # B9
}

function Set-EpsIdentitySharedMailboxReason {
    # 2.1.160: why an account counts as a shared mailbox, in words, on its own row (column SharedMailboxReason; empty = it does not). Run
    # again after a held mailbox type was put back on the rows (Set-EpsIdentityCarriedParts)
    param([object[]]$Rows = @())
    $tags = @(Get-EpsPersonaTagValues 'Shared-Mail-Users' -WithSource)
    foreach ($r in $Rows) {
        $c0 = "$($r.UserClassification)"
        $why = @($(if ($r.MailType -eq 'SharedMailbox') { 'Exchange says it is a shared mailbox' }), $(if ($c0 -like '*SharedMailbox*' -or $c0 -in $tags) { "its Classification tag is $c0" }) | Where-Object { $_ }) -join '; '
        $r | Add-Member -NotePropertyName SharedMailboxReason -NotePropertyValue $(if ($why) { $why }) -Force
    }
}

function Test-EpsIdentitySuccessRead {
    # PURE. Did Microsoft give the last successful sign-in at all? No date on any account = the field was not given, and then an empty
    # date says nothing about one account
    param([object[]]$Rows = @())
    foreach ($r in $Rows) { if ($r.Cloud_LastSuccessfulSignInDateTime) { return $true } }
    $false
}

function ConvertTo-EpsCellText($v) {
    if ($null -eq $v) { return $null }
    if ($v -is [string] -or $v -is [ValueType]) { if ($v -is [datetime]) { return $v.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss') }; return $v }
    if ($v -is [array]) { return (@($v | ForEach-Object { ConvertTo-EpsCellText $_ }) -join '; ') }
    try { $v | ConvertTo-Json -Compress -Depth 10 } catch { "$v" }
}

function Get-EpsIdentityViewHelpers {
    # the helpers the views' tests share - passed IN ($C.H): a test runs long after the catalog function returned, so it
    # cannot see that function's variables
    $adSynced = 'Internal_User_AD_Synced*', 'External_User_AD_Synced*', 'Internal_Developer_AD_Synced*', 'External_Developer_AD_Synced*', 'NonManaged_User_AD_Synced*'
    $isGuest = { param($r) "$($r.UserClassification)" -like '*Guest*' -or $r.UserType -eq 'Guest' }
    $isMailboxOnly = { param($r) $r.MailType -in 'SharedMailbox', 'RoomMailbox', 'EquipmentMailbox' -or "$($r.UserClassification)" -like '*SharedMailbox*' }
    $quiet = { param($r, $days, $C) $d = $C.Now.AddDays(-$days); foreach ($x in $r.AD_LastSignInDateTime, $r.Cloud_LastSignInDateTime, $r.Cloud_LastNonInteractiveSignInDateTime, $r.Cloud_LastSuccessfulSignInDateTime) { if ($x -and $x -ge $d) { return $false } }; $true }   # IDREPORT-VALIDATE: non-interactive sign-ins count too (tom@ was listed with one 2026-10-09)
    $oldEnough = { param($r, $days, $C) -not $r.CreatedDateTime -or $r.CreatedDateTime -lt $C.Now.AddDays(-$days) }
    # 2.1.160: the two "no sign-in" lists hold EVERY persona (admins, service accounts, shared device accounts and accounts without a
    # tag were missing, and nothing said so). Left out, and said on the page: guests (own list), mailbox accounts, break-glass accounts
    $unused = { param($r, $days, $minAge, $C)
        $c0 = "$($r.UserClassification)"
        if (-not $r.AccountEnabled -or (& $C.H.isGuest $r) -or $c0 -match '(Shared|Room|Equipment)Mailbox' -or $c0 -in $C.H.breakGlass -or -not (& $C.H.oldEnough $r $minAge $C)) { return $false }
        & $C.H.quiet $r $days $C }
    # only failed attempts: somebody tried by hand in the window and no sign-in is known to have succeeded in it. A recent sign-in by an
    # app may have succeeded (Microsoft's pages disagree on whether the successful date covers it) = not listed
    $onlyFailed = { param($r, $days, $C) $d = $C.Now.AddDays(-$days)
        if (-not $C.SuccessRead -or -not $r.Cloud_LastSignInDateTime -or $r.Cloud_LastSignInDateTime -lt $d) { return $false }
        foreach ($x in $r.Cloud_LastSuccessfulSignInDateTime, $r.Cloud_LastNonInteractiveSignInDateTime, $r.AD_LastSignInDateTime) { if ($x -and $x -ge $d) { return $false } }
        $true }
    $mfaUser = { param($r) "$($r.UserAuthMethodType)" -like '*MFA' -and "$($r.UserAuthMethodType)" -notlike '*Guest*' }
    $strong = { param($r) $r.MethodsRegistered -match 'microsoftAuthenticatorPush' -or $r.MethodsRegistered -match 'windowsHello' }
    # 2.1.160: which passkey counts for which level is the registration waves' own rule (Test-EpsArwKindMatch): device-bound = a
    # device-bound passkey only; synced allowed = any passkey. The registration report gives names, the rule wants a passkey type
    if (-not (Get-Command Test-EpsArwKindMatch -CommandType Function -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'EPS-AuthRegWaves.ps1') }
    $kindMatch = (Get-Command Test-EpsArwKindMatch -CommandType Function).ScriptBlock
    $hasPasskey = { param($r, $kind, $C)
        foreach ($n in "$($r.MethodsRegistered)" -split ',') {
            $t = if ($n -match '^(fido2|passKeyDeviceBound)') { 'deviceBound' } elseif ($n -match '^passKey.*synced') { 'synced' } elseif ($n -match '^passKey') { '' } else { $null }
            if ($null -ne $t -and (& $C.H.kindMatch @{ passkeyType = $t } $kind)) { return $true }
        }
        $false }
    # the level an Authentication tag asks for ('' = no passkey). FIDO is the older name; its policy names security keys, so device-bound
    $passkeyLevel = { param($r) $x = "$($r.UserAuthMethodType)"; if ($x -like '*FIDO' -or $x -like '*PasskeyDeviceBound') { 'PasskeyDeviceBound' } elseif ($x -like '*PasskeySynced') { 'PasskeySynced' } else { '' } }
    # an MFA user is in order with a passkey alone; without one: registered for MFA and SSPR, with Authenticator push or Windows Hello
    $mfaOk = { param($r, $C) (& $C.H.hasPasskey $r 'PasskeySynced' $C) -or ($r.IsMfaRegistered -eq $true -and $r.IsSsprRegistered -eq $true -and (& $C.H.strong $r)) }
    $sharedMailboxTag = { param($r) "$($r.SharedMailboxReason)" -like '*Classification tag*' }
    $noMfaCandidate = { param($r, [switch]$NotKnown) $x = "$($r.UserAuthMethodType)"; $r.AccountEnabled -and $x -notlike '*Guest*' -and $x -notlike '*_FIDO' -and $x -notlike '*_Passkey*' -and $x -notlike '*_Pwd' -and $x -notlike '*_WHfB' -and ($NotKnown -or $r.IsMfaRegistered -eq $false) }   # IDREPORT-VALIDATE: was DefaultMfaMethod -like '*none*', a field Graph v1.0 never returned - the view could never fire. A user with NO registration row is unknown, never 'no MFA' (as SI)
    @{ breakGlass = @(Get-EpsPersonaTagValues 'BreakGlassAccounts' -WithSource); oldEnough = $oldEnough; kindMatch = $kindMatch; hasPasskey = $hasPasskey; passkeyLevel = $passkeyLevel; mfaOk = $mfaOk; sharedMailboxTag = $sharedMailboxTag; unused = $unused; onlyFailed = $onlyFailed; adSynced = $adSynced; isGuest = $isGuest; isMailboxOnly = $isMailboxOnly; quiet = $quiet; mfaUser = $mfaUser; strong = $strong; noMfaCandidate = $noMfaCandidate }
}
function Get-EpsIdentityViewCatalog {
    <#
    .SYNOPSIS
        The views (owner 2026-10-31: "make lots of relevant views", "that shows gaps", "similar to excel pivots"). Each one:
        Name (stable id; v1's sheet names kept), Group (the page's sections), Kind (User | Device), Severity (High | Medium |
        Low | Info for a gap; '' for a plain list), Title, What (what it means), Fix (how to close it), Columns (the grid's
        default columns; every column can be added), V1 (one of v1's sheets), Test (the filter: param($r, $C)).
        $C = @{ Now; Config; H; SuccessRead } - the run's "now", settings, the shared helpers (Get-EpsIdentityViewHelpers)
        and whether Microsoft gave the last successful sign-in (Test-EpsIdentitySuccessRead).
    #>
    $u0 = 'DisplayName', 'UserPrincipalName', 'UserClassification', 'UserAuthMethodType', 'AccountEnabled'
    $s0 = 'Cloud_LastSignInDateTime', 'Cloud_LastNonInteractiveSignInDateTime', 'Cloud_LastSuccessfulSignInDateTime', 'AD_LastSignInDateTime'
    $d0 = 'DeviceName', 'UserPrincipalName', 'PlatformNormalized', 'OwnershipNormalized', 'ComplianceState', 'LastSyncDateTime'
    $V = {
        param($Name, $Group, $Kind, $Severity, $Title, $What, $Fix, $Columns, $Test, [switch]$V1, $Known, $NotKnown)
        # $Known (2.1.160): the rows whose answer does not need the held part (a tag says it) - they stay in the view when that source was not read
        # $NotKnown (2.1.160): who this check is about, for a view that says somebody has no method. An account the registration report has no row for
        # is in no such list; the view says how many of them are not known (Get-EpsIdentityViewNotKnown)
        [pscustomobject]@{ Name = $Name; Group = $Group; Kind = $Kind; Severity = $Severity; Title = $Title; What = $What; Fix = $Fix; Columns = @($Columns); V1 = [bool]$V1; Test = $Test; Known = $Known; NotKnown = $NotKnown }
    }
    @(
        # ---- the lists ----
        & $V 'Users_ALL' 'Lists' 'User' '' 'All users' 'Every user with every column.' '' ($u0 + 'MailType', 'MfaStrength', 'SignInRecency', 'UserLicenseList') { param($r, $C) $true } -V1
        & $V 'Devices' 'Lists' 'Device' '' 'All devices (Intune)' 'Every Intune managed device. The per-user device counts only count devices synced in the device window.' '' $d0 { param($r, $C) $true } -V1

        # ---- MFA and authentication ----
        & $V 'Admins_NoMfa' 'MFA and authentication' 'User' 'High' 'Admins without MFA' 'Users with an admin role who are not registered for MFA.' 'Register MFA for each admin now (Temporary Access Pass + a passkey); until then they are one password away from a tenant takeover.' ($u0 + 'IsAdmin', 'IsMfaRegistered', 'MethodsRegistered') { param($r, $C) $r.IsAdmin -eq $true -and $r.AccountEnabled -and $r.IsMfaRegistered -ne $true -and $r.MfaStrength -ne 'Unknown' } -NotKnown { param($r, $C) $r.IsAdmin -eq $true -and $r.AccountEnabled }
        & $V 'Admins_NotPhishingResistant' 'MFA and authentication' 'User' 'High' 'Admins without phishing-resistant MFA' 'Enabled admins without a passkey, FIDO2 key or Windows Hello for Business.' 'Give every admin a passkey (or FIDO2 key) and require phishing-resistant MFA for admin roles in Conditional Access.' ($u0 + 'IsAdmin', 'MfaStrength', 'MethodsRegistered') { param($r, $C) $r.IsAdmin -eq $true -and $r.AccountEnabled -and $r.MfaStrength -notin 'Phishing-resistant', 'Unknown' } -NotKnown { param($r, $C) $r.IsAdmin -eq $true -and $r.AccountEnabled }
        & $V 'Admins_MethodsNotKnown' 'MFA and authentication' 'User' 'Medium' 'Admins: sign-in methods not known' 'Enabled admins that Microsoft''s report on registered sign-in methods has no line for. They can be fine or have no MFA at all: nobody knows until somebody looks. They are not in the two lists of admins above.' 'Open each account in Microsoft Entra and look at Authentication methods. The report can be late: an admin who was just made is often there after the next run.' ($u0 + 'IsAdmin', 'MfaStrength', 'CreatedDateTime') { param($r, $C) $r.IsAdmin -eq $true -and $r.AccountEnabled -and $r.MfaStrength -eq 'Unknown' }
        & $V 'Active_NoMFA' 'MFA and authentication' 'User' 'High' 'Active without MFA' 'Enabled users (not guests, not passkey / FIDO / password-only / WHfB tagged) who are not registered for MFA - except new hires starting after the grace period.' 'Have them register MFA; if they cannot, check their Authentication tag.' ($u0 + 'DefaultMfaMethod', 'HireDate', 'HireDateValid', 'SignInRecency') {
            param($r, $C) if (-not (& $C.H.noMfaCandidate $r)) { return $false }
            $h = if ($r.HireDateValid) { ConvertFrom-EpsGraphDate $r.HireDate }; -not $h -or $h -lt $C.Now.Date.AddDays($C.Config.NewHireGraceDays) } -V1 -NotKnown { param($r, $C) & $C.H.noMfaCandidate $r -NotKnown }
        & $V 'ActiveNoMFACorpSmartDevice' 'MFA and authentication' 'User' 'High' 'No MFA, but a company smartphone' 'Enabled users (no mailbox, or a user mailbox / mail user) who are not registered for MFA, with a company iPhone or Android synced in the device window - they can register Authenticator today.' 'Ask them to register the Authenticator app on their company phone.' ($u0 + 'DefaultMfaMethod', 'DeviceCount_iPhone_Corp', 'DeviceCount_Android_Corp') { param($r, $C) $r.AccountEnabled -and (-not $r.MailType -or $r.MailType -in 'MailUser', 'UserMailbox') -and "$($r.DefaultMfaMethod)" -like '*none*' -and $r.Device_SmartPhoneActive_CorpOnly } -V1 -NotKnown { param($r, $C) $r.AccountEnabled -and (-not $r.MailType -or $r.MailType -in 'MailUser', 'UserMailbox') -and $r.Device_SmartPhoneActive_CorpOnly }
        & $V 'Mfa_WeakMethodsOnly' 'MFA and authentication' 'User' 'Medium' 'MFA by phone or mail only' 'Enabled users whose only registered methods are SMS, voice or e-mail - the methods SIM swap and phishing defeat.' 'Move them to the Authenticator app or a passkey, then disable SMS / voice in the authentication methods policy.' ($u0 + 'MfaStrength', 'MethodsRegistered') { param($r, $C) $r.AccountEnabled -and $r.MfaStrength -eq 'Phone or mail only' }
        & $V 'Mfa_NotCapable' 'MFA and authentication' 'User' 'Medium' 'Cannot do MFA' 'Enabled user accounts (not guests, not shared / room mailboxes) with no method that can satisfy MFA.' 'Register a method, or tag the account for what it is (service account, shared mailbox) so the right policy applies.' ($u0 + 'IsMfaCapable', 'MethodsRegistered', 'MailType') { param($r, $C) $r.AccountEnabled -and $r.IsMfaCapable -eq $false -and -not (& $C.H.isGuest $r) -and -not (& $C.H.isMailboxOnly $r) } -NotKnown { param($r, $C) $r.AccountEnabled -and -not (& $C.H.isGuest $r) -and -not (& $C.H.isMailboxOnly $r) }
        & $V 'CompliantMFAAuth' 'MFA and authentication' 'User' 'Info' 'MFA users - compliant' 'MFA-tagged users (not guests) with a passkey, or registered for MFA and SSPR with Authenticator push or Windows Hello.' '' ($u0 + 'IsMfaRegistered', 'IsSsprRegistered', 'MethodsRegistered') { param($r, $C) (& $C.H.mfaUser $r) -and (& $C.H.mfaOk $r $C) } -V1
        & $V 'IncompliantMFAAuth' 'MFA and authentication' 'User' 'Medium' 'MFA users - not compliant' 'MFA-tagged users (not guests) without a passkey who are not registered for MFA, not for SSPR, or have neither Authenticator push nor Windows Hello.' 'Have them register a passkey, or complete the combined registration (Authenticator + SSPR).' ($u0 + 'IsMfaRegistered', 'IsSsprRegistered', 'MethodsRegistered') { param($r, $C) $r.AccountEnabled -and (& $C.H.mfaUser $r) -and $r.MfaStrength -ne 'Unknown' -and -not (& $C.H.mfaOk $r $C) } -V1 -NotKnown { param($r, $C) $r.AccountEnabled -and (& $C.H.mfaUser $r) }   # B7
        & $V 'CompliantPasskeysAuth' 'MFA and authentication' 'User' 'Info' 'Passkey users - compliant' 'Users whose Authentication tag asks for a passkey and who have one of that kind. PasskeyDeviceBound and FIDO: a passkey that stays on one device or a security key. PasskeySynced: any passkey.' '' ($u0 + 'MethodsRegistered') { param($r, $C) $k = & $C.H.passkeyLevel $r; $k -and (& $C.H.hasPasskey $r $k $C) } -V1
        & $V 'IncompliantPasskeysAuth' 'MFA and authentication' 'User' 'High' 'Passkey users without a passkey' 'Enabled users whose Authentication tag asks for a passkey and who have none of that kind - the policy for them expects one. PasskeyDeviceBound and FIDO: a passkey that stays on one device or a security key. PasskeySynced: any passkey.' 'Issue a Temporary Access Pass and have them register a passkey.' ($u0 + 'MethodsRegistered') { param($r, $C) $k = & $C.H.passkeyLevel $r; $k -and $r.AccountEnabled -and $r.MfaStrength -ne 'Unknown' -and -not (& $C.H.hasPasskey $r $k $C) } -V1 -NotKnown { param($r, $C) $r.AccountEnabled -and (& $C.H.passkeyLevel $r) }
        & $V 'Sspr_NotRegistered' 'MFA and authentication' 'User' 'Low' 'SSPR on, not registered' 'Enabled users who may reset their own password but have not registered for it - they call the help desk instead.' 'Use the registration campaign (or combined registration) to collect it.' ($u0 + 'IsSsprEnabled', 'IsSsprRegistered') { param($r, $C) $r.AccountEnabled -and -not (& $C.H.isGuest $r) -and $r.IsSsprEnabled -eq $true -and $r.IsSsprRegistered -ne $true }
        & $V 'SystemPreferredMfa_Off' 'MFA and authentication' 'User' 'Low' 'System-preferred MFA off' 'MFA-registered users for whom Entra does not pick the strongest method at sign-in.' 'Enable system-preferred MFA in the authentication methods policy.' ($u0 + 'IsSystemPreferredAuthenticationMethodEnabled', 'DefaultMfaMethod') { param($r, $C) $r.IsMfaRegistered -eq $true -and $r.IsSystemPreferredAuthenticationMethodEnabled -eq $false }

        # ---- sign-in and lifecycle ----
        & $V 'ActiveLastSign90DaysOrNoSignIn' 'Sign-in and lifecycle' 'User' 'Medium' 'No sign-in for 90 days' 'Enabled accounts where nobody has even tried to sign in, in the cloud or in AD, in the inactive period (Settings, 90 days). People, admins, service accounts and shared device accounts are all here: the Classification column shows which. Left out: guests (they have their own list), shared, room and equipment mailboxes, break-glass accounts, and accounts made in the last 30 days. An account with only failed attempts is in the list "Only failed attempts in 90 days".' 'Ask the person''s manager or the owner of the account, then disable it. An admin: remove the role first. A service account or a shared device: find out what uses it first - a job that runs twice a year is not seen in 90 days. Delete after your retention period.' ($u0 + 'IsAdmin' + $s0 + 'SignInRecency' + 'CreatedDateTime') { param($r, $C) & $C.H.unused $r $C.Config.InactiveDays ([math]::Min(30, $C.Config.InactiveDays)) $C } -V1
        & $V 'ActiveLastSignXDaysOrNoSignIn' 'Sign-in and lifecycle' 'User' 'High' 'No sign-in for a year' 'Enabled accounts where nobody has even tried to sign in, in the cloud or in AD, in the long inactive period (365 days). People, admins, service accounts and shared device accounts are all here: the Classification column shows which. Left out: guests, shared, room and equipment mailboxes, break-glass accounts, and accounts that are not that old yet.' 'Ask the manager or the owner, then disable it; an admin loses the role first. Delete after your retention period.' ($u0 + 'IsAdmin' + $s0 + 'SignInRecency' + 'CreatedDateTime') { param($r, $C) & $C.H.unused $r $C.Config.LongInactiveDays $C.Config.LongInactiveDays $C } -V1
        & $V 'OnlyFailedSignIns' 'Sign-in and lifecycle' 'User' 'Medium' 'Only failed attempts in 90 days' 'Enabled accounts, guests included, where somebody tried to sign in to the cloud in the inactive period (Settings, 90 days) and no sign-in succeeded. It can be an attack, or a device or program with an old password. Not listed: an account that an app tried to sign in for, or that was used in AD, in the same period.' 'Open the sign-in log of the account in Entra and see where the attempts come from. If nobody needs the account, disable it. If a device or program has an old password, correct it there.' ($u0 + 'IsAdmin' + $s0) { param($r, $C) $r.AccountEnabled -and (& $C.H.onlyFailed $r $C.Config.InactiveDays $C) }
        & $V 'NeverSignedIn' 'Sign-in and lifecycle' 'User' 'Medium' 'Never signed in' 'Enabled users created more than the inactivity window ago with no sign-in and no attempt on record, in the cloud or in AD. Microsoft keeps the cloud dates since 2020.' 'Find out why it exists; disable it if nobody claims it.' ($u0 + 'CreatedDateTime', 'UserLicenseList') { param($r, $C) $r.AccountEnabled -and $r.SignInRecency -eq 'Never' -and $r.CreatedDateTime -and $r.CreatedDateTime -lt $C.Now.AddDays(-$C.Config.InactiveDays) -and -not (& $C.H.isMailboxOnly $r) }
        & $V 'ActiveOnlyADSignIn' 'Sign-in and lifecycle' 'User' 'Low' 'Signs in to AD only' 'Enabled accounts that sign in to AD and have no sign-in and no attempt in the cloud on record: not by a person, not by an app. They may not need a cloud account. Accounts made in the last 30 days are left out.' 'Check first that nobody needs the cloud account: a mailbox, a licence, an admin role, a group or a shared file. Then take the account out of the Entra Connect sync. Careful: this deletes the cloud account, with its mailbox and licences. Syncing it again within 30 days brings it back.' ($u0 + $s0 + 'IsAdmin' + 'MailType' + 'UserLicenseList') { param($r, $C) $r.AccountEnabled -and $r.AD_LastSignInDateTime -and -not ($r.Cloud_LastSignInDateTime -or $r.Cloud_LastNonInteractiveSignInDateTime -or $r.Cloud_LastSuccessfulSignInDateTime) -and (& $C.H.oldEnough $r 30 $C) } -V1
        & $V 'Disabled_StillLicensed' 'Licences' 'User' 'Medium' 'Disabled but licensed' 'Disabled users who still hold licences.' 'Remove the licences (or convert the mailbox to shared) - it is money spent on nobody.' ($u0 + 'UserLicenseList') { param($r, $C) -not $r.AccountEnabled -and $r.UserLicenseList }
        & $V 'PasswordNeverExpires' 'Sign-in and lifecycle' 'User' 'Low' 'Password never expires' 'Enabled users whose password never expires, in Entra or in AD.' 'Fine with passwordless / strong MFA; otherwise make sure the password is long and unique, or move the account to a managed identity.' ($u0 + 'Cloud_PasswordPolicies', 'AD_PasswordNeverExpires') { param($r, $C) $r.AccountEnabled -and ("$($r.Cloud_PasswordPolicies)" -match 'DisablePasswordExpiration' -or $r.AD_PasswordNeverExpires -eq $true) }

        # ---- guests ----
        & $V 'GuestsNoSignInLast90Days' 'Guests' 'User' 'Medium' 'Guests without a recent sign-in' 'Enabled guests with no sign-in and no attempt in the guest inactivity window. A guest can open a shared file by a link without signing in; that does not show here.' 'Remove them, or run an access review on guests.' ($u0 + $s0[0..2] + 'SignInRecency') { param($r, $C) $d = $C.Now.AddDays(-$C.Config.GuestInactiveDays); $r.AccountEnabled -and (& $C.H.isGuest $r) -and -not @($r.Cloud_LastSignInDateTime, $r.Cloud_LastNonInteractiveSignInDateTime, $r.Cloud_LastSuccessfulSignInDateTime | Where-Object { $_ -and $_ -ge $d }).Count } -V1
        & $V 'Guests_Admin' 'Guests' 'User' 'High' 'Guests with an admin role' 'Guest accounts that hold an admin role - an outside identity you do not manage.' 'Remove the role, or replace the guest with a managed account (or PIM-eligible with approval).' ($u0 + 'IsAdmin', 'MfaStrength') { param($r, $C) (& $C.H.isGuest $r) -and $r.IsAdmin -eq $true }
        & $V 'Guests_Licensed' 'Guests' 'User' 'Low' 'Guests with a licence' 'Guest accounts with an assigned licence.' 'Check it is needed; most guests need none.' ($u0 + 'UserLicenseList') { param($r, $C) (& $C.H.isGuest $r) -and $r.UserLicenseList }

        # ---- licences ----
        & $V 'OverProvisionedUsers' 'Licences' 'User' 'Low' 'More licence than needed' 'Users holding a licence their classification does not need (the licence rules).' 'Assign the licence the classification needs instead.' ($u0 + 'MinimumPlanNeeded', 'UserLicenseList') { param($r, $C) $r.IsLicenseOverProvisioned -eq $true } -V1
        & $V 'IncompliantUsers_LicenseMissing' 'Licences' 'User' 'Medium' 'Missing the licence they need' 'Users without the minimum licence their classification needs - features the policies rely on may not apply to them.' 'Assign the minimum licence (group-based licensing by classification).' ('DisplayName', 'UserPrincipalName', 'HasMinimumNeededLicense', 'MinimumPlanNeeded', 'UserLicenseList') { param($r, $C) $r.HasMinimumNeededLicense -eq $false } -V1

        # ---- tagging coverage ----
        & $V 'Untagged_Classification' 'Tagging coverage' 'User' 'Medium' 'No Classification tag' 'Enabled users without a Classification - the Conditional Access policies that target classifications do not see them.' 'Add a rule (Rules page) that classifies them, or a fallback on the tag type.' ($u0 + 'ADDN', 'MailType') { param($r, $C) $r.AccountEnabled -and -not $r.UserClassification }
        & $V 'Untagged_Authentication' 'Tagging coverage' 'User' 'Medium' 'No Authentication tag' 'Enabled users without an Authentication tag - no authentication policy targets them.' 'Add a rule (Rules page) for their authentication method.' ($u0 + 'MfaStrength') { param($r, $C) $r.AccountEnabled -and -not $r.UserAuthMethodType }
        & $V 'Cloud_NotValidated' 'Tagging coverage' 'User' 'Low' 'Cloud users missing HR data' 'Enabled cloud-only users (not guests) without a mobile phone, department or usage location.' 'Fill the fields from HR, or check whether the account is a real person.' ($u0 + 'UserIsCloudValidated') { param($r, $C) $r.AccountEnabled -and -not $r.AD_OnPremisesSyncEnabled -and -not (& $C.H.isGuest $r) -and -not (& $C.H.isMailboxOnly $r) -and $r.UserIsCloudValidated -eq $false }

        # ---- AD hygiene ----
        & $V 'Ad_DisabledButCloudEnabled' 'AD hygiene' 'User' 'High' 'Disabled in AD, enabled in Entra' 'AD-synced users disabled in AD but still enabled in Entra - the sync has not caught up, or the account was re-enabled in the cloud.' 'Check Entra Connect; disable the cloud account.' ($u0 + 'AD_Enabled', 'ADDN') { param($r, $C) $r.AD_Enabled -eq $false -and $r.AccountEnabled }
        & $V 'Ad_ExpiredButEnabled' 'AD hygiene' 'User' 'High' 'Expired in AD, still enabled' 'AD accounts past their expiry date that are still enabled in Entra - an expiry in AD does not stop a cloud sign-in.' 'Disable the account (Entra and AD).' ($u0 + 'AD_AccountExpirationDate', 'ADDN') { param($r, $C) $r.AD_AccountExpirationDate -and $r.AD_AccountExpirationDate -lt $C.Now -and $r.AccountEnabled }
        & $V 'Ad_LockedOut' 'AD hygiene' 'User' 'Info' 'Locked out in AD' 'AD accounts that are locked out right now - a password spray shows up here first.' 'Look for a pattern (many at once = an attack).' ($u0 + 'AD_LockedOut', 'ADDN') { param($r, $C) $r.AD_LockedOut -eq $true }
        & $V 'Users_AD_Validated' 'AD hygiene' 'User' 'Info' 'AD users in the right OU' 'AD-synced users (by Authentication tag) whose AD location matches the user OU pattern.' '' ($u0 + 'ADDN') { param($r, $C) (Test-EpsLikeAny "$($r.UserAuthMethodType)" $C.H.adSynced) -and $C.Config.AdOuUser -and $r.UserIsADValidated } -V1
        & $V 'Users_AD_NoValidation' 'AD hygiene' 'User' 'Low' 'AD users in the wrong OU' 'AD-synced users (by Authentication tag) whose AD location does not match the user OU pattern - GPOs and delegation meant for users miss them.' 'Move them to the user OU (or fix the pattern in Settings).' ($u0 + 'ADDN') { param($r, $C) (Test-EpsLikeAny "$($r.UserAuthMethodType)" $C.H.adSynced) -and $C.Config.AdOuUser -and -not $r.UserIsADValidated } -V1
        & $V 'SharedUsers_AD_Validated' 'AD hygiene' 'User' 'Info' 'Shared device users in the right OU' 'AD-synced shared device users whose AD location matches the shared user OU pattern (Settings). Without that setting the list is empty.' '' ($u0 + 'ADDN') { param($r, $C) "$($r.UserAuthMethodType)" -like 'Shared_Device_User_AD_Synced*' -and $C.Config.AdOuSharedUser -and $r.SharedUserIsADValidated } -V1
        & $V 'SharedUsers_AD_NoValidation' 'AD hygiene' 'User' 'Low' 'Shared device users in the wrong OU' 'AD-synced shared device users whose AD location does not match the shared user OU pattern (Settings). Without that setting the list is empty.' 'Move them to the shared user OU (or fix the pattern in Settings).' ($u0 + 'ADDN') { param($r, $C) "$($r.UserAuthMethodType)" -like 'Shared_Device_User_AD_Synced*' -and $C.Config.AdOuSharedUser -and -not $r.SharedUserIsADValidated } -V1
        & $V 'ServiceAccount_AD_Validated' 'AD hygiene' 'User' 'Info' 'Service accounts in the right OU' 'AD-synced service accounts whose AD location matches the service account OU pattern.' '' ($u0 + 'ADDN') { param($r, $C) "$($r.UserAuthMethodType)" -like 'Service_Account_AD_Synced*' -and $C.Config.AdOuServiceAccount -and $r.ServiceAccountIsADValidated } -V1
        & $V 'ServiceAccount_AD_NoValidation' 'AD hygiene' 'User' 'Medium' 'Service accounts in the wrong OU' 'AD-synced service accounts outside the service account OU - their hardening GPOs do not apply.' 'Move them to the service account OU.' ($u0 + 'ADDN') { param($r, $C) "$($r.UserAuthMethodType)" -like 'Service_Account_AD_Synced*' -and $C.Config.AdOuServiceAccount -and -not $r.ServiceAccountIsADValidated } -V1
        & $V 'SharedMailbox_AD_Validated' 'AD hygiene' 'User' 'Info' 'Shared mailbox users in the right OU' 'AD-synced shared mailbox users (by Authentication tag) whose AD location matches the shared mailbox OU pattern (Settings). Without that setting the list is empty.' '' ($u0 + 'ADDN') { param($r, $C) "$($r.UserAuthMethodType)" -like 'Shared_Mail_User_AD_Synced*' -and $C.Config.AdOuSharedMailbox -and $r.SharedMailboxIsADValidated }
        & $V 'SharedMailbox_AD_NoValidation' 'AD hygiene' 'User' 'Low' 'Shared mailbox users in the wrong OU' 'AD-synced shared mailbox users (by Authentication tag) whose AD location does not match the shared mailbox OU pattern (Settings). Without that setting the list is empty.' 'Move them to the shared mailbox OU (or fix the pattern in Settings).' ($u0 + 'ADDN') { param($r, $C) "$($r.UserAuthMethodType)" -like 'Shared_Mail_User_AD_Synced*' -and $C.Config.AdOuSharedMailbox -and -not $r.SharedMailboxIsADValidated }
        & $V 'SharedMailboxSignInEnabled' 'AD hygiene' 'User' 'Medium' 'Shared mailboxes that can sign in' 'Enabled accounts that are a shared mailbox: Exchange says so, or the Classification tag does. The column Why a shared mailbox says which. Nobody needs to sign in to a shared mailbox; people open it with their own account. An account known by its tag is listed also when Exchange was not read.' 'Block sign-in on the account (the mailbox keeps working). If a person or a program does sign in with it, find out who first.' ($u0 + 'SharedMailboxReason', 'MailType', 'SignInRecency') { param($r, $C) $r.AccountEnabled -and ($r.MailType -eq 'SharedMailbox' -or (& $C.H.sharedMailboxTag $r)) } -V1 -Known { param($r, $C) & $C.H.sharedMailboxTag $r }

        # ---- devices ----
        & $V 'Byod_Only' 'Devices' 'User' 'Info' 'Personal smartphone only' 'Enabled users whose only active smartphones are personal (BYOD).' 'Check app protection policies cover them.' ($u0 + 'DeviceCount_iPhone_Personal', 'DeviceCount_Android_Personal') { param($r, $C) $r.AccountEnabled -and $r.Device_SmartPhoneActive -and -not $r.Device_SmartPhoneActive_CorpOnly }
        & $V 'Devices_NonCompliant' 'Devices' 'Device' 'High' 'Non-compliant devices' 'Managed devices Intune reports as not compliant.' 'Fix the failing settings; a compliant-device policy in Conditional Access blocks them meanwhile.' ($d0 + 'OSVersion') { param($r, $C) "$($r.ComplianceState)" -in 'noncompliant', 'error', 'conflict' }
        & $V 'Devices_ActiveMalware' 'Devices' 'Device' 'High' 'Devices with active malware' 'Windows devices with active malware reported.' 'Isolate and remediate in Defender for Endpoint.' ($d0 + 'WindowsActiveMalwareCount') { param($r, $C) [int]"0$($r.WindowsActiveMalwareCount)" -gt 0 }
        & $V 'Devices_Jailbroken' 'Devices' 'Device' 'High' 'Jailbroken or rooted devices' 'Devices Intune reports as jailbroken / rooted.' 'Retire the device from management; block it with a compliance policy.' ($d0 + 'JailBroken') { param($r, $C) "$($r.JailBroken)" -eq 'True' }
        & $V 'Devices_NotEncrypted' 'Devices' 'Device' 'Medium' 'Devices not encrypted' 'Managed devices that report no disk encryption.' 'Enforce BitLocker / FileVault / device encryption with a compliance policy.' ($d0 + 'IsEncrypted') { param($r, $C) "$($r.IsEncrypted)" -eq 'False' }
        & $V 'Devices_Stale' 'Devices' 'Device' 'Low' 'Stale devices' 'Managed devices that have not synced in the device window.' 'Retire / delete devices not used any more (Intune device clean-up rules).' ($d0) { param($r, $C) $s = ConvertFrom-EpsGraphDate $r.LastSyncDateTime; -not $s -or $s -lt $C.Now.AddDays(-$C.Config.DeviceCountWindowDays) }
        & $V 'Devices_NoPrimaryUser' 'Devices' 'Device' 'Low' 'Devices without a user' 'Managed devices with no primary user.' 'Set the primary user, or confirm it is a shared / kiosk device.' ($d0) { param($r, $C) -not $r.UserPrincipalName }
    )
}

# IDREPORT-VALIDATE (owner 2026-11-09: "validate ALL views ... maybe add assumptions" / "i dont trust the result"): what a
# view's answer rests on. DERIVED from the fields and helpers its filter reads (never written per view, so it cannot drift
# from the filter); each source has ONE sentence, checked against the code that fills it.
$script:EpsIdentityAssumptions = @(
    @{ Key = 'admin'; Match = '\bIsAdmin\b'; Text = 'Admin = an active or eligible Entra role: directly, through a role-assignable group, or through PIM for Groups (that part only where the engine may read PIM for Groups).' }
    @{ Key = 'mfa'; Match = '\b(IsMfaRegistered|IsMfaCapable|MfaStrength|MethodsRegistered|IsSsprRegistered|IsSsprEnabled|IsSystemPreferredAuthenticationMethodEnabled|DefaultMfaMethod)\b|\bH\.(strong|noMfaCandidate|hasPasskey|mfaOk)\b'; Text = 'MFA facts come from Entra''s authentication methods registration report, which Microsoft updates with a delay. A user the report does not list is not known - never counted as "no MFA"; a list of people without a method says how many are not known.' }
    @{ Key = 'signin'; Match = '\b(SignInRecency|LastSignInAny|AD_LastSignInDateTime|Cloud_LastSignInDateTime|Cloud_LastNonInteractiveSignInDateTime|Cloud_LastSuccessfulSignInDateTime)\b|\bH\.(quiet|unused|onlyFailed)\b'; Text = 'Last sign-in = the newest attempt, also a failed one: Entra''s date for a person and its date for an app that signs in for the user (since 2020, up to 24 hours late), and AD''s lastLogonTimestamp (AD updates that value only every 9-14 days). Entra''s last successful sign-in is kept since December 2023 and has its own column.' }
    @{ Key = 'leftout'; Match = '\bH\.unused\b'; Text = 'Left out: guests, accounts with the Classification tag of a shared, room or equipment mailbox or of a break-glass account, and accounts that are too new (made in the last 30 days; in the list for a year, made in the last year). An account without a tag is listed.' }
    @{ Key = 'tags'; Match = '\b(UserClassification|UserAuthMethodType|UserAccountInfo|UserPilotInfo)\b|\bH\.(mfaUser|noMfaCandidate|unused|adSynced|passkeyLevel|sharedMailboxTag)\b'; Text = 'Classification and Authentication are the tags on the user when the report ran (written by user tagging); an untagged user does not match a tag test.' }
    @{ Key = 'guest'; Match = '\bH\.(isGuest|unused)\b'; Text = 'Guest = a Guest classification tag or user type Guest.' }
    @{ Key = 'mailbox'; Match = '\bH\.isMailboxOnly\b'; Text = 'Shared, room and equipment mailboxes are left out.' }
    @{ Key = 'ad'; Match = '\bAD_(?!LastSignInDateTime)\w+'; Text = 'AD values come from the hybrid worker''s last read of AD; a cloud-only user has none, so an AD test does not match them.' }
    @{ Key = 'device'; Match = '\b(Device_\w+|DeviceCount_\w+|ComplianceState|LastSyncDateTime|WindowsActiveMalwareCount|JailBroken|IsEncrypted)\b|\bDeviceCountWindowDays\b'; Text = 'Devices come from Intune (managed devices only); a user''s device counts only count devices synced within the device window (Settings).' }
    @{ Key = 'licence'; Match = '\b(UserLicenseList|IsLicenseOverProvisioned|HasMinimumNeededLicense)\b'; Text = 'Licences = the licences assigned to the user in Entra.' }
    @{ Key = 'licencerule'; Match = '\b(IsLicenseOverProvisioned|HasMinimumNeededLicense)\b'; Text = 'What a user needs (or has too much of) comes from the licence rules, by the user''s Classification tag: the first rule that matches decides. A user whose Classification no rule matches gets no verdict and is not listed.' }
    @{ Key = 'deviceuser'; Kind = 'Device'; Match = '\bUserPrincipalName\b'; Text = 'A device''s user is its primary user in Intune.' }
    @{ Key = 'hire'; Match = '\b(HireDate|HireDateValid|NewHireGraceDays)\b'; Text = 'The hire date is read from the attribute set in Settings; a value that is not a date counts as no hire date.' }
    @{ Key = 'hr'; Match = '\bUserIsCloudValidated\b'; Text = 'HR data = mobile phone, department and usage location in Entra.' }
    @{ Key = 'created'; Match = '\bCreatedDateTime\b'; Text = 'Accounts created within the inactive period (Settings) are left out - they have not had the time to sign in.' }
)
function Get-EpsIdentityAdminUnread {
    <# PURE. How many role groups this snapshot could NOT read (TRUST-1 gap 7): the count in the engine's own coded note
       "eps-src-0102: N role principal(s) could not be expanded" (Get-EpsIdentityAdminMap writes it into the snapshot notes).
       0 when there is none or the notes do not parse. #>
    param([AllowNull()][AllowEmptyString()][string]$NotesJson)
    if (-not $NotesJson) { return 0 }
    $notes = try { @($NotesJson | ConvertFrom-Json) } catch { @() }
    foreach ($n in $notes) { $m = [regex]::Match("$n", 'eps-src-0102: (\d+) role principal'); if ($m.Success) { return [int]$m.Groups[1].Value } }
    0
}

function Get-EpsIdentityViewAssumptions {
    param([Parameter(Mandatory)]$View)
    $src = "$($View.Test)"
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($a in $script:EpsIdentityAssumptions) { if ($a.Kind -and $a.Kind -ne $View.Kind) { continue }; if ($src -match $a.Match) { $out.Add($a.Text) } }
    $out.Add('As of the report run (its time is shown at the top); anything that changed since shows at the next run.')
    $out.ToArray()   # callers wrap it in @() - a leading comma here made it a list inside a list
}

# 2.1.106 TRUST-1 point 8 (review: "an UNKNOWN value must never count as none"): a user whose mailbox type or device columns are
# UNKNOWN (the source was not read and no value within 7 days could be kept - <part>AsOfUtc 'unknown') is its own state: he is
# LEFT OUT of every gap view whose filter reads that part (never treated as "no mailbox" / "no smartphone"), and the view says
# how many were left out and since when the source was read. The lists (Users_ALL, Devices) keep every row.
$script:EpsIdentityParts = [ordered]@{
    exchange = @{ Flag = 'MailTypeAsOfUtc'; Match = '\bMailType\b|\bH\.isMailboxOnly\b'; Code = 'eps-src-0104'; Source = 'exchange-recipients'; What = 'mailbox type' }
    intune   = @{ Flag = 'DevicesAsOfUtc'; Match = '\b(Device_\w+|DeviceCount_\w+)\b'; Code = 'eps-src-0103'; Source = 'intune-devices'; What = 'devices' }
    # 2.1.106 review round 2: the Devices LIST (every Device-kind view rests on it) - its rows are kept or dropped, never unknown
    devicelist = @{ Flag = 'DevicesAsOfUtc'; Match = ''; Code = 'eps-src-0103'; Source = 'intune-devices'; What = 'device list' }
    # 2.1.125 TRUST-1 v2 point 9: the AD values of AD-synced users, when no fresh AD snapshot came (no hybrid worker, or none fresher
    # than 36 h) - HELD from the last report that read AD, "not known since <date>", never read as fixed and never expired by
    # point 8's 7 days; a user deleted in Entra is not in the report any more, so his held values go with him
    ad       = @{ Flag = 'ADAsOfUtc'; Match = '\b(AD_(Enabled|LockedOut|CannotChangePassword|AccountExpirationDate|PasswordNeverExpires|LastSignInDateTime)|Description_AD)\b'; Code = 'eps-src-0102'; Source = 'ad-snapshot'; What = 'AD values' }
}
# the columns the AD snapshot fills (ConvertTo-EpsIdentityRows); AD_OnPremisesSyncEnabled and ADDN come from Entra and are always current
$script:EpsIdentityAdColumns = @('Description_AD', 'AD_LastSignInDateTime', 'AD_Enabled', 'AD_LockedOut', 'AD_CannotChangePassword', 'AD_AccountExpirationDate', 'AD_PasswordNeverExpires')
function Get-EpsIdentityViewParts {
    # PURE. The held parts a view's answer rests on (derived from the fields its filter reads, as the assumptions). 2.1.106 review
    # round 2: every DEVICE view (the Devices list and the device gap views) rests on the device list; a user list on none
    param([Parameter(Mandatory)]$View)
    if ("$($View.Kind)" -eq 'Device') { return @('devicelist') }
    if ("$($View.Kind)" -ne 'User' -or "$($View.Group)" -eq 'Lists') { return @() }
    @(foreach ($k in $script:EpsIdentityParts.Keys) { $mt = "$($script:EpsIdentityParts[$k].Match)"; if ($mt -and "$($View.Test)" -match $mt) { $k } })
}
function Test-EpsIdentityPartUnknown {
    # PURE. Is this row's -Part unknown (not read, nothing kept)? 'unknown' or 'unknown:<the last read>' (2.1.106 review round 2)
    param($Row, [Parameter(Mandatory)][string]$Part)
    $p = $Row.PSObject.Properties[$script:EpsIdentityParts[$Part].Flag]
    [bool]($p -and ("$($p.Value)" -eq 'unknown' -or "$($p.Value)" -like 'unknown:*'))
}
function Test-EpsIdentityViewUnread {
    # PURE. A device view whose device list was not read and has nothing kept: its answer is UNKNOWN - never a plain 0
    param([Parameter(Mandatory)]$View, $State = @{})
    $s = $State['devicelist']
    [bool]("$($View.Kind)" -eq 'Device' -and $s -and ([int]$s.Kept + [int]$s.Stale) -le 0)
}
function Get-EpsIdentityPartState {
    <# PURE. The held parts of a snapshot, from its coded notes (Set-EpsIdentityCarriedParts writes them): part -> @{ Kept;
       Unknown; CarriedFrom (the oldest kept read, yyyy-MM-dd or ''); LastRead (yyyy-MM-dd, or '' = not in the stored reports) }.
       None = @{}. #>
    param([AllowNull()][AllowEmptyString()][string]$NotesJson)
    $out = [ordered]@{}
    if (-not $NotesJson) { return $out }
    $notes = try { @($NotesJson | ConvertFrom-Json) } catch { @() }
    foreach ($n in $notes) {
        $m = [regex]::Match("$n", '^(eps-src-010[234]) part (exchange|intune|devicelist|ad): kept for (\d+) (?:user|device)\(s\)(?: \(the oldest read (\d{4}-\d\d-\d\d)\))?, unknown for (\d+) (?:user|device)\(s\) \(source last read (\d{4}-\d\d-\d\d|never in the stored reports|an earlier read, date not known)\)')
        if (-not $m.Success) { continue }
        $st = [regex]::Match("$n", ', stale for (\d+) (?:user|device)\(s\) \(not checked since (\d{4}-\d\d-\d\d), ')
        # 2.1.127 TRUST-1 v2 points 8 / 9: Stale = rows past 7 days, LISTED as not checked since StaleSince; Held = the source is
        # switched off by design and the rows are held ("not known - not checked since" LastRead)
        $out[$m.Groups[2].Value] = @{ Kept = [int]$m.Groups[3].Value; CarriedFrom = $m.Groups[4].Value; Unknown = [int]$m.Groups[5].Value; LastRead = $(if ($m.Groups[6].Value -match '^\d') { $m.Groups[6].Value } else { '' })
                                      Stale = $(if ($st.Success) { [int]$st.Groups[1].Value } else { 0 }); StaleSince = $(if ($st.Success) { $st.Groups[2].Value } else { '' }); Held = [bool]("$n" -match ' not known - not checked since ') }
    }
    $out
}
function Get-EpsIdentityViewUnknownText {
    # PURE. The line a view shows when users were left out of it for an unknown part ($null = none)
    param([Parameter(Mandatory)]$View, $State = @{})
    $t = @(foreach ($p in @(Get-EpsIdentityViewParts -View $View)) {
        $s = $State[$p]
        if ($p -eq 'devicelist') {
            # 2.1.106 review round 2 (TRUST-1 points 2 + 8): a device view says where its devices come from - kept ones with
            # their report's date, none kept = UNKNOWN with the last read (never a plain 0)
            if (-not $s) { continue }
            $lr = if ($s.LastRead) { $s.LastRead } elseif ($State['intune'] -and $State['intune'].LastRead) { $State['intune'].LastRead } else { '' }
            # 2.1.127 TRUST-1 v2 point 9: Intune switched off by design - the devices of the last read are HELD, said once per view
            if ($s.Held) { "devices not known - not checked since $(if ($lr) { $lr } else { 'an earlier read' }): Intune is not licensed for this tenant, so this view shows the devices of that read (never read as fixed)"; continue }
            $dl = @()
            if ([int]$s.Kept -gt 0) { $dl += "devices from the report of $($s.CarriedFrom) (the device list was not read this run)" }
            # 2.1.127 TRUST-1 v2 point 8: devices past 7 days stay LISTED as not checked since their last read
            if ([int]$s.Stale -gt 0) { $dl += "$($s.Stale) device(s) not checked since $($s.StaleSince): listed with the values of that read, never read as fixed" }
            if (-not $dl.Count) { $dl += "the device list was not read since $(if ($lr) { $lr } else { 'before the stored reports' }) - result unknown" }
            $dl -join '; '
            continue
        }
        if ($p -eq 'ad') {
            # 2.1.125 TRUST-1 v2 point 9: held AD values are SHOWN, said once per view - never a silent "none"
            if (-not $s) { continue }
            $since = if ($s.LastRead) { $s.LastRead } else { 'before the stored reports' }
            "AD values not known since $($since): no fresh read of AD this run, so this view shows the AD values of that read$(if ([int]$s.Kept -gt 0) { " ($($s.Kept) user(s))" })$(if ([int]$s.Unknown -gt 0) { "; $($s.Unknown) user(s) with no earlier AD read are left out" })"
            continue
        }
        if (-not $s) { continue }
        $what = $script:EpsIdentityParts[$p].What
        # 2.1.127 TRUST-1 v2 point 9: the source switched off by design - its findings HELD from the last read, said once per view
        if ($s.Held) { "$what not known - not checked since $(if ($s.LastRead) { $s.LastRead } else { 'an earlier read' }): the source is not licensed for this tenant, so this view shows the findings of that read$(if ([int]$s.Kept -gt 0) { " ($($s.Kept) user(s))" }) - never read as fixed$(if ([int]$s.Unknown -gt 0) { "; $($s.Unknown) user(s) with no earlier read are left out" })"; continue }
        $pl = @()
        # 2.1.127 TRUST-1 v2 point 8: a part past 7 days is unknown, but its findings stay LISTED with the values of that read
        if ([int]$s.Stale -gt 0) { $pl += "$($s.Stale) user(s) with $what not checked since $($s.StaleSince): listed with the values of that read, never read as fixed" }
        if ([int]$s.Unknown -gt 0) { $pl += "$($s.Unknown) user(s) with unknown $what are left out of this view (source not read since $(if ($s.LastRead) { $s.LastRead } else { 'before the stored reports' }))" }
        if ($pl.Count) { $pl -join '; ' }
    })
    if ($t.Count) { $t -join '; ' } else { $null }
}

function Get-EpsIdentityViewNotChecked {
    # PURE. 2.1.127 (build (1) review B): the oldest "not checked since" date ('' = none) of the held / stale Exchange / Intune parts a
    # view rests on (-State: Get-EpsIdentityPartState) - the Home gap tile says its count includes such findings
    param([Parameter(Mandatory)]$View, $State = @{})
    $d = @(@(foreach ($p in @(Get-EpsIdentityViewParts -View $View | Where-Object { $_ -in 'exchange', 'intune', 'devicelist' })) {
        $s = $State[$p]; if (-not $s) { continue }
        if ($s.Held -and "$($s.LastRead)") { "$($s.LastRead)" }
        if ([int]$s.Stale -gt 0 -and "$($s.StaleSince)") { "$($s.StaleSince)" }
    }) | Where-Object { $_ } | Sort-Object)   # (an outer @(): one date alone stays a list, never a string indexed by character)
    if ($d.Count) { "$($d[0])" } else { '' }
}

function Get-EpsIdentityViewNotCheckedHeld {
    # PURE. 2.1.127 build (3) review B: is the oldest "not checked since" date of a view (Get-EpsIdentityViewNotChecked) a HELD part's
    # (not licensed) - $true - or a stale one's (a right is missing) - $false
    param([Parameter(Mandatory)]$View, $State = @{})
    $d = Get-EpsIdentityViewNotChecked -View $View -State $State
    if (-not $d) { return $false }
    [bool]@(foreach ($p in @(Get-EpsIdentityViewParts -View $View | Where-Object { $_ -in 'exchange', 'intune', 'devicelist' })) { $s = $State[$p]; if ($s -and $s.Held -and "$($s.LastRead)" -eq $d) { $p } }).Count
}

function Get-EpsIdentityExportUnknownRow {
    # PURE. 2.1.107 (TRUST-1 point 8, "never shown as resolved"): the export of a device view whose device list was not read (nothing
    # kept) starts with ONE row saying the result is unknown since the list's last read - never an empty file that reads as
    # "none found". -Columns: the file's columns (the first one carries the line). $null when the view was read.
    param([Parameter(Mandatory)]$View, $State = @{}, [string[]]$Columns = @('c0'))
    if (-not (Test-EpsIdentityViewUnread -View $View -State $State)) { return $null }
    $s = $State['devicelist']
    $lr = if ($s -and $s.LastRead) { $s.LastRead } elseif ($State['intune'] -and $State['intune'].LastRead) { $State['intune'].LastRead } else { '' }
    if (-not $Columns -or -not $Columns.Count) { $Columns = @('c0') }
    $row = [ordered]@{}; foreach ($c in $Columns) { $row[$c] = '' }
    $row[$Columns[0]] = "Result unknown: the device list was not read since $(if ($lr) { $lr } else { 'before the stored reports' }) - this view's answer is not known (it is not 'none found')."
    $row
}

function Get-EpsIdentityViewNotKnown {
    <# PURE. 2.1.160: view name -> how many accounts the view's check is about and the registration report has no row for (MfaStrength
       Unknown). Only views that say somebody has no method, only numbers above 0. Stored with the snapshot (ConfigJson.NotKnown). #>
    param([object[]]$Users = @(), [Parameter(Mandatory)]$Config, [datetime]$NowUtc = [datetime]::UtcNow)
    $C = @{ Now = $NowUtc; Config = $Config; H = (Get-EpsIdentityViewHelpers); SuccessRead = $false }
    $out = [ordered]@{}; $vw = @(Get-EpsIdentityViewCatalog | Where-Object { $_.NotKnown })
    foreach ($r in $Users) {
        if ("$($r.MfaStrength)" -ne 'Unknown') { continue }
        foreach ($v in $vw) { $t = $v.NotKnown; if (& $t $r $C) { $out[$v.Name] = 1 + [int]$out[$v.Name] } }
    }
    $out
}
function Get-EpsIdentityNotKnownText {
    # PURE. The line on such a view: how many, why, what to do ('' = none)
    param([int]$Count)
    if ($Count -le 0) { return '' }
    "$Count account(s) of this check are not known and not in this list: Microsoft's report on registered sign-in methods has no line for them. That report can be late, so look again after the next run. If they are still missing then, open the account in Microsoft Entra and look at Authentication methods."
}

function Get-EpsIdentityViews {
    <#
    .SYNOPSIS
        Every view of the catalog (pure): name -> rows, in catalog order. v1's views 1:1 except B7 / B8. 2.1.106: a user whose
        held part is unknown is left out of the gap views that read that part (Get-EpsIdentityViewParts).
    #>
    param([Parameter(Mandatory)][hashtable]$Report, [Parameter(Mandatory)]$Config, [datetime]$NowUtc = [datetime]::UtcNow)
    $C = @{ Now = $NowUtc; Config = $Config; H = (Get-EpsIdentityViewHelpers); SuccessRead = (Test-EpsIdentitySuccessRead -Rows $Report.Users) }
    $v = [ordered]@{}
    foreach ($d in Get-EpsIdentityViewCatalog) {
        $src = if ($d.Kind -eq 'Device') { @($Report.Devices) } else { @($Report.Users) }
        $t = $d.Test
        $parts = @(Get-EpsIdentityViewParts -View $d)
        $known = $d.Known
        if ($parts.Count) { $src = @($src | Where-Object { $r0 = $_; ($known -and (& $known $r0 $C)) -or -not @($parts | Where-Object { Test-EpsIdentityPartUnknown -Row $r0 -Part $_ }).Count }) }
        $v[$d.Name] = @($src | Where-Object { & $t $_ $C })   # full rows (the snapshot keeps the ids); the workbook cuts v1's five-column sheet
    }
    $v
}

function Get-EpsIdentityPivotCatalog {
    # the ready-made pivots (owner 2026-10-31: "similar to excel pivots"): rows x columns over a view's rows
    @(
        [pscustomobject]@{ Name = 'MfaByClassification';      Title = 'MFA strength by classification';      View = 'Users_ALL'; Kind = 'User';   Rows = 'UserClassification'; Columns = 'MfaStrength';         Filter = { param($r) $r.AccountEnabled } }
        [pscustomobject]@{ Name = 'SignInByClassification';   Title = 'Last sign-in attempt by classification'; View = 'Users_ALL'; Kind = 'User';   Rows = 'UserClassification'; Columns = 'SignInRecency';       Filter = { param($r) $r.AccountEnabled } }
        [pscustomobject]@{ Name = 'LicenceByClassification';  Title = 'Licence fit by classification';       View = 'Users_ALL'; Kind = 'User';   Rows = 'UserClassification'; Columns = 'LicenceFit';          Filter = { param($r) $true } }
        [pscustomobject]@{ Name = 'AuthTagByMfaStrength';     Title = 'Authentication tag vs MFA strength';  View = 'Users_ALL'; Kind = 'User';   Rows = 'UserAuthMethodType'; Columns = 'MfaStrength';         Filter = { param($r) $r.AccountEnabled } }
        [pscustomobject]@{ Name = 'DevicesByPlatform';        Title = 'Devices by platform and ownership';   View = 'Devices';   Kind = 'Device'; Rows = 'PlatformNormalized'; Columns = 'OwnershipNormalized'; Filter = { param($r) $true } }
        [pscustomobject]@{ Name = 'ComplianceByPlatform';     Title = 'Device compliance by platform';       View = 'Devices';   Kind = 'Device'; Rows = 'PlatformNormalized'; Columns = 'ComplianceState';     Filter = { param($r) $true } }
    )
}

function Get-EpsIdentityPivot {
    <#
    .SYNOPSIS
        A pivot (pure): counts of -Rows x -Columns (or only -Rows) over the rows. Empty values count as '(empty)'.
        @{ RowKey; ColumnKey; Columns (values, sorted by count); Rows (@{ Value; Counts @{col -> n}; Total }); Total }
    #>
    param([object[]]$Rows = @(), [Parameter(Mandatory)][string]$RowKey, [string]$ColumnKey)
    $val = { param($r, $k) if ($k -eq 'LicenceFit') { if ($r.HasMinimumNeededLicense -eq $false) { 'Missing' } elseif ($r.IsLicenseOverProvisioned -eq $true) { 'Over-provisioned' } elseif ($null -eq $r.MinimumPlanNeeded) { 'No rule' } else { 'OK' } } else { $x = $r.$k; if ($null -eq $x -or "$x" -eq '') { '(empty)' } else { "$x" } } }
    $cells = @{}; $rowTot = @{}; $colTot = @{}
    foreach ($r in $Rows) {
        $a = & $val $r $RowKey; $b = if ($ColumnKey) { & $val $r $ColumnKey } else { 'Count' }
        if (-not $cells.ContainsKey($a)) { $cells[$a] = @{} }
        $cells[$a][$b] = 1 + [int]$cells[$a][$b]; $rowTot[$a] = 1 + [int]$rowTot[$a]; $colTot[$b] = 1 + [int]$colTot[$b]
    }
    $cols = @($colTot.Keys | Sort-Object @{ e = { $colTot[$_] }; Descending = $true }, @{ e = { $_ } })
    [pscustomobject]@{
        RowKey = $RowKey; ColumnKey = $ColumnKey; Columns = $cols; Total = @($Rows).Count
        Rows = @($rowTot.Keys | Sort-Object @{ e = { $rowTot[$_] }; Descending = $true }, @{ e = { $_ } } | ForEach-Object { [pscustomobject]@{ Value = $_; Counts = $cells[$_]; Total = $rowTot[$_] } })
    }
}

function ConvertTo-EpsIdentityAsOfText {
    # PURE. 2.1.127 (build (1) review B): an Exchange / Intune as-of value in plain words for a person - 'held:<t>' = "not known - not
    # checked since <yyyy-MM-dd>", 'stale:<t>' = "not checked since <yyyy-MM-dd>"; anything else as it is
    param($Value)
    $s = "$Value"
    if ($s -match '^held:(\d{4}-\d\d-\d\d)') { return "not known - not checked since $($Matches[1])" }
    if ($s -match '^stale:(\d{4}-\d\d-\d\d)') { return "not checked since $($Matches[1])" }
    $Value
}

function Get-EpsIdentityMailWhatToDo {
    <# PURE. 2.1.127 (build (1) review B): the identity report mail's "what to do" - where the views are, then each held part said as AD
       is (2.1.125): -AdHeld (the job's AD hold), -Carried (Set-EpsIdentityCarriedParts' answer), -HeldParts (exchange / intune
       absent by design this run). A held part = "not known - not checked since <date>"; a stale part = "not checked since <date>". #>
    param($AdHeld, $Carried, [string[]]$HeldParts = @())
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('Every view, filter and pivot is on the Identity page of the web app.')
    if ($AdHeld) { $lines.Add("AD values not known since $(if ($AdHeld.LastRead) { "$($AdHeld.LastRead)".Substring(0, 10) } else { 'an earlier read' }): this report shows the values of the last AD read (column AD as of in the workbook).") }
    $say = @{ exchange = @{ What = 'mailbox types (Exchange)'; Src = 'Exchange Online'; Col = 'Mailbox type as of' }; intune = @{ What = 'devices (Intune)'; Src = 'Intune'; Col = 'Devices as of' } }
    foreach ($p in 'exchange', 'intune') {
        if (-not $Carried) { break }
        $lr = if ($Carried.LastRead -and "$($Carried.LastRead[$p])") { "$($Carried.LastRead[$p])".Substring(0, 10) } else { 'an earlier read' }
        $ss = if ($Carried.StaleSince -and "$($Carried.StaleSince[$p])") { "$($Carried.StaleSince[$p])".Substring(0, 10) } else { '' }
        if ($HeldParts -contains $p -and $Carried.Carried -and $Carried.Carried.Contains($p)) { $lines.Add("$($say[$p].What) not known - not checked since $($lr): $($say[$p].Src) is not licensed for this tenant, so this report shows the findings of that read (column $($say[$p].Col) in the workbook) - never read as fixed. To read it again, license or switch on $($say[$p].Src) for this tenant.") }
        elseif ($ss) { $lines.Add("$($say[$p].What) not checked since $($ss): the right to read $($say[$p].Src) is missing, so this report lists the findings of that read (column $($say[$p].Col) in the workbook) - never read as fixed. Grant the missing right named in the report.") }
    }
    $lines -join ' '
}

function Rename-EpsIdentityTagColumns {
    # the exported sheets / CSV name a tag column with its attribute, e.g. UserClassification_ext6 (as v1)
    # 2.1.125 walk-through: the held-AD date column carries the page's label "AD as of" (the mail names that column)
    param([object[]]$Rows, $Config)
    # 2.1.127 (build (1) review B): + the Exchange / Intune as-of columns, their held: / stale: values in plain words
    $map = @{ ADAsOfUtc = 'AD as of'; MailTypeAsOfUtc = 'Mailbox type as of'; DevicesAsOfUtc = 'Devices as of' }; foreach ($t in $Config.Tags) { $map[$t.Column] = $t.ExportColumn }
    foreach ($r in $Rows) {
        $o = [ordered]@{}; foreach ($p in $r.PSObject.Properties) { $o[$(if ($map.ContainsKey($p.Name)) { $map[$p.Name] } else { $p.Name })] = $(if ($p.Name -cin 'MailTypeAsOfUtc', 'DevicesAsOfUtc') { ConvertTo-EpsIdentityAsOfText $p.Value } else { $p.Value }) }
        [pscustomobject]$o
    }
}

$script:EpsXlsxContentType = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
$script:EpsXlsxCtl = [char[]]@(@(0..8) + @(11, 12) + @(14..31) | ForEach-Object { [char]$_ })   # the control characters XML 1.0 refuses (tab, LF, CR stay)
$script:EpsXlsxNum = [regex]::new('^-?(0|[1-9][0-9]{0,14})(\.[0-9]{1,10})?$', 'Compiled')
$script:EpsXlsxIso = [regex]::new('^[0-9]{4}-[0-9]{2}-[0-9]{2}([T ][0-9]{2}:[0-9]{2}(:[0-9]{2}(\.[0-9]{1,7})?)?(Z|[+-][0-9]{2}:[0-9]{2})?)?$', 'Compiled')
function New-EpsXlsxSheet {
    <#
    .SYNOPSIS
        EXPORT-XLSX-1 (2.1.99): one sheet for ConvertTo-EpsXlsx given as the CSV export's own -Rows / -Columns / -Header
        (the same rows and columns as the CSV; -Header names positional columns, e.g. the identity export's c0..cN).
    #>
    # -TypeText: the values are text from JSON (e.g. JSON_VALUE): true / false, a plain number and an ISO time become a
    # boolean, a number and a date cell; anything else stays text (a leading zero, a long digit string - ids, phone numbers)
    param($Rows, [string[]]$Columns, [string[]]$Header, [switch]$TypeText)
    $o = [pscustomobject]@{ Rows = @($Rows); Columns = @($Columns); Header = @($Header); TypeText = [bool]$TypeText }
    $o.PSObject.TypeNames.Insert(0, 'EpsXlsxSheet')
    $o
}

function ConvertTo-EpsXlsx {
    <#
    .SYNOPSIS
        A workbook from -Sheets (ordered name -> rows, or name -> New-EpsXlsxSheet), .NET only (no ImportExcel, no library:
        System.IO.Compression.ZipArchive + Open XML written here). Returns the bytes (one byte[]).
        Each sheet: a bold, frozen header row, an AutoFilter over the data, column widths from the values; booleans as
        booleans, numbers as numbers, dates as real dates (yyyy-mm-dd hh:mm:ss, UTC as stored); text as inline strings.
        EXPORT-XLSX-1 cell safety (as ConvertTo-EpsCsv): a text that starts with = + - @ tab or CR is a STRING cell with
        the quote prefix - never a formula (no cell is ever written with <f>). An empty view still gets its sheet.
        2.1.99: plain loops, no script block per cell (the web app's one request thread builds up to 20,000 rows).
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Sheets)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $ctl = $script:EpsXlsxCtl
    $ms = [IO.MemoryStream]::new()
    $zip = [IO.Compression.ZipArchive]::new($ms, [IO.Compression.ZipArchiveMode]::Create, $true)
    $enc = [Text.UTF8Encoding]::new($false)
    $names = [System.Collections.Generic.List[string]]::new(); $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($k in $Sheets.Keys) {
        $n = ([string]$k -replace '[\[\]\*\?/\\:]', '_' -replace "[\x00-\x1F']", ''); if (-not $n) { $n = 'Sheet' }; if ($n.Length -gt 31) { $n = $n.Substring(0, 31) }
        $b = $n; $i = 2; while (-not $seen.Add($n)) { $n = $b.Substring(0, [math]::Min($b.Length, 28)) + "~$i"; $i++ }
        $names.Add($n)
    }
    $refs = [System.Collections.Generic.List[string]]::new()
    $idx = 0
    foreach ($k in $Sheets.Keys) {
        $idx++; $spec = $Sheets[$k]
        $typeText = $false
        if ($spec -and $spec.PSObject.TypeNames -contains 'EpsXlsxSheet') { $rows = @($spec.Rows); $keys = @($spec.Columns); $head = if (@($spec.Header).Count -eq $keys.Count -and $keys.Count) { @($spec.Header) } else { $keys }; $typeText = [bool]$spec.TypeText }
        else {
            $rows = @($spec); $first = $null; foreach ($q in $rows) { if ($null -ne $q) { $first = $q; break } }
            $keys = @(if ($null -ne $first) { if ($first -is [System.Collections.IDictionary]) { $first.Keys } else { $first.PSObject.Properties.Name } })
            $head = $keys
        }
        $nc = $keys.Count
        $letters = [string[]]::new([math]::Max(1, $nc))
        for ($c = 0; $c -lt $nc; $c++) { $x = $c + 1; $l = ''; while ($x -gt 0) { $m = ($x - 1) % 26; $l = [string][char](65 + $m) + $l; $x = [int](($x - $m) / 26) }; $letters[$c] = $l }
        $width = [int[]]::new([math]::Max(1, $nc))
        $sd = [Text.StringBuilder]::new(65536)
        if ($nc) {
            [void]$sd.Append('<row r="1">')
            for ($c = 0; $c -lt $nc; $c++) {
                $t = [string]$head[$c]; if ($t.IndexOfAny($ctl) -ge 0) { $t = [regex]::Replace($t, '[\x00-\x08\x0B\x0C\x0E-\x1F]', '') }
                $width[$c] = $t.Length
                [void]$sd.Append('<c r="').Append($letters[$c]).Append('1" t="inlineStr" s="1"><is><t>').Append([System.Security.SecurityElement]::Escape($t)).Append('</t></is></c>')
            }
            [void]$sd.Append('</row>')
            $r = 1
            foreach ($row in $rows) {
                if ($null -eq $row) { continue }
                $r++; [void]$sd.Append('<row r="').Append($r).Append('">')
                $isDict = $row -is [System.Collections.IDictionary]
                for ($c = 0; $c -lt $nc; $c++) {
                    $v = if ($isDict) { $row[$keys[$c]] } else { $p = $row.PSObject.Properties[$keys[$c]]; if ($p) { $p.Value } else { $null } }
                    if ($null -eq $v -or $v -is [System.DBNull]) { continue }
                    if ($typeText -and $v -is [string] -and $v.Length -and $v.Length -le 40) {
                        if ($v -eq 'true') { $v = $true } elseif ($v -eq 'false') { $v = $false }
                        elseif ($script:EpsXlsxNum.IsMatch($v)) { $v = [double]::Parse($v, $inv) }
                        elseif ($script:EpsXlsxIso.IsMatch($v)) { $dt = [datetime]::MinValue; if ([datetime]::TryParse($v, $inv, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dt)) { $v = $dt } }
                    }
                    if ($v -is [bool]) { [void]$sd.Append('<c r="').Append($letters[$c]).Append($r).Append('" t="b"><v>').Append([int]$v).Append('</v></c>'); if ($width[$c] -lt 5) { $width[$c] = 5 }; continue }
                    if ($v -is [int] -or $v -is [long] -or $v -is [decimal] -or $v -is [short] -or $v -is [byte] -or $v -is [uint32] -or $v -is [uint64] -or (($v -is [double] -or $v -is [single]) -and -not [double]::IsNaN($v) -and -not [double]::IsInfinity($v))) {
                        $s = ([double]$v).ToString('R', $inv)
                        [void]$sd.Append('<c r="').Append($letters[$c]).Append($r).Append('"><v>').Append($s).Append('</v></c>'); if ($width[$c] -lt $s.Length) { $width[$c] = $s.Length }; continue
                    }
                    if ($v -is [datetimeoffset]) { $v = $v.UtcDateTime }
                    if ($v -is [datetime]) {
                        if ($v.Year -ge 1900) { [void]$sd.Append('<c r="').Append($letters[$c]).Append($r).Append('" s="2"><v>').Append($v.ToOADate().ToString('R', $inv)).Append('</v></c>'); if ($width[$c] -lt 19) { $width[$c] = 19 }; continue }
                        $t = $v.ToString('yyyy-MM-dd HH:mm:ss', $inv)
                    } else { $t = if ($v -is [string]) { $v } else { [string](ConvertTo-EpsCellText $v) } }
                    if (-not $t.Length) { continue }
                    if ($t.IndexOfAny($ctl) -ge 0) { $t = [regex]::Replace($t, '[\x00-\x08\x0B\x0C\x0E-\x1F]', '') }
                    if ($t.Length -gt 32767) { $t = $t.Substring(0, 32767) }
                    $c0 = $t[0]; $st = if ($c0 -eq '=' -or $c0 -eq '+' -or $c0 -eq '-' -or $c0 -eq '@' -or $c0 -eq "`t" -or $c0 -eq "`r") { ' s="3"' } else { '' }
                    [void]$sd.Append('<c r="').Append($letters[$c]).Append($r).Append('" t="inlineStr"').Append($st).Append('><is><t xml:space="preserve">').Append([System.Security.SecurityElement]::Escape($t)).Append('</t></is></c>')
                    if ($width[$c] -lt $t.Length) { $width[$c] = $t.Length }
                }
                [void]$sd.Append('</row>')
            }
        }
        $sb = [Text.StringBuilder]::new($sd.Length + 1024)
        [void]$sb.Append('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">')
        $last = if ($nc) { "$($letters[$nc - 1])$([math]::Max(1, $r))" } else { 'A1' }
        if ($nc) {
            [void]$sb.Append('<dimension ref="A1:').Append($last).Append('"/>')
            [void]$sb.Append('<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>')
            [void]$sb.Append('<cols>')
            for ($c = 0; $c -lt $nc; $c++) { $w = [math]::Min(80, [math]::Max(8, $width[$c] + 3)); [void]$sb.Append('<col min="').Append($c + 1).Append('" max="').Append($c + 1).Append('" width="').Append($w).Append('" customWidth="1"/>') }
            [void]$sb.Append('</cols>')
        }
        [void]$sb.Append('<sheetData>').Append($sd.ToString()).Append('</sheetData>')
        if ($nc) { [void]$sb.Append('<autoFilter ref="A1:').Append($last).Append('"/>') }
        [void]$sb.Append('</worksheet>')
        $refs.Add($(if ($nc) { '$A$1:$' + $letters[$nc - 1] + '$' + [math]::Max(1, $r) } else { '' }))
        $e = $zip.CreateEntry("xl/worksheets/sheet$idx.xml", [IO.Compression.CompressionLevel]::Fastest); $w = [IO.StreamWriter]::new($e.Open(), $enc); $w.Write($sb.ToString()); $w.Dispose()
    }
    $ct = [Text.StringBuilder]::new('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>')
    $wb = [Text.StringBuilder]::new('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>')
    $rels = [Text.StringBuilder]::new('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">')
    $dn = [Text.StringBuilder]::new()
    for ($i = 1; $i -le $names.Count; $i++) {
        [void]$ct.Append("<Override PartName=`"/xl/worksheets/sheet$i.xml`" ContentType=`"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml`"/>")
        [void]$wb.Append("<sheet name=`"$([System.Security.SecurityElement]::Escape($names[$i - 1]))`" sheetId=`"$i`" r:id=`"rId$i`"/>")
        [void]$rels.Append("<Relationship Id=`"rId$i`" Type=`"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet`" Target=`"worksheets/sheet$i.xml`"/>")
        # the filter's range, as Excel itself writes it (a hidden name per sheet) - the filter buttons work in every reader
        if ($refs[$i - 1]) { [void]$dn.Append("<definedName name=`"_xlnm._FilterDatabase`" localSheetId=`"$($i - 1)`" hidden=`"1`">'$([System.Security.SecurityElement]::Escape($names[$i - 1]))'!$($refs[$i - 1])</definedName>") }
    }
    [void]$rels.Append("<Relationship Id=`"rId$($names.Count + 1)`" Type=`"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles`" Target=`"styles.xml`"/></Relationships>")
    [void]$wb.Append('</sheets>'); if ($dn.Length) { [void]$wb.Append('<definedNames>').Append($dn.ToString()).Append('</definedNames>') }; [void]$wb.Append('</workbook>')
    $put = [ordered]@{
        '[Content_Types].xml'        = $ct.Append('</Types>').ToString()
        '_rels/.rels'                = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'
        'xl/workbook.xml'            = $wb.ToString()
        'xl/_rels/workbook.xml.rels' = $rels.ToString()
        # styles: 0 plain, 1 bold header, 2 a date (yyyy-mm-dd hh:mm:ss), 3 text with the quote prefix (a formula-looking value stays text)
        'xl/styles.xml'              = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><numFmts count="1"><numFmt numFmtId="164" formatCode="yyyy\-mm\-dd\ hh:mm:ss"/></numFmts><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="4"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/><xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/><xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" quotePrefix="1"/></cellXfs></styleSheet>'
    }
    foreach ($p in $put.GetEnumerator()) { $e = $zip.CreateEntry($p.Key, [IO.Compression.CompressionLevel]::Fastest); $w = [IO.StreamWriter]::new($e.Open(), $enc); $w.Write($p.Value); $w.Dispose() }
    $zip.Dispose()
    , $ms.ToArray()   # one byte[] (a bare return would enumerate it into object[])
}

function ConvertTo-EpsIdentityCsv {
    # v1's Users.csv: ';'-separated, UTF-8, every value quoted
    param([object[]]$Rows)
    if (-not @($Rows).Count) { return '' }
    (@($Rows | ForEach-Object {
        $o = [ordered]@{}; foreach ($p in $_.PSObject.Properties) { $o[$p.Name] = if ($p.Value -is [datetime]) { $p.Value.ToString('yyyy-MM-dd HH:mm:ss') } else { $p.Value } }
        [pscustomobject]$o
    } | ConvertTo-Csv -Delimiter ';' -NoTypeInformation -UseQuotes Always)) -join "`r`n"
}

function New-EpsIdentityWorkbook {
    # the workbook (owner 2026-10-31: "excel is optional output"): v1's sheets in v1's order, then the new gap views;
    # tag columns named with their attribute; v1's licence-missing sheet with its five columns. Returns the bytes.
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Views, [Parameter(Mandatory)]$Config)
    $cat = @(Get-EpsIdentityViewCatalog)
    $v1 = 'Users_ALL', 'ActiveNoMFACorpSmartDevice', 'Devices', 'ActiveLastSignXDaysOrNoSignIn', 'ActiveLastSign90DaysOrNoSignIn', 'Active_NoMFA', 'ActiveOnlyADSignIn', 'SharedMailboxSignInEnabled', 'GuestsNoSignInLast90Days', 'CompliantMFAAuth', 'IncompliantMFAAuth', 'CompliantPasskeysAuth', 'IncompliantPasskeysAuth', 'OverProvisionedUsers', 'IncompliantUsers_LicenseMissing', 'Users_AD_Validated', 'Users_AD_NoValidation', 'SharedUsers_AD_Validated', 'SharedUsers_AD_NoValidation', 'ServiceAccount_AD_Validated', 'ServiceAccount_AD_NoValidation'   # v1's sheet order
    $sheets = [ordered]@{}
    foreach ($d in @($v1 | ForEach-Object { $n = $_; $cat | Where-Object Name -eq $n }) + @($cat | Where-Object { -not $_.V1 })) {
        $rows = @($Views[$d.Name])
        if ($d.Name -eq 'IncompliantUsers_LicenseMissing') { $rows = @($rows | Select-Object DisplayName, UserPrincipalName, HasMinimumNeededLicense, MinimumPlanNeeded, UserLicenseList) }
        # (2.1.127 build (2) review B: a device sheet's DevicesAsOfUtc as 'Devices as of', its held: / stale: value in plain words)
        $sheets[$d.Name] = @(if ($d.Kind -eq 'User') { Rename-EpsIdentityTagColumns -Rows $rows -Config $Config } else { foreach ($dr in $rows) { if ($dr -and $dr.PSObject.Properties['DevicesAsOfUtc']) { $o = [ordered]@{}; foreach ($pp in $dr.PSObject.Properties) { if ($pp.Name -ceq 'DevicesAsOfUtc') { $o['Devices as of'] = ConvertTo-EpsIdentityAsOfText $pp.Value } else { $o[$pp.Name] = $pp.Value } }; [pscustomobject]$o } else { $dr } } })
    }
    , (ConvertTo-EpsXlsx -Sheets $sheets)
}

function Read-EpsAdUserSnapshotForReport {
    # asks the hybrid worker for a fresh AD snapshot (it reads AD on its next cycle) and returns the one it has, if it is
    # younger than -FreshHours: SID -> the fields the correlation reads. $null = none (the run says so).
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$FreshHours = 36, [datetime]$NowUtc = [datetime]::UtcNow)
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ t = $NowUtc } -Query 'MERGE eps.AdUserSnapshotInfo AS d USING (SELECT 1 AS Id) AS s ON d.Id = s.Id WHEN MATCHED THEN UPDATE SET RequestedAtUtc = @t WHEN NOT MATCHED THEN INSERT (Id, RequestedAtUtc) VALUES (1, @t);' | Out-Null
    $info = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT RefreshedAtUtc FROM eps.AdUserSnapshotInfo WHERE Id = 1')[0]
    if (-not $info -or $info.RefreshedAtUtc -is [DBNull] -or -not $info.RefreshedAtUtc -or ([datetime]$info.RefreshedAtUtc) -lt $NowUtc.AddHours(-$FreshHours)) { return $null }
    $n = { param($v) if ($v -is [DBNull]) { $null } else { $v } }
    $map = @{}
    foreach ($r in Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Sid, Enabled, LockedOut, PasswordNeverExpires, CannotChangePassword, LastLogonUtc, AccountExpiresUtc, Description FROM eps.AdUserSnapshot') {
        $map[[string]$r.Sid] = @{ Enabled = & $n $r.Enabled; LockedOut = & $n $r.LockedOut; PasswordNeverExpires = & $n $r.PasswordNeverExpires; CannotChangePassword = & $n $r.CannotChangePassword
            LastLogon = & $n $r.LastLogonUtc; AccountExpires = & $n $r.AccountExpiresUtc; Description = & $n $r.Description }
    }
    $map
}

function Get-EpsIdentityAdReadFault {
    <# 2.1.138 TRUST-1 points 4, 7 and 8: is there no fresh AD snapshot because the hybrid worker's AD READ FAILED? Asked BEFORE this run asks
       for a new one. '' = no fault: no hybrid worker (absent by design - the run stays complete), the worker was never asked or only
       just asked, or it answered the last request (that answer is simply older than this report allows). Otherwise the reason in plain words. A read of
       this state that fails = '' (the run is judged as before, said in the log). -Detail gets the worker's own error, for the run log only. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow, [hashtable]$Detail = @{}, [int]$AnswerHours = 2)
    try {
        if ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT COUNT(*) FROM eps.WorkerHeartbeat') -lt 1) { return '' }
        $i = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT RequestedAtUtc, RefreshedAtUtc, Error FROM eps.AdUserSnapshotInfo WHERE Id = 1')[0]
    } catch { $Detail.Unread = (("$($_.Exception.Message)") -split "`n")[0]; return '' }
    if (-not $i -or $i.RequestedAtUtc -is [DBNull] -or -not $i.RequestedAtUtc) { return '' }
    $asked = [datetime]$i.RequestedAtUtc; $read = if ($i.RefreshedAtUtc -isnot [DBNull] -and $i.RefreshedAtUtc) { [datetime]$i.RefreshedAtUtc }
    $last = if ($read) { "its last good read is from $($read.ToString('yyyy-MM-dd HH:mm'))Z" } else { 'it has never read AD' }
    if ($i.Error -isnot [DBNull] -and "$($i.Error)".Trim()) { $Detail.Error = ("$($i.Error)".Trim() -split "`n")[0]; return "the hybrid worker could not read AD ($last)" }
    if ($asked -gt $NowUtc.AddHours(-$AnswerHours) -or ($read -and $read -ge $asked)) { return '' }
    "the hybrid worker has not read AD since it was asked at $($asked.ToString('yyyy-MM-dd HH:mm'))Z ($last); start it again, or remove it on the page Hybrid worker if the server is gone"
}

function Write-EpsIdentitySnapshot {
    # one run's snapshot: the rows (JSON), the gap view membership, the counts and pivots; then the oldest beyond -Keep go
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [Parameter(Mandatory)][hashtable]$Report,
          [Parameter(Mandatory)][System.Collections.IDictionary]$Views, [object[]]$Pivots = @(), $Config, [int]$Keep = 7)
    $counts = [ordered]@{}; foreach ($k in $Views.Keys) { $counts[$k] = @($Views[$k]).Count }
    # 2.1.107 (TRUST-1 point 8, 2.1.106 review: "never shown as resolved"): a device view whose device list was not read (nothing
    # kept) stores NULL - unknown, never 0 - so the next complete run never shows a red "+N since the previous snapshot"
    $ps = Get-EpsIdentityPartState -NotesJson (ConvertTo-Json -InputObject @($Report.Notes) -Compress)
    if ($ps.Count) { foreach ($v in @(Get-EpsIdentityViewCatalog)) { if ($counts.Contains("$($v.Name)") -and (Test-EpsIdentityViewUnread -View $v -State $ps)) { $counts["$($v.Name)"] = $null } } }
    $notKnown = if ($Config) { Get-EpsIdentityViewNotKnown -Users @($Report.Users) -Config $Config }
    $cfgJson = if ($Config) { $Config | Select-Object *, @{ n = 'Rules'; e = { $script:EpsIdentityRuleSet } }, @{ n = 'NotKnown'; e = { $notKnown } } -ExcludeProperty LicenseRules, Tags | ConvertTo-Json -Compress -Depth 4 }
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $RunId; u = @($Report.Users).Count; d = @($Report.Devices).Count
        v = ($counts | ConvertTo-Json -Compress); p = (ConvertTo-Json -InputObject @($Pivots) -Depth 6 -Compress); n = (ConvertTo-Json -InputObject @($Report.Notes) -Compress); c = $cfgJson } `
        -Query 'INSERT INTO eps.IdentitySnapshot (RunId, Users, Devices, ViewCountsJson, PivotsJson, NotesJson, ConfigJson) VALUES (@r, @u, @d, @v, @p, @n, @c)' | Out-Null
    $rows = [System.Data.DataTable]::new(); foreach ($c in 'RunId', 'Kind', 'ObjectId', 'Name', 'Data') { $col = $rows.Columns.Add($c); if ($c -eq 'RunId') { $col.DataType = [guid] } }
    foreach ($pair in @(@('User', $Report.Users, 'DisplayName'), @('Device', $Report.Devices, 'DeviceName'))) {
        $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($x in @($pair[1])) {
            if (-not $x.Id -or -not $seen.Add([string]$x.Id)) { continue }
            $r = $rows.NewRow(); $r.RunId = $RunId; $r.Kind = $pair[0]; $r.ObjectId = [string]$x.Id; $r.Name = [string]$x.($pair[2]); $r.Data = ($x | ConvertTo-Json -Compress -Depth 4); $rows.Rows.Add($r)
        }
    }
    $mem = [System.Data.DataTable]::new(); foreach ($c in 'RunId', 'ViewName', 'Kind', 'ObjectId') { $col = $mem.Columns.Add($c); if ($c -eq 'RunId') { $col.DataType = [guid] } }
    foreach ($d in Get-EpsIdentityViewCatalog) {
        if ($d.Group -eq 'Lists' -or -not $Views.Contains($d.Name)) { continue }   # a list is every row of its kind
        $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($x in @($Views[$d.Name])) { if ($x.Id -and $seen.Add([string]$x.Id)) { $r = $mem.NewRow(); $r.RunId = $RunId; $r.ViewName = $d.Name; $r.Kind = $d.Kind; $r.ObjectId = [string]$x.Id; $mem.Rows.Add($r) } }
    }
    try {
        Write-EpsBulk -ConnectionString $ConnectionString -Table 'eps.IdentityRow' -Data $rows
        Write-EpsBulk -ConnectionString $ConnectionString -Table 'eps.IdentityViewMember' -Data $mem
    } catch {
        # never a half snapshot: its rows and members go with it (cascade); the page keeps showing the previous one
        try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $RunId } -Query 'DELETE FROM eps.IdentitySnapshot WHERE RunId = @r' | Out-Null } catch { }
        throw
    }
    # keep the newest -Keep snapshots (the rows and members go with them: ON DELETE CASCADE)
    # 2.1.106 (review: a partial run's snapshot takes a slot - 7 partial runs would push the last COMPLETE report out): the newest
    # (2.1.138, TRUST-1 point 4: and the two complete ones before it - partial runs never push those out either)
    # snapshot of a run that ended Succeeded is NEVER deleted here, whatever its place (TRUST-1 point 2: the last complete report stays)
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ k = [math]::Max(1, $Keep) } -Query "DELETE FROM eps.IdentitySnapshot WHERE RunId IN (SELECT RunId FROM eps.IdentitySnapshot ORDER BY CreatedAtUtc DESC OFFSET @k ROWS) AND RunId NOT IN (SELECT TOP (3) s.RunId FROM eps.IdentitySnapshot s JOIN eps.Run r ON r.RunId = s.RunId WHERE r.Status = N'Succeeded' ORDER BY s.CreatedAtUtc DESC)" | Out-Null
    @{ Rows = $rows.Rows.Count; Members = $mem.Rows.Count; Counts = $counts }
}

function Write-EpsBulk {
    # a DataTable into a table (SqlBulkCopy; a test replaces this function with an in-memory one)
    # (the table names are literal, so the SQL-access test sees what this writes)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('eps.IdentityRow', 'eps.IdentityViewMember')][string]$Table, [Parameter(Mandatory)][System.Data.DataTable]$Data)
    if (-not $Data.Rows.Count) { return }
    $conn = New-EpsSqlConnection -ConnectionString $ConnectionString
    try {
        Open-EpsSqlConnection $conn
        # CheckConstraints: the tables have CHECK / FOREIGN KEY constraints - without the option SQL wants ALTER TABLE on them
        # (found live 2026-10-31: the engine role has INSERT only, as it should)
        $bcType = ($conn.GetType().FullName -replace 'SqlConnection$', 'SqlBulkCopy') -as [type]
        $bc = $bcType::new($conn, [Enum]::ToObject((($bcType.FullName + 'Options') -as [type]), 2), $null); $bc.BatchSize = (Get-EpsShrunkSize -Base 2000 -Min 100); $bc.BulkCopyTimeout = 600   # 2 = CheckConstraints; gap (4): smaller after repeated failed runs
        if ($Table -eq 'eps.IdentityRow') { $bc.DestinationTableName = 'eps.IdentityRow' } else { $bc.DestinationTableName = 'eps.IdentityViewMember' }
        foreach ($c in $Data.Columns) { [void]$bc.ColumnMappings.Add($c.ColumnName, $c.ColumnName) }
        $bc.WriteToServer($Data)
    } finally { $conn.Dispose() }
}

function Add-EpsIdentitySignInMethods {
    <#
      The per-user sign-in methods (EPS-SignInMethods.ps1, SecurityInsight's design): records every user's change key (the
      registration report's lastUpdatedDateTime + a hash of its methods; privileged = IsAdmin) for the SignInMethods job, and
      puts the CACHED detail on each user's row: SignInMethods (the types), SignInMethodsPhishingResistant, SignInMethodsReadAtUtc.
      No per-user Graph call here. A user not read yet keeps empty columns: unknown, never "no MFA". Never fails the run.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Report, [object[]]$Registration = @(), [scriptblock]$Log = { param($l, $m) })
    if (-not (Get-Command Update-EpsSignInMethodsKeys -ErrorAction SilentlyContinue)) { return }
    $reg = @{}; foreach ($e in @($Registration)) { if ($e -and $e.id) { $reg["$($e.id)".ToLowerInvariant()] = $e } }
    $users = @($Report.Users)
    $saved = @{}
    try {
        for ($i = 0; $i -lt $users.Count; $i += 2000) {
            $page = @($users[$i..([math]::Min($i + 2000, $users.Count) - 1)])
            $rows = foreach ($u in $page) {
                $id = "$($u.Id)".ToLowerInvariant(); if (-not $id) { continue }
                $k = Get-EpsSignInMethodsChangeKey -Entry $reg[$id]
                # owner 2026-11-09: "dont skip anything" / "that is the whoe nature of the report so we can catch anyone that is
                # missing auth details" - EVERY user is read per user: guests, disabled accounts, users with no method too
                [ordered]@{ u = $id; upn = "$($u.UserPrincipalName)"; p = [bool]($u.IsAdmin -eq $true); s = $(if ($k) { $k.Stamp }); h = $(if ($k) { $k.Hash }) }
            }
            foreach ($x in @(Update-EpsSignInMethodsKeys -ConnectionString $ConnectionString -Rows @($rows))) { $saved["$($x.UserId)"] = $x }
        }
    } catch { & $Log 'Warn' "the per-user sign-in methods could not be read or recorded this run ($($_.Exception.Message)) - those columns stay empty"; return }
    $n = 0
    foreach ($u in $users) {
        $x = $saved["$($u.Id)".ToLowerInvariant()]
        $s = if ($x) { Get-EpsSignInMethodsSummary -Detail ([string]$x.Detail) -ReadAtUtc $x.ReadAtUtc }
        $u | Add-Member -NotePropertyName SignInMethods -NotePropertyValue $(if ($s) { $s.Types } else { $null }) -Force
        $u | Add-Member -NotePropertyName SignInMethodsPhishingResistant -NotePropertyValue $(if ($s) { $s.Phishing } else { $null }) -Force
        $u | Add-Member -NotePropertyName SignInMethodsReadAtUtc -NotePropertyValue $(if ($s) { $s.ReadAtUtc } else { $null }) -Force
        if ($s) { $n++ }
    }
    & $Log 'Info' "per-user sign-in methods: $n of $($users.Count) user(s) read so far (the SignInMethods job reads the rest, admins first; a user not read yet is unknown)"
}

# ---- 2.1.106 TRUST-1 point 7 / 8: the part of the report a failed source feeds, kept from the last report that read it ----------
$script:EpsIdentityCarryMaxDays = 7   # TRUST-1 point 8: a carried part is carried for at most 7 days, then it is UNKNOWN
# 2.1.127 TRUST-1 v2 point 8: the stable code of a part carried past 7 days (<JOB>-SOURCE-STALE) - on the coded note, the run log and
# the views; the run record's catalogue code (one fix request per part and last-read date) stays eps-src-0106
$script:EpsIdentityStaleStableCode = 'IDENTITYREPORT-SOURCE-STALE'
$script:EpsIdentityDeviceColumns = @(foreach ($p in $script:EpsIdPlatforms) { foreach ($o in 'Corp', 'Personal') { "DeviceCount_${p}_$o" } }) + @('Device_SmartPhoneActive', 'Device_SmartPhoneActive_CorpOnly')

function Read-EpsIdentityCarrySource {
    <# The newest stored identity report (eps.IdentitySnapshot) - what a partial run keeps its held part from: @{ AsOfUtc (that
       report's time); Users = @{ objectId -> its row }; Devices = its Device rows (only with -Devices) }. No report yet, or a
       read that fails = $null (the held part is then UNKNOWN, never guessed). Read only.
       2.1.125 fix round 3 (TRUST-1 v2 point 9): -AdFallback - when the newest report cannot be read, the newest OLDER stored report
       that holds AD values (it read AD itself, or a row carries a dated ADAsOfUtc) is the carry source instead (FallbackFrom = its
       time), so the AD values and their dates carry on; none = $null as before. Values are only ever taken as stored. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [switch]$Devices, [switch]$AdFallback)
    $readOne = {
        param($snap)
        $users = @{}; $devs = [System.Collections.Generic.List[object]]::new()
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = [guid]$snap.RunId; d = [bool]$Devices } -Query "SELECT Kind, ObjectId, Data FROM eps.IdentityRow WHERE RunId = @r AND (Kind = 'User' OR (@d = 1 AND Kind = 'Device'))")) {
            if (-not $r -or $r.Data -is [DBNull]) { continue }
            $o = try { "$($r.Data)" | ConvertFrom-Json -ErrorAction Stop } catch { $null }
            if ($null -eq $o) { continue }
            if ("$($r.Kind)" -eq 'User') { $users["$($r.ObjectId)".ToLowerInvariant()] = $o } else { $devs.Add($o) }
        }
        # 2.1.125: did that report READ AD itself? (a report without a fresh AD snapshot carries the note 'no AD snapshot ...';
        # its rows then hold AD values only where they were held, each with its ADAsOfUtc)
        $nj0 = "$(if ($snap.NotesJson -isnot [DBNull]) { $snap.NotesJson })"
        $adRead = $nj0 -notmatch 'no AD snapshot'
        # 2.1.127 (TRUST-1 v2 point 9): did that report READ Exchange / Intune itself? (a report that could not read one carries its
        # plain note "the Exchange recipients could not be read" / "the Intune devices could not be read")
        $exRead = $nj0 -notmatch 'the Exchange recipients could not be read'
        $inRead = $nj0 -notmatch 'the Intune devices could not be read'
        @{ AsOfUtc = [datetime]::SpecifyKind([datetime]$snap.CreatedAtUtc, [DateTimeKind]::Utc); Users = $users; Devices = $devs.ToArray(); AdRead = $adRead; ExchangeRead = $exRead; IntuneRead = $inRead }
    }
    $snaps = $null
    try {
        $snaps = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP ($(if ($AdFallback) { 8 } else { 1 })) RunId, CreatedAtUtc, NotesJson FROM eps.IdentitySnapshot ORDER BY CreatedAtUtc DESC")
        if (-not $snaps.Count -or -not $snaps[0]) { return $null }
        return (& $readOne $snaps[0])
    } catch {
        if (-not $AdFallback -or -not $snaps -or $snaps.Count -lt 2) { return $null }
    }
    foreach ($sn in @($snaps | Select-Object -Skip 1)) {
        try {
            $c = & $readOne $sn
            $held = $c.AdRead -or @(@($c.Users.Values) | Where-Object { $_ -and $_.PSObject.Properties['ADAsOfUtc'] -and "$($_.ADAsOfUtc)" -notlike 'unknown*' -and (ConvertTo-EpsIdentityAsOf $_.ADAsOfUtc) } | Select-Object -First 1).Count
            if ($held) { $c.FallbackFrom = $c.AsOfUtc; return $c }
        } catch { }
    }
    $null
}

function Test-EpsIdentityAdEverStored {
    <# 2.1.125 review (PERF): did the stored reports EVER read AD? One read of the newest snapshot's notes: a report that read AD
       itself has no 'no AD snapshot' note; one that held AD values carries the coded 'part ad:' note. Neither = never read (an
       install without a hybrid worker): nothing to hold, so the caller skips reading the snapshot's rows. No snapshot = $false;
       a read that fails = $true (the rows are read as before - never a held value lost on a doubt). #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    [bool](Get-EpsIdentityAdStoredState -ConnectionString $ConnectionString).Ever
}

function Test-EpsIdentityPartEverStored {
    <# 2.1.127 TRUST-1 v2 point 9 (PERF, as Test-EpsIdentityAdEverStored): did the stored reports EVER have -Part (exchange | intune)?
       One read of the newest snapshot's notes: it read the source itself (no "could not be read" note for it), or it holds the part
       (its coded 'part <part>:' note). Neither = never had it: nothing to hold, the rows are not read. No snapshot = $false; a read
       that fails = $true (the rows are read - never a held finding lost on a doubt). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('exchange', 'intune')][string]$Part)
    try {
        $snap = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TOP (1) NotesJson FROM eps.IdentitySnapshot ORDER BY CreatedAtUtc DESC')[0]
        if (-not $snap) { return $false }
        $nj = "$(if ($snap.NotesJson -isnot [DBNull]) { $snap.NotesJson })"
        $fail = if ($Part -eq 'exchange') { 'the Exchange recipients could not be read' } else { 'the Intune devices could not be read' }
        if ($nj -notmatch [regex]::Escape($fail)) { return $true }
        # (build (3) review B: a part that was all stale - "stale for N>0" - was had too)
        [bool]($nj -match " part $($Part): [^`"]*?(kept|stale) for [1-9]" -or ($Part -eq 'intune' -and $nj -match ' part devicelist: [^"]*?(kept|stale) for [1-9]'))
    } catch { $true }
}

function Get-EpsIdentityAdStoredState {
    <# 2.1.125 fix round 2 (B): Test-EpsIdentityAdEverStored's read with the last AD read it names - @{ Ever; LastRead (UTC date or
       $null) }: the newest snapshot read AD itself = its time; else its coded 'part ad:' note's "source last read <date>". No
       snapshot = Ever $false; a read that fails = Ever $true, LastRead $null, Failed $true (as before: the rows are read - but a failed
       read never makes the AD part be written: fix round 4, review A). A 'part ad:' note that says "never in the stored reports" is
       NOT read once (Ever $false: a stuck unknown state from such a run clears itself); "an earlier read, date not known" is. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        $snap = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TOP (1) CreatedAtUtc, NotesJson FROM eps.IdentitySnapshot ORDER BY CreatedAtUtc DESC')[0]
        if (-not $snap) { return @{ Ever = $false; LastRead = $null; Failed = $false } }
        $nj = "$(if ($snap.NotesJson -isnot [DBNull]) { $snap.NotesJson })"
        if ($nj -notmatch 'no AD snapshot') { return @{ Ever = $true; LastRead = [datetime]::SpecifyKind([datetime]$snap.CreatedAtUtc, [DateTimeKind]::Utc); Failed = $false } }
        $m = [regex]::Match($nj, ' part ad: kept for [^"]*?\(source last read (\d{4}-\d\d-\d\d)\)')
        if ($m.Success) { return @{ Ever = $true; LastRead = (ConvertTo-EpsIdentityAsOf $m.Groups[1].Value); Failed = $false } }
        @{ Ever = [bool]($nj -match ' part ad: kept for [^"]*?\(source last read an earlier read, date not known\)'); LastRead = $null; Failed = $false }
    } catch { @{ Ever = $true; LastRead = $null; Failed = $true } }
}

function ConvertTo-EpsIdentityAsOf {
    # PURE. A row's '<part>AsOfUtc' (text or a date ConvertFrom-Json made) -> a UTC date, or $null ('unknown', empty, not a date)
    param($Value)
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $s = "$Value".Trim(); if (-not $s -or $s -eq 'unknown') { return $null }
    # 2.1.106 review round 2: 'unknown:<the last read>' keeps the real last read through every later partial run
    if ($s -like 'unknown:*') { $s = $s.Substring(8) }
    # 2.1.127 TRUST-1 v2 points 8 / 9: 'stale:<the last read>' (carried past 7 days - listed, not checked since that read) and
    # 'held:<the last read>' (the source switched off by design - held, not checked since that read) keep the last read too
    elseif ($s -like 'stale:*') { $s = $s.Substring(6) }
    elseif ($s -like 'held:*') { $s = $s.Substring(5) }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return $d }
    $null
}

function Set-EpsIdentityCarriedParts {
    <#
      PURE. TRUST-1 point 7: the part a failed source feeds is taken from -Carry (Read-EpsIdentityCarrySource), flagged with the
      date it was last READ: -Exchange = the mailbox type column (MailType -> MailTypeAsOfUtc), -Intune = the device columns
      ($script:EpsIdentityDeviceColumns -> DevicesAsOfUtc) and the Devices list. A value that was itself carried keeps its first
      date. Older than -MaxDays (point 8), no earlier report, or a user the earlier report did not have = UNKNOWN: the column is
      empty and its AsOfUtc says 'unknown' (never "no mailbox" / "no device"). Every other column is left exactly as read now.
      Returns @{ Notes; Parts; Carried; Unknown } (counts per part).
    #>
    <#
      2.1.125 -Ad (TRUST-1 v2 point 9): no fresh AD snapshot this run -> the AD columns ($script:EpsIdentityAdColumns) of every
      AD-synced user are HELD from the last report that read AD (ADAsOfUtc = that read), with NO 7-day limit (a source absent by
      design never resolves its findings; they retire with the user, or when AD is read again). A user that report did not have,
      or did not read in AD, is UNKNOWN (left out of the AD views, said). Cloud-only users have no AD values: untouched. When the
      stored reports never read AD at all (an install without a hybrid worker), nothing is held - the AD columns stay empty and
      no AD note is written (absent = complete, empty, no alarm).
    #>
    param([Parameter(Mandatory)][hashtable]$Report, $Carry, [switch]$Exchange, [switch]$Intune, [switch]$Ad, [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxDays = $script:EpsIdentityCarryMaxDays,
          # 2.1.125 fix round 2 (B): the stored reports DID read AD but the carry source could not be read (-Carry $null) - the AD part
          # is written UNKNOWN since that last read ('unknown:<date>' on every AD-synced user, the coded 'part ad:' note), so the
          # next run still treats AD as read once and keeps holding; the values themselves are not guessed
          [AllowNull()][object]$AdCarryFailedSince = $null,
          # fix round 3 (item 7): the stored reports read AD (Get-EpsIdentityAdStoredState) - the AD part is ALWAYS written (held, or
          # unknown - with the last read when one is known, else 'unknown' with no date), so the coded 'part ad:' note never drops
          [switch]$AdEverStored,
          # 2.1.127 TRUST-1 v2 point 9: the source is ABSENT BY DESIGN this run (switched off, not licensed, its right not in the
          # approved list) - the part the install had is HELD from the last read ("not known - not checked since <date>", no 7-day
          # limit, never read as fixed); an install that never had it holds nothing
          [switch]$ExchangeAbsent, [switch]$IntuneAbsent)
    $limit = $NowUtc.ToUniversalTime().AddDays(-$MaxDays)
    $iso = { param($d) $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    $notes = [System.Collections.Generic.List[string]]::new(); $parts = [System.Collections.Generic.List[string]]::new()
    $out = @{ Carried = @{}; Unknown = @{} }
    $out.LastRead = @{}; $out.StaleSince = @{}; $out.Stale = @{}
    $one = {
        # 2.1.127 -Hold 'absent' (TRUST-1 v2 point 9): the source is switched off / not licensed at this install - every value HELD
        # from the last read, no 7-day limit, flagged 'held:<that read>'; 'ad' = the AD hold of 2.1.125 (a plain date, as before)
        param([string]$Part, [string[]]$Columns, [string]$Flag, [string]$What, [scriptblock]$Only = $null, [bool]$NoLimit = $false, [bool]$PriorRead = $true, [AllowNull()][object]$UnknownSince = $null, [string]$NoDateText = 'never in the stored reports', [string]$Hold = '')
        $kept = 0; $unk = 0; $stale = 0; $oldest = $null; $newest = $null; $staleAt = $null
        $lim = if ($NoLimit) { [datetime]::MinValue } else { $limit }
        foreach ($u in @($Report.Users)) {
            if ($Only -and -not (& $Only $u)) { continue }
            $prior = if ($Carry -and $Carry.Users) { $Carry.Users["$($u.Id)".ToLowerInvariant()] }
            $asOf = $null; $wasUnknown = $false
            if ($prior) {
                $pf = $prior.PSObject.Properties[$Flag]
                $wasUnknown = [bool]($pf -and "$($pf.Value)" -like 'unknown*')
                # no flag = the value was read by that report itself - only when that report read the source (-PriorRead)
                $asOf = if ($pf -and "$($pf.Value)".Trim()) { ConvertTo-EpsIdentityAsOf $pf.Value } elseif ($PriorRead) { $Carry.AsOfUtc } else { $null }
            }
            if ($asOf -and (-not $newest -or $asOf -gt $newest)) { $newest = $asOf }
            $copy = { foreach ($c in $Columns) { $pv = $prior.PSObject.Properties[$c]; $u | Add-Member -NotePropertyName $c -NotePropertyValue $(if ($pv) { if ($pv.Value -is [datetime] -and $pv.Value.Kind -eq 'Local') { $pv.Value.ToUniversalTime() } else { $pv.Value } }) -Force } }
            # a value already unknown has nothing to keep - only its last-read date goes on
            if ($asOf -and $asOf -ge $lim -and -not $wasUnknown) {
                # (2.1.125: a date read back from the stored JSON as local time goes back to UTC, as the read wrote it)
                . $copy
                $u | Add-Member -NotePropertyName $Flag -NotePropertyValue $(if ($Hold -eq 'absent') { "held:$(& $iso $asOf)" } else { (& $iso $asOf) }) -Force
                $kept++; if (-not $oldest -or $asOf -lt $oldest) { $oldest = $asOf }
            } elseif ($asOf -and -not $wasUnknown -and -not $NoLimit) {
                # 2.1.127 TRUST-1 v2 point 8: carried past 7 days = the part is UNKNOWN (IDENTITYREPORT-SOURCE-STALE), but its findings
                # stay LISTED with the values of that last read, flagged 'stale:<that read>' - never dropped, never read as fixed,
                # never offered for an action (Get-EpsIdentityActionHeldRefusal)
                . $copy
                $u | Add-Member -NotePropertyName $Flag -NotePropertyValue "stale:$(& $iso $asOf)" -Force
                $stale++; if (-not $staleAt -or $asOf -gt $staleAt) { $staleAt = $asOf }
            } else {
                # (build (1) review A LOW: a part already stale before 2.1.127 - its rows 'unknown:<date>' past the limit - keeps its
                # StaleSince, so the stable code and the one fix request still follow it)
                if (-not $NoLimit -and $asOf -and $wasUnknown -and $asOf -lt $lim -and (-not $staleAt -or $asOf -gt $staleAt)) { $staleAt = $asOf }
                foreach ($c in $Columns) { $u | Add-Member -NotePropertyName $c -NotePropertyValue $null -Force }
                # 2.1.106 review round 2: the last real read travels with the marker ('unknown:<date>'), so a later partial run
                # (whose carry source holds only markers) still says - and registers - the same date
                # (fix round 2, B: no earlier row to read, but the part WAS read once - unknown since that read)
                if (-not $asOf -and $UnknownSince) { $asOf = $UnknownSince; if (-not $newest -or $asOf -gt $newest) { $newest = $asOf } }
                $u | Add-Member -NotePropertyName $Flag -NotePropertyValue $(if ($asOf) { "unknown:$(& $iso $asOf)" } else { 'unknown' }) -Force
                $unk++
            }
        }
        $out.Carried[$Part] = $kept; $out.Unknown[$Part] = $unk; $out.Stale[$Part] = $stale
        $out.LastRead[$Part] = $(if ($newest) { (& $iso $newest) } else { '' })
        $out.StaleSince[$Part] = $(if ($staleAt) { (& $iso $staleAt) } else { '' })
        # the CODED note (Get-EpsIdentityPartState reads it back for the page, the views and the export): one per part
        $head = "$($script:EpsIdentityParts[$Part].Code) part $($Part): kept for $kept user(s)$(if ($oldest) { " (the oldest read $((& $iso $oldest).Substring(0, 10)))" }), unknown for $unk user(s) (source last read $(if ($newest) { (& $iso $newest).Substring(0, 10) } else { $NoDateText }))"
        if ($stale -or $staleAt) { $head += ", stale for $stale user(s) (not checked since $((& $iso $staleAt).Substring(0, 10)), $($script:EpsIdentityStaleStableCode))" }
        $since = if ($newest) { (& $iso $newest).Substring(0, 10) } else { 'an earlier read' }
        # 2.1.128 (2.1.127 build (4) review minor): the note names the column as the page labels it - AD as of, never the raw ADAsOfUtc
        $colLabel = if ($Part -eq 'exchange') { 'Mailbox type as of' } elseif ($Part -eq 'intune') { 'Devices as of' } elseif ($Part -eq 'ad') { 'AD as of' } else { $Flag }
        # 2.1.130 (2.1.127-129 review minor): the page text (after the coded head) short and plain; the stable code stays in the head
        # and in the run log, never in the page text
        $srcName = if ($Part -eq 'exchange') { 'Exchange Online' } else { 'Intune' }
        $short = if ($Part -eq 'exchange') { 'Mailbox type' } elseif ($Part -eq 'intune') { 'Device columns' } else { $What }
        if ($Hold -eq 'absent') { $notes.Add("$head - $short not known - not checked since $($since): $srcName is not licensed, so the last read's findings are held (column $colLabel). To read it again, license or switch on $srcName.") }
        elseif ($NoLimit) { $notes.Add("$head - $What not known since $($since): no fresh read this run, so the values of the last report that read them are shown (see the column $colLabel) - never read as fixed; a user with no earlier read is left out of the views that depend on them") }
        else { $notes.Add("$head - $What not read this run, kept from the last report that read it for at most $MaxDays days (see the column $colLabel)$(if ($stale) { "; past $MaxDays days the part is unknown and its findings stay listed as not checked since $((& $iso $staleAt).Substring(0, 10)) - never read as fixed, never offered for an action" }); a user with an unknown $What is left out of the views that depend on it") }
        $parts.Add("$What kept for $kept user(s), unknown for $unk$(if ($stale) { ", not checked since $((& $iso $staleAt).Substring(0, 10)) for $stale" })")
    }
    # 2.1.127: a held part counts as read once only when the stored reports had it - an install that never had the source holds nothing
    # (absent = complete, empty, no alarm: TRUST-1 points 7 / 9)
    $hadPart = { param([string]$Flag, [bool]$ReadFlag) [bool]($Carry -and ($ReadFlag -or @(@(if ($Carry.Users) { $Carry.Users.Values }) | Where-Object { $_ -and $_.PSObject.Properties[$Flag] -and (ConvertTo-EpsIdentityAsOf $_.PSObject.Properties[$Flag].Value) } | Select-Object -First 1).Count)) }
    if ($Exchange) { & $one 'exchange' @('MailType') 'MailTypeAsOfUtc' 'the mailbox types (Exchange)' }
    elseif ($ExchangeAbsent -and (& $hadPart 'MailTypeAsOfUtc' ([bool]$Carry.ExchangeRead))) { & $one 'exchange' @('MailType') 'MailTypeAsOfUtc' 'the mailbox types (Exchange)' $null $true ([bool]$Carry.ExchangeRead) $null 'never in the stored reports' 'absent' }
    $intuneHold = if ($Intune) { 'carry' } elseif ($IntuneAbsent -and ((& $hadPart 'DevicesAsOfUtc' ([bool]$Carry.IntuneRead)) -or @(if ($Carry) { $Carry.Devices }).Count)) { 'absent' } else { '' }
    if ($intuneHold) {
        if ($intuneHold -eq 'absent') { & $one 'intune' $script:EpsIdentityDeviceColumns 'DevicesAsOfUtc' 'the device columns (Intune)' $null $true ([bool]$Carry.IntuneRead) $null 'never in the stored reports' 'absent' }
        else { & $one 'intune' $script:EpsIdentityDeviceColumns 'DevicesAsOfUtc' 'the device columns (Intune)' }
        # the Devices list: the last report's rows, each with the date it was read - past the limit LISTED as not checked since that
        # read (2.1.127 point 8, flagged 'stale:'), or all HELD when Intune is switched off by design (point 9, flagged 'held:')
        $dl = [System.Collections.Generic.List[object]]::new(); $dOld = $null; $dNew = $null; $dStale = 0; $dStaleAt = $null
        foreach ($d in @(if ($Carry) { $Carry.Devices })) {
            if (-not $d) { continue }
            $pf = $d.PSObject.Properties['DevicesAsOfUtc']
            $dWasUnknown = [bool]($pf -and "$($pf.Value)" -like 'unknown*')
            $asOf = if ($pf -and "$($pf.Value)".Trim()) { ConvertTo-EpsIdentityAsOf $pf.Value } else { $Carry.AsOfUtc }
            if ($asOf -and (-not $dNew -or $asOf -gt $dNew)) { $dNew = $asOf }
            if (-not $asOf -or $dWasUnknown) { continue }
            if ($intuneHold -eq 'absent') { $d | Add-Member -NotePropertyName DevicesAsOfUtc -NotePropertyValue "held:$(& $iso $asOf)" -Force; $dl.Add($d); if (-not $dOld -or $asOf -lt $dOld) { $dOld = $asOf }; continue }
            if ($asOf -lt $limit) { $d | Add-Member -NotePropertyName DevicesAsOfUtc -NotePropertyValue "stale:$(& $iso $asOf)" -Force; $dl.Add($d); $dStale++; if (-not $dStaleAt -or $asOf -gt $dStaleAt) { $dStaleAt = $asOf }; continue }
            $d | Add-Member -NotePropertyName DevicesAsOfUtc -NotePropertyValue (& $iso $asOf) -Force
            $dl.Add($d); if (-not $dOld -or $asOf -lt $dOld) { $dOld = $asOf }
        }
        $Report.Devices = $dl.ToArray()
        $dKept = $dl.Count - $dStale
        $out.Stale['devicelist'] = $dStale
        if ($dStaleAt -and (-not $out.StaleSince['intune'] -or (ConvertTo-EpsIdentityAsOf $out.StaleSince['intune']) -lt $dStaleAt)) { $out.StaleSince['intune'] = (& $iso $dStaleAt) }
        # the list's last read: its own newest row, else the device columns' last read (kept through 'unknown:<date>')
        $lrD = if ($dNew) { (& $iso $dNew).Substring(0, 10) } elseif ($out.LastRead['intune']) { "$($out.LastRead['intune'])".Substring(0, 10) } else { 'never in the stored reports' }
        $dHead = "eps-src-0103 part devicelist: kept for $dKept device(s)$(if ($dOld) { " (the oldest read $((& $iso $dOld).Substring(0, 10)))" }), unknown for 0 device(s) (source last read $lrD)$(if ($dStale) { ", stale for $dStale device(s) (not checked since $((& $iso $dStaleAt).Substring(0, 10)), $($script:EpsIdentityStaleStableCode))" })"
        if ($intuneHold -eq 'absent') { $notes.Add("$dHead - Devices list not known - not checked since $($lrD): Intune is not licensed, so the last read's devices are held. To read it again, license or switch on Intune.") }
        else { $notes.Add("$dHead - the Devices list was not read this run: the devices kept from the last report that read them (at most $MaxDays days old)$(if ($dStale) { "; $dStale older device(s) stay listed as not checked since $((& $iso $dStaleAt).Substring(0, 10)) - never read as fixed" }); none kept = the device views' result is unknown") }
    }
    if ($Ad) {
        # only when the stored reports EVER read AD: that report itself, or a held value (a dated ADAsOfUtc) on any of its rows
        # (fix round 2, B: a row 'unknown:<date>' - the part was read once, then not - counts as read once too)
        $everRead = [bool]($Carry -and ($Carry.AdRead -or @(@(if ($Carry.Users) { $Carry.Users.Values }) | Where-Object { $_ -and $_.PSObject.Properties['ADAsOfUtc'] -and (ConvertTo-EpsIdentityAsOf $_.ADAsOfUtc) } | Select-Object -First 1).Count))
        $failedSince = if (-not $Carry -and $AdCarryFailedSince) { ConvertTo-EpsIdentityAsOf $AdCarryFailedSince } else { $null }
        if ($everRead -or $failedSince -or $AdEverStored) {
            # an AD-synced user (Entra says so) - a cloud-only user has no AD values to hold
            # (fix round 4, item 4: AD read once but its date not known = its own phrase, never "never in the stored reports" - that one means AD
            # was never read and does not count as read once: Get-EpsIdentityAdStoredState)
            & $one 'ad' $script:EpsIdentityAdColumns 'ADAsOfUtc' 'the AD values' { param($u) $u.AD_OnPremisesSyncEnabled -eq $true } $true ([bool]($Carry -and $Carry.AdRead)) $failedSince $(if ($AdEverStored) { 'an earlier read, date not known' } else { 'never in the stored reports' })
            # 2.1.125 walk-through: EVERY user row carries ADAsOfUtc (empty = $null for a row with no held AD value, e.g. a
            # cloud-only user), so a workbook sheet (its columns come from its first row) and the page's column list (read from
            # sample rows) always have the column whenever any AD value is held. $null, never '': the column stays a date.
            foreach ($u in @($Report.Users)) { if ($u -and -not $u.PSObject.Properties['ADAsOfUtc']) { $u | Add-Member -NotePropertyName ADAsOfUtc -NotePropertyValue $null -Force } }
        }
    }
    @{ Notes = $notes.ToArray(); Parts = $parts.ToArray(); Carried = $out.Carried; Unknown = $out.Unknown; LastRead = $out.LastRead; StaleSince = $out.StaleSince; Stale = $out.Stale }
}

# ---- 2.1.106 TRUST-1 point 8 ("ONE fix request opens for the part (it has failed for a week)"): a held part that went past 7
# days is reported ONCE - the run where it BECOMES stale carries eps-src-0106 with the part as its missing name; the same stale
# part (the same last-read date) is never reported again (eps.UplinkState 'identity.stale.<part>' = that date). PIM's pattern
# (Register-PimTrustStaleReport, AA-SOURCE-STALE: id = job | part | since, registered once), on EPS's run record.
$script:EpsIdentityStaleCode = 'eps-src-0106'
function Register-EpsIdentityStalePart {
    <# -> $true when THIS run is the first to report -Part stale since -SinceUtc (the caller adds eps-src-0106); $false when it
       was reported already, or when the register cannot be read / written (never a second report on a doubt: a write that
       failed is retried by the next run). Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('exchange', 'intune', 'ad')][string]$Part, [Parameter(Mandatory)][string]$SinceUtc, [scriptblock]$Log = { param($l, $m) })
    $name = "identity.stale.$Part"
    try {
        $was = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $name } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')".Trim()
        if ($was -ceq $SinceUtc) { return $false }
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $name; v = $SinceUtc } -Query 'MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);' | Out-Null
        $true
    } catch { & $Log 'Warning' "the stale $Part part could not be registered ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again"; $false }
}

function Invoke-EpsIdentityReportJob {
    <#
    .SYNOPSIS
        The identity report run (job IdentityReport): READ ONLY towards the tenant and AD. Settings -> collect -> correlate
        -> views + pivots -> the snapshot the GUI reads -> optionally the workbook by mail (IdentityReport.MailWorkbook).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [string]$TenantId = $env:EPS_TENANT_ID,
          [string]$Version = '2.0.0', [scriptblock]$Log = { param($l, $m) }, [datetime]$NowUtc = [datetime]::UtcNow, [hashtable]$Sources)
    $settings = @{}; foreach ($s in Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Name, Value FROM eps.Setting WHERE Name LIKE 'IdentityReport.%'") { $settings[[string]$s.Name] = [string]$s.Value }
    $cfg = Get-EpsIdentityReportConfig -Settings $settings -TagTypes @((Read-EpsTagTypes -ConnectionString $ConnectionString).Values | ForEach-Object { [pscustomobject]$_ })
    $adDetail = @{}; $adFault = Get-EpsIdentityAdReadFault -ConnectionString $ConnectionString -NowUtc $NowUtc -Detail $adDetail   # 2.1.138: before this run's own request
    if ($adDetail.Unread) { & $Log 'Warning' "the hybrid worker's AD read state could not be read ($($adDetail.Unread))" }
    $ad = Read-EpsAdUserSnapshotForReport -ConnectionString $ConnectionString -NowUtc $NowUtc
    if ($null -ne $ad) { $adFault = '' }   # a fresh AD read is there: nothing is held, whatever a later try said
    $hasWorker = if (Get-Command Test-EpsWorkerSetUp -ErrorAction SilentlyContinue) { Test-EpsWorkerSetUp -ConnectionString $ConnectionString } else { $true }   # 2.1.147: without a hybrid worker the log says nothing about AD
    if ($null -ne $ad -or $hasWorker) { & $Log 'Info' $(if ($null -eq $ad) { 'no fresh AD snapshot yet (the hybrid worker reads AD on its next cycle) - the AD values are held from the last report that read AD (empty when none did)' } else { "AD snapshot: $($ad.Count) user(s)" }) }
    $src = if ($Sources) { $Sources.AdUsers = $ad; $Sources } else { Read-EpsIdentitySources -TenantId $TenantId -AdUsers $ad -Log $Log }   # -Sources: a test's data
    # 2.1.106 TRUST-1 point 7 ("holding is per workload / surface: hold only what that unread workload feeds ... keep the readable
    # surfaces' rows, the missing ones flagged with their last good date"): a failed Exchange read (eps-src-0104) holds ONLY the
    # mailbox type column, a failed Intune read (eps-src-0103) ONLY the device columns and the Devices list. The rest of the report
    # is written as read now; the held part is KEPT from the last report that read it, with that date, for at most 7 days (point 8),
    # then UNKNOWN (empty, said, never "none"). The run stays PARTIAL (the source failed THIS time - its right is approved), and
    # it sends no workbook mail and no Log Analytics rows (point 1); the Pro passkey tracker still counts it (it reads only the
    # registration report, read whole); the heartbeat's Published stays the last complete run.
    $why = [System.Collections.Generic.List[string]]::new(); $codes = [System.Collections.Generic.List[string]]::new(); $srcs = [System.Collections.Generic.List[string]]::new()
    $partial = [bool]($src.IntunePartial -or $src.ExchangePartial -or $adFault)
    if ($adFault) {
        # 2.1.138 TRUST-1 points 4 / 7 (Invardia's audit): a hybrid worker whose AD read failed is a source NOT READ, like Intune and Exchange - never
        # "absent by design": the AD values are held with their date, and the run is partial (after 7 days: eps-src-0106)
        & $Log 'Warning' "eps-src-0102: partial run - $adFault$(if ($adDetail.Error) { ": $($adDetail.Error)" }). Only the AD values are held: they are kept from the last report that read them, everything else is current; this run sends no workbook mail and no Log Analytics rows; repair the hybrid worker's AD read and the next run is complete"
        $why.Add("$adFault - check the hybrid worker on its server"); $codes.Add('eps-src-0102'); $srcs.Add('ad-snapshot')
    }
    if ($src.IntunePartial) {
        & $Log 'Warning' "eps-src-0103: partial run - $($src.IntunePartial). Only the device columns and the Devices list are held: they are kept from the last report that read them (at most 7 days), everything else is current; this run sends no workbook mail and no Log Analytics rows; grant the right and the next run is complete"
        $why.Add('the Intune devices could not be read (403): the approved right DeviceManagementManagedDevices.Read.All is missing'); $codes.Add('eps-src-0103'); $srcs.Add('intune-devices')
    }
    if ($src.ExchangePartial) {
        & $Log 'Warning' "eps-src-0104: partial run - $($src.ExchangePartial). Only the mailbox type column is held: it is kept from the last report that read it (at most 7 days), everything else is current; this run sends no workbook mail and no Log Analytics rows; grant the Exchange right and the next run is complete"
        $why.Add('the Exchange recipients could not be read (401/403): Exchange.ManageAsApp and the Exchange Recipient Administrator role are missing - grant them with Grant-EpsEnginePermissions -Exchange'); $codes.Add('eps-src-0104'); $srcs.Add('exchange-recipients')
    }
    $rep = ConvertTo-EpsIdentityRows -Sources $src -Config $cfg -NowUtc $NowUtc
    $carried = $null; $adHeld = $null
    # 2.1.125 TRUST-1 v2 point 9: no fresh AD snapshot = the AD values HELD from the last report that read AD ("not known since
    # <date>"); the run stays complete (AD absent by design is never partial) - only the held values and the note change
    $noAd = $null -eq $src.AdUsers
    # 2.1.125 review (PERF): an install with no hybrid worker never read AD - one cheap read of the newest snapshot's notes says so,
    # before every User row of it is read and parsed (Test-EpsIdentityAdEverStored; a failed read = read the rows as before)
    $adSt = if ($noAd) { Get-EpsIdentityAdStoredState -ConnectionString $ConnectionString } else { @{ Ever = $false; LastRead = $null } }
    $holdAd = $noAd -and ($partial -or $adSt.Ever)   # (Test-EpsIdentityAdEverStored's read, with its last read date: Get-EpsIdentityAdStoredState)
    # 2.1.127 TRUST-1 v2 point 9: Exchange / Intune ABSENT BY DESIGN this run (no service plan for it in the tenant: not licensed) - the
    # run stays complete; the findings the install had are HELD from the last read - 2.1.130: the note's page text reads "Mailbox type /
    # Device columns / Devices list not known - not checked since <date>: <source> is not licensed, so the last read's findings are
    # held (column ...). To read it again, license or switch on <source>."; the stable code stays in the coded head and the run log
    # (PERF, as the AD check of 2.1.125: one cheap read of the newest snapshot's notes - an install that never had the source never
    # reads the previous rows for it, every run)
    $absentX = [bool]$src.ExchangeAbsent -and (Test-EpsIdentityPartEverStored -ConnectionString $ConnectionString -Part exchange)
    $absentI = [bool]$src.IntuneAbsent -and (Test-EpsIdentityPartEverStored -ConnectionString $ConnectionString -Part intune)
    if ($partial -or $holdAd -or $absentX -or $absentI) {
        # fix round 3 (item 3): the newest report cannot be read = the newest older one that holds AD values is the carry source
        $carry = Read-EpsIdentityCarrySource -ConnectionString $ConnectionString -Devices:([bool]($src.IntunePartial -or $absentI)) -AdFallback:$holdAd
        if ($carry -and $carry.FallbackFrom) { & $Log 'Warning' "the previous identity report could not be read - the held values are taken from the report of $($carry.FallbackFrom.ToString('yyyy-MM-dd HH:mm'))Z (the newest that holds AD values), each with its own date" }
        # fix round 2 (B) + round 3 (items 4 / 7): no carry source at all while the stored reports read AD = the AD part UNKNOWN since
        # the last read (no date known = 'unknown', never guessed) - the coded note is still written, so the next run still holds
        $adLost = $holdAd -and $null -eq $carry -and [bool]$adSt.Ever -and -not $adSt.Failed   # (fix round 4: a failed state read never writes the AD part)
        $adFailed = if ($adLost -and $adSt.LastRead) { $adSt.LastRead } else { $null }
        if ($adLost) { & $Log 'Warning' "the previous identity report could not be read - the AD values are not known since $(if ($adFailed) { $adFailed.ToString('yyyy-MM-dd') } else { 'an earlier read' }) for this run (unknown, never shown as fixed); the next run holds them again" }
        $carried = Set-EpsIdentityCarriedParts -Report $rep -Carry $carry -Exchange:([bool]$src.ExchangePartial) -Intune:([bool]$src.IntunePartial) -Ad:$holdAd -NowUtc $NowUtc -AdCarryFailedSince $adFailed -AdEverStored:($holdAd -and [bool]$adSt.Ever -and -not $adSt.Failed) -ExchangeAbsent:$absentX -IntuneAbsent:$absentI
        foreach ($hp in 'exchange', 'intune') {
            if (-not (($hp -eq 'exchange' -and $absentX) -or ($hp -eq 'intune' -and $absentI)) -or -not $carried.Carried.Contains($hp)) { continue }
            & $Log 'Info' "$($script:EpsIdentityParts[$hp].What) not known - not checked since $(if ($carried.LastRead[$hp]) { "$($carried.LastRead[$hp])".Substring(0, 10) } else { 'an earlier read' }): the source is not licensed for this tenant - $([int]$carried.Carried[$hp]) user(s) keep the findings of that read (held, never read as fixed); the run stays complete"
        }
        if ($carried.Carried.Contains('ad')) {
            $adHeld = @{ Kept = [int]$carried.Carried['ad']; Unknown = [int]$carried.Unknown['ad']; LastRead = "$($carried.LastRead['ad'])" }
            $adSince = if ($adHeld.LastRead) { $adHeld.LastRead.Substring(0, 10) } else { 'an earlier read' }
            # the plain note keeps its words 'no AD snapshot' (the next run reads them: this report did not read AD itself)
            $rep.Notes = @(@($rep.Notes) | ForEach-Object { if ("$_" -like 'no AD snapshot*') { "no AD snapshot ($(if ($adFault) { $adFault } else { 'no hybrid worker, or none fresher than 36 h' })): the AD values are not known since $adSince - held from the last report that read AD, never shown as fixed" } else { $_ } })
            & $Log 'Info' "AD values not known since $($adSince): held from the last report that read AD for $($adHeld.Kept) user(s); $($adHeld.Unknown) AD-synced user(s) with no earlier AD read are left out of the AD views"
        }
        $rep.Notes = @(@($rep.Notes) + @($carried.Notes))
        if (-not $partial -and -not $carried.Notes.Count) { $carried = $null }   # no AD / Exchange / Intune read ever: nothing held, nothing said (as before)
    }
    # TRUST-1 point 8: a part past 7 days = eps-src-0106 ONCE (its missing name the part's source)
    # 2.1.138: the AD values have no 7-day limit of their own (point 9), but a FAILED AD read older than 7 days is reported the same way
    if ($carried -and $adFault -and $carried.LastRead -and "$($carried.LastRead['ad'])" -and (ConvertTo-EpsIdentityAsOf $carried.LastRead['ad']) -lt $NowUtc.ToUniversalTime().AddDays(-$script:EpsIdentityCarryMaxDays)) { $carried.StaleSince['ad'] = "$($carried.LastRead['ad'])" }
    $staleParts = [System.Collections.Generic.List[string]]::new()
    if ($carried) {
        foreach ($p in @($carried.StaleSince.Keys)) {
            $since = "$($carried.StaleSince[$p])"; if (-not $since) { continue }
            # 2.1.127 TRUST-1 v2 point 8: the part is UNKNOWN with its stable code; its findings stay LISTED as not checked since that
            # read (never dropped, never mailed as resolved, never offered for an action); ONE fix request per part (eps-src-0106)
            & $Log 'Warning' "$($script:EpsIdentityStaleStableCode) ($($script:EpsIdentityStaleCode)): the identity report's $($script:EpsIdentityParts[$p].What) part has not been read for more than $script:EpsIdentityCarryMaxDays days - unknown; its findings stay listed as not checked since $($since.Substring(0, [Math]::Min(10, $since.Length))), never read as fixed and never offered for an action"
            if (Register-EpsIdentityStalePart -ConnectionString $ConnectionString -Part $p -SinceUtc $since -Log $Log) { $staleParts.Add($script:EpsIdentityParts[$p].Source) }
        }
    }
    if ($carried) { Set-EpsIdentitySharedMailboxReason -Rows @($rep.Users) }   # a held mailbox type was put back on the rows
    foreach ($n in $rep.Notes) { if (-not $hasWorker -and "$n" -like 'no AD snapshot (no hybrid worker*') { continue }; & $Log 'Warn' $n }
    Add-EpsIdentitySignInMethods -ConnectionString $ConnectionString -Report $rep -Registration @($src.Registration) -Log $Log
    $views = Get-EpsIdentityViews -Report $rep -Config $cfg -NowUtc $NowUtc
    $pivots = foreach ($p in Get-EpsIdentityPivotCatalog) {
        $f = $p.Filter; $pv = Get-EpsIdentityPivot -Rows @($views[$p.View] | Where-Object { & $f $_ }) -RowKey $p.Rows -ColumnKey $p.Columns
        [pscustomobject]@{ Name = $p.Name; Title = $p.Title; View = $p.View; Kind = $p.Kind; Rows = $p.Rows; Columns = $p.Columns; Pivot = $pv }
    }
    $keep = [int]$(if ($settings['IdentityReport.KeepRuns']) { $settings['IdentityReport.KeepRuns'] } else { '7' })
    $w = Write-EpsIdentitySnapshot -ConnectionString $ConnectionString -RunId $RunId -Report $rep -Views $views -Pivots @($pivots) -Config $cfg -Keep $keep
    $gaps = @(Get-EpsIdentityViewCatalog | Where-Object { $_.Severity -in 'High', 'Medium' -and $w.Counts[$_.Name] -gt 0 })
    & $Log 'Info' "snapshot: $(@($rep.Users).Count) user(s), $(@($rep.Devices).Count) device(s), $($gaps.Count) open High / Medium gap view(s)"
    # V1-PARITY P11: the users to Log Analytics (EntraUsersMetadata_CL) + v1's exposure lists - when switched on; never
    # fails the run (the engine loads EPS-LogAnalytics.ps1; nothing else runs this)
    # 2.1.106 TRUST-1 point 1 / 7: a partial run's data never goes out (no Log Analytics rows, no workbook mail) - said once
    # (exact, 2.1.106 review: the Pro passkey tracker still counts this run - it reads only the registration report, which was read whole)
    if ($partial) { & $Log 'Info' 'partial run: the report is written with the held part kept from its last read; this run sends no Log Analytics rows and no workbook mail (the next complete run does). The Pro passkey tracker still counts it: it reads only the registration report, which was read whole.' }
    $la = if (-not $partial -and (Get-Command Invoke-EpsIdentityLogAnalytics -ErrorAction SilentlyContinue)) { Invoke-EpsIdentityLogAnalytics -ConnectionString $ConnectionString -RunId $RunId -Users @($rep.Users) -Config $cfg -NowUtc $NowUtc -Log $Log }
    $mail = $null
    if (-not $partial -and "$($settings['IdentityReport.MailWorkbook'])" -eq 'true') {
        $bytes = New-EpsIdentityWorkbook -Views $views -Config $cfg
        $mc = Get-EpsMailConfig -ConnectionString $ConnectionString
        # V1-PARITY P12: the report's own recipients (v1's Mail_Identity_Maintenance_TO); none = the alert recipients
        $own = @(try { @("$($settings['IdentityReport.MailRecipients'])" | ConvertFrom-Json) } catch { @() }) | Where-Object { "$_".Trim() }
        if (@($own).Count) { $mc.Recipients = @($own) }
        # MAIL-3 subject + the MAIL-2 body (BRAND-2 header, the button to the Identity page, the footer) - was hand-made HTML
        $rows = @($gaps | ForEach-Object { [pscustomobject]@{ Severity = $_.Severity; 'Open gap' = $_.Title; Count = $w.Counts[$_.Name] } })
        $html = New-EpsMailBody -Summary "The identity report of $($mc.Environment), $($NowUtc.ToString('yyyy-MM-dd HH:mm')) UTC: $(@($rep.Users).Count) users, $(@($rep.Devices).Count) devices, $($gaps.Count) open High / Medium gap view(s). The workbook is attached." `
            -Rows $rows -Columns 'Severity', 'Open gap', 'Count' -WhatToDo $(Get-EpsIdentityMailWhatToDo -AdHeld $adHeld -Carried $carried -HeldParts @(@(if ($absentX) { 'exchange' }) + @(if ($absentI) { 'intune' }))) `
            -ButtonText 'Open the identity report' -ButtonPage 'identity' -Footer @{ Environment = $mc.Environment; TenantName = $mc.TenantName; TenantId = $mc.TenantId; Version = $Version }
        $mail = Send-EpsMail -PrefType 'report' -Config $mc -Subject (New-EpsMailSubject -Environment $mc.Environment -What 'Identity report') -Html $html -Attachments @(@{ Name = "Users-$($NowUtc.ToString('yyyyMMdd')).xlsx"; Bytes = $bytes; ContentType = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' })
        & $Log $(if ($mail.Sent) { 'Info' } else { 'Warn' }) "workbook mail: $($mail.Reason)"
        # MAIL-RETRY (2.1.74, Invardia 2026-11-26): the report mail is NOT sent again (the next report is the next mail) - a
        # failed send while mail IS set up is kept as its time for the heartbeat (Mail.identityReportFailedUtc); a sent one clears it
        if (Get-Command Set-EpsUplinkState -ErrorAction SilentlyContinue) {
            try { Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'mail.identityReport.failedUtc' -Value $(if (-not $mail.Sent -and "$($mc.Mode)" -ne 'none') { [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null }) }
            catch { & $Log 'Warn' "the workbook mail's result could not be recorded: $($_.Exception.Message)" }
        }
    }
    # TRUST-1 point 3 (2.1.15): an enrichment that could not be read (a role group not expanded) = its value UNKNOWN, named
    # in the notes, the run whole - with its catalogue code for the run record (eps-src-0102, MissingName role-group-members)
    $unx = @($src.Unexpanded | Where-Object { $_ })
    if ($unx.Count) { if (-not $codes.Contains('eps-src-0102')) { $codes.Add('eps-src-0102') }; $srcs.Add('role-group-members') }
    if ($staleParts.Count) { $codes.Add($script:EpsIdentityStaleCode) }
    $res = [pscustomobject]@{ Users = @($rep.Users).Count; Devices = @($rep.Devices).Count; Gaps = $gaps.Count; Counts = $w.Counts; Mail = $mail; Notes = $rep.Notes; LogAnalytics = $la
        Codes = @($codes); Sources = @($srcs); StaleParts = @($staleParts); AdHeld = $adHeld
        StaleCode = $(if ($carried -and @($carried.StaleSince.Values | Where-Object { "$_" }).Count) { $script:EpsIdentityStaleStableCode } else { '' }) }
    if ($partial) {
        $res | Add-Member -NotePropertyName Partial -NotePropertyValue $true
        $res | Add-Member -NotePropertyName PartialWhy -NotePropertyValue "$($why -join '; ') - the report was written with only that part held ($(@($carried.Parts) -join '; ')); everything else is current; no workbook mail and no Log Analytics rows were sent"
        $res | Add-Member -NotePropertyName Carried -NotePropertyValue $carried
    }
    $res
}

# ---- ID-ACTIONS: an action per user (owner 2026-11-03: "we need a way to add 4 fields per user: notes + action
# (dropdwn) like disable, delete, investigate, remove sync cloud + ActionWho (text field) + ActionStatus (not started, in
# progress, closed). it must be possible to do multiselect ..."). A record for follow-up - EPS never acts on it.
$script:EpsIdentityActionValues = @('Disable', 'Delete', 'Investigate', 'Remove from cloud sync')
$script:EpsIdentityActionStates = @('Not started', 'In progress', 'Closed')
$script:EpsIdentityActionColumns = [ordered]@{ Action = 'text'; ActionStatus = 'text'; ActionWho = 'text'; Notes = 'text' }
function Get-EpsIdentityActionLists { @{ actions = @($script:EpsIdentityActionValues); states = @($script:EpsIdentityActionStates) } }

function Test-EpsIdentityActionSet {
    # the fields to set: each one present = set it ('' clears it), absent = left as it is. @{ Ok; Error; Set (field -> value | $null) }
    param($Set)
    if ($null -eq $Set) { return @{ Ok = $false; Error = 'set: which fields to change (notes, action, actionWho, actionStatus)' } }
    $names = @(if ($Set -is [System.Collections.IDictionary]) { $Set.Keys } else { $Set.PSObject.Properties.Name })
    $get = { param($n) if ($Set -is [System.Collections.IDictionary]) { $Set[$n] } else { $Set.$n } }
    $out = [ordered]@{}
    foreach ($n in $names) {
        $v = & $get $n; $s = if ($null -eq $v) { '' } else { "$v".Trim() }
        switch ($n) {
            'action'       { if ($s -and $s -notin $script:EpsIdentityActionValues) { return @{ Ok = $false; Error = "action: one of $($script:EpsIdentityActionValues -join ', ') (or empty to clear)" } }; $out.Action = $(if ($s) { $s }) }
            'actionStatus' { if ($s -and $s -notin $script:EpsIdentityActionStates) { return @{ Ok = $false; Error = "actionStatus: one of $($script:EpsIdentityActionStates -join ', ') (or empty to clear)" } }; $out.ActionStatus = $(if ($s) { $s }) }
            'actionWho'    { if ($s.Length -gt 200) { return @{ Ok = $false; Error = 'actionWho: at most 200 characters' } }; $out.ActionWho = $(if ($s) { $s }) }
            'notes'        { if ($s.Length -gt 2000) { return @{ Ok = $false; Error = 'notes: at most 2000 characters' } }; $out.Notes = $(if ($s) { $s }) }
            default        { return @{ Ok = $false; Error = "set.$($n): not a field (notes, action, actionWho, actionStatus)" } }
        }
    }
    if (-not $out.Count) { return @{ Ok = $false; Error = 'set: nothing to change' } }
    @{ Ok = $true; Set = $out }
}

function Test-EpsIdentityActionNeedsAd {
    <# PURE. 2.1.125 correctness review (TRUST-1 v2 point 9, "never offered for an action"): does this follow-up change set an Action
       or an Action status (a value - clearing is always allowed) from a view whose answer rests on AD values? -ViewName empty = not
       known: treated as such a view (never an action on held AD values on a doubt). #>
    param([Parameter(Mandatory)]$Set, [string]$ViewName = '')
    if (-not ($Set.Contains('Action') -and "$($Set.Action)") -and -not ($Set.Contains('ActionStatus') -and "$($Set.ActionStatus)")) { return $false }
    if (-not "$ViewName".Trim()) { return $true }
    $v = @(Get-EpsIdentityViewCatalog | Where-Object { "$($_.Name)" -eq "$ViewName" })[0]
    if (-not $v) { return $true }
    [bool](@(Get-EpsIdentityViewParts -View $v) -contains 'ad')
}

function Find-EpsIdentityAdHeldUsers {
    <# 2.1.125 correctness review: the users of -ObjectIds whose AD values in the latest snapshot are HELD from an earlier AD read
       (ADAsOfUtc a date): @{ Count; Since (the oldest held read, yyyy-MM-dd) }. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string[]]$ObjectIds)
    $run = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TOP 1 RunId FROM eps.IdentitySnapshot ORDER BY CreatedAtUtc DESC')[0]
    if (-not $run) { return @{ Count = 0; Since = '' } }
    $idj = ConvertTo-Json -InputObject @($ObjectIds | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique) -Compress
    $h = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = [guid]$run.RunId; j = $idj } -Query "SELECT JSON_VALUE(r.Data, '`$.ADAsOfUtc') AS A FROM eps.IdentityRow r JOIN OPENJSON(@j) AS x ON LOWER(r.ObjectId) = x.[value] WHERE r.RunId = @r AND r.Kind = 'User' AND ISNULL(JSON_VALUE(r.Data, '`$.ADAsOfUtc'), '') <> '' AND JSON_VALUE(r.Data, '`$.ADAsOfUtc') NOT LIKE 'unknown%'")
    $dates = @($h | ForEach-Object { ConvertTo-EpsIdentityAsOf "$($_.A)" } | Where-Object { $_ } | Sort-Object)
    @{ Count = $h.Count; Since = $(if ($dates.Count) { $dates[0].ToString('yyyy-MM-dd') } else { '' }) }
}

function Get-EpsIdentityActionAdRefusal {
    <# 2.1.125 (TRUST-1 v2 point 9; fix round 3, the owner's decision): the 409 text of POST /api/identity/actions, or '' = allowed.
       An Action / Action status value from a view that rests on AD (an empty or unknown view counts as one) for users whose AD
       values are held from an earlier AD read. Any other view, notes, who, or a cleared field = allowed. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Set, [string]$ViewName = '', [Parameter(Mandatory)][string[]]$ObjectIds)
    if (Test-EpsIdentityActionNeedsAd -Set $Set -ViewName $ViewName) {
        $held = Find-EpsIdentityAdHeldUsers -ConnectionString $ConnectionString -ObjectIds $ObjectIds
        if ($held.Count) { return "AD values not known since $(if ($held.Since) { $held.Since } else { 'the last AD read' }) for $($held.Count) user(s) - read AD again first (notes and who can still be set)" }
    }
    # 2.1.127 TRUST-1 v2 points 8 / 9 ("never offered for an action"): the same for a view that rests on the mailbox type (Exchange)
    # or the device columns (Intune) - users whose values there are carried past 7 days ('stale:') or held because the source is
    # switched off ('held:') are not checked since that read
    foreach ($p in @(Get-EpsIdentityActionHeldParts -Set $Set -ViewName $ViewName)) {
        $h = Find-EpsIdentityPartHeldUsers -ConnectionString $ConnectionString -ObjectIds $ObjectIds -Part $p
        if ($h.Count) { return "$($script:EpsIdentityParts[$p].What) $(if ($h.Held -and -not $h.Stale) { 'not known - not checked since' } else { 'not checked since' }) $(if ($h.Since) { $h.Since } else { 'an earlier read' }) for $($h.Count) user(s) - $(if ($h.Held -and -not $h.Stale) { "license or switch on $(if ($p -eq 'exchange') { 'Exchange Online' } else { 'Intune' }) for this tenant" } else { 'grant the missing right named in the report' }) first (notes and who can still be set)" }
    }
    ''
}

function Get-EpsIdentityActionHeldParts {
    <# PURE. 2.1.127 (TRUST-1 v2 points 8 / 9): the parts (exchange, intune) whose not-checked values an Action / Action status set
       from -ViewName rests on. Only a set that puts a VALUE in Action / Action status counts (clearing is always allowed); an empty or
       unknown view = both (never an action on not-checked values on a doubt). #>
    param([Parameter(Mandatory)]$Set, [string]$ViewName = '')
    if (-not ($Set.Contains('Action') -and "$($Set.Action)") -and -not ($Set.Contains('ActionStatus') -and "$($Set.ActionStatus)")) { return @() }
    if (-not "$ViewName".Trim()) { return @('exchange', 'intune') }
    $v = @(Get-EpsIdentityViewCatalog | Where-Object { "$($_.Name)" -eq "$ViewName" })[0]
    if (-not $v) { return @('exchange', 'intune') }
    @(@(Get-EpsIdentityViewParts -View $v) | Where-Object { $_ -in 'exchange', 'intune' })
}

function Find-EpsIdentityPartHeldUsers {
    <# 2.1.127 (TRUST-1 v2 points 8 / 9): the users of -ObjectIds whose -Part values in the latest snapshot are not checked since an
       earlier read - flagged 'stale:<date>' (carried past 7 days) or 'held:<date>' (the source switched off): @{ Count; Since (the
       oldest such read, yyyy-MM-dd) }. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string[]]$ObjectIds, [Parameter(Mandatory)][ValidateSet('exchange', 'intune')][string]$Part)
    $flag = $script:EpsIdentityParts[$Part].Flag
    $run = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TOP 1 RunId FROM eps.IdentitySnapshot ORDER BY CreatedAtUtc DESC')[0]
    if (-not $run) { return @{ Count = 0; Since = '' } }
    $idj = ConvertTo-Json -InputObject @($ObjectIds | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique) -Compress
    $h = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = [guid]$run.RunId; j = $idj } -Query "SELECT JSON_VALUE(r.Data, '`$.$flag') AS A FROM eps.IdentityRow r JOIN OPENJSON(@j) AS x ON LOWER(r.ObjectId) = x.[value] WHERE r.RunId = @r AND r.Kind = 'User' AND (JSON_VALUE(r.Data, '`$.$flag') LIKE 'stale:%' OR JSON_VALUE(r.Data, '`$.$flag') LIKE 'held:%')")
    $dates = @($h | ForEach-Object { ConvertTo-EpsIdentityAsOf "$($_.A)" } | Where-Object { $_ } | Sort-Object)
    @{ Count = $h.Count; Since = $(if ($dates.Count) { $dates[0].ToString('yyyy-MM-dd') } else { '' }); Held = @($h | Where-Object { "$($_.A)" -like 'held:*' }).Count; Stale = @($h | Where-Object { "$($_.A)" -like 'stale:*' }).Count }
}

function Save-EpsIdentityActions {
    <#
      Sets the given fields on many users at once (the others stay as they are); a user whose four fields end up empty
      loses his row. Only users in the latest snapshot. One journal entry for the whole change. Returns @{ Count; Unknown }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string[]]$ObjectIds, [Parameter(Mandatory)]$Set, [Parameter(Mandatory)][string]$Actor)
    $run = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TOP 1 RunId FROM eps.IdentitySnapshot ORDER BY CreatedAtUtc DESC')[0]
    if (-not $run) { return @{ Count = 0; Unknown = @($ObjectIds) } }
    $ids = @($ObjectIds | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
    $idj = ConvertTo-Json -InputObject @($ids) -Compress
    $known = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = [guid]$run.RunId; j = $idj } -Query "SELECT r.ObjectId, r.Name FROM eps.IdentityRow r JOIN OPENJSON(@j) AS x ON LOWER(r.ObjectId) = x.[value] WHERE r.RunId = @r AND r.Kind = 'User'")
    $unknown = @($ids | Where-Object { @($known | ForEach-Object { "$($_.ObjectId)".ToLowerInvariant() }) -notcontains $_ })
    if (-not $known.Count) { return @{ Count = 0; Unknown = $unknown } }
    $rows = ConvertTo-Json -InputObject @($known | ForEach-Object { @{ i = "$($_.ObjectId)"; n = $(if ($_.Name -isnot [DBNull]) { "$($_.Name)" }) } }) -Compress
    $has = { param($f) $Set.Contains($f) }
    $p = @{ j = $rows; by = $Actor
            hn = [bool](& $has 'Notes'); vn = $(if ($Set.Notes) { $Set.Notes } else { [DBNull]::Value })
            ha = [bool](& $has 'Action'); va = $(if ($Set.Action) { $Set.Action } else { [DBNull]::Value })
            hw = [bool](& $has 'ActionWho'); vw = $(if ($Set.ActionWho) { $Set.ActionWho } else { [DBNull]::Value })
            hs = [bool](& $has 'ActionStatus'); vs = $(if ($Set.ActionStatus) { $Set.ActionStatus } else { [DBNull]::Value }) } +
         (New-EpsJournalParameters -Actor $Actor -Entity 'IdentityAction' -Key "$($known.Count) user(s)" -Action 'Update' -Before $null -After (@{ users = @($known | ForEach-Object { "$($_.ObjectId)" }); set = $Set } | ConvertTo-Json -Compress -Depth 4))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
MERGE eps.IdentityAction AS t
USING (SELECT x.i AS ObjectId, x.n AS Name FROM OPENJSON(@j) WITH (i NVARCHAR(64) '`$.i', n NVARCHAR(400) '`$.n') AS x) AS s
ON t.Kind = 'User' AND t.ObjectId = s.ObjectId
WHEN MATCHED THEN UPDATE SET Name = s.Name,
    Notes = CASE WHEN @hn = 1 THEN @vn ELSE t.Notes END, Action = CASE WHEN @ha = 1 THEN @va ELSE t.Action END,
    ActionWho = CASE WHEN @hw = 1 THEN @vw ELSE t.ActionWho END, ActionStatus = CASE WHEN @hs = 1 THEN @vs ELSE t.ActionStatus END,
    UpdatedBy = @by, UpdatedAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (Kind, ObjectId, Name, Notes, Action, ActionWho, ActionStatus, UpdatedBy)
    VALUES ('User', s.ObjectId, s.Name, CASE WHEN @hn = 1 THEN @vn END, CASE WHEN @ha = 1 THEN @va END, CASE WHEN @hw = 1 THEN @vw END, CASE WHEN @hs = 1 THEN @vs END, @by);
DELETE FROM eps.IdentityAction WHERE Kind = 'User' AND Notes IS NULL AND Action IS NULL AND ActionWho IS NULL AND ActionStatus IS NULL;
$(Get-EpsJournalSql)
COMMIT;
"@)
    @{ Count = $known.Count; Unknown = $unknown }
}

# ---- V1-PARITY P11: the identity report in Log Analytics + v1's two exposure reports (owner 2026-11-05: "solution must
# be min 1:1 on pair with the old eps script solution"). v1: IdentityReporter.ps1 L858-913 uploads EVERY user row to the
# custom table EntraUsersMetadata_CL through a data collection endpoint + rule ($global:EPSIntegration); the exposure
# reports (CAPolicyEvaluator\ExposureSigninReports-ServiceAccounts.ps1 / -SharedDeviceUsers.ps1, Kusto-Queries.ps1) read
# that table with SigninLogs + AADNonInteractiveUserSignInLogs. The PURE parts live here (every component loads this
# file: the web app reads the stored results); the calls (upload, query, setup) are in EPS-LogAnalytics.ps1 (engine and
# the setup script only).
$script:EpsLaTable = 'EntraUsersMetadata_CL'          # v1's table (v1: $TableName 'EntraUsersMetadata' + _CL)
$script:EpsLaStream = 'Custom-EntraUsersMetadata_CL'  # the DCR's input stream
$script:EpsLaDcrName = 'dcr-entra-EntraUsersMetadata_CL'   # v1's name: "dcr-" + $AzDcrPrefix ("entra") + "-" + table
$script:EpsLaMaxBatchBytes = 900000                   # the Logs Ingestion API takes at most 1 MB per call
$script:EpsLaMaxBatchRecords = 2000

function Get-EpsLaColumns {
    <#
      PURE. v1's columns of EntraUsersMetadata_CL, in v1's order (IdentityReporter.ps1's $Object, then its extra tag
      columns, then Add-CollectionTimeToAllEntriesInArray + Add-ColumnDataToAllEntriesInArray Computer / ComputerFqdn),
      each with its type. -Tags: the report config's tag columns (Company only when its tag type exists, as v1 removed
      it when EntraPolicySuite_Tagging_Company was not set; any other tag type is v1's extra column). Returns an ordered
      name -> type (string | boolean | int | datetime).
    #>
    param([object[]]$Tags = @())
    $c = [ordered]@{}
    foreach ($n in 'Id', 'GivenName', 'SurName', 'UserPrincipalName', 'DisplayName', 'Description_AD') { $c[$n] = 'string' }
    $c.AccountEnabled = 'boolean'
    $tagCols = @($Tags | ForEach-Object { "$($_.Column)" })
    foreach ($n in 'UserClassification', 'UserAuthMethodType', 'UserPilotInfo', 'UserAccountInfo') { $c[$n] = 'string' }   # v1 always had these four
    if ($tagCols -contains 'Company') { $c.Company = 'string' }
    foreach ($n in 'CompanyName', 'Mail') { $c[$n] = 'string' }
    $c.IsAdmin = 'boolean'
    foreach ($n in 'MailType', 'DefaultMfaMethod', 'MethodsRegistered') { $c[$n] = 'string' }
    foreach ($n in 'IsMfaCapable', 'IsMfaRegistered', 'IsPasswordlessCapable', 'IsSsprCapable', 'IsSsprEnabled', 'IsSsprRegistered', 'IsSystemPreferredAuthenticationMethodEnabled') { $c[$n] = 'boolean' }
    $c.AuthMethodsLastUpdatedDateTime = 'datetime'
    $c.extensionAttribute2 = 'string'
    foreach ($n in 'Cloud_LastSignInDateTime', 'Cloud_LastNonInteractiveSignInDateTime', 'AD_LastSignInDateTime') { $c[$n] = 'datetime' }
    $c.AD_CannotChangePassword = 'boolean'; $c.AD_AccountExpirationDate = 'datetime'; $c.AD_OnPremisesSyncEnabled = 'boolean'
    $c.Cloud_PasswordPolicies = 'string'; $c.AD_PasswordNeverExpires = 'boolean'
    foreach ($n in 'UserIsADValidated', 'ServiceAccountIsADValidated', 'SharedUserIsADValidated', 'SharedMailboxIsADValidated', 'IsLicenseOverProvisioned', 'HasMinimumNeededLicense') { $c[$n] = 'boolean' }
    foreach ($n in 'MinimumPlanNeeded', 'ADDN', 'UserLicenseList') { $c[$n] = 'string' }
    foreach ($p in $script:EpsIdPlatforms) { foreach ($o in 'Corp', 'Personal') { $c["DeviceCount_${p}_$o"] = 'int' } }
    $c.Device_SmartPhoneActive = 'boolean'; $c.Device_SmartPhoneActive_CorpOnly = 'boolean'
    foreach ($n in $tagCols) { if (-not $c.Contains($n)) { $c[$n] = 'string' } }   # v1's extra EntraPolicySuite_Tagging_* columns
    $c.CollectionTime = 'datetime'; $c.Computer = 'string'; $c.ComputerFqdn = 'string'
    $c
}

function ConvertTo-EpsLaValue($v, [string]$Type) {
    # PURE. One cell in the type the table has for it (a table v1 made earlier may hold a column as string: then text)
    if ($null -eq $v -or $v -is [DBNull] -or ("$v" -eq '' -and $Type -ne 'string')) { return $null }
    switch ($Type) {
        'boolean' { if ($v -is [bool]) { return $v }; $s = "$v".Trim(); if ($s -in 'True', 'true', '1') { return $true }; if ($s -in 'False', 'false', '0') { return $false }; return $null }
        'int' { $n = 0; if ([long]::TryParse("$v", [ref]$n)) { return $n }; return $null }
        'datetime' {
            $d = if ($v -is [datetime]) { $v } else { ConvertFrom-EpsGraphDate $v }
            if (-not $d) { return $null }
            return ([datetime]$d).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        }
        default {
            if ($v -is [datetime]) { return ([datetime]$v).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
            if ($v -is [bool]) { return $(if ($v) { 'True' } else { 'False' }) }
            return "$v"
        }
    }
}

function ConvertTo-EpsLaRecords {
    <#
      PURE. The report's user rows -> v1's EntraUsersMetadata_CL records: only v1's columns, each in the table's type
      (-Columns: name -> type, Get-EpsLaColumns or the existing table's), plus CollectionTime / Computer / ComputerFqdn.
      extensionAttribute2 is v1's raw attribute: the report keeps it as HireDate when the hire-date attribute is
      extensionAttribute2 (v1's default), else it is empty (the row does not carry it).
    #>
    param([object[]]$Rows = @(), [Parameter(Mandatory)][System.Collections.IDictionary]$Columns, [Parameter(Mandatory)][datetime]$CollectionTime,
          [string]$Computer = [Environment]::MachineName, [string]$ComputerFqdn = [Environment]::MachineName, [string]$HireDateAttribute = 'extensionAttribute2')
    $ct = $CollectionTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    @(foreach ($r in @($Rows)) {
        if (-not $r) { continue }
        # 2.1.125 security review (TRUST-1 v2 point 9): a row whose AD values are HELD from an earlier AD read (ADAsOfUtc set:
        # a date, or 'unknown...') never sends them as current - the AD columns go empty; the schema is unchanged. A row read
        # from a fresh AD snapshot carries no ADAsOfUtc and sends its AD values as before. AD_OnPremisesSyncEnabled is Entra's.
        $adHeldRow = [bool]($r.PSObject.Properties['ADAsOfUtc'] -and "$($r.ADAsOfUtc)".Trim())
        # 2.1.127 TRUST-1 v2 points 8 / 9: the same for a mailbox type / device columns not checked since an earlier read (held: or
        # stale:) - never sent as current
        $mtHeldRow = [bool]($r.PSObject.Properties['MailTypeAsOfUtc'] -and "$($r.MailTypeAsOfUtc)" -match '^(held|stale):')
        $dvHeldRow = [bool]($r.PSObject.Properties['DevicesAsOfUtc'] -and "$($r.DevicesAsOfUtc)" -match '^(held|stale):')
        $o = [ordered]@{}
        foreach ($k in $Columns.Keys) {
            if ($adHeldRow -and ($script:EpsIdentityAdColumns -ccontains $k -or ($k -clike 'AD_*' -and $k -cne 'AD_OnPremisesSyncEnabled'))) { $o[$k] = $null; continue }
            if (($mtHeldRow -and $k -ceq 'MailType') -or ($dvHeldRow -and $script:EpsIdentityDeviceColumns -ccontains $k)) { $o[$k] = $null; continue }
            $v = switch ($k) {
                'CollectionTime' { $ct }
                'Computer' { $Computer }
                'ComputerFqdn' { $ComputerFqdn }
                'extensionAttribute2' { if ($HireDateAttribute -eq 'extensionAttribute2') { $r.HireDate } else { $null } }
                default { $r.$k }
            }
            $o[$k] = if ($k -eq 'CollectionTime') { $ct } else { ConvertTo-EpsLaValue $v $Columns[$k] }
        }
        $o
    })
}

function Split-EpsLaBatches {
    # PURE. The records in calls the Logs Ingestion API takes: each call's JSON below -MaxBytes and at most -MaxRecords.
    # A single record over the limit is returned in .TooLarge (never sent - the API would refuse the whole call).
    # Each batch: @{ Json; Count }.
    param([object[]]$Records = @(), [int]$MaxBytes = $script:EpsLaMaxBatchBytes, [int]$MaxRecords = $script:EpsLaMaxBatchRecords)
    $batches = [System.Collections.Generic.List[object]]::new(); $big = [System.Collections.Generic.List[object]]::new()
    $cur = [System.Collections.Generic.List[string]]::new(); $size = 2
    foreach ($r in @($Records)) {
        $j = $r | ConvertTo-Json -Compress -Depth 4
        $n = [Text.Encoding]::UTF8.GetByteCount($j) + 1
        if ($n + 2 -gt $MaxBytes) { $big.Add($r); continue }
        if ($cur.Count -and ($size + $n -gt $MaxBytes -or $cur.Count -ge $MaxRecords)) { $batches.Add(@{ Json = '[' + ($cur -join ',') + ']'; Count = $cur.Count }); $cur = [System.Collections.Generic.List[string]]::new(); $size = 2 }
        $cur.Add($j); $size += $n
    }
    if ($cur.Count) { $batches.Add(@{ Json = '[' + ($cur -join ',') + ']'; Count = $cur.Count }) }
    @{ Batches = $batches.ToArray(); TooLarge = $big.ToArray() }
}

function Get-EpsExposureQueryCatalog {
    <#
      PURE. v1's exposure queries (Kusto-Queries.ps1; ExposureSigninReports-ServiceAccounts.ps1 / -SharedDeviceUsers.ps1),
      one per sheet, v1's sheet names, plus one list per set that v1 did not have (location not known).
      Changed from v1, each on purpose:
        - v1 compared the LOWER-cased sign-in UPN with the account list as stored (mixed case) - an account with a capital
          letter in its UPN was never found; both sides are lower-cased here (the NoSignins queries already did that);
        - the "Show" queries return the sign-in columns a person reads (v1 returned every column of the log tables);
        - every query returns at most 5,000 rows (the page and the workbook say when a list was cut);
        - 2.1.160: the persona values come from Get-EpsPersonaTagValues (the shared device lists asked for a value no account has);
        - 2.1.160: ONE row per sign-in. v1 split the list of named locations with mv-expand: a sign-in from a place in no named
          location (an empty list) gave no row at all and was missing from the non-trusted lists, and a sign-in in a trusted AND
          another location stood in both lists. Now the list is read as text, whatever form the workspace has (JSON text, a dynamic
          column, two columns when the two tables differ, or no column):
            IsTrusted  1 = at least one of its locations is trusted;  0 = the log has the list and none in it is trusted (an empty
            list too);  -1 = the log has no list (empty text, no column): "location not known", its own list, never guessed.
    #>
    $kqlList = { param($vals) (@($vals | ForEach-Object { '"' + $_ + '"' }) -join ', ') }
    $mk = { param($vals) @"
let Accounts = EntraUsersMetadata_CL
| summarize CollectionTime = arg_max(CollectionTime, *) by UserPrincipalName
| where tostring(UserClassification) in~ ($(& $kqlList $vals))
| project UPN = tolower(UserPrincipalName);
union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated >= ago(90d)
| extend UPN = tolower(UserPrincipalName)
| where UPN in (Accounts)
| extend Result = iff(tolong(ResultType) == 0, "Success", "Failure")
| extend IP = IPAddress
| extend LocationText = strcat(tostring(column_ifexists("NetworkLocationDetails", "")), tostring(column_ifexists("NetworkLocationDetails_string", "")), tostring(column_ifexists("NetworkLocationDetails_dynamic", "")))
| extend IsTrusted = case(LocationText matches regex @'(?i)"networkType"\s*:\s*"(trusted|trustedNamedLocation)"', 1, gettype(parse_json(LocationText)) == "array", 0, -1)
| extend TrustedLocation = case(IsTrusted == 1, "yes", IsTrusted == 0, "no", "not known")
| extend NamedLocations = replace_string(strcat_array(extract_all(@'"networkNames"\s*:\s*\[([^\]]*)\]', LocationText), "; "), '"', "")
"@ }
    $none = { param($vals) @"
let Accounts = EntraUsersMetadata_CL
| summarize arg_max(CollectionTime, *) by UserPrincipalName
| where tostring(UserClassification) in~ ($(& $kqlList $vals))
| project UPN = tolower(UserPrincipalName);
let Signins = union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated >= ago(90d)
| project UPN = tolower(UserPrincipalName);
Accounts
| join kind=leftanti (Signins) on UPN
| order by UPN
| take 5000
"@ }
    $show = '| project TimeGenerated, UserDisplayName, UserPrincipalName, AppDisplayName, ResourceDisplayName, IP, Location, ClientAppUsed, ConditionalAccessStatus, TrustedLocation, NamedLocations, Category' + "`n| order by TimeGenerated desc`n| take 5000"
    $list = "| distinct UserDisplayName, UserPrincipalName`n| take 5000"
    foreach ($s in @(@{ Set = 'service'; Prefix = 'Svc'; Persona = 'ServiceAccounts'; Who = 'Service accounts' }, @{ Set = 'shared'; Prefix = 'Shared'; Persona = 'Shared-Device-Users'; Who = 'Shared device users' })) {
        $vals = @(Get-EpsPersonaTagValues $s.Persona -WithSource)
        $base = & $mk $vals
        [pscustomobject]@{ Name = "$($s.Prefix)_Trusted"; Set = $s.Set; Who = $s.Who; Tags = $vals; Title = "$($s.Who) signing in from a trusted location (90 days)"; Kql = "$base`n| where IsTrusted == 1`n| where Result == `"Success`"`n$list" }
        [pscustomobject]@{ Name = "$($s.Prefix)_NonTrusted"; Set = $s.Set; Who = $s.Who; Tags = $vals; Title = "$($s.Who) signing in from a NON-trusted location (90 days)"; Kql = "$base`n| where IsTrusted == 0`n| where Result == `"Success`"`n$list" }
        [pscustomobject]@{ Name = "$($s.Prefix)_NonTrusted_Show"; Set = $s.Set; Who = $s.Who; Tags = $vals; Title = "$($s.Who): their sign-ins from a NON-trusted location (90 days)"; Kql = "$base`n| where IsTrusted == 0`n| where Result == `"Success`"`n$show" }
        [pscustomobject]@{ Name = "$($s.Prefix)_LocationNotKnown"; Set = $s.Set; Who = $s.Who; Tags = $vals; Title = "$($s.Who) with sign-ins where the log gives no location: trusted or not is not known (90 days)"; Kql = "$base`n| where IsTrusted == -1`n| where Result == `"Success`"`n$list" }
        [pscustomobject]@{ Name = "$($s.Prefix)_NoSignins"; Set = $s.Set; Who = $s.Who; Tags = $vals; Title = "$($s.Who) with NO sign-in attempt in 90 days"; Kql = (& $none $vals) }
    }
}

function Read-EpsIdentityExposure {
    # the latest stored Log Analytics result (upload + the exposure lists) of a report run (or the newest that has one)
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$RunId = '')
    $q = if ($RunId -match '^[0-9a-fA-F-]{36}$') { 'SELECT TOP 1 l.RunId, l.CheckedAtUtc, l.UploadRows, l.UploadSent, l.UploadOk, l.UploadText, l.TablesJson, l.ExposureJson, l.Note FROM eps.IdentityLaRun l WHERE l.RunId = @r' }
         else { 'SELECT TOP 1 l.RunId, l.CheckedAtUtc, l.UploadRows, l.UploadSent, l.UploadOk, l.UploadText, l.TablesJson, l.ExposureJson, l.Note FROM eps.IdentityLaRun l JOIN eps.IdentitySnapshot s ON s.RunId = l.RunId ORDER BY l.CheckedAtUtc DESC, s.CreatedAtUtc DESC' }   # two runs with the same "now": the later snapshot
    $p = if ($RunId -match '^[0-9a-fA-F-]{36}$') { @{ r = [guid]$RunId } } else { @{} }
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query $q)[0]
}
