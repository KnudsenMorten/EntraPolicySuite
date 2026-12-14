# EntraPolicySuite -- Get Started (framework WIZARD-1 §12.4, PENDING-1 §12.5) and the web side of the people store
# (framework PEOPLE-SEARCH-1 §12.4d). Loaded by the web app AND the engine; nothing here calls Graph.
#
#   * the 17 Get Started steps: one list (key, title, the settings each step's card shows - rendered from the settings
#     catalog, saved through the SAME PUT /api/settings route as the Settings page), and whether each step is DONE,
#     computed from the data on every read (never a stored tick). A step that needs an action outside the product (the
#     Conditional Access policy for this app) is a confirmation saved as a setting (GetStarted.WebAppCaConfirmed); "no v1
#     to import" is the setting GetStarted.ImportNotNeeded.
#   * the people store's web side: the pickers search eps.DirectoryObject (SQL only, a contains-match); a name the store
#     does not hold is asked for with ONE validated eps.DirectoryLookup row (kind + key - never a Graph path or a filter),
#     the engine answers it (EPS-DirectoryEngine.ps1). No store = 503 "directory-unavailable", never "nobody found".
# Dot-source EPS-SqlStore, EPS-Scheduler (Get-EpsSetting) and EPS-Onboarding first.

Set-StrictMode -Off

# ---- the steps (WIZARD-1): key, title, one sentence, required or optional, the settings its card shows ----------------
# 'checks' = the tenant check's steps (EPS-Onboarding) whose findings the card shows; 'decide' = the settings whose not-set
# value is a decision still to make (saving the shown value counts); 'pairs' = '<Enabled key>|<Mode key>' shown as ONE choice
# (Off / Preview / Live); 'introduced' = the release that first shipped the step (built for 2.1.89, first released in
# 2.1.92) - the daily mail's 14-day hold for existing installs (Get-EpsGetStartedMailSteps)
$script:EpsWizardSteps = @(
    [ordered]@{ key = 'access';     title = 'Access';                                   required = $true; introduced = '2.1.92'
                what = 'Who may use Entra Policy Suite: at least two named SuperAdmins (so one can stand in for the other), and the Admins and Readers.'; settings = @(); checks = @() }
    [ordered]@{ key = 'tenant';     title = 'Tenant and rights';                        required = $true
                what = 'This install''s names and time zone, and the engine''s rights in your tenant (read by "Check the tenant").'; settings = @('Platform.EnvironmentName', 'Platform.TenantName', 'Platform.TimeZone'); checks = @('rights') }
    [ordered]@{ key = 'mail';       title = 'Mail sender and alert recipients';         required = $true
                what = 'Who the alert mails come from and who gets them.'; settings = @('Mail.Mode', 'Mail.Sender', 'Mail.ProbeMailbox', 'Mail.Recipients', 'Mail.SmtpServer', 'Mail.SmtpPort', 'Mail.SmtpUseTls', 'Mail.SmtpUser', 'Mail.SmtpCredentialSecret'); checks = @('mail')
                fills = [ordered]@{ sender = 'Mail.Sender'; recipients = 'Mail.Recipients' } }
    [ordered]@{ key = 'breakglass'; title = 'Break-glass accounts';                     required = $true
                what = 'The emergency accounts every Conditional Access policy must leave out.'; settings = @(); checks = @('breakglass') }
    [ordered]@{ key = 'auth';       title = 'Authentication methods and strengths';     required = $true
                what = 'The FIDO2 and Windows Hello authentication strengths the templates name.'; settings = @('CA.AuthStrengthFidoName', 'CA.AuthStrengthWhfbName'); checks = @('auth') }
    [ordered]@{ key = 'method';     title = 'Group targeting method and names';         required = $true
                what = 'How the policies target groups (v1''s three methods); the group names follow from it.'; settings = @('CA.GroupTargetingMethod'); checks = @('method') }
    [ordered]@{ key = 'groups';     title = 'Target, pilot and exclude groups, administrative units'; required = $true
                what = 'The groups the templates name and the administrative units they belong in - created here after you see the plan.'; settings = @(); checks = @('targets', 'pilots', 'aus') }
    [ordered]@{ key = 'locations';  title = 'Named locations';                          required = $true
                what = 'The denied-countries location, your trusted office addresses and the Azure service tags.'; settings = @('CA.DeniedCountriesLocationName', 'NamedLocations.Enabled', 'NamedLocations.Region'); checks = @('locations') }
    [ordered]@{ key = 'v1import';   title = 'Import v1';                                required = $false; introduced = '2.1.92'
                what = 'Coming from v1? Upload its files, see the plan and import it here. No v1? Say so and the step is done.'; settings = @('GetStarted.ImportNotNeeded'); checks = @() }
    [ordered]@{ key = 'tags';       title = 'Tag attributes and rules';                 required = $true
                what = 'Which extension attribute holds which tag, the tagging rules, and the accounts tagging leaves alone.'; settings = @('UserTagging.ExcludeObjects', 'DeviceTagging.ExcludeObjects', 'TamperMonitor.AutoRestore'); checks = @('tags')
                fills = [ordered]@{ syncaccount = 'UserTagging.ExcludeObjects' }
                # 2.1.103 DEFAULTS-ON-1 at existing installs (Invardia 2026-12-07): the automatic restore writes in the tenant, so an
                # install that existed before 2.1.103 keeps it off; the card recommends it while it is off - a person switches it on
                recommend = [ordered]@{ 'TamperMonitor.AutoRestore' = 'true' } }
    [ordered]@{ key = 'tagmode';    title = 'Tagging mode';                             required = $true; introduced = '2.1.92'; decide = @('UserTagging.Enabled', 'DeviceTagging.Enabled')
                what = 'Off, Preview (computes the changes, writes nothing) or Live (writes the tags), for users and for devices.'; settings = @('UserTagging.Enabled', 'UserTagging.Mode', 'DeviceTagging.Enabled', 'DeviceTagging.Mode')
                pairs = @('UserTagging.Enabled|UserTagging.Mode', 'DeviceTagging.Enabled|DeviceTagging.Mode'); checks = @() }
    [ordered]@{ key = 'hybrid';     title = 'Hybrid AD worker';                         required = $false
                what = 'The worker that writes the tags of AD-synced users. Not needed in a cloud-only tenant.'; settings = @('HybridWorker.EnvironmentByUpnSuffix', 'HybridWorker.StaleMinutes'); checks = @('hybrid') }
    [ordered]@{ key = 'reports';    title = 'Identity report and its AD OUs';           required = $false; decide = @('IdentityReport.Enabled')
                what = 'The identity report, who gets it, and the OU patterns it checks AD-synced accounts against.'; settings = @('IdentityReport.Enabled', 'IdentityReport.MailRecipients', 'IdentityReport.ExcludeObjects', 'IdentityReport.AdOu.User', 'IdentityReport.AdOu.ServiceAccount', 'IdentityReport.AdOu.SharedUser', 'IdentityReport.AdOu.SharedMailbox'); checks = @('reports')
                fills = [ordered]@{ 'adou:User' = 'IdentityReport.AdOu.User'; 'adou:ServiceAccount' = 'IdentityReport.AdOu.ServiceAccount'; 'adou:SharedUser' = 'IdentityReport.AdOu.SharedUser'; 'adou:SharedMailbox' = 'IdentityReport.AdOu.SharedMailbox' } }
    [ordered]@{ key = 'templates';  title = 'Templates that need an input';             required = $false
                what = 'Templates that ship without a value only you can give.'; settings = @(); checks = @('templates') }
    [ordered]@{ key = 'support';    title = 'Invardia support level';                   required = $false; introduced = '2.1.92'
                what = 'What Invardia support may do in this install. You set it in the Invardia customer portal - shown here, not changed here.'; settings = @(); checks = @() }
    [ordered]@{ key = 'webca';      title = 'Conditional Access for this app';          required = $true; introduced = '2.1.92'
                what = 'Sign-in to Entra Policy Suite is protected by your own Conditional Access policy (multifactor authentication, a compliant device). Confirm it once you have it.'; settings = @('GetStarted.WebAppCaConfirmed'); checks = @() }
    [ordered]@{ key = 'alwayson';   title = 'Always on or on demand';                   required = $false; introduced = '2.1.92'; decide = @('Platform.WebAppAlwaysOn')
                what = 'On demand (the default) starts the pages when someone opens them, which takes a few seconds; always on keeps them running.'; settings = @('Platform.WebAppAlwaysOn'); checks = @() }
)

function Get-EpsWizardStepList { @($script:EpsWizardSteps) }

function ConvertFrom-EpsWizardList {
    # PURE. A stored list setting (JSON array text) -> its items; anything else -> none
    param([AllowEmptyString()][string]$Value)
    if (-not "$Value".Trim()) { return @() }
    try { @(@("$Value" | ConvertFrom-Json -NoEnumerate) | ForEach-Object { $_ } | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() }) } catch { @() }
}

function Get-EpsWizardSteps {
    <#
      PURE. The facts (Get-EpsWizardFacts) -> one row per step: key, n, title, what, required, state (done | open | na),
      done, why (what is still open, in plain words), the settings, the checks, decide, pairs. "done" is computed from the
      data on every call - a step is never ticked by hand.
    #>
    param([Parameter(Mandatory)][hashtable]$Facts)
    $s = if ($Facts.Settings) { $Facts.Settings } else { @{} }
    $val = { param($k, $d) if ($s.ContainsKey($k) -and "$($s[$k])".Trim() -ne '') { "$($s[$k])".Trim() } else { $d } }
    $isSet = { param($k) $s.ContainsKey($k) }
    $chk = { param($k) if (-not $Facts.Checked) { 'unknown' } else { $v = "$($Facts.Checks[$k])"; if ($v) { $v } else { 'unknown' } } }
    $fine = { param($k) (& $chk $k) -in 'ok', 'info', 'check' }
    $notChecked = 'not read from the tenant yet - press "Check the tenant"'
    $n = 0
    foreach ($st in $script:EpsWizardSteps) {
        $n++
        $done = $false; $why = ''; $na = $false
        switch ($st.key) {
            'access' {
                $sa = [int]$Facts.SuperAdmins
                $done = $sa -ge 2
                if (-not $done) { $why = "$sa SuperAdmin$(if ($sa -ne 1) { 's' }) named - name at least 2" }
            }
            'tenant' {
                $done = & $fine 'rights'
                if (-not $done) { $why = $(if (-not $Facts.Checked) { $notChecked } else { "the engine misses a right it needs (the check says $(& $chk 'rights'))" }) }
            }
            'mail' {
                $mode = & $val 'Mail.Mode' 'none'
                $rc = @(ConvertFrom-EpsWizardList -Value (& $val 'Mail.Recipients' '[]'))
                $sender = if ($mode -eq 'smtp') { & $val 'Mail.SmtpServer' '' } else { & $val 'Mail.Sender' '' }
                if ($mode -eq 'none') { $why = 'alert mail is off - no alert reaches anyone' }
                elseif (-not $sender) { $why = $(if ($mode -eq 'smtp') { 'no SMTP server' } else { 'no sender mailbox (set up once by an Exchange admin with Initialize-EpsMailSender)' }) }
                elseif (-not $rc.Count) { $why = 'no alert recipient' }
                $done = -not $why
            }
            'breakglass' {
                $bg = [int]$Facts.BreakGlass
                if ($bg -lt 1) { $why = 'no break-glass account in the list' }
                elseif ((& $chk 'breakglass') -eq 'missing') { $why = 'a break-glass account in the list is not in the tenant' }
                $done = -not $why
            }
            'auth' { $done = & $fine 'auth'; if (-not $done) { $why = $(if (-not $Facts.Checked) { $notChecked } else { 'an authentication strength the templates name is missing' }) } }
            'method' { $done = [bool](& $val 'CA.GroupTargetingMethod' ''); if (-not $done) { $why = 'no group targeting method chosen' } }
            'groups' {
                $bad = @(foreach ($k in 'targets', 'pilots', 'aus') { if (-not (& $fine $k)) { $k } })
                $done = -not $bad.Count
                if (-not $done) { $why = $(if (-not $Facts.Checked) { $notChecked } else { "missing in the tenant: $((@($bad | ForEach-Object { @{ targets = 'target groups'; pilots = 'pilot / exclude groups'; aus = 'administrative units' }[$_] })) -join ', ')" }) }
            }
            'locations' { $done = & $fine 'locations'; if (-not $done) { $why = $(if (-not $Facts.Checked) { $notChecked } else { 'the denied-countries location is missing' }) } }
            'v1import' {
                $done = ([int]$Facts.V1Imported -gt 0) -or ((& $val 'GetStarted.ImportNotNeeded' 'false') -eq 'true')
                if (-not $done) { $why = 'import your v1 files, or say there is no v1' }
            }
            'tags' {
                if ([int]$Facts.TagTypesOn -lt 1) { $why = 'no tag type is switched on' }
                elseif ([int]$Facts.Rules -lt 1) { $why = 'no tagging rule yet' }
                $done = -not $why
            }
            'tagmode' {
                $done = (& $isSet 'UserTagging.Enabled') -or (& $isSet 'DeviceTagging.Enabled')
                if (-not $done) { $why = 'choose Off, Preview or Live for users and devices' }
            }
            'hybrid' {
                if ([int]$Facts.Workers -gt 0) { $done = $true }
                elseif ((& $chk 'hybrid') -eq 'info') { $na = $true; $done = $true }
                else { $why = 'no hybrid worker has reported (AD-synced users get their tags once one runs)' }
            }
            'reports' {
                $done = (& $isSet 'IdentityReport.Enabled')
                if (-not $done) { $why = 'switch the identity report on, or save it off' }
            }
            'templates' { $done = & $fine 'templates'; if (-not $done) { $why = $(if (-not $Facts.Checked) { $notChecked } else { 'a template you use needs a value only you can give' }) } }
            'support' {
                $done = [bool]$Facts.HeartbeatUtc -and ((& $val 'Uplink.Enabled' 'true') -eq 'true')
                if (-not $done) { $why = 'the Invardia support link has not reported yet' }
            }
            'webca' { $done = (& $val 'GetStarted.WebAppCaConfirmed' 'false') -eq 'true'; if (-not $done) { $why = 'confirm that a Conditional Access policy protects the sign-in to this app' } }
            'alwayson' { $done = & $isSet 'Platform.WebAppAlwaysOn'; if (-not $done) { $why = 'choose always on or on demand (on demand is used until you choose)' } }
        }
        [ordered]@{ key = $st.key; n = $n; title = $st.title; what = $st.what; required = [bool]$st.required
            state = $(if ($na) { 'na' } elseif ($done) { 'done' } else { 'open' }); done = [bool]$done; why = $why
            settings = @($st.settings); checks = @($st.checks); decide = @($st.decide | Where-Object { $_ }); introduced = "$($st.introduced)"; pairs = @($st.pairs | Where-Object { $_ })
            # GETSTARTED-WIZARD-1: a tenant-check finding (by its item id, or its prefix) -> the setting of THIS step's card
            # its fix fills (the page never names a setting key itself)
            fills = $(if ($st.fills) { $st.fills } else { [ordered]@{} })
            # 2.1.103: a setting -> the value Entra Policy Suite recommends; the card marks it while the value differs
            recommend = $(if ($st.recommend) { $st.recommend } else { [ordered]@{} }) }
    }
}

function Get-EpsWizardFacts {
    # what Get-EpsWizardSteps reads - SQL the web app and the engine may both read (SELECT only)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $q = { param($sql) $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $sql; if ($null -eq $v -or $v -is [DBNull]) { $null } else { $v } }
    $set = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Name, Value FROM eps.Setting')) { $set["$($r.Name)"] = $(if ($r.Value -is [DBNull]) { '' } else { "$($r.Value)" }) }
    $ob = Get-EpsOnboardingOverview -ConnectionString $ConnectionString
    $checks = @{}; foreach ($s in @($ob.Steps)) { $checks["$($s.key)"] = "$($s.state)" }
    # V1-PARITY: an import is done when its rules are in, or the engine recorded the import (a settings-only import)
    $v1 = [int](& $q "SELECT CASE WHEN EXISTS (SELECT 1 FROM eps.UserTagRule WHERE Source = 'v1-import') OR EXISTS (SELECT 1 FROM eps.DeviceTagRule WHERE Source = 'v1-import') OR EXISTS (SELECT 1 FROM eps.AuditEvent WHERE Action = 'v1import.apply' AND Outcome = 'ok') THEN 1 ELSE 0 END")
    $hb = & $q "SELECT Value FROM eps.UplinkState WHERE Name = 'heartbeat'"
    # the support level is Invardia's (the customer sets it in the Invardia customer portal); the install only records
    # what the support access job applied - the last such record, in words
    $sup = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) Reason, TsUtc FROM eps.AuditEvent WHERE Action = 'support.access.change' ORDER BY Id DESC")[0]
    $lvl = if ($sup -and "$($sup.Reason)" -match '\blevel ([A-Za-z-]+)') { $Matches[1].ToLowerInvariant() } else { '' }
    $ses = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) State, AccessLevel, MaxUntilUtc, CAST(CASE WHEN State = 'open' AND MaxUntilUtc > SYSUTCDATETIME() THEN 1 ELSE 0 END AS BIT) AS Active FROM eps.SupportEvent ORDER BY SupportEventId DESC")[0]
    @{ Settings = $set; Checked = [bool]$ob.CheckedAtUtc; CheckedAtUtc = $ob.CheckedAtUtc; Checks = $checks
       SuperAdmins = [int](& $q "SELECT COUNT(*) FROM eps.WebAccess WHERE Role = 'SuperAdmin'")
       Admins = [int](& $q "SELECT COUNT(*) FROM eps.WebAccess WHERE Role = 'Admin'")
       BreakGlass = [int](& $q "SELECT COUNT(*) FROM eps.BreakGlassAccount WHERE Directory = 'Entra' AND Enabled = 1")
       V1Imported = $v1
       TagTypesOn = [int](& $q 'SELECT COUNT(*) FROM eps.TagType WHERE Enabled = 1')
       Rules = [int](& $q 'SELECT (SELECT COUNT(*) FROM eps.UserTagRule) + (SELECT COUNT(*) FROM eps.DeviceTagRule)')
       Workers = [int](& $q 'SELECT COUNT(*) FROM eps.WorkerHeartbeat')
       HeartbeatUtc = $(if ($hb) { "$hb" })
       SupportLevel = $lvl; SupportLevelAtUtc = $(if ($sup) { $sup.TsUtc })
       SupportSession = $(if ($ses) { [ordered]@{ state = "$($ses.State)"; level = $(if ($ses.AccessLevel -is [DBNull]) { '' } else { "$($ses.AccessLevel)" }); active = [bool]$ses.Active; untilUtc = $(if ($ses.MaxUntilUtc -is [datetime]) { [datetime]::SpecifyKind($ses.MaxUntilUtc, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }) } }) }
}

# ---- 2.1.122 PRIVATE-NO-TLS-INSPECT-1 point 1: a PRIVATE install's Get Started page names, per source subnet, the hosts to
# reach without TLS inspection and the DNS it needs - the SAME lines the installer printed first and the hand-off list carries
# (Get-EpsTlsExemptPlanLines, EPS-TlsExempt.ps1 - one source). A public install shows nothing.
. (Join-Path $PSScriptRoot 'EPS-TlsExempt.ps1')
$script:EpsPrivateAddressRx = '^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)'   # RFC 1918 + 100.64.0.0/10
$script:EpsGetStartedNetworkHeading = 'This installation runs in your private network. Give this to your network team (firewall and DNS):'

function Get-EpsGetStartedNetwork {
    <#
      PURE. The Get Started page's network part. -SqlAddresses = what this install's database name resolves to where the web app
      runs (a private install: only private addresses - its private endpoint); -DnsSuffix = the Container Apps environment's
      DNS suffix (<id>.<region>.azurecontainerapps.io - the region); -StorageAccount = the install's storage account (steps<s>;
      the registry is acreps<s>, the same install suffix). Private = at least one address and every one private. Public, or
      nothing resolved = @{ private = $false; lines = @() } - nothing is shown. -> [ordered]@{ private; lines }
    #>
    param([string[]]$SqlAddresses = @(), [string]$DnsSuffix = '', [string]$StorageAccount = '')
    $a = @($SqlAddresses | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $priv = $a.Count -gt 0 -and -not @($a | Where-Object { $_ -notmatch $script:EpsPrivateAddressRx }).Count
    if (-not $priv) { return [ordered]@{ private = $false; lines = @() } }
    $loc = if ("$DnsSuffix" -match '(?i)\.([a-z0-9]+)\.azurecontainerapps\.io\.?$') { $Matches[1].ToLowerInvariant() } else { '' }
    $reg = if ("$StorageAccount" -cmatch '^steps([0-9a-f]{6,12})$') { "acreps$($Matches[1])" } else { '' }
    [ordered]@{ private = $true; lines = @(Get-EpsTlsExemptPlanLines -Ctx @{ Location = $loc; Names = @{ Registry = $reg }; Network = @{} } -Heading $script:EpsGetStartedNetworkHeading) }
}

function Resolve-EpsWebSqlAddresses {
    # the addresses the database name in -ConnectionString resolves to from here (2 s at most, kept 10 minutes per worker);
    # nothing on any failure (the page then shows no network part). 2.1.122 review Q7: a timeout, an error or no address is
    # kept for at most -FailMinutes (1) - never 10 minutes of a missing network panel because one lookup was slow
    param([string]$ConnectionString, [double]$FailMinutes = 1, [scriptblock]$Resolve)
    $sqlHost = if ("$ConnectionString" -match '(?i)(?:^|;)\s*(?:Server|Data Source)\s*=\s*(?:tcp:)?([A-Za-z0-9.-]+)') { $Matches[1].ToLowerInvariant() } else { '' }
    if (-not $sqlHost) { return @() }
    $k = $script:EpsWebSqlAddressCache
    if ($k -and $k.Host -eq $sqlHost -and ([datetime]::UtcNow - $k.At).TotalMinutes -lt $(if (@($k.Addresses).Count) { 10 } else { $FailMinutes })) { return @($k.Addresses) }
    if (-not $Resolve) { $Resolve = { param($h) $t = [System.Net.Dns]::GetHostAddressesAsync($h); if ($t.Wait(2000)) { @($t.Result | ForEach-Object { "$_" }) } } }
    $got = @(try { & $Resolve $sqlHost } catch { })
    $script:EpsWebSqlAddressCache = @{ Host = $sqlHost; At = [datetime]::UtcNow; Addresses = $got }
    $got
}

function Get-EpsWizardSummary {
    # PURE. The steps -> the counts the page header, the menu badge (PENDING-1) and the daily mail use
    param([object[]]$Steps = @())
    $req = @($Steps | Where-Object { $_.required })
    [ordered]@{ total = @($Steps).Count; done = @($Steps | Where-Object { $_.done }).Count
        requiredTotal = $req.Count; requiredOpen = @($req | Where-Object { -not $_.done }).Count
        openRequired = @($req | Where-Object { -not $_.done } | ForEach-Object { [ordered]@{ key = $_.key; n = $_.n; title = $_.title; why = $_.why } }) }
}

function Get-EpsWizardState {
    # GET /api/getstarted and the daily mail: the steps, the counts, the support state (read only)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $f = Get-EpsWizardFacts -ConnectionString $ConnectionString
    $steps = @(Get-EpsWizardSteps -Facts $f)
    $sum = Get-EpsWizardSummary -Steps $steps
    $sum.steps = $steps
    $sum.checkedAtUtc = $(if ($f.CheckedAtUtc -is [datetime]) { [datetime]::SpecifyKind($f.CheckedAtUtc, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") })
    $sum.access = [ordered]@{ superAdmins = $f.SuperAdmins; admins = $f.Admins; needed = 2 }
    $sum.support = [ordered]@{ level = $f.SupportLevel; levelAtUtc = $(if ($f.SupportLevelAtUtc -is [datetime]) { [datetime]::SpecifyKind($f.SupportLevelAtUtc, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") })
        session = $f.SupportSession; heartbeatUtc = $f.HeartbeatUtc; uplinkOn = ("$($f.Settings['Uplink.Enabled'])" -ne 'false') }
    $sum
}

# ---- the daily mail's HOLD for existing installs (Invardia 2026-12-04 recommended "lift 14 days after the release, with the
# step text in the mail"; the rule from 2.1.92): a required step new since 2.1.89 ('introduced' = 2.1.92, the release that first shipped it) neither
# triggers nor appears in the mail of an install that existed BEFORE that release until 14 days after the release reached
# the install (the engine's first look on it, eps.UplinkState 'getstarted.install' atUtc) - the steps it already had are
# mailed as before. New installs: every required step, as designed. The Overview bar and the menu badge count every step
# from the first day (only the mail waits). The hold ends by itself; nothing to switch off in a later release.
$script:EpsGetStartedMailHoldDays = 14

function Test-EpsInstallExistedBefore {
    # PURE. At the engine's FIRST look after this release (the result is stored once, eps.UplinkState 'getstarted.install'):
    # an install whose oldest run is more than 24 hours old existed before this release; no run, or only recent ones = new
    param($OldestRunUtc, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $OldestRunUtc -or $OldestRunUtc -is [DBNull]) { return $false }
    ([datetime]$OldestRunUtc) -lt $NowUtc.AddHours(-24)
}

function Get-EpsGetStartedMailSteps {
    <#
      PURE. The open REQUIRED steps the daily mail may name (and that make it due): every one on a new install; on an
      install that existed before the release that introduced a step, that step only from -HoldDays (14) after the release
      reached the install (-MarkedAtUtc: the engine's first look, kept in eps.UplinkState 'getstarted.install'). No mark
      (or one that cannot be read) on an existing install = still held (never an early mail).
    #>
    param([object[]]$Steps = @(), [bool]$ExistedBefore, $MarkedAtUtc, [datetime]$NowUtc = [datetime]::UtcNow, [int]$HoldDays = $script:EpsGetStartedMailHoldDays)
    # the mark: a [datetime] (ConvertFrom-Json turns the stored ISO text into one) or the ISO text itself; no zone = UTC
    $at = $null
    if ($MarkedAtUtc -is [datetime]) { $at = $(if ($MarkedAtUtc.Kind -eq 'Local') { $MarkedAtUtc.ToUniversalTime() } else { [datetime]::SpecifyKind($MarkedAtUtc, 'Utc') }) }
    elseif ($MarkedAtUtc -and $MarkedAtUtc -isnot [DBNull] -and "$MarkedAtUtc".Trim()) {
        try { $at = ([datetimeoffset]::Parse("$MarkedAtUtc".Trim(), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal)).UtcDateTime } catch { $at = $null }
    }
    $held = $ExistedBefore -and $HoldDays -gt 0 -and (-not $at -or $NowUtc -lt $at.AddDays($HoldDays))
    @($Steps | Where-Object { $_ -and $_.required -and -not $_.done -and -not ($held -and "$($_.introduced)") })
}

# ---- the daily "Get Started not completed" mail: when it is due (PURE; the engine sends it, EPS-DirectoryEngine.ps1) -----
function Get-EpsGetStartedReminderPlan {
    <#
      PURE. Once a day while a required step is open, in the install's daytime (07-19 in Platform.TimeZone); a failed
      send is tried again after 6 hours at the earliest; nothing once every required step is done. @{ Send; Why }
    #>
    param([int]$RequiredOpen, $LastSentUtc, $LastTriedUtc, [datetime]$NowUtc = [datetime]::UtcNow, [int]$LocalHour = 12)
    if ($RequiredOpen -le 0) { return @{ Send = $false; Why = 'every required step is done' } }
    if ($LocalHour -lt 7 -or $LocalHour -ge 19) { return @{ Send = $false; Why = 'outside 07:00-19:00 install time' } }
    if ($LastSentUtc -and ($NowUtc - [datetime]$LastSentUtc).TotalHours -lt 20) { return @{ Send = $false; Why = 'sent today already' } }
    if ($LastTriedUtc -and ($NowUtc - [datetime]$LastTriedUtc).TotalHours -lt 6) { return @{ Send = $false; Why = 'tried less than 6 hours ago' } }
    @{ Send = $true; Why = "$RequiredOpen required step(s) open" }
}

# ---- the people store, web side (PEOPLE-SEARCH-1) ------------------------------------------------------------------------
$script:EpsDirectoryKinds = @('user', 'group', 'device', 'application', 'domain')
$script:EpsDirectoryLookupLimits = @{ PerRequester10Min = 20; PerStoreHour = 300; PerProcessMinute = 60; AnsweredSeconds = 120 }
$script:EpsDirectoryWebWindow = @{ At = [datetime]::MinValue; N = 0 }

function Test-EpsDirectoryKey {
    <#
      PURE. The web app AND the engine validate a typed name the same way: a known kind, 2-100 characters, letters,
      digits, spaces and . - _ @ ' only (no filter syntax can pass). The key type follows from the text: an id (GUID),
      a user principal name / mail (has @), else the start of a name. @{ Ok; Kind; KeyType; Key; Error }
    #>
    param([string]$Kind, [AllowEmptyString()][string]$Text)
    $k = "$Kind".Trim().ToLowerInvariant(); $t = "$Text".Trim()
    if ($script:EpsDirectoryKinds -notcontains $k) { return @{ Ok = $false; Error = "kind: $($script:EpsDirectoryKinds -join ', ')" } }
    if ($t.Length -lt 2 -or $t.Length -gt 100) { return @{ Ok = $false; Error = 'type 2 to 100 characters of the name' } }
    if ($t -notmatch "^[\p{L}\p{N} ._@'-]+$") { return @{ Ok = $false; Error = 'letters, digits, spaces and . - _ @ '' only' } }
    $kt = if ($t -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' -and $k -ne 'domain') { 'id' } elseif ($t -match '^[^@\s]+@[^@\s]+\.[^@\s]+$' -and $k -in 'user', 'group') { 'upn' } else { 'prefix' }
    @{ Ok = $true; Kind = $k; KeyType = $kt; Key = $(if ($kt -eq 'prefix') { $t } else { $t.ToLowerInvariant() }); Error = $null }
}

function Find-EpsDirectoryObjects {
    <#
      The web app (SQL only): the store's entries of the kinds asked for whose name, principal or mail contains the text;
      at most -Top. Also the state of the last lookup of that text (pending / answered). Available = $false when there is
      no store yet (the table is missing, or nothing was ever collected or looked up) - the route answers 503.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string[]]$Kind, [string]$Text = '', [int]$Top = 25, [switch]$MailOnly)
    $kinds = @($Kind | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $script:EpsDirectoryKinds -contains $_ } | Select-Object -Unique)
    if (-not $kinds.Count) { return @{ Available = $true; Rows = @(); Error = "kind: $($script:EpsDirectoryKinds -join ', ')" } }
    try {
        $have = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT (SELECT COUNT(*) FROM eps.DirectoryObject) + (SELECT COUNT(*) FROM eps.DirectoryLookup WHERE Status = 'Done')")
    } catch { return @{ Available = $false; Rows = @() } }
    if ($have -lt 1) { return @{ Available = $false; Rows = @() } }
    $t = "%$(("$Text".Trim()) -replace '([\[\]%_])', '[$1]')%"
    $kj = ConvertTo-Json -InputObject @($kinds) -Compress
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ kj = $kj; t = $t; n = $Top; mo = [bool]$MailOnly } -Query @'
SELECT TOP (@n) Kind, ObjectId, DisplayName, Principal, Mail, Detail, Source, SeenAtUtc FROM eps.DirectoryObject
WHERE Kind IN (SELECT value FROM OPENJSON(@kj)) AND (DisplayName LIKE @t OR Principal LIKE @t OR Mail LIKE @t)
  AND (@mo = 0 OR (Mail IS NOT NULL AND Mail <> N''))
ORDER BY DisplayName
'@)
    $lk = $null
    $key = Test-EpsDirectoryKey -Kind $kinds[0] -Text $Text
    if ($key.Ok) {
        $lk = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ k = $key.Kind; kt = $key.KeyType; key = $key.Key } -Query 'SELECT TOP (1) LookupId, Status, RequestedAtUtc, AnsweredAtUtc, Found, Error FROM eps.DirectoryLookup WHERE Kind = @k AND KeyType = @kt AND KeyText = @key ORDER BY LookupId DESC')[0]
    }
    $s = { param($v) if ($null -eq $v -or $v -is [DBNull]) { '' } else { "$v" } }
    @{ Available = $true
       Rows = @(foreach ($r in $rows) {
            $value = switch ("$($r.Kind)") { 'user' { $(if ($MailOnly -and (& $s $r.Mail)) { & $s $r.Mail } elseif (& $s $r.Principal) { & $s $r.Principal } else { & $s $r.ObjectId }) } 'group' { $(if ($MailOnly) { & $s $r.Mail } else { & $s $r.DisplayName }) } 'device' { & $s $r.DisplayName } 'application' { & $s $r.Principal } default { & $s $r.ObjectId } }
            [ordered]@{ kind = "$($r.Kind)"; value = $value; name = (& $s $r.DisplayName); detail = (@((& $s $r.Principal), (& $s $r.Mail), (& $s $r.Detail)) | Where-Object { $_ -and $_ -ne $value -and $_ -ne (& $s $r.DisplayName) } | Select-Object -Unique) -join ' · '; objectId = (& $s $r.ObjectId) } })
       Lookup = $(if ($lk) { [ordered]@{ id = [long]$lk.LookupId; status = "$($lk.Status)"; found = $(if ($lk.Found -is [DBNull]) { $null } else { [int]$lk.Found }); error = (& $s $lk.Error)
            answeredAtUtc = $(if ($lk.AnsweredAtUtc -is [datetime]) { [datetime]::SpecifyKind($lk.AnsweredAtUtc, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }) } }) }
}

function Add-EpsDirectoryLookup {
    <#
      The web app: ONE validated lookup row for a typed name (kind + key, never a Graph path). A pending lookup of the
      same key is reused; a key answered in the last 2 minutes is not asked again; at most 20 per person per 10 minutes,
      300 per hour for the store, 60 a minute for this web process. @{ Result = queued | pending | answered | refused | rate;
      LookupId; Text }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Kind, [string]$Text, [Parameter(Mandatory)][string]$RequestedBy, [datetime]$NowUtc = [datetime]::UtcNow)
    $key = Test-EpsDirectoryKey -Kind $Kind -Text $Text
    if (-not $key.Ok) { return @{ Result = 'refused'; Text = $key.Error } }
    $L = $script:EpsDirectoryLookupLimits
    $last = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ k = $key.Kind; kt = $key.KeyType; key = $key.Key } -Query 'SELECT TOP (1) LookupId, Status, AnsweredAtUtc FROM eps.DirectoryLookup WHERE Kind = @k AND KeyType = @kt AND KeyText = @key ORDER BY LookupId DESC')[0]
    if ($last -and "$($last.Status)" -eq 'Pending') { return @{ Result = 'pending'; LookupId = [long]$last.LookupId; Text = 'already being looked up - about a minute' } }
    if ($last -and $last.AnsweredAtUtc -is [datetime] -and ($NowUtc - [datetime]::SpecifyKind($last.AnsweredAtUtc, 'Utc')).TotalSeconds -lt $L.AnsweredSeconds) { return @{ Result = 'answered'; LookupId = [long]$last.LookupId; Text = 'looked up less than 2 minutes ago - the list shows what was found' } }
    $mine = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ by = $RequestedBy } -Query 'SELECT COUNT(*) FROM eps.DirectoryLookup WHERE RequestedBy = @by AND RequestedAtUtc > DATEADD(MINUTE, -10, SYSUTCDATETIME())')
    if ($mine -ge $L.PerRequester10Min) { return @{ Result = 'rate'; Text = "at most $($L.PerRequester10Min) lookups per person in 10 minutes - wait a little" } }
    $all = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT COUNT(*) FROM eps.DirectoryLookup WHERE RequestedAtUtc > DATEADD(HOUR, -1, SYSUTCDATETIME())')
    if ($all -ge $L.PerStoreHour) { return @{ Result = 'rate'; Text = "at most $($L.PerStoreHour) lookups an hour for this install - wait a little" } }
    # 2.1.111 PERF-PARALLEL-WEB-1: the web app's workers share ONE minute window (the web host's table, under its lock) - never
    # 60 a minute per worker; without the web host's table (the engine, tests) this script's own
    $w = $script:EpsDirectoryWebWindow
    if ($global:EpsWebShared -is [System.Collections.IDictionary]) { if ($global:EpsWebShared['DirectoryWindow'] -isnot [System.Collections.IDictionary]) { [System.Threading.Monitor]::Enter($global:EpsWebShared); try { if ($global:EpsWebShared['DirectoryWindow'] -isnot [System.Collections.IDictionary]) { $global:EpsWebShared['DirectoryWindow'] = @{ At = [datetime]::MinValue; N = 0 } } } finally { [System.Threading.Monitor]::Exit($global:EpsWebShared) } }; $w = $global:EpsWebShared['DirectoryWindow'] }
    $over = $false
    [System.Threading.Monitor]::Enter($w)
    try {
        if (($NowUtc - [datetime]$w.At).TotalSeconds -ge 60) { $w.At = $NowUtc; $w.N = 0 }
        if ([int]$w.N -ge $L.PerProcessMinute) { $over = $true } else { $w.N = [int]$w.N + 1 }
    } finally { [System.Threading.Monitor]::Exit($w) }
    if ($over) { return @{ Result = 'rate'; Text = 'too many lookups this minute - wait a little' } }
    # ONE statement: the row is written only while no lookup of the same key is pending (two requests at the same moment = one row)
    $id = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ k = $key.Kind; kt = $key.KeyType; key = $key.Key; by = $RequestedBy } -Query "INSERT INTO eps.DirectoryLookup (Kind, KeyType, KeyText, RequestedBy) OUTPUT INSERTED.LookupId SELECT @k, @kt, @key, @by WHERE NOT EXISTS (SELECT 1 FROM eps.DirectoryLookup WITH (UPDLOCK, HOLDLOCK) WHERE Kind = @k AND KeyType = @kt AND KeyText = @key AND Status = N'Pending')"
    if ($null -eq $id) {
        $pend = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ k = $key.Kind; kt = $key.KeyType; key = $key.Key } -Query "SELECT TOP (1) LookupId FROM eps.DirectoryLookup WHERE Kind = @k AND KeyType = @kt AND KeyText = @key AND Status = N'Pending' ORDER BY LookupId DESC"
        return @{ Result = 'pending'; LookupId = $(if ($null -ne $pend) { [long]$pend }); Text = 'already being looked up - about a minute' }
    }
    @{ Result = 'queued'; LookupId = [long]$id; Kind = $key.Kind; KeyType = $key.KeyType; Key = $key.Key; Text = 'looking this up - about a minute' }
}

# ---- known lists a field is picked from (WIZARD-1: "every field with a known set of values is a searchable list") --------
function Get-EpsPickList {
    # the web app (SQL only): tagValue = the values of the tag types (eps.TagValue, the patterns left out); reportColumn =
    # the identity report's tag columns
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('tagValue', 'reportColumn')][string]$List)
    switch ($List) {
        'tagValue' { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT DISTINCT TOP (1000) Value FROM eps.TagValue WHERE IsPattern = 0 ORDER BY Value' | ForEach-Object { [ordered]@{ value = "$($_.Value)"; name = "$($_.Value)"; detail = '' } }) }
        'reportColumn' { @(@($script:EpsIdTagColumns.Values) | ForEach-Object { [ordered]@{ value = "$_"; name = "$_"; detail = 'identity report column' } }) }
    }
}
