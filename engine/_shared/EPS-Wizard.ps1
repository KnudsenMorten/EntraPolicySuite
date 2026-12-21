# EntraPolicySuite -- Get Started (framework WIZARD-1 §12.4, PENDING-1 §12.5) and the web side of the people store
# (framework PEOPLE-SEARCH-1 §12.4d). Loaded by the web app AND the engine; nothing here calls Graph.
#
#   * the Get Started steps and the modules' Set up steps: one list (key, title, the settings each step's card shows - rendered from the settings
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
# 2.1.146 (DESIGN 15.2b, owner 2026-12-17: "dont put things in get started which is not needed or will be enabled later"): seven steps in Get
# Started (2.1.148: eight, with the break-glass accounts); 'module' = the step belongs to a module's "Set up" card (the same form and the same save) and counts only there. 'needed' = used
# before anything else in the module. A module not set up is no fault: no red, no count outside its own card, no mail. The keys are the closed list of engine/uplink/setup-catalog.json
$script:EpsWizardSteps = @(
    [ordered]@{ key = 'access';     title = 'Access';                                   required = $true; introduced = '2.1.92'
                what = 'Who may use Entra Policy Suite: at least two named SuperAdmins (so one can stand in for the other), and the Admins and Readers.'; settings = @(); checks = @() }
    [ordered]@{ key = 'tenant';     title = 'Tenant and rights';                        required = $true
                what = 'This install''s names and time zone, and the rights the engine always needs in your tenant.'; settings = @('Platform.EnvironmentName', 'Platform.TenantName', 'Platform.TimeZone'); checks = @('rights') }
    # 2.1.148 (owner, live 2026-12-17: "whre can i dfine the breakglass, i dont see it" / "it should be in the get started or settings"): here, not in
    # the module's Set up - tagging, the groups and every policy use the list. 'later' = the "Not now" of a SuperAdmin: the step is then a recommendation
    [ordered]@{ key = 'breakglass'; title = 'Break-glass accounts';                     required = $true; introduced = '2.1.148'; later = 'GetStarted.BreakGlassLater'
                what = 'Your emergency accounts, for when nobody else can sign in. Put at least two on the list. No Conditional Access policy is turned on without them.'; settings = @(); checks = @('breakglass') }
    [ordered]@{ key = 'mail';       title = 'Mail sender and alert recipients';         required = $true
                what = 'Who the alert mails come from and who gets them.'; settings = @('Mail.Mode', 'Mail.Sender', 'Mail.ProbeMailbox', 'Mail.Recipients', 'Mail.SmtpServer', 'Mail.SmtpPort', 'Mail.SmtpUseTls', 'Mail.SmtpUser', 'Mail.SmtpCredentialSecret'); checks = @('mail')
                fills = [ordered]@{ sender = 'Mail.Sender'; recipients = 'Mail.Recipients' } }
    [ordered]@{ key = 'webca';      title = 'Conditional Access for this app';          required = $true; introduced = '2.1.92'
                what = 'Sign-in to Entra Policy Suite is protected by your own Conditional Access policy (multifactor authentication, a compliant device). Confirm it once you have it.'; settings = @('GetStarted.WebAppCaConfirmed'); checks = @() }
    [ordered]@{ key = 'mode';       title = 'Who fills the groups';                     required = $true
                what = 'Policies and Intune assignments point at groups. Entra Policy Suite fills them from the tags (EPS-assigned), or Microsoft Entra fills them from a rule (Entra dynamic). No group is made here.'; settings = @('CA.GroupType', 'Intune.GroupType'); decide = @('CA.GroupType', 'Intune.GroupType'); checks = @()
                labels = [ordered]@{ 'CA.GroupType' = 'Conditional Access'; 'Intune.GroupType' = 'Intune' }
                defaults = [ordered]@{ 'CA.GroupType' = 'EpsAssigned'; 'Intune.GroupType' = 'EpsAssigned' } }
    [ordered]@{ key = 'names';      title = 'Names';                                    required = $true; introduced = '2.1.146'
                what = 'New groups and policies start with EPS_, unless you change it here. Groups and policies you have keep their names.'; settings = @(); checks = @() }
    [ordered]@{ key = 'modules';    title = 'Modules';                                  required = $true; introduced = '2.1.146'
                what = 'What you want to use. Each module has its own Set up; one that is off asks you nothing. You can change this later, here or in Settings.'
                settings = @('UserTagging.Enabled', 'DeviceTagging.Enabled', 'CA.Monitoring.Enabled', 'IdentityReport.Enabled')
                decide = @('UserTagging.Enabled', 'DeviceTagging.Enabled', 'CA.Monitoring.Enabled', 'IdentityReport.Enabled')
                labels = [ordered]@{ 'CA.Monitoring.Enabled' = 'Conditional Access' }; checks = @()
                # the switch -> the module, for the work after Get Started (Get-EpsWizardNext: an offer in a fixed order, never a step)
                setup = [ordered]@{ 'UserTagging.Enabled' = 'tagging'; 'DeviceTagging.Enabled' = 'tagging'; 'CA.Monitoring.Enabled' = 'ca' } }
    # ---- Conditional Access: Set up
    [ordered]@{ key = 'auth';       title = 'Authentication methods and strengths';     required = $false; module = 'ca'
                what = 'The FIDO2 and Windows Hello authentication strengths. Needed only when a policy you deploy uses one.'; settings = @('CA.AuthStrengthFidoName', 'CA.AuthStrengthWhfbName'); checks = @('auth', 'rights-ca') }
    [ordered]@{ key = 'locations';  title = 'Named locations';                          required = $false; module = 'ca'
                what = 'The denied-countries location, your trusted office addresses and the Azure service tags. Needed only when a policy you deploy uses one.'; settings = @('CA.DeniedCountriesLocationName', 'NamedLocations.Enabled', 'NamedLocations.Region'); checks = @('locations') }
    # ---- Tagging: Set up
    [ordered]@{ key = 'tags';       title = 'Tag attributes and rules';                 required = $false; module = 'tagging'; needed = $true
                what = 'Whether something else already writes these tags, which extension attribute holds which tag, the tagging rules, and the accounts tagging leaves alone.'; settings = @('GetStarted.OldVersionTags', 'GetStarted.OldVersionTaggingStopped', 'UserTagging.ExcludeObjects', 'DeviceTagging.ExcludeObjects', 'TamperMonitor.AutoRestore'); checks = @('tags', 'rights-tagging')
                fills = [ordered]@{ syncaccount = 'UserTagging.ExcludeObjects' }
                # a field shown only while another field of the step has a value: field -> @(the other field, its value)
                showWhen = [ordered]@{ 'GetStarted.OldVersionTaggingStopped' = @('GetStarted.OldVersionTags', 'Yes') }
                # 2.1.103 DEFAULTS-ON-1 at existing installs (Invardia 2026-12-07): the automatic restore writes in the tenant, so an
                # install that existed before 2.1.103 keeps it off; the card recommends it while it is off - a person switches it on
                recommend = [ordered]@{ 'TamperMonitor.AutoRestore' = 'true' } }
    [ordered]@{ key = 'tagmode';    title = 'Tagging mode';                             required = $false; module = 'tagging'; needed = $true; decide = @('UserTagging.Enabled', 'DeviceTagging.Enabled')
                what = 'Off, Preview (computes the changes, writes nothing) or Live (writes the tags), for users and for devices.'; settings = @('UserTagging.Enabled', 'UserTagging.Mode', 'DeviceTagging.Enabled', 'DeviceTagging.Mode')
                pairs = @('UserTagging.Enabled|UserTagging.Mode', 'DeviceTagging.Enabled|DeviceTagging.Mode'); checks = @() }
    [ordered]@{ key = 'hybrid';     title = 'Hybrid AD worker';                         required = $false; module = 'tagging'
                what = 'The worker that writes the tags of AD-synced users. Not needed in a cloud-only tenant.'; settings = @('HybridWorker.EnvironmentByUpnSuffix', 'HybridWorker.StaleMinutes'); checks = @('hybrid') }
)
# the modules with a Set up, in menu order. Intune and the identity report have none: they work when they are switched on
$script:EpsWizardModuleNames = [ordered]@{ tagging = 'Tagging'; ca = 'Conditional Access' }

function Get-EpsWizardNext {
    <# PURE. The work after Get Started, in the owner's order (2026-12-17: "a) tagging b) create au's for groups c) create groups d) assign roups to
       target"): four lines, each with its state in words and where it is done. Guidance only: nothing here is required, counted or red.
       -> @({ n; key; title; state (none | some | done | off); text; links = @({ module; label; href; text }) }) #>
    param([object[]]$Modules = @(), [hashtable]$Settings = @{}, [bool]$TagHold, [int]$UnitsHave = 0, [int]$UnitsKnown = 0, [int]$GroupsHave = 0, [int]$GroupsKnown = -1, [int]$Policies = 0, [int]$Assignments = 0, [int]$BreakGlassUntagged = 0, [int]$BreakGlassUnread = 0)
    $mod = Get-EpsWizardModuleState -Settings $Settings; $tag = @($Modules | Where-Object { $_.key -eq 'tagging' })[0]
    $t = if (-not $mod.tagging) { @('off', 'Tagging is off here. That is fine when something else writes the tags.') }
         elseif ($TagHold) { @('off', 'Something else writes the tags. Entra Policy Suite reads them, so you can go on.') }
         elseif ($tag -and $tag.done -ge $tag.total) { @('done', 'done') } elseif ($tag -and $tag.done -gt 0) { @('some', "$($tag.done) of $($tag.total)") } else { @('none', 'not started') }
    # 2.1.148 (owner, live 2026-12-17): never "done" while a break-glass account on the list has no break-glass tag yet, or is too new to know.
    # "Run tagging now" = the Jobs page's own run, offered while user tagging is Live (in Preview a run writes no tag)
    $bgRun = $null
    if ($mod.users -and -not $TagHold -and ($BreakGlassUntagged + $BreakGlassUnread) -gt 0) {
        $bgN = if ($BreakGlassUntagged) { $BreakGlassUntagged } else { $BreakGlassUnread }; $live = "$($Settings['UserTagging.Mode'])".Trim() -eq 'Apply'
        $bgT = "$bgN $(if ($BreakGlassUntagged) { "break-glass account$(if ($bgN -eq 1) { ' has' } else { 's have' }) no break-glass tag yet" } else { "new break-glass account$(if ($bgN -eq 1) { ' is' } else { 's are' }) not read yet" })$(if (-not $live) { ' (tagging is in Preview and writes no tag)' })"
        $t = @('some', $(if ($t[0] -eq 'done') { $bgT } else { "$($t[1]). $bgT" }))
        if ($live) { $bgRun = [ordered]@{ module = 'tagging'; label = 'Run tagging now'; href = ''; run = 'UserTagging'; text = '' } }
    }
    # -GroupsKnown -1 = how many are needed is not known (the count alone is said)
    $made = { param($have, $known) if ($have -lt 1) { 'none', 'not started' } elseif ($known -lt 0) { 'some', "$have created" } elseif ($have -ge $known) { 'done', 'done' } else { 'some', "$have of $known" } }
    # only the Conditional Access groups are in administrative units
    $u = if ($mod.ca) { @(& $made $UnitsHave $UnitsKnown) } else { @('off', 'Only the Conditional Access groups use them.') }; $gh = if ($mod.intune -and -not $mod.ca) { '#targeting/intune' } else { '#targeting/ca' }; $g = @(& $made $GroupsHave $GroupsKnown)
    $n = { param($c, $one, $many) if ($c -lt 1) { 'not started' } elseif ($c -eq 1) { "1 $one" } else { "$c $many" } }
    @([ordered]@{ n = 1; key = 'tag'; title = 'Tag your users'; state = $t[0]; text = $t[1]; links = @(@($bgRun; [ordered]@{ module = 'tagging'; label = 'Set up tagging'; href = '#setup/tagging'; text = '' }) | Where-Object { $_ }) }
      [ordered]@{ n = 2; key = 'units'; title = 'Create the administrative units for the groups'; state = $u[0]; text = $u[1]; links = @([ordered]@{ module = 'ca'; label = 'Open Groups'; href = '#targeting/ca'; text = '' }) }
      [ordered]@{ n = 3; key = 'groups'; title = 'Create the groups'; state = $g[0]; text = $g[1]; links = @([ordered]@{ module = ''; label = 'Open Groups'; href = $gh; text = '' }) }
      [ordered]@{ n = 4; key = 'assign'; title = 'Assign the groups to their targets'; state = $(if ($Policies + $Assignments) { 'some' } else { 'none' }); text = ''
                  links = @([ordered]@{ module = 'ca'; label = 'Conditional Access'; href = '#capolicies/templates'; text = (& $n $Policies 'policy' 'policies') }
                            [ordered]@{ module = 'intune'; label = 'Intune'; href = '#targeting/objects'; text = (& $n $Assignments 'assignment' 'assignments') }) })
}

function Get-EpsWizardModuleState {
    # PURE. The stored settings -> @{ ca; tagging; intune; users; devices } = on: the existing switches, no second store. A switch never stored
    # has its catalog default. Intune has no switch (2.1.148): it is there, and does nothing until a person assigns a group; tagging whose Mode was stored as Apply without the switch is off (Get-EpsInstallAwareDefault's rule)
    param([hashtable]$Settings = @{})
    $on = { param($k, $d) $v = "$($Settings[$k])".Trim(); if ($v) { $v -eq 'true' } else { $d } }
    $u = & $on 'UserTagging.Enabled' ("$($Settings['UserTagging.Mode'])".Trim() -ne 'Apply'); $d = & $on 'DeviceTagging.Enabled' ("$($Settings['DeviceTagging.Mode'])".Trim() -ne 'Apply')
    @{ ca = (& $on 'CA.Monitoring.Enabled' $true); tagging = ($u -or $d); intune = $true; users = $u; devices = $d }
}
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
      2.1.146: every step of the list, the modules' too ('module'); a step of a module that is off is 'na'. n = its place in
      Get Started, or in its module's Set up. Facts.InUse (this install chose its groups before 2.1.146) = not asked for
      modules, nor whether v1 tags; who fills the groups is recommended there, not required (2.1.147).
    #>
    param([Parameter(Mandatory)][hashtable]$Facts)
    $s = if ($Facts.Settings) { $Facts.Settings } else { @{} }
    $val = { param($k, $d) if ($s.ContainsKey($k) -and "$($s[$k])".Trim() -ne '') { "$($s[$k])".Trim() } else { $d } }
    $isSet = { param($k) $s.ContainsKey($k) }
    $chk = { param($k) if (-not $Facts.Checked) { 'unknown' } else { $v = "$($Facts.Checks[$k])"; if ($v) { $v } else { 'unknown' } } }
    $fine = { param($k) (& $chk $k) -in 'ok', 'info', 'check' }
    $notChecked = 'not read from the tenant yet'
    $count = @{}; $mod = Get-EpsWizardModuleState -Settings $s
    foreach ($st in $script:EpsWizardSteps) {
        $mk = "$($st.module)"; $count[$mk] = 1 + [int]$count[$mk]; $n = $count[$mk]
        $done = $false; $why = ''; $na = $false; $req = [bool]$st.required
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
                $gone = @($Facts.BreakGlassGone | Where-Object { $_ })   # 2.1.147 BG-GONE-1: the open findings - whatever the last tenant check said
                # done = two that work, so one can stand in for the other. What a policy does with them is a finding of the check, never this step's "open"
                $done = ($bg - $gone.Count) -ge 2
                if (-not $done) {
                    $why = if ($gone.Count) { "$($gone.Count) break-glass account$(if ($gone.Count -eq 1) { ' does' } else { 's do' }) not work in Entra: $($gone -join ', ')" }
                           elseif ($bg -lt 1) { 'no break-glass account on the list - add at least two' } else { '1 break-glass account on the list - add one more, so one can stand in for the other' }
                    $later = (& $val "$($st.later)" 'false') -eq 'true'
                    if ($Facts.InUse -or $later) { $req = $false }
                    if ($later) { $why += $(if ($bg -lt 1) { '. You chose "Not now": no Conditional Access policy is deployed, and tagging cannot tell your emergency accounts from other users' } else { '. You chose "Not now": if this one account fails, nobody can stand in' }) }
                }
            }
            'auth' {
                $done = (& $fine 'auth') -and (& $chk 'rights-ca') -ne 'missing'
                if (-not $done) { $why = $(if (-not $Facts.Checked) { $notChecked } elseif ((& $chk 'rights-ca') -eq 'missing') { 'the engine misses a right Conditional Access needs' } else { 'an authentication strength the templates name is missing' }) }
            }
            # 2.1.147: done only when the choice itself is saved - what the Groups page and every deployment ask for. An install in use confirms it
            # once: recommended, never required (no red, no count in the menu, no mail)
            'mode' {
                $caT = & $val 'CA.GroupType' ''; $done = [bool]$caT -and [bool](& $val 'Intune.GroupType' $caT)   # no row of its own yet: the one choice of before counts for both
                if (-not $done) { if ($Facts.InUse) { $req = $false; $why = 'confirm once who fills the groups. What fits your groups is filled in; Save & next is enough' } else { $why = 'choose EPS-assigned or Entra dynamic' } }
            }
            'names' {
                $done = $true   # 2.1.148 (owner 2026-12-17): EPS_ counts as chosen; the step only offers the change
            }
            'modules' { $done = [bool]$Facts.InUse -or -not @($st.decide | Where-Object { -not (& $isSet $_) }).Count; if (-not $done) { $why = 'choose what you want to use' } }
            'locations' { $done = & $fine 'locations'; if (-not $done) { $why = $(if (-not $Facts.Checked) { $notChecked } else { 'the denied-countries location is missing' }) } }
            'tags' {
                # 2.1.146 (owner 2026-12-17): "Does something else already write these tags" starts on No - a new customer leaves it, so it is never open
                if ([int]$Facts.TagTypesOn -lt 1) { $why = 'no tag type is switched on' }
                elseif ([int]$Facts.Rules -lt 1) { $why = 'no tagging rule yet' }
                elseif ((& $chk 'rights-tagging') -eq 'missing') { $why = 'the engine misses a right tagging needs' }
                $done = -not $why
            }
            'tagmode' {
                # 2.1.146: Modules switches tagging on or off - the mode of each kind that is on is chosen here (an install in use: as before)
                $done = if ($Facts.InUse) { (& $isSet 'UserTagging.Enabled') -or (& $isSet 'DeviceTagging.Enabled') }
                        else { -not @(foreach ($x in @('users', 'UserTagging'), @('devices', 'DeviceTagging')) { if ($mod[$x[0]] -and -not (& $isSet "$($x[1]).Mode")) { 1 } }).Count }
                if (-not $done) { $why = 'choose Off, Preview or Live for users and devices' }
            }
            'hybrid' {
                # 2.1.135 (owner 2026-12-14: "hybid is optional, as many dont have ad"): of use only when the tenant has AD-synced users
                # (onPremisesSyncEnabled, the targeting read's users) and no worker reports; no AD-synced users = not needed, said so
                if ([int]$Facts.Workers -gt 0) { $done = $true }
                elseif ($Facts.AdSynced -eq $false) { $na = $true; $done = $true; $why = 'Not needed - no AD-synced users in this tenant' }
                elseif ($Facts.AdSynced -eq $true) { $why = 'your tenant has AD-synced users, but no hybrid worker has reported (their tags are not written in AD until one runs)' }
                else { $na = $true; $done = $true; $why = 'Only needed when your users are synced from AD' }   # 2.1.147: not read yet = never asked for
            }
            'webca' { $done = (& $val 'GetStarted.WebAppCaConfirmed' 'false') -eq 'true'; if (-not $done) { $why = 'confirm that a Conditional Access policy protects the sign-in to this app' } }
        }
        if ($mk -and -not $mod[$mk]) { $na = $true; $done = $true; $req = $false; $why = 'Not needed - this module is off' }
        [ordered]@{ key = $st.key; n = $n; module = $mk; needed = [bool]($st.needed -or $req); title = $st.title; what = $st.what; required = $req
            state = $(if ($na) { 'na' } elseif ($done) { 'done' } else { 'open' }); done = [bool]$done; why = $why
            settings = @($st.settings); checks = @($st.checks); decide = @($st.decide | Where-Object { $_ }); introduced = "$($st.introduced)"; pairs = @($st.pairs | Where-Object { $_ })
            # 2.1.148: the setting behind the step's "Not now", and what it holds (the page never names a setting key itself)
            later = $(if ($st.later) { [ordered]@{ setting = "$($st.later)"; on = ((& $val "$($st.later)" 'false') -eq 'true'); stored = $(if (& $isSet "$($st.later)") { "$($s["$($st.later)"])" } else { $null }) } } else { $null })
            # GETSTARTED-WIZARD-1: a tenant-check finding (by its item id, or its prefix) -> the setting of THIS step's card
            # its fix fills (the page never names a setting key itself)
            fills = $(if ($st.fills) { $st.fills } else { [ordered]@{} })
            # 2.1.103: a setting -> the value Entra Policy Suite recommends; the card marks it while the value differs
            recommend = $(if ($st.recommend) { $st.recommend } else { [ordered]@{} })
            # 2.1.146: the value a not-chosen field starts on; a module's own words for its switch; a field shown only while another has a value
            # 2.1.147: an install in use whose policies use Entra dynamic groups starts on Entra dynamic
            defaults = $(if ($st.key -eq 'mode' -and $Facts.InUse -and (& $val 'CA.GroupTargetingMethod' '') -eq 'Dynamic_Using_Tags') { [ordered]@{ 'CA.GroupType' = 'EntraDynamic' } } elseif ($st.defaults) { $st.defaults } else { [ordered]@{} }); labels = $(if ($st.labels) { $st.labels } else { [ordered]@{} }); showWhen = $(if ($st.showWhen) { $st.showWhen } else { [ordered]@{} }); setup = $(if ($st.setup) { $st.setup } else { [ordered]@{} }); notes = $(if ($st.notes) { $st.notes } else { [ordered]@{} }) }
    }
}

# 2.1.146: an install that chose its groups before this release is "in use": it is not asked for modules, nor whether something else
# tags. It ran before = an eps.Run started before 2.1.146's schema row was written in THIS database (no such row yet = it was never here: any
# run counts). A new installation gets that row before its first run, whatever the date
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
    $old = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT CASE WHEN EXISTS (SELECT 1 FROM eps.Run WHERE StartedAtUtc < ISNULL((SELECT MIN(AppliedAtUtc) FROM eps.SchemaVersion WHERE ProductVersion = N'2.1.146'), '9999-12-31')) THEN 1 ELSE 0 END")
    $use = [bool]($old -eq 1 -and ("$($set['CA.GroupType'])".Trim() -or "$($set['CA.GroupTargetingMethod'])".Trim()))
    # 2.1.148: the break-glass accounts in use without their tag, and those too new to know (an account that does not work is its own finding)
    $bgSt = if (Get-Command Get-EpsBreakGlassTagState -ErrorAction SilentlyContinue) { @((Get-EpsBreakGlassTagState -ConnectionString $ConnectionString).Values | Where-Object { $_.InUse -and -not $_.Gone }) } else { @() }
    @{ InUse = $use
       BreakGlassUntagged = @($bgSt | Where-Object { $_.TagLevel -eq 'bad' }).Count; BreakGlassUnread = @($bgSt | Where-Object { $_.TagLevel -eq 'unknown' }).Count
       Settings = $set; Checked = [bool]$ob.CheckedAtUtc; CheckedAtUtc = $ob.CheckedAtUtc; Checks = $checks
       SuperAdmins = [int](& $q "SELECT COUNT(*) FROM eps.WebAccess WHERE Role = 'SuperAdmin'")
       Admins = [int](& $q "SELECT COUNT(*) FROM eps.WebAccess WHERE Role = 'Admin'")
       BreakGlass = [int](& $q "SELECT COUNT(*) FROM eps.BreakGlassAccount WHERE Directory = 'Entra' AND Enabled = 1")
       BreakGlassGone = @(if (Get-Command Get-EpsBreakGlassGone -ErrorAction SilentlyContinue) { $bgG = Get-EpsBreakGlassGone -ConnectionString $ConnectionString; $bgG.Keys | Sort-Object | ForEach-Object { "$_ ($(if ($bgG[$_] -eq 'missing') { 'not in Entra' } elseif ($bgG[$_] -eq 'replaced') { 'its name belongs to another account' } else { $bgG[$_] }))" } })
       V1Imported = $v1
       TagTypesOn = [int](& $q 'SELECT COUNT(*) FROM eps.TagType WHERE Enabled = 1')
       Rules = [int](& $q 'SELECT (SELECT COUNT(*) FROM eps.UserTagRule) + (SELECT COUNT(*) FROM eps.DeviceTagRule)')
       Workers = [int](& $q 'SELECT COUNT(*) FROM eps.WorkerHeartbeat')
       AdSynced = $(if (Get-Command Get-EpsAdSyncedUsersState -ErrorAction SilentlyContinue) { Get-EpsAdSyncedUsersState -ConnectionString $ConnectionString } else { $null })   # 2.1.135: $true / $false / $null (not read yet)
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
    # GET /api/getstarted: the steps, the counts, the support state (read only)
    # -StepsOnly (2.1.159): the steps and what is open, for the daily mail and the list of mails. EVERY step's state comes from the facts
    # (Get-EpsWizardSteps is pure and reads nothing else), so this is the state of now, for every step the mail can name; the numbers of the groups,
    # the units and the notice, which belong to no step, are not worked out
    # -Version (2.1.160): this version - the groups' numbers are then the Groups page's STORED ones when they are there (Get-EpsStoredReadyCount)
    # -StoredOnly (2.1.160, the 5-minute check with 512 MiB): the groups' numbers ONLY from the stored Groups page - never worked out here (that is for the
    # larger jobs and the Groups page); without a stored page the count of the groups alone is said, never a ready number
    param([Parameter(Mandatory)][string]$ConnectionString, [switch]$StepsOnly, [string]$Version = '', [switch]$StoredOnly)
    $f = Get-EpsWizardFacts -ConnectionString $ConnectionString
    $all = @(Get-EpsWizardSteps -Facts $f)
    $steps = @($all | Where-Object { -not $_.module })
    $sum = Get-EpsWizardSummary -Steps $steps
    $sum.steps = $steps
    if ($StepsOnly) { return $sum }
    $mods = Get-EpsWizardModuleState -Settings $f.Settings
    $sum.modules = @(foreach ($k in $script:EpsWizardModuleNames.Keys) {
        $ms = @($all | Where-Object { $_.module -eq $k }); $op = @($ms | Where-Object { $_.needed -and -not $_.done })
        [ordered]@{ key = $k; title = $script:EpsWizardModuleNames[$k]; on = [bool]$mods[$k]; total = $ms.Count; done = @($ms | Where-Object { $_.done }).Count
                    open = $op.Count; next = $(if ($op.Count) { [ordered]@{ key = $op[0].key; title = $op[0].title; why = $op[0].why } }); steps = $ms } })
    $sum.imported = [bool]$f.V1Imported   # the import's links on the set-up pages show only when an import was done here
    # the groups and units under the NEW names only (an older group or unit is never counted), for the modules that are on; the policies and
    # the Intune assignments that use those groups
    $root = if (Get-Command Get-EpsNameRoot -ErrorAction SilentlyContinue) { "$((Get-EpsNameRoot -ConnectionString $ConnectionString).Root)" } else { 'EPS_' }
    $c = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ c = "$($root)Entra_"; i = "$($root)Intune_" } -Query @"
SELECT (SELECT COUNT(*) FROM eps.TgtGroupSnap WHERE LEFT(DisplayName, LEN(@c)) = @c) AS CaGroups,
       (SELECT COUNT(*) FROM eps.TgtGroupSnap WHERE LEFT(DisplayName, LEN(@i)) = @i) AS IntuneGroups,
       (SELECT COUNT(DISTINCT l.TargetId) FROM eps.TgtLinkSnap l JOIN eps.TgtGroupSnap g ON g.ObjectId = l.ObjectId WHERE l.TargetKind = N'CA' AND LEFT(g.DisplayName, LEN(@c)) = @c) AS Policies,
       (SELECT COUNT(*) FROM eps.TgtLinkSnap l JOIN eps.TgtGroupSnap g ON g.ObjectId = l.ObjectId WHERE l.TargetKind = N'Intune' AND LEFT(g.DisplayName, LEN(@i)) = @i) AS Assignments
"@)[0]
    $have = 0; $known = 0; $uReady = $null   # the Groups page's units: one that was deleted in Entra is not counted
    foreach ($pk in @(@('ca', 'CA', [int]$c.CaGroups), @('intune', 'Intune', [int]$c.IntuneGroups))) {
        if (-not $mods[$pk[0]]) { continue }
        # the Groups page's own numbers (in the tenant = all but the missing ones); not there or not readable = the count alone
        # 2.1.160: first the numbers of the Groups page the engine STORED (the same the page shows; read in SQL, nothing loaded) - working them out
        # again took 14-27 s and up to 110 MiB in the engine's check (stopped at 512 MiB); worked out only while no page is stored yet
        $rc = $null
        if ($Version -and (Get-Command Get-EpsStoredReadyCount -ErrorAction SilentlyContinue)) { $rc = try { Get-EpsStoredReadyCount -ConnectionString $ConnectionString -Package $pk[1] -Version $Version } catch { $null } }
        if (-not $rc -and -not $StoredOnly) {
            if (Get-Command Clear-EpsUnusedMemory -ErrorAction SilentlyContinue) { Clear-EpsUnusedMemory }   # the engine's small job: each package starts clean
            $rc = if (Get-Command Get-EpsTgtReadyCount -ErrorAction SilentlyContinue) { try { Get-EpsTgtReadyCount -ConnectionString $ConnectionString -Package $pk[1] } catch { $null } }
        }
        if ($rc -and $pk[1] -eq 'CA') { $uReady = [int]$rc.unitsReady }
        if ($rc) { $have += [int]$rc.total - [int]$rc.missing; if ($known -ge 0) { $known += [int]$rc.total } } else { $have += $pk[2]; $known = -1 }
    }
    $units = @(if ($mods.ca -and (Get-Command Get-EpsWantedUnits -ErrorAction SilentlyContinue)) { Get-EpsWantedUnits -ConnectionString $ConnectionString })
    $sum.oldTagHold = Test-EpsOldTagHold -Tags "$($f.Settings['GetStarted.OldVersionTags'])" -Stopped "$($f.Settings['GetStarted.OldVersionTaggingStopped'])"
    $sum.intuneOn = [bool]$mods.intune
    $sum.next = @(Get-EpsWizardNext -Modules $sum.modules -Settings $f.Settings -TagHold $sum.oldTagHold -UnitsHave $(if ($null -ne $uReady) { $uReady } else { @($units | Where-Object { $_.State -eq 'ready' }).Count }) -UnitsKnown 3 -GroupsHave $have -GroupsKnown $known -Policies ([int]$c.Policies) -Assignments ([int]$c.Assignments) -BreakGlassUntagged ([int]$f.BreakGlassUntagged) -BreakGlassUnread ([int]$f.BreakGlassUnread))
    $sum.checkedAtUtc = $(if ($f.CheckedAtUtc -is [datetime]) { [datetime]::SpecifyKind($f.CheckedAtUtc, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") })
    $sum.access = [ordered]@{ superAdmins = $f.SuperAdmins; admins = $f.Admins; needed = 2 }
    $sum.support = [ordered]@{ level = $f.SupportLevel; levelAtUtc = $(if ($f.SupportLevelAtUtc -is [datetime]) { [datetime]::SpecifyKind($f.SupportLevelAtUtc, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") })
        session = $f.SupportSession; heartbeatUtc = $f.HeartbeatUtc; uplinkOn = ("$($f.Settings['Uplink.Enabled'])" -ne 'false')
        # 2.1.159: the three answers the image-update job's switch script gives: on (also never set) | off (switched off here) | unknown (a value nobody knows)
        uplinkState = $(if (-not $f.Settings.ContainsKey('Uplink.Enabled') -or "$($f.Settings['Uplink.Enabled'])" -eq 'true') { 'on' } elseif ("$($f.Settings['Uplink.Enabled'])" -eq 'false') { 'off' } else { 'unknown' }) }
    # 2.1.135 owner decision e8f81315 A: the PRIVATE notice (Home reads this cached state) - $null when approved or nothing to correct
    $sum.nonManaged = $(if (Get-Command Get-EpsNonManagedNotice -ErrorAction SilentlyContinue) { Get-EpsNonManagedNotice -ConnectionString $ConnectionString })
    $sum
}

# ---- 2.1.146 Names (DESIGN 15.2b): ONE start of every new name. The root ('EPS_') is what stands before the product word in the existing settings
# Targeting.TargetPrefix.CA / .Intune (the registration groups follow the first one); Names.Chosen = a person saved it ---------------------------
function Test-EpsNameRoot {
    # PURE. -> @{ Ok; Root; Reason }: "_" only (owner 2026-12-06), never how the older groups and policies start
    param([AllowEmptyString()][string]$Root)
    $r = "$Root".Trim()
    if ($r.Length -gt 20 -or $r -cnotmatch $(if ($script:EpsNameRootRx) { $script:EpsNameRootRx } else { '^[A-Za-z0-9](?:[A-Za-z0-9_]*[A-Za-z0-9])?_$' })) { return @{ Ok = $false; Root = $r; Reason = 'letters, digits and _, ending with one _, at most 20 characters (for example EPS_). Use _ instead of -: Intune refuses - in some names' } }
    if ($r -match '^(?i)(Entra|Intune)_' -or $r -match '^(?i)CA\d') { return @{ Ok = $false; Root = $r; Reason = "$r is how older groups or policies start - choose another, for example EPS_" } }
    @{ Ok = $true; Root = $r; Reason = '' }
}

function Get-EpsNamesView {
    <# SQL READ. Get Started > Names: the start saved now, and real names for -Root in the chosen mode, from the name builder a create uses
       -> [ordered]@{ ok; reason; root; saved; chosen; mode; rows = @({ what; name }) }. Changes nothing. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Root)
    $now = if (Get-Command Get-EpsNameRoot -ErrorAction SilentlyContinue) { Get-EpsNameRoot -ConnectionString $ConnectionString } else { @{ Root = 'EPS_'; Chosen = $true; Saved = ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Names.Chosen' -Default 'false')" -eq 'true') } }
    $t = Test-EpsNameRoot -Root $(if ("$Root".Trim()) { $Root } else { "$($now.Root)" })
    $mode = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CA.GroupType' -Default '')".Trim()
    $out = [ordered]@{ ok = $t.Ok; reason = $t.Reason; root = $t.Root; saved = "$($now.Root)"; chosen = [bool]$now.Saved; mode = $mode; rows = @() }
    if (-not $t.Ok) { return $out }
    if (Get-Command Get-EpsNameRoot -ErrorAction SilentlyContinue) { $kp = Get-EpsNameRootKept -ConnectionString $ConnectionString -Root $t.Root; $out.kept = [ordered]@{ root = $kp.Root; policies = $kp.Policies; groups = $kp.Groups; text = $kp.Text } }
    $type = if ($mode -eq 'EntraDynamic') { 'Dynamic' } else { 'Assigned' }
    $rows = [System.Collections.Generic.List[object]]::new()
    $t1 = (Get-EpsCaTemplateCatalog).ById['CA001']; if ($t1) { $rows.Add([ordered]@{ what = 'Policy'; name = "$($t.Root)CA001-Initial-$(Get-EpsCaTemplateRest $t1)" }) }
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString
    $intune = @($c.Definitions.Values | Where-Object { "$($_.package)" -eq 'Intune' -and "$($_.role)" -ne 'Exclude' -and "$($_.lifecycle)" -notlike 'Pilot*' })[0]
    foreach ($x in @(@('Conditional Access group', 'Users_Internal_All', $type, 'Entra_CA_'), @('Pilot group', 'CA200_Pilot', $type, 'Entra_CA_'), @('Exclusion group', 'CA200_Excluded', 'Assigned', 'Entra_CA_'),
                     @('Registration group', 'SSPR_All', $type, 'Entra_CA_'), @('Intune group', "$($intune.id)", $type, 'Intune_'))) {
        $d = $c.Definitions["$($x[1])"]; if (-not $d) { continue }
        $name = try { "$(ConvertTo-EpsTgtName -Definition $d -GroupType $x[2] -Content $c -Prefix "$($t.Root)$($x[3])")" } catch { '' }
        if ($name) { $rows.Add([ordered]@{ what = $x[0]; name = $name }) }
    }
    $out.rows = @($rows)
    $out
}

function Save-EpsNameRoot {
    <# ENGINE (POST /api/getstarted/names). The start into the existing prefix settings (Set-EpsTgtSettingValue, journaled): the accepted prefixes
       keep every earlier one, so a group with an old name is still read; then Names.Chosen = true, last - a save that stops halfway is not
       "chosen". Nothing is renamed. -> @{ Ok; Reason; Root; Text } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [AllowEmptyString()][string]$Root, [Parameter(Mandatory)][string]$Actor, [string]$Reason)
    $t = Test-EpsNameRoot -Root $Root; if (-not $t.Ok) { return @{ Ok = $false; Reason = $t.Reason } }
    $kept = Get-EpsNameRootKept -ConnectionString $ConnectionString -Root $t.Root
    $plan = [System.Collections.Generic.List[object]]::new()
    foreach ($p in @('CA', 'Entra_CA_'), @('Intune', 'Intune_')) {
        $now = Get-EpsTgtPrefixes -ConnectionString $ConnectionString -Package $p[0]; $new = "$($t.Root)$($p[1])"
        $acc = @(@($now.Accepted) + @($new) | Where-Object { $_ } | Select-Object -Unique)
        $chk = Test-EpsTgtPrefixes -Accepted $acc -Target $new; if (-not $chk.Ok) { return @{ Ok = $false; Reason = $chk.Reason } }
        $plan.Add(@{ Package = $p[0]; New = $new; Accepted = $acc; Stored = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name "Targeting.Prefixes.$($p[0])" -Default '')".Trim(); Target = "$($now.Target)" })
    }
    foreach ($x in $plan) {
        if (($x.Accepted -join ',') -cne $x.Stored) { Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name "Targeting.Prefixes.$($x.Package)" -Value ($x.Accepted -join ',') -Actor $Actor -Reason "Get Started > Names: $Reason" }
        # stored also when it is the default: the choice is then in the settings, and a later default never changes it
        Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name "Targeting.TargetPrefix.$($x.Package)" -Value $x.New -Actor $Actor -Reason "Get Started > Names: $Reason"
    }
    [void](Save-EpsSetting -ConnectionString $ConnectionString -Entry (Get-EpsSettingEntry 'Names.Chosen') -Value 'true' -Actor $Actor)
    $k = if ($kept.Policies -or $kept.Groups) { " $($kept.Text)" } else { '' }
    @{ Ok = $true; Root = $t.Root; Kept = $kept; Text = "Saved: new names start with $($t.Root).$(if ($k) { $k } else { ' Nothing you have is renamed.' })" }
}

function Get-EpsNameRootKept {
    # SQL READ. What keeps its name when the start becomes -Root: the policies and groups that start with the one saved now ->
    # @{ Root (the one saved now); Policies; Groups; Text ('' when there are none, or the start does not change) }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Root)
    $was = "$((Get-EpsNameRoot -ConnectionString $ConnectionString).Root)"; $o = @{ Root = $was; Policies = 0; Groups = 0; Text = '' }
    if (-not $was -or $was -ieq $Root -or -not (Get-Command Split-EpsCaPolicyName -ErrorAction SilentlyContinue)) { return $o }
    $o.Policies = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT DisplayName FROM eps.CaPolicy' | Where-Object { $_ -and (Split-EpsCaPolicyName "$($_.DisplayName)").Prefix -ieq $was }).Count
    $o.Groups = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ a = "$($was.Replace('_', '[_]'))Entra[_]%"; b = "$($was.Replace('_', '[_]'))Intune[_]%" } -Query 'SELECT COUNT(*) FROM (SELECT DisplayName AS N FROM eps.TgtGroupSnap UNION SELECT Name FROM eps.ManagedGroup WHERE Found = 1) g WHERE g.N LIKE @a OR g.N LIKE @b')
    if ($o.Policies -or $o.Groups) { $o.Text = "$($o.Policies) $(if ($o.Policies -eq 1) { 'policy' } else { 'policies' }) and $($o.Groups) $(if ($o.Groups -eq 1) { 'group' } else { 'groups' }) keep $was; new ones get $Root." }
    $o
}

# ---- 2.1.146 "Does v1 tag users in this tenant?" (DESIGN 15.2b): v1 and Entra Policy Suite write the same tag attributes. While v1 tags, Entra
# Policy Suite reads the tags and writes none; a person confirms that v1's tagging is stopped before a mode can be set to Live -------------------
function Test-EpsOldTagHold {
    # PURE. The two answers -> does v1 write the tags now? Not answered = no (an install that is never asked works as before)
    param([AllowEmptyString()][string]$Tags, [AllowEmptyString()][string]$Stopped)
    "$Tags".Trim() -eq 'Yes' -and "$Stopped".Trim() -ne 'true'
}

function Get-EpsOldTagHold {
    param([Parameter(Mandatory)][string]$ConnectionString)
    Test-EpsOldTagHold -Tags "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'GetStarted.OldVersionTags' -Default 'No')" -Stopped "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'GetStarted.OldVersionTaggingStopped' -Default 'false')"
}

$script:EpsOldTagHoldText = 'The older Entra Policy Suite scripts write the tags in this tenant. Stop their tagging first, then confirm it on Tagging > Set up. Until then Entra Policy Suite reads the tags and writes none.'

function Get-EpsOldTagSaveStop {
    <# SQL READ (the engine, right before a setting is saved). Why -Key = -Value is not saved ('' = it is): a value that writes tags while v1
       writes them, or an answer that says v1 writes them while a tagging mode is Live here #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Key, [AllowNull()][AllowEmptyString()][string]$Value)
    if ($Key -notmatch '^((User|Device)Tagging\.(Mode|Enabled)|TamperMonitor\.AutoRestore|GetStarted\.OldVersion(Tags|TaggingStopped))$') { return '' }
    $get = { param($n, $d) "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $n -Default $d)".Trim() }
    if ($Key -notlike 'GetStarted.*') {
        $writes = ($Key -like '*.Mode' -and $Value -eq 'Apply') -or ($Key -eq 'TamperMonitor.AutoRestore' -and $Value -eq 'true') -or ($Key -like '*Tagging.Enabled' -and $Value -eq 'true' -and (& $get ($Key -replace '\.Enabled$', '.Mode') 'Preview') -eq 'Apply')
        if ($writes -and (Get-EpsOldTagHold -ConnectionString $ConnectionString)) { return $script:EpsOldTagHoldText }
        return ''
    }
    $tags = if ($Key -eq 'GetStarted.OldVersionTags') { "$Value" } else { & $get 'GetStarted.OldVersionTags' 'No' }
    $stop = if ($Key -eq 'GetStarted.OldVersionTaggingStopped') { "$Value" } else { & $get 'GetStarted.OldVersionTaggingStopped' 'false' }
    if (-not (Test-EpsOldTagHold -Tags $tags -Stopped $stop)) { return '' }
    $live = @(foreach ($k in 'User', 'Device') { if ((& $get "${k}Tagging.Enabled" 'true') -eq 'true' -and (& $get "${k}Tagging.Mode" 'Preview') -eq 'Apply') { "$($k.ToLowerInvariant()) tagging" } })
    if ($live.Count) { return "$($live -join ' and ') is Live here, so the older scripts and Entra Policy Suite would write the same tags. Set it to Preview first." }
    ''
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
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Kind, [string]$Text, [Parameter(Mandatory)][string]$RequestedBy, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$Fresh)   # -Fresh (2.1.148, "Read now"): an answer of the last 2 minutes is not reused
    $key = Test-EpsDirectoryKey -Kind $Kind -Text $Text
    if (-not $key.Ok) { return @{ Result = 'refused'; Text = $key.Error } }
    $L = $script:EpsDirectoryLookupLimits
    $last = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ k = $key.Kind; kt = $key.KeyType; key = $key.Key } -Query 'SELECT TOP (1) LookupId, Status, AnsweredAtUtc FROM eps.DirectoryLookup WHERE Kind = @k AND KeyType = @kt AND KeyText = @key ORDER BY LookupId DESC')[0]
    if ($last -and "$($last.Status)" -eq 'Pending') { return @{ Result = 'pending'; LookupId = [long]$last.LookupId; Text = 'already being looked up' } }
    if (-not $Fresh -and $last -and $last.AnsweredAtUtc -is [datetime] -and ($NowUtc - [datetime]::SpecifyKind($last.AnsweredAtUtc, 'Utc')).TotalSeconds -lt $L.AnsweredSeconds) { return @{ Result = 'answered'; LookupId = [long]$last.LookupId; Text = 'looked up less than 2 minutes ago - the list shows what was found' } }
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
        return @{ Result = 'pending'; LookupId = $(if ($null -ne $pend) { [long]$pend }); Text = 'already being looked up' }
    }
    @{ Result = 'queued'; LookupId = [long]$id; Kind = $key.Kind; KeyType = $key.KeyType; Key = $key.Key; Text = 'looking this up' }
}

# ---- known lists a field is picked from (WIZARD-1: "every field with a known set of values is a searchable list") --------
function Get-EpsPickList {
    # the web app (SQL only): tagValue = the values of the tag types (eps.TagValue, the patterns left out); reportColumn =
    # the identity report's tag columns
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('tagValue', 'reportColumn', 'caTemplate')][string]$List)
    switch ($List) {
        'tagValue' { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT DISTINCT TOP (1000) Value FROM eps.TagValue WHERE IsPattern = 0 ORDER BY Value' | ForEach-Object { [ordered]@{ value = "$($_.Value)"; name = "$($_.Value)"; detail = '' } }) }
        # 2.1.147: the Conditional Access templates by name (the shipped library, no SQL)
        'caTemplate' { @(@((Get-EpsCaTemplateCatalog).templates) | Sort-Object { "$($_.id)" } | ForEach-Object { [ordered]@{ value = "$($_.id)"; name = "$($_.name)"; detail = "$($_.name)" } }) }
        'reportColumn' { @(@($script:EpsIdTagColumns.Values) | ForEach-Object { [ordered]@{ value = "$_"; name = "$_"; detail = 'identity report column' } }) }
    }
}
