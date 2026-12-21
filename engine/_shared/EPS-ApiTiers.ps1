# EntraPolicySuite -- what an API APPLICATION may do (framework §12.31 SETTINGS-API-1 + §12.30 SUPPORT-FIX-API-1, owner
# 2026-11-16 "it should be possible to manage settings using code, not only gui" / "All but security controls" / "Code +
# approver"). Pure data + functions, no I/O: the web app asks it before an app-only caller reaches a handler.
#
# The tier of each change is FIXED here and tested (tests/Test-EpsApiTiers.ps1):
#   read    - a GET or a check that writes nothing: role Reader (a check route needs Admin, as for a person)
#   setting - TIER 1: the product's own settings, no grant of access, no security control. An Admin app COMMITS through
#             the normal path; a setting a person changes only as SuperAdmin is HELD for a SuperAdmin (the app never approves).
#   grant   - TIER 2: anything that gives or changes access or writes the tenant (rules and tags drive groups and Conditional
#             Access, CA policies, groups, who may use EPS). The app PROPOSES (maker); a person approves (checker), always a
#             different principal. A route the commit queue cannot stage yet is refused to apps (a person does it in the app).
#   person  - TIER 3: person-only, never an application (the list below, a reason per entry).
# A change that is not mapped FAILS CLOSED as person-only, until a person classifies it here.

# CLOSED (owner 2026-11-16, framework §12.34 / §12.35 API-MCP-SECURE-DESIGN-1): the API for applications is OFF at every
# ring and on every new install - /api/app/* answers 404 before any sign-in check, the install and the update do not add
# its Entra layer (app role, idtyp, v2 tokens), the update enrols no Support app, Set-EpsApiAuth refuses. The code behind
# it stays (tested with this set to $true). Opening it again is a later, deliberate owner decision and a release.
$script:EpsAppApiOpen = $false
# The same for the MCP server and the API for scripts (/mcp, /mcp/api/*, /.well-known/oauth-protected-resource*), owner
# 2026-11-16 via Invardia: "close it now" - 404 before any sign-in check, at every install, until the §12.35 design and the
# owner's deliberate open of one install.
$script:EpsMcpOpen = $false
# §12.35 L7: a person's calls on /mcp* per sliding minute (in memory: one web replica per install)
$script:EpsMcpPerMinute = 60

$script:EpsApiTierRead = 'read'; $script:EpsApiTierSetting = 'setting'; $script:EpsApiTierGrant = 'grant'; $script:EpsApiTierPerson = 'person'

# PERSON-ONLY (framework §12.31): an application must never widen its own rights or reduce its accountability.
# Keys: 'action:<route action>' or 'setting:<setting key>'. ONE literal list; the overlap test reads it.
$script:EpsApiPersonOnly = [ordered]@{
    'setting:Security.SignedRequests'     = 'sign-in / approver: whether a change must carry the person''s signature'
    'setting:Security.ApiApps'            = 'the role allow-list of API applications itself (API-application enrolment)'
    'setting:Security.SupportApp'         = 'API-application enrolment: the Support application, set by the update only'
    'setting:CommitQueue.Enabled'         = 'second-person rules: the queue every change waits in'
    'setting:CommitQueue.SecondApprover'  = 'second-person rules: whether another admin must commit'
    'setting:Uplink.Enabled'              = 'the vendor connection (Invardia connect)'
    'setting:Uplink.Alerts.Enabled'       = 'the vendor connection (Invardia connect): alerts to support'
    'setting:Update.Enabled'              = 'the vendor connection: switching updates off stops security fixes'
    'setting:GetStarted.BreakGlassLater'  = 'a person''s choice to go on without break-glass accounts (2.1.148)'
    'setting:GetStarted.WebAppCaConfirmed' = 'a person''s confirmation that Conditional Access protects the sign-in to this app (2.1.89, WIZARD-1)'
    'setting:Log.KeepDays'                = 'an audit / retention setting that can shrink the trail'
    'setting:Log.Level.UserTagging'       = 'a log setting that can shrink the trail'
    'setting:Log.Level.DeviceTagging'     = 'a log setting that can shrink the trail'
    'setting:Log.Level.IdentityReport'    = 'a log setting that can shrink the trail'
    'setting:Log.Level.CAPolicyAnalyzer'  = 'a log setting that can shrink the trail'
    'setting:Log.Level.NamedLocations'    = 'a log setting that can shrink the trail'
    'setting:Log.Level.Uplink'            = 'a log setting that can shrink the trail'
    'setting:Log.Level.Update'            = 'a log setting that can shrink the trail'
    'setting:Log.Level.Backup'            = 'a log setting that can shrink the trail'
    'setting:TamperMonitor.Enabled'       = 'the change trail outside EPS: switching tamper detection off'
    'setting:TamperMonitor.AllowList'     = 'the change trail outside EPS: who may change without an alert'
    'setting:Mail.SmtpCredentialSecret'   = 'a secret reference (never handed to an application)'
    'setting:ProPolicyCode.TokenSecret'   = 'a secret reference (never handed to an application)'
    'action:breakglass.change'            = 'break-glass accounts'
    'action:onboarding.breakglass'        = 'break-glass accounts'
    'action:breakglass.reuse.keep'        = 'break-glass accounts: which account is the break-glass account'
    'action:breakglass.reuse.replace'     = 'break-glass accounts: which account is the break-glass account'
    'action:breakglass.tap.request'        = 'break-glass accounts: a sign-in pass for a break-glass account (2.1.152)'
    'setting:BreakGlass.AlarmMail'        = 'who is told when a break-glass account is used (2.1.152)'
    'setting:BreakGlass.AlarmSms'         = 'who is told when a break-glass account is used (2.1.152)'
    'action:groups.nonmanaged.approve'    = 'who the all-users groups cover: the one approval per install (2.1.135, owner decision e8f81315 A) - a SuperAdmin, never an application'
    'action:license.claim.again'          = 'licence / edition'
    'action:queue.commit'                 = 'approving: the checker is always a person'
    'action:pending.approve'              = 'approving: the checker is always a person (2.1.151 Pending changes)'
    'action:queue.discard-all'            = 'approving: dropping everyone''s proposals is a person''s call'
    'action:tamper.event.accept.request'  = 'approving a change made outside EPS (the checker is a person)'
    'action:run.ack'                      = 'marking a failed run as seen takes it out of the red count (2.1.90): a person''s call'
    # 2.1.104 part C (gate): the new Security.* and Uplink.* switches are person-only like their groups (the vendor connection,
    # a secret value) - and setting a secret value itself
    'setting:Uplink.Guard.Enabled'        = 'the vendor connection (Invardia connect): held runs sent as guard records'
    'setting:Uplink.Setup.Enabled'        = 'the vendor connection (Invardia connect): the setup state'
    'setting:Uplink.Health.Enabled'       = 'the vendor connection (Invardia connect): the data health verdict'
    'setting:Uplink.LastRunByVersion.Enabled' = 'the vendor connection (Invardia connect): the last run of each version (2.1.110)'
    'setting:Uplink.SupportQuery.Enabled' = 'the vendor connection (Invardia connect): the support query job state (2.1.123)'
    'setting:Uplink.Health.MarginEntraPercent'   = 'the vendor connection (Invardia connect): the health margin it reports with'
    'setting:Uplink.Health.MarginDevicesPercent' = 'the vendor connection (Invardia connect): the health margin it reports with'
    'action:guard.release.approve'        ='releasing a guard lets a held mass change through (2.1.104 GUARD-1.6): a SuperAdmin''s call'
    'action:guard.strict.end'             = 'ending the stricter guards after an engine release early (2.1.104 GUARD-STRICT): a SuperAdmin''s call'
    'action:worker.package.handled'       = 'marking a failed AD change as handled takes it out of the red count (2.1.99): a person''s call'
    'action:worker.remove'                = 'removing a hybrid worker from the list takes it out of the red count (2.1.99): a person''s call'
    'action:worker.drain'                 = 'draining a hybrid worker stops its AD writes until it is undrained (2.1.120, before a server patch): a person''s call'
    'action:backup.pin'                   = 'keeping a backup past the retention (2.1.104 CONFIG-1.3) is a person''s call'
    'action:ca.finding.accept'            = 'accepting a break-glass finding is a SuperAdmin''s call with a reason'
    'action:ca.policy.keep'               = 'keeping a policy changed outside Entra Policy Suite as the recorded version (2.1.135) is a SuperAdmin''s call - it ends a change finding'
    'action:ca.exception.add'             = 'leaving a user out of every Conditional Access policy until a date (2.1.135) is a SuperAdmin''s call with a reason'
    # 2.1.104 review (reviewer A S3): shortening the retention removes backups at the next nightly run (as Log.KeepDays
    # shrinks the trail), and raising job sizes by themselves costs Azure money - both a person's call
    'setting:Backup.RetentionDays'        = 'shortening it removes older backups at the next nightly run: a person''s call'
    'setting:Platform.AutoRaiseSizes'     = 'raising job sizes by themselves costs Azure money: a person''s call'
    'action:view.save'                    = 'a person''s own saved view'
    'action:view.delete'                  = 'a person''s own saved view'
    # 2.1.94 TARGETING PACKAGES (owner 2026-12-06: "api + mcp is later"; Principle 0 "all changes are controlled by operator
    # actions"): every targeting action is a person's, in the GUI - until the API for targeting is designed and reviewed
    'action:targeting.sync.request'       = 'targeting (2.1.94): a person in the GUI - the API for targeting comes later'
    'action:targeting.report.send'        = 'targeting (2.1.94): a person in the GUI - the API for targeting comes later'
    'action:targeting.ca.guidance'        = 'targeting (2.1.94): a person in the GUI - the API for targeting comes later'
    'action:targeting.ca.switch'          = 'Principle 0: a Conditional Access change is an operator action'
    'action:targeting.ca.rollback'        = 'Principle 0: a Conditional Access change is an operator action'
    'action:targeting.intune.assign'      = 'Principle 0: an Intune assignment change is an operator action'
    'action:targeting.intune.switch'      = 'Principle 0: an Intune assignment change is an operator action'
    'action:targeting.intune.rollback'    = 'Principle 0: an Intune assignment change is an operator action'
    'action:targeting.intune.grant'       = 'an Intune write grant (one change, limited time) is a person''s call'
    'action:intune.baseline.check'        = 'the Intune baseline (2.1.152): a person in the GUI - the API for it comes later'
    'action:intune.baseline.deploy'       = 'Principle 0: creating Intune policies in a tenant is an operator action'
    'action:authreg.check'                = 'Authentication registration (2.1.152): Read the tenant is a person in the GUI - the API for it comes later'
    'action:authreg.deploy'               = 'Principle 0: applying authentication settings in a tenant is an operator action'
    'action:authreg.wave.save'            = 'Registration waves (2.1.153): a wave is saved by a person in the GUI - the API for it comes later'
    'action:authreg.wave.start'           = 'Principle 0: starting a registration wave changes the registration campaign - an operator action'
    'action:authreg.wave.end'             = 'Principle 0: ending a registration wave changes the registration campaign - an operator action'
    'action:authreg.help'                 = 'Principle 0: taking a person back to MFA changes who a policy covers - an operator action'
    'action:authreg.reggroup.create'      = 'Principle 0: creating registration-based groups in a tenant is an operator action'
    'action:authreg.tap.prepare'          = 'Temporary Access Pass (2.1.156): a sign-in pass is a person''s call, never an application''s'
    'action:authreg.tap.issue'            = 'Temporary Access Pass (2.1.156): a sign-in pass is made only for a person''s browser key - never an application'
    'action:authreg.tap.read'             = 'Temporary Access Pass (2.1.156): only the person''s own browser opens the passes'
    'action:targeting.members'            = 'targeting (2.1.94): group filled by hand members are changed by a person'
    'action:targeting.proposal.new'       = 'Principle 0: a dimension or naming change is an operator action'
    'action:targeting.proposal.approve'   = 'approving: the checker is always a person'
    'action:targeting.proposal.reject'    = 'approving: the checker is always a person'
    'action:targeting.stop.release'       = 'a safety stop is released by a person after the impact preview'
    'action:targeting.members.undo'       = 'undoing a membership run writes group members: a person after the review (2.1.103)'
    'action:targeting.killswitch'         = 'a safety control (the kill switch) is a person''s call'
    'action:targeting.package.settings'   = 'a safety control (dry run / live, stops, second approver) is a person''s call'
    'action:targeting.package.access'     = 'who may manage a package (delegation) is a person''s call'
    # 2.1.99 (owner 2026-12-07; Principle 0): the definitions, the groups made from them and the custom packages are operator actions
    'action:targeting.definition.save'    = 'Principle 0: a group definition (its dimensions and conditions) is changed by an operator'
    'action:targeting.definition.remove'  = 'Principle 0: a group definition is removed by an operator'
    'action:targeting.group.create'       = 'Principle 0: a targeting group is created in the tenant by an operator, after the preview'
    'action:targeting.package.custom'     = 'Principle 0: a custom package is made or changed by a SuperAdmin'
    'action:targeting.package.remove'     = 'Principle 0: a custom package is removed by a SuperAdmin'
    # 2.1.103 GROUPS-MENU-1 / TARGETING-PREFIX-MIGRATE / MOVE-OFF-DYNAMIC-1 (owner's CA rule: a CA / Intune change is a person's click)
    'action:targeting.group.delete'       = 'Principle 0: a targeting group is deleted by a SuperAdmin, after the plan and a typed confirmation'
    'action:targeting.group.pause'        = 'Principle 0: pausing or resuming a group (its rule, or Entra Policy Suite filling it) is an operator action'
    'action:targeting.group.rename'       = 'Principle 0: renaming groups to the target prefix is a SuperAdmin''s action'
    'action:targeting.move.verify'        = 'the move off Entra dynamic groups: each step is a person''s click'
    'action:targeting.move.accept'        = 'the move off Entra dynamic groups: accepting member differences is a person''s call'
    'action:targeting.pairs.shadow'       = 'the watch after a move: ending it (the old group is no longer compared) is a person''s call'
    'action:targeting.move.twins'         = 'Principle 0: the move''s groups are created by an operator, after the plan'
    'action:targeting.move.migrate'       = 'Principle 0: a Conditional Access / Intune change is a SuperAdmin''s click'
    'action:targeting.move.back'          = 'Principle 0: a Conditional Access / Intune change is a SuperAdmin''s click (2.1.111, per policy)'
    # 2.1.110 part C (owner 2026-12-09): a group deleted / restored / renamed and a duplicate named location removed are a SuperAdmin's click
    'action:targeting.group.deleteunlinked' = 'Principle 0: a group nothing uses is deleted by a SuperAdmin, after the plan and a typed confirmation'
    'action:targeting.group.restore'      = 'Principle 0: a deleted group is made again by a SuperAdmin, after the plan'
    'action:targeting.group.standardname' = 'Principle 0: renaming a group to the standard name is a SuperAdmin''s action'
    'action:namedlocation.duplicate.remove' = 'the CA rule: a named location is deleted only by a SuperAdmin''s click, after the plan'
    # 2.1.99 REPORT-MAIL-1 / PASSKEY-SCOPE-1: who gets mail with people's data, and who is counted in a rollout, is a person's call
    'action:report.mail.change'           = 'who receives a report (personal data by mail) is a person''s call'
    'action:report.mail.delete'           = 'who receives a report (personal data by mail) is a person''s call'
    'action:signin.rule.change'           = 'who is told about sign-in issues and who gets the escalation is a person''s call'
    'action:mail.pref.change'             = 'which mails a person receives and where their button leads (2.1.119 MAIL-2) is a person''s call'
    'action:pro.passkey.scope'            = 'who the passkey rollout counts is a person''s call (with a reason)'
    'action:pro.passkey.person'           = 'who the passkey rollout counts is a person''s call (with a reason)'
    'action:pro.passkeymove.save'         = 'OPERATOR-CONTROLLED (2.1.160): the plan of Move to passkeys - who is asked and how fast - is a person''s call'
}

# every route action that writes or requests, with its tier (GET routes without an action are 'read')
$script:EpsApiActionTier = @{
    # TIER 1 - operations and the product's own configuration (no access, no security control)
    'job.run.request' = 'setting'; 'job.schedule.change' = 'setting'; 'job.test.request' = 'setting'; 'ca.analyze.request' = 'setting'
    'ca.monitor.change' = 'setting'; 'ca.monitor.delete' = 'setting'; 'identity.run.request' = 'setting'; 'mail.test.request' = 'setting'
    'worker.test.request' = 'setting'; 'worker.retry' = 'setting'; 'queue.discard' = 'setting'; 'pending.cancel' = 'setting'; 'pending.retry' = 'setting'; 'pending.refuse' = 'setting'; 'setting.change' = 'setting'
    'tamper.event.restore.request' = 'setting'
    # SIGNIN-WATCH-1: a sign-in issue acknowledged / resolved, a watch ended or its window changed - the product's own records, no tenant write
    'signin.issue.ack' = 'setting'; 'signin.watch.change' = 'setting'
    # checks: write nothing (the plan a person sees first)
    'rule.batch.check' = 'read'; 'rule.import.plan' = 'read'; 'v1import.plan' = 'read'; 'ca.policy.edit.check' = 'read'
    'ca.policy.remove.check' = 'read'; 'ca.policy.restore.check' = 'read'; 'ca.object.restore.check' = 'read'
    'config.import.check' = 'read'; 'ca.directory.search' = 'read'; 'onboarding.check' = 'read'; 'ca.group.check' = 'read'
    'ca.group.validate' = 'read'; 'directory.lookup' = 'read'
    # 2.1.96 B-H1: a large export the engine builds - it reads the grid's own export route as the requester (no tenant write)
    'export.request' = 'read'
    # TIER 2 - grants: tagging config drives groups and Conditional Access, CA itself, groups, identities, access to EPS
    'rule.create' = 'grant'; 'rule.update' = 'grant'; 'rule.delete' = 'grant'; 'rule.move' = 'grant'; 'rule.batch' = 'grant'
    'tagtype.change' = 'grant'; 'tagtype.delete' = 'grant'; 'tagvalue.change' = 'grant'; 'tagvalue.remove' = 'grant'
    'condition.change' = 'grant'; 'condition.delete' = 'grant'; 'scope.change' = 'grant'; 'scope.delete' = 'grant'
    'job.golive.request' = 'grant'; 'v1import.apply' = 'grant'; 'job.run.undo' = 'grant'
    'ca.persona.change' = 'grant'; 'ca.persona.delete' = 'grant'; 'ca.template.take' = 'grant'
    'ca.policy.stage' = 'grant'; 'ca.policy.edit' = 'grant'; 'ca.policy.clone' = 'grant'; 'ca.policy.deploy' = 'grant'
    'ca.policy.newversion' = 'grant'; 'ca.policy.promote' = 'grant'; 'ca.policy.rollback' = 'grant'; 'ca.policy.removeold' = 'grant'
    'ca.policy.remove' = 'grant'; 'ca.policy.restore' = 'grant'; 'ca.object.restore' = 'grant'; 'ca.policy.undo' = 'grant'; 'ca.policy.putback' = 'grant'; 'ca.exception.end' = 'grant'
    'ca.policy.adopt' = 'grant'; 'ca.policy.release' = 'grant'
    'onboarding.strengths' = 'grant'; 'onboarding.deniedcountries' = 'grant'; 'onboarding.trusted' = 'grant'
    'ca.group.editrule' = 'grant'; 'ca.group.create' = 'grant'; 'ca.group.rule' = 'grant'; 'ca.group.members' = 'grant'
    'ca.group.forceupdate' = 'grant'; 'ca.group.au' = 'grant'; 'identity.action.set' = 'grant'
    'access.grant' = 'grant'; 'access.revoke' = 'grant'
}

# SUPPORT-FIX-API-1 (§12.30): the ONLY fixes the Support role may apply, each through the named route's normal handler.
# A fix is always tier 1 (setting) and never person-only - the overlap test proves both.
# KEYED BY THE FAILURE KEY that raises the ticket (the uplink AlertId, or an item failure), so a ticket names its fixes.
$script:EpsSupportFixCatalog = [ordered]@{
    'worker.package.retry' = @{ FailureKeys = @('eps.worker.package-failed'); Action = 'worker.retry'; Method = 'POST'; Path = '/api/worker/retry'; Key = 'packageId'; KeyPattern = '^\d{1,18}$'; Text = 'Try a failed AD tag change again (a new change record and work package; the failed one stays as it was).' }
    'job.rerun'            = @{ FailureKeys = @('eps.job.repeat-failure'); Action = 'job.run.request'; Method = 'POST'; Path = '/api/jobs/{key}/run'; Key = 'job'; KeyPattern = '^(IdentityReport|Backup|CaOptions|SignInMethods|Uplink)$'; Text = 'Run one job now, as the Run button does (the run is recorded as any run). Only a job that READS the tenant: a tagging, named-location, tamper or policy job writes it, so re-running one is a person''s call.' }
}

# 2.1.110 SUPPORT-SETTABLE-1 (framework; owner decision 371072cf 2026-12-08 "A) Approve the lists, WITHOUT items 1-3" - none of
# 1-3 were EPS's): the CLOSED, code-literal list of settings the Invardia Support app may set - the reports to Invardia (setup,
# data health, guard holds) and their tolerance, more detailed run logs while support diagnoses, alert timing (a throttled job,
# a silent hybrid worker) and the data-quality alert thresholds. NEVER on it: Security.*, mail recipients, cost, data removal,
# retention, a guard limit, who signs in / approves, or anything that widens the Support app's own reach. Every other key is
# refused (POST /api/app/support/setting at the call, Invoke-EpsEngineConfigRequest again in the engine). Only where the
# customer's support level allows support changes (setup - troubleshoot is read-only since 2.1.110), only inside an open
# support session, with the session's SUP ticket in the reason; through the normal save path (signed Config request, the
# setting route's own checks and journal), audited (support.setting + setting.change) and mailed to the install's admins.
$script:EpsSupportSettableKeys = @(
    'Uplink.Setup.Enabled', 'Uplink.Health.Enabled', 'Uplink.Guard.Enabled'
    'Uplink.Health.MarginEntraPercent', 'Uplink.Health.MarginDevicesPercent'
    'Log.Level.UserTagging', 'Log.Level.DeviceTagging', 'Log.Level.IdentityReport', 'Log.Level.CAPolicyAnalyzer', 'Log.Level.NamedLocations'
    'Log.Level.Uplink', 'Log.Level.Update', 'Log.Level.Backup'
    'Mail.ThrottleStuckHours', 'HybridWorker.StaleMinutes'
    'Anomaly.Percent', 'Anomaly.Minimum'
)
$script:EpsSupportSettableLevels = @('setup')
# Invardia's API security review of 2d04d5c18: on the Support path a value is limited further than the catalog allows - the
# run log never goes Off (it would shrink the audit trail), and an alert threshold is never raised so far that alerts go quiet
$script:EpsSupportSettableValueRules = @{
    'Log.Level.*'             = @{ Values = @('Normal', 'Verbose'); Text = 'only Normal or Verbose (never Off - the run log is part of the audit trail)' }
    'Anomaly.Percent'         = @{ Max = 100; Text = 'at most 100 (percent) on the support path' }
    'Mail.ThrottleStuckHours' = @{ Max = 24; Text = 'at most 24 (hours) on the support path' }
    'Anomaly.Minimum'         = @{ Max = 1000; Text = 'at most 1000 on the support path' }   # Invardia re-review of 181f85ba7 (a): a huge minimum silences the warning too
}
$script:EpsSupportSettablePerHour = 25   # like the Support fixes (§12.32): more in an hour = refused, said

function Test-EpsSupportSettable {
    <# PURE. SUPPORT-SETTABLE-1: may the Support app set -Key to -Value now? -ConsentLevel / -ConsentAppId: the customer's
       support consent (as Invardia answered it); -CallerAppId: the calling application (its token's appId); -Session: the newest
       support event (@{ State; MaxUntilUtc; TicketNumber }); -Reason: the call's reason. -> '' (allowed) or the refusal text.
       Fails closed: an unknown key, a value outside the support path's own limits, a level that allows no change, a consent
       for another application (or none), no open session (or one that has ended / cannot be read / names no ticket), a reason
       without THAT session's SUP ticket. #>
    param([string]$Key, [AllowNull()][string]$Value, [string]$ConsentLevel, [string]$ConsentAppId, [string]$CallerAppId, $Session, [string]$Reason, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($script:EpsSupportSettableKeys -cnotcontains "$Key") { return "'$Key' is not on the list of settings Invardia support may set" }
    $rule = if ("$Key" -like 'Log.Level.*') { $script:EpsSupportSettableValueRules['Log.Level.*'] } else { $script:EpsSupportSettableValueRules["$Key"] }
    if ($rule) {
        $v = "$Value".Trim()
        if ($rule.Values -and $rule.Values -cnotcontains $v) { return "${Key}: $($rule.Text)" }
        if ($rule.Max) { $n = 0.0; if (-not [double]::TryParse($v, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$n) -or $n -gt $rule.Max) { return "${Key}: $($rule.Text)" } }
    }
    if ("$ConsentLevel".Trim().ToLowerInvariant() -notin $script:EpsSupportSettableLevels) { return "the customer's support level ($(if ("$ConsentLevel".Trim()) { "$ConsentLevel".Trim() } else { 'unknown' })) does not allow support changes" }
    $ca = "$ConsentAppId".Trim().ToLowerInvariant(); $me = "$CallerAppId".Trim().ToLowerInvariant()
    if (-not $ca -or -not $me -or $ca -ne $me) { return 'the customer''s support consent is not for this application' }
    if (-not $Session -or "$($Session.State)" -ne 'open') { return 'no support session is open' }
    $mu = $Session.MaxUntilUtc
    if (-not ($mu -is [datetime]) -or [datetime]::SpecifyKind($mu, 'Utc') -le [datetime]::SpecifyKind($NowUtc, 'Utc')) { return 'the support session has ended' }
    $tk = "$($Session.TicketNumber)".Trim()
    if ($tk -notmatch '^SUP-\d{4}-\d{5}$') { return 'the open support session names no SUP ticket - no setting is changed without one' }
    if ("$Reason" -notmatch "\b$([regex]::Escape($tk))\b") { return "the reason must name the open session's ticket ($tk)" }
    ''
}

function Get-EpsSupportSettableState {
    <# The facts Test-EpsSupportSettable needs, read from the database (the web app and the engine can both read them): the
       consent Invardia answered (eps.UplinkState 'support.consent' = '<level>|<appId>') and the newest support event. A part
       that cannot be read is $null (the test then refuses - fail closed). -> @{ ConsentLevel; ConsentAppId; Session } #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $con = try { $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'support.consent'"; if ($v -and $v -isnot [DBNull]) { @("$v".Split('|')) } else { @('', '') } } catch { $null }
    $ev = try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TOP (1) State, MaxUntilUtc, TicketNumber FROM eps.SupportEvent ORDER BY SupportEventId DESC')[0] } catch { $null }
    $s = if ($ev) { @{ State = "$($ev.State)"; MaxUntilUtc = $(if ($ev.MaxUntilUtc -is [datetime]) { [datetime]::SpecifyKind($ev.MaxUntilUtc, 'Utc') } else { $null }); TicketNumber = $(if ($ev.TicketNumber -is [DBNull]) { '' } else { "$($ev.TicketNumber)" }) } } else { $null }
    @{ ConsentLevel = $(if ($con) { "$($con[0])" } else { $null }); ConsentAppId = $(if ($con -and $con.Count -gt 1) { "$($con[1])" } else { '' }); Session = $s }
}

function Get-EpsSupportFixes {
    # the fixes offered for one failure key (what a ticket for that failure may name)
    param([Parameter(Mandatory)][string]$FailureKey)
    @($script:EpsSupportFixCatalog.GetEnumerator() | Where-Object { @($_.Value.FailureKeys) -contains $FailureKey } | ForEach-Object { $_.Key })
}

function Get-EpsApiTier {
    <# The fixed tier of one change for an application. -SettingKey for a setting save; -Action for any other route.
       Person-only wins over every other entry; an unknown change is person-only (fails closed). #>
    param([string]$Action, [string]$SettingKey, [string]$Method = 'POST')
    if ($SettingKey) {
        if ($script:EpsApiPersonOnly.Contains("setting:$SettingKey")) { return $script:EpsApiTierPerson }
        return $script:EpsApiTierSetting
    }
    if (-not $Action) { return $(if ("$Method".ToUpperInvariant() -eq 'GET') { $script:EpsApiTierRead } else { $script:EpsApiTierPerson }) }
    if ($script:EpsApiPersonOnly.Contains("action:$Action")) { return $script:EpsApiTierPerson }
    if ($script:EpsApiActionTier.ContainsKey($Action)) { return $script:EpsApiActionTier[$Action] }
    return $script:EpsApiTierPerson
}

$script:EpsSupportGrantRowsPerHour = 25

function Get-EpsApiDecision {
    <# What one application caller may do with one change (framework §12.31 + SUPPORT-DIRECT-GRANT-1), PURE:
         -Role       the caller's role: Reader | Admin | Support (from the token's role AND the allow-list, both)
         -Tier       Get-EpsApiTier's answer
         -NeedsSuperAdmin  a setting a person changes only as SuperAdmin (the catalog's role) = held for a SuperAdmin
         -Ticket     the SUP ticket id on a Support call; -GrantRowsLastHour the Support grant rows at this install
       -> @{ Do = read | commit | hold | propose | refuse; Why }
       Support commits a grant DIRECTLY only on a ticket and under the rate limit (more = held); it never reaches tier 3. #>
    param([Parameter(Mandatory)][ValidateSet('Reader', 'Admin', 'Support')][string]$Role, [Parameter(Mandatory)][string]$Tier,
        [switch]$NeedsSuperAdmin, [string]$Ticket, [int]$GrantRowsLastHour = 0, [int]$Rows = 1)
    $no = { param($w) @{ Do = 'refuse'; Why = $w } }
    switch ($Tier) {
        'read' { return @{ Do = 'read'; Why = 'a read' } }
        'person' { return & $no 'person-only: a person does this in the app' }
        'setting' {
            if ($Role -eq 'Reader') { return & $no 'the Reader role reads only' }
            if ($Role -eq 'Support') { return & $no 'the Support role applies catalogued fixes only (POST /api/app/support/fix)' }
            if ($NeedsSuperAdmin) { return @{ Do = 'hold'; Why = 'a SuperAdmin setting: held for a SuperAdmin to approve' } }
            return @{ Do = 'commit'; Why = 'tier 1 setting' }
        }
        'grant' {
            if ($Role -eq 'Reader') { return & $no 'the Reader role reads only' }
            if ($Role -eq 'Admin') { return @{ Do = 'propose'; Why = 'tier 2: the application proposes, a person approves' } }
            if ("$Ticket" -notmatch '^SUP-\d{4}-\d{5}$') { return & $no 'a Support grant change needs a SUP ticket id (SUP-yyyy-nnnnn)' }
            if ($GrantRowsLastHour + $Rows -gt $script:EpsSupportGrantRowsPerHour) { return @{ Do = 'hold'; Why = "more than $script:EpsSupportGrantRowsPerHour Support grant rows in an hour: held for a person" } }
            return @{ Do = 'commit'; Why = 'given on a ticket, mailed to the admins, audited' }
        }
    }
    & $no 'unknown tier: fails closed'
}

function Get-EpsApiPersonOnlyReason { param([string]$Key) "$($script:EpsApiPersonOnly[$Key])" }

function Test-EpsApiOverlap {
    <# §12.31 overlap test: what an Admin app may commit (tier 1) and the Support fix-catalog have ZERO intersection with
       the person-only list. Returns the clashes (empty = clean). #>
    param([string[]]$SettingKeys = @())
    $clash = [System.Collections.Generic.List[string]]::new()
    foreach ($k in $script:EpsApiActionTier.Keys) {
        if ($script:EpsApiPersonOnly.Contains("action:$k")) { $clash.Add("action:$k is person-only and also tiered $($script:EpsApiActionTier[$k])") }
    }
    foreach ($f in $script:EpsSupportFixCatalog.GetEnumerator()) {
        $a = "$($f.Value.Action)"
        if ($script:EpsApiPersonOnly.Contains("action:$a")) { $clash.Add("fix $($f.Key) uses person-only action:$a") }
        elseif ((Get-EpsApiTier -Action $a) -ne $script:EpsApiTierSetting) { $clash.Add("fix $($f.Key) uses $a, which is not tier 1 (setting)") }
    }
    foreach ($s in $SettingKeys) {
        if ($s -match '^(Security|CommitQueue|Uplink|Log)\.' -and -not $script:EpsApiPersonOnly.Contains("setting:$s")) { $clash.Add("setting:$s is in a person-only group but not on the list") }
    }
    @($clash)
}
