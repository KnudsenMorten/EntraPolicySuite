# EntraPolicySuite -- the audit trail (framework AUDIT-1, PIM's as the reference): ONE writer for every surface (the web
# app, the jobs, setup), a CLOSED action list, the store append-only in the database (schema v7: DENY UPDATE / DELETE).
# A failed audit write never fails the action it records (the change already happened) - it is reported, never swallowed.
# No secret or token is ever written: -Before / -After pass through Remove-EpsAuditSecrets.

Set-StrictMode -Off

# the closed list (AUDIT-1.1): a new action is added HERE, or the writer refuses it (and the suite fails)
$script:EpsAuditActions = @(
    'auth.request.refused'          # a request whose token did not verify (web)
    'customertrust.accepted-weak'   # 2.1.143 CUSTOMER-TRUST-LAYER-1 v7: a customer's self-signed root CA with an RSA key of 1024..2047 bits, accepted with a warning (subject, SHA-256 thumbprint, key size)
    'support.read'                  # SUP-02 (2.0.101): Invardia's Support app asked for ONE named read in the install (or was refused)
    'support.setting'               # 2.1.110 SUPPORT-SETTABLE-1: Invardia's Support app asked to set ONE setting of the closed list (or was refused)
    'access.grant', 'access.revoke' # the WebAccess table (SuperAdmin)
    'job.run.request'               # Run now / Preview / Apply from the GUI (a signed JobRequest)
    'job.test.request', 'job.golive.request'   # TAG-TEST (2.0.82): a tagging test run on the people picked (Test or Apply to that scope); Go live = ONE Apply on everyone with the tested rules (SuperAdmin)
    'config.request'                # a configuration change queued as a signed Config request (2.0.8; was missing from
                                    # this list until 2.0.10, so the queueing itself was not audited - the engine's apply was)
    'job.schedule.change'           # the schedule and on / off of a job, on the Jobs page (journaled)
    'run.supersede'                 # 2.1.97 V1-ORDER-RESTORE: the engine closed a held tagging run as superseded - the dry run after the v1 order restore needs no mass change (nothing written)
    'run.ack'                       # 2.1.90 UX-A: an Admin marks a failed / held / stuck run as seen - it no longer counts as needing attention (the engine writes eps.Run.AckedBy)
    'queue.stage', 'queue.commit', 'queue.discard', 'queue.discard-all'   # the commit queue (owner 2026-10-31, PIM's setup)
    'pending.cancel', 'pending.retry', 'pending.approve', 'pending.refuse'   # 2.1.151 PENDING-QUEUE-1: Pending changes - cancel a waiting change (engine), try a failed request again (a new signed request)
    'mail.test.request'             # "Send a test mail" (the engine sends it as its own identity)
    'setting.change'                # a setting saved (or refused) on the Settings page; the journal row is in the ConfigChange table
    'license.claim.again'           # INSTALL-PRO (2.0.86): a SuperAdmin's "Claim again" on the Licence page (the licence is written by the update job only)
    'rule.create', 'rule.update', 'rule.delete', 'rule.move'   # rule cards (journal: the ConfigChange table)
    'rule.batch', 'rule.batch.check', 'rule.import.plan', 'rules.export'   # the grid (RULES-GRID): a batch of card changes, its check, an import plan, the CSV export
    'tagtype.change', 'tagtype.delete', 'tagvalue.change', 'tagvalue.remove'   # tag types and their allowed values
    'condition.change', 'condition.delete'   # the customer's own property condition types
    'scope.change', 'scope.delete'  # saved scopes ("pilot users")
    'ca.analyze.request', 'ca.export', 'ca.monitor.change', 'ca.monitor.delete'   # the CA Policy Analyzer (read only towards the tenant)
    'ca.template.take'              # Template updates (TEMPLATE-UPDATES, 2.0.26): a newer library's persona changes taken / template changes marked seen - no policy is written
    'ca.persona.change', 'ca.persona.delete'   # the analyzer's personas (CA-PERSONA, 2.0.24): create / edit / rename, delete (journal: the ConfigChange table)
    'ca.policy.adopt', 'ca.policy.release'   # Conditional Access: the operator RECORDS that he adopts / releases a policy - nothing in the tenant changes
    'ca.finding.accept'             # 2.1.110 BG-FINDING-EXEMPT-1: a SuperAdmin accepts ONE break-glass finding for 90 days with a reason (a record; it ends by itself when the policy changes)
    'identity.action.set'           # ID-ACTIONS (2.0.30): the follow-up fields set on users (EPS data only)
    'onboarding.check', 'breakglass.change'   # GET-STARTED (2.0.28): the engine checks the onboarding steps (reads only); the break-glass list edited (EPS data)
    'breakglass.reuse.keep', 'breakglass.reuse.replace'   # 2.1.131 BG-REUSE-1: a break-glass sign-in name now used by another user - keep the stored account (Admin) / use the new one (SuperAdmin, no reason box, mailed); EPS data only
    'breakglass.gone.closed'        # 2.1.147 BG-GONE-1: the engine closes the finding of an account that works again or is off the list (job)
    'breakglass.view'               # 2.1.152 BREAKGLASS-PAGE-1 (review A6): Security > Break-glass was read (a READ mark, at most one an hour per person)
    'breakglass.tap.request'        # 2.1.152 BREAKGLASS-PAGE-1: a SuperAdmin asks for a Temporary Access Pass for ONE break-glass account (journal: user, lifetime, issuer)
    'breakglass.reuse.superseded'   # 2.1.131 BG-REUSE-1 (review A MEDIUM): the tamper monitor closes such a finding the account no longer matches (job)
    'onboarding.strengths', 'onboarding.deniedcountries', 'onboarding.trusted', 'onboarding.breakglass'   # GET-STARTED phase 2 (2.0.82, V1-PARITY P7-P9): a SuperAdmin's creates, the engine writes them (EPS-OnboardWrite.ps1)
    'ca.policy.stage'               # CA-LIFECYCLE (2.0.27): a SuperAdmin moves ONE adopted policy ONE stage - the engine's one Conditional Access write
    'ca.policy.edit', 'ca.policy.clone', 'ca.policy.edit.check'   # CA-EDIT (owner 2026-11-05): a SuperAdmin edits ONE adopted policy / clones it into a new one (created off, adopted)
    'ca.directory.search'           # CA-EDIT-PICKERS (owner 2026-11-05): the Edit form's picker searches the tenant (reads only; the finds stored as names)
    'ca.policy.deploy', 'ca.policy.newversion', 'ca.policy.promote', 'ca.policy.rollback', 'ca.policy.removeold'   # CA-TEMPLATES (owner 2026-11-05, "Side-by-side only"): a template deployed as a new policy; a newer version tested next to it, promoted, rolled back, the old one removed
    'ca.group.check', 'ca.group.create', 'ca.group.rule', 'ca.group.members', 'ca.group.forceupdate', 'ca.group.au', 'ca.group.editrule', 'ca.group.validate'   # CA-GROUPS (2.0.81): the groups the policies use - read, and a SuperAdmin's changes (the engine writes them, EPS-GroupWrite.ps1); GROUPS-ACTIONS (2.0.83): a rule of your own (editrule) and Entra's rule check (validate)
    'ca.policy.restore', 'ca.policy.restore.check', 'ca.policy.undo'   # UNDO-BACKUP (owner 2026-11-05): a SuperAdmin puts policies back from a backup / undoes one change of a policy (the engine writes it); the check of a restore (nothing written)
    'ca.policy.putback', 'ca.policy.keep'   # 2.1.135 CA-PUTBACK-1: a SuperAdmin puts a policy changed outside EPS back as recorded (the engine writes it, through the restore) / keeps it as it is (a record only)
    'ca.exception.add', 'ca.exception.end'  # 2.1.135 CA-EXCEPTION-1: a SuperAdmin leaves ONE user out of the policies until a date (the user in the exclude groups) / ends it now
    'ca.exception.expire'           # 2.1.135 CA-EXCEPTION-1: the engine ends an exception at its end date by itself (job) - the user taken out of the exclude groups
    'job.run.undo'                  # UNDO-BACKUP: "Undo this run" of a tagging run - the engine writes the old tags back (a new run, Mode Undo)
    'backup.ca.export'              # UNDO-BACKUP: a Conditional Access backup downloaded as v1's JSON files (a READ mark: every policy leaves the app)
    'ca.policy.remove', 'ca.policy.remove.check'   # CA-TEMPLATES left-over (v1's "REMOVE CA POLICIES"): a SuperAdmin deletes policies that are OFF, picked or by a name pattern (the engine writes it); the check (nothing written)
    'ca.object.restore', 'ca.object.restore.check' # UNDO-BACKUP left-over: a SuperAdmin puts named locations / authentication strengths back from a backup (the engine writes them, EPS-OnboardWrite.ps1); the check (nothing written)
    'secret.value.set'              # 2.1.104 SECRETS-WRITE (framework 12.25, the SAME name in every product): a SuperAdmin set a secret write-only (web) / the update job stored it (job) - name / who / when, never the value
    'config.export', 'config.import.check'         # CONFIG-IO-1: the configuration exported as one file (a READ mark), an import file checked (nothing written; the changes go through their own routes)
    'systemdoc.read'                # 2.1.104 ENV-REPORT-1: the System Documentation opened (a READ mark - a sensitive document)
    'backup.pin'                    # 2.1.104 CONFIG-1.3: a backup pinned / unpinned (kept past the retention) - the engine writes it
    'config.undo', 'config.restore'  # 2.1.138 CONFIG-1.2 / 1.4: a change applied as part of undoing a commit / restoring a configuration backup
    'config.backup.take'            # 2.1.139 CONFIG-1.3: the backup job took a CA set and a configuration set (daily or "Back up now") - kind, ids, counts
    'config.backup.prune'           # 2.1.104 CONFIG-1.3: the backup job removed sets older than Backup.RetentionDays (pinned sets kept)
    'ca.documentation.export'       # the Conditional Access documentation (CSV / xlsx), ids resolved to names
    'identity.run.request', 'identity.export', 'view.save', 'view.delete'   # the identity report (read only) and saved views (LIST-1)
    'tamper.event.accept.request'   # the GUI asks the engine to accept the change (a signed JobRequest, 2.1.33)
    'tamper.event.accept'           # the change was legitimate (no outside change) - the engine closed the event (job)
    'tamper.event.restore.request'  # the GUI asks the engine to write the tag back (a signed JobRequest)
    'tamper.event.restore'          # the engine wrote it back (job)
    'audit.export', 'changes.export', 'runs.export'   # exports of audited data (AUDIT-1.2 item 4)
    'rules.matched.export'          # 2.1.96 B-M4: who one tagging rule decided, downloaded as CSV
    'export.request', 'export.download'   # 2.1.96 B-H1: a large export asked of the engine (it builds the file as the requester) / the file downloaded
    'web.request.refused'           # a signed-in caller refused: role, anti-forgery, validation (web)
    'guard.event.trip'              # a guard held a change (GUARD-1), e.g. removing the last SuperAdmin; 2.1.145 GUARD-1.2 pt 4 (corrected 2026-12-15): was guard.trip - old rows keep it, readers take both
    'guard.release.approve', 'guard.strict.end'   # 2.1.104 GUARD-1.6 (2.1.145: was guard.release - old rows keep it, readers take both): a SuperAdmin releases ONE held run's exact plan (plan hash); GUARD-STRICT pt 3: a SuperAdmin ends the stricter period early - both with a reason
    'support.state.change'          # Invardia's heartbeat answer changed the support state (SECAUDIT-1a) - recorded; the database access itself is the support access job's (support.access.change)
    'support.session.refused'       # a support session above the customer's consent (framework SUPPORT ACCESS) - recorded as closed
    'support.session.closecheck'    # 2.1.121: the support access job could not read whether a support session was closed (its access is kept; said each time)
    'support.session.end'           # 2.1.139 SUPPORT-CLOSE-AUDIT-1: a support access ENDED (its time ran out, it was closed or the level lowered) - ticket, opener, start, planned and real end
    'support.session.close'         # 2.1.121 SUPPORT-CHANGE-SIGNED-1: the Invardia Support app asked to END the open support session (it only reduces access)
    'v1import.plan', 'v1import.apply'   # Import v1 (SEC-08 row 8, 2.0.69): the uploaded files checked (the plan; nothing saved) / written by the engine from a SuperAdmin's signed request
    'support.access.change'         # caj-eps-support changed the Support app's database user (OPEN-01: none / read / admin during a session)
    # AUD-01 (framework alignment AUDIT-1: "read / change / sign-in marks", 2.0.70)
    'auth.signin'                   # SIGN-IN mark: a person's first verified request of a sign-in period (the front signs in with Entra; at most one per person per 8 h)
    'identity.view', 'ca.analysis.view'   # READ marks: the identity report's users / devices and an analysis' per-user sign-in rows seen on screen (one per person per view per hour)
    'tamper.alarm-inputs.export'    # READ mark: the alarm inputs downloaded (the break-glass accounts and the tamper allow list)
    'setup.database.apply'          # caj-eps-dbinit set up the database: schema, roles, users (incl. the hybrid worker), the first SuperAdmin, removals
    'update.apply'                  # the updater installed a release (or stopped part way): the components rolled
    'update.now'                    # 2.1.139 UPDATE-NOW: the engine check started the update on Invardia's update signal (no force) - the version, why; the same name as PIM
    'update.force'                  # UPDATE-NOW-FORCE-1 (2.1.81): the owner's forced update - the running work cancelled, the version installed (or "NOT updated: why")
    'update.image-prune'            # IMAGE-PRUNE (owner 2026-11-12): the updater deleted old images from the install's own registry (current + 1 previous kept)
    'pro.licenseopt.export', 'pro.licenseprice.change'   # EPS Pro licence optimisation: the priced list downloaded (a READ mark) / a price in Entra Policy Suite's own price table changed
    'pro.policycode.export', 'pro.policycode.push', 'pro.policycode.import'   # EPS Pro policy as code: the policies as a zip / pushed to the customer's Git / read from Git into a set to review (the tenant is changed only through the restore path)
    'worker.test.request', 'worker.retry'   # WORKER-GUI (2.0.82): an Admin tests the hybrid worker connection (a read-only package) / tries a failed AD tag change again (a new change + package)
    'worker.remove', 'worker.package.handled'   # 2.1.99 WORKER-REMOVE-1 / WORKER-FAILED-CARD-1: an Admin removes a worker that no longer reports (its heartbeat row; journaled) / marks a failed AD tag change as handled
    'worker.drain'                  # 2.1.120 (owner decision 1ae9f825): an Admin drains a hybrid worker before a patch (no new work, running jobs finish) or undrains it (journaled)
    # EPS PRO (2.0.86): an Admin sets a persona's passkey target / marks stale accounts keep or disable; a SuperAdmin approves
    # the disable or enables an account again (the engine writes them, pro/engine/EPS-ProStaleWrite.ps1)
    'pro.passkey.target', 'pro.stale.decide', 'pro.stale.approve', 'pro.stale.reenable'
    # PASSKEY-SCOPE-1 (2.1.99): an Admin puts a persona in / out of the passkey rollout, or one person (with a reason); the
    # per-person list downloaded (personal data: who is ready, how, last sign-in)
    'pro.passkey.scope', 'pro.passkey.person', 'pro.passkey.export'
    # 2.1.160 PASSKEY-MOVE-1: Move to passkeys - an Admin keeps the plan (who, how fast, how long; nothing in the tenant) / its people or its change log downloaded
    'pro.passkeymove.save', 'pro.passkeymove.export'
    # REPORT-MAIL-1 (2.1.99): "Mail this" - a report subscription saved / removed (recipients, how often, the view, the alert
    # kinds); the engine's mail of a report or an alert digest (job)
    'report.mail.change', 'report.mail.delete', 'report.mail.send'
    # 2.1.119 MAIL-2 point 2: a recipient's notifications changed (the page their mail button opens, types off, severity floor)
    'mail.pref.change'
    # EPS PRO (2.0.90): the API for scripts - a USE mark (a person's script calls, one per person per hour; each change is
    # audited by its own route) - and every tool call of the MCP server
    'api.use', 'mcp.tool'
    'mcp.refused'                   # §12.35 L7 (2026-11-16): a person's /mcp call over the rate limit (one row per person per minute)
    # SETTINGS-API-1 / SUPPORT-FIX-API-1 (framework §12.31 / §12.30, owner 2026-11-16): every call of the API for
    # APPLICATIONS (actor = app:<appId>, with tid + route + result) / one refused / a settings export / an import checked
    # (preview, nothing written) / a Support fix applied through its route
    'api.app.call', 'api.app.refused', 'api.app.settings.export', 'api.app.settings.import.check', 'support.fix'
    'support.access.add'            # 2.1.140 SUPPORT-ADD-PERSON-1: Invardia support's signed request to add a person, at the door (queued / refused)
    'support.enrol'                 # the update enrolled (or refused) the Invardia Support app found by its InvardiaSupport tag
    # 2.1.89 (framework PEOPLE-SEARCH-1 / WIZARD-1): an Admin asks the engine to look a typed name up in the tenant (one
    # validated request row; reads only) / the engine's daily "Get Started not completed" mail to the alert recipients
    'directory.lookup', 'mail.getstarted'
    # 2.1.94 TARGETING PACKAGES (the GUI's routes): a sync / report run asked for (reads only), the exports (personal data:
    # members), the READ marks of the "why in scope" trace and the change previews, and the operator actions (Principle 0:
    # each a signed request the engine runs - switch, rollback, Intune link, Manual members, guidance override, proposals,
    # stops, kill switch, package settings and access)
    'targeting.sync.request', 'targeting.report.send', 'targeting.groups.export', 'targeting.members.export', 'targeting.ca.export', 'targeting.intune.export', 'targeting.report.export'
    'targeting.trace.view', 'targeting.plan.view'
    'targeting.pairs.export', 'targeting.pairs.shadow'   # 2.1.162 GROUP-PAIRS-1: the Group pairs export; the end of a moved pair's watch
    'targeting.ca.guidance', 'targeting.ca.switch', 'targeting.ca.rollback', 'targeting.intune.assign', 'targeting.intune.switch', 'targeting.intune.rollback', 'targeting.members'
    'targeting.intune.grant'   # review M: a SuperAdmin records the Intune write grant of ONE prepared change
    'targeting.proposal.new', 'targeting.proposal.approve', 'targeting.proposal.reject', 'targeting.stop.release', 'targeting.members.undo', 'targeting.killswitch', 'targeting.package.settings', 'targeting.package.access'
    # 2.1.99 (owner 2026-12-07): the definitions editor, a group created in the tenant from a definition, a custom package
    'targeting.definition.save', 'targeting.definition.remove', 'targeting.group.create', 'targeting.package.custom', 'targeting.package.remove'
    # 2.1.103 GROUPS-MENU-1 (delete, pause / resume), TARGETING-PREFIX-MIGRATE (rename), MOVE-OFF-DYNAMIC-1 (the move's steps)
    'targeting.group.delete', 'targeting.group.pause', 'targeting.group.rename', 'targeting.move.verify', 'targeting.move.accept', 'targeting.move.twins', 'targeting.move.migrate', 'targeting.move.rollback'
    # 2.1.110 part C: the not-linked delete and its restore (TGT-UNUSED-DELETE-1), the standard name (TGT-USED-IS-MANAGED-1), a duplicate named location removed (NL-ID-1)
    'targeting.group.deleteunlinked', 'targeting.group.restore', 'targeting.group.standardname', 'namedlocation.duplicate.remove'
    # 2.1.111 part S: a policy / Intune object back on its Entra dynamic groups (CA-USE-EPS-GROUPS-1), the twins compared and exported (TGT-THREE-CONTROLS-1)
    'targeting.move.back', 'targeting.compare.export'
    # 2.1.135 owner decision e8f81315 A: a SuperAdmin's one approval of the non-managed users per install; the private notice mail
    'groups.nonmanaged.approve', 'mail.nonmanaged'
    # 2.1.152 INTUNE-BASELINE-1: the [INV] Intune baseline - its view and plan (a READ mark), Check the tenant (reads), the deploy (a prepared change)
    'intune.baseline.view', 'intune.baseline.check', 'intune.baseline.deploy'
    # 2.1.152 AUTHREG-1: Authentication registration - its view and preview (a READ mark), Read the tenant (reads), Apply EPS settings (a prepared change)
    'authreg.view', 'authreg.check', 'authreg.deploy',
    # 2.1.153 AUTHREG-WAVES-1: a registration wave saved / started / ended, registration-based groups made
    'authreg.wave.save', 'authreg.wave.start', 'authreg.wave.end', 'authreg.reggroup.create', 'authreg.help',
    # 2.1.156 AUTHREG-TAP-1: Temporary Access Pass - the view (a READ mark), prepare (a change that waits for its grant), make the passes, the one read of the sealed passes
    'authreg.tap.view', 'authreg.tap.prepare', 'authreg.tap.issue', 'authreg.tap.read'
    # 2.1.160 EXPOSURE-CLEANUP-1 (owner decision 411ad035; "full audit and reprting of fx cleanup" / "full chg log"): the facts viewed and
    # exported (READ marks), the sign-off rules, an account sent for sign-off (with the facts shown), each answer and comment, the
    # disable / delete / enable-again clicks (one row per account, Microsoft's answer and the read-back in AfterJson), the report exports
    'exposure.view', 'exposure.export', 'exposure.rule.change', 'exposure.send', 'exposure.answer', 'exposure.comment'
    'exposure.disable', 'exposure.delete', 'exposure.reenable'
    # SIGNIN-WATCH-1 (DESIGN 24.9, "everything in the change log"): an issue acknowledged / resolved by a person, closed by itself,
    # escalated; who is told (a default or a persona's override); a watch started after a change, changed or ended; the issues exported
    'signin.issue.ack', 'signin.issue.resolve', 'signin.issue.close', 'signin.issue.escalate', 'signin.rule.change'
    'signin.watch.start', 'signin.watch.change', 'signin.watch.end', 'signin.export'
)

function Get-EpsAuditActions { $script:EpsAuditActions }

function Remove-EpsAuditSecrets {
    # a copy without any property that names a token, secret or password (any depth)
    param($Value)
    if ($null -eq $Value) { return $null }
    $o = $Value | ConvertTo-Json -Depth 8 -Compress | ConvertFrom-Json -AsHashtable
    $walk = $null
    $walk = { param($x)
        if ($x -is [System.Collections.IDictionary]) { foreach ($k in @($x.Keys)) { if ("$k" -match '(?i)token|secret|password|authorization|cookie') { $x[$k] = '(removed)' } else { & $walk $x[$k] } } }
        elseif ($x -is [System.Collections.IList]) { foreach ($i in $x) { & $walk $i } } }
    & $walk $o
    $o
}

function ConvertTo-EpsPlainWho {
    <# PURE. 2.1.147 (owner 2026-12-17: "why do you ref internal code"): a stored name as a customer reads it - a support change is "Invardia
       support", never with what support wrote in brackets after it; a decision note "(owner 2026-..)" is left out. Only what is SHOWN or
       exported: the stored audit text is never changed. The web page does the same (app.js plainText). #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not $Text -or ($Text.IndexOf('Invardia Support', [StringComparison]::OrdinalIgnoreCase) -lt 0 -and $Text.IndexOf('(owner ', [StringComparison]::OrdinalIgnoreCase) -lt 0)) { return $Text }
    $t = $Text -replace '\s*\(owner (?:via Invardia )?\d{4}-\d\d-\d\d[^()]*\)', ''
    $t = $t -creplace '\bInvardia Support(?: app)?\s*\([^()]*\)', 'Invardia support'
    $t -creplace '(^|\bby )Invardia Support app$', '$1Invardia support'
}

function Write-EpsAuditEvent {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Action, [Parameter(Mandatory)][string]$Actor,
          [ValidateSet('web', 'job', 'setup')][string]$ActorSource = 'web', [string]$Target, [string]$Reason,
          [ValidateSet('ok', 'error', 'refused', 'held')][string]$Outcome = 'ok', [string]$OutcomeText, $Before, $After,
          $CorrelationId, $RunId, [switch]$WhatIf)
    if ($script:EpsAuditActions -notcontains $Action) { Write-Warning "[audit] '$Action' is not in the closed action list - NOT written"; return $false }
    # 2.1.122: inside a signed support change's ONE transaction (Invoke-EpsSupportChangeApply) each audit row is also KEPT here, so
    # a change that is rolled back (a 4xx, an error) still leaves its audit detail - written again after the rollback
    if ($null -ne $script:EpsAuditDeferred -and $script:EpsSqlAmbientTx -and "$ConnectionString" -ceq "$($script:EpsSqlAmbientTx.ConnectionString)") {
        $kept = @{}; foreach ($k in @($PSBoundParameters.Keys)) { $kept[$k] = $PSBoundParameters[$k] }
        $script:EpsAuditDeferred.Add($kept)
    }
    $json ={ param($v) if ($null -eq $v) { $null } else { (Remove-EpsAuditSecrets $v) | ConvertTo-Json -Depth 8 -Compress } }
    $cut = { param($s, $n) if ($null -eq $s) { $null } elseif ("$s".Length -gt $n) { "$s".Substring(0, $n) } else { "$s" } }
    try {
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{
            a = $Action; u = (& $cut $Actor 320); s = $ActorSource; t = (& $cut $Target 1000); r = (& $cut $Reason 1000); o = $Outcome; ot = (& $cut $OutcomeText 2000)
            b = (& $json $Before); af = (& $json $After); c = $(if ($CorrelationId) { [guid]"$CorrelationId" }); run = $(if ($RunId) { [guid]"$RunId" }); w = [bool]$WhatIf
        } -Query 'INSERT INTO eps.AuditEvent (Action, Actor, ActorSource, Target, Reason, Outcome, OutcomeText, BeforeJson, AfterJson, CorrelationId, RunId, WhatIf) VALUES (@a, @u, @s, @t, @r, @o, @ot, @b, @af, @c, @run, @w)' | Out-Null
        $true
    } catch {
        $script:EpsAuditWriteFailures++
        Write-Warning "[audit] the audit event '$Action' by $Actor could NOT be written: $($_.Exception.Message)"
        $false
    }
}
$script:EpsAuditWriteFailures = 0
$script:EpsAuditDeferred = $null   # a List while Invoke-EpsSupportChangeApply runs a change (EPS-SupportChange.ps1), else $null
