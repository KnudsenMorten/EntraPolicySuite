# EntraPolicySuite -- the ENGINE's side of configuration (SEC-AUDIT-1 S1): the web app never writes configuration; it queues
# the requester's signed request (Job = Config) and the engine applies it here, through the web route's own handler, as
# the requester. Loaded by the engine (job-entry) only - never by the web app (it calls Graph).
# Dot-source EPS-SqlStore, EPS-Graph, EPS-WebAuth, EPS-Audit, EPS-Settings, EPS-Rules and EPS-WebApi first.

Set-StrictMode -Off
# 2.1.104 WRITE-RIGHT-BEFORE-SAVE-1: the settings PUT this file runs checks the write right (Get-EpsSettingWriteRightCheck,
# EPS-Onboarding.ps1) - loaded here when the caller has not loaded it, so the handler never fails on a missing library
if (-not (Get-Command Get-EpsSettingWriteRightCheck -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'EPS-Onboarding.ps1') }

# the person's object id for an access grant (the engine reads Entra; a test sets its own): $null = no such user
$script:EpsResolveUserObjectId = { param($upn) try { [string](Invoke-EpsGraph -Path "v1.0/users/$([uri]::EscapeDataString($upn))?`$select=id").id } catch { if ("$_" -match '-> 404') { $null } else { throw } } }

function Update-EpsWebAccessObjectIds {
    # the engine binds every grant that has no object id yet (grants from before 2.0.8, Set-EpsWebAccess without one) to
    # the person's object id - the web app no longer pins a name to the first token that carries it. Returns the count.
    param([Parameter(Mandatory)][string]$ConnectionString)
    $n = 0
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Principal FROM eps.WebAccess WHERE ObjectId IS NULL')) {
        $oid = & $script:EpsResolveUserObjectId ([string]$r.Principal)
        if ($oid) { $n += [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ p = [string]$r.Principal; o = [guid]$oid } -Query 'UPDATE eps.WebAccess SET ObjectId = @o WHERE Principal = @p AND ObjectId IS NULL') }
    }
    $n
}

function Invoke-EpsEngineConfigRequest {
    <#
    .SYNOPSIS
        THE ENGINE applies one Config request (SEC-AUDIT-1 S1): the route the requester called, run with the requester's
        VERIFIED identity (the engine checked the signature) and the role they hold NOW - the same handler, validation,
        journal and audit as when the web app wrote it. Returns @{ Status; Text }.
    #>
    # -SupportUse (2.1.121 SUPPORT-CHANGE-SIGNED-1 point 6 d): the one use of an Invardia-signed support change (Confirm-EpsJobRequest's
    # SupportUse) - recorded in eps.SupportChangeUse IN THE SAME TRANSACTION as the change's own writes (Invoke-EpsSupportChangeApply)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Scope, [Parameter(Mandatory)][string]$Identity, [string]$ObjectId, [string]$Token, $CorrelationId, [System.Collections.IDictionary]$SupportUse)
    $method = "$($Scope.method)".ToUpperInvariant(); $path = "$($Scope.path)"
    # the audit row of a signed support change names the Invardia request, who asked and the ticket - not only app:<appId>
    $scInfo = if ($SupportUse) { [ordered]@{ requestId = "$($SupportUse['RequestId'])"; requestedBy = "$($SupportUse['RequestedBy'])"; ticket = "$($SupportUse['Ticket'])" } } else { $null }
    $scText = if ($scInfo) { "Invardia support change request $($scInfo.requestId), requested by $($scInfo.requestedBy), ticket $($scInfo.ticket)" } else { '' }
    $scOutcome = { param($t) if (-not $scText) { $t } elseif ("$t".Trim()) { "$t ($scText)" } else { $scText } }
    $scAfter = { param($a) if (-not $scInfo) { return $a }; $h = [ordered]@{}; if ($a -is [System.Collections.IDictionary]) { foreach ($k in $a.Keys) { $h[$k] = $a[$k] } } elseif ($null -ne $a) { $h.value = $a }; $h.supportChange = $scInfo; $h }
    $isSigned = "$Identity" -like 'app:*' -and (Get-Command ConvertFrom-EpsSupportChangeEvidence -ErrorAction SilentlyContinue) -and "$((ConvertFrom-EpsSupportChangeEvidence $Token).kind)" -ceq 'invardia.support-change'
    # fail closed: a signed support change is never applied without its one use (it would be usable again)
    if ($isSigned -and -not $SupportUse) {
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action $(if ($path -ceq $script:EpsSupportSessionPath) { 'support.session.close' } else { 'setting.change' }) -Actor $Identity -ActorSource 'job' -Target "$method $path" -Reason "$($Scope.body.reason)" -Outcome 'refused' -OutcomeText 'a signed support change came without its one-use record - not applied' -CorrelationId $CorrelationId)
        return @{ Status = 403; Text = 'refused: the signed support change has no one-use record - nothing is changed' }
    }
    # 2.1.121 security review (SUPPORT-CHANGE-SIGNED-1 point 1): the close evidence (support-session-close) authorises the close of the support
    # session and NOTHING else - checked here again, beside the gate (Test-EpsSupportChangeEvidence)
    $isCloseEv = "$Identity" -like 'app:*' -and (Get-Command ConvertFrom-EpsSupportChangeEvidence -ErrorAction SilentlyContinue) -and "$((ConvertFrom-EpsSupportChangeEvidence $Token).kind)" -ceq 'support-session-close'
    if ($isCloseEv -and ($method -cne 'POST' -or $path -cne $script:EpsSupportSessionPath)) {
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.session.close' -Actor $Identity -ActorSource 'job' -Target "$method $path" -Reason "$($Scope.body.reason)" -Outcome 'refused' -OutcomeText 'a close of the support session authorises only the close - not applied' -CorrelationId $CorrelationId)
        return @{ Status = 403; Text = 'refused: a close of the support session authorises only the close - nothing is changed' }
    }
    # the refusal of a signed support change by the one-use record (a replay that raced past the gate's check; the journal unread)
    $useRefused = { param($u, $action, $target)
        $replay = $u.Use -eq 'replay'
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action $action -Actor $Identity -ActorSource 'job' -Target $target -Reason "$($Scope.body.reason)" -Outcome 'refused' `
            -OutcomeText (& $scOutcome "$(if ($replay) { 'replay' } else { 'not applied' }): $($u.Reason)") -After (& $scAfter $null) -CorrelationId $CorrelationId)
        if ($replay) { @{ Status = 409; Text = 'refused: this signed support change was used already (replay) - nothing is changed' } }
        else { @{ Status = 503; Text = "not applied: $($u.Reason)" } } }
    # 2.1.121 SUPPORT-CHANGE-SIGNED-1: the Support app's close of the open support session (it only ends access) - checked by the
    # job's gate (Test-EpsSupportChangeEvidence), ended here and audited; a SIGNED close records its one use in the close's transaction
    if ("$Identity" -like 'app:*' -and $method -eq 'POST' -and $path -ceq $script:EpsSupportSessionPath) {
        if (-not $SupportUse) { return (Invoke-EpsSupportSessionClose -ConnectionString $ConnectionString -Identity $Identity -Body $Scope.body -CorrelationId $CorrelationId) }
        $u = Invoke-EpsSupportChangeApply -ConnectionString $ConnectionString -SupportUse $SupportUse -Apply { Invoke-EpsSupportSessionClose -ConnectionString $ConnectionString -Identity $Identity -Body $Scope.body -CorrelationId $CorrelationId -SupportChange $scInfo }
        if ($u.Use -eq 'applied') { return $u.Result }
        if ($u.Use -in 'replay', 'unread') { return (& $useRefused $u 'support.session.close' 'SupportEvent') }
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.session.close' -Actor $Identity -ActorSource 'job' -Target 'SupportEvent' -Reason "$($Scope.body.reason)" -Outcome $(if ($u.Use -eq 'failed') { 'error' } else { 'refused' }) -OutcomeText (& $scOutcome $u.Reason) -After (& $scAfter $null) -CorrelationId $CorrelationId)
        return $(if ($u.Result -and $u.Use -ne 'failed') { $u.Result } else { @{ Status = 500; Text = "not applied: $($u.Reason)" } })
    }
    $route = $null; $m = $null
    foreach ($r in Get-EpsWebRoutes) { if ($r.Method -eq $method -and $path -match $r.Pattern) { $route = $r; $m = $Matches; break } }
    # §12.30: a Support fix (the catalog's own route, e.g. Run now of a job that reads the tenant) comes here too, so the
    # engine checks every fix again and mails the admins - only for an application, only a catalogued fix's route
    $isFix = "$Identity" -like 'app:*' -and $route -and @($script:EpsSupportFixCatalog.Values | Where-Object { $_.Action -eq $route.Action -and $_.Method -eq $method }).Count
    if (-not $route -or ($route.Apply -ne 'Engine' -and -not $isFix)) { return @{ Status = 400; Text = "not a configuration change: $method $path" } }
    $role = Get-EpsWebRole -ConnectionString $ConnectionString -Identity $Identity -ObjectId $ObjectId
    $body = if ($Scope.body) { $Scope.body } else { [pscustomobject]@{} }
    $cor = if ($CorrelationId) { [guid]"$CorrelationId" } else { [guid]::NewGuid() }
    $audit = { param($res, $outcome, $text) [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action $(if ($res.Audit.Guard) { 'guard.trip' } elseif ($res.Audit.Action) { $res.Audit.Action } else { $route.Action }) -Actor $Identity -ActorSource 'job' `
        -Target $(if ($res.Audit.Target) { $res.Audit.Target } else { "$method $path" }) -Reason "$($body.reason)" -Outcome $outcome -OutcomeText (& $scOutcome $text) -Before $res.Audit.Before -After (& $scAfter $res.Audit.After) -CorrelationId $cor) }
    if (-not (Test-EpsWebRole -Have $role -Need $route.Role)) { & $audit @{} 'refused' "needs $($route.Role), is $role now"; return @{ Status = 403; Text = "refused: this needs the $($route.Role) role ($Identity is $role now)" } }
    # D-1 (2.1.96): the Conditional Access / Intune area role again, as it is NOW (min(app role, package role); a package
    # nobody is named in narrows nothing) - the handler runs with the narrowed role
    if ((Get-Command Get-EpsWebRouteArea -ErrorAction SilentlyContinue) -and ($area = Get-EpsWebRouteArea -Path $path -Body $body) -and "$Identity" -notlike 'app:*') {
        $areaRole = Get-EpsWebAreaRole -Context @{ Ctx = @{ ConnectionString = $ConnectionString }; Caller = @{ identity = $Identity; objectId = $ObjectId }; Role = $role } -Area $area
        # fail closed (2.1.96 review): who is named could not be read and there is no last good read = refused, never "nobody named"
        if (-not $areaRole -and $script:EpsWebNamedReadFailed) { & $audit @{} 'refused' "the $area package's named people could not be read"; return @{ Status = 503; Text = "refused for now: who may use the $area package could not be read - the request is not applied" } }
        if (-not $areaRole -or -not (Test-EpsWebRole -Have $areaRole -Need $route.Role)) { & $audit @{} 'refused' "needs $($route.Role) in the $area package, is $(if ($areaRole) { $areaRole } else { 'not named' }) there now"; return @{ Status = 403; Text = "refused: this needs the $($route.Role) role in the $area package ($Identity is $(if ($areaRole) { $areaRole } else { 'not named in it' }) there now)" } }
        $role = $areaRole
    }
    # §12.31, checked again here: an APPLICATION's request reaches the engine only for a tier 1 change (a setting that is
    # not person-only; a Support fix's route) - a grant waits for a person in the commit queue, tier 3 never comes
    if ("$Identity" -like 'app:*') {
        $sk = if ($route.Action -eq 'setting.change' -and $m['key']) { "$($m['key'])" } else { '' }
        # 2.1.110 SUPPORT-SETTABLE-1: a setting saved by the enrolled Invardia Support app is allowed ONLY for a key on the closed
        # list, with the customer's support level and an open session checked again NOW (any other key refused); such a key is
        # saved with the role its catalog entry needs - for that one key only (the owner approved the list, decision 371072cf)
        $isSupport = $sk -and ((Get-EpsApiAppRole -ConnectionString $ConnectionString -AppId "$Identity".Substring(4)) -eq 'Support')
        if ($isSupport) {
            $ss = Get-EpsSupportSettableState -ConnectionString $ConnectionString
            # the value as saved (Log.Level.* never Off, the alert thresholds capped), the consent's app id = this caller's
            $sw = Test-EpsSupportSettable -Key $sk -Value "$($body.value)" -ConsentLevel "$($ss.ConsentLevel)" -ConsentAppId "$($ss.ConsentAppId)" -CallerAppId "$Identity".Substring(4) -Session $ss.Session -Reason "$($body.reason)"
            if ($sw) { & $audit @{} 'refused' "support setting refused: $sw"; return @{ Status = 403; Text = "refused: $sw" } }
            $er = "$((Get-EpsSettingEntry $sk).role)"; if ($er -and -not (Test-EpsWebRole -Have $role -Need $er)) { $role = $er }
        } else {
            $tier = Get-EpsApiTier -Action $route.Action -SettingKey $sk -Method $method
            if ($tier -ne 'setting') { & $audit @{} 'refused' "an application may not do this ($tier)"; return @{ Status = 403; Text = "refused: an application may not do this (tier $tier)" } }
        }
    }
    # a reason is optional since 2.0.19 (owner 2026-11-02) - a request without one is applied
    $c = @{ Ctx = @{ ConnectionString = $ConnectionString; Engine = $true }; Caller = @{ identity = $Identity; objectId = $ObjectId; evidence = $Token; verifiedAtUtc = [datetime]::UtcNow }; Role = $role; Query = @{}; Body = $body; Correlation = $cor }
    # 2.1.104 CONFIG-1.1: the journal rows this request writes carry its commit id (= this request's audit CorrelationId) and,
    # for an undo, the commit it reverses (Get-EpsJournalSql)
    $run = {
        # 2.1.131 (2.1.130 review low): a change on the support path (an Invardia-signed support change, or a setting the enrolled
        # Support app sets) is journaled with its own Source 'support' - never the generic 'gui'
        $script:EpsJournalContext = @{ CommitId = "$cor"; ApprovedBy = ''; UndoOf = (Get-EpsJournalUndoOf -Reason "$($body.reason)"); Source = $(if ($SupportUse -or $isSupport) { 'support' } else { 'gui' }) }
        try { & $route.Handler $c $m } catch { $cid = [guid]::NewGuid(); Write-Host "  [config] ERROR $method $path ($cid): $($_.Exception.Message)"; @{ Status = 500; Body = @{ error = "internal error (reference $cid - see the engine log)" }; Audit = @{ Outcome = 'error'; OutcomeText = "$($_.Exception.Message) ($cid)" } } }
        finally { $script:EpsJournalContext = $null }
    }
    if ($SupportUse) {
        # 2.1.121 SUPPORT-CHANGE-SIGNED-1 point 6(d): the one-use row and the change's own SQL writes in ONE transaction - both or
        # neither; a replay that raced past the gate's read-only check is refused here and changes nothing
        $u = Invoke-EpsSupportChangeApply -ConnectionString $ConnectionString -SupportUse $SupportUse -Apply $run
        if ($u.Use -in 'replay', 'unread') { return (& $useRefused $u $route.Action "$method $path") }
        $res = $u.Result
        if ($u.Use -eq 'failed') { $res = @{ Status = 500; Body = @{ error = "not applied: $($u.Reason)" }; Audit = @{ Outcome = 'error'; OutcomeText = $u.Reason } } }
    } else { $res = & $run }
    $a = if ($res.Audit) { $res.Audit } else { @{} }
    $outcome = if ($a.Outcome) { $a.Outcome } elseif ($res.Status -ge 400) { 'error' } else { 'ok' }
    & $audit $res $outcome $a.OutcomeText
    @{ Status = [int]$res.Status; Body = $res.Body; Text = "$(if ($res.Body.text) { $res.Body.text } elseif ($res.Body.error) { $res.Body.error } else { "HTTP $($res.Status)" })" }
}
