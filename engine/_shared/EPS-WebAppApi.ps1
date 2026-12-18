# EntraPolicySuite -- the API for APPLICATIONS: /api/app/* (framework §12.31 SETTINGS-API-1 + §12.30 SUPPORT-FIX-API-1,
# owner 2026-11-16 "it should be possible to manage settings using code, not only gui" / "make sure security follows ms
# best practice for api"). A program of the customer's own tenant (or the Invardia Support app on a ticket) acts through
# the SAME handlers, validation, guards, journal and audit as a person - never a free-form write, never SQL.
#
# Microsoft's API security practice, as the framework's ten rules:
#   1-2  the token is checked HERE by Microsoft's library: v2, this tenant, this app, an APPLICATION token (idtyp=app,
#        no scp); a person's token is refused here and an application's token is refused on every person page
#   3-5  the Entra app role EPS.Api.Call (assignment required) AND EPS's own list: Security.ApiApps (a person's list,
#        Reader / Admin) or Security.SupportApp (the update's enrolment) - both layers, or 403
#   8    no CORS (a browser Origin is refused), a fixed schema per route (unknown fields refused), 64 KB, a rate limit per app
#   9    401 / 403 say nothing internal; every call audited with app id + tid + route + result; no token in any log
#   10   no token pass-through: after the checks EPS acts with its OWN identity (the engine applies the request)
# What each role may do per change is FIXED in EPS-ApiTiers.ps1 (tested by Test-EpsApiTiers).

Set-StrictMode -Off

$script:EpsAppApiMaxBody = 65536
$script:EpsAppApiPerMinute = 60
$script:EpsAppApiMassSettings = 10          # an import that changes more settings than this is HELD for a person (mass)
$script:EpsAppApiRate = @{}

function Test-EpsAppApiRate {
    # per calling app, a sliding minute (in memory: one web replica per install). 2.1.111 PERF-PARALLEL-WEB-1: the web app's
    # workers share ONE table (Get-EpsWebSharedStore 'AppApiRate', EPS-WebApi.ps1) under its lock - 60 a minute for the whole
    # replica, never 60 per worker; without the web host's table (tests) this script's own
    param([Parameter(Mandatory)][string]$AppId, [datetime]$NowUtc = [datetime]::UtcNow)
    $store = Get-EpsWebSharedStore -Name 'AppApiRate' -Fallback $script:EpsAppApiRate
    Invoke-EpsWebLocked -Store $store -Do {
        $q = $store[$AppId]
        if (-not $q) { $q = [System.Collections.Generic.Queue[datetime]]::new(); $store[$AppId] = $q }
        while ($q.Count -and ($NowUtc - $q.Peek()).TotalSeconds -ge 60) { [void]$q.Dequeue() }
        if ($q.Count -ge $script:EpsAppApiPerMinute) { return $false }
        $q.Enqueue($NowUtc); $true
    }
}

function Test-EpsAppApiSchema {
    # the body's fields must be exactly from -Allowed (a fixed schema; unknown fields refused). '' = ok, else the reason.
    param($Body, [string[]]$Allowed, [string[]]$Required = @())
    if ($null -eq $Body -or $Body -isnot [System.Management.Automation.PSCustomObject]) { return 'the body must be a JSON object' }
    $names = @($Body.PSObject.Properties.Name)
    $extra = @($names | Where-Object { $Allowed -notcontains $_ }); if ($extra.Count) { return "unknown field(s): $($extra -join ', ')" }
    $miss = @($Required | Where-Object { $names -notcontains $_ -or -not "$($Body.$_)".Trim() }); if ($miss.Count) { return "missing: $($miss -join ', ')" }
    ''
}

function Test-EpsSettingRisky {
    <# A change the catalog asks a person to confirm (confirm: on / off / value / widen / narrow / raise / change) is a
       WEAKENING or risky change: from an application it is HELD for a person. PURE. #>
    param([Parameter(Mandatory)]$Entry, [AllowEmptyString()][string]$Before, [AllowEmptyString()][string]$After)
    foreach ($c in @($Entry.confirm | Where-Object { $_ })) {
        switch ("$($c.when)") {
            'on' { if ($After -eq 'true' -and $Before -ne 'true') { return $true } }
            'off' { if ($After -eq 'false' -and $Before -ne 'false') { return $true } }
            'value' { if ($After -eq "$($c.value)" -and $Before -ne "$($c.value)") { return $true } }
            'change' { if ($After -ne $Before) { return $true } }
            'raise' { $b = 0.0; $a = 0.0; if ([double]::TryParse($After, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$a) -and (-not [double]::TryParse($Before, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$b) -or $a -gt $b)) { return $true } }
            { $_ -in 'widen', 'narrow' } {
                $bl = @(try { $Before | ConvertFrom-Json } catch { @() }); $al = @(try { $After | ConvertFrom-Json } catch { @() })
                if ($c.when -eq 'widen' -and @($al | Where-Object { $bl -notcontains $_ }).Count) { return $true }
                if ($c.when -eq 'narrow' -and @($bl | Where-Object { $al -notcontains $_ }).Count) { return $true }
            }
        }
    }
    $false
}

function Get-EpsAppSettingsExport {
    # GET /api/app/settings/export: every setting of the catalog, its value, its tier; person-only ones read-only and
    # marked; a secret reference never carries its value (rule: never a secret value)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $vals = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Name, Value FROM eps.Setting')) { $vals["$($r.Name)"] = "$($r.Value)" }
    $rows = foreach ($e in @((Get-EpsSettingsCatalog).Catalog.settings)) {
        $tier = Get-EpsApiTier -SettingKey $e.key
        $secret = "$($e.key)" -match 'Secret$'
        [ordered]@{ key = $e.key; group = $e.group; label = $e.label; type = $e.type
            value = $(if ($secret) { $null } elseif ($vals.ContainsKey("$($e.key)")) { $vals["$($e.key)"] } else { "$($e.default)" })
            valueOmitted = $secret; isDefault = -not $vals.ContainsKey("$($e.key)")
            tier = $tier; personOnly = ($tier -eq 'person'); personOnlyReason = $(if ($tier -eq 'person') { Get-EpsApiPersonOnlyReason "setting:$($e.key)" })
            heldForSuperAdmin = ($e.role -eq 'SuperAdmin'); editable = ($e.editable -ne $false) }
    }
    [ordered]@{ product = 'entrapolicysuite'; exportedAtUtc = [datetime]::UtcNow.ToString('o'); note = 'Import with POST /api/app/settings/import?preview=1 first: person-only settings are refused (403).'; settings = @($rows) }
}

function Get-EpsAppSettingsImportPlan {
    <# POST /api/app/settings/import body { settings: { key: value, ... }, reason }: per setting new / same / refused, and
       what happens to each change from THIS application (commit / hold). A person-only key refuses the whole import (403,
       named). PURE given -Current (key -> stored value) and the catalog. #>
    param([Parameter(Mandatory)]$Settings, [Parameter(Mandatory)][hashtable]$Current, [Parameter(Mandatory)][string]$Role)
    $items = [System.Collections.Generic.List[object]]::new(); $person = [System.Collections.Generic.List[string]]::new(); $bad = [System.Collections.Generic.List[string]]::new()
    if ($Settings -isnot [System.Management.Automation.PSCustomObject]) { return @{ Status = 400; Error = 'settings must be an object of key: value' } }
    foreach ($p in $Settings.PSObject.Properties) {
        $k = "$($p.Name)"; $e = Get-EpsSettingEntry $k
        if (-not $e) { $bad.Add("$k (no such setting)"); continue }
        if ((Get-EpsApiTier -SettingKey $k) -eq 'person') { $person.Add("$k ($(Get-EpsApiPersonOnlyReason "setting:$k"))"); continue }
        if ($e.editable -eq $false) { $bad.Add("$k (set by $($e.setBy))"); continue }
        $v = ConvertTo-EpsSettingValue -Entry $e -Value $p.Value
        if (-not $v.Ok) { $bad.Add("$k ($($v.Error))"); continue }
        $before = if ($Current.ContainsKey($k)) { $Current[$k] } else { "$($e.default)" }
        if ($before -eq $v.Value) { $items.Add([ordered]@{ key = $k; before = $before; after = $v.Value; change = 'same'; do = 'nothing' }); continue }
        $items.Add([ordered]@{ key = $k; before = $before; after = $v.Value; change = 'changed'; superAdmin = ($e.role -eq 'SuperAdmin'); risky = (Test-EpsSettingRisky -Entry $e -Before $before -After $v.Value) })
    }
    if ($person.Count) { return @{ Status = 403; Error = "person-only setting(s) are never imported by an application: $($person -join '; ')" } }
    if ($bad.Count) { return @{ Status = 400; Error = "refused: $($bad -join '; ')" } }
    $changed = @($items | Where-Object { $_.change -eq 'changed' })
    $mass = $changed.Count -gt $script:EpsAppApiMassSettings
    foreach ($i in $changed) {
        $d = Get-EpsApiDecision -Role $Role -Tier 'setting' -NeedsSuperAdmin:($i.superAdmin -or $i.risky -or $mass)
        $i.do = $d.Do; $i.why = $(if ($d.Do -eq 'hold' -and $mass) { "more than $script:EpsAppApiMassSettings settings at once: held for a person" } elseif ($d.Do -eq 'hold' -and $i.risky -and -not $i.superAdmin) { 'a change a person confirms (weakening or risky): held for a person' } else { $d.Why })
    }
    @{ Status = 200; Items = @($items); Changed = $changed.Count; Mass = $mass }
}

function Invoke-EpsAppApiRequest {
    <# One request on /api/app/*. -Request as Invoke-EpsWebRequest's; -Ctx the web app's. Returns a response (New-EpsWebResponse). #>
    param([Parameter(Mandatory)]$Request, [Parameter(Mandatory)]$Ctx)
    $method = "$($Request.Method)".ToUpperInvariant(); $path = "$($Request.Path)"; $h = $Request.Headers
    $cs = $Ctx.ConnectionString; $correlation = [guid]::NewGuid()
    $deny = { param($status, $public, $detail, $actor)
        [void](Write-EpsAuditEvent -ConnectionString $cs -Action 'api.app.refused' -Actor $(if ($actor) { $actor } else { 'unknown' }) -Target "$method $path" -Outcome 'refused' -OutcomeText $detail -CorrelationId $correlation)
        New-EpsWebResponse -Status $status -Body @{ error = $public; correlationId = "$correlation" } }
    # rule 8: no CORS on /api/app/* - a browser (Origin) never calls it; a preflight is refused
    if ($method -eq 'OPTIONS' -or "$($h['Origin'])".Trim()) { return (& $deny 403 'refused' 'a browser request (Origin / preflight) on the API for applications') }
    # the application's OWN bearer token - never the platform's browser-session token
    $tok = if ("$($h['Authorization'])" -match '^\s*Bearer\s+(\S+)\s*$') { $Matches[1] } else { '' }
    $cfg = $Ctx.AuthConfig
    $t = Test-EpsAppAccessToken -Token $tok -Jwks (Get-EpsJwks -Config $cfg) -Config $cfg
    if (-not $t.trusted -and $t.unknownKid) { $t = Test-EpsAppAccessToken -Token $tok -Jwks (Get-EpsJwks -Config $cfg -Refresh) -Config $cfg }
    if (-not $t.trusted) { return (& $deny 401 'not signed in' "token: $($t.reason)") }
    $actor = $t.identity
    $role = Get-EpsApiAppRole -ConnectionString $cs -AppId $t.appId
    if (-not $role) { return (& $deny 403 'refused' 'the application is not on the API list (Security.ApiApps / Security.SupportApp)' $actor) }
    if (-not (Test-EpsAppApiRate -AppId $t.appId)) { return (& $deny 429 'too many requests - wait a minute' "over $script:EpsAppApiPerMinute requests a minute" $actor) }
    if ("$($Request.Body)".Length -gt $script:EpsAppApiMaxBody) { return (& $deny 413 'the body is too large' "body over $script:EpsAppApiMaxBody bytes" $actor) }
    $body = $null
    if ($method -ne 'GET') {
        if ("$($h['Content-Type'])" -notmatch '^application/json') { return (& $deny 415 'send application/json' 'not JSON' $actor) }
        try { $body = if ("$($Request.Body)".Trim()) { $Request.Body | ConvertFrom-Json } else { [pscustomobject]@{} } } catch { return (& $deny 400 'the body is not JSON' 'not JSON' $actor) }
    }
    # 2.1.121 SUPPORT-CHANGE-SIGNED-1, the door: a signed change request (X-Invardia-Signed-Request) is taken ONLY from the
    # registered Support app, ONLY on a change route (POST /api/app/support/fix | setting | session); anywhere else it is
    # refused. The body bytes are the request's text as the web host read it (UTF-8), encoded again - other bytes give another
    # hash and are refused.
    $bodyBytes = [Text.Encoding]::UTF8.GetBytes("$($Request.Body)")
    $signedHdr = ConvertFrom-EpsSupportChangeHeader -Value "$($h[$script:EpsSupportChangeHeader])"
    if ($signedHdr -and ($method -ne 'POST' -or @($script:EpsSupportChangeRoutes.Keys) -cnotcontains $path -or $role -ne 'Support')) { return (& $deny 403 'refused' 'a signed change request outside a change route, or from an application that is not the registered Support app' $actor) }
    if ($signedHdr -and $signedHdr.Bad) { return (& $deny 400 'refused' 'the signed request header is not base64 of { envelopeB64, signature, keyId }' $actor) }
    # the caller as the person path builds it: EPS acts with its own identity; only the token's verified claims + its SHA-256
    # travel into the engine's own re-check of the request (2.1.115 SIGNED-EVIDENCE-1: never the token itself)
    $caller = @{ trusted = $true; identity = $actor; objectId = $t.objectId; name = "application $($t.appId)"; evidence = (New-EpsClaimsEvidence -Claims $t.claims -Token $tok); verifiedAtUtc = [datetime]::UtcNow }
    $c = @{ Ctx = $Ctx; Caller = $caller; Role = $(if ($role -in 'Admin', 'Support') { 'Admin' } else { 'Reader' }); AppRole = $role; Query = $(if ($Request.Query) { $Request.Query } else { @{} }); Body = $body; Correlation = $correlation; Headers = $h; Via = 'app'
           Path = $path; BodyBytes = $bodyBytes; Signed = $signedHdr; AppId = $t.appId }
    $need = { param($r) if ($role -notin $r) { & $deny 403 'refused' "needs the $($r -join ' or ') role (the application is $role)" $actor } }
    $res = $null
    try {
        switch -Regex ("$method $path") {
            '^GET /api/app/whoami$' { $res = New-EpsWebResponse -Body @{ appId = $t.appId; role = $role; tenantId = $cfg.TenantId; version = $Ctx.Version } ; break }
            '^GET /api/app/settings/export$' {
                $x = Get-EpsAppSettingsExport -ConnectionString $cs
                [void](Write-EpsAuditEvent -ConnectionString $cs -Action 'api.app.settings.export' -Actor $actor -Target 'Settings' -After @{ settings = @($x.settings).Count } -CorrelationId $correlation)
                $res = New-EpsWebResponse -Body $x; break }
            '^POST /api/app/settings/import$' {
                if ($r = & $need @('Admin')) { return $r }
                if ($why = Test-EpsAppApiSchema -Body $body -Allowed 'settings', 'reason' -Required 'settings') { return (& $deny 400 $why $why $actor) }
                $cur = @{}; foreach ($r0 in @(Invoke-EpsSql -ConnectionString $cs -Query 'SELECT Name, Value FROM eps.Setting')) { $cur["$($r0.Name)"] = "$($r0.Value)" }
                $plan = Get-EpsAppSettingsImportPlan -Settings $body.settings -Current $cur -Role $role
                if ($plan.Status -ne 200) { return (& $deny $plan.Status $plan.Error $plan.Error $actor) }
                if ("$($c.Query['preview'])" -eq '1') {
                    [void](Write-EpsAuditEvent -ConnectionString $cs -Action 'api.app.settings.import.check' -Actor $actor -Target 'Settings' -After @{ changed = $plan.Changed; mass = $plan.Mass } -WhatIf -CorrelationId $correlation)
                    $res = New-EpsWebResponse -Body @{ preview = $true; changed = $plan.Changed; items = $plan.Items; text = "$($plan.Changed) setting(s) would change; nothing was written." }; break
                }
                $out = foreach ($i in @($plan.Items | Where-Object { $_.change -eq 'changed' })) {
                    $p2 = "/api/settings/$($i.key)"; $b2 = [pscustomobject]@{ value = $i.after; reason = "$($body.reason)" }; if ($cur.ContainsKey($i.key)) { $b2 | Add-Member -NotePropertyName expected -NotePropertyValue $i.before }   # the stored value as read (a setting never saved has none)
                    if ($i.do -eq 'commit') {
                        # 2.1.115 SIGNED-EVIDENCE-1 (review A): the engine refuses every application request (no sign-in proof it can
                        # check) - so nothing is queued: refused here, said, audited refused
                        [void](Write-EpsAuditEvent -ConnectionString $cs -Action 'config.request' -Actor $actor -Target "PUT $p2" -Reason "$($body.reason)" -Outcome 'refused' -OutcomeText $script:EpsAppNoProofText -CorrelationId $correlation)
                        [ordered]@{ key = $i.key; do = 'refuse'; text = $script:EpsAppNoProofText }
                    } elseif ($i.do -eq 'hold') {
                        $st = @{ ObjectType = 'Setting'; Entity = 'Setting'; Key = $i.key; Op = 'Update'; Summary = "Setting $($i.key) = $($i.after) (from application $($t.appId))"; Before = $i.before }
                        $pid0 = Add-EpsPendingChange -ConnectionString $cs -Stage $st -Action 'setting.change' -Method 'PUT' -Path $p2 -Body $b2 -By $actor
                        [void](Write-EpsAuditEvent -ConnectionString $cs -Action 'queue.stage' -Actor $actor -Target "PendingChange|$pid0 (Setting $($i.key))" -Reason "$($body.reason)" -After @{ op = 'Update'; why = $i.why } -CorrelationId $correlation)
                        [ordered]@{ key = $i.key; do = 'hold'; pendingId = $pid0; text = "held for a person in the commit queue (#$pid0): $($i.why)" }
                    } else { [ordered]@{ key = $i.key; do = 'refuse'; text = $i.why } }
                }
                $nHeld = @($out | Where-Object { $_.do -eq 'hold' }).Count
                if (-not $nHeld) { $res = & $deny 409 $script:EpsAppNoProofText "settings import: $script:EpsAppNoProofText" $actor; $res.Body.items = @($out); break }
                $res = New-EpsWebResponse -Status 202 -Body @{ preview = $false; items = @($out); text = "0 applied (an application request cannot carry a sign-in proof yet), $nHeld held for a person." }; break }
            '^POST /api/app/support/fix$' {
                if ($r = & $need @('Support')) { return $r }
                $res = Invoke-EpsAppSupportFix -Context $c -Correlation $correlation -Deny $deny; break }
            '^POST /api/app/support/setting$' {
                if ($r = & $need @('Support')) { return $r }
                $res = Invoke-EpsAppSupportSetting -Context $c -Correlation $correlation -Deny $deny; break }
            '^POST /api/app/support/session$' {
                if ($r = & $need @('Support')) { return $r }
                $res = Invoke-EpsAppSupportSession -Context $c -Correlation $correlation -Deny $deny; break }
            '^POST /api/app/support/access$' {
                if ($r = & $need @('Support')) { return $r }
                $res = Invoke-EpsAppSupportAccess -Context $c -Correlation $correlation -Deny $deny; break }
            '^POST /api/app/proposals$' {
                if ($r = & $need @('Admin')) { return $r }
                $res = Invoke-EpsAppProposal -Context $c -Correlation $correlation -Deny $deny; break }
            default { $res = & $deny 404 'no such API' 'no such route' $actor }
        }
    } catch {
        Write-Host "  [app-api] ERROR $method $path ($correlation): $($_.Exception.Message)" -ForegroundColor Red
        $res = & $deny 500 'internal error' "internal error: $($_.Exception.Message)" $actor
    }
    [void](Write-EpsAuditEvent -ConnectionString $cs -Action 'api.app.call' -Actor $actor -Target "$method $path" -Outcome $(if ($res.Status -ge 400) { 'refused' } else { 'ok' }) -After @{ tid = $cfg.TenantId; role = $role; status = $res.Status } -CorrelationId $correlation)
    $res
}

# 2.1.115 SIGNED-EVIDENCE-1 (review A): an application's token is the only proof it has, and the engine never takes a token or
# claims as proof - every change an application asks is refused at this door until an application can carry one
$script:EpsAppNoProofText = 'an application request cannot carry a sign-in proof the engine can check yet; nothing was changed'

function Invoke-EpsAppSupportFix {
    <# POST /api/app/support/fix { failureId, itemKey, fixId, reason } (§12.30): ONLY a fix the catalog offers for that
       failure key, through that route's own handler (validation, journal, audit). The reason carries the SUP ticket id. #>
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][guid]$Correlation, [Parameter(Mandatory)][scriptblock]$Deny)
    $b = $Context.Body; $actor = $Context.Caller.identity; $cs = $Context.Ctx.ConnectionString
    if ($why = Test-EpsAppApiSchema -Body $b -Allowed 'failureId', 'itemKey', 'fixId', 'reason' -Required 'failureId', 'fixId', 'reason') { return (& $Deny 400 $why $why $actor) }
    if ("$($b.reason)" -notmatch '\bSUP-\d{4}-\d{5}\b') { return (& $Deny 400 'reason must name the SUP ticket (SUP-yyyy-nnnnn)' 'no SUP ticket id' $actor) }
    $fid = "$($b.fixId)"; $fx = $script:EpsSupportFixCatalog[$fid]
    if (-not $fx -or @(Get-EpsSupportFixes -FailureKey "$($b.failureId)") -notcontains $fid) { return (& $Deny 400 'this fix is not offered for this failure' "fix '$fid' not offered for '$($b.failureId)'" $actor) }
    if ((Get-EpsApiTier -Action $fx.Action) -ne 'setting') { return (& $Deny 403 'refused' "fix '$fid' is not tier 1" $actor) }
    $key = "$($b.itemKey)".Trim()
    if ($key -notmatch $fx.KeyPattern) { return (& $Deny 400 "itemKey: $($fx.Key)" "itemKey '$key' does not match $($fx.Key)" $actor) }
    # §12.32: a rate limit for the Support app at this install - at most 25 fixes an hour (more = refused, said; a person can act)
    $lastHour = [int](Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ a = $actor } -Query "SELECT COUNT(*) FROM eps.AuditEvent WHERE Action = 'support.fix' AND Actor = @a AND Outcome = 'ok' AND TsUtc > DATEADD(HOUR, -1, SYSUTCDATETIME())")
    if ($lastHour -ge $script:EpsSupportGrantRowsPerHour) { return (& $Deny 429 "more than $script:EpsSupportGrantRowsPerHour Support fixes in an hour at this install - wait, or a person acts in the app" "Support rate limit ($lastHour in the last hour)" $actor) }
    $path = $fx.Path.Replace('{key}', $key)
    $rb = [ordered]@{ reason = "$($b.reason)" }
    switch ($fid) {
        'worker.package.retry' { $rb.packageId = $key }
        'job.rerun' { $rb.mode = 'Apply' }   # only jobs that read the tenant are in the catalog (KeyPattern)
    }
    $route = $null; $m = $null
    foreach ($r in Get-EpsWebRoutes) { if ($r.Method -eq $fx.Method -and $path -match $r.Pattern -and $r.Action -eq $fx.Action) { $route = $r; $m = $Matches; break } }
    if (-not $route -or -not (Test-EpsWebRole -Have 'Admin' -Need $route.Role)) { return (& $Deny 500 'internal error' "the fix's route is missing or needs $($route.Role)" $actor) }
    # 2.1.115 SIGNED-EVIDENCE-1 (review A): an application's token is no proof the engine can check - a fix WITHOUT Invardia's
    # signed change request is refused HERE, said, audited refused, nothing queued. 2.1.121 SUPPORT-CHANGE-SIGNED-1: WITH one,
    # it is checked (Confirm-EpsAppSupportChange) and the ONE Config request the engine checks again is queued.
    $sx = Confirm-EpsAppSupportChange -Context $Context
    $ok = $false
    if ($sx.None) { $res = & $Deny 409 $script:EpsAppNoProofText "support fix: $script:EpsAppNoProofText" $actor }
    elseif (-not $sx.Ok) { $res = & $Deny $sx.Status 'refused' "support fix: $($sx.Code) - $($sx.Reason)" $actor; $res.Body.code = $sx.Code }
    elseif ($sx.Inner.Method -ne $fx.Method -or $sx.Inner.Path -cne $path) { $res = & $Deny 400 'refused' "support fix: the signed change is not this fix ($($sx.Inner.Method) $($sx.Inner.Path))" $actor; $res.Body.code = 'target' }
    else { $res = Submit-EpsAppSupportChange -Context $Context -Check $sx -Text "Queued: $fid for $key (ticket $($sx.Ticket)) - the engine checks it again and runs it."; $ok = $true }
    [void](Write-EpsAuditEvent -ConnectionString $cs -Action 'support.fix' -Actor $actor -Target "$fid $($fx.Key)=$key" -Reason "$($b.reason)" -Outcome $(if ($ok) { 'ok' } else { 'refused' }) -OutcomeText "$(if ($ok) { "queued, request $($sx.RequestId)" } elseif ($sx.Reason) { "$($sx.Code) - $($sx.Reason)" } else { $res.Body.error })" -After @{ failureId = "$($b.failureId)"; route = "$($fx.Method) $path"; status = $res.Status; requestId = "$($sx.RequestId)"; requestedBy = "$($sx.RequestedBy)"; ticket = "$($sx.Ticket)" } -CorrelationId $Correlation)
    $res.Remove('Audit'); $res
}

function Invoke-EpsAppSupportSetting {
    <# POST /api/app/support/setting { key, value, reason } (2.1.110 SUPPORT-SETTABLE-1, owner decision 371072cf): the Invardia
       Support app sets ONE setting of the closed list (EPS-ApiTiers.ps1 $script:EpsSupportSettableKeys) - only at the support
       level that allows changes, inside an open support session, with its SUP ticket in the reason. It goes the normal save
       path: ONE signed Config request PUT /api/settings/<key> (the engine checks it all again, runs the setting route's own
       handler and journal, and mails the install's admins); audited support.setting. Any other key is refused. #>
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][guid]$Correlation, [Parameter(Mandatory)][scriptblock]$Deny)
    $b = $Context.Body; $actor = $Context.Caller.identity; $cs = $Context.Ctx.ConnectionString
    if ($why = Test-EpsAppApiSchema -Body $b -Allowed 'key', 'value', 'reason' -Required 'key', 'reason') { return (& $Deny 400 $why $why $actor) }
    $key = "$($b.key)".Trim()
    $refuse = { param($status, $text)
        [void](Write-EpsAuditEvent -ConnectionString $cs -Action 'support.setting' -Actor $actor -Target "Setting|$key" -Reason "$($b.reason)" -Outcome 'refused' -OutcomeText $text -CorrelationId $Correlation)
        & $Deny $status $text $text $actor }
    if ($script:EpsSupportSettableKeys -cnotcontains $key) { return (& $refuse 403 "'$key' is not on the list of settings Invardia support may set") }
    $e = Get-EpsSettingEntry $key
    if (-not $e) { return (& $refuse 400 "no such setting: $key") }
    $v = ConvertTo-EpsSettingValue -Entry $e -Value $b.value
    if (-not $v.Ok) { return (& $refuse 400 "$($e.label): $($v.Error)") }
    # the support path's own gate on the CHECKED value: Log.Level.* never Off, the alert thresholds capped; the consent's app id
    # must be the caller's; an open session WITH its own SUP ticket in the reason
    $st = Get-EpsSupportSettableState -ConnectionString $cs
    $callerApp = if ("$actor" -like 'app:*') { "$actor".Substring(4) } else { '' }
    if ($why = Test-EpsSupportSettable -Key $key -Value "$($v.Value)" -ConsentLevel "$($st.ConsentLevel)" -ConsentAppId "$($st.ConsentAppId)" -CallerAppId $callerApp -Session $st.Session -Reason "$($b.reason)") { return (& $refuse 403 $why) }
    # §12.32 as the fixes: at most 25 support setting changes an hour at this install (more = refused, said; a person can act)
    $lastHour = try { [int](Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ a = $actor } -Query "SELECT COUNT(*) FROM eps.AuditEvent WHERE Action = 'support.setting' AND Actor = @a AND Outcome = 'ok' AND TsUtc > DATEADD(HOUR, -1, SYSUTCDATETIME())") } catch { $null }
    if ($null -eq $lastHour) { return (& $refuse 503 'the hourly limit of support setting changes could not be read - nothing is changed (fail closed)') }
    if ($lastHour -ge $script:EpsSupportSettablePerHour) { return (& $refuse 429 "more than $script:EpsSupportSettablePerHour support setting changes in an hour at this install - wait, or a person acts in the app") }
    $cur = try { Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ n = $key } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n' } catch { $null }
    $b2 = [pscustomobject]@{ value = $v.Value; reason = "$($b.reason)" }
    if ($null -ne $cur -and $cur -isnot [DBNull]) { $b2 | Add-Member -NotePropertyName expected -NotePropertyValue "$cur" }   # the stored value as read (never saved = none)
    # 2.1.115 SIGNED-EVIDENCE-1 (review A): without Invardia's signed change request nothing is queued: refused HERE, said,
    # audited refused. 2.1.121 SUPPORT-CHANGE-SIGNED-1: with one, it is checked and the ONE Config request is queued (the engine
    # checks it all again, the setting's list, level, session and ticket included)
    $sx = Confirm-EpsAppSupportChange -Context $Context
    if ($sx.None) { return (& $refuse 409 $script:EpsAppNoProofText) }
    if (-not $sx.Ok) {
        [void](Write-EpsAuditEvent -ConnectionString $cs -Action 'support.setting' -Actor $actor -Target "Setting|$key" -Reason "$($b.reason)" -Outcome 'refused' -OutcomeText "$($sx.Code) - $($sx.Reason)" -After @{ requestId = "$($sx.RequestId)"; requestedBy = "$($sx.RequestedBy)" } -CorrelationId $Correlation)
        $res = & $Deny $sx.Status 'refused' "support setting: $($sx.Code) - $($sx.Reason)" $actor; $res.Body.code = $sx.Code; return $res
    }
    if ($sx.Inner.Path -cne "/api/settings/$key" -or "$($sx.Inner.Body.value)" -cne "$($v.Value)") { return (& $refuse 400 'the signed change is not this setting') }
    if ($b2.PSObject.Properties['expected']) { $sx.Inner.Body.expected = "$($b2.expected)" }
    $res = Submit-EpsAppSupportChange -Context $Context -Check $sx -Text "Queued: $key (ticket $($sx.Ticket)) - the engine checks it again and saves it."
    [void](Write-EpsAuditEvent -ConnectionString $cs -Action 'support.setting' -Actor $actor -Target "Setting|$key" -Reason "$($b.reason)" -Outcome 'ok' -OutcomeText "queued, request $($sx.RequestId)" -After @{ value = "$($v.Value)"; requestId = "$($sx.RequestId)"; requestedBy = "$($sx.RequestedBy)"; ticket = "$($sx.Ticket)" } -CorrelationId $Correlation)
    $res
}

function Confirm-EpsAppSupportChange {
    <# 2.1.121 SUPPORT-CHANGE-SIGNED-1 point 5 at the door: the call's signed change request (Context.Signed, from the header)
       against THIS call (Context.Path + the exact body bytes), this install's environment, the install's recorded support level
       for THIS Support app. -> @{ None } (no signed request) | @{ Ok = $false; Status; Code; Reason } | @{ Ok = $true; Call;
       Inner; Evidence; RequestId; Ticket; RequestedBy }. The caller gets the fixed code only; the reason goes to the audit. #>
    param([Parameter(Mandatory)]$Context)
    if (-not $Context.Signed) { return @{ None = $true; Ok = $false } }
    $cs = $Context.Ctx.ConnectionString
    $status = @{ keyId = 401; signature = 401; expired = 401; scope = 403; consent = 403; schema = 400; target = 400; body = 400; ticket = 400; replay = 409; unread = 503 }
    $call = Get-EpsSupportChangeCall -Path "$($Context.Path)" -BodyBytes $Context.BodyBytes
    if (-not $call.Ok) { return @{ Ok = $false; Status = 400; Code = 'target'; Reason = $call.Reason } }
    $con = Get-EpsSupportSettableState -ConnectionString $cs
    # 2.1.122 SUPPORT-CHANGE-SIGNED-1 point 5: the door binds the environment AND the install id (the licence pull's GUID)
    $ins = Get-EpsAppSupportChangeInstall -ConnectionString $cs
    $v = Test-EpsSupportChangeRequest -Signed $Context.Signed -Install $ins -Call $call -BodyBytes $Context.BodyBytes -ConsentLevel "$($con.ConsentLevel)" -ConsentAppId "$($con.ConsentAppId)" -CallerAppId "$($Context.AppId)" -Stage door
    if (-not $v.Ok) { return @{ Ok = $false; Status = $(if ($status.ContainsKey("$($v.Refused)")) { $status["$($v.Refused)"] } else { 400 }); Code = "$($v.Refused)"; Reason = $v.Reason; RequestId = $v.RequestId; RequestedBy = $v.RequestedBy; Ticket = $v.Ticket } }
    # ... and, last (the rule's order), the one use: a requestId or nonce already in eps.SupportChangeUse is a replay - refused
    # HERE, nothing queued. READ-ONLY: the one use itself is recorded by the engine with the apply (point 6 d), which checks again.
    $used = Test-EpsAppSupportChangeUsed -ConnectionString $cs -RequestId ([guid]$v.RequestId) -Nonce "$($v.Nonce)"
    if ($used -ne 'free') {
        $code = if ($used -eq 'replay') { 'replay' } else { 'unread' }
        $why = if ($used -eq 'replay') { "request $($v.RequestId) (or its nonce) was used already" } else { 'the one-use journal could not be read - nothing is queued' }
        return @{ Ok = $false; Status = $status[$code]; Code = $code; Reason = $why; RequestId = $v.RequestId; RequestedBy = $v.RequestedBy; Ticket = $v.Ticket }
    }
    $inner = Get-EpsSupportChangeInner -Call $call
    if (-not $inner.Ok) { return @{ Ok = $false; Status = 400; Code = 'target'; Reason = $inner.Reason; RequestId = $v.RequestId; RequestedBy = $v.RequestedBy; Ticket = $v.Ticket } }
    @{ Ok = $true; Call = $call; Inner = $inner; RequestId = $v.RequestId; Ticket = $v.Ticket; RequestedBy = $v.RequestedBy
       Evidence = (New-EpsSupportChangeEvidence -Path "$($Context.Path)" -BodyBytes $Context.BodyBytes -Signed $Context.Signed) }
}

# 2.1.122 SUPPORT-CHANGE-SIGNED-1 point 5 at the door: the web app's two narrow READS (sql/eps-grants.json eps_web): a column-only
# SELECT on eps.LicensePull (Id, InstallId) - never the licence token; EXECUTE on the read-only eps.GetSupportChangeUsed - no right
# on eps.SupportChangeUse itself
$script:EpsAppInstallIdSql = 'SELECT TOP (1) LOWER(LTRIM(RTRIM(InstallId))) FROM eps.LicensePull WHERE Id = 1'
$script:EpsAppSupportUseSql = 'EXEC eps.GetSupportChangeUsed @RequestId = @r, @Nonce = @n'

function Get-EpsAppSupportChangeInstall {
    <# The install a signed change request must name, as the web app reads it: the environment id from Invardia's support answer
       (Get-EpsSupportChangeInstall -EnvironmentOnly) and the install id = the licence pull's GUID - the SAME value the engine
       binds (Get-EpsSupportChangeInstall). A part that cannot be read is '' (the request is then refused 'scope').
       -Sql { param($q) } = seam. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Sql)
    $ins = Get-EpsSupportChangeInstall -ConnectionString $ConnectionString -EnvironmentOnly
    if (-not $Sql) { $Sql = { param($q) Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $q } }
    $iidSql = $script:EpsAppInstallIdSql
    $iid = try { "$(& $Sql $iidSql)".Trim().ToLowerInvariant() } catch { '' }
    $g = [guid]::Empty; if ($iid.Length -ne 36 -or -not [guid]::TryParse($iid, [ref]$g)) { $iid = '' }
    $ins['installId'] = $iid
    $ins
}

function Test-EpsAppSupportChangeUsed {
    <# The door's READ-ONLY one-use pre-check: 'free' | 'replay' | 'unread' (Test-EpsSupportChangeUsed's answer, over the web
       app's column-only read). -Sql { param($q, $p) } = seam. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RequestId, [Parameter(Mandatory)][AllowEmptyString()][string]$Nonce, [scriptblock]$Sql)
    # a GetNewClosure block has its own script scope: the query text travels as a local
    $useSql = $script:EpsAppSupportUseSql
    if (-not $Sql) { $Sql = { param($q, $p) Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query $q }.GetNewClosure() }
    $seam = $Sql
    Test-EpsSupportChangeUsed -RequestId $RequestId -Nonce $Nonce -Sql { param($q, $p) & $seam $useSql $p }.GetNewClosure()
}

function Submit-EpsAppSupportChange {
    <# 2.1.121: the ONE Config request for a checked Support change (or a close): the derived request as its Scope, the signed
       request + the received body bytes as its evidence (never a token). The database stamps its receipt time. -> 202 #>
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Check, [string]$Text)
    $q = @{ Ctx = $Context.Ctx; Correlation = $Context.Correlation; Body = @{ reason = "$($Check.Inner.Body.reason)" }
            Caller = @{ identity = $Context.Caller.identity; evidence = $Check.Evidence; verifiedAtUtc = [datetime]::UtcNow } }
    $rid = New-EpsSignedJobRequest -Ctx $q -Job 'Config' -Mode 'Apply' -Scope ([ordered]@{ method = $Check.Inner.Method; path = $Check.Inner.Path; body = $Check.Inner.Body })
    New-EpsWebResponse -Status 202 -Body @{ ok = $true; queued = $true; requestId = "$rid"; text = $Text }
}

function Invoke-EpsAppSupportSession {
    <# POST /api/app/support/session { op: 'close', reason } (2.1.121 SUPPORT-CHANGE-SIGNED-1 point 1): the Support app ENDS the
       open support session. It only reduces access, so it needs no signed request; it is audited, and a body with any other field
       (or another op) is refused - a session is opened only by Invardia's own record. The engine ends it (one Config request). #>
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][guid]$Correlation, [Parameter(Mandatory)][scriptblock]$Deny)
    $actor = $Context.Caller.identity; $cs = $Context.Ctx.ConnectionString
    $call = Get-EpsSupportChangeCall -Path "$($Context.Path)" -BodyBytes $Context.BodyBytes
    if (-not $call.Ok -or -not $call.Close) {
        $why = if ($call.Ok) { 'only a close' } else { $call.Reason }
        [void](Write-EpsAuditEvent -ConnectionString $cs -Action 'support.session.close' -Actor $actor -Target 'SupportEvent' -Outcome 'refused' -OutcomeText $why -CorrelationId $Correlation)
        return (& $Deny 400 'refused' "support session: $why" $actor)
    }
    if ($Context.Signed) {
        # a signed close is checked like any signed change (it may only end the session)
        $sx = Confirm-EpsAppSupportChange -Context $Context
        if (-not $sx.Ok) { $res = & $Deny $sx.Status 'refused' "support session close: $($sx.Code) - $($sx.Reason)" $actor; $res.Body.code = $sx.Code; return $res }
    } else {
        $inner = Get-EpsSupportChangeInner -Call $call
        $sx = @{ Ok = $true; Inner = $inner; Evidence = (New-EpsSupportChangeEvidence -Path "$($Context.Path)" -BodyBytes $Context.BodyBytes -Close) }
    }
    $res = Submit-EpsAppSupportChange -Context $Context -Check $sx -Text 'Queued: the support session is closed by the engine.'
    [void](Write-EpsAuditEvent -ConnectionString $cs -Action 'support.session.close' -Actor $actor -Target 'SupportEvent' -Reason "$($call.Text)" -Outcome 'ok' -OutcomeText "queued, request $($res.Body.requestId)" -After @{ signed = [bool]$Context.Signed; requestId = "$($sx.RequestId)"; requestedBy = "$($sx.RequestedBy)" } -CorrelationId $Correlation)
    $res
}

# 2.1.140 review A (round 2): the door's SUPPORT-CHANGE line (stage=intake) also goes to the web app's console - the sentence on the
# line before it, as the Config loop writes the apply line - so Invardia's tool finds the intake in the install's console log
# (Select-InvardiaSupportChangeLines). A test replaces the writer.
# review A round 3: a refused request's raw body values reach this sentence before their shape is checked - every control
# character becomes a space, so no value can start a second (forged SUPPORT-CHANGE) line in the console log
$script:EpsAppSupportConsole = { param([string]$Message) Write-Host ($Message -replace '\p{Cc}', ' ') }

function Invoke-EpsAppSupportAccess {
    <# POST /api/app/support/access { principal, principalType, role, scope [, reason] } (2.1.140 SUPPORT-ADD-PERSON-1, owner decision
       5fc9dae0): Invardia support ADDS an existing person of this tenant with a role (or raises it). Only with Invardia's signed
       change request (action access-add, target = the body's four fields) - checked as every signed change (Confirm-EpsAppSupportChange:
       key, install, ticket, 15 minutes, once; the recorded level must be 'setup') - and only inside an open support session for the
       SAME ticket. Then ONE Config request; the ENGINE checks it all again, reads the person in Entra and writes with the Access
       page's own statement. The caller gets the fixed code and a SUPPORT-CHANGE line; the audit (support.access.add) the reason. #>
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][guid]$Correlation, [Parameter(Mandatory)][scriptblock]$Deny)
    $b = $Context.Body; $actor = $Context.Caller.identity; $cs = $Context.Ctx.ConnectionString
    $who = "$(if ($b) { $b.principal })"; $role = "$(if ($b) { $b.role })"
    $refuse = { param([int]$status, [string]$code, [string]$text, [string]$rid)
        [void](Write-EpsAuditEvent -ConnectionString $cs -Action 'support.access.add' -Actor $actor -Target "WebAccess|$who" -Reason "$(if ($b) { $b.reason })" -Outcome 'refused' -OutcomeText "$code - $text" -After @{ role = $role; requestId = $rid } -CorrelationId $Correlation)
        $res = & $Deny $status 'refused' "support access add: $code - $text" $actor
        $res.Body.code = $code; $res.Body.line = Get-EpsSupportAccessAddLine -Stage door -RequestId $rid -Result refused -Code $code -Principal $who -Role $role
        & $script:EpsAppSupportConsole "Invardia support asked to add $who as $role, ticket $(if ($sx -and "$($sx.Ticket)") { $sx.Ticket } else { 'none' }): refused at the door ($code)."
        & $script:EpsAppSupportConsole "$($res.Body.line)"
        $res }
    if ($why = Test-EpsAppApiSchema -Body $b -Allowed 'principal', 'principalType', 'role', 'scope', 'reason' -Required 'principal', 'principalType', 'role', 'scope') { return (& $refuse 400 'target' $why '') }
    $sx = Confirm-EpsAppSupportChange -Context $Context
    if ($sx.None) { return (& $refuse 409 'proof' $script:EpsAppNoProofText '') }
    if (-not $sx.Ok) { return (& $refuse $sx.Status "$($sx.Code)" "$($sx.Reason)" "$($sx.RequestId)") }
    # SUPPORT-ADD-PERSON-1 point 3: the level 'setup' (checked above too), an open session, the SAME ticket as the signed request
    $st = Get-EpsSupportSettableState -ConnectionString $cs
    if ($sw = Test-EpsSupportAccessAddSession -ConsentLevel "$($st.ConsentLevel)" -Session $st.Session -Ticket "$($sx.Ticket)") { return (& $refuse 403 $(if ($sw -match 'support level') { 'consent' } else { 'session' }) $sw "$($sx.RequestId)") }
    $res = Submit-EpsAppSupportChange -Context $Context -Check $sx -Text "Queued: Invardia support adds $who as $role (ticket $($sx.Ticket)) - the engine checks it again and writes it."
    $res.Body.line = Get-EpsSupportAccessAddLine -Stage door -RequestId "$($sx.RequestId)" -Result queued -Principal $who -Role $role
    & $script:EpsAppSupportConsole "Invardia support asks to add $who as $role, ticket $($sx.Ticket): queued - the engine checks it again and writes it."
    & $script:EpsAppSupportConsole "$($res.Body.line)"
    [void](Write-EpsAuditEvent -ConnectionString $cs -Action 'support.access.add' -Actor $actor -Target "WebAccess|$who" -Reason "$(if ($b) { $b.reason })" -Outcome 'ok' -OutcomeText "queued, request $($sx.RequestId)" -After @{ role = $role; principalType = "$($b.principalType)"; requestId = "$($sx.RequestId)"; requestedBy = "$($sx.RequestedBy)"; ticket = "$($sx.Ticket)"; jobRequest = "$($res.Body.requestId)" } -CorrelationId $Correlation)
    $res
}

function Invoke-EpsAppProposal {
    <# POST /api/app/proposals { method, path, body, reason } (§12.31 tier 2, PEOPLE-API-APPROVAL-1): an Admin application
       PROPOSES a grant (maker); it is staged in the commit queue and a PERSON commits it (checker) - never the app. Only a
       route whose change the queue can stage (the tagging configuration) takes a proposal; any other is refused. #>
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][guid]$Correlation, [Parameter(Mandatory)][scriptblock]$Deny)
    $b = $Context.Body; $actor = $Context.Caller.identity; $cs = $Context.Ctx.ConnectionString
    if ($why = Test-EpsAppApiSchema -Body $b -Allowed 'method', 'path', 'body', 'reason' -Required 'method', 'path') { return (& $Deny 400 $why $why $actor) }
    $pm = "$($b.method)".ToUpperInvariant(); $pp = "$($b.path)"
    if ($pm -notin 'POST', 'PUT', 'DELETE' -or $pp -notmatch '^/api/[A-Za-z0-9/_.%-]{1,300}$' -or $pp -like '/api/app/*') { return (& $Deny 400 'method and path of one change' "bad method/path '$pm $pp'" $actor) }
    $route = $null; $m = $null
    foreach ($r in Get-EpsWebRoutes) { if ($r.Method -eq $pm -and $pp -match $r.Pattern) { $route = $r; $m = $Matches; break } }
    if (-not $route) { return (& $Deny 404 'no such change' "no route for $pm $pp" $actor) }
    $tier = Get-EpsApiTier -Action $route.Action -Method $pm
    if ($tier -ne 'grant') { return (& $Deny 403 "not a proposal: this change is tier $tier$(if ($tier -eq 'setting') { ' (use settings/import)' })" "tier $tier on $pm $pp" $actor) }
    if (-not $route.Stage) { return (& $Deny 403 'a person makes this change in the app (it cannot be proposed yet)' "no Stage for $($route.Action)" $actor) }
    if ($route.Pro -and ($pd = Test-EpsProGate -ConnectionString $cs -Feature "$($route.Pro)")) { return $pd }
    $inner = if ($b.body -is [System.Management.Automation.PSCustomObject]) { $b.body.PSObject.Copy() } else { [pscustomobject]@{} }
    $inner | Add-Member -NotePropertyName reason -NotePropertyValue "$($b.reason)" -Force
    $c2 = $Context.Clone(); $c2.Body = $inner
    $st = & $route.Stage $c2 $m
    if ($st.Refusal) { $st.Refusal.Remove('Audit'); return $st.Refusal }
    $pid0 = Add-EpsPendingChange -ConnectionString $cs -Stage $st -Action $route.Action -Method $pm -Path $pp -Body $inner -By $actor
    [void](Write-EpsAuditEvent -ConnectionString $cs -Action 'queue.stage' -Actor $actor -Target "PendingChange|$pid0 ($($st.Entity) $($st.Key))" -Reason "$($b.reason)" -After @{ op = $st.Op; summary = $st.Summary; proposedBy = 'application' } -CorrelationId $Correlation)
    New-EpsWebResponse -Status 202 -Body @{ ok = $true; staged = $true; pendingId = $pid0; text = "Proposed (#$pid0): $($st.Summary). A person commits it on the Commit queue page; the application never does." }
}
