# EntraPolicySuite -- the ONE place that creates what Get started's last steps need (V1-PARITY P7 / P8 / P9, DESIGN §5.10):
# the authentication strengths, the denied-countries and trusted named locations, the break-glass accounts - and the daily
# job that keeps the Azure service tags as named locations (v1's EntraNamedLocations_AzureNetworkServiceTags.ps1).
#
#   Owner 2026-11-03 "Check + create on approval"; 2026-11-05 "solution must be min 1:1 on pair with the old eps script
#   solution" and "it is always 100% opeator controlled": Invoke-EpsOnboardChange runs only from a SuperAdmin's signed
#   request (the four POST /api/onboarding/<action> routes, Apply = Engine, a reason) - plans again from the tenant,
#   writes, reads each change back and journals it. The ONE thing here that runs on a schedule is the service-tag job -
#   as v1's VisualCron job did, daily, only when the operator switched it on (NamedLocations.Enabled), and it writes ONLY
#   named locations whose name starts 'Azure.Network.ServiceTag.' (v1's prefix).
#
# Loaded by the ENGINE only (tools/eps-engine/job-entry.ps1): the web app never loads this file. tests/Test-EpsOnboardWrite.ps1
# and tests/Test-EpsNoCaWrite.ps1 pin every write in it.

Set-StrictMode -Off

function New-EpsBreakGlassPassword {
    # v1's Generate-SecurePassword (16 characters from its set), from a cryptographic source, with every character class
    # (Entra's complexity rule). Never logged, stored, journaled or returned to anyone but the one POST.
    $set = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+[]{}|;:,.<>?'
    while ($true) {
        $p = -join (1..16 | ForEach-Object { $set[[System.Security.Cryptography.RandomNumberGenerator]::GetInt32($set.Length)] })
        if ($p -cmatch '[a-z]' -and $p -cmatch '[A-Z]' -and $p -match '\d' -and $p -match '[^A-Za-z0-9]') { return $p }
    }
}

function Read-EpsOnboardWriteState {
    # the tenant as it is NOW, in Get-EpsOnboardPlan's state shape (Graph GETs only)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Action, [hashtable]$Settings = @{})
    $d = Get-EpsOnboardingDefaults; $cat = Get-EpsCaTemplateCatalog
    $s = @{}
    if ($Action -eq 'strengths') {
        $sp = Invoke-EpsOnboardingGraph -Path 'policies/authenticationStrengthPolicies?$filter=policyType eq ''custom''' -All
        $s.Strengths = @{}
        foreach ($k in (Get-EpsCustomStrengthKeys -Defaults $d)) {   # 2.1.152 PASSKEY-1: the passkey strengths too
            $nm = Get-EpsStrengthName -Key $k -Settings $Settings -Defaults $d -Catalog $cat
            $hit = if ($sp.Ok) { @($sp.Value | Where-Object { "$($_.displayName)" -eq $nm })[0] }
            $s.Strengths[$k] = @{ Found = $(if (-not $sp.Ok) { $null } else { [bool]$hit }); Id = $(if ($hit) { "$($hit.id)" }); Error = $sp.Error }
        }
    }
    if ($Action -in 'deniedcountries', 'trusted') {
        # inline GET (Test-EpsNoCaWrite: a Conditional Access URL stands only as the -Path of an Invoke-EpsGraph read)
        $nl = try { @{ Ok = $true; Value = @(Invoke-EpsGraph -Path 'identity/conditionalAccess/namedLocations' -All) } } catch { @{ Ok = $false; Error = (("$($_.Exception.Message)" -split '->')[-1]).Trim() } }
        if ($nl.Ok) {
            $s.Locations = @{}
            foreach ($l in $nl.Value) {
                $type = if ("$($l.'@odata.type')" -match 'ipNamedLocation') { 'ip' } elseif ("$($l.'@odata.type')" -match 'countryNamedLocation') { 'country' } else { 'other' }
                $s.Locations["$($l.displayName)".ToLowerInvariant()] = @{ Id = "$($l.id)"; Name = "$($l.displayName)"; Type = $type; IsTrusted = [bool]$l.isTrusted; Ranges = @($l.ipRanges | ForEach-Object { "$($_.cidrAddress)" }) }
            }
            $dn = "$($Settings[$d.deniedCountries.setting])".Trim(); if (-not $dn) { $dn = "$($cat.namedLocationDefaults.DeniedCountries)" }
            $den = @($nl.Value | Where-Object { "$($_.displayName)" -eq $dn })[0]
            $s.Denied = if ($den) { @{ Found = $true; Id = "$($den.id)"; Countries = @($den.countriesAndRegions | ForEach-Object { "$_" }); IncludeUnknown = [bool]$den.includeUnknownCountriesAndRegions } } else { @{ Found = $false } }
        } else { $s.Denied = @{ Found = $null; Error = $nl.Error }; $s.Locations = $null; $s.LocationsError = $nl.Error }
    }
    if ($Action -eq 'breakglass') {
        $s.Accounts = @(foreach ($a in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT UserPrincipalName, DisplayName FROM eps.BreakGlassAccount WHERE Directory = 'Entra' AND Enabled = 1 ORDER BY UserPrincipalName")) {
            $upn = "$($a.UserPrincipalName)"
            $u = Invoke-EpsOnboardingGraph -Path "users/$([uri]::EscapeDataString($upn))?`$select=id,userPrincipalName"
            @{ Upn = $upn; DisplayName = $(if ($a.DisplayName -isnot [DBNull]) { "$($a.DisplayName)" }); Found = $(if ($u.Ok) { $true } elseif ($u.Error -match '(?i)404|not ?found|Request_ResourceNotFound|does not exist') { $false } else { $null }) }
        })
    }
    $s
}

# 2.1.135 (support fix 47cd165a, SUP-2026-01071): a named location just created or changed is not readable at once - the engine
# read the list back too early, found nothing, and reported a failure for a location it HAD made. Now the create's reply (its id)
# is kept and namedLocations/<id> is read every 5 s for up to 60 s, a 404 meaning "not there yet" (as Wait-EpsCaLivePolicy does
# for a policy). A write Graph accepted is never reported as "not changed": on the timeout it is "created / changed, could not be
# confirmed yet (id ...)" and it is journaled all the same.
$script:EpsNamedLocationWaitSeconds = 60
$script:EpsNamedLocationStepSeconds = 5
function Wait-EpsNamedLocationLive {
    <# ENGINE (GET only). namedLocations/<-Id> read until it is there and -Until passes (a lagging read may still show the old body),
       at most $script:EpsNamedLocationWaitSeconds. -> @{ Location (the last read, or $null); Confirmed } #>
    param([Parameter(Mandatory)][string]$Id, [scriptblock]$Until)
    $sw = [Diagnostics.Stopwatch]::StartNew(); $last = $null
    while ($true) {
        $l = try { Invoke-EpsGraph -Path "identity/conditionalAccess/namedLocations/$Id" } catch { if ("$($_.Exception.Message)" -match '(?i)-> 404|ResourceNotFound|Request_ResourceNotFound') { $null } else { throw } }
        if ($l -and "$($l.id)") { $last = $l; if (-not $Until -or (& $Until $l)) { return @{ Location = $l; Confirmed = $true } } }
        if ($sw.Elapsed.TotalSeconds -ge $script:EpsNamedLocationWaitSeconds) { return @{ Location = $last; Confirmed = $false } }
        Start-Sleep -Seconds $script:EpsNamedLocationStepSeconds
    }
}
function Get-EpsNamedLocationCreatedId {
    # PURE. The id in a create's reply; $null when the reply carries none (then the caller finds it by its name, read back)
    param($Reply)
    $id = if ($Reply -is [System.Collections.IDictionary]) { "$($Reply['id'])" } elseif ($Reply) { "$($Reply.id)" } else { '' }
    if ($id -match '^[0-9a-fA-F-]{36}$') { $id } else { $null }
}
function Resolve-EpsNamedLocationCreated {
    # ENGINE. After a create Graph accepted: the id from its reply (else the list by name, waited for like the id), then the wait.
    # -> @{ Id; Location; Confirmed }
    param($Reply, [Parameter(Mandatory)][string]$Name, [scriptblock]$Until, [switch]$CaseSensitive)
    $id = Get-EpsNamedLocationCreatedId $Reply
    if (-not $id) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while (-not $id) {
            $hit = @(Invoke-EpsGraph -Path 'identity/conditionalAccess/namedLocations' -All | Where-Object { if ($CaseSensitive) { "$($_.displayName)" -ceq $Name } else { "$($_.displayName)" -eq $Name } })
            if ($hit.Count -eq 1) { $id = "$($hit[0].id)"; break }
            if ($hit.Count -gt 1) { throw "read back: $($hit.Count) named locations with this name" }
            if ($sw.Elapsed.TotalSeconds -ge $script:EpsNamedLocationWaitSeconds) { return @{ Id = $null; Location = $null; Confirmed = $false } }
            Start-Sleep -Seconds $script:EpsNamedLocationStepSeconds
        }
    }
    $w = Wait-EpsNamedLocationLive -Id $id -Until $Until
    @{ Id = $id; Location = $w.Location; Confirmed = $w.Confirmed }
}

function Get-EpsStrengthRefusedText {
    # PURE. 2.1.156: Microsoft Graph lists Policy.ReadWrite.ConditionalAccess (the engine holds it) as enough for every write of an
    # authentication strength; where a tenant refuses it all the same, the one right that also covers it is given by name
    ' (Microsoft refused it with the rights the engine has. A Global Administrator can give it one more right: .\Grant-EpsEnginePermissions.ps1 -GraphPermission Policy.ReadWrite.AuthenticationMethod - then do this again, and take the right away with the same command and -Remove)'
}

function Invoke-EpsOnboardChangeItems {
    # the writes of ONE plan, each read back; returns the items with result / readback. The four kinds of write here and
    # nowhere else (Test-EpsOnboardWrite pins them): a strength (+ its FIDO2 key models), a named location made or set, a
    # break-glass user made.
    param([Parameter(Mandatory)]$Plan, [scriptblock]$Log = { param($l, $m) })
    $done = [System.Collections.Generic.List[object]]::new()
    foreach ($it in @($Plan.items)) {
        $r = @{ name = $it.name; do = $it.do; detail = $it.detail; result = 'skipped' }
        if ($it.do -in 'skip', 'refused') { $done.Add($r); continue }
        try {
            switch ($Plan.action) {
                'strengths' {
                    # SHOWN-LATER-1 (2.1.159): accepted = made (its id is in the answer); what Microsoft does not show at once is read again, then said as not shown yet
                    $want = @($it.body.allowedCombinations | Sort-Object); $lagS = $false
                    $mk0 = Invoke-EpsGraph -Method POST -Path 'policies/authenticationStrengthPolicies' -Body $it.body
                    $ws = Wait-EpsWriteShows -Read { , @(Invoke-EpsGraph -Path "policies/authenticationStrengthPolicies?`$filter=policyType eq 'custom'" -All | Where-Object { "$($_.displayName)" -eq "$($it.body.displayName)" }) } -Shown { param($x) @($x).Count -gt 1 -or (@($x).Count -eq 1 -and (@(@($x)[0].allowedCombinations | ForEach-Object { "$_" } | Sort-Object) -join ',') -eq ($want -join ',')) } -StillOld { param($x) -not @($x).Count }
                    $back = @($ws.Value)
                    if ($back.Count -gt 1) { throw "there are $($back.Count) strengths with this name now - keep one and delete the others in Microsoft Entra" }
                    $sid = if ($back.Count) { "$($back[0].id)" } else { "$($mk0.id)" }; if (-not $ws.Shown) { $lagS = $true }
                    if (-not $sid) { throw 'Microsoft took the new strength but did not say its id - check again in a few minutes' }
                    $r.after = @{ id = $sid; allowedCombinations = $want }
                    # it is there, but not as it was made: said, with what Microsoft shows
                    if ($ws.Differs) { $fnd = @(@($back[0].allowedCombinations) | ForEach-Object { "$_" }); $r.after.allowedCombinations = $fnd; throw "it was made, but Microsoft shows other sign-in methods in it: $(if ($fnd.Count) { $fnd -join ', ' } else { 'none' }). Check it in Microsoft Entra" }
                    if ($it.extra) {
                        # v1's 11 FIDO2 key models (E-CM L276-293)
                        [void](Invoke-EpsGraph -Method POST -Path "policies/authenticationStrengthPolicies/$sid/combinationConfigurations" -Body $it.extra)
                        $agOf = { param($x) @(@($x) | ForEach-Object { @($_.allowedAAGUIDs) } | ForEach-Object { "$_".ToLowerInvariant() } | Sort-Object -Unique) }
                        $wk = Wait-EpsWriteShows -Read { , @(Invoke-EpsGraph -Path "policies/authenticationStrengthPolicies/$sid/combinationConfigurations" -All) } -Shown { param($x) $ag0 = @(& $agOf $x); -not @($it.extra.allowedAAGUIDs | Where-Object { $ag0 -notcontains "$_".ToLowerInvariant() }).Count } -StillOld { param($x) -not @(& $agOf $x).Count }
                        if ($wk.Shown -or $wk.Differs) { $r.after.fido2KeyModels = @(& $agOf $wk.Value).Count } else { $lagS = $true; $r.after.fido2KeyModels = @($it.extra.allowedAAGUIDs).Count }
                        if ($wk.Differs) { throw "it was made, but Microsoft shows $($r.after.fido2KeyModels) of its $(@($it.extra.allowedAAGUIDs).Count) security key models. Check it in Microsoft Entra" }
                    }
                    if ($lagS) { $r.unconfirmed = $true; $r.note = $script:EpsNotShownText; $r.after.shown = $false }
                    $r.result = 'done'
                }
                { $_ -in 'deniedcountries', 'trusted' } {
                    # 2.1.135 (support fix 47cd165a): the read back waits for the location (404 = not there yet), up to 60 s
                    $want = $it.body
                    $as = { param($l) if ($want.countriesAndRegions) { -not @($want.countriesAndRegions | Where-Object { @($l.countriesAndRegions) -notcontains $_ }).Count } else { @($l.ipRanges).Count -eq @($want.ipRanges).Count -and [bool]$l.isTrusted -eq [bool]$want.isTrusted } }   # (no GetNewClosure: it would not see the engine's functions; $want reaches it by scope)
                    if ($it.do -eq 'create') {
                        $cr = Invoke-EpsGraph -Method POST -Path 'identity/conditionalAccess/namedLocations' -Body $it.body
                        # a read that fails AFTER the accepted write is "not confirmed yet", never a failure of the write
                        $w = try { Resolve-EpsNamedLocationCreated -Reply $cr -Name "$($it.body.displayName)" -Until $as } catch { @{ Id = (Get-EpsNamedLocationCreatedId $cr); Confirmed = $false } }
                        $wid = $w.Id
                    } else {
                        [void](Invoke-EpsGraph -Method PATCH -Path "identity/conditionalAccess/namedLocations/$($it.id)" -Body $it.body)
                        $w = try { Wait-EpsNamedLocationLive -Id "$($it.id)" -Until $as } catch { @{ Confirmed = $false } }
                        $wid = "$($it.id)"
                    }
                    if (-not $w.Confirmed) {
                        # the write was accepted: never "not changed" - done, not confirmed yet, and journaled (no `continue` here: inside a
                        # switch it would end only the switch)
                        $r.unconfirmed = $true
                        $r.note = "$(if ($it.do -eq 'create') { 'created' } else { 'changed' }), could not be confirmed yet$(if ($wid) { " (id $wid)" }) - Entra shows it within minutes"
                        $r.after = @{ id = $wid; confirmed = $false }
                    } else {
                        $l = $w.Location
                        if ($it.body.countriesAndRegions) {
                            $miss = @($it.body.countriesAndRegions | Where-Object { @($l.countriesAndRegions) -notcontains $_ })
                            if ($miss.Count) { throw "read back: $($miss -join ', ') not in it" }
                            $r.after = @{ id = "$($l.id)"; countries = @($l.countriesAndRegions).Count; includeUnknown = [bool]$l.includeUnknownCountriesAndRegions }
                        } else {
                            $n = @($l.ipRanges).Count
                            if ($n -ne @($it.body.ipRanges).Count -or [bool]$l.isTrusted -ne [bool]$it.body.isTrusted) { throw "read back: $n range(s), $(if ($l.isTrusted) { 'trusted' } else { 'not trusted' })" }
                            $r.after = @{ id = "$($l.id)"; ranges = $n; isTrusted = [bool]$l.isTrusted }
                        }
                    }
                    $r.result = 'done'
                }
                'breakglass' {
                    # E-CM L197-209 (EntraUser -Create): forceChangePasswordNextSignIn, the password only in this request
                    $body = [ordered]@{}; foreach ($k in $it.body.Keys) { $body[$k] = $it.body[$k] }
                    $body.passwordProfile = [ordered]@{ forceChangePasswordNextSignIn = $true; password = (New-EpsBreakGlassPassword) }
                    # SEC-02-GRAPH (2.0.99): User.ReadWrite.All is held only while a feature that writes users is on - a create
                    # refused for that says the right and the grant line, never a bare 403
                    $mkU = $null
                    try { $mkU = Invoke-EpsGraph -Method POST -Path 'users' -Body $body }
                    catch { if ("$($_.Exception.Message)" -match '-> 403|Authorization_RequestDenied|Insufficient privileges') { throw 'the engine may not create users now - it holds User.ReadWrite.All only while user tagging, the tamper monitor or (Pro) the stale identity clean-up''s disable action is on. Grant it once with Grant-EpsEnginePermissions -GraphPermission User.ReadWrite.All (a Global Administrator), then run this again' }; throw }
                    $body.passwordProfile = $null; $body = $null
                    # SHOWN-LATER-1: the account was made (its id is in the answer); not shown at once = read again
                    $ws = Wait-EpsWriteShows -Read { Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString("$($it.body.userPrincipalName)"))?`$select=id,userPrincipalName,accountEnabled" } -Shown { param($x) "$($x.id)" -and $x.accountEnabled } -StillOld { param($x) -not "$($x.id)" }
                    $u = if ($ws.Shown -or $ws.Differs) { $ws.Value } else { $mkU }
                    if (-not $u -or -not "$($u.id)") { throw 'Microsoft does not show the new account yet - check again in a few minutes' }
                    $r.after = @{ id = "$($u.id)"; accountEnabled = -not $ws.Differs }
                    # a break-glass account that cannot sign in is no break-glass account: never said as made
                    if ($ws.Differs) { throw 'the account was made, but Microsoft shows it as disabled, so nobody can sign in with it. Enable it in Microsoft Entra and find out what disabled it' }
                    if (-not $ws.Shown) { $r.unconfirmed = $true; $r.note = $script:EpsNotShownText; $r.after.shown = $false }
                    $r.result = 'done'
                }
            }
        } catch {
            $r.result = 'failed'; $r.error = $(if ("$($_.Exception.Message)" -match '^the engine may not create users now') { "$($_.Exception.Message)" } else { (("$($_.Exception.Message)" -split '->')[-1]).Trim() })
            if ($r.error -match '(?i)403|Authorization_RequestDenied|privilege') { $r.error += $(if ($Plan.action -eq 'strengths') { Get-EpsStrengthRefusedText } else { " (the engine needs $(if ($Plan.action -eq 'breakglass') { 'User.ReadWrite.All' } else { 'Policy.ReadWrite.ConditionalAccess' }) - run the install again to grant it)" }) }
        }
        & $Log $(if ($r.result -eq 'failed' -or $r.unconfirmed) { 'Warning' } else { 'Info' }) "  $($Plan.action) $($it.do) $($it.name): $($r.result)$(if ($r.error) { " - $($r.error)" })$(if ($r.note) { " - $($r.note)" })"
        $done.Add($r)
    }
    , @($done)
}

function Get-EpsOnboardSettings {
    param([Parameter(Mandatory)][string]$ConnectionString)
    $o = @{}; foreach ($n in 'CA.AuthStrengthFidoName', 'CA.AuthStrengthWhfbName', 'CA.DeniedCountriesLocationName', 'CA.PasskeyDeviceBoundAaguids') { $o[$n] = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $n -Default '')" }
    $o
}

function Invoke-EpsOnboardChange {
    <#
      ONE operator request (the engine runs it from a SuperAdmin's signed request):
        1. the tenant AS IT IS NOW (Graph GETs) - the plan is made again from it
        2. refused when the plan is (nothing to do, not read, a name that is not allowed)
        3. the writes, each read back; one journal row per item done (eps.ConfigChange: AuthenticationStrength,
           NamedLocation or User - a password is never in it)
      Returns @{ Result = ok | partial | refused | failed; Reason; Items; Text }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Action, [string[]]$Names = @(), [hashtable]$Location,
          [Parameter(Mandatory)][string]$Actor, [string]$Reason, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" })
    if ($Action -notin $script:EpsOnboardActions) { return @{ Result = 'refused'; Reason = "'$Action' is not something Get started creates"; Items = @() } }
    $set = Get-EpsOnboardSettings -ConnectionString $ConnectionString
    $state = Read-EpsOnboardWriteState -ConnectionString $ConnectionString -Action $Action -Settings $set
    $plan = Get-EpsOnboardPlan -Action $Action -State $state -Names $Names -Location $Location -Settings $set
    if (-not $plan.ok) { return @{ Result = 'refused'; Reason = $plan.reason; Items = @($plan.items) } }
    & $Log 'Info' "Get started: $Action ($($plan.summary)), requested by $Actor"
    $items = Invoke-EpsOnboardChangeItems -Plan $plan -Log $Log
    # 2.1.131 BG-REUSE-1 (build (1) review A HIGH): a break-glass account Get started has just CREATED (and read back) has its id stored
    # at once, its last known id and any answer dropped - a legitimate creation is never taken for a reused sign-in name
    if ($Action -eq 'breakglass') {
        foreach ($it in @($items | Where-Object { $_.result -in 'done', 'failed' -and $_.after -and "$($_.after.id)" })) {
            try { [void](Set-EpsBreakGlassCreatedId -ConnectionString $ConnectionString -UserPrincipalName "$($it.name)" -ObjectId "$($it.after.id)" -By $Actor) }
            catch { & $Log 'Warning' "  breakglass create $($it.name): the new account's id could not be stored ($((("$($_.Exception.Message)") -split "`n")[0])) - the next check asks whether it is the break-glass account" }
        }
    }
    $ent = switch ($Action) { 'strengths' { 'AuthenticationStrength' } 'breakglass' { 'User' } default { 'NamedLocation' } }
    # (also one that was made and reads back differently: it is there, with what was found)
    foreach ($it in @($items | Where-Object { $_.result -eq 'done' -or ($_.result -eq 'failed' -and $_.after) })) {
        $p = New-EpsJournalParameters -Actor $Actor -Entity $ent -Key "$($it.name)" -Action $(if ($it.do -eq 'create') { 'Create' } else { 'Update' }) -Before $null -After ([ordered]@{ do = $it.do; detail = $it.detail; after = $it.after; reason = $Reason } | ConvertTo-Json -Compress -Depth 5)
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query (Get-EpsJournalSql))
    }
    $failed = @($items | Where-Object { $_.result -eq 'failed' }); $ok = @($items | Where-Object { $_.result -eq 'done' })
    $res = if (-not $failed.Count) { 'ok' } elseif ($ok.Count) { 'partial' } else { 'failed' }
    @{ Result = $res; Reason = (@($failed | ForEach-Object { "$($_.name): $($_.error)" }) -join '; '); Items = @($items)
       Text = "$(@($ok | Where-Object { -not $_.unconfirmed }).Count) done$(if (@($ok | Where-Object { $_.unconfirmed }).Count) { ", $(@($ok | Where-Object { $_.unconfirmed }).Count) accepted ($(@($ok | Where-Object { $_.unconfirmed } | ForEach-Object { "$($_.name) $($_.note)" }) -join '; '))" })$(if ($failed.Count) { ", $($failed.Count) failed: $(@($failed | ForEach-Object { "$($_.name) ($($_.error))" }) -join '; ')" })$(if (@($items | Where-Object { $_.do -eq 'skip' }).Count) { ", $(@($items | Where-Object { $_.do -eq 'skip' }).Count) already there" })$(if ($Action -eq 'breakglass' -and $ok.Count) { '. Set each new account''s password or Temporary Access Pass in Entra, register its FIDO2 key and make it Global Administrator - Entra Policy Suite never shows its password' })." }
}

# ---- UNDO-BACKUP left-over: named locations and authentication strengths put back from a backup ---------------------
# The operator's request (POST /api/backups/ca/{id}/restore-other: SuperAdmin, a reason, applied by the engine): the tenant
# read LIVE, the plan made again (EPS-Backup.ps1 Get-EpsCaObjectRestorePlan: create when missing, the backup's definition
# back when changed, NEVER a delete), a backup of what is touched BEFORE any write (none = nothing written), each write
# read back and journaled. Five more writes, pinned in tests/Test-EpsNoCaWrite.ps1 and tests/Test-EpsOnboardWrite.ps1.

function Restore-EpsCaObjectItems {
    # the writes of ONE object restore plan, each read back - its only caller is Invoke-EpsCaObjectRestore
    param([Parameter(Mandatory)][object[]]$Items, [scriptblock]$Log = { param($l, $m) })
    $done = [System.Collections.Generic.List[object]]::new()
    foreach ($it in @($Items | Where-Object { $_.ok -and $_.action -in 'create', 'patch' })) {
        $r = [ordered]@{ kind = $it.kind; displayName = $it.displayName; action = $it.action; result = 'failed'; text = $null }
        try {
            if ($it.kind -eq 'namedLocation') {
                # 2.1.135 (support fix 47cd165a): the create's reply is kept and the location read by its id until it is as in the backup
                # (404 = not there yet), up to 60 s; a write Graph accepted is never "failed" - on the timeout it is done, not confirmed yet
                $key = (ConvertTo-EpsNamedLocationShape -Location $it.body).key
                $as = { param($l) (ConvertTo-EpsNamedLocationShape -Location $l).key -eq $key }   # (no GetNewClosure: it would not see ConvertTo-EpsNamedLocationShape; $key reaches it by scope)
                if ($it.action -eq 'create') {
                    $cr = Invoke-EpsGraph -Method POST -Path 'identity/conditionalAccess/namedLocations' -Body $it.body
                    $w = try { Resolve-EpsNamedLocationCreated -Reply $cr -Name "$($it.body.displayName)" -Until $as -CaseSensitive } catch { @{ Id = (Get-EpsNamedLocationCreatedId $cr); Confirmed = $false } }
                } else {
                    [void](Invoke-EpsGraph -Method PATCH -Path "identity/conditionalAccess/namedLocations/$($it.currentId)" -Body $it.body)
                    $w = try { Wait-EpsNamedLocationLive -Id "$($it.currentId)" -Until $as } catch { @{ Id = "$($it.currentId)"; Confirmed = $false } }
                    if (-not $w.Id) { $w.Id = "$($it.currentId)" }
                }
                if (-not $w.Confirmed) { $r.unconfirmed = $true; $r.note = "could not be confirmed yet$(if ($w.Id) { " (id $($w.Id))" }) - Entra shows it within minutes" }
            } else {
                $listS = { @(Invoke-EpsGraph -Path "policies/authenticationStrengthPolicies?`$filter=policyType eq 'custom'" -All | Where-Object { "$($_.displayName)" -ceq "$($it.displayName)" }) }
                $was = if ($it.action -ne 'create' -and $it.combinations) { try { @(& $listS)[0] } catch { $null } }   # the methods before the change
                if ($it.action -eq 'create') { [void](Invoke-EpsGraph -Method POST -Path 'policies/authenticationStrengthPolicies' -Body $it.body) }
                else {
                    if ($it.body) { [void](Invoke-EpsGraph -Method PATCH -Path "policies/authenticationStrengthPolicies/$($it.currentId)" -Body $it.body) }
                    if ($it.combinations) { [void](Invoke-EpsGraph -Method POST -Path "policies/authenticationStrengthPolicies/$($it.currentId)/updateAllowedCombinations" -Body @{ allowedCombinations = @($it.combinations) }) }
                }
                # SHOWN-LATER-1 (2.1.159): accepted = done; an old answer is read again, then said as not shown yet
                $want = @(if ($it.action -eq 'create') { $it.body.allowedCombinations } elseif ($it.combinations) { $it.combinations }); $setOf = { param($l) (@($l | ForEach-Object { "$_" } | Sort-Object -Unique) -join ',') }
                $ws = Wait-EpsWriteShows -Read { , @(Invoke-EpsGraph -Path "policies/authenticationStrengthPolicies?`$filter=policyType eq 'custom'" -All | Where-Object { "$($_.displayName)" -ceq "$($it.displayName)" }) } -Shown { param($x) @($x).Count -gt 1 -or (@($x).Count -eq 1 -and (-not $want.Count -or (& $setOf @($x)[0].allowedCombinations) -eq (& $setOf $want))) } -StillOld { param($x) -not @($x).Count -or ($it.action -ne 'create' -and (-not $was -or (& $setOf @($x)[0].allowedCombinations) -eq (& $setOf $was.allowedCombinations))) }
                if ($ws.Differs) { $r.found = $true; throw "it was $(if ($it.action -eq 'create') { 'made again' } else { 'put back' }), but Microsoft shows other sign-in methods in it: $(& $setOf @($ws.Value)[0].allowedCombinations). Check it in Microsoft Entra" }
                if (@($ws.Value).Count -gt 1) { throw "there are $(@($ws.Value).Count) strengths with this name now - keep one and delete the others in Microsoft Entra" }
                if (-not $ws.Shown) { $r.unconfirmed = $true; $r.note = $script:EpsNotShownText }
            }
            $r.result = 'done'; $r.text = $(if ($it.action -eq 'create') { 'made again' } else { 'put back: ' + (@($it.changes) -join '; ') }) + $(if ($r.note) { " - $($r.note)" })
        } catch {
            $r.text = (("$($_.Exception.Message)" -split '->')[-1]).Trim()
            if ($r.text -match '(?i)403|Authorization_RequestDenied|privilege') { $r.text += $(if ($it.kind -eq 'namedLocation') { ' (the engine needs Policy.ReadWrite.ConditionalAccess - run the install again to grant it)' } else { Get-EpsStrengthRefusedText }) }
        }
        & $Log $(if ($r.result -eq 'failed') { 'Warning' } else { 'Info' }) "  restore $($it.kind) $($it.action) $($it.displayName): $($r.result)$(if ($r.result -eq 'failed') { " - $($r.text)" })"
        $done.Add($r)
    }
    , @($done)
}

function Invoke-EpsCaObjectRestore {
    <#
      Puts the picked named locations / authentication strengths of ONE backup back (the operator's request): the tenant
      read LIVE, the plan made again, a backup of what is about to change BEFORE any write, the writes (read back), one
      journal row per item. Returns @{ Result = ok | partial | refused | failed; Reason; Items; Text }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][long]$BackupId, [string[]]$ObjectIds = @(),
          [Parameter(Mandatory)][string]$Actor, [string]$Reason, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" })
    $b = Get-EpsCaObjectBackupItems -ConnectionString $ConnectionString -BackupId $BackupId -ObjectIds $ObjectIds
    if (-not $b) { return @{ Result = 'refused'; Reason = 'no such backup (it may have been removed by the retention)'; Items = @() } }
    if (-not $b.Rows.Count) { return @{ Result = 'refused'; Reason = 'the backup holds none of these named locations or strengths'; Items = @() } }
    $nl = try { @(Invoke-EpsGraph -Path 'identity/conditionalAccess/namedLocations' -All) } catch { return @{ Result = 'failed'; Reason = "the named locations could not be read: $((("$($_.Exception.Message)") -split '->')[-1].Trim())"; Items = @() } }
    $st = try { @(Invoke-EpsGraph -Path 'identity/conditionalAccess/authenticationStrength/policies' -All) } catch { return @{ Result = 'failed'; Reason = "the authentication strengths could not be read: $((("$($_.Exception.Message)") -split '->')[-1].Trim())"; Items = @() } }
    $plan = Get-EpsCaObjectRestorePlan -Backup $b.Rows -Current @{ NamedLocations = $nl; AuthStrengths = $st }
    $todo = @($plan.items | Where-Object { $_.ok -and $_.action -in 'create', 'patch' })
    if (-not $todo.Count) { return @{ Result = 'refused'; Reason = 'nothing to put back: ' + (@($plan.items | ForEach-Object { "$($_.displayName) ($($_.reason))" }) -join '; '); Items = @($plan.items) } }
    # what is about to change, as it is now, stored first (no backup, no change)
    $tl = @($todo | Where-Object { $_.kind -eq 'namedLocation' -and $_.currentId } | ForEach-Object { $id = $_.currentId; @($nl | Where-Object { "$($_.id)" -eq $id })[0] })
    $ts = @($todo | Where-Object { $_.kind -eq 'authStrength' -and $_.currentId } | ForEach-Object { $id = $_.currentId; @($st | Where-Object { "$($_.id)" -eq $id })[0] })
    try { [void](Save-EpsCaBackupSet -ConnectionString $ConnectionString -Kind BeforeChange -NamedLocations $tl -AuthStrengths $ts -TakenBy $Actor -Cause "before the restore of $($todo.Count) named location(s) / strength(s) from backup $BackupId") }
    catch { return @{ Result = 'refused'; Reason = "the backup before the change could not be written ($($_.Exception.Message)) - nothing was changed"; Items = @($plan.items) } }
    & $Log 'Info' "restore from backup $BackupId`: $($todo.Count) named location(s) / strength(s), requested by $Actor"
    $done = Restore-EpsCaObjectItems -Items $todo -Log $Log
    foreach ($d in @($done | Where-Object { $_.result -eq 'done' -or $_.found })) {
        $p = New-EpsJournalParameters -Actor $Actor -Entity $(if ($d.kind -eq 'namedLocation') { 'NamedLocation' } else { 'AuthenticationStrength' }) -Key "$($d.displayName)" -Action $(if ($d.action -eq 'create') { 'Create' } else { 'Update' }) -Before $null -After ([ordered]@{ restoredFrom = $BackupId; do = $d.action; text = $d.text; reason = $Reason } | ConvertTo-Json -Compress)
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query (Get-EpsJournalSql))
    }
    $ok = @($done | Where-Object { $_.result -eq 'done' }); $bad = @($done | Where-Object { $_.result -ne 'done' })
    @{ Result = $(if (-not $bad.Count) { 'ok' } elseif ($ok.Count) { 'partial' } else { 'failed' }); Reason = (@($bad | ForEach-Object { "$($_.displayName): $($_.text)" }) -join '; '); Items = @($done)
       Text = "$($ok.Count) put back$(if (@($plan.items | Where-Object { $_.action -eq 'none' }).Count) { ", $(@($plan.items | Where-Object { $_.action -eq 'none' }).Count) as in the backup already" })$(if ($bad.Count) { ", $($bad.Count) failed: " + (@($bad | ForEach-Object { "$($_.displayName) ($($_.text))" }) -join '; ') })" }
}

# ---- the daily service-tag job (v1's EntraNamedLocations_AzureNetworkServiceTags.ps1, its VisualCron job) --------------
$script:EpsServiceTagApi = '2022-05-01'   # v1's $apiVersion
$script:EpsServiceTagPages = @('https://www.microsoft.com/en-us/download/details.aspx?id=56519', 'https://www.microsoft.com/en-us/download/confirmation.aspx?id=56519')

# 2.1.106 (fix requests ef6bc60b / ac286129, SUP-2026-00961: the first NamedLocations run at a customer-like install failed - the
# published file's bytes were read as "239 187 191 ..." and every tag was skipped, eps-run-0102 unclassified): the file is read
# as text whatever its content type, the download page's link is found also when the page carries it JSON-escaped, and a run
# that could read NO service-tag source is its own catalogue code (eps-src-0105, no-data-source, support) - it writes nothing.
$script:EpsServiceTagUnreadCode = 'eps-src-0105'
# 2.1.109 (fix requests ef6bc60b / ac286129, SUP-2026-00961): a service-tag named location Entra did not take is its own code,
# never eps-run-0102 unclassified. Microsoft's limits for ONE named location (learn.microsoft.com, Conditional Access network
# assignment): at most 2000 IP ranges, and only CIDR masks greater than /8. A tag over a limit is NOT sent (Entra refuses the
# whole location) - the run names the tag, its count and the next step (a smaller, e.g. regional, tag); never split into
# extra named locations (a policy that names the location would silently miss the rest)
$script:EpsNamedLocationWriteCode = 'eps-rule-0106'
$script:EpsNamedLocationMaxRanges = 2000
$script:EpsNamedLocationMinMask = 9

function Test-EpsNamedLocationLimit {
    # PURE. -Prefixes (CIDR text) -> @{ Ok; Kind ('too-large' | 'too-wide' | ''); Reason }
    param([string[]]$Prefixes = @())
    $n = @($Prefixes).Count
    if ($n -gt $script:EpsNamedLocationMaxRanges) { return @{ Ok = $false; Kind = 'too-large'; Reason = "$n IP ranges - one named location holds at most $($script:EpsNamedLocationMaxRanges)" } }
    $wide = @($Prefixes | Where-Object { "$_" -match '/(\d{1,3})$' -and [int]$Matches[1] -lt $script:EpsNamedLocationMinMask })
    if ($wide.Count) { return @{ Ok = $false; Kind = 'too-wide'; Reason = "$($wide.Count) range(s) wider than /8 ($($wide[0])) - a named location takes only masks greater than /8" } }
    @{ Ok = $true; Kind = ''; Reason = '' }
}

function Get-EpsNamedLocationFailKind {
    # PURE. The error text of a failed named-location write ("Graph PATCH ... -> 403: ...", "read back: ...") -> its kind
    param([AllowEmptyString()][string]$Message)
    $m = "$Message"
    if ($m -match '->\s*(\d{3})\b') {
        $s = [int]$Matches[1]
        if ($s -in 401, 403) { return 'permission' }
        if ($s -eq 429) { return 'throttled' }
        if ($s -ge 500) { return 'upstream' }
        return 'refused'
    }
    if ($m -match '^read back') { return 'readback' }
    if ($m -match '(?i)time(d)? ?out') { return 'timeout' }
    'other'
}

function Format-EpsNamedLocationFailReason {
    <# PURE. The failed run's HeldReason: the code first (Get-EpsRunFallbackCode maps it), the count, each tag with its kind
       and cause, at most 1000 characters. -Fails = @(@{ Tag; Kind; Text }) #>
    param([object[]]$Fails = @())
    $f = @($Fails | Where-Object { $_ })
    $kinds = @($f | ForEach-Object { "$($_.Kind)" } | Sort-Object -Unique)
    $t = "$($script:EpsNamedLocationWriteCode): $($f.Count) service-tag named location(s) could not be written [kinds: $($kinds -join ',')] - " + (@($f | ForEach-Object { "$($_.Tag): $($_.Text)" }) -join '; ')
    if ($t.Length -gt 1000) { $t = $t.Substring(0, 997) + '...' }
    $t
}

function ConvertFrom-EpsServiceTagJson {
    <# PURE. A service-tag document (the ARM API's answer or Microsoft's published file) -> its 'values' (name, properties.
       addressPrefixes). Takes text, bytes, a byte order mark, or bytes an older transport turned into "239 187 191 123 ..."
       text. Throws "not a service-tag document" when it has no 'values' list (an HTML page, an error answer). #>
    param($Body)
    $s = if ($Body -is [byte[]]) { [Text.Encoding]::UTF8.GetString($Body) } else { "$Body" }
    if ($s -match '^\s*\d{1,3}(\s+\d{1,3}){8,}\s*$') { $s = [Text.Encoding]::UTF8.GetString([byte[]]@($s.Trim() -split '\s+' | ForEach-Object { [byte][int]$_ })) }
    $s = $s.TrimStart([char]0xFEFF).Trim()
    if (-not $s.StartsWith('{')) { throw "not a service-tag document (it starts '$(($s -replace '\s+', ' ').Substring(0, [math]::Min(20, $s.Length)))')" }
    $doc = $s | ConvertFrom-Json -Depth 20
    if ($null -eq $doc.PSObject.Properties['values']) { throw 'not a service-tag document (no values list)' }
    @($doc.values)
}

function Find-EpsServiceTagFileLink {
    <# PURE. Microsoft's download page (details / confirmation, id 56519) -> the ServiceTags_Public_<n>.json link on
       download.microsoft.com, or '' - also when the page carries it JSON-escaped (https:\/\/download.microsoft.com\/...) or
       HTML-encoded; the NEWEST (highest <n>) when the page names several. #>
    param([AllowNull()][AllowEmptyString()][string]$Html)
    $t = "$Html" -replace '\\/', '/' -replace '\\u002[fF]', '/' -replace '&#x2[fF];', '/' -replace '&amp;', '&'
    $links = @([regex]::Matches($t, 'https://download\.microsoft\.com/download/[^"''\s<>\\]+?ServiceTags_Public_(\d+)\.json') | Sort-Object { [int64]$_.Groups[1].Value } -Descending | ForEach-Object { $_.Value })
    if ($links.Count) { $links[0] } else { '' }
}

function Get-EpsServiceTagSource {
    <#
      The service tags with their prefixes, as v1 reads them: first the ARM service-tag API for the region (the engine's
      subscription), then v1's fallback - Microsoft's published JSON (the download page's ServiceTags_Public_<n>.json).
      Returns @{ Api = @{ tag -> prefixes } or $null; Static = @{ ... } or $null; Notes }.
      2.1.106: Microsoft's Azure service tags REST API stays the PRIMARY source (Invardia 2026-12-08: "Microsoft standard first"),
      the download page only the fallback. A source that answers with NO service tags counts as not read ($null), never as
      "the tag is not there". Each failure is said with its status and Azure's error code (a 403 names the read the engine lacks).
    #>
    param([Parameter(Mandatory)][string]$Region, [string]$SubscriptionId = $env:EPS_SUBSCRIPTION_ID, [scriptblock]$Log = { param($l, $m) })
    $toMap = { param($vals) $m = @{}; foreach ($v in @($vals)) { if ($v.name) { $m["$($v.name)".ToLowerInvariant()] = @($v.properties.addressPrefixes | ForEach-Object { "$_" }) } }; if ($m.Count) { $m } else { $null } }
    $errCode = { param($b) try { $e = (ConvertTo-EpsHttpText $b | ConvertFrom-Json -Depth 5).error; if ($e.code) { " $($e.code)" } else { '' } } catch { '' } }
    $notes = [System.Collections.Generic.List[string]]::new(); $api = $null; $static = $null
    if ($SubscriptionId) {
        try {
            $r = Invoke-EpsHttpRead 'GET' "https://management.azure.com/subscriptions/$SubscriptionId/providers/Microsoft.Network/locations/$Region/serviceTags?api-version=$script:EpsServiceTagApi" @{ Authorization = "Bearer $(Get-EpsToken -Resource 'https://management.azure.com/')" } $null
            if ($r.Status -lt 300) {
                $api = & $toMap (ConvertFrom-EpsServiceTagJson -Body $r.Body)
                if ($api) { & $Log 'Info' "service-tag API (region $Region): $($api.Count) service tag(s)" } else { $notes.Add("the service-tag API (region $Region) answered $($r.Status) with no service tags - Microsoft's published file is used instead") }
            } elseif ([int]$r.Status -eq 403) {
                $notes.Add("the service-tag API answered 403$(& $errCode $r.Body): the engine identity may not read the subscription's service tags (Microsoft.Network/locations/serviceTags/read) - Microsoft's published file is used instead")
            } else { $notes.Add("the service-tag API answered $($r.Status)$(& $errCode $r.Body) - Microsoft's published file is used instead") }
        } catch { $notes.Add("the service-tag API could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - Microsoft's published file is used instead") }
    } else { $notes.Add('no subscription for the service-tag API - Microsoft''s published file is used instead') }
    # the published file is read as before (v1): a tag the API does not name is taken from it
    foreach ($page in $script:EpsServiceTagPages) {
        try {
            $h = Invoke-EpsHttpRead 'GET' $page @{} $null
            $text = ConvertTo-EpsHttpText $h.Body
            if ([int]$h.Status -ge 300) { $notes.Add("the download page $page answered $($h.Status)"); continue }
            # a page that IS the file (a redirect straight to it) is read as the file
            if ($text.TrimStart().StartsWith('{')) { $static = & $toMap (ConvertFrom-EpsServiceTagJson -Body $text); if ($static) { break }; continue }
            $link = Find-EpsServiceTagFileLink -Html $text
            if (-not $link) { $notes.Add("no ServiceTags_Public_<n>.json link on $page"); continue }
            $j = Invoke-EpsHttpRead 'GET' $link @{} $null
            if ([int]$j.Status -ge 300) { $notes.Add("the published service-tag file answered $($j.Status) ($link)"); continue }
            $static = & $toMap (ConvertFrom-EpsServiceTagJson -Body $j.Body)
            if ($static) { & $Log 'Info' "published service-tag file: $($static.Count) service tag(s) ($(($link -split '/')[-1]))"; break }
            $notes.Add("the published service-tag file held no service tags ($link)")
        } catch { $notes.Add("the published service-tag file could not be read from $page`: $((("$($_.Exception.Message)") -split "`n")[0])") }
    }
    if (-not $api -and -not $static) { $notes.Add("$($script:EpsServiceTagUnreadCode): neither the service-tag API nor the published file could be read - nothing is changed this run") }
    @{ Api = $api; Static = $static; Notes = @($notes) }
}

function Invoke-EpsServiceTagJob {
    <#
      The named-locations job (daily, when NamedLocations.Enabled; v1 1:1): for each service tag in eps.ServiceTagLocation
      (v1's CSV, imported): its prefixes from the API, else from the published file; when they differ from the cache
      (eps.ServiceTagPrefix) - or the location is missing in the tenant - the IP named location 'Azure.Network.ServiceTag.
      <tag>' is made or its ranges set (not trusted, as v1), read back, the cache replaced and the change journaled. It
      writes NO other named location. Returns @{ Tags; Written; Unchanged; Failed; Lines }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" }, [string]$SubscriptionId = $env:EPS_SUBSCRIPTION_ID)
    $out = @{ Tags = 0; Written = 0; Unchanged = 0; Failed = 0; SourceUnread = $false; Codes = @(); Fails = @(); Reason = '' }
    $fails = [System.Collections.Generic.List[object]]::new()
    $tags = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Tag FROM eps.ServiceTagLocation WHERE Enabled = 1 ORDER BY Tag' | ForEach-Object { "$($_.Tag)" })
    $out.Tags = $tags.Count
    if (-not $tags.Count) { & $Log 'Info' 'no service tag to keep (the service-tag list is empty)'; return $out }
    $region = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'NamedLocations.Region' -Default 'westeurope')".Trim()
    & $Log 'Info' "service tags: $($tags.Count) ($($tags -join ', ')), region $region"
    $src = Get-EpsServiceTagSource -Region $region -SubscriptionId $SubscriptionId -Log $Log
    foreach ($n in $src.Notes) { & $Log 'Warning' "  $n" }
    # 2.1.106: no source read = nothing written, nothing deleted (as before), and the run names eps-src-0105 (not eps-run-0102)
    if (-not $src.Api -and -not $src.Static) { $out.Failed = $tags.Count; $out.SourceUnread = $true; $out.Codes = @($script:EpsServiceTagUnreadCode); return $out }
    # inline GET (Test-EpsNoCaWrite: a Conditional Access URL stands only as the -Path of an Invoke-EpsGraph read)
    $locs = @(Invoke-EpsGraph -Path 'identity/conditionalAccess/namedLocations' -All)
    # 2.1.110 NL-ID-1 (owner 2026-12-09 "can you fix it", eps-rule-0106 name-taken): the id each location had when Entra Policy Suite
    # last wrote or matched it - matched by id first, then by name; on a name clash the one a policy uses, else the oldest
    $stored = @{}; try { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Tag, LocationId FROM eps.NamedLocationId')) { $stored["$($r.Tag)".ToLowerInvariant()] = "$($r.LocationId)" } } catch { & $Log 'Warning' "the stored named-location ids could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - matched by name" }
    $usedBy = $null   # id -> the policies that use it (read once, only when a name has more than one location)
    $dupCount = 0
    foreach ($tag in $tags) {
        $name = "$script:EpsServiceTagPrefix$tag"
        $k = $tag.ToLowerInvariant()
        $found = if ($src.Api -and $src.Api.ContainsKey($k)) { $src.Api[$k] } elseif ($src.Static -and $src.Static.ContainsKey($k)) { & $Log 'Warning' "  $tag is not in the API - taken from the published file"; $src.Static[$k] } else { $null }
        if ($null -eq $found) { & $Log 'Warning' "  $tag`: not in the API nor in the published file - skipped"; $out.Failed++; $fails.Add(@{ Tag = $tag; Kind = 'not-found'; Text = 'not in the service-tag API nor in the published file' }); continue }
        $cached = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = $tag } -Query 'SELECT Prefix FROM eps.ServiceTagPrefix WHERE Tag = @t' | ForEach-Object { "$($_.Prefix)" })
        $cur = @($locs | Where-Object { "$($_.displayName)" -eq $name })
        # 2.1.110 NL-ID-1: which ONE of them is Entra Policy Suite's (Select-EpsNamedLocationTarget); the others are duplicates - a
        # warning and "Remove duplicate ..." on the Named locations page, never a failure of the run
        if (($cur.Count -gt 1 -or ("$($stored[$k])" -and @($cur | Where-Object { "$($_.id)" -ine "$($stored[$k])" }).Count)) -and $null -eq $usedBy) {
            $usedBy = try { Get-EpsNamedLocationUse -Policies @(Invoke-EpsGraph -Path 'identity/conditionalAccess/policies' -All) } catch { & $Log 'Warning' "  the Conditional Access policies could not be read to see which location they use ($((("$($_.Exception.Message)") -split "`n")[0]))"; 'unread' }
        }
        $sel = Select-EpsNamedLocationTarget -Name $name -Locations $locs -StoredId "$($stored[$k])" -UsedBy $(if ($usedBy -is [hashtable]) { $usedBy } else { @{} }) -UseUnread:($usedBy -eq 'unread')
        if ($sel.Refused) { & $Log 'Warning' "  $name`: $($sel.Refused) - none is changed"; $out.Failed++; $fails.Add(@{ Tag = $tag; Kind = 'name-taken'; Text = "$($sel.Refused)" }); continue }
        $cur = @(if ($sel.Pick) { $sel.Pick })
        if (@($sel.Duplicates).Count) { $dupCount += @($sel.Duplicates).Count; & $Log 'Warning' "  $name`: $(@($sel.Duplicates).Count) other named location(s) have this name - Entra Policy Suite keeps $($sel.Pick.id) ($($sel.How)); remove the duplicate on the Named locations page" }
        $ch = Get-EpsServiceTagChange -Found $found -Cached $cached -LocationExists ([bool]$cur.Count)
        if (-not $ch.Write) {
            & $Log 'Info' "  $name`: $($ch.Reason)"; $out.Unchanged++
            if ($cur.Count) { Save-EpsNamedLocationId -ConnectionString $ConnectionString -Tag $tag -Name $name -LocationId "$($cur[0].id)" -How $sel.How -Duplicates @($sel.Duplicates) -Log $Log }
            continue
        }
        if ($cur.Count -and "$($cur[0].'@odata.type')" -notmatch 'ipNamedLocation') { & $Log 'Warning' "  $name`: a named location of another kind has this name - not changed"; $out.Failed++; $fails.Add(@{ Tag = $tag; Kind = 'name-taken'; Text = "a named location of another kind is called $name" }); continue }
        # 2.1.109: Entra's limits for one named location are checked BEFORE the write (a tag over them is never sent)
        $lim = Test-EpsNamedLocationLimit -Prefixes @($ch.Prefixes)
        if (-not $lim.Ok) {
            & $Log 'Warning' "  $name`: NOT written ($($script:EpsNamedLocationWriteCode)) - $($lim.Reason). It keeps what it had; use a smaller service tag instead (for example a regional one) in the service-tag list."
            $out.Failed++; $fails.Add(@{ Tag = $tag; Kind = $lim.Kind; Text = $lim.Reason }); continue
        }
        $body = [ordered]@{ '@odata.type' = '#microsoft.graph.ipNamedLocation'; displayName = $name; isTrusted = $false; ipRanges = @($ch.Prefixes | ForEach-Object { ConvertTo-EpsIpRange $_ }) }
        $nlUnconfirmed = $null
        try {
            # 2.1.135 (support fix 47cd165a): the create's reply is kept (an empty read stored an EMPTY LocationId); the location is read
            # by its id until it has the ranges sent (404 = not there yet), up to 60 s. A write Graph accepted is never "NOT written": on
            # the timeout it is journaled as written, not confirmed yet, and the next run reads it again
            $nRanges = $ch.Prefixes.Count
            $as = { param($l) @($l.ipRanges).Count -eq $nRanges }
            if ($cur.Count) {
                [void](Invoke-EpsGraph -Method PATCH -Path "identity/conditionalAccess/namedLocations/$($cur[0].id)" -Body $body)
                $w = try { Wait-EpsNamedLocationLive -Id "$($cur[0].id)" -Until $as } catch { @{ Location = $null; Confirmed = $false } }
                $l = if ($w.Location) { $w.Location } else { [pscustomobject]@{ id = "$($cur[0].id)" } }
            } else {
                $cr = Invoke-EpsGraph -Method POST -Path 'identity/conditionalAccess/namedLocations' -Body $body
                $w = try { Resolve-EpsNamedLocationCreated -Reply $cr -Name $name -Until $as } catch { @{ Id = (Get-EpsNamedLocationCreatedId $cr); Location = $null; Confirmed = $false } }
                $l = if ($w.Location) { $w.Location } elseif ($w.Id) { [pscustomobject]@{ id = "$($w.Id)" } } else { $null }
            }
            if (-not $w.Confirmed) { $nlUnconfirmed = "$(if ($cur.Count) { 'changed' } else { 'created' }), could not be confirmed yet$(if ($l -and "$($l.id)") { " (id $($l.id))" }) - read again at the next run" }
        } catch {
            $em = "$((("$($_.Exception.Message)") -split "`n")[0])"
            $kind = Get-EpsNamedLocationFailKind -Message $em
            $short = (($em -split '->')[-1]).Trim(); if ($short.Length -gt 200) { $short = $short.Substring(0, 197) + '...' }
            & $Log 'Warning' "  $name`: NOT written ($($script:EpsNamedLocationWriteCode), $kind) - $short"
            $out.Failed++; $fails.Add(@{ Tag = $tag; Kind = $kind; Text = $short }); continue
        }
        $p = @{ t = $tag; j = (ConvertTo-Json -InputObject @($ch.Prefixes) -Compress) } + (New-EpsJournalParameters -Actor 'NamedLocations job' -Entity 'NamedLocation' -Key $name -Action $(if ($cur.Count) { 'Update' } else { 'Create' }) -Before $(if ($cached.Count) { ConvertTo-Json -InputObject @{ prefixes = $cached.Count } -Compress }) -After (ConvertTo-Json -InputObject ([ordered]@{ id = "$($l.id)"; prefixes = $ch.Prefixes.Count; why = $ch.Reason; confirmed = (-not $nlUnconfirmed) }) -Compress))
        # 2.1.135: not confirmed yet = journaled, but the prefix cache is NOT replaced - the next run compares and writes it again
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters ($p + @{ keep = [bool]$nlUnconfirmed }) -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
IF @keep = 0 BEGIN
DELETE FROM eps.ServiceTagPrefix WHERE Tag = @t;
INSERT INTO eps.ServiceTagPrefix (Tag, Prefix) SELECT @t, LEFT(x.value, 64) FROM OPENJSON(@j) AS x;
END
$(Get-EpsJournalSql)
COMMIT;
"@)
        & $Log $(if ($nlUnconfirmed) { 'Warning' } else { 'Info' }) "  $name`: $(if ($nlUnconfirmed) { $nlUnconfirmed } elseif ($cur.Count) { 'updated' } else { 'created' }) - $($ch.Reason)"
        $out.Written++
        # 2.1.135: never an EMPTY id stored (a read that came back empty stored one before)
        if ($l -and "$($l.id)") { Save-EpsNamedLocationId -ConnectionString $ConnectionString -Tag $tag -Name $name -LocationId "$($l.id)" -How $(if ($cur.Count) { $sel.How } else { 'written' }) -Duplicates @($sel.Duplicates) -Log $Log }
        if (-not $cur.Count -and $l -and $w.Location) { $locs = @($locs) + @($l) }
    }
    $out.Duplicates = $dupCount   # 2.1.110 NL-ID-1: a warning (the run still succeeds), listed on the Named locations page
    $out.Fails = @($fails)
    if ($fails.Count) { $out.Reason = Format-EpsNamedLocationFailReason -Fails @($fails); $out.Codes = @($script:EpsNamedLocationWriteCode) }
    $out
}

# ==== 2.1.110 NL-ID-1 (owner 2026-12-09 "can you fix it"): the id of each service-tag location, and "Remove duplicate ..." ==========
function Save-EpsNamedLocationId {
    # ENGINE (the service-tag job). The id Entra Policy Suite wrote or matched for -Tag, how, and the duplicates of its name
    # (eps.NamedLocationId) - a failure here is a warning: the job matches by name again next time
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Tag, [Parameter(Mandatory)][string]$Name, [string]$LocationId, [string]$How, [object[]]$Duplicates = @(), [scriptblock]$Log = { param($l, $m) })
    if ("$LocationId" -notmatch '^[0-9a-fA-F-]{36}$') { return }
    try {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ t = $Tag; n = $Name; i = "$LocationId"; h = $(if ($How) { $How.Substring(0, [math]::Min(40, $How.Length)) } else { [DBNull]::Value }); d = $(if (@($Duplicates).Count) { ConvertTo-Json -InputObject @($Duplicates) -Compress -Depth 4 } else { [DBNull]::Value }) } -Query @'
UPDATE eps.NamedLocationId SET DisplayName = LEFT(@n, 256), LocationId = @i, HowMatched = @h, DuplicatesJson = @d, MatchedAtUtc = SYSUTCDATETIME() WHERE Tag = @t;
IF @@ROWCOUNT = 0 INSERT INTO eps.NamedLocationId (Tag, DisplayName, LocationId, HowMatched, DuplicatesJson) VALUES (@t, LEFT(@n, 256), @i, @h, @d);
'@)
    } catch { & $Log 'Warning' "  $Name`: its id could not be stored ($((("$($_.Exception.Message)") -split "`n")[0])) - matched by name next run" }
}

function Remove-EpsNamedLocationDuplicate {
    <# ENGINE (POST /api/namedlocations/remove-duplicate, a SuperAdmin's signed request; the CA rule: a person's click, the plan first, a
       backup, a read back). The plan again (-Expected), then LIVE: the duplicate read by its id (still of that name), the location
       Entra Policy Suite keeps still there (never the last one of the name), no Conditional Access policy includes or excludes the
       duplicate NOW; its definition journaled FIRST (no backup, no delete), the DELETE, the read back (not found), the duplicate
       taken off the list, journaled. The engine's right to write named locations (Policy.ReadWrite.ConditionalAccess) - no new right. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$LocationId, [Parameter(Mandatory)][string]$Expected, [Parameter(Mandatory)][string]$Actor, [string]$Reason, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" })
    if (-not "$Reason".Trim()) { $Reason = 'no reason given' }   # 2.1.111 NO-REASON-1 (owner 2026-12-09): a reason is never required; the audit stores "no reason given"
    $pl = Get-EpsNamedLocationDuplicatePlan -ConnectionString $ConnectionString -LocationId $LocationId
    if (-not $pl.Ok) { return @{ Result = 'refused'; Reason = (@($pl.Reasons) -join '; ') } }
    if ("$Expected" -ne "$($pl.Expected)") { return @{ Result = 'changed'; Reason = 'the named locations are not as in your plan any more' } }
    $it = @{ id = $pl.Id }
    try {
        $loc = $null
        try { $loc = Invoke-EpsGraph -Path "identity/conditionalAccess/namedLocations/$($it.id)" } catch { if ("$_" -match '(?i)404|ResourceNotFound|not found') { return @{ Result = 'refused'; Reason = 'the duplicate is not in the tenant any more - nothing to remove' } }; throw }
        if ("$($loc.displayName)" -cne "$($pl.Name)") { return @{ Result = 'changed'; Reason = "it is named $($loc.displayName) in the tenant now - not removed" } }
        $kept = $null; try { $kept = Invoke-EpsGraph -Path "identity/conditionalAccess/namedLocations/$($pl.KeptId)" } catch { $kept = $null }
        if (-not $kept) { return @{ Result = 'refused'; Reason = 'the location Entra Policy Suite keeps is not in the tenant now - run the named-locations job first; the duplicate is not removed' } }
        $use = Get-EpsNamedLocationUse -Policies @(Invoke-EpsGraph -Path 'identity/conditionalAccess/policies' -All)
        $now = @($use["$($it.id)".ToLowerInvariant()] | Where-Object { $_ })
        if ($now.Count) { return @{ Result = 'refused'; Reason = "a Conditional Access policy uses it now: $($now -join ', ') - not removed" } }
        $bk = New-EpsJournalParameters -Actor $Actor -Entity 'NamedLocation' -Key "$($pl.Name)" -Action 'Backup' -Before ($loc | ConvertTo-Json -Compress -Depth 8) -After ([ordered]@{ before = 'remove duplicate'; kept = "$($pl.KeptId)"; reason = $Reason } | ConvertTo-Json -Compress)
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $bk -Query (Get-EpsJournalSql))
        & $Log 'Info' "remove the duplicate named location $($pl.Name) ($($it.id)), requested by $Actor"
        [void](Invoke-EpsGraph -Method DELETE -Path "identity/conditionalAccess/namedLocations/$($it.id)")
        # SHOWN-LATER-1 (2.1.159): the delete was accepted; still shown = not shown yet, never a failure
        $goneW = Wait-EpsWriteShows -Read { try { [void](Invoke-EpsGraph -Path "identity/conditionalAccess/namedLocations/$($it.id)"); 'there' } catch { if ("$_" -match '(?i)404|ResourceNotFound|not found') { 'gone' } else { throw } } } -Shown { param($x) $x -eq 'gone' }
        $rest = @(@(@(Get-EpsNamedLocationRows -ConnectionString $ConnectionString) | Where-Object { $_.tag -eq $pl.Tag })[0].duplicates | Where-Object { $_ -and "$($_.id)" -ine "$($it.id)" })
        $p = @{ t = "$($pl.Tag)"; d = $(if ($rest.Count) { ConvertTo-Json -InputObject @($rest) -Compress -Depth 4 } else { [DBNull]::Value }) } + (New-EpsJournalParameters -Actor $Actor -Entity 'NamedLocation' -Key "$($pl.Name)" -Action 'Delete' -Before (@{ id = "$($it.id)" } | ConvertTo-Json -Compress) -After ([ordered]@{ deleted = $true; kept = "$($pl.KeptId)"; reason = $Reason } | ConvertTo-Json -Compress))
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.NamedLocationId SET DuplicatesJson = @d WHERE Tag = @t;
$(Get-EpsJournalSql)
COMMIT;
"@)
        @{ Result = 'ok'; Text = "Removed: the duplicate $($pl.Name) ($($it.id)). Entra Policy Suite keeps $($pl.KeptId). Its definition is kept in the change journal.$(if (-not $goneW.Shown) { " $script:EpsNotShownText" })"; Before = @{ id = "$($it.id)" }; After = @{ deleted = $true } }
    } catch { $e = (("$($_.Exception.Message)") -split '->')[-1].Trim(); @{ Result = 'failed'; Text = "Not removed: $e"; Reason = $e } }
}
