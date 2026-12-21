# EntraPolicySuite -- the tag tamper monitor (DESIGN §5.7a; owner 2026-10-29: "detects if anyone chg these specific
# extensionattributes (like a hacker). so it must detect chg not made by eps engine").
# The tags drive the dynamic groups and so the Conditional Access policies: setting a user's Classification to
# Break_Glass_Account, or clearing an Authentication tag, takes that user out of MFA policies.
#
#   watched  = exactly the attributes the ENABLED tag types use, on users and devices
#   delta    = every 15 min a Graph delta query (only the watched attributes selected) - cheap at 200,000 users
#   baseline = eps.WatchedValue: the last value seen per object + attribute; a change is a difference to it
#   own?     = a change is the ENGINE's only when its change record (eps.TagChange, Applied, this value) has it AND
#              the audit log does not name someone else; anything else is foreign
#   who      = the Entra audit log (needs Entra ID P1 + AuditLog.Read.All); without it the change is still found,
#              only "who" is unknown - and the event says so
#   allow    = known writers (an HR provisioning app): recorded as Allowed, not alerted
#   full     = a daily full compare against what the engine last wrote catches what a delta or a log gap missed
# A foreign change is never silently overwritten: the next tagging run would write the engine's value back, so the
# event is recorded FIRST; restore is one call (Restore-EpsTamperEvent), automatic restore a setting, OFF by default.
# Dot-source EPS-Conditions, EPS-SqlStore, EPS-Graph, EPS-TagJob (Read-EpsTagTypes, Invoke-EpsApplyChanges) first.

Set-StrictMode -Off

function Get-EpsWatchedAttributes {
    param([Parameter(Mandatory)][hashtable]$TagTypes)
    @(foreach ($t in $TagTypes.Values) { if ($t.Enabled -ne $false -and $t.Attribute) { [pscustomobject]@{ ObjectType = $t.ObjectType; Attribute = $t.Attribute; TagType = $t.Name } } })
}

function Invoke-EpsGraphDelta {
    # One delta round: every page until the deltaLink. No -DeltaLink = the first round (all objects, a new baseline).
    # Objects Graph reports as deleted ('@removed') are left out.
    # -Latest: no objects, only a deltaLink for "from now on" ($deltatoken=latest) - a baseline that reads nothing.
    param([Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType, [Parameter(Mandatory)][string[]]$Select, [string]$DeltaLink, [switch]$Latest)
    $uri = if ($DeltaLink) { $DeltaLink } else { "$(if ($ObjectType -eq 'User') { 'users' } else { 'devices' })/delta?`$select=$($Select -join ',')$(if ($Latest) { '&$deltatoken=latest' })" }
    $items = [System.Collections.Generic.List[object]]::new(); $next = $null
    while ($uri) {
        $page = Invoke-EpsGraph -Path $uri
        foreach ($v in @($page.value)) { if ($v -and -not $v.PSObject.Properties['@removed']) { $items.Add($v) } }
        $uri = $page.'@odata.nextLink'
        if (-not $uri) { $next = $page.'@odata.deltaLink' }
    }
    @{ Items = $items; DeltaLink = $next }
}

function ConvertTo-EpsTamperDeltaState {
    # PURE (2.1.96 A-M3). The stored delta state: the link and the watched attribute set it was taken for
    param([Parameter(Mandatory)][string]$Link, [string[]]$Attrs = @())
    [ordered]@{ link = $Link; attrs = @($Attrs) } | ConvertTo-Json -Compress
}

function ConvertFrom-EpsTamperDeltaState {
    # PURE (2.1.96 A-M3). The stored value -> @{ Link; Attrs }. A value from before 2.1.96 is the bare link: Attrs $null (the set
    # it was taken for is not known - taken as the current one, never a reset on the upgrade). Nothing stored = $null.
    param($Value)
    $v = "$Value".Trim()
    if (-not $v) { return $null }
    if ($v.StartsWith('{')) {
        $j = try { $v | ConvertFrom-Json } catch { $null }
        if ($j -and "$($j.link)") { return @{ Link = "$($j.link)"; Attrs = $(if ($null -eq $j.attrs) { $null } else { @($j.attrs | ForEach-Object { "$_".ToLowerInvariant() }) }) } }
        return $null
    }
    @{ Link = $v; Attrs = $null }
}

function Find-EpsAuditInitiator {
    # Who changed the attribute: the newest directory audit entry for the object since -Since that modified it.
    # Returns @{ Who; Kind = user | app | engine | sync | unknown; Unavailable }.
    param([Parameter(Mandatory)][string]$ObjectId, [Parameter(Mandatory)][string]$Attribute, [Parameter(Mandatory)][datetime]$Since, [string]$EngineAppId, [string]$EngineObjectId)
    $f = "activityDateTime ge $($Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')) and targetResources/any(t:t/id eq '$ObjectId')"
    $rows = try { @(Invoke-EpsGraph -Path "auditLogs/directoryAudits?`$filter=$([uri]::EscapeDataString($f))&`$top=50" -All) }
            catch { return @{ Who = $null; Kind = 'unknown'; Unavailable = "the audit log could not be read ($(("$_" -split '->')[-1].Trim())) - Entra ID P1 and AuditLog.Read.All are needed to say who" } }
    $hit = $rows | Where-Object { @($_.targetResources | Where-Object { $_.id -eq $ObjectId } | ForEach-Object { $_.modifiedProperties } | Where-Object { "$($_.displayName)" -match [regex]::Escape($Attribute) -or "$($_.displayName)" -match '(?i)extensionAttribute' }).Count } |
           Sort-Object { [datetime]$_.activityDateTime } -Descending | Select-Object -First 1
    if (-not $hit) { return @{ Who = $null; Kind = 'unknown'; Unavailable = $null } }
    $app = $hit.initiatedBy.app; $usr = $hit.initiatedBy.user
    if ($app -and ($app.appId -or $app.displayName)) {
        # found live 2026-11-09: an entry by the engine's managed identity can come without an appId ("id-eps-engine ()"), so its
        # own write read as a foreign app. The service principal's object id says it too; a display name never does (any app can carry one)
        $kind = if (($EngineAppId -and $app.appId -eq $EngineAppId) -or ($EngineObjectId -and "$($app.servicePrincipalId)" -eq $EngineObjectId)) { 'engine' } elseif ("$($app.displayName)" -match '(?i)Entra Connect|Azure AD Connect|AAD Connect|Sync') { 'sync' } else { 'app' }
        return @{ Who = "$($app.displayName) ($($app.appId))"; Kind = $kind; AppId = [string]$app.appId; Unavailable = $null }
    }
    if ($usr) {
        $kind = if ("$($usr.userPrincipalName)" -match '(?i)^Sync_') { 'sync' } else { 'user' }
        return @{ Who = "$($usr.userPrincipalName)$(if ($usr.ipAddress) { " from $($usr.ipAddress)" })"; Kind = $kind; Upn = [string]$usr.userPrincipalName; Unavailable = $null }
    }
    @{ Who = $null; Kind = 'unknown'; Unavailable = $null }
}

function Get-EpsTamperSeverity {
    # High when the change moves a user out of protection: a high value set or removed (default *Break_Glass*), or an
    # Authentication tag cleared (setting TamperMonitor.HighValues adds patterns).
    param([string]$TagType, [string]$Old, [string]$New, [string[]]$HighValues = @('*Break_Glass*'))
    foreach ($p in $HighValues) { $w = Get-EpsWildcard $p; if (($Old -and $w.IsMatch($Old)) -or ($New -and $w.IsMatch($New))) { return 'High' } }
    if ($TagType -eq 'Authentication' -and $Old -and -not $New) { return 'High' }
    'Normal'
}

function Invoke-EpsTamperMonitor {
    <#
    .SYNOPSIS
        One monitor run. -Mode Delta (every 15 min) or Full (the daily compare). Returns the run with its events.
        The first run of each object type takes a baseline and alerts nothing.
    .PARAMETER EngineAppId
        The engine's managed identity client id (EPS_ManagedIdentityClientId) - its writes in the audit log are its own.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [ValidateSet('Delta', 'Full')][string]$Mode = 'Delta',
          [string]$EngineAppId = $env:EPS_ManagedIdentityClientId, [datetime]$NowUtc = [datetime]::UtcNow,
          [string]$EngineObjectId = $(if (Get-Command Get-EpsEngineObjectId -ErrorAction SilentlyContinue) { try { Get-EpsEngineObjectId } catch { '' } }))
    $runId = [guid]::NewGuid()
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $runId; t = $NowUtc; m = $(if ($Mode -eq 'Full') { 'Apply' } else { 'Preview' }) } -Query "INSERT INTO eps.Run (RunId, Job, Mode, StartedAtUtc, Scope) VALUES (@id, 'TamperMonitor', @m, @t, NULL)" | Out-Null
    if (Get-Command Set-EpsJobStep -ErrorAction SilentlyContinue) { [void](Set-EpsJobStep -ConnectionString $ConnectionString -RunId $runId -Job 'TamperMonitor' -Step 1) }   # 2.1.136 JOB-PROGRESS point 1 (best-effort)
    $events = [System.Collections.Generic.List[object]]::new(); $notes = [System.Collections.Generic.List[string]]::new()
    $q = { param($sql, $p = @{}) Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query $sql }
    try {
        if (Get-Command Set-EpsJobStep -ErrorAction SilentlyContinue) { [void](Set-EpsJobStep -ConnectionString $ConnectionString -RunId $runId -Job 'TamperMonitor' -Step 2) }   # 2.1.136 JOB-PROGRESS point 1 (best-effort)
        # Invardia 2026-11-13 (e): a restore queued for the hybrid worker is closed only on proof - read back (Update-EpsPendingRestores)
        foreach ($pendNote in @(Update-EpsPendingRestores -ConnectionString $ConnectionString -NowUtc $NowUtc)) { $notes.Add($pendNote) }
        $types = Read-EpsTagTypes -ConnectionString $ConnectionString
        $watched = Get-EpsWatchedAttributes -TagTypes $types
        $allow = @(); $hv = @('*Break_Glass*')
        $a = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.Setting WHERE Name = 'TamperMonitor.AllowList'"; if ($a) { $allow = @($a | ConvertFrom-Json) }
        $h = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.Setting WHERE Name = 'TamperMonitor.HighValues'"; if ($h) { $hv = @($h | ConvertFrom-Json) }
        $objectsSeen = 0
        # 2.1.129 BG-TAMPER-1: the engine's own write is NOT expected when it takes a break-glass account AWAY from Break_Glass_Account
        # (that account leaves the break-glass group every policy excludes - a lock-out no undo heals): it is ALWAYS a High, Open
        # event, the engine's record and the allow list notwithstanding. The break-glass ids are read once, only when such a change
        # is seen: live (Get-EpsTgtMemberBreakGlassIds), else - the read failing, or no live reader loaded - the ids stored in
        # eps.BreakGlassAccount, said in the run's notes; an account not found live counts every such change.
        $bgValue = if ($script:EpsBreakGlassTagValue) { $script:EpsBreakGlassTagValue } else { 'Break_Glass_Account' }
        $bgKnown = $null
        $readBg = {
            $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $unres = $false; $why = $null; $reu = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            try {
                if (-not (Get-Command Get-EpsTgtMemberBreakGlassIds -ErrorAction SilentlyContinue)) { throw 'the live reader is not loaded' }
                $raw = Get-EpsTgtMemberBreakGlassIds -ConnectionString $ConnectionString   # (assigned: it returns ONE array)
                foreach ($x in @($raw)) { if ("$x" -like '*unresolved:*') { $unres = $true } elseif ("$x" -like '[*]reused:*') { [void]$reu.Add("$x".Substring(8)) } elseif ("$x") { [void]$set.Add("$x") } }   # 2.1.131: '*reused:<id>' = the new user of a reused break-glass name
            } catch {
                $why = (("$($_.Exception.Message)") -split "`n")[0]
                try { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(40), ObjectId) AS ObjectId FROM eps.BreakGlassAccount WHERE Enabled = 1 AND ObjectId IS NOT NULL')) { if ($r.ObjectId -is [string] -and $r.ObjectId) { [void]$set.Add("$($r.ObjectId)") } } } catch { $unres = $true }
                $notes.Add("the break-glass accounts could not be read live ($why) - their stored ids are used to tell a break-glass account")
            }
            @{ Ids = $set; Unresolved = $unres; Reused = $reu }
        }
        foreach ($ot in 'User', 'Device') {
            $w = @($watched | Where-Object ObjectType -eq $ot)
            if (-not $w.Count) { continue }
            $extProp = if ($ot -eq 'User') { 'onPremisesExtensionAttributes' } else { 'extensionAttributes' }
            $select = @('id', $(if ($ot -eq 'User') { 'userPrincipalName' } else { 'displayName' }), $extProp) + $(if ($ot -eq 'User') { @('onPremisesSyncEnabled') } else { @() })
            $stateName = "delta:$ot"
            # 2.1.96 review A-M3: the state is the delta link AND the watched attribute set it was taken for. An attribute that
            # joined the set has no trustworthy baseline (its stored values may be old): the link is reset (a new full delta
            # round) and that attribute is only BASELINED this run, never compared - no false tamper on a new attribute
            $attrKey = @($w | ForEach-Object { "$($_.Attribute)".ToLowerInvariant() } | Sort-Object -Unique)
            $state = ConvertFrom-EpsTamperDeltaState (Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $stateName } -Query 'SELECT Value FROM eps.MonitorState WHERE Name = @n')
            $fresh = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            if ($state -and $null -ne $state.Attrs) { foreach ($x in $attrKey) { if (@($state.Attrs) -notcontains $x) { [void]$fresh.Add($x) } } }
            $link = if ($Mode -eq 'Delta' -and $state) { $state.Link }
            # GRAPH-BETA-1: a delta link stored before the move to the ONE Graph base (beta) is dropped once - a new full delta round
            # (compared against the stored values, as after an expired link)
            if ($link -and -not (Test-EpsGraphLinkOnBase -Link $link)) { $notes.Add("$ot`: the stored delta link was taken on another Graph version - a new full delta round"); $link = $null }
            if ($fresh.Count) { $notes.Add("$ot`: watched attribute(s) added ($(@($fresh) -join ', ')) - baselined this run, compared from the next one$(if ($link) { '; a new delta round' })"); $link = $null }
            $baselineRun = -not $link -and -not [bool](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ o = $ot } -Query 'SELECT TOP 1 1 FROM eps.WatchedValue WHERE ObjectType = @o')
            $d = if ($Mode -eq 'Delta') {
                try { Invoke-EpsGraphDelta -ObjectType $ot -Select $select -DeltaLink $link }
                catch {
                    # 2.1.96 review A-M3: an expired / unknown delta state (410 Gone, syncStateNotFound, resync required) never stops
                    # the monitor for good - a new full delta round is the new baseline (compared against the stored values)
                    if (-not $link -or "$($_.Exception.Message)" -notmatch '(?i)-> 410|syncStateNotFound|syncStateInvalid|resyncRequired') { throw }
                    $notes.Add("$ot`: the delta state had expired ($((("$($_.Exception.Message)") -split "`n")[0])) - a new full delta round")
                    Invoke-EpsGraphDelta -ObjectType $ot -Select $select
                }
            } else {
                # 2.1.96 review A-M3: a full compare writes a fresh "from now on" link ($deltatoken=latest), taken BEFORE the full read
                # so nothing between the two is lost (a change in between is seen again by the next delta, compared, quiet)
                $latest = try { (Invoke-EpsGraphDelta -ObjectType $ot -Select $select -Latest).DeltaLink } catch { $notes.Add("$ot`: a fresh delta link could not be taken ($((("$($_.Exception.Message)") -split "`n")[0])) - the old one is kept"); $null }
                @{ Items = @(if ($ot -eq 'User') { Get-EpsUsers -Select $select } else { Get-EpsDevices -Select $select }); DeltaLink = $latest }
            }
            $objectsSeen += $d.Items.Count
            # the baseline and the engine's last write, for exactly these objects
            $base = @{}
            foreach ($r in & $q "SELECT ObjectId, Attribute, Value, SeenAtUtc FROM eps.WatchedValue WHERE ObjectType = @o" @{ o = $ot }) { $base["$($r.ObjectId)|$($r.Attribute)".ToLowerInvariant()] = $r }
            $own = @{}
            foreach ($r in & $q "SELECT c.ObjectId, c.Attribute, c.NewValue, c.AtUtc FROM eps.TagChange c WHERE c.ObjectType = @o AND c.Status = 'Applied' AND c.ChangeId = (SELECT MAX(c2.ChangeId) FROM eps.TagChange c2 WHERE c2.ObjectId = c.ObjectId AND c2.Attribute = c.Attribute AND c2.Status = 'Applied')" @{ o = $ot }) { $own["$($r.ObjectId)|$($r.Attribute)".ToLowerInvariant()] = $r }
            # TRUST-1 Q4 (review 2026-11-12): a Planned row of an apply run that FAILED or is still RUNNING may have been written to the
            # tenant without its outcome row - it only SUPPRESSES an alarm for exactly that value (never the drift check or the old
            # value: a value the run never wrote must not look like EPS's last write)
            $ownMaybe = @{}
            foreach ($r in & $q "SELECT c.ObjectId, c.Attribute, c.NewValue, c.AtUtc FROM eps.TagChange c JOIN eps.Run r ON r.RunId = c.RunId WHERE c.ObjectType = @o AND c.Status = 'Planned' AND r.Mode IN ('Apply', 'Undo') AND r.Status IN ('Failed', 'Running', 'Cancelled') AND c.ChangeId = (SELECT MAX(c2.ChangeId) FROM eps.TagChange c2 JOIN eps.Run r2 ON r2.RunId = c2.RunId WHERE c2.ObjectId = c.ObjectId AND c2.Attribute = c.Attribute AND c2.Status = 'Planned' AND r2.Mode IN ('Apply', 'Undo') AND r2.Status IN ('Failed', 'Running', 'Cancelled')) AND c.ChangeId > ISNULL((SELECT MAX(c3.ChangeId) FROM eps.TagChange c3 WHERE c3.ObjectId = c.ObjectId AND c3.Attribute = c.Attribute AND c3.Status = 'Applied'), 0)" @{ o = $ot }) { $ownMaybe["$($r.ObjectId)|$($r.Attribute)".ToLowerInvariant()] = $r }
            $upserts = [System.Collections.Generic.List[object]]::new()
            foreach ($o in $d.Items) {
                $id = [string]$o.id; $name = if ($ot -eq 'User') { [string]$o.userPrincipalName } else { [string]$o.displayName }
                $ext = $o.$extProp
                foreach ($wa in $w) {
                    $key = "$id|$($wa.Attribute)".ToLowerInvariant()
                    $cur = [string](Get-EpsValue $ext $wa.Attribute)
                    $prev = $base[$key]
                    $upserts.Add(@{ ObjectId = $id; Attribute = $wa.Attribute; Value = $cur; Name = $name })
                    if (-not $prev) { continue }          # new object / first run: a baseline, nothing to compare with
                    if ($fresh.Contains("$($wa.Attribute)")) { continue }   # 2.1.96 A-M3: an attribute new to the watch: baselined, not compared
                    $was = [string]$prev.Value
                    $engineLast = $own[$key]
                    $differs = -not [string]::Equals($was, $cur, [StringComparison]::OrdinalIgnoreCase)
                    $driftFromEngine = $Mode -eq 'Full' -and $engineLast -and -not [string]::Equals([string]$engineLast.NewValue, $cur, [StringComparison]::OrdinalIgnoreCase)
                    if (-not $differs -and -not $driftFromEngine) { continue }
                    $recordSaysEngine = $engineLast -and [string]::Equals([string]$engineLast.NewValue, $cur, [StringComparison]::OrdinalIgnoreCase) -and ([datetime]$engineLast.AtUtc) -ge ([datetime]$prev.SeenAtUtc).AddHours(-1)
                    $maybeLast = $ownMaybe[$key]
                    if (-not $recordSaysEngine -and $maybeLast -and [string]::Equals([string]$maybeLast.NewValue, $cur, [StringComparison]::OrdinalIgnoreCase)) { $recordSaysEngine = $true }
                    if (-not $recordSaysEngine -and $script:EpsRestoreReadBack -and $script:EpsRestoreReadBack.ContainsKey($key) -and [string]::Equals([string]$script:EpsRestoreReadBack[$key], $cur, [StringComparison]::OrdinalIgnoreCase)) { $recordSaysEngine = $true }   # a restore read back this run
                    $who = Find-EpsAuditInitiator -ObjectId $id -Attribute $wa.Attribute -Since ([datetime]$prev.SeenAtUtc).AddHours(-1) -EngineAppId $EngineAppId -EngineObjectId $EngineObjectId
                    if ($who.Unavailable -and -not $notes.Contains($who.Unavailable)) { $notes.Add($who.Unavailable) }
                    $old = if ($differs) { $was } else { [string]$engineLast.NewValue }
                    # 2.1.129 BG-TAMPER-1: Break_Glass_Account taken away from a break-glass account - never expected, whoever wrote it
                    $bgAlarm = $false; $bgMaybe = $false; $bgAppear = $false
                    if ($ot -eq 'User' -and [string]::Equals($old, $bgValue, [StringComparison]::OrdinalIgnoreCase) -and -not [string]::Equals($cur, $bgValue, [StringComparison]::OrdinalIgnoreCase)) {
                        if ($null -eq $bgKnown) { $bgKnown = & $readBg }
                        $bgAlarm = $bgKnown.Unresolved -or $bgKnown.Ids.Contains($id) -or ($bgKnown.Reused -and $bgKnown.Reused.Contains($id))   # 2.1.131: also the new user of a reused break-glass name
                        $bgMaybe = $bgAlarm -and -not $bgKnown.Ids.Contains($id)   # unresolved, and this id is not a known one
                    }
                    # fix round 1 (review A MEDIUM 4): Break_Glass_Account APPEARS on a user who is NOT a live break-glass account (that
                    # user joins the break-glass group every policy excludes) - always High, Open, whoever wrote it, the engine included
                    if ($ot -eq 'User' -and [string]::Equals($cur, $bgValue, [StringComparison]::OrdinalIgnoreCase) -and -not [string]::Equals($old, $bgValue, [StringComparison]::OrdinalIgnoreCase)) {
                        if ($null -eq $bgKnown) { $bgKnown = & $readBg }
                        if (-not $bgKnown.Ids.Contains($id)) { $bgAlarm = $true; $bgAppear = $true }
                    }
                    if ($recordSaysEngine -and $who.Kind -in 'engine', 'unknown', 'sync' -and -not $bgAlarm) { continue }   # the engine's own write (AD-synced: via the worker)
                    $byEngine = $bgAlarm -and $recordSaysEngine -and $who.Kind -in 'engine', 'unknown', 'sync'
                    # the engine's record does NOT have this value, so an audit entry by the engine is its own EARLIER write,
                    # not this change: who made this one is unknown
                    if (-not $recordSaysEngine -and $who.Kind -eq 'engine') { $who = @{ Who = $null; Kind = 'unknown'; Unavailable = $null } }
                    if ($byEngine) { $who = @{ Who = 'the Entra Policy Suite engine'; Kind = 'engine'; Unavailable = $null } }
                    $allowed = -not $bgAlarm -and (($who.AppId -and $allow -contains $who.AppId) -or ($who.Upn -and $allow -contains $who.Upn))
                    $sev = if ($bgAlarm) { 'High' } else { Get-EpsTamperSeverity -TagType $wa.TagType -Old $old -New $cur -HighValues $hv }
                    $maybeTxt = if ($bgMaybe) { ' A break-glass account could not be found in Entra, so this user may be one: open Get Started > Break-glass accounts.' } else { '' }
                    $detail = if ($byEngine -and $bgAppear) { "$($wa.TagType) ($($wa.Attribute)) on $name changed '$old' -> '$cur' by the Entra Policy Suite engine itself, on a user who is NOT a break-glass account. The user is now in the break-glass group, which every Conditional Access policy excludes. Check the tag rules and the break-glass list in Get Started > Break-glass accounts$(if ($bgKnown -and $bgKnown.Unresolved) { '. A break-glass account could not be found in Entra, so this user may be one: open Get Started > Break-glass accounts.' } else { '; Restore takes the value away again.' })" }
                              elseif ($byEngine) { "$($wa.TagType) ($($wa.Attribute)) on $name changed '$old' -> '$cur' by the Entra Policy Suite engine itself, $(if ($bgMaybe) { 'on a user who may be a break-glass account.' } else { 'on a break-glass account.' }) A break-glass account must keep ${bgValue}: the break-glass group reads it, and every Conditional Access policy excludes that group. Check the tag rules and the break-glass list in Get Started > Break-glass accounts, then press Restore to put the value back.$maybeTxt" }
                              else { "$($wa.TagType) ($($wa.Attribute)) on $name changed '$old' -> '$cur' by $(if ($who.Who) { $who.Who } else { 'an unknown writer' }), not by the Entra Policy Suite engine. The dynamic groups and Conditional Access policies that read $($wa.Attribute) now see the new value." +
                              $(if ($bgAppear -and $bgKnown.Unresolved) { ' A break-glass account could not be found in Entra, so this user may be one: open Get Started > Break-glass accounts.' } elseif ($bgAppear) { ' It is not in the break-glass list: the user is now in the break-glass group every policy excludes. Press Restore to take the value away; if it is a break-glass account, add it in Get Started > Break-glass accounts.' } elseif ($bgMaybe) { $maybeTxt } elseif ($bgAlarm) { ' It is a break-glass account: it has left the break-glass group every policy excludes. Press Restore to put Break_Glass_Account back.' } else { '' }) +
                              $(if ($who.Kind -eq 'sync') { ' It came through directory sync: the change was made in on-premises AD.' } elseif ($who.Unavailable) { " Who is unknown: $($who.Unavailable)." } else { '' }) }
                    # a plain hashtable: Invoke-EpsSql -Parameters takes [hashtable] (an ordered dictionary is not one)
                    $ev = @{ RunId = $runId; ObjectType = $ot; ObjectId = $id; ObjectName = $name; TagType = $wa.TagType; Attribute = $wa.Attribute; OldValue = $old; NewValue = $cur
                             Severity = $sev; Initiator = $who.Who; InitiatorKind = $who.Kind; FoundBy = $(if ($Mode -eq 'Full') { 'fullCompare' } else { 'delta' }); Detail = $detail; Status = $(if ($allowed) { 'Allowed' } else { 'Open' }) }
                    # never twice: an open event for the same object, attribute and value is not raised again
                    $dupe = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ o = $id; a = $wa.Attribute; v = $cur } -Query "SELECT COUNT(*) FROM eps.TamperEvent WHERE ObjectId = @o AND Attribute = @a AND ISNULL(NewValue, '') = ISNULL(@v, '') AND Status = 'Open'"
                    if ($dupe) { continue }
                    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $ev -Query @'
INSERT INTO eps.TamperEvent (RunId, ObjectType, ObjectId, ObjectName, TagType, Attribute, OldValue, NewValue, Severity, Initiator, InitiatorKind, FoundBy, Detail, Status)
VALUES (@RunId, @ObjectType, @ObjectId, @ObjectName, @TagType, @Attribute, @OldValue, @NewValue, @Severity, @Initiator, @InitiatorKind, @FoundBy, @Detail, @Status)
'@ | Out-Null
                    $events.Add([pscustomobject]$ev)
                }
            }
            foreach ($u in $upserts) {
                Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ t = $ot; o = $u.ObjectId; a = $u.Attribute; v = $(if ($u.Value) { $u.Value }); n = $u.Name; s = $NowUtc } -Query @'
MERGE eps.WatchedValue AS d USING (SELECT @t AS ObjectType, @o AS ObjectId, @a AS Attribute) AS s ON d.ObjectType = s.ObjectType AND d.ObjectId = s.ObjectId AND d.Attribute = s.Attribute
WHEN MATCHED THEN UPDATE SET Value = @v, ObjectName = @n, SeenAtUtc = @s
WHEN NOT MATCHED THEN INSERT (ObjectType, ObjectId, Attribute, Value, ObjectName, SeenAtUtc) VALUES (@t, @o, @a, @v, @n, @s);
'@ | Out-Null
            }
            if ($d.DeltaLink) {
                Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $stateName; v = (ConvertTo-EpsTamperDeltaState -Link $d.DeltaLink -Attrs $attrKey) } -Query 'MERGE eps.MonitorState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);' | Out-Null
            }
            if ($baselineRun) { $notes.Add("$ot`: first run - a baseline of $($d.Items.Count) object(s) taken, nothing compared") }
        }
        # 2.1.131 BG-REUSE-1: a break-glass account's sign-in name that now belongs to another user - a High finding (never a Restore)
        try {
            $bgr = Invoke-EpsBreakGlassReuseCheck -ConnectionString $ConnectionString -RunId $runId -FoundBy $(if ($Mode -eq 'Full') { 'fullCompare' } else { 'delta' })
            foreach ($x in @($bgr.Events)) { $events.Add($x) }; foreach ($x in @($bgr.Notes)) { $notes.Add($x) }
        } catch { $notes.Add("the break-glass accounts' sign-in names could not be checked ($((("$($_.Exception.Message)") -split "`n")[0])) - checked again on the next run") }
        if (Get-Command Set-EpsJobStep -ErrorAction SilentlyContinue) { [void](Set-EpsJobStep -ConnectionString $ConnectionString -RunId $runId -Job 'TamperMonitor' -Step 3) }   # 2.1.136 JOB-PROGRESS point 1 (best-effort)
        $open = @($events | Where-Object Status -eq 'Open')
        $status = 'Succeeded'
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $runId; s = $status; o = $objectsSeen; p = $open.Count; j = (@{ Events = $events.Count; Open = $open.Count; High = @($open | Where-Object Severity -eq 'High').Count; Notes = @($notes) } | ConvertTo-Json -Compress -Depth 4) } `
            -Query 'UPDATE eps.Run SET EndedAtUtc = SYSUTCDATETIME(), Status = @s, Objects = @o, Planned = @p, SummaryJson = @j WHERE RunId = @id' | Out-Null
        [pscustomobject]@{ RunId = $runId; Status = $status; Objects = $objectsSeen; Events = @($events); Notes = @($notes) }
    } catch {
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $runId; e = "$($_.Exception.Message)" } -Query "UPDATE eps.Run SET EndedAtUtc = SYSUTCDATETIME(), Status = 'Failed', HeldReason = @e WHERE RunId = @id" | Out-Null
        throw
    }
}

function Restore-EpsTamperEvent {
    # One-click restore: the engine writes back the value it last wrote (or the value before the change), recorded as a
    # change (Reason Restore) of its own run, and the event is closed as Restored by whom.
    # Invardia 2026-11-13 (e): through the RIGHT directory, as the tagging job and the undo do - an AD-synced user's value is
    # written by the hybrid worker (a work package: AD is the source of truth, a Graph write is refused or overwritten by
    # the next sync), a cloud user's through Graph with the Exchange fallback for a mail-enabled user, a device's through
    # Graph. The user's sync state is read at restore time; when it cannot be read nothing is guessed - the restore stops.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][long]$EventId, [Parameter(Mandatory)][string]$By,
          [string]$TenantId = $env:EPS_TENANT_ID)
    $e = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = $EventId } -Query 'SELECT * FROM eps.TamperEvent WHERE EventId = @id')[0]
    if (-not $e) { throw "tamper event $EventId does not exist" }
    if ($e.Status -ne 'Open') { throw "tamper event $EventId is $($e.Status), not Open" }
    # 2.1.131 BG-REUSE-1: a reused break-glass sign-in name has no Restore (nothing is written back) - its two answers only
    if ("$($e.Attribute)" -eq $script:EpsBreakGlassReuseAttribute) { return [pscustomobject]@{ EventId = $EventId; Restored = $false; Queued = $false; Pending = $false; Value = $null; Error = $script:EpsBreakGlassReuseNoRestore } }
    if ("$($e.Attribute)" -eq $script:EpsBreakGlassGoneAttribute) { return [pscustomobject]@{ EventId = $EventId; Restored = $false; Queued = $false; Pending = $false; Value = $null; Error = $script:EpsBreakGlassGoneNoRestore } }   # 2.1.147 BG-GONE-1
    # one restore at a time: an event whose restore waits for the hybrid worker is not queued twice
    $pend = Get-EpsRestoreMarker -Detail $e.Detail
    if ($pend.Kind -in 'queued', 'syncWait') { return [pscustomobject]@{ EventId = $EventId; Restored = $false; Queued = $false; Pending = $true; Value = $null; Error = "a restore of this event is already queued for the hybrid worker ($($pend.Text)) - it closes when the value is read back" } }
    # a newer tag value waits for the hybrid worker: the restore (the last WRITTEN value) would be older than it - not now
    $waiting = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ o = $e.ObjectId; a = $e.Attribute } -Query "SELECT TOP 1 c.ChangeId FROM eps.TagChange c WHERE c.ObjectId = @o AND c.Attribute = @a AND c.Status = 'Queued' AND EXISTS (SELECT 1 FROM eps.WorkPackage w WHERE w.ChangeId = c.ChangeId AND w.Status IN ('Queued', 'Claimed'))"
    if ($waiting) { return [pscustomobject]@{ EventId = $EventId; Restored = $false; Queued = $false; Pending = $true; Value = $null; Error = "a newer tag value (change $waiting) is waiting for the hybrid worker - restore after it is written" } }
    $last = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ o = $e.ObjectId; a = $e.Attribute } -Query "SELECT TOP 1 NewValue FROM eps.TagChange WHERE ObjectId = @o AND Attribute = @a AND Status = 'Applied' ORDER BY ChangeId DESC"
    $value = if ($null -ne $last) { [string]$last } else { [string]$e.OldValue }
    # 2.1.129 BG-TAMPER-1 (fix round 1, review A HIGH + review B MINOR; fix round 2, review A LOW 5): a break-glass value taken away -
    # whoever did it, the engine included - is put back as it was (the engine's last write may BE the wrong value); a break-glass value
    # that appeared on a user who is not a break-glass account is taken away again (the value before it), never written once more.
    # A break-glass value = Test-EpsTagBreakGlassValue (Classification Break_Glass_Account, Authentication Break_Glass_Account_<method>)
    $bgv = if ($script:EpsBreakGlassTagValue) { $script:EpsBreakGlassTagValue } else { 'Break_Glass_Account' }
    if ($e.ObjectType -eq 'User') {
        $refuse = { param($why) [pscustomobject]@{ EventId = $EventId; Restored = $false; Queued = $false; Pending = $false; Value = $value; Error = $why } }
        $attrs = if (Get-Command Get-EpsTagBreakGlassAttributes -ErrorAction SilentlyContinue) { Get-EpsTagBreakGlassAttributes -ConnectionString $ConnectionString } else { @{ Classification = 'extensionAttribute6'; Authentication = 'extensionAttribute7' } }
        $isBgVal = { param($v) if (Get-Command Test-EpsTagBreakGlassValue -ErrorAction SilentlyContinue) { Test-EpsTagBreakGlassValue -Attribute "$($e.Attribute)" -Value "$v" -Attributes $attrs -BreakGlassValue $bgv } else { "$($e.Attribute)" -ieq $attrs.Classification -and "$v" -ieq $bgv } }
        if ((& $isBgVal $e.OldValue) -and -not (& $isBgVal $value)) { $value = [string]$e.OldValue }
        # the break-glass accounts read LIVE before anything is written (refused when they cannot be read): on a break-glass id
        # only its break-glass value is ever written
        $bgRaw = $null
        try { if (-not (Get-Command Get-EpsTgtMemberBreakGlassIds -ErrorAction SilentlyContinue)) { throw 'the live reader is not loaded' }; $bgRaw = Get-EpsTgtMemberBreakGlassIds -ConnectionString $ConnectionString }
        catch { return (& $refuse "the break-glass accounts could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - nothing was written; try again shortly") }
        $bgIdSet = @(@($bgRaw) | Where-Object { "$_" -and "$_" -notlike '*unresolved:*' -and "$_" -notlike '[*]reused:*' } | ForEach-Object { "$_".ToLowerInvariant() })
        $bgUnres = @(@($bgRaw) | Where-Object { "$_" -like '*unresolved:*' })
        # 2.1.131 BG-REUSE-1 (build (1) review A LOW): the new user of a reused break-glass sign-in name ('*reused:<id>') - it may be the
        # recreated account: its break-glass value is never taken away (also not by the automatic restore) until the finding is answered
        $bgReused = @(@($bgRaw) | Where-Object { "$_" -like '[*]reused:*' } | ForEach-Object { "$_".Substring(8).ToLowerInvariant() })
        if ($bgReused -contains "$($e.ObjectId)".ToLowerInvariant() -and (& $isBgVal $e.NewValue)) {
            return (& $refuse 'this user now has the sign-in name of a break-glass account - its break-glass value is not taken away until the break-glass finding on this page is answered')
        }
        if ($bgIdSet -contains "$($e.ObjectId)".ToLowerInvariant()) {
            if (-not (& $isBgVal $value)) { return (& $refuse "a break-glass account: Entra Policy Suite writes only its break-glass value on it, never $(if ($value) { "'$value'" } else { 'an empty value' }) - nothing was written; correct the tag in Entra (in AD for a synced account) if it is wrong, then Accept this alert") }
        } else {
            if ((& $isBgVal $e.NewValue) -and -not (& $isBgVal $e.OldValue)) { $value = [string]$e.OldValue }
            # never GIVE a break-glass value to a user who is not a break-glass account - unless one cannot be found (it may be this one)
            if (-not $bgUnres.Count -and (& $isBgVal $value)) { return (& $refuse "not a break-glass account: Entra Policy Suite does not give it '$value' - nothing was written; if it is one, add it in Get Started > Break-glass accounts first") }
            if ($bgUnres.Count -and (& $isBgVal $e.NewValue) -and -not (& $isBgVal $value)) {
                # 2.1.130 build (1) review B: the account's key goes to the job's log only, never into the admin text
                $bgAdOnly = -not @($bgUnres | Where-Object { "$_" -notlike '*unresolved:ad:*' }).Count
                Write-Warning "tamper restore $EventId refused - $(if ($bgAdOnly) { 'the synced user of an AD break-glass account could not be read' } else { 'a break-glass account was not found in Entra' }) (key $("$($bgUnres[0])".Substring(12)))"
                if ($bgAdOnly) { return (& $refuse "the synced user of an AD break-glass account could not be read, so this user may be one - its break-glass value is not taken away; try again shortly") }
                return (& $refuse "a break-glass account could not be found in Entra, so this user may be one - its break-glass value is not taken away until it is fixed: open Get Started > Break-glass accounts and fix the account shown as not in the tenant")
            }
        }
    }
    $runId = [guid]::NewGuid()
    # the run names its event (Scope), so a restore the hybrid worker could not write re-opens exactly that event (Invoke-EpsTamperMonitor)
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $runId; a = $By; s = "{""tamperEvent"":$EventId}" } -Query "INSERT INTO eps.Run (RunId, Job, Mode, ApprovedBy, Scope) VALUES (@id, 'TamperRestore', 'Apply', @a, @s)" | Out-Null
    $dir = 'Cloud'; $sid = $null; $upn = $null; $ctx = @{}
    if ($e.ObjectType -eq 'User') {
        $u = try { Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString([string]$e.ObjectId))?`$select=id,onPremisesSyncEnabled,onPremisesSecurityIdentifier,onPremisesUserPrincipalName" } catch { $_ }
        if ($u -is [System.Management.Automation.ErrorRecord] -or -not $u) {
            $why = "the user could not be read to find its directory (AD-synced or cloud) - nothing was written: $(if ($u -is [System.Management.Automation.ErrorRecord]) { (("$($u.Exception.Message)") -split "`n")[0] } else { 'no answer' })"
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $runId; e = (Get-EpsFailedRunReason -Message $why) } -Query "UPDATE eps.Run SET EndedAtUtc = SYSUTCDATETIME(), Status = 'Failed', Applied = 0, HeldReason = @e WHERE RunId = @id" | Out-Null
            return [pscustomobject]@{ EventId = $EventId; Restored = $false; Queued = $false; Value = $value; Error = $why }
        }
        if ([bool]$u.onPremisesSyncEnabled) { $dir = 'AD'; $sid = [string]$u.onPremisesSecurityIdentifier; $upn = [string]$u.onPremisesUserPrincipalName }
        elseif ($TenantId) {
            # the Exchange fallback (Invoke-EpsApplyChanges) needs the recipient type - read once per job run, as the undo does
            if ($null -eq $script:EpsRestoreMailboxes) { $script:EpsRestoreMailboxes = try { Get-EpsExchangeRecipients -TenantId $TenantId } catch { Write-Warning "Exchange recipients not read ($((("$($_.Exception.Message)") -split "`n")[0])) - a mail-enabled user Graph refuses fails"; $null } }
            if ($script:EpsRestoreMailboxes) { $ctx.Mailboxes = $script:EpsRestoreMailboxes }
        }
    }
    $c = [pscustomobject]@{ ObjectType = $e.ObjectType; ObjectId = [string]$e.ObjectId; ObjectName = $e.ObjectName; Directory = $dir; TagType = $e.TagType; Attribute = $e.Attribute
                            OldValue = $e.NewValue; NewValue = $value; Reason = 'Restore'; Persona = $null; RuleIds = @()
                            OnPremisesSecurityIdentifier = $sid; OnPremisesUserPrincipalName = $upn }
    # Invardia 2026-11-12 (b), as TRUST-1 Q4: the restore's row is written FIRST (Planned), then the tenant is changed, then its
    # outcome is written - a failed last write leaves a Planned row of a run that is not Succeeded, read as EPS's own (no false alarm)
    [void](Write-EpsTagChanges -ConnectionString $ConnectionString -RunId $runId -Changes @($c))
    $res = Invoke-EpsApplyChanges -ObjectType $e.ObjectType -Changes @($c) -Context $ctx -TenantId $TenantId
    [void](Update-EpsTagChangeStatus -ConnectionString $ConnectionString -RunId $runId -Changes @(@($c) | Where-Object { $_.Status -and "$($_.Status)" -ne 'Planned' }))
    $queued = $res.Queued -eq 1
    if ($queued) {
        # the worker writes it to AD; the work package carries the user's environment as the tagging job's do (P14)
        $envMap = if ((Get-Command ConvertFrom-EpsEnvironmentMap -ErrorAction SilentlyContinue) -and (Get-Command Get-EpsSetting -ErrorAction SilentlyContinue)) { ConvertFrom-EpsEnvironmentMap (Get-EpsSetting -ConnectionString $ConnectionString -Name 'HybridWorker.EnvironmentByUpnSuffix' -Default '[]') } else { @{ Entries = @() } }
        # (f): queued only when its package IS written (never "waiting for the worker" with nothing for the worker to take)
        $pkgFail = $null
        $queued = $(try { Add-EpsWorkPackages -ConnectionString $ConnectionString -RunId $runId -Changes @($c) -EnvironmentMap @($envMap.Entries) } catch { $pkgFail = (("$($_.Exception.Message)") -split "`n")[0]; 0 }) -eq 1
        if (-not $queued) {
            $c | Add-Member -NotePropertyName Error -NotePropertyValue "the work package for the hybrid worker could not be queued$(if ($pkgFail) { ": $pkgFail" })" -Force
            # its change row is not left Queued with nothing to take it (review of (f))
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $runId; e = $c.Error } -Query "UPDATE eps.TagChange SET Status = 'Failed', Error = @e, AtUtc = SYSUTCDATETIME() WHERE RunId = @r AND Status = 'Queued'" | Out-Null
        }
    }
    $ok = $res.Applied -eq 1
    # Invardia 2026-11-13 (e), "never resolved without proof" (TRUST-1): a restore QUEUED for the hybrid worker leaves the event
    # OPEN (its alert and every open count stay) with a marker in its Detail; the engine's next monitor runs read the value
    # back and close it then (Update-EpsPendingRestores)
    $alive = if ($queued -and (Get-Command Get-EpsWorkerStatus -ErrorAction SilentlyContinue)) { try { [bool](Get-EpsWorkerStatus -ConnectionString $ConnectionString).Alive } catch { $true } } else { $true }
    $note = if ($queued) { "queued for the hybrid worker - it writes '$value' to AD (AD-synced user); the event closes when the value is read back$(if (-not $alive) { ' - NO worker heartbeat in 30 min: it waits until a worker runs' })" } else { $c.Error }
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $runId; s = $(if ($ok -or $queued) { 'Succeeded' } else { 'Failed' }); e = $(if ($ok -or $queued) { $note } else { Get-EpsFailedRunReason -Message $c.Error }); n = [int]$ok } -Query 'UPDATE eps.Run SET EndedAtUtc = SYSUTCDATETIME(), Status = @s, Applied = @n, HeldReason = @e WHERE RunId = @id' | Out-Null
    if ($ok) { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $EventId; b = $By } -Query "UPDATE eps.TamperEvent SET Status = 'Restored', ResolvedBy = @b, ResolvedAtUtc = SYSUTCDATETIME(), AlertedAtUtc = NULL WHERE EventId = @id" | Out-Null }   # 2.1.160: AlertedAtUtc cleared = the next tamper mail says how it ended
    elseif ($queued) { Set-EpsRestoreMarker -ConnectionString $ConnectionString -EventId $EventId -Detail $e.Detail -Marker "restore queued for the hybrid worker since $([datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm'))Z by $By" }
    [pscustomobject]@{ EventId = $EventId; Restored = $ok; Queued = $queued; Pending = $queued; Value = $value; Error = $c.Error }
}

function Invoke-EpsTamperAutoRestore {
    <#
      2.1.160: the automatic restore of the changes ONE monitor run found (-RunId), BEFORE the mail about them (it was after it, so the mail
      asked a person to act on values that were put back seconds later). A change that could not be put back keeps why on its event
      ("restore not applied: ..."), so the mail and the Tamper page say it. One that fails never stops the next, never throws. Returns the
      lines for the run's log.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$RunId, [datetime]$NowUtc = [datetime]::UtcNow)
    $rows = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = $RunId } -Query "SELECT EventId, Detail, Attribute FROM eps.TamperEvent WHERE RunId = @r AND Status = 'Open'" } catch { "auto-restore: the open changes could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))"; return })
    foreach ($e in $rows) {
        $x = try { Restore-EpsTamperEvent -ConnectionString $ConnectionString -EventId ([long]$e.EventId) -By 'automatic restore (Entra Policy Suite)' } catch { [pscustomobject]@{ Restored = $false; Queued = $false; Pending = $false; Value = $null; Error = (("$($_.Exception.Message)") -split "`n")[0] } }
        if (-not $x.Restored -and -not $x.Queued -and -not $x.Pending -and "$($e.Attribute)" -notin $script:EpsBreakGlassReuseAttribute, $script:EpsBreakGlassGoneAttribute) {
            try { Set-EpsRestoreMarker -ConnectionString $ConnectionString -EventId ([long]$e.EventId) -Detail "$($e.Detail)" -Marker "restore not applied: $((("$($x.Error)") -split "`n")[0]) ($($NowUtc.ToString('yyyy-MM-dd HH:mm'))Z)" } catch { }
        }
        "auto-restore of event $($e.EventId): $(if ($x.Queued) { "queued for the hybrid worker - it writes '$($x.Value)' to AD; the event closes when the value is read back" } elseif ($x.Pending) { "not queued again: $($x.Error)" } elseif ($x.Restored) { "restored '$($x.Value)'" } else { "FAILED: $($x.Error)" })"
    }
}

function Approve-EpsTamperEvent {
    <#
      SECURE-WEB-1 / review G point 5 (2.1.33): "Accept" of a tamper event, done by the ENGINE after the signed-request gate
      (the web identity no longer writes eps.TamperEvent). Checked again here, at the moment it is closed: the event exists,
      is Open, and has no restore waiting for the hybrid worker (it would still write the old value after the accept).
      Nothing in the directory changes. Never throws: @{ EventId; Accepted; Error }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][long]$EventId, [Parameter(Mandatory)][string]$By)
    try {
        $e = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = $EventId } -Query 'SELECT EventId, Status, Detail, Attribute FROM eps.TamperEvent WHERE EventId = @id')[0]
        if (-not $e) { return @{ EventId = $EventId; Accepted = $false; Error = 'no such event' } }
        if ("$($e.Attribute)" -eq $script:EpsBreakGlassReuseAttribute -and "$($e.Status)" -eq 'Open') { return @{ EventId = $EventId; Accepted = $false; Error = $script:EpsBreakGlassReuseNoRestore } }   # 2.1.131 BG-REUSE-1
        if ("$($e.Attribute)" -eq $script:EpsBreakGlassGoneAttribute -and "$($e.Status)" -eq 'Open') { return @{ EventId = $EventId; Accepted = $false; Error = $script:EpsBreakGlassGoneNoRestore } }   # 2.1.147 BG-GONE-1
        # review of 2.1.33: a second click before the engine ran - the event IS accepted, so that request is not a failure
        if ("$($e.Status)" -eq 'Accepted') { return @{ EventId = $EventId; Accepted = $true; Already = $true; Error = $null } }
        if ("$($e.Status)" -ne 'Open') { return @{ EventId = $EventId; Accepted = $false; Error = "the event is $($e.Status), not Open" } }
        if ((Get-EpsRestoreMarker -Detail $e.Detail).Kind -in 'queued', 'syncWait') { return @{ EventId = $EventId; Accepted = $false; Error = 'a restore of this event is waiting for the hybrid worker - accept it after the restore is read back or marked not applied' } }
        # the marker is checked again IN the update (review of 2.1.33): a restore queued between the read and the write wins
        $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $EventId; b = $By } -Query @"
UPDATE eps.TamperEvent SET Status = 'Accepted', ResolvedBy = @b, ResolvedAtUtc = SYSUTCDATETIME(), AlertedAtUtc = NULL
WHERE EventId = @id AND Status = 'Open'
  AND ISNULL(Detail, N'') NOT LIKE N'%[[]restore queued for the hybrid worker%' AND ISNULL(Detail, N'') NOT LIKE N'%[[]restore applied in AD%'
"@)
        if ($n -ne 1) { return @{ EventId = $EventId; Accepted = $false; Error = 'the event changed while it was accepted (no longer Open, or a restore was queued) - nothing accepted' } }
        @{ EventId = $EventId; Accepted = $true; Error = $null }
    } catch { @{ EventId = $EventId; Accepted = $false; Error = (("$($_.Exception.Message)") -split "`n")[0] } }
}

function Get-EpsRestoreMarker {
    <# PURE. The restore marker at the end of a tamper event's Detail: "[restore queued for the hybrid worker since ...]",
       "[restore read back ...]" or "[restore not applied: ...]" -> @{ Kind = queued | readBack | notApplied | ''; Text; Base } #>
    param([AllowNull()][AllowEmptyString()][string]$Detail)
    # "[restore applied in AD at <time>, waiting for the directory sync]" = syncWait (still pending, like queued)
    $m = [regex]::Match("$Detail", '\s*\[(restore (queued for the hybrid worker|applied in AD|read back|not applied)[^\]]*)\]\s*$')
    if (-not $m.Success) { return @{ Kind = ''; Text = ''; Base = "$Detail" } }
    @{ Kind = $(switch ($m.Groups[2].Value) { 'read back' { 'readBack' } 'not applied' { 'notApplied' } 'applied in AD' { 'syncWait' } default { 'queued' } }); Text = $m.Groups[1].Value; Base = "$Detail".Substring(0, $m.Index) }
}

function Set-EpsRestoreMarker {
    # the event's Detail with its restore marker replaced (the column is 2000 characters: the marker is kept, the text is cut)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][long]$EventId, [AllowNull()][AllowEmptyString()][string]$Detail, [Parameter(Mandatory)][string]$Marker,
          [string]$Status, [string]$ResolvedBy, [switch]$TellAgain)   # -TellAgain (2.1.160): settled - the next tamper mail says how it ended
    $tail = " [$(($Marker -replace '[\[\]]', '').Substring(0, [Math]::Min(600, ($Marker -replace '[\[\]]', '').Length)))]"
    $base = (Get-EpsRestoreMarker -Detail $Detail).Base
    if ($base.Length + $tail.Length -gt 2000) { $base = $base.Substring(0, 2000 - $tail.Length) }
    $p = @{ id = $EventId; d = "$base$tail" }
    $set = 'Detail = @d'
    if ($Status) { $p.s = $Status; $p.b = $ResolvedBy; $set += ', Status = @s, ResolvedBy = @b, ResolvedAtUtc = SYSUTCDATETIME()' }
    if ($TellAgain) { $set += ', AlertedAtUtc = NULL' }
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query "UPDATE eps.TamperEvent SET $set WHERE EventId = @id" | Out-Null
}

function Update-EpsPendingRestores {
    <#
      Invardia 2026-11-13 (e): every OPEN event whose restore waits for the hybrid worker, at the start of each monitor run.
      - the worker could not write it (the restore's change ended Failed): the event stays OPEN, marked "restore not applied"
      - the worker wrote it (the change is Applied - the worker reads AD back before it says so): the engine reads the user's
        value in Entra (it arrives with directory sync); when it is the restored value the event is Restored ("read back")
      - written in AD but not in Entra yet (Invardia 2026-11-13: Entra Connect syncs every ~30 min): "[restore applied in AD
        at <time>, waiting for the directory sync]", checked again each run; only after -SyncWaitMinutes (2 sync cycles + margin)
        with Entra still different is it "restore not applied"
      - otherwise (still queued): it waits. Returns the notes for the run.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow, [int]$SyncWaitMinutes = 90)
    $out = [System.Collections.Generic.List[string]]::new()
    # the values read back this run (object|attribute -> value): the compare that follows in the same run takes them as the
    # engine's own even when directory sync took longer than its one-hour window (review 2026-11-13)
    $script:EpsRestoreReadBack = @{}
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @'
SELECT e.EventId, e.ObjectId, e.ObjectName, e.Attribute, e.Detail, lr.ApprovedBy, c.Status AS ChangeStatus, c.NewValue, c.Error AS ChangeError, c.AtUtc AS ChangeAtUtc
FROM eps.TamperEvent e
CROSS APPLY (SELECT TOP (1) r.RunId, r.ApprovedBy FROM eps.Run r WHERE r.Job = 'TamperRestore' AND r.Scope = CONCAT('{"tamperEvent":', e.EventId, '}') ORDER BY r.StartedAtUtc DESC) lr
JOIN eps.TagChange c ON c.RunId = lr.RunId AND c.Reason = 'Restore'
WHERE e.Status = 'Open' AND (e.Detail LIKE '%[[]restore queued for the hybrid worker%' OR e.Detail LIKE '%[[]restore applied in AD%')
'@)
    foreach ($r in $rows) {
        $kind = (Get-EpsRestoreMarker -Detail $r.Detail).Kind
        if ($kind -notin 'queued', 'syncWait') { continue }
        $at = $NowUtc.ToString('yyyy-MM-dd HH:mm')
        if ("$($r.ChangeStatus)" -in 'Failed', 'Skipped') {   # Skipped = superseded by a newer value for the same user (the worker)
            Set-EpsRestoreMarker -ConnectionString $ConnectionString -EventId $r.EventId -Detail $r.Detail -Marker "restore not applied: $((("$($r.ChangeError)") -split "`n")[0]) ($at`Z)" -TellAgain
            $out.Add("event $($r.EventId) ($($r.ObjectName) $($r.Attribute)): $(if ("$($r.ChangeStatus)" -eq 'Skipped') { 'the restore was superseded by a newer tag value' } else { 'the hybrid worker could not write the restore' }) - the event stays open (restore not applied)")
            continue
        }
        if ("$($r.ChangeStatus)" -ne 'Applied') { continue }
        $u = try { Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString([string]$r.ObjectId))?`$select=id,onPremisesExtensionAttributes" } catch { $null }
        if (-not $u) { $out.Add("event $($r.EventId): the restore was written in AD; its value could not be read back from Entra this run - tried again next run"); continue }
        $cur = [string]$u.onPremisesExtensionAttributes.([string]$r.Attribute)
        if ([string]::Equals($cur, [string]$r.NewValue, [StringComparison]::OrdinalIgnoreCase)) {
            Set-EpsRestoreMarker -ConnectionString $ConnectionString -EventId $r.EventId -Detail $r.Detail -Marker "restore read back $at`Z" -Status 'Restored' -ResolvedBy "$($r.ApprovedBy)" -TellAgain
            $script:EpsRestoreReadBack["$($r.ObjectId)|$($r.Attribute)".ToLowerInvariant()] = $cur
            $out.Add("event $($r.EventId) ($($r.ObjectName) $($r.Attribute)): the restore was read back ('$cur') - Restored")
            continue
        }
        $adAt = if ($r.ChangeAtUtc) { [datetime]$r.ChangeAtUtc } else { $NowUtc }
        $adText = $adAt.ToString('yyyy-MM-dd HH:mm')
        if (($NowUtc - $adAt).TotalMinutes -ge $SyncWaitMinutes) {
            Set-EpsRestoreMarker -ConnectionString $ConnectionString -EventId $r.EventId -Detail $r.Detail -Marker "restore not applied: written in AD at $adText`Z, but Entra still shows '$cur' after $SyncWaitMinutes min ($at`Z)" -TellAgain
            $out.Add("event $($r.EventId) ($($r.ObjectName) $($r.Attribute)): the restore was written in AD but Entra still shows '$cur' after $SyncWaitMinutes min - the event stays open (restore not applied)")
        } elseif ($kind -eq 'queued') {
            Set-EpsRestoreMarker -ConnectionString $ConnectionString -EventId $r.EventId -Detail $r.Detail -Marker "restore applied in AD at $adText`Z, waiting for the directory sync"
            $out.Add("event $($r.EventId) ($($r.ObjectName) $($r.Attribute)): the restore was written in AD - waiting for the directory sync to read it back")
        }
    }
    @($out)
}

# ---- 2.1.131 BG-REUSE-1 (design agreed with Invardia): a break-glass account's sign-in name that now belongs to another user --------
# The STORED id is the break-glass account (eps.BreakGlassAccount.ObjectId). When the account's user principal name now answers with a
# DIFFERENT object id, the name was reused - or the account was deleted and made again. Then:
#   (i)   the stored id stays the break-glass account (Resolve-EpsBreakGlassAccountLive returns it; it is never overwritten) - nothing
#         gives the break-glass tag or exclusion to the new user, nothing takes the stored id's protection away;
#   (ii)  this monitor raises a HIGH finding (eps.TamperEvent, Attribute 'breakGlassAccount', OldValue the stored id, NewValue the new
#         user's id): "Break-glass account <name>: its sign-in name now belongs to another user" - with NO Restore and no Accept;
#   (iii) two answers (Save-EpsBreakGlassReuseDecision, from the routes POST /api/tamper/{id}/breakglass/keep | use-new):
#         (a) "Keep the stored account" (recommended, Admin): the mismatch is recorded as answered (eps.UplinkState 'breakglass.reuse'),
#             read back, audited - the finding closes and does not come back for that same new user;
#         (b) "Use the new account instead" (SuperAdmin only; no reason box - NO-REASON-1): the stored id becomes the new user's id, read
#             back, audited and mailed. Until (b) the new user is never a break-glass account.
#   build (1) review A: the same after a 404 (the cleared id is kept as the account's last known id); the new user is HELD under the
#   marker '*reused:<id>' (never taken out of an exclusion / the break-glass group, never disabled as stale, its break-glass value never
#   taken away - and never GIVEN one); an Open finding the account no longer matches closes as Superseded.
$script:EpsBreakGlassReuseAttribute = 'breakGlassAccount'
$script:EpsBreakGlassReuseTagType = 'Break-glass account'
$script:EpsBreakGlassReuseNoRestore = 'this finding has no Restore and no Accept: pick Keep the stored account, or (a SuperAdmin) Use the new account instead'

function New-EpsBreakGlassReuseDetail {
    # PURE. The finding's text (what it means and what to do), plain words. -StoredDeleted (2.1.147): the stored account itself is deleted in
    # Entra - then neither answer is recommended
    param([Parameter(Mandatory)][string]$Upn, [switch]$StoredDeleted)
    if ($StoredDeleted) { return "Break-glass account ${Upn}: its sign-in name now belongs to another user. The account Entra Policy Suite stored for this name is deleted in Entra, and another user has the name now. If you made the account again yourself, a SuperAdmin picks Use the new account instead. If you did not, find out who made this user before you choose." }
    "Break-glass account ${Upn}: its sign-in name now belongs to another user. Entra Policy Suite keeps the stored account as the break-glass account and gives the new user nothing - no break-glass tag, no exclusion. Pick Keep the stored account (recommended) if the new user is not your break-glass account. If it is (the account was made again), a SuperAdmin picks Use the new account instead."
}

function Invoke-EpsBreakGlassReuseCheck {
    <# ENGINE (the tamper monitor, every run). Every enabled Entra break-glass account is read live (Resolve-EpsBreakGlassAccountLive,
       one GET each; an account whose id was cleared on a 404 is compared with its LAST KNOWN id - 2.1.131 build (1) review A HIGH); one
       that answers 'reused' raises ONE High, Open finding - never twice while one is open for that same new user. 'kept' (already
       answered) raises nothing. Review A MEDIUM: an Open finding whose stored id is no longer the account's (cleared, replaced) or whose
       account is gone or switched off is closed as Superseded, audited (breakglass.reuse.superseded). No resolver loaded = nothing
       checked, said in a note. -> @{ Events = the findings raised; Notes; Superseded = the findings closed } #>
    param([Parameter(Mandatory)][string]$ConnectionString, $RunId, [string]$FoundBy = 'delta')
    $events = [System.Collections.Generic.List[object]]::new(); $notes = [System.Collections.Generic.List[string]]::new(); $closed = [System.Collections.Generic.List[long]]::new()
    if (-not (Get-Command Resolve-EpsBreakGlassAccountLive -ErrorAction SilentlyContinue)) { $notes.Add('the break-glass sign-in name step was skipped this run (the live reader is not loaded) - it runs on the next run'); return @{ Events = @(); Notes = @($notes); Superseded = @() } }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT UserPrincipalName, CONVERT(NVARCHAR(40), ObjectId) AS ObjectId, Enabled, Directory FROM eps.BreakGlassAccount")
    $st = $null; try { $st = Get-EpsBreakGlassReuseState -ConnectionString $ConnectionString } catch { $st = $null }
    # the account's id as Entra Policy Suite holds it: the stored id, else (cleared on a 404) its last known id
    $held = { param($r) if ($r.ObjectId -is [string] -and "$($r.ObjectId)") { "$($r.ObjectId)".ToLowerInvariant() } elseif ($st) { $e0 = $st[(Get-EpsBreakGlassUpnKey "$($r.UserPrincipalName)")]; if ($e0 -and "$($e0.last)") { "$($e0.last)".ToLowerInvariant() } else { '' } } else { $null } }
    # every enabled Entra account read live ONCE this run (the close and the raise below use the same answers)
    $live = @{}
    foreach ($r in $rows) {
        $upn = if ($r.UserPrincipalName -is [string]) { "$($r.UserPrincipalName)".Trim() } else { '' }
        if (-not $upn -or -not [bool]$r.Enabled -or "$($r.Directory)" -ne 'Entra') { continue }
        $live[$upn.ToLowerInvariant()] = Resolve-EpsBreakGlassAccountLive -ConnectionString $ConnectionString -UserPrincipalName $upn -StoredId $(if ($r.ObjectId -is [string]) { "$($r.ObjectId)" } else { '' })
    }
    # (1) review A MEDIUM: an Open finding the account no longer matches is closed (Superseded) - never left open for ever. Build (2)
    # review A LOW: also when its NEW user is no longer the one the name answers with (read live just now: another id, or a 404 - never on
    # a failed read); a finding for a newer user is raised below as usual. The audit row is written FIRST: no audit = not closed this run.
    foreach ($ev0 in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ a = $script:EpsBreakGlassReuseAttribute } -Query "SELECT EventId, ObjectName, OldValue, NewValue FROM eps.TamperEvent WHERE Attribute = @a AND Status = 'Open'")) {
        if (-not $ev0) { continue }
        $r0 = @($rows | Where-Object { "$($_.UserPrincipalName)" -ieq "$($ev0.ObjectName)" })[0]
        $why = $null
        if (-not $r0) { $why = 'the break-glass account is no longer in the list' }
        elseif (-not [bool]$r0.Enabled -or "$($r0.Directory)" -ne 'Entra') { $why = 'the break-glass account is switched off (or no longer an Entra account)' }
        else {
            $h0 = & $held $r0
            if ($null -ne $h0 -and $h0 -ne "$($ev0.OldValue)".Trim().ToLowerInvariant()) { $why = 'the stored account changed since the finding was raised' }
            else {
                $x0 = $live["$($ev0.ObjectName)".Trim().ToLowerInvariant()]
                $now = if (-not $x0) { $null } elseif ("$($x0.State)" -in 'reused', 'kept') { "$($x0.NewId)".ToLowerInvariant() } elseif ("$($x0.State)" -eq 'ok') { "$($x0.Id)".ToLowerInvariant() } elseif ("$($x0.State)" -eq 'notfound') { '' } else { $null }
                if ($null -ne $now -and $now -ne "$($ev0.NewValue)".Trim().ToLowerInvariant()) { $why = $(if ($now) { 'the sign-in name now belongs to yet another user' } else { 'the sign-in name is no longer in Entra' }) }
            }
        }
        if (-not $why) { continue }
        $audited = $false
        if (Get-Command Write-EpsAuditEvent -ErrorAction SilentlyContinue) { try { $audited = [bool](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'breakglass.reuse.superseded' -Actor $(if ($FoundBy -eq 'targetingRead') { 'Entra Policy Suite engine (break-glass check)' } else { 'Entra Policy Suite engine (tamper monitor)' }) -ActorSource 'job' -Target "TamperEvent|$($ev0.EventId) ($($ev0.ObjectName))" -Outcome 'ok' -OutcomeText "closed (account changed): $why" -RunId $RunId) } catch { $audited = $false } }   # build (3) review A LOW: it returns $false (never throws) when the row is not written
        if (-not $audited) { $notes.Add("break-glass sign-in name finding $($ev0.EventId) is no longer current ($why), but the audit row could not be written - it stays open and is closed on the next run"); continue }
        $n0 = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [long]$ev0.EventId } -Query "UPDATE eps.TamperEvent SET Status = 'Superseded', ResolvedBy = N'Entra Policy Suite (the account changed)', ResolvedAtUtc = SYSUTCDATETIME() WHERE EventId = @id AND Status = 'Open'")
        if ($n0 -ne 1) { continue }
        $closed.Add([long]$ev0.EventId)
        $notes.Add("break-glass sign-in name finding $($ev0.EventId) closed (account changed): $why")
    }
    foreach ($r in $rows) {
        $upn = if ($r.UserPrincipalName -is [string]) { "$($r.UserPrincipalName)".Trim() } else { '' }
        if (-not $upn -or -not $live.ContainsKey($upn.ToLowerInvariant())) { continue }
        $x = $live[$upn.ToLowerInvariant()]
        if ("$($x.State)" -ne 'reused' -or -not "$($x.NewId)") { continue }
        $dupe = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ a = $script:EpsBreakGlassReuseAttribute; o = "$($x.NewId)"; v = "$($x.NewId)" } -Query "SELECT COUNT(*) FROM eps.TamperEvent WHERE Attribute = @a AND ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @o) AND ISNULL(NewValue, N'') = @v AND Status = 'Open'"
        if ([int]$dupe) { continue }
        # 2.1.147: is the stored account itself gone (read once, when the finding is raised; every break-glass check keeps the text true)
        $sdel = [bool]("$($x.Id)" -and (Get-EpsBreakGlassAliveNow -UserPrincipalName $upn -ObjectId "$($x.Id)").State -eq 'replaced')
        $ev = @{ RunId = $RunId; ObjectType = 'User'; ObjectId = "$($x.NewId)"; ObjectName = $upn; TagType = $script:EpsBreakGlassReuseTagType; Attribute = $script:EpsBreakGlassReuseAttribute
                 OldValue = "$($x.Id)"; NewValue = "$($x.NewId)"; Severity = 'High'; Initiator = $null; InitiatorKind = 'unknown'; FoundBy = $FoundBy; Detail = (New-EpsBreakGlassReuseDetail -Upn $upn -StoredDeleted:$sdel); Status = 'Open' }
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $ev -Query "INSERT INTO eps.TamperEvent (RunId, ObjectType, ObjectId, ObjectName, TagType, Attribute, OldValue, NewValue, Severity, Initiator, InitiatorKind, FoundBy, Detail, Status) VALUES (@RunId, @ObjectType, TRY_CONVERT(UNIQUEIDENTIFIER, @ObjectId), @ObjectName, @TagType, @Attribute, @OldValue, @NewValue, @Severity, @Initiator, @InitiatorKind, @FoundBy, @Detail, @Status)" | Out-Null
        $events.Add([pscustomobject]$ev)
        $notes.Add("break-glass account (key $(Get-EpsBreakGlassUpnKey $upn)): its sign-in name now belongs to another user - a High finding is raised; the stored account stays the break-glass account")
    }
    @{ Events = @($events); Notes = @($notes); Superseded = @($closed) }
}
function Save-EpsBreakGlassReuseDecision {
    <# ENGINE (the routes POST /api/tamper/{id}/breakglass/keep | use-new, applied by the engine from the signed request). ONE answer to
       a 'breakGlassAccount' finding, checked again here at the moment it is applied: the finding is Open, the stored id is still the one
       in the finding.
         keep    - the mismatch (stored id + this new user's id) is recorded as answered in eps.UplinkState 'breakglass.reuse' and READ
                   BACK; the finding closes (Accepted). The stored id stays the break-glass account; the new user gets nothing.
         replace - -Role must be SuperAdmin (a reason is optional - NO-REASON-1). The name is read live again and must still answer with exactly the
                   new user of the finding; the stored id is replaced (only while it is still the old one) and READ BACK; the answer is
                   cleared; the finding closes; the alert recipients get a mail (Send-EpsBreakGlassReuseMail). The stored id may be the last known one (cleared on a 404).
       Never throws. -> @{ Result = ok | missing | notkind | closed | changed | refused | failed; Text; Before; After; Mailed } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][long]$EventId, [Parameter(Mandatory)][ValidateSet('keep', 'replace')][string]$Decision,
          [Parameter(Mandatory)][string]$By, [string]$Role = '', [string]$Reason = '')
    $no = { param($r, $t) @{ Result = $r; Text = $t; Before = $null; After = $null; Mailed = $false } }
    try {
        $e = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = $EventId } -Query 'SELECT EventId, Status, ObjectName, Attribute, OldValue, NewValue FROM eps.TamperEvent WHERE EventId = @id')[0]
        if (-not $e) { return (& $no 'missing' 'no such finding') }
        if ("$($e.Attribute)" -ne $script:EpsBreakGlassReuseAttribute) { return (& $no 'notkind' 'this finding is not about a break-glass sign-in name') }
        if ("$($e.Status)" -ne 'Open') { return (& $no 'closed' "this finding is already closed$(if ("$($e.Status)" -eq 'Superseded') { ' (account changed)' }) - reload the page") }
        $upn = "$($e.ObjectName)".Trim(); $old = "$($e.OldValue)".Trim().ToLowerInvariant(); $new = "$($e.NewValue)".Trim().ToLowerInvariant()
        $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ u = $upn } -Query "SELECT CONVERT(NVARCHAR(40), ObjectId) AS ObjectId FROM eps.BreakGlassAccount WHERE UserPrincipalName = @u AND Directory = 'Entra' AND Enabled = 1")[0]
        if (-not $row) { return (& $no 'changed' 'the break-glass account is no longer in the list, or is switched off - reload the page') }
        $key = Get-EpsBreakGlassUpnKey $upn
        # the stored id, else (cleared on a 404 - review A HIGH) the account's last known id
        $stNull = -not ($row.ObjectId -is [string] -and "$($row.ObjectId)")
        $cur = if (-not $stNull) { "$($row.ObjectId)".ToLowerInvariant() } else { $e1 = (Get-EpsBreakGlassReuseState -ConnectionString $ConnectionString)[$key]; if ($e1 -and "$($e1.last)") { "$($e1.last)".ToLowerInvariant() } else { '' } }
        if ($cur -ne $old) { return (& $no 'changed' 'the stored account changed since the finding was raised - nothing is changed; reload the page') }
        $before = [ordered]@{ account = $upn; storedId = $old; newUserId = $new }
        # build (3) review B: keep = Accepted (Closed (stored account kept)), use-new = Replaced (Closed (new account used)) - the page tells them apart
        $close = { param($st = 'Accepted') [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $EventId; b = $By; st = $st } -Query "UPDATE eps.TamperEvent SET Status = @st, ResolvedBy = @b, ResolvedAtUtc = SYSUTCDATETIME() WHERE EventId = @id AND Status = 'Open'") }
        if ($Decision -eq 'keep') {
            Set-EpsBreakGlassReuseEntry -ConnectionString $ConnectionString -Key $key -Set @{ stored = $old; live = $new; ack = $true; at = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') }   # (who: the audit trail - no name here)
            $rb = (Get-EpsBreakGlassReuseState -ConnectionString $ConnectionString)[$key]
            if (-not ($rb -and "$($rb.stored)" -eq $old -and "$($rb.live)" -eq $new -and $rb.ack)) { return (& $no 'failed' 'the answer could not be read back - the finding stays open; try again') }
            if ((& $close) -ne 1) { return (& $no 'changed' 'the finding changed while it was answered - reload the page') }
            return @{ Result = 'ok'; Text = "Kept: the stored account stays the break-glass account $upn. The new user with this sign-in name gets nothing. Recorded and read back."; Before = $before; After = [ordered]@{ decision = 'keep'; account = $upn; storedId = $old; answered = $true }; Mailed = $false }
        }
        # replace: a SuperAdmin, checked here again (the route checked the role too); no reason needed (NO-REASON-1)
        if ("$Role" -ne 'SuperAdmin') { return (& $no 'refused' 'only a SuperAdmin can use the new account instead') }
        $live = $null
        try { $live = "$((Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString($upn))?`$select=id").id)".Trim().ToLowerInvariant() }
        catch { return (& $no 'failed' 'the sign-in name could not be read now - nothing is changed; try again shortly') }
        if ($live -ne $new) { return (& $no 'changed' 'the sign-in name now belongs to another user than the one in this finding - nothing is changed; the next check raises a new finding') }
        # only while it is still the old one: the stored id itself, or - cleared on a 404 - no stored id at all
        $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ u = $upn; n = $new; o = $old; z = [int]$stNull } -Query "UPDATE eps.BreakGlassAccount SET ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @n) WHERE UserPrincipalName = @u AND Directory = 'Entra' AND ((@z = 0 AND ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @o)) OR (@z = 1 AND ObjectId IS NULL))")
        if ($n -ne 1) { return (& $no 'changed' 'the stored account changed while it was replaced - nothing is changed; reload the page') }
        $back = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ u = $upn } -Query "SELECT CONVERT(NVARCHAR(40), ObjectId) FROM eps.BreakGlassAccount WHERE UserPrincipalName = @u AND Directory = 'Entra'")".ToLowerInvariant()
        if ($back -ne $new) { return (& $no 'failed' "the new account could not be read back (the list shows $(if ($back) { $back } else { 'no id' })) - check Get Started > Break-glass accounts") }
        try { Set-EpsBreakGlassReuseEntry -ConnectionString $ConnectionString -Key $key -Remove } catch { }
        [void](& $close 'Replaced')
        $m = Send-EpsBreakGlassReuseMail -ConnectionString $ConnectionString -Upn $upn -OldId $old -NewId $new -By $By -Reason "$Reason".Trim()
        @{ Result = 'ok'; Text = "Changed: the break-glass account $upn is now the new user with this sign-in name. The old account is no longer a break-glass account in Entra Policy Suite. Read back$(if ($m.Sent) { ' and mailed to the alert recipients' } else { " - the mail could not be sent ($($m.Reason))" })."
           Before = $before; After = [ordered]@{ decision = 'replace'; account = $upn; storedId = $new; oldId = $old; mailed = [bool]$m.Sent }; Mailed = [bool]$m.Sent }
    } catch { & $no 'failed' "not done: $((("$($_.Exception.Message)") -split "`n")[0])" }
}

function Send-EpsBreakGlassReuseMail {
    # ENGINE. The mail after "Use the new account instead" (2.1.131 BG-REUSE-1 (b)) to the alert recipients. Never throws: @{ Sent; Reason }.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Upn, [string]$OldId, [string]$NewId, [string]$By, [string]$Reason)
    try {
        $cfg = Get-EpsMailConfig -ConnectionString $ConnectionString
        $html = New-EpsMailBody -Summary "A SuperAdmin changed which account is the break-glass account ${Upn}: Entra Policy Suite now uses the new user with this sign-in name. The old account is no longer a break-glass account here." `
            -Rows (@([pscustomobject]@{ Item = 'Break-glass account'; Value = $Upn }, [pscustomobject]@{ Item = 'Old account (object id)'; Value = $OldId }, [pscustomobject]@{ Item = 'New account (object id)'; Value = $NewId }, [pscustomobject]@{ Item = 'Changed by'; Value = $By }) + @(if ("$Reason".Trim()) { [pscustomobject]@{ Item = 'Reason'; Value = "$Reason".Trim() } })) -Columns 'Item', 'Value' `
            -WhatToDo 'If you did not expect this, open Tamper Detection and the audit trail now, and check that every Conditional Access policy excludes the right account.' -ButtonText 'Open Tamper Detection' -ButtonPage 'tamper' `
            -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; PortalEnvironmentId = "$($cfg.InvardiaEnvironmentId)" }
        # 2.1.142 MAIL-2 pts 1 + 2: a break-glass change is a pinned security mail (never switched off; the button follows the audience)
        Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $cfg.Environment -What "Break-glass account changed: $Upn" -Severity 'Action needed') -Html $html -Importance 'high' -PrefType 'tamper' -Severity 'critical' -Pinned
    } catch { @{ Sent = $false; Reason = (("$($_.Exception.Message)") -split "`n")[0] } }
}

# ---- 2.1.147 BG-GONE-1 (a real tenant, 2026-12-17: a break-glass account on the list was deleted in Entra and nobody was told) -------
# Every enabled Entra account on the break-glass list is read about every 15 minutes, inside an engine run that is already going
# (Test-EpsBreakGlassAliveCarrier; job-entry.ps1, the end of the run - never a job start of its own), whatever module is on:
#   deleted / disabled (or never found in Entra) = ONE High, Open finding (eps.TamperEvent, Attribute 'breakGlassGone') and ONE critical
#   mail that no alert level and no personal setting holds back; it closes by itself when the account works again or leaves the list,
#   and a later deletion is a new finding. A read that fails is NOT KNOWN: no finding, an open one stays, the list says so.
# The account is read by its stored (or last known) object id, so a renamed account is not called deleted. The last answer per account
# is eps.UplinkState 'breakglass.alive' (by account key, never a name) - the break-glass list shows it.
$script:EpsBreakGlassGoneNoRestore = 'this finding has no Restore and no Accept: it closes by itself when the account works again in Entra or is taken off the break-glass list'
$script:EpsBreakGlassAliveMinutes = 10      # at most one check per 10 minutes (the runs that carry it come every 15 minutes or more often)
$script:EpsBreakGlassSettleMinutes = 15     # an account saved this short ago may not be readable everywhere in Entra yet
$script:EpsBreakGlassNeverSeenHours = 24    # an account that was never in Entra: time to create it before it is a finding

function Test-EpsBreakGlassAliveCarrier {
    # PURE. The engine runs that carry the check: every work job - never the scheduler's checks, the web app or the set-up / support /
    # probe / update jobs (they run as another identity)
    param([string]$Job)
    [bool]($Job -and $Job -notin 'Tick', 'Wake', 'Web', 'DbInit', 'SupportAccess', 'SupportRead', 'MailProbe', 'Update')
}

function Request-EpsBreakGlassAliveTurn {
    # ENGINE. $true = this run does the check now: the one UPDATE (or the first INSERT) wins, two runs at the same moment never both do it
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$Minutes = $script:EpsBreakGlassAliveMinutes)
    [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsBreakGlassAliveStateName; m = $Minutes } -Query @"
MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT @n AS Name) AS s ON t.Name = s.Name
WHEN MATCHED AND t.UpdatedAtUtc <= DATEADD(MINUTE, -@m, SYSUTCDATETIME()) THEN UPDATE SET UpdatedAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, N'{}');
"@) -eq 1
}

function Get-EpsBreakGlassAliveNow {
    <# ENGINE (GET only). ONE account as Entra has it now. -> @{ State; SinceUtc; Purged; Message }:
         ok | disabled | deleted (SinceUtc from Entra's deleted users; Purged = not there any more either; Confirmed = Entra's deleted users
         has its record) | replaced (the account is gone and its sign-in name answers with another account, not -KeptId = the one a person
         already answered "Keep the stored account" for) | missing (never found in Entra) | unknown (the read failed, or the account was
         saved a moment ago) #>
    param([Parameter(Mandatory)][string]$UserPrincipalName, [string]$ObjectId, $SavedAtUtc, [datetime]$NowUtc = [datetime]::UtcNow, [string]$KeptId = '')
    $upn = "$UserPrincipalName".Trim(); $ans = { param($s, $m = '', $since = $null, $purged = $false, $sure = $false) @{ State = $s; SinceUtc = $since; Purged = $purged; Confirmed = $sure; Message = $m } }
    $first = { param($e) ((("$($e.Exception.Message)") -split "`n")[0]).Replace([uri]::EscapeDataString($upn), '<account>').Replace($upn, '<account>') }
    $age = if ($SavedAtUtc -is [datetime]) { $NowUtc - [datetime]::SpecifyKind($SavedAtUtc, 'Utc') } else { [timespan]::MaxValue }
    try { $u = Invoke-EpsGraph -Path "users/$(if ($ObjectId) { $ObjectId } else { [uri]::EscapeDataString($upn) })?`$select=id,accountEnabled" }
    catch {
        if (-not (Test-EpsGraphNotFound -ErrorRecord $_)) { return (& $ans 'unknown' (& $first $_)) }
        if (-not $ObjectId) { if ($age.TotalHours -lt $script:EpsBreakGlassNeverSeenHours) { return (& $ans 'unknown' 'it is not in Entra yet') }; return (& $ans 'missing') }
        # the account made again under the same sign-in name: not "deleted" - the question of BG-REUSE-1 (use the new account, or keep)
        try { $nw = "$((Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString($upn))?`$select=id").id)"; if ($nw -and $nw -ieq $ObjectId) { return (& $ans 'unknown' 'Entra answers with the account by name but not by id') }; if ($nw -and $nw -ine $KeptId) { return (& $ans 'replaced') } }
        catch { if (-not (Test-EpsGraphNotFound -ErrorRecord $_)) { return (& $ans 'unknown' (& $first $_)) } }
        # Entra keeps a deleted user for 30 days, with the time it was deleted (the same right, User.Read.All)
        $gone = $false
        try {
            $d = Invoke-EpsGraph -Path "directory/deletedItems/$ObjectId`?`$select=id,deletedDateTime"
            $at = if ($d.deletedDateTime -is [datetime]) { $d.deletedDateTime.ToUniversalTime() } elseif ("$($d.deletedDateTime)") { try { [datetime]::Parse("$($d.deletedDateTime)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal') } catch { $null } }
            return (& $ans 'deleted' '' $at $false $true)
        } catch { $gone = Test-EpsGraphNotFound -ErrorRecord $_ }
        if ($age.TotalMinutes -lt $script:EpsBreakGlassSettleMinutes) { return (& $ans 'unknown' 'it was saved a moment ago and Entra does not answer with it yet') }
        return (& $ans 'deleted' '' $null $gone)
    }
    if ($u.accountEnabled -eq $true) { return (& $ans 'ok') }
    if ($u.accountEnabled -eq $false) { return (& $ans 'disabled') }
    & $ans 'unknown' 'Entra did not say whether the account is enabled'
}

function New-EpsBreakGlassGoneDetail {
    # PURE. The finding's text: which account, what happened and since when, how many working accounts are left, what to do
    param([Parameter(Mandatory)][string]$Upn, [Parameter(Mandatory)][string]$State, $SinceUtc, [bool]$Purged, [int]$Left, [int]$NotKnown)
    $ci = [Globalization.CultureInfo]::InvariantCulture; $off = 'take it off the list in Get Started > Break-glass accounts'
    $what = switch ($State) {
        'deleted'  { "is deleted in Entra$(if ($SinceUtc -is [datetime]) { " since $($SinceUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", $ci))" })." }   # ISO: the page and the mail show it in their own time zone
        'disabled' { 'is disabled in Entra: nobody can sign in with it.' }
        default    { 'is not in Entra.' }
    }
    $count = if ($Left -le 0) { 'No working break-glass account is left: if a Conditional Access policy locks your admins out, nobody can get in.' }
             elseif ($Left -eq 1) { 'Only 1 working break-glass account is left - keep at least two.' }
             else { "$Left working break-glass accounts are left." }
    # (with a read that failed the count is what is known, never "none is left")
    if ($NotKnown -gt 0) { $count = "$(if ($Left -le 0) { 'No other account on the list is known to work' } else { "$Left working break-glass account(s) known" }); $NotKnown could not be read in this check. Keep at least two that work." }
    $do = switch ($State) {
        'deleted'  { if ($Purged) { "It is no longer among Entra's deleted users, so it cannot be restored: $off and add a new one." }
                     else { "Restore it in Entra (Users > Deleted users, $(if ($SinceUtc -is [datetime]) { "until $($SinceUtc.AddDays(30).ToString('yyyy-MM-dd', $ci))" } else { 'within 30 days of the deletion' })), or $off." } }
        'disabled' { "Enable it in Entra, or $off." }
        default    { "Create it in Entra, correct its name, or $off." }
    }
    "Break-glass account $Upn $what $count What to do: $do"
}

function Invoke-EpsBreakGlassAliveCheck {
    <# ENGINE. The check itself (see the block comment above): one GET per account, the findings raised / refreshed / closed, the state
       stored, the mail sent. -> @{ Raised; Closed; Left; NotKnown; Mail; Notes } (notes name an account by its key only) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version = '2.0.0', [datetime]$NowUtc = [datetime]::UtcNow)
    $notes = [System.Collections.Generic.List[string]]::new(); $raised = 0; $closed = 0
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT UserPrincipalName, CONVERT(NVARCHAR(40), ObjectId) AS ObjectId, UpdatedAtUtc FROM eps.BreakGlassAccount WHERE Enabled = 1 AND Directory = 'Entra'" | Where-Object { $_ -and "$($_.UserPrincipalName)".Trim() })
    $reuse = try { Get-EpsBreakGlassReuseState -ConnectionString $ConnectionString } catch { $null }
    $live = @{}; $state = [ordered]@{}; $prev = Get-EpsBreakGlassAliveState -ConnectionString $ConnectionString
    foreach ($r in $rows) {
        $upn = "$($r.UserPrincipalName)".Trim(); $key = Get-EpsBreakGlassUpnKey $upn
        $id = if ($r.ObjectId -is [string]) { "$($r.ObjectId)".Trim().ToLowerInvariant() } else { '' }
        # the id of an account that answered 404 before is kept as its last known one (Resolve-EpsBreakGlassAccountLive)
        $x = if (-not $id -and $null -eq $reuse) { @{ State = 'unknown'; Message = 'its last known id could not be read' } }
             else { if (-not $id -and $reuse[$key] -and "$($reuse[$key].last)") { $id = "$($reuse[$key].last)".ToLowerInvariant() }; Get-EpsBreakGlassAliveNow -UserPrincipalName $upn -ObjectId $id -SavedAtUtc $r.UpdatedAtUtc -NowUtc $NowUtc -KeptId $(if ($id -and $reuse -and $reuse[$key] -and $reuse[$key].ack -and "$($reuse[$key].stored)" -ieq $id) { "$($reuse[$key].live)" }) }
        # one "not found" without a record among Entra's deleted users is not enough: the next check must say the same ('suspect' is kept)
        $keep = $x.State
        if ($x.State -eq 'deleted' -and -not $x.Confirmed -and "$(if ($prev[$key]) { $prev[$key].s })" -notin 'suspect', 'deleted') { $keep = 'suspect'; $x.State = 'unknown'; $x.Message = 'Entra did not find it, and has no record of a deletion' }
        $x.Upn = $upn; $x.Id = $id; $live[$upn.ToLowerInvariant()] = $x
        $state[$key] = [ordered]@{ s = $keep; at = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ'); since = $(if ($x.SinceUtc -is [datetime]) { $x.SinceUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') }) }
        if ($x.State -eq 'unknown') { $notes.Add("break-glass account (key $key): not known this time - $($x.Message); read again at the next check") }
    }
    $left = @($live.Values | Where-Object { $_.State -eq 'ok' }).Count; $nk = @($live.Values | Where-Object { $_.State -eq 'unknown' }).Count
    $text = { param($x) New-EpsBreakGlassGoneDetail -Upn $x.Upn -State $x.State -SinceUtc $x.SinceUtc -Purged ([bool]$x.Purged) -Left $left -NotKnown $nk }
    # an account made again: the finding of BG-REUSE-1 (Keep the stored account / Use the new account instead), raised by its own check
    if (@($live.Values | Where-Object { $_.State -eq 'replaced' }).Count) { try { $rc = Invoke-EpsBreakGlassReuseCheck -ConnectionString $ConnectionString -RunId $null -FoundBy 'breakGlassCheck'; $raised += @($rc.Events).Count; foreach ($n0 in @($rc.Notes)) { $notes.Add($n0) } } catch { $notes.Add("the break-glass sign-in names could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - tried again at the next check") } }
    # ... and its text says whether the stored account is deleted or only its name moved (an account not known this time: left as it is)
    foreach ($x in @($live.Values | Where-Object { $_.State -in 'replaced', 'ok', 'disabled' })) {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ a = $script:EpsBreakGlassReuseAttribute; n = $x.Upn; d = (New-EpsBreakGlassReuseDetail -Upn $x.Upn -StoredDeleted:($x.State -eq 'replaced')) } -Query "UPDATE eps.TamperEvent SET Detail = @d WHERE Attribute = @a AND ObjectName = @n AND Status = 'Open' AND Detail <> @d")
    }
    $have = @{}; $back = [System.Collections.Generic.List[object]]::new()
    foreach ($e in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ a = $script:EpsBreakGlassGoneAttribute } -Query "SELECT EventId, ObjectName, NewValue, Detail, AlertedAtUtc FROM eps.TamperEvent WHERE Attribute = @a AND Status = 'Open'")) {
        if (-not $e) { continue }
        $k = "$($e.ObjectName)".Trim().ToLowerInvariant(); $x = $live[$k]
        if ($x -and $x.State -eq 'unknown') { $have[$k] = $true; continue }   # a failed read never closes a finding
        if ($x -and $x.State -eq "$($e.NewValue)") {
            $have[$k] = $true; $d = & $text $x
            # the number of accounts left moves with the others: an open finding always says it as it is now
            if ($d -cne "$($e.Detail)") { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$e.EventId; d = $d } -Query "UPDATE eps.TamperEvent SET Detail = @d WHERE EventId = @i AND Status = 'Open'") }
            continue
        }
        $by = if (-not $x) { 'the account is off the break-glass list' } elseif ($x.State -eq 'ok') { 'the account works again' } elseif ($x.State -eq 'replaced') { 'the account was made again under the same sign-in name' } else { "the account is now $($x.State)" }
        # the audit row FIRST, as the reuse finding: no audit = not closed in this check
        $audited = $false
        if (Get-Command Write-EpsAuditEvent -ErrorAction SilentlyContinue) { try { $audited = [bool](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'breakglass.gone.closed' -Actor 'Entra Policy Suite engine (break-glass check)' -ActorSource 'job' -Target "TamperEvent|$($e.EventId) ($($e.ObjectName))" -Outcome 'ok' -OutcomeText "closed: $by") } catch { $audited = $false } }
        if (-not $audited) { $have[$k] = $true; $notes.Add("break-glass finding $($e.EventId) is over ($by), but the audit row could not be written - it is closed at the next check"); continue }
        $nc = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$e.EventId; b = "Entra Policy Suite ($by)" } -Query "UPDATE eps.TamperEvent SET Status = 'Superseded', ResolvedBy = @b, ResolvedAtUtc = SYSUTCDATETIME() WHERE EventId = @i AND Status = 'Open'")
        $closed += $nc; $notes.Add("break-glass finding $($e.EventId) closed: $by")
        if ($nc -eq 1 -and $e.AlertedAtUtc -is [datetime] -and (-not $x -or $x.State -eq 'ok')) { $back.Add(@{ Account = "$($e.ObjectName)"; Why = $by }) }
    }
    foreach ($k in @($live.Keys)) {
        $x = $live[$k]; if ($x.State -notin 'deleted', 'disabled', 'missing' -or $have[$k]) { continue }
        # (only while none is open for the account: two checks at the same moment raise one)
        $ins = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ o = $(if ($x.Id) { $x.Id } else { "$([guid]::Empty)" }); n = $x.Upn; t = $script:EpsBreakGlassReuseTagType; a = $script:EpsBreakGlassGoneAttribute; s = $x.State; d = (& $text $x) } `
            -Query "INSERT INTO eps.TamperEvent (ObjectType, ObjectId, ObjectName, TagType, Attribute, OldValue, NewValue, Severity, InitiatorKind, FoundBy, Detail, Status) SELECT N'User', TRY_CONVERT(UNIQUEIDENTIFIER, @o), @n, @t, @a, N'working', @s, N'High', N'unknown', N'breakGlassCheck', @d, N'Open' WHERE NOT EXISTS (SELECT 1 FROM eps.TamperEvent WITH (UPDLOCK, HOLDLOCK) WHERE Attribute = @a AND ObjectName = @n AND Status = N'Open')")
        if ($ins -ne 1) { continue }
        $raised++; $notes.Add("break-glass account (key $(Get-EpsBreakGlassUpnKey $x.Upn)): $($x.State) in Entra - a critical finding is raised; $left working account(s) left")
    }
    # (the time stays the turn's own - Request-EpsBreakGlassAliveTurn)
    try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsBreakGlassAliveStateName; v = (ConvertTo-Json -InputObject $state -Compress -Depth 4) } -Query @"
MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT @n AS Name) AS s ON t.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v
WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);
"@) } catch { $notes.Add("the break-glass list's state could not be stored ($((("$($_.Exception.Message)") -split "`n")[0]))") }
    if ($back.Count) { $rm = Send-EpsBreakGlassResolvedMail -ConnectionString $ConnectionString -Accounts $back.ToArray() -Left $left -Version $Version; $notes.Add("break-glass alert over: $($back.Count) account(s), $(if ($rm.Sent) { 'mailed' } else { "NOT mailed - $($rm.Reason)" })") }
    $mail = Send-EpsBreakGlassGoneAlert -ConnectionString $ConnectionString -Version $Version
    if ($mail.Findings) { $notes.Add("break-glass alert: $($mail.Findings) account(s), $(if ($mail.Sent) { 'mailed' } else { "NOT mailed - $($mail.Reason); tried again at the next check" })") }
    @{ Raised = $raised; Closed = $closed; Left = $left; NotKnown = $nk; Mail = $mail; Notes = @($notes) }
}

function Send-EpsBreakGlassResolvedMail {
    # ENGINE. ALERT-MAIL-1 point 2: ONE short mail when a problem that was mailed is over (the account works again, or is off the list), to
    # the same people. Never throws. -> @{ Sent; Reason }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][object[]]$Accounts, [int]$Left, [string]$Version = '2.0.0')
    try {
        $cfg = Get-EpsMailConfig -ConnectionString $ConnectionString
        $what = if ($Accounts.Count -eq 1) { "Resolved: break-glass account $($Accounts[0].Account)" } else { "Resolved: $($Accounts.Count) break-glass accounts" }
        $html = New-EpsMailBody -Summary "$(@($Accounts | ForEach-Object { "$($_.Account): $($_.Why)." }) -join ' ') $Left break-glass account(s) on your list work now$(if ($Left -lt 2) { ' - keep at least two' })." `
            -WhatToDo $(if ($Left -lt 2) { 'Add a break-glass account, so at least two work.' } else { 'Nothing more to do.' }) -ButtonText 'Open Tamper Detection' -ButtonPage 'tamper' `
            -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; Version = $Version; PortalEnvironmentId = "$($cfg.InvardiaEnvironmentId)" }
        Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $cfg.Environment -What $what) -Html $html -PrefType 'tamper' -Severity 'critical' -AlertId 'eps.tamper.high' -Pinned
    } catch { @{ Sent = $false; Reason = (("$($_.Exception.Message)") -split "`n")[0] } }
}

function Send-EpsBreakGlassGoneAlert {
    # ENGINE. ONE critical mail for the open findings not mailed yet (the tamper alert's pattern: marked when it was sent, a failed send is
    # tried again at the next check). Pinned: no alert level and no personal setting holds it. Never throws. -> @{ Findings; Sent; Reason }
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version = '2.0.0')
    $n = 0
    try {
        # (2.1.147: + an account whose sign-in name now belongs to another one - the finding of BG-REUSE-1, with its two answers)
        $open = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ a = $script:EpsBreakGlassGoneAttribute; b = $script:EpsBreakGlassReuseAttribute } -Query "SELECT EventId, ObjectName, Attribute, NewValue, Detail, FoundAtUtc FROM eps.TamperEvent WHERE Attribute IN (@a, @b) AND Status = 'Open' AND AlertedAtUtc IS NULL ORDER BY FoundAtUtc" | Where-Object { $_ })
        $n = $open.Count; if (-not $n) { return @{ Findings = 0; Sent = $false; Reason = 'nothing new to alert' } }
        $cfg = Get-EpsMailConfig -ConnectionString $ConnectionString
        $word = @{ deleted = 'deleted'; disabled = 'disabled'; missing = 'not in Entra' }
        $reu = @($open | Where-Object { "$($_.Attribute)" -eq $script:EpsBreakGlassReuseAttribute }).Count
        $what = if ($n -eq 1) { "Break-glass account $(if ($reu) { 'name belongs to another account' } else { $word["$($open[0].NewValue)"] }): $($open[0].ObjectName)" } else { "$n break-glass accounts need you" }
        $html = New-EpsMailBody -Summary 'A break-glass account is your way in when Conditional Access locks everyone else out. This is what Entra Policy Suite found:' `
            -Rows @($open | ForEach-Object { [pscustomobject]@{ Account = $_.ObjectName; Found = (Format-EpsMailTime -Utc ([datetime]$_.FoundAtUtc) -TimeZone "$($cfg.TimeZone)"); 'What happened and what to do' = [regex]::Replace("$($_.Detail)", '\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', { param($m) Format-EpsMailTime -Utc $m.Value -TimeZone "$($cfg.TimeZone)" }) } }) -Columns 'Account', 'Found', 'What happened and what to do' `
            -WhatToDo "Fix each account now.$(if ($reu) { ' If you made the account again, a SuperAdmin presses Use the new account instead on the Tamper Detection page. If you did not, find out who made the user first.' }) A finding closes by itself at the next check after the account works again or is off the list." -ButtonText 'Open Tamper Detection' -ButtonPage 'tamper' `
            -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; Version = $Version; PortalEnvironmentId = "$($cfg.InvardiaEnvironmentId)" }
        $r = Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $cfg.Environment -What $what -Severity 'Action needed') -Html $html -Importance 'high' -PrefType 'tamper' -Severity 'critical' -AlertId 'eps.tamper.high' -Pinned
        $ok = [bool]$r.Sent -and -not $r.Skipped
        if ($ok) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query "UPDATE eps.TamperEvent SET AlertedAtUtc = SYSUTCDATETIME() WHERE EventId IN ($((@($open | ForEach-Object { [long]$_.EventId })) -join ','))") }
        @{ Findings = $n; Sent = $ok; Reason = $r.Reason }
    } catch { @{ Findings = $n; Sent = $false; Reason = (("$($_.Exception.Message)") -split "`n")[0] } }
}
