# EntraPolicySuite -- GET-STARTED, the onboarding check (DESIGN §5.10; owner 2026-11-03: "i also need a get started
# wizard to onboard fxbreak glass, auth methods, naming conv for groups etc. see all req in v1 scripts").
#
# The ENGINE reads the tenant (GETs only - this file writes nothing in the tenant) and stores one row per item
# (eps.OnboardingCheck); the web app's Get started page shows the stored rows. What v1's scripts set up before anything
# ran is data: engine/onboarding/defaults.json. The same check feeds the heartbeat's setupSteps (FLEET-STEPS, DESIGN §8).
# Creating what is missing ("Check + create on approval", owner 2026-11-03) comes step by step, each one a pinned engine
# write like the stage move (EPS-CaWrite.ps1) - none is in this file.

Set-StrictMode -Off

$script:EpsOnboardingDefaultsCache = $null
# 2.1.90 UX-B (owner 2026-12-05 "have you thought about what i as admin needs, like a button to create or info about that is
# missing or cmdlets on how t fix" / "where is the shared mailbox setup in the get started"): each step names its task and,
# where a person outside the app must act, who does it and with what
$script:EpsOnboardingSteps = @(
    [ordered]@{ key = 'rights';    title = 'Tenant and rights';                    what = 'The engine''s Microsoft Graph rights and the Exchange role - a Global Administrator (or Privileged Role Administrator) grants a missing one with Grant-EpsEnginePermissions.ps1.' }
    [ordered]@{ key = 'breakglass'; title = 'Break-glass';                        what = 'The emergency accounts every Conditional Access policy excludes, and the principles they must meet. A SuperAdmin adds them to the list and creates a missing account here; a Global Administrator registers their FIDO2 keys in the Microsoft Entra admin center.' }
    [ordered]@{ key = 'auth';      title = 'Authentication methods and strengths'; what = 'The FIDO2 and Windows Hello strengths the templates name (a SuperAdmin creates a missing one here), and the methods the tenant allows (an Authentication Policy Administrator switches one on in the Microsoft Entra admin center).' }
    # 2.1.146 (DESIGN 15.2b): no step checks a group - a deploy or an assignment checks the groups it needs; the rights a module needs show in
    # that module's Set up ('rights-<module>': read with the others, split in Get-EpsOnboardingOverview)
    [ordered]@{ key = 'rights-ca'; title = 'Rights for Conditional Access';        what = 'The rights only Conditional Access needs, and the licences its templates need.' }
    [ordered]@{ key = 'rights-tagging'; title = 'Rights for tagging';              what = 'The rights only tagging needs - a write right only while a mode is Live.' }
    [ordered]@{ key = 'locations'; title = 'Named locations';                     what = 'Denied countries, your trusted locations (your office / NAT IPs - a SuperAdmin adds them here) and the service tags.' }
    [ordered]@{ key = 'tags';      title = 'Tag attributes and rules';            what = 'Which extension attribute holds which tag, the rules, and the AD Connect sync account left out - an Admin sets them on the Tag types, Tagging rules and Settings pages.' }
    [ordered]@{ key = 'mail';      title = 'Mail and alerts';                     what = 'The mailbox the alerts are sent from - a shared mailbox the install creates (or an Exchange admin with Initialize-EpsMailSender.ps1) - and who receives them.' }
    [ordered]@{ key = 'hybrid';    title = 'Hybrid AD';                           what = 'The worker that writes the tags of AD-synced users - an AD admin and a server admin install it with the three commands on the Hybrid worker page.' }
    [ordered]@{ key = 'reports';   title = 'Reports';                             what = 'The identity report''s AD OU patterns - an Admin sets them in Settings > Identity report.' }
)
# which module a right belongs to; a right not listed is needed always (Get Started > Tenant and rights). 'intune' and
# 'reports' have no Set up: shown on Tenant and rights while they are on
# (the map is data: rightModule in engine/onboarding/defaults.json)
$script:EpsOnboardingStates = @('ok', 'missing', 'check', 'info', 'unknown')

function Get-EpsCustomStrengthKeys {
    # PURE. 2.1.152 PASSKEY-1: the authentication strengths Entra Policy Suite creates (custom ones; Microsoft's built-in
    # Phishing-resistant MFA is never created) - FIDO and WHfB (existing policies keep them), PasskeyDeviceBound and PasskeyRegister
    param($Defaults)
    if (-not $Defaults) { $Defaults = Get-EpsOnboardingDefaults }
    $all = $Defaults.authStrengths
    $has = { param($k) if ($all -is [System.Collections.IDictionary]) { $all.Contains($k) } else { [bool]$all.$k } }
    $get = { param($k) if ($all -is [System.Collections.IDictionary]) { $all[$k] } else { $all.$k } }
    ,@(@('FIDO', 'WHfB', 'PasskeyDeviceBound', 'PasskeyRegister', 'BreakGlassTap', 'BreakGlassPhone') | Where-Object { (& $has $_) -and -not (& $get $_).builtIn })
}

function Get-EpsOnboardingDefaults {
    if ($script:EpsOnboardingDefaultsCache) { return $script:EpsOnboardingDefaultsCache }
    $script:EpsOnboardingDefaultsCache = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'onboarding\defaults.json') -Raw | ConvertFrom-Json -AsHashtable
    $script:EpsOnboardingDefaultsCache
}
function Get-EpsOnboardingStepList { @($script:EpsOnboardingSteps) }

function Invoke-EpsOnboardingGraph {
    # one GET for the check: @{ Ok; Value; Denied; Error } - a refusal (403) says which right is missing, never throws
    param([Parameter(Mandatory)][string]$Path, [switch]$All, [switch]$Eventual)
    try { @{ Ok = $true; Value = $(if ($All) { @(Invoke-EpsGraph -Path $Path -All -Eventual:$Eventual) } else { Invoke-EpsGraph -Path $Path -Eventual:$Eventual }) } }
    catch { $m = "$($_.Exception.Message)"; @{ Ok = $false; Denied = [bool]($m -match '(?i)-> 403|Authorization_RequestDenied|Insufficient privileges'); Error = (($m -split '->')[-1]).Trim() } }
}

# 2.1.114 (owner 2026-12-09 on "Check the tenant": "why is the chk so slow" / "you can make scale out to many parallel
# thread"): the group reads go in Graph $batch calls of 20 GETs (one call where the check sent 20). 1 = one GET per path
# (the path the check had before; the tests compare both).
$script:EpsOnboardingBatchSize = 20
$script:EpsOnboardingEmptyText = 'empty (0 members) - fine unless you expect members'
# coordinator 2026-12-09 (the owner's "scale out to many parallel thread"): up to 6 $batch calls are SENT AT ONCE from one
# thread (.NET HttpClient SendAsync + Task.WaitAll - no runspace, so the token, the watchdog and the test hooks stay on this
# thread). The parallel send is used only with the product's own HTTP (EPS-Graph $script:EpsHttpStock); a stubbed or
# overridden $script:EpsHttp (a test, a live check) is sent one by one through Invoke-EpsGraph - the same answers.
# $script:EpsOnboardingWaveSend: a test hook, param($Bodies) -> one @{ Status; Headers; Body } per body, in order.
$script:EpsOnboardingWave = 6
$script:EpsOnboardingWaveSend = $null
$script:EpsOnboardingHttpClient = $null
function Send-EpsGraphBatchWave {
    <# Up to -Wave $batch POSTs at once from ONE thread: HttpClient.SendAsync for each, then Task.WaitAll. One answer per body,
       in order: @{ Status; Headers (Retry-After in seconds); Body (text) }; a request with no HTTP answer = Status 0. #>
    param([string[]]$Bodies = @(), [Parameter(Mandatory)][string]$Token, [string]$Root = $script:EpsGraphBase)
    if (-not $script:EpsOnboardingHttpClient) { $script:EpsOnboardingHttpClient = [System.Net.Http.HttpClient]::new(); $script:EpsOnboardingHttpClient.Timeout = [TimeSpan]::FromSeconds(120) }
    $c = $script:EpsOnboardingHttpClient
    $tasks = [System.Collections.Generic.List[System.Threading.Tasks.Task[System.Net.Http.HttpResponseMessage]]]::new()
    foreach ($b in @($Bodies)) {
        $m = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post, "$($Root.TrimEnd('/'))/`$batch")
        [void]$m.Headers.TryAddWithoutValidation('Authorization', "Bearer $Token")
        $m.Content = [System.Net.Http.StringContent]::new([string]$b, [Text.Encoding]::UTF8, 'application/json')
        $tasks.Add($c.SendAsync($m))
    }
    if ($tasks.Count) { try { [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($tasks.ToArray())) } catch { } }
    @(foreach ($t in $tasks) {
        if ($t.Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) {
            $r = $t.Result; $h = @{}
            $ra = $r.Headers.RetryAfter
            # PowerShell unwraps a Nullable: .Delta IS the TimeSpan (a '.Value' on it is $null)
            if ($ra -and $null -ne $ra.Delta) { $h['Retry-After'] = "$([int][Math]::Ceiling(([TimeSpan]$ra.Delta).TotalSeconds))" }
            elseif ($ra -and $null -ne $ra.Date) { $h['Retry-After'] = "$([Math]::Max(1, [int][Math]::Ceiling((([DateTimeOffset]$ra.Date) - [DateTimeOffset]::UtcNow).TotalSeconds)))" }
            @{ Status = [int]$r.StatusCode; Headers = $h; Body = $r.Content.ReadAsStringAsync().GetAwaiter().GetResult() }
            $r.Dispose()
        } else { @{ Status = 0; Headers = @{}; Body = "$(if ($t.Exception) { $t.Exception.GetBaseException().Message } else { 'no answer' })" } }
    })
}

function Invoke-EpsOnboardingGraphBatch {
    <#
      Many GETs for the check: one result per path, in the paths' order, the SAME shape as Invoke-EpsOnboardingGraph
      (@{ Ok; Value; Denied; Error }) - the same answer either way. GETs only (Test-EpsGraphPostRepeatable: a $batch of GETs
      may be sent again). 20 GETs per $batch call, up to $script:EpsOnboardingWave calls sent at once (a wave). -All: a
      collection's items; one with a next page is read again on its own, every page. A request the batch answers 429 / 503 /
      504 - or a whole batch call answered so - is sent again in a later wave after the longest Retry-After (at most
      -MaxRetry rounds, then on its own, which retries too); a batch call that fails as a whole, or leaves a request
      unanswered, falls back to one GET per path.
    #>
    param([string[]]$Paths = @(), [switch]$All, [switch]$Eventual, [int]$MaxRetry = 6)
    $P = @($Paths); $res = [object[]]::new($P.Count); $bs = [Math]::Max(1, [Math]::Min(20, [int]$script:EpsOnboardingBatchSize))
    $one = { param($k) Invoke-EpsOnboardingGraph -Path $P[$k] -All:$All -Eventual:$Eventual }
    if ($bs -eq 1) { for ($k = 0; $k -lt $P.Count; $k++) { $res[$k] = & $one $k }; return $res }
    $queue = [System.Collections.Generic.Queue[object]]::new()
    for ($i = 0; $i -lt $P.Count; $i += $bs) { $idx = [System.Collections.Generic.List[int]]::new(); foreach ($k in $i..([Math]::Min($i + $bs - 1, $P.Count - 1))) { $idx.Add($k) }; $queue.Enqueue(@{ Idx = $idx; Round = 0 }) }
    $wave = [Math]::Max(1, [int]$script:EpsOnboardingWave)
    $parallel = $script:EpsOnboardingWaveSend -or ($script:EpsHttpStock -and [object]::ReferenceEquals($script:EpsHttp, $script:EpsHttpStock))
    while ($queue.Count) {
        $chunks = @(for ($w = 0; $w -lt $wave -and $queue.Count; $w++) { $queue.Dequeue() })
        $bodies = @(foreach ($ch in $chunks) {
            $reqs = @(foreach ($k in $ch.Idx) { $rq = [ordered]@{ id = "$k"; method = 'GET'; url = '/' + ("$($P[$k])" -replace '^/?(v1\.0|beta)/', '') }; if ($Eventual) { $rq.headers = @{ ConsistencyLevel = 'eventual' } }; $rq })
            ConvertTo-Json -InputObject @{ requests = $reqs } -Depth 10 -Compress })
        # the answers of this wave: the parsed batch body, or 'retry' (the whole call throttled) with its wait, or $null (failed)
        $answers = if ($parallel) {
            $raw = if ($script:EpsOnboardingWaveSend) { @(& $script:EpsOnboardingWaveSend $bodies) } else { @(Send-EpsGraphBatchWave -Bodies $bodies -Token (Get-EpsToken -Resource 'https://graph.microsoft.com')) }
            $raw = @($raw)   # an if-statement unrolls a one-item array to the item: @() makes it a list again
            @(for ($j = 0; $j -lt $chunks.Count; $j++) {
                $a = $raw[$j]
                if ($a -and [int]$a.Status -in 429, 503, 504) { $x = 0; [void][int]::TryParse("$(@($a.Headers['Retry-After'])[0])", [ref]$x); @{ Retry = $true; Wait = $x } }
                elseif ($a -and [int]$a.Status -eq 200) { @{ Body = $(try { $a.Body | ConvertFrom-Json -Depth 20 } catch { $null }) } }
                else { @{ Body = $null } } })
        } else {
            @(foreach ($b in $bodies) { @{ Body = $(try { Invoke-EpsGraph -Method POST -Path '$batch' -Body $b } catch { $null }) } })
        }
        $answers = @($answers)   # a wave of ONE call: the if-statement gave the item itself, never index a hashtable
        if ($script:EpsWatchOn) { [EpsRunWatchdog]::Step() }   # STALL-1: a wave read is progress
        $ra = 0; $again = $false
        for ($j = 0; $j -lt $chunks.Count; $j++) {
            $ch = $chunks[$j]; $an = $answers[$j]; $idx = $ch.Idx
            $still = [System.Collections.Generic.List[int]]::new()
            if ($an.Retry) { foreach ($k in $idx) { $still.Add($k) }; if ($an.Wait -gt $ra) { $ra = $an.Wait } }
            elseif (-not $an.Body) { foreach ($k in $idx) { $res[$k] = & $one $k }; continue }
            else {
                $seen = @{}
                foreach ($r in @($an.Body.responses)) {
                    $k = 0; if (-not [int]::TryParse("$($r.id)", [ref]$k) -or -not $idx.Contains($k)) { continue }
                    $seen[$k] = $true; $st = [int]"$($r.status)"
                    if ($st -in 429, 503, 504) { $still.Add($k); $x = 0; if ([int]::TryParse("$(@($r.headers.'Retry-After')[0])", [ref]$x) -and $x -gt $ra) { $ra = $x }; continue }
                    if ($st -ge 400) {
                        $m = "Graph GET $(Get-EpsGraphUri -Path ($P[$k] -replace '^/?(v1\.0|beta)/', '' -replace '\?.*$', '')) -> ${st}: $($r.body.error.message)"
                        $res[$k] = @{ Ok = $false; Denied = [bool]($m -match '(?i)-> 403|Authorization_RequestDenied|Insufficient privileges'); Error = (($m -split '->')[-1]).Trim() }; continue
                    }
                    if (-not $All) { $res[$k] = @{ Ok = $true; Value = $r.body }; continue }
                    if ($r.body.'@odata.nextLink') { $res[$k] = & $one $k; continue }   # more pages: read on its own, every page
                    $res[$k] = @{ Ok = $true; Value = @(@($r.body.value) | Where-Object { $null -ne $_ }) }
                }
                foreach ($k in $idx) { if (-not $seen.ContainsKey($k)) { $res[$k] = & $one $k } }
            }
            if (-not $still.Count) { continue }
            if ($ch.Round + 1 -gt $MaxRetry) { foreach ($k in $still) { $res[$k] = & $one $k }; continue }
            $queue.Enqueue(@{ Idx = $still; Round = $ch.Round + 1 }); $again = $true
        }
        if ($again) { Start-Sleep -Seconds ([Math]::Min(60, $(if ($ra -gt 0) { $ra } else { 2 }))) }
    }
    $res
}

function Get-EpsEngineObjectId {
    # the engine identity's object id: the 'oid' of its own Graph token (no lookup, no extra right)
    $t = "$(Get-EpsToken -Resource 'https://graph.microsoft.com')"
    $p = ($t -split '\.')[1]; if (-not $p) { return $null }
    $p = $p.Replace('-', '+').Replace('_', '/'); switch ($p.Length % 4) { 2 { $p += '==' } 3 { $p += '=' } }
    try { "$(([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json).oid)" } catch { $null }
}

function Get-EpsEngineRightsState {
    <#
      The engine's own rights, read back (Application.Read.All + RoleManagement.Read.Directory, both its own): every Graph
      role the install grants (defaults.json engineGraphRoles = EPS-Install's list) as granted / missing, and the Exchange
      role. Returns @{ Ok; Reason; Granted (role -> $true/$false); Exchange ($true / $false / $null) }.
    #>
    $d = Get-EpsOnboardingDefaults
    $oid = Get-EpsEngineObjectId
    if (-not $oid) { return @{ Ok = $false; Reason = 'the engine identity could not be read from its token' } }
    $g = Invoke-EpsOnboardingGraph -Path "servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'&`$select=id,appRoles"
    $a = Invoke-EpsOnboardingGraph -Path "servicePrincipals/$oid/appRoleAssignments" -All
    if (-not $g.Ok -or -not $a.Ok) { return @{ Ok = $false; Reason = "the engine cannot read its own rights ($(if ($g.Ok) { $a.Error } else { $g.Error })) - it needs Application.Read.All" } }
    $sp = @($g.Value.value)[0]
    $byId = @{}; foreach ($r in @($sp.appRoles)) { $byId["$($r.id)"] = "$($r.value)" }
    $have = @($a.Value | Where-Object { "$($_.resourceId)" -eq "$($sp.id)" } | ForEach-Object { $byId["$($_.appRoleId)"] })
    $granted = [ordered]@{}; foreach ($r in @($d.engineGraphRoles) + @($d.engineGraphWriteRoles)) { $granted[$r] = $have -contains $r }
    # IDENTITY-MOVE-1 line 2 (Invardia 2026-11-09): EXACTLY the role-need map - a Graph role outside it is extra
    $declared = @($d.engineGraphRoles) + @($d.engineGraphWriteRoles)
    $extra = @($have | Where-Object { $_ -and $declared -notcontains $_ } | Sort-Object -Unique)
    $x = Invoke-EpsOnboardingGraph -Path "roleManagement/directory/roleAssignments?`$filter=principalId eq '$oid'" -All
    $ex = if ($x.Ok) { [bool](@($x.Value | Where-Object { "$($_.roleDefinitionId)" -eq $d.exchangeRole.templateId }).Count) } else { $null }
    @{ Ok = $true; Granted = $granted; Extra = $extra; Exchange = $ex; ObjectId = $oid }
}

# OPEN-09 / SEC-02 (framework §4.3-4.4, Invardia 2026-11-04): the engine's Exchange rights (Exchange.ManageAsApp + the
# Exchange Recipient Administrator role) only where a feature that uses Exchange is on: user tagging (a tag on a mailbox
# object is written through Exchange when Graph cannot), the identity report (mailbox types), or a rule with a mailbox
# condition (Mailbox_*). Mail does NOT use them (alerts go through Graph Mail.Send). One row, read as is.
# 2.1.104 (review leftover (a) of 2.1.103): a tagging switch never set follows the engine's READ-TIME default
# (Get-EpsInstallAwareDefault, EPS-Scheduler.ps1): a stored <Kind>Tagging.Mode = 'Apply' without an Enabled row = OFF; only
# where nobody chose Apply is the never-set switch ON (its catalog default). A stored row always means its value; '' = not set.
# 2.1.143 (security release; framework RIGHTS-1.7 points 1 + 3, the conformance row of 2026-12-15): user tagging WRITES through
# Exchange only in Mode 'Apply' - in Preview (report-only; a Mode never set = Preview, the catalog default) it writes nothing and
# reads Exchange only for a mailbox condition (counted below on its own). So tagging is an Exchange reason only when it is on AND in
# Apply - the same test as the Graph write need (EpsGraphWriteNeedSql). The identity report and a mailbox condition stay reasons:
# they READ mailbox types through Exchange (Get-Recipient), and the rights list names no narrower read right for that.
$script:EpsExchangeNeedSql = @'
SELECT ISNULL(NULLIF((SELECT MAX(Value) FROM eps.Setting WHERE Name = 'UserTagging.Enabled'), N''), CASE WHEN EXISTS (SELECT 1 FROM eps.Setting WHERE Name = 'UserTagging.Mode' AND Value = N'Apply') THEN N'false' ELSE N'true' END) AS UserTagging,
       ISNULL(NULLIF((SELECT MAX(Value) FROM eps.Setting WHERE Name = 'UserTagging.Mode'), N''), N'Preview') AS UserTaggingMode,
       ISNULL((SELECT MAX(Value) FROM eps.Setting WHERE Name = 'IdentityReport.Enabled'), N'true') AS IdentityReport,
       (SELECT COUNT(*) FROM eps.UserTagRuleCondition WHERE ConditionType LIKE 'Mailbox[_]%') AS MailboxConditions
'@

function Get-EpsExchangeNeed {
    <# PURE. The row of $script:EpsExchangeNeedSql -> @{ Known; Needed; Why }. No row (not readable) = not Known: nothing is
       granted or removed on a guess. 2.1.103 DEFAULTS-ON-1: a switch never set is ON (the catalog's and the tick's default) - the SQL above says so with ISNULL(..., 'true'). #>
    param($Row)
    if ($null -eq $Row) { return @{ Known = $false; Needed = $false; Why = 'the settings could not be read' } }
    $g = { param($n) if ($Row -is [System.Collections.IDictionary]) { $Row[$n] } else { $p = $Row.PSObject.Properties[$n]; if ($p) { $p.Value } } }
    $why = @()
    # 2.1.143 (RIGHTS-1.7 points 1 + 3): tagging counts only when it is on AND in Apply (it writes); a Mode not given = Preview
    $tagOn = "$(& $g 'UserTagging')".Trim() -eq 'true'
    $tagApply = "$(& $g 'UserTaggingMode')".Trim() -eq 'Apply'
    # Invardia ruling 2026-12-16 (RIGHTS-1.7 (c)): the identity report is core and on by default - its Exchange read is an allowed
    # reason, named as ITS reason first (the words match eps-rights.json's condition), so nobody reads it as a Preview tagging reason
    if ("$(& $g 'IdentityReport')".Trim() -eq 'true') { $why += 'the identity report reads mailbox types' }
    if ($tagOn -and $tagApply) { $why += 'user tagging is on in Apply mode (it writes tags through Exchange)' }
    $mc = 0; [void][int]::TryParse("$(& $g 'MailboxConditions')", [ref]$mc)
    if ($mc -gt 0) { $why += "$mc mailbox rule condition(s) read mailbox types" }
    @{ Known = $true; Needed = [bool]$why.Count; Why = $(if ($why.Count) { $why -join ', ' } else { 'no feature that uses Exchange is on' }) }
}

# SEC-02-GRAPH (owner e48f195e, 2026-11-07, 2.0.99): the engine's Graph WRITE rights only while a feature that writes is
# on - User.ReadWrite.All for user tagging and the tamper monitor's restore, Device.ReadWrite.All for device tagging
# (reading is User.Read.All / Device.Read.All, always granted). One row, read as is.
# 2.1.105 (Invardia alignment 1c04e9f8 / 56f63db3 / a2a4f579, a customer install flagged both write rights "missing" with tagging in
# Preview): a feature WRITES only when tagging is Enabled AND its Mode is 'Apply' (the same test as WRITE-RIGHT-BEFORE-SAVE-1's
# map below), and the tamper monitor only when its automatic restore is on (TamperMonitor.AutoRestore: a stored value, else the
# engine's read-time default - 'false' at an install that existed before 2.1.103 (a run before the cutoff), else the catalog's
# 'true'; Get-EpsInstallAwareDefault). A Mode never set = 'Preview' (the catalog default; owner DEFAULTS-ON-1 "new inst always
# starts in preview, newer apply").
$script:EpsGraphWriteNeedSql = @'
SELECT ISNULL(NULLIF((SELECT MAX(Value) FROM eps.Setting WHERE Name = 'UserTagging.Enabled'), N''), CASE WHEN EXISTS (SELECT 1 FROM eps.Setting WHERE Name = 'UserTagging.Mode' AND Value = N'Apply') THEN N'false' ELSE N'true' END) AS UserTagging,
       ISNULL(NULLIF((SELECT MAX(Value) FROM eps.Setting WHERE Name = 'UserTagging.Mode'), N''), N'Preview') AS UserTaggingMode,
       ISNULL((SELECT MAX(Value) FROM eps.Setting WHERE Name = 'TamperMonitor.Enabled'), N'true') AS TamperMonitor,
       ISNULL(NULLIF((SELECT MAX(Value) FROM eps.Setting WHERE Name = 'TamperMonitor.AutoRestore'), N''), CASE WHEN EXISTS (SELECT 1 FROM eps.Run WHERE StartedAtUtc < CAST('2026-12-08T00:00:00' AS DATETIME2)) THEN N'false' ELSE N'true' END) AS TamperAutoRestore,
       ISNULL(NULLIF((SELECT MAX(Value) FROM eps.Setting WHERE Name = 'DeviceTagging.Enabled'), N''), CASE WHEN EXISTS (SELECT 1 FROM eps.Setting WHERE Name = 'DeviceTagging.Mode' AND Value = N'Apply') THEN N'false' ELSE N'true' END) AS DeviceTagging,
       ISNULL(NULLIF((SELECT MAX(Value) FROM eps.Setting WHERE Name = 'DeviceTagging.Mode'), N''), N'Preview') AS DeviceTaggingMode,
       (SELECT MAX(Value) FROM eps.Setting WHERE Name = 'ProStale.DisableEnabled') AS ProStaleDisable
'@

function Get-EpsGraphWriteNeed {
    <# PURE. The row of $script:EpsGraphWriteNeedSql -> @{ Known; Roles = @{ <role> = @{ Needed; Why } } }. No row = not
       Known: nothing is granted or removed on a guess. A switch is on when 'true' is stored or (2.1.103 DEFAULTS-ON-1, the three job switches) when nothing is stored: the SQL's ISNULL gives their default. #>
    param($Row)
    if ($null -eq $Row) { return @{ Known = $false; Roles = @{}; Why = 'the settings could not be read' } }
    $g = { param($n) if ($Row -is [System.Collections.IDictionary]) { $Row[$n] } else { $p = $Row.PSObject.Properties[$n]; if ($p) { $p.Value } } }
    $on = { param($n) "$(& $g $n)".Trim() -eq 'true' }
    # 2.1.105: a tagging switch writes only in Apply mode (a Mode not given = Preview, the default); the tamper monitor only
    # with its automatic restore on (not given = on: a caller that passes no AutoRestore keeps the earlier meaning)
    $apply = { param($n) "$(& $g $n)".Trim() -eq 'Apply' }
    $restore = { $v = "$(& $g 'TamperAutoRestore')".Trim(); -not $v -or $v -eq 'true' }
    $u = @(); if ((& $on 'UserTagging') -and (& $apply 'UserTaggingMode')) { $u += 'user tagging is on in Apply mode' }; if ((& $on 'TamperMonitor') -and (& $restore)) { $u += 'the tamper monitor restores tags automatically' }
    # Pro's stale identity clean-up disables (and enables again) an account a SuperAdmin approved (the one place that does it is EPS-ProStaleWrite) -
    # only while its disable action is switched on (Invardia ruling 2026-11-07: the feature switch, never "a licence")
    if (& $on 'ProStaleDisable') { $u += 'the stale identity clean-up may disable accounts' }
    $d = @(); if ((& $on 'DeviceTagging') -and (& $apply 'DeviceTaggingMode')) { $d += 'device tagging is on in Apply mode' }
    @{ Known = $true; Why = ''
       Roles = [ordered]@{ 'User.ReadWrite.All' = @{ Needed = [bool]$u.Count; Why = $(if ($u.Count) { $u -join ', ' } else { 'no user tagging in Apply mode, no automatic restore, no stale identity disable' }) }
                           'Device.ReadWrite.All' = @{ Needed = [bool]$d.Count; Why = $(if ($d.Count) { $d -join ', ' } else { 'device tagging is not in Apply mode' }) } } }
}

# ---- WRITE-RIGHT-BEFORE-SAVE-1 (2.1.104; Invardia, SAVE-APPLIES-NOW-1: "the Apply / automatic restore setting itself checks the
# write right BEFORE saving and shows the grant step there (one click to the grant), so an admin never saves a switch that cannot
# work"). The settings whose ON value writes in the tenant, and the Graph write permission that write needs (the engine holds it:
# engineGraphWriteRoles). Saving the ON value is refused while the permission is known NOT held - by the GUI before it asks for
# the reason (GET /api/settings/<key>/write-right), at the click (the PUT's Precheck, from the last tenant check) and again in the
# engine (the PUT's handler, from the engine's own rights read now). Saving any other value is never checked. No new right: the
# engine reads its own rights with Application.Read.All (Get-EpsEngineRightsState), the web app reads eps.OnboardingCheck.
$script:EpsSettingWriteRights = [ordered]@{
    'UserTagging.Mode'          = @{ On = 'Apply'; Right = 'User.ReadWrite.All';   What = 'user tagging in Apply mode writes the users'' tag attributes' }
    'DeviceTagging.Mode'        = @{ On = 'Apply'; Right = 'Device.ReadWrite.All'; What = 'device tagging in Apply mode writes the devices'' tag attributes' }
    'TamperMonitor.AutoRestore' = @{ On = 'true';  Right = 'User.ReadWrite.All';   What = 'the automatic restore writes the tag attributes back' }
    'ProStale.DisableEnabled'   = @{ On = 'true';  Right = 'User.ReadWrite.All';   What = 'the stale identity clean-up disables (and enables again) the accounts a SuperAdmin approved' }
}

function Get-EpsSettingWriteRightInfo {
    # PURE. The write-right hint of one setting for the Settings page: @{ on; right } ($null = its values write nothing)
    param([string]$Key)
    if (-not "$Key" -or -not $script:EpsSettingWriteRights.Contains("$Key")) { return $null }
    $w = $script:EpsSettingWriteRights["$Key"]
    [ordered]@{ on = $w.On; right = $w.Right }
}

function Get-EpsSettingWriteRight {
    # PURE. Saving -Key = -Value switches on something that writes in the tenant -> @{ Right; What }; anything else -> $null
    param([string]$Key, [AllowNull()][AllowEmptyString()][string]$Value)
    if (-not "$Key" -or -not $script:EpsSettingWriteRights.Contains("$Key")) { return $null }
    $w = $script:EpsSettingWriteRights["$Key"]
    if ("$Value".Trim() -ne $w.On) { return $null }
    @{ Right = $w.Right; What = $w.What }
}

function Resolve-EpsWriteRightHeld {
    <# PURE. Is the Graph permission -Right held by the engine? -Live (Get-EpsEngineRightsState, read now) when it was read, else
       -CheckRows (eps.OnboardingCheck rows Step 'rights', Item 'graph:<right>' - the last tenant check). -> @{ State = ok | missing |
       unknown; Source = live | check | none; CheckedAtUtc }. Never a guess: not read anywhere = unknown. #>
    param([Parameter(Mandatory)][string]$Right, $Live = $null, [object[]]$CheckRows = @())
    if ($Live -and $Live.Ok -and $Live.Granted -and $Live.Granted.Contains($Right)) { return @{ State = $(if ($Live.Granted[$Right]) { 'ok' } else { 'missing' }); Source = 'live'; CheckedAtUtc = $null } }
    $row = @($CheckRows | Where-Object { $_ -and "$($_.Step)" -eq 'rights' -and "$($_.Item)" -eq "graph:$Right" })[0]
    if ($row -and "$($row.State)" -in 'ok', 'missing') { return @{ State = "$($row.State)"; Source = 'check'; CheckedAtUtc = $(if ($row.CheckedAtUtc -is [datetime]) { $row.CheckedAtUtc }) } }
    # 2.1.105: a write right not held and not needed now is an 'info' row ("not held - not needed now ...") on Get Started -
    # for the save of its ON value it is NOT held
    if ($row -and "$($row.State)" -eq 'info' -and "$($row.Detail)" -like 'not held*') { return @{ State = 'missing'; Source = 'check'; CheckedAtUtc = $(if ($row.CheckedAtUtc -is [datetime]) { $row.CheckedAtUtc }) } }
    @{ State = 'unknown'; Source = 'none'; CheckedAtUtc = $null }
}

function Get-EpsWriteRightRefusalText {
    # PURE. The one reason the GUI, the click and the engine all give for a refused save
    param([Parameter(Mandatory)][string]$Label, [Parameter(Mandatory)][string]$Value, [Parameter(Mandatory)][string]$Right, [string]$What, [string]$Source)
    $from = if ($Source -eq 'live') { 'read now' } else { 'as the last check on Get Started found' }
    "Not saved: $Label = $Value needs the Microsoft Graph permission $Right$(if ($What) { " ($What)" }), and Entra Policy Suite does not hold it ($from). Grant it first - a Global Administrator runs Grant-EpsEnginePermissions -GraphPermission $Right (Tagging > Set up) - then check the rights again there and save."
}

function Get-EpsSettingWriteRightCheck {
    <#
      WRITE-RIGHT-BEFORE-SAVE-1: may -Key be saved as -Value? -> @{ needed; key; value; right; what; state (n/a | ok | missing |
      unknown); source; checkedAtUtc; refused; reason; grant (@{ script; command; who } when refused); link }. -Live: the engine
      reads its own rights now (the PUT's handler); without it the last tenant check is read (the GUI's route, the Precheck).
      Refused ONLY when the permission is known not held; unknown (never checked, not readable) is not refused - the job that
      needs it reports a refusal itself. Never throws.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Key, [AllowNull()][AllowEmptyString()][string]$Value, [switch]$Live, [string]$TenantId = '')
    $w = Get-EpsSettingWriteRight -Key $Key -Value $Value
    $o = [ordered]@{ needed = [bool]$w; key = $Key; value = "$Value"; right = ''; what = ''; state = 'n/a'; source = 'none'; checkedAtUtc = $null; refused = $false; reason = ''; grant = $null; link = '#setup/tagging/rights-tagging' }
    if (-not $w) { return $o }
    $o.right = $w.Right; $o.what = $w.What
    $lv = $null
    if ($Live -and (Get-Command Get-EpsEngineRightsState -ErrorAction SilentlyContinue)) { try { $lv = Get-EpsEngineRightsState } catch { $lv = $null } }
    $rows = @(); try { $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = "graph:$($w.Right)" } -Query "SELECT Step, Item, State, Detail, CheckedAtUtc FROM eps.OnboardingCheck WHERE Step = 'rights' AND Item = @i") } catch { $rows = @() }
    $h = Resolve-EpsWriteRightHeld -Right $w.Right -Live $lv -CheckRows $rows
    $o.state = $h.State; $o.source = $h.Source; $o.checkedAtUtc = $h.CheckedAtUtc
    if ($h.State -ne 'missing') { return $o }
    $e = if (Get-Command Get-EpsSettingEntry -ErrorAction SilentlyContinue) { Get-EpsSettingEntry $Key }
    $o.refused = $true
    $o.reason = Get-EpsWriteRightRefusalText -Label $(if ($e -and $e.label) { "$($e.label)" } else { $Key }) -Value "$Value" -Right $w.Right -What $w.What -Source $h.Source
    $fc = if (Get-Command Get-EpsOnboardFixCommands -ErrorAction SilentlyContinue) { try { (Get-EpsOnboardFixCommands -TenantId $TenantId).graph } catch { $null } }
    $o.grant = if ($fc -and "$($fc.command)") { [ordered]@{ script = "$($fc.script)"; command = ("$($fc.command)" -replace '<permission>', $w.Right); who = "$($fc.who)" } }
               else { [ordered]@{ script = 'Grant-EpsEnginePermissions'; command = "Grant-EpsEnginePermissions -GraphPermission $($w.Right)"; who = 'a Global Administrator (or Privileged Role Administrator)' } }
    $o
}

function ConvertTo-EpsIdentityNamesStep {
    <# PURE. 2.1.103 NAMING: the live rights fact's names block ({ roles: [{ role; found yes | no | unknown }]; old: [{ name;
       rights }] }) -> the 'identity-names' setup step. #>
    # 2.1.105 (a customer install unknown after its 2.1.103 update): -LiveRightsRead = the update job's live-rights fact exists - then
    # a missing names block means the last read was made by an EARLIER version's update run (the update run that installs a
    # version still runs the version before it; the names block came with 2.1.103), said as such, never a guessed ok
    param($Names, [string]$CheckedAt, [switch]$LiveRightsRead)
    $step = [ordered]@{ key = 'identity-names'; title = 'Every role runs as its standard identity id-eps-<role>; no earlier identity holds rights'; state = 'unknown'; since = '2.1.103'; how = 'updater'; checkedAt = $CheckedAt
        detail = $(if ($LiveRightsRead -and -not $Names) { "not read yet: the last identity read ($CheckedAt) was made by the update run of an earlier version; the next update run on this version reads the names" } else { 'not read yet: the next update run reads the identities' }) }
    $roles = @(if ($Names) { @($Names.roles) | Where-Object { $_ -and "$($_.role)" -match '^[a-z]{2,20}$' } })
    if (-not $roles.Count) { return $step }
    $no = @($roles | Where-Object { "$($_.found)" -eq 'no' } | ForEach-Object { "id-eps-$($_.role)" })
    # 2.1.120 (af12e3e3): 'dormant' = an approved identity Invardia's grant step has not created yet - not a naming gap
    $unk = @($roles | Where-Object { "$($_.found)" -notin 'yes', 'no', 'dormant' } | ForEach-Object { "id-eps-$($_.role)" })
    $held = @(@($Names.old) | Where-Object { $_ -and [int]"0$($_.rights)" -gt 0 } | ForEach-Object { "$($_.name) ($($_.rights) right(s))" })
    if ($no.Count -or $held.Count) {
        $step.state = 'missing'; $step.how = 'support-app'
        $step.detail = (@(if ($no.Count) { "not found: $($no -join ', ')" }) + @(if ($held.Count) { "clean-up pending - an earlier identity still holds rights: $($held -join ', ')" })) -join ' | '
    } elseif ($unk.Count) { $step.detail = "not read: $($unk -join ', ')" }
    elseif ($Names.oldRead -eq $false) { $step.detail = 'every role runs as id-eps-<role>; not read: whether the earlier identity id-eps-tick still holds rights (the update run says why)' }
    else { $step.state = 'ok'; $step.detail = "every role runs as id-eps-<role> ($(@($roles | ForEach-Object { $_.role }) -join ', ')); no earlier identity holds rights" }
    $step
}

function ConvertTo-EpsUpdateQueueReaderStep {
    <# PURE (2.1.120, owner decision d9d532f5; reviewer D M). eps.UplinkState 'update.queueRead' ({ state, reader, readUtc,
       line }) -> the setup step 'update-queue-reader': ok = the update job reads and counts its own queue as id-eps-updater
       (the engine's Processor + Reader there may go); n/a = "waiting for Invardia's grant" (the updater does not hold its two
       rights there yet - the engine still reads, updates keep working); missing = neither identity can read the queue
       (Invardia support grants the updater's two); unknown = not read yet / the read failed. #>
    param([AllowNull()][object]$Fact = $null, [string]$CheckedAt = '')
    $step = [ordered]@{ key = 'update-queue-reader'; title = 'The update job reads its own queue as its own identity (id-eps-updater)'; state = 'unknown'; since = '2.1.120'; how = 'updater'; checkedAt = $CheckedAt
        detail = 'not read yet: the next update run reads it' }
    if (-not $Fact -or -not "$($Fact.state)".Trim()) { return $step }
    if ($Fact.readUtc -is [datetime]) { $step.checkedAt = ([datetime]$Fact.readUtc).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } elseif ("$($Fact.readUtc)" -match '^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)') { $step.checkedAt = "$($Matches[1])Z" }
    switch ("$($Fact.state)".Trim().ToLowerInvariant()) {
        'converged' { $step.state = 'ok'; $step.detail = 'the update job reads and counts its queue eps-update as id-eps-updater - the engine''s Message Processor + Reader there are no longer used' }
        'waiting'   { $step.state = 'n/a'; $step.how = 'support-app'; $step.detail = "waiting for Invardia's grant: id-eps-updater does not hold Message Processor + Reader on eps-update yet - the engine identity reads the queue until then" }
        'none'      { $step.state = 'missing'; $step.how = 'support-app'; $step.detail = 'neither id-eps-updater nor the engine identity holds the read rights on eps-update - Invardia support grants id-eps-updater Message Processor + Reader there' }
        default     { $step.detail = "not read: $(if ("$($Fact.line)".Trim()) { "$($Fact.line)" } else { 'the update run could not read it' })" }
    }
    $step
}

function ConvertTo-EpsSupportQueryIdentityStep {
    <# PURE (2.1.122, PRIVATE-SUPPORT-READ-1 v3 point 13). eps.UplinkState 'supportquery.identity' ({ state, status, objectId,
       replaced, reason, atUtc }) -> the setup step 'support-query-identity': ok = registered with Invardia (200); n/a = not sent
       yet (no install key / install id / object id); missing = Invardia refused it (401 / 403 / 404 / 422) - the reason in plain
       text; unknown = Invardia could not be reached. Never a stop of anything: the next update run sends it again. #>
    param([AllowNull()][object]$Fact = $null, [string]$CheckedAt = '')
    $step = [ordered]@{ key = 'support-query-identity'; title = 'The support query identity (id-eps-support-read) is registered with Invardia'; state = 'unknown'; since = '2.1.122'; how = 'updater'; checkedAt = $CheckedAt
        detail = 'not sent yet: the next update run registers it' }
    if (-not $Fact -or -not "$($Fact.state)".Trim()) { return $step }
    if ($Fact.atUtc -is [datetime]) { $step.checkedAt = ([datetime]$Fact.atUtc).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } elseif ("$($Fact.atUtc)" -match '^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)') { $step.checkedAt = "$($Matches[1])Z" }
    $why = "$($Fact.reason)".Trim()
    switch ("$($Fact.state)".Trim().ToLowerInvariant()) {
        'registered' { $step.state = 'ok'; $step.detail = "registered with Invardia (object id $("$($Fact.objectId)".Trim()))$(if ($Fact.replaced) { ' - replaced the earlier one of this install' })" }
        'skipped'    { $step.state = 'n/a'; $step.detail = $(if ($why) { $why } else { 'not sent yet' }) }
        'refused'    { $step.state = 'missing'; $step.how = 'support-app'; $step.detail = $(if ($why) { $why } else { "Invardia refused the registration (HTTP $([int]"0$($Fact.status)"))" }) }
        default      { $step.detail = $(if ($why) { $why } else { 'Invardia could not be reached - the next update run tries again' }) }
    }
    $step
}

function Get-EpsSetupSteps {
    <#
      FLEET-STEPS (owner 2026-11-03, via Invardia: "it must be consistent across all"): the one-time steps of this install,
      each from a real check, in the heartbeat's shared shape (key, title, state ok | missing | n/a | unknown, since, how,
      checkedAt, detail). -Rights: Get-EpsEngineRightsState (read now). -Mail: Mail.Mode.
    #>
    # -ExchangeNeed: Get-EpsExchangeNeed (OPEN-09) - not given = the step as before (needed)
    # -DbJob: eps.UplinkState setup.dbjob (the version whose database setup job last read every principal back; $null =
    # not readable). -UpdateRun: the last update run's summary ($null = not readable, '' = none yet).
    # -GraphWriteNeed: Get-EpsGraphWriteNeed (SEC-02-GRAPH, 2.0.99) - not given = the write rights reported as needed
    # -LiveRights (2.1.76, RIGHTS-1.8): eps.UplinkState setup.rights as the update job last read it ($null = not read yet)
    param($Rights, [string]$MailMode, [datetime]$NowUtc = [datetime]::UtcNow, $ExchangeNeed = $null, [AllowNull()][object]$DbJob = $null, [AllowNull()][object]$UpdateRun = $null, $GraphWriteNeed = $null, $AdDelegation = $null, [AllowNull()][object]$KeyVault = $null,
          [AllowNull()][object]$LiveRights = $null, [AllowNull()][object]$JobsConverge = $null,
          # 2.1.119 (PRIVATE-SUPPORT-READ-1 v2, Invardia ruling RIGHTS-1 pt 4): eps.UplinkState 'supportquery.proven' - the time the
          # database setup job recorded that the support query proved itself ('' / $null = not proven: no step)
          [AllowNull()][string]$SupportQueryProven = $null,
          # 2.1.120 (owner decision d9d532f5; reviewer D M): eps.UplinkState 'update.queueRead' as the update job last wrote it
          # ({ state, reader, readUtc, line }) -> the step update-queue-reader; $null = not written yet (unknown)
          [AllowNull()][object]$UpdateQueueRead = $null,
          # 2.1.122 (PRIVATE-SUPPORT-READ-1 v3 point 13): eps.UplinkState 'supportquery.identity' as the update job last wrote it
          # ({ state, status, objectId, replaced, reason, atUtc }) -> the step support-query-identity; $null = no step
          [AllowNull()][object]$SupportQueryIdentity = $null,
          # 2.1.158: the rights of the per-change list that are no extra right now (Get-EpsTgtPerChangeKept: held from before 2.1.156, or granted for a
          # change that goes on); none = every one counts as extra
          [string[]]$PerChangeKept = @())
    # -JobsConverge (2.1.99 JOBS-GRANT-REPORT-1): eps.UplinkState health.jobs-converge as the update job last wrote it
    # ({ state, waiting[], queues[], needsGrant[], atUtc }); $null = not written yet -> no jobs-grant step
    $d = Get-EpsOnboardingDefaults
    $at = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @($d.engineGraphRoles)) {
        $st = if (-not $Rights -or -not $Rights.Ok) { 'unknown' } elseif ($Rights.Granted[$r]) { 'ok' } else { 'missing' }
        $out.Add([ordered]@{ key = "graph-$($r.ToLowerInvariant().Replace('.', '-'))"; title = "Engine has the Graph permission $r"; state = $st; since = "$($d.roleSince[$r])"; how = 'customer'; checkedAt = $at
                             detail = $(if ($st -eq 'unknown') { "$($Rights.Reason)" } else { "for $($d.roleFor[$r])" }) })
    }
    # SEC-02-GRAPH: a write right is needed only while a feature that writes is on - otherwise n/a (and one still held is extra)
    foreach ($r in @($d.engineGraphWriteRoles)) {
        $st = if (-not $Rights -or -not $Rights.Ok) { 'unknown' } elseif ($Rights.Granted[$r]) { 'ok' } else { 'missing' }
        $detail = if ($st -eq 'unknown') { "$($Rights.Reason)" } else { "for $($d.roleFor[$r])" }
        $need = if ($GraphWriteNeed -and $GraphWriteNeed.Known) { $GraphWriteNeed.Roles[$r] } else { $null }
        if ($need -and -not $need.Needed) {
            $detail = if ($st -eq 'ok') { "not needed now ($($need.Why)), still granted and kept - nothing is removed automatically (to take it away yourself: Grant-EpsEnginePermissions -GraphPermission $r -Remove)" } else { "not needed: $($need.Why)" }
            $st = 'n/a'
        } elseif ($need -and $need.Needed -and $st -eq 'missing') { $detail = "needed ($($need.Why)): grant it with Grant-EpsEnginePermissions -GraphPermission $r" }
        $out.Add([ordered]@{ key = "graph-$($r.ToLowerInvariant().Replace('.', '-'))"; title = "Engine has the Graph permission $r"; state = $st; since = "$($d.roleSince[$r])"; how = 'customer'; checkedAt = $at; detail = $detail })
    }
    # IDENTITY-MOVE-1 line 2: a Graph role beyond the list is REPORTED only - kept, never removed (owner 2026-11-09: "i have
    # not approved any removal of graph rights"), so the step stays ok and names it
    $xs = if (-not $Rights -or -not $Rights.Ok -or $null -eq $Rights['Extra']) { 'unknown' } else { 'ok' }
    # 2.1.158: a right that is held from before, or granted for a change that goes on, is a line of its own, never extra; one left behind stays extra
    $xk = @(if ($xs -eq 'ok') { @($Rights.Extra) | Where-Object { $_ -and $PerChangeKept -ccontains "$_" } }); $xr = @(if ($xs -eq 'ok') { @($Rights.Extra) | Where-Object { $_ -and $xk -cnotcontains "$_" } })
    $out.Add([ordered]@{ key = 'graph-no-extra'; title = 'Engine Graph permissions beyond its list (reported only)'; state = $xs; since = '2.0.106'; how = 'customer'; checkedAt = $at
        detail = $(if ($xs -eq 'unknown') { "$(if ($Rights) { $Rights.Reason } else { 'not read' })" } else { "$(if ($xr.Count) { "also holds: $($xr -join ', ') - kept; nothing is removed" } elseif ($xk.Count) { 'none' } else { 'none - exactly the permissions listed above' })$(if ($xk.Count) { " | not extra (held before 2.1.156, or for a change now): $($xk -join ', ')" })" }) })
    $ex = if (-not $Rights -or -not $Rights.Ok -or $null -eq $Rights.Exchange) { 'unknown' } elseif ($Rights.Exchange) { 'ok' } else { 'missing' }
    $exDetail = "for $($d.exchangeRole.for)"
    # OPEN-09: needed only while a feature that uses Exchange is on - otherwise n/a, and a role still held is said to be extra
    if ($ExchangeNeed -and $ExchangeNeed.Known -and -not $ExchangeNeed.Needed) {
        $exDetail = if ($ex -eq 'ok') { "not needed now ($($ExchangeNeed.Why)), still granted and kept - nothing is removed automatically (to take them away yourself: Grant-EpsEnginePermissions -Exchange -Remove)" } else { "not needed: $($ExchangeNeed.Why)" }
        $ex = 'n/a'
    } elseif ($ExchangeNeed -and $ExchangeNeed.Known -and $ExchangeNeed.Needed -and $ex -eq 'missing') {
        $exDetail = "needed ($($ExchangeNeed.Why)): grant it with Grant-EpsEnginePermissions -Exchange"
    }
    $out.Add([ordered]@{ key = 'exchange-recipient-admin'; title = 'Engine holds the Exchange Recipient Administrator role'; state = $ex; since = '2.0.0'; how = 'customer'; checkedAt = $at; detail = $exDetail })
    $out.Add([ordered]@{ key = 'mail-sender'; title = 'An alert mail sender is set up'; state = $(if (-not $MailMode) { 'unknown' } elseif ($MailMode -eq 'none') { 'missing' } else { 'ok' }); since = '2.0.0'; how = 'customer'; checkedAt = $at; detail = 'set up by the install (2.1.110), or once by an Exchange admin (the mail sender setup script), then Settings > Mail' })
    # IDENTITY-MOVE-1 rule 13: no row without a worker that writes AD; "missing" names the exact step and clears by itself
    if ($AdDelegation) { $out.Add([ordered]@{ key = 'ad-delegation'; title = 'The hybrid worker may write the tag attributes in AD (read back by the worker)'; state = "$($AdDelegation.State)"; since = '2.0.117'; how = 'customer'; checkedAt = $at; detail = "$($AdDelegation.Detail)" }) }
    # SEC-08: no person needs database admin rights - the setup job did the database as its own identity
    $out.Add([ordered]@{ key = 'db-job'; title = 'The database setup job sets up the database (no person needs database admin rights)'; since = '2.0.59'; how = 'support-app'; checkedAt = $at
        state = $(if ($null -eq $DbJob) { 'unknown' } elseif ("$DbJob".Trim()) { 'ok' } else { 'missing' })
        detail = $(if ($null -eq $DbJob) { 'not readable' } elseif ("$DbJob".Trim()) { "last run by $("$DbJob".Trim())" } else { 'not run yet: one install run with 2.0.59 or later (as the server admin group''s owner) makes it' }) })
    # UPDATER-1: the update job installs approved releases as its own identity id-eps-updater
    $noUpd = "$UpdateRun" -match 'no updater identity'
    $out.Add([ordered]@{ key = 'updater'; title = 'The updater can install approved releases (its own identity, Contributor on the resource group)'; since = '2.0.60'; how = 'support-app'; checkedAt = $at
        state = $(if ($null -eq $UpdateRun) { 'unknown' } elseif (-not "$UpdateRun".Trim()) { 'unknown' } elseif ($noUpd) { 'missing' } else { 'ok' })
        detail = $(if ($null -eq $UpdateRun) { 'not readable' } elseif (-not "$UpdateRun".Trim()) { 'no update run yet' } elseif ($noUpd) { 'the update job has no updater identity: one install run with 2.0.60 or later adds it' } else { 'the last update run had its updater identity' }) })
    # SEC-10 (2.1.2, framework ALIGN-AUTO-ALL): the Key Vault, as the update job (id-eps-updater) last read it - eps.UplinkState
    # setup.keyvault; $null / unreadable = unknown (the next update run reads it). The detail names a count, never a secret.
    $kvAt = if ($KeyVault -and $KeyVault.checkedUtc -is [datetime]) { ([datetime]$KeyVault.checkedUtc).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } elseif ($KeyVault -and "$($KeyVault.checkedUtc)" -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') { "$($KeyVault.checkedUtc)" } else { $at }
    $kvP = if ($KeyVault -and "$($KeyVault.purge)" -in 'ok', 'missing') { "$($KeyVault.purge)" } else { 'unknown' }
    $out.Add([ordered]@{ key = 'keyvault-purge-protection'; title = 'The installation''s Key Vault has purge protection on'; state = $kvP; since = '2.1.2'; how = 'updater'; checkedAt = $kvAt
        detail = $(if ($KeyVault -and "$($KeyVault.note)") { "$($KeyVault.note); " }) + $(switch ($kvP) { 'ok' { 'read back by the update job' } 'missing' { 'purge protection is off: one install run sets it (it cannot be turned off again once on)' } default { 'not read yet: the next update run reads it' } }) })
    $kvS = if ($KeyVault -and "$($KeyVault.secrets)" -in 'ok', 'missing') { "$($KeyVault.secrets)" } else { 'unknown' }
    $out.Add([ordered]@{ key = 'keyvault-secrets-only'; title = 'Every secret the product uses is in Key Vault (none in app settings or job definitions)'; state = $kvS; since = '2.1.2'; how = 'updater'; checkedAt = $kvAt
        detail = $(switch ($kvS) { 'ok' { "0 secrets outside Key Vault in $([int]$KeyVault.resources) job(s) / app(s)" } 'missing' { "$([int]$KeyVault.plain) secret(s) outside Key Vault in the job / app definitions - move them to Key Vault references" } default { 'not read yet: the next update run reads it' } }) })
    # 2.1.76 RIGHTS-1.8 (framework, Invardia 2026-11-10): each identity's LIVE Azure + Graph rights against eps-rights.json,
    # as the update job last read them (setup.rights) - one step per identity, live-rights-<role>. MISSING = Invardia's
    # Support-app step (a product never grants a right, RIGHTS-1); EXTRA = reported only, nothing removed; not read yet = one
    # 'live-rights' step unknown (the next update run reads it). Invardia 2026-11-27: the prefix 'rights-' is RESERVED for
    # Invardia's own live-rights checks (its alignment skips those keys) - first written as 'rights-<role>' / 'rights'
    $lrAt = if ($LiveRights -and "$($LiveRights.checkedUtc)" -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') { "$($LiveRights.checkedUtc)" } elseif ($LiveRights -and $LiveRights.checkedUtc -is [datetime]) { ([datetime]$LiveRights.checkedUtc).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $at }
    $lrIds = @(if ($LiveRights) { @($LiveRights.identities) | Where-Object { $_ -and "$($_.role)" -match '^[a-z]{2,20}$' } })
    # 2.1.103 NAMING (framework §12.11c, the identity move point 7 + Invardia 2026-11-07 (b)): 'identity-names' - ok only when
    # every role runs as id-eps-<role> AND no identity of an earlier version (id-eps-tick) holds a right any more; one still
    # holding rights = missing ("clean-up pending", the Support app removes them); not read = unknown
    $out.Add((ConvertTo-EpsIdentityNamesStep -Names $(if ($LiveRights) { $LiveRights.names }) -CheckedAt $lrAt -LiveRightsRead:([bool]$lrIds.Count)))
    if (-not $lrIds.Count) {
        $out.Add([ordered]@{ key = 'live-rights'; title = 'Every identity holds the rights on its approved list (read by the update job)'; state = 'unknown'; since = '2.1.76'; how = 'updater'; checkedAt = $at; detail = 'not read yet: the next update run reads every identity''s rights' })
    }
    foreach ($li in $lrIds) {
        # 2.1.120 (Invardia task af12e3e3): n/a = an approved identity Invardia's grant step creates / grants later and that holds
        # none of its rights yet - "approved, waiting for Invardia's grant step"; judged normally as soon as it holds any
        $st = if ("$($li.state)" -in 'ok', 'missing', 'unknown', 'n/a') { "$($li.state)" } else { 'unknown' }
        # (2.1.120 reviewer C Low: a SECURITY finding is never shown as n/a - such an identity falls through to the normal step)
        if ($st -eq 'n/a' -and @(@($li.security) | Where-Object { "$_".Trim() }).Count) { $st = 'missing' }
        if ($st -eq 'n/a') {
            $naDetail = "approved, waiting for Invardia's grant step"
            if (@(@($li.extra) | Where-Object { "$_".Trim() }).Count) { $naDetail = "$naDetail | also holds (reported only, nothing removed): $(@($li.extra) -join '; ')" }
            $out.Add([ordered]@{ key = "live-rights-$($li.role)"; title = "The $($li.role) identity holds the rights on its approved list (read by the update job)"; state = 'n/a'; since = '2.1.76'; how = 'support-app'; checkedAt = $lrAt; detail = $naDetail })
            continue
        }
        $parts = @()
        # 2.1.103 SECURITY-BASELINE-1 pt 4: a Never right held by an internet-facing identity is a SECURITY finding - first in
        # the detail (the step text is cut at 200), the step not ok and Invardia's to act on (the Support app removes it)
        # (an identity the read gives no security list has NONE - @($null).Count is 1, so the empty entries are dropped first)
        $sec = @(@($li.security) | Where-Object { "$_".Trim() })
        if ($sec.Count) { $st = 'missing'; $parts += "SECURITY finding, Invardia support removes it: $($sec -join '; ')" }
        if (@($li.missing).Count) { $parts += "missing (Invardia support grants it): $(@($li.missing) -join '; ')" }
        if (@($li.extra).Count) { $parts += "also holds (reported only, nothing removed): $(@($li.extra) -join '; ')" }
        if (@($li.unread).Count) { $parts += "not read here: $(@($li.unread) -join '; ')" }
        # 2.1.120 (Invardia, with owner decision d9d532f5): the engine's two rights on eps-update are KEPT until the update job
        # reads its own queue - info, never an extra-right gap (the daily rights check must not push their early removal)
        $kp = @(@($li.kept) | Where-Object { "$_".Trim() })
        if ($kp.Count) { $parts += "kept until the updater reads the queue (update-queue step ok): $($kp -join '; ')" }
        # 2.1.158: the same for the engine's rights of the per-change list
        $pk = @(@($li.perChange) | Where-Object { "$_".Trim() })
        if ($pk.Count) { $parts += "not extra (held before 2.1.156, or for a change now): $($pk -join '; ')" }
        # 2.1.106 (Invardia ruling 2026-12-08): a feature right whose feature is off / writes nothing - never missing (last: the
        # step text is cut at 200 characters, the findings above come first)
        $nn = @(@($li.notNeeded) | Where-Object { "$_".Trim() })
        $lrDetail = if ($parts.Count) { $parts -join ' | ' } elseif ($st -eq 'ok') { 'exactly the Azure and Graph rights on its list' } else { 'not read' }
        if ($nn.Count) { $lrDetail = "$lrDetail | not needed (feature off): $($nn -join '; ')" }
        $out.Add([ordered]@{ key = "live-rights-$($li.role)"; title = "The $($li.role) identity holds the rights on its approved list (read by the update job)"; state = $st; since = '2.1.76'; how = $(if ($st -eq 'missing') { 'support-app' } else { 'updater' }); checkedAt = $lrAt
            detail = $lrDetail })
    }
    # 2.1.120 (owner decision d9d532f5; reviewer D M): who reads and counts the update job's own queue - Invardia's per-install
    # signal (task 23ce95c6) before it removes the engine's two rights there
    $out.Add((ConvertTo-EpsUpdateQueueReaderStep -Fact $UpdateQueueRead -CheckedAt $at))
    # 2.1.99 JOBS-GRANT-REPORT-1 (2.1.97 reached three customer installs without their new work jobs; the update said
    # "nothing-to-do"): the work jobs of this version are all there - MISSING while one waits for its one-time queue grant
    # (Invardia support grants it through the Support app, or Grant-EpsEnginePermissions.ps1 -JobQueues), naming the queues
    if ($JobsConverge -and "$($JobsConverge.state)".Trim()) {
        $js0 = "$($JobsConverge.state)".Trim().ToLowerInvariant()
        $jq = @(@($JobsConverge.queues) | Where-Object { "$_".Trim() } | Select-Object -Unique)
        $jn = @(@(@($JobsConverge.waiting) + @($JobsConverge.needsGrant)) | Where-Object { "$_".Trim() } | Select-Object -Unique)
        $jAt = if ($JobsConverge.atUtc -is [datetime]) { ([datetime]$JobsConverge.atUtc).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } elseif ("$($JobsConverge.atUtc)" -match '^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)') { "$($Matches[1])Z" } else { $at }
        $jSt = if ($js0 -in 'ok', 'converged') { 'ok' } elseif ($js0 -in 'needsgrant', 'refused', 'error') { 'missing' } else { 'unknown' }
        $out.Add([ordered]@{ key = 'jobs-grant'; title = 'Every work job of this version is there (its queue holds its one-time rights)'; state = $jSt; since = '2.1.99'; how = $(if ($jSt -eq 'missing' -and $js0 -ne 'error') { 'support-app' } else { 'updater' }); checkedAt = $jAt
            detail = $(switch ($jSt) {
                'ok' { 'every work job of this version is there, read back by the update job' }
                'missing' { if ($js0 -eq 'error') { "$(if ($jn.Count) { $jn -join ', ' } else { 'a work job' }) missing and could not be made - the next update run tries again" }
                            else { "waiting for the one-time queue grant: queue(s) $(if ($jq.Count) { $jq -join ', ' } else { 'of the new jobs' })$(if ($jn.Count) { " (jobs $($jn -join ', '))" }) - Invardia support grants it" } }
                default { "not read: the update job said '$js0'" } }) })
    }
    # 2.1.119 (Invardia ruling, RIGHTS-1 pt 4: identities and rights are REPORTED, never removed): once the support query proved
    # itself, SUP-02's managed identity id-eps-support is no longer used - said as information only (state n/a, the shared
    # list's neutral state: never missing, never a finding, an error or a warning). Nothing deletes the identity or its role
    # assignments; a person may remove them. Before the proof: no such step.
    # 2.1.122 (PRIVATE-SUPPORT-READ-1 v3 point 13): the support query identity's registration with Invardia, as the update job
    # last recorded it (eps.UplinkState 'supportquery.identity'); not recorded yet = no step
    if ($SupportQueryIdentity -and "$($SupportQueryIdentity.state)".Trim()) { $out.Add((ConvertTo-EpsSupportQueryIdentityStep -Fact $SupportQueryIdentity -CheckedAt $at)) }
    # 2.1.159 (Invardia 2026-12-19): "can be removed" is said only when the update job has SEEN that nothing is left: no role, no job, no app
    # (setup.rights, retired). Something left = that is named; an installation without the identity, or not read yet = no step
    $rt = if ($LiveRights) { $LiveRights.retired }
    if ("$SupportQueryProven".Trim() -and $rt -and "$($rt.name)" -ceq 'id-eps-support' -and "$($rt.state)" -in 'unused', 'held', 'unknown') {
        $rtLeft = (@(@($rt.usedBy) | Where-Object { "$_".Trim() } | ForEach-Object { "used by $_" }) + @(@($rt.roles) | Where-Object { "$_".Trim() } | ForEach-Object { "role $_" })) -join ', '
        $out.Add([ordered]@{ key = 'retired-identity-support'; title = 'Identities this install no longer uses (information - nothing is removed automatically)'; state = 'n/a'; since = '2.1.119'; how = 'customer'; checkedAt = $lrAt
            detail = $(switch ("$($rt.state)") {
                'unused' { 'info: id-eps-support (the earlier support read job''s identity) is no longer used - can be removed by a person with Owner on the resource group' }
                'held' { "info: id-eps-support is not needed any more, but still has: $rtLeft" }
                default { 'info: id-eps-support is not needed any more; what it still has could not be read' } }) })
    }
    foreach ($s in $out) { if ($s.detail.Length -gt 200) { $s.detail = $s.detail.Substring(0, 200) } }
    @($out)
}

function Invoke-EpsOnboardingCheck {
    <#
      Every step's items, read now: @{ step; item; title; state (ok | missing | check | info | unknown); detail }. Reads
      only (Graph GETs with the engine's rights, SQL). A step that cannot be read says why (state unknown), never a guess.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    $d = Get-EpsOnboardingDefaults; $cat = Get-EpsCaTemplateCatalog
    $rows = [System.Collections.Generic.List[object]]::new()
    $add = { param($step, $item, $title, $state, $detail) $rows.Add([ordered]@{ step = $step; item = "$item"; title = "$title"; state = $state; detail = "$detail" }) }
    $set = { param($n, $def = '') try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $n -Default $def)".Trim() } catch { $def } }
    $sql = { param($q, $p = @{}) @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query $q) }
    $ctx = Get-EpsCaStoredContext -ConnectionString $ConnectionString

    # 1 rights
    $rights = Get-EpsEngineRightsState
    if (-not $rights.Ok) { & $add 'rights' 'graph' 'The engine''s Graph rights' 'unknown' $rights.Reason }
    else {
        # 2.1.105 (SEC-02-GRAPH, Invardia alignment 1c04e9f8): a WRITE right not held while no feature writes (tagging in Preview,
        # no automatic restore) is not a gap - 'info', named, with the grant for the day Apply is chosen; never 'missing'
        $gwnOb = if (Get-Command Get-EpsGraphWriteNeed -ErrorAction SilentlyContinue) { try { Get-EpsGraphWriteNeed -Row @(& $sql $script:EpsGraphWriteNeedSql)[0] } catch { $null } }
        foreach ($r in @($rights.Granted.Keys)) {
            $needR = if ($gwnOb -and $gwnOb.Known -and @($d.engineGraphWriteRoles) -contains $r) { $gwnOb.Roles[$r] }
            if (-not $rights.Granted[$r] -and $needR -and -not $needR.Needed) { & $add 'rights' "graph:$r" "Graph permission $r" 'info' "not held - not needed now ($($needR.Why)); switching a feature that writes on asks for it first (Grant-EpsEnginePermissions -GraphPermission $r)"; continue }
            & $add 'rights' "graph:$r" "Graph permission $r" $(if ($rights.Granted[$r]) { 'ok' } else { 'missing' }) $(if ($rights.Granted[$r]) { "granted - for $($d.roleFor[$r])" } else { "NOT granted - $($d.roleFor[$r]) does not work. Run the install again (or the approver left it out with -ExcludeGraphRole)." })
        }
        & $add 'rights' 'exchange' $d.exchangeRole.name $(if ($null -eq $rights.Exchange) { 'unknown' } elseif ($rights.Exchange) { 'ok' } else { 'missing' }) $(if ($rights.Exchange) { "held - for $($d.exchangeRole.for)" } else { "not held - $($d.exchangeRole.for) cannot be read. An update cannot grant it: an admin grants it with Grant-EpsEnginePermissions -Exchange (or runs the install again)." })
    }
    $sk = Invoke-EpsOnboardingGraph -Path 'subscribedSkus?$select=skuPartNumber,servicePlans' -All
    if ($sk.Ok) {
        $plans = @($sk.Value | ForEach-Object { @($_.servicePlans) | ForEach-Object { "$($_.servicePlanName)" } })
        foreach ($x in @(@('AAD_PREMIUM_P2', 'Entra ID P2 - the sign-in and user risk templates'), @('INTUNE_A', 'Intune - the compliant device and app protection templates'), @('ADALLOM_S_STANDALONE', 'Defender for Cloud Apps - the session control templates'))) {
            & $add 'rights' "licence:$($x[0])" $x[1] $(if ($plans -contains $x[0]) { 'ok' } else { 'check' }) $(if ($plans -contains $x[0]) { 'the tenant has it' } else { 'not found in the tenant''s licences: the templates that need it will not work as intended' })
        }
    } else { & $add 'rights' 'licences' 'Licences' 'unknown' $sk.Error }
    # 2.1.148: the Microsoft applications the templates name - in the tenant or not (information, never a gap: only those templates need it)
    $apps = @($cat.applications.Keys)
    $sp = if ($apps.Count) { Invoke-EpsOnboardingGraph -Path "servicePrincipals?`$filter=appId in ($((@($apps) | ForEach-Object { "'$_'" }) -join ','))&`$select=appId" -All }
    if ($sp -and $sp.Ok) {
        $haveA = @($sp.Value | ForEach-Object { "$($_.appId)".ToLowerInvariant() })
        foreach ($a in $apps) { $in = $haveA -contains "$a".ToLowerInvariant(); & $add 'rights' "app:$a" "The app $($cat.applications[$a].name)" $(if ($in) { 'ok' } else { 'info' }) $(if ($in) { 'in the tenant' } else { "not in the tenant - only $(@($cat.applications[$a].usedBy) -join ' and ') need it" }) }
    }

    # 2 break-glass
    $acc = @($ctx.Accounts); $domPw = @{}
    & $add 'breakglass' 'accounts' 'Break-glass accounts' $(if ($acc.Count -ge 2) { 'ok' } elseif ($acc.Count) { 'check' } else { 'missing' }) $(if ($acc.Count) { "$($acc.Count) configured ($(@($acc | ForEach-Object Upn) -join ', ')); at least two are advised" } else { 'none configured - every Conditional Access policy must exclude them. Add them here.' })
    foreach ($a in $acc) {
        # 2.1.114 (owner 2026-12-09 "bug" / "same user"): a UPN is case-insensitive in Entra. The item key stays the stored
        # lower-case UPN (the Create / preview flows key on it); the TITLE shows the account as Entra spells it, so the heading
        # names the same account the break-glass list shows - never what looks like a second user
        $u = Invoke-EpsOnboardingGraph -Path "users/$([uri]::EscapeDataString($a.Upn))?`$select=id,userPrincipalName,accountEnabled,onPremisesSyncEnabled,passwordPolicies"
        if (-not $u.Ok -and $u.Error -match '404|not ?found|Request_ResourceNotFound' -and (Get-Command Get-EpsBreakGlassAliveNow -ErrorAction SilentlyContinue)) {
            # 2.1.147 BG-GONE-1: an account Entra Policy Suite knew (its stored or last known id) was deleted or renamed - restored or taken off
            # the list, never created again
            $bid = "$($a.Id)"; if (-not $bid) { try { $le = (Get-EpsBreakGlassReuseState -ConnectionString $ConnectionString)[(Get-EpsBreakGlassUpnKey "$($a.Upn)")]; if ($le) { $bid = "$($le.last)" } } catch { } }
            if ($bid) {
                $al = Get-EpsBreakGlassAliveNow -UserPrincipalName "$($a.Upn)" -ObjectId $bid
                $dt = switch ($al.State) {
                    'deleted' { if (-not $al.Confirmed) { 'not found in Entra, with no record among its deleted users - look in Entra; if it is gone, take it off the list and add a new one' } else { 'deleted in Entra - restore it (Users > Deleted users, within 30 days of the deletion) or take it off the list' } }
                    'unknown' { 'not found under this name just now, and Entra did not say why - check the tenant again' }
                    default   { 'it has another sign-in name in Entra now - take it off the list and add it under its new name' }
                }
                & $add 'breakglass' "account:$($a.Upn)" $a.Upn $(if ($al.State -eq 'unknown') { 'unknown' } else { 'check' }) $dt; continue
            }
        }
        if (-not $u.Ok) { & $add 'breakglass' "account:$($a.Upn)" $a.Upn $(if ($u.Error -match '404|not ?found|Request_ResourceNotFound') { 'missing' } else { 'unknown' }) $(if ($u.Error -match '404|not ?found|Request_ResourceNotFound') { 'not in the tenant' } else { $u.Error }); continue }
        $v = $u.Value; $why = [System.Collections.Generic.List[string]]::new()
        if (-not $v.accountEnabled) { $why.Add('disabled - enable it, or take it off the list') }
        if ($v.onPremisesSyncEnabled -eq $true) { $why.Add('synced from AD (must be cloud-only)') }
        $pwNote = $null
        if ("$($v.passwordPolicies)" -notmatch 'DisablePasswordExpiration') {
            # 2.1.114 (owner 2026-12-09, internal: bga-0 "the password expires" while its domain never expires passwords): a cloud
            # account without the flag follows its DOMAIN's password policy - read it (passwordValidityPeriodInDays 2147483647 =
            # never). Never expires there = not a finding (said in the detail); it expires = said with the days; not readable =
            # said plainly (no new right is asked for)
            $dom = ("$($v.userPrincipalName)" -split '@', 2)[-1]
            if (-not $domPw.ContainsKey($dom)) { $domPw[$dom] = Invoke-EpsOnboardingGraph -Path "domains/$([uri]::EscapeDataString($dom))?`$select=id,passwordValidityPeriodInDays" }
            $dr = $domPw[$dom]
            $days = if ($dr.Ok -and $null -ne $dr.Value.passwordValidityPeriodInDays) { [long]"$($dr.Value.passwordValidityPeriodInDays)" } else { $null }
            if ($null -ne $days -and $days -ge 2147483647) { $pwNote = "the password never expires (the domain $dom's policy; the account itself does not set it)" }
            elseif ($null -ne $days) { $why.Add("the password expires every $days days (the domain $dom's policy) - set 'password never expires' on the account") }
            # Invardia decision 2026-12-09 (no new right, no noise): not readable = ok with a note, never 'to check'
            else { $pwNote = "password expiry follows your domain's policy - set 'password never expires' on break-glass accounts if your domain expires passwords" }
        }
        $ga = Invoke-EpsOnboardingGraph -Path "roleManagement/directory/roleAssignments?`$filter=principalId eq '$($v.id)' and roleDefinitionId eq '$($d.globalAdministratorTemplateId)'" -All
        if ($ga.Ok -and -not @($ga.Value).Count) {
            # 2.1.114: Global Administrator through a role-assignable group counts (active); only ELIGIBLE (PIM) is said plainly -
            # a break-glass account needs it active and permanent. Reads with RoleManagement.Read.Directory / GroupMember.Read.All
            $viaGroup = $false
            $mo = Invoke-EpsOnboardingGraph -Path "users/$($v.id)/transitiveMemberOf/microsoft.graph.group?`$select=id,isAssignableToRole" -All
            if ($mo.Ok) {
                foreach ($g in @($mo.Value | Where-Object { $_.isAssignableToRole -eq $true })) {
                    $gr = Invoke-EpsOnboardingGraph -Path "roleManagement/directory/roleAssignments?`$filter=principalId eq '$($g.id)' and roleDefinitionId eq '$($d.globalAdministratorTemplateId)'" -All
                    if ($gr.Ok -and @($gr.Value).Count) { $viaGroup = $true; break }
                }
            }
            if (-not $viaGroup) {
                $el = Invoke-EpsOnboardingGraph -Path "roleManagement/directory/roleEligibilitySchedules?`$filter=principalId eq '$($v.id)' and roleDefinitionId eq '$($d.globalAdministratorTemplateId)'" -All
                if ($el.Ok -and @($el.Value).Count) { $why.Add('Global Administrator only as eligible (PIM) - a break-glass account needs it active and permanent') }
                else { $why.Add('not a Global Administrator') }
            }
        }
        $shown = if ("$($v.userPrincipalName)" -and "$($v.userPrincipalName)" -ieq "$($a.Upn)") { "$($v.userPrincipalName)" } else { "$($a.Upn)" }
        & $add 'breakglass' "account:$("$($a.Upn)".ToLowerInvariant())" "$shown ($($a.Method))" $(if ($why.Count) { 'check' } else { 'ok' }) $(if ($why.Count) { $why -join '; ' } elseif ($pwNote) { "enabled, cloud-only, Global Administrator; $pwNote" } else { 'enabled, cloud-only, password never expires, Global Administrator' })
    }
    # BREAKGLASS-FIX-1 (owner 2026-12-07: "ca096-099 should not have bga exclusions - othe must"): CA095-CA099 are aimed at
    # the break-glass accounts. A correctly built one is exempt (its review ok), so it is never missing; one whose review says LOCK-OUT stays listed (2.1.102 review A: never a false green - GUARD-1.6). One that DOES leave them out is
    # its own finding (notexcluded), fixed by the same plan / confirm flow
    $bad = @(& $sql "SELECT DisplayName FROM eps.CaPolicy WHERE JSON_VALUE(ReviewJson, '$.breakGlass.ok') = 'false' AND ISNULL(JSON_VALUE(ReviewJson, '$.breakGlass.enforced'), 'true') <> 'false'" | ForEach-Object { "$($_.DisplayName)" })
    # 2.1.114 (owner 2026-12-09): the heading names the policy(ies) that do not exclude them (the title is what the heading shows)
    $exTitle = if ($bad.Count) { "Break-glass accounts not excluded by $(@($bad | Select-Object -First 3) -join ', ')$(if ($bad.Count -gt 3) { " +$($bad.Count - 3) more" })" } else { 'Excluded from every Conditional Access policy' }
    & $add 'breakglass' 'excluded' $exTitle $(if ($bad.Count) { 'missing' } else { 'ok' }) $(if ($bad.Count) { "$($bad.Count) policy(ies) do not exclude them: $(@($bad | Select-Object -First 5) -join ', ')$(if ($bad.Count -gt 5) { ', ...' })" } else { 'every policy read excludes the break-glass group or accounts (CA095-CA099 are aimed at them and do not in production)' })
    $notX = @(& $sql "SELECT DisplayName FROM eps.CaPolicy WHERE JSON_VALUE(ReviewJson, '$.breakGlass.shouldNot') = 'true' AND NOT $(Get-EpsCaBreakGlassTargetSql)" | ForEach-Object { "$($_.DisplayName)" })
    if ($notX.Count) { & $add 'breakglass' 'notexcluded' 'Not left out of CA095-CA099' 'check' "$($notX.Count) policy(ies) aimed at the break-glass accounts leave them out (they should not): $(@($notX | Select-Object -First 5) -join ', ')$(if ($notX.Count -gt 5) { ', ...' })" }
    # 2.1.90 UX-B (owner 2026-12-05): the FIDO2 key check is not built yet - info (comes in a later release), never an 'unknown' nobody can fix
    & $add 'breakglass' 'fido2' 'FIDO2 keys registered' 'info' 'Comes in a later release: the check that each break-glass account has its FIDO2 keys registered'

    # 3 authentication strengths and methods
    $sp = Invoke-EpsOnboardingGraph -Path 'policies/authenticationStrengthPolicies?$filter=policyType eq ''custom''' -All
    foreach ($k in (Get-EpsCustomStrengthKeys -Defaults $d)) {   # 2.1.152 PASSKEY-1: the passkey strengths too - a missing one is 'info' (needed only by the passkey templates), FIDO / WHfB as before
        $def = $d.authStrengths[$k]; $name = if ("$($def.setting)") { & $set $def.setting } else { '' }
        if (-not $name) { $name = "$($cat.authStrengthDefaults[$k])" }
        if (-not $sp.Ok) { & $add 'auth' "strength:$k" "Authentication strength $name" 'unknown' $sp.Error; continue }
        $hit = @($sp.Value | Where-Object { "$($_.displayName)" -eq $name })[0]
        if (-not $hit -and $k -notin 'FIDO', 'WHfB') { & $add 'auth' "strength:$k" "Authentication strength $name" 'info' "not in the tenant yet - needed only by the passkey templates; Create the passkey strengths makes it ($(@($def.allowedCombinations) -join ' + '))"; continue }
        if (-not $hit) { & $add 'auth' "strength:$k" "Authentication strength $name" 'missing' "not in the tenant - the templates that require it ($k) cannot be met. It will allow $(@($def.allowedCombinations) -join ' + ')"; continue }
        $why = [System.Collections.Generic.List[string]]::new()
        $have = @($hit.allowedCombinations | ForEach-Object { "$_" } | Sort-Object); $want = @($def.allowedCombinations | Sort-Object)
        if (($have -join ',') -ne ($want -join ',')) { $why.Add("allows $($have -join ' + '), the templates expect $($want -join ' + ')") }
        if ($def.fido2AllowedAAGUIDs) {
            $cc = Invoke-EpsOnboardingGraph -Path "policies/authenticationStrengthPolicies/$($hit.id)/combinationConfigurations" -All
            if ($cc.Ok) {
                $ag = @($cc.Value | ForEach-Object { @($_.allowedAAGUIDs) } | ForEach-Object { "$_".ToLowerInvariant() } | Sort-Object -Unique)
                $miss = @($def.fido2AllowedAAGUIDs | Where-Object { $ag -notcontains $_ })
                if (-not $ag.Count) { $why.Add("allows every FIDO2 key model (the recommended strength allows $(@($def.fido2AllowedAAGUIDs).Count) named models)") } elseif ($miss.Count) { $why.Add("$($miss.Count) of the $(@($def.fido2AllowedAAGUIDs).Count) recommended key models are not allowed") }
            }
        }
        & $add 'auth' "strength:$k" "Authentication strength $name" $(if ($why.Count) { 'check' } else { 'ok' }) $(if ($why.Count) { $why -join '; ' } else { "in the tenant ($(@($def.allowedCombinations) -join ' + '))" })
    }
    $mp = Invoke-EpsOnboardingGraph -Path 'policies/authenticationMethodsPolicy'
    if ($mp.Ok) {
        foreach ($m in @($d.authMethods)) {
            $c = @($mp.Value.authenticationMethodConfigurations | Where-Object { "$($_.id)" -ieq $m })[0]
            & $add 'auth' "method:$m" "Authentication method $m" $(if ("$($c.state)" -eq 'enabled') { 'ok' } else { 'missing' }) $(if ("$($c.state)" -eq 'enabled') { 'switched on in the tenant' } else { 'switched off in the tenant''s authentication methods policy - the identities tagged for it cannot use it' })
        }
    } else { & $add 'auth' 'methods' 'Authentication methods policy' 'unknown' $mp.Error }
    # 8 named locations
    # inline GET (Test-EpsNoCaWrite: a Conditional Access URL stands only as the -Path of an Invoke-EpsGraph read)
    $nl = try { @{ Ok = $true; Value = @(Invoke-EpsGraph -Path 'identity/conditionalAccess/namedLocations' -All) } } catch { @{ Ok = $false; Error = (("$($_.Exception.Message)" -split '->')[-1]).Trim() } }
    $dn = & $set $d.deniedCountries.setting; if (-not $dn) { $dn = "$($cat.namedLocationDefaults.DeniedCountries)" }
    if (-not $nl.Ok) { & $add 'locations' 'read' 'Named locations' 'unknown' $nl.Error }
    else {
        $den = @($nl.Value | Where-Object { "$($_.displayName)" -eq $dn })[0]
        if (-not $den) { & $add 'locations' 'denied' "Denied countries ($dn)" 'missing' "not in the tenant - CA001 blocks sign-ins from it. It starts with $(@($d.deniedCountries.countries) -join ', ') and unknown countries" }
        else {
            $have = @($den.countriesAndRegions | ForEach-Object { "$_" } | Sort-Object)
            $extra = @($d.deniedCountries.countries | Where-Object { $have -notcontains $_ })
            & $add 'locations' 'denied' "Denied countries ($dn)" $(if ($extra.Count) { 'check' } else { 'ok' }) "$($have.Count) countries$(if ($extra.Count) { "; not in it from the standard list: $($extra -join ', ')" })$(if ($den.includeUnknownCountriesAndRegions) { '; unknown countries included' })"
        }
        $trusted = @($nl.Value | Where-Object { "$($_.'@odata.type')" -match 'ipNamedLocation' -and $_.isTrusted })
        & $add 'locations' 'trusted' 'Trusted locations (office IPs)' $(if ($trusted.Count) { 'ok' } else { 'missing' }) $(if ($trusted.Count) { "$($trusted.Count): $(@($trusted | ForEach-Object displayName) -join ', ')" } else { 'none - about 90 template conditions use "all trusted locations": add your office / NAT IPs' })
    }
    $tags = @(& $sql 'SELECT Tag FROM eps.ServiceTagLocation WHERE Enabled = 1')
    & $add 'locations' 'servicetags' 'Azure service tags as named locations' 'info' $(if ($tags.Count) { "$($tags.Count) tag(s): $(@($tags | ForEach-Object Tag) -join ', ') - $(if ((& $set 'NamedLocations.Enabled' 'false') -eq 'true') { 'the named-locations job keeps them daily (switched on)' } else { 'the named-locations job keeps them once it is switched on in Settings (it is off)' })" } else { 'none' })

    # 9 tag attributes and rules
    foreach ($t in @(& $sql "SELECT Name, ObjectType, Attribute, Enabled FROM eps.TagType ORDER BY ObjectType, Name")) {
        & $add 'tags' "tagtype:$($t.ObjectType):$($t.Name)" "$($t.ObjectType) tag $($t.Name)" $(if ($t.Attribute -and $t.Attribute -isnot [DBNull]) { 'ok' } else { 'missing' }) $(if ($t.Attribute -and $t.Attribute -isnot [DBNull]) { "in $($t.Attribute)$(if (-not $t.Enabled) { ' (switched off)' })" } else { 'no attribute set' })
    }
    $ur = @(& $sql 'SELECT COUNT(*) AS n FROM eps.UserTagRule WHERE Enabled = 1')[0].n; $dr = @(& $sql 'SELECT COUNT(*) AS n FROM eps.DeviceTagRule WHERE Enabled = 1')[0].n
    & $add 'tags' 'rules' 'Tag rules' $(if ([int]$ur -gt 0) { 'ok' } else { 'missing' }) "$ur user rule(s), $dr device rule(s) switched on$(if ([int]$ur -eq 0) { ' - add rules on the Tagging Rules page' })"
    $exo = & $set 'UserTagging.ExcludeObjects' '[]'
    & $add 'tags' 'syncaccount' 'The AD Connect sync account is left out of tagging' $(if ($exo -match [regex]::Escape($d.syncAccountName) -or $exo -match '(?i)Sync_') { 'ok' } else { 'check' }) $(if ($exo -match [regex]::Escape($d.syncAccountName) -or $exo -match '(?i)Sync_') { 'left out' } else { "'$($d.syncAccountName)' is not left out - add it to 'Never tag these users' in Settings > User tagging" })

    # 10 mail
    # ONE-SENDER-1 A (2.1.72): Mail.Sender is the sender in both modes; an SMTP relay also needs its server
    $mm = & $set 'Mail.Mode' 'none'; $ms = & $set 'Mail.Sender'; $mr = & $set 'Mail.Recipients' '[]'; $mx = & $set 'Mail.SmtpServer'
    $mailOk = $mm -ne 'none' -and $ms -and ($mm -ne 'smtp' -or $mx)
    & $add 'mail' 'sender' 'Alert mail sender' $(if ($mailOk) { 'ok' } else { 'missing' }) $(if ($mailOk) { "$ms ($(if ($mm -eq 'smtp') { "through $mx" } else { $mm }))" } elseif ($mm -eq 'smtp' -and $ms) { 'the SMTP relay is not set - Settings > Alert mail' } else { 'no mail is sent - set it up with Initialize-EpsMailSender.ps1 (an Exchange admin; -SmtpRelay for a relay), then Settings > Mail' })
    & $add 'mail' 'recipients' 'Alert recipients' $(if ($mr -match '@') { 'ok' } else { 'missing' }) $(if ($mr -match '@') { $mr } else { 'nobody receives the alerts - Settings > Alert mail' })

    # 11 hybrid
    $w = @(& $sql 'SELECT WorkerName, LastSeenUtc FROM eps.WorkerHeartbeat ORDER BY LastSeenUtc DESC')
    # 2.1.135 (owner 2026-12-14: "hybid is optional, as many dont have ad"): missing only when the tenant HAS AD-synced users; none = not
    # needed, said so. 2.1.147 (owner 2026-12-17): not read yet = never "missing"
    $adSynced = try { Get-EpsAdSyncedUsersState -ConnectionString $ConnectionString } catch { $null }
    if (-not $w.Count) {
        if ($adSynced -eq $true) { & $add 'hybrid' 'worker' 'Hybrid worker' 'missing' 'your tenant has AD-synced users, but no hybrid worker reports - install the hybrid worker (their tags are not written in AD until one runs)' }
        elseif ($adSynced -eq $false) { & $add 'hybrid' 'worker' 'Hybrid worker' 'info' 'Not needed - no AD-synced users in this tenant' }
        else { & $add 'hybrid' 'worker' 'Hybrid worker' 'info' 'Only needed when your users are synced from AD' }
    }
    foreach ($x in $w) { $age = ([datetime]::UtcNow - [datetime]$x.LastSeenUtc).TotalMinutes; & $add 'hybrid' "worker:$($x.WorkerName)" "Hybrid worker $($x.WorkerName)" $(if ($age -le 60) { 'ok' } else { 'check' }) "last seen $([int]$age) minute(s) ago" }

    # 12 reports
    foreach ($k in 'User', 'ServiceAccount', 'SharedUser', 'SharedMailbox') { $v = & $set "IdentityReport.AdOu.$k"; & $add 'reports' "adou:$k" "Identity report AD OU for $k" $(if ($v) { 'ok' } else { 'info' }) $(if ($v) { $v } else { 'not set - the report''s AD validation view for these accounts stays empty' }) }
    & $Log 'Info' "Get started check: $($rows.Count) item(s) - $(@($rows | Where-Object { $_.state -eq 'ok' }).Count) ok, $(@($rows | Where-Object { $_.state -eq 'missing' }).Count) missing, $(@($rows | Where-Object { $_.state -eq 'check' }).Count) to check"
    @{ Rows = @($rows); Rights = $rights }
}

function Save-EpsOnboardingCheck {
    # the check's rows replace the last ones, in one transaction (the engine writes, the web app reads)
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Rows = @(), [string]$Actor = 'engine')
    $json = if (@($Rows).Count) { ConvertTo-Json -InputObject @($Rows | ForEach-Object { [ordered]@{ s = $_.step; i = ("$($_.item)".Substring(0, [Math]::Min(200, "$($_.item)".Length))); t = $_.title; st = $_.state; d = $_.detail } }) -Compress -Depth 4 } else { '[]' }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $json; by = $Actor } -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.OnboardingCheck;
INSERT INTO eps.OnboardingCheck (Step, Item, Title, State, Detail, CheckedBy)
SELECT x.s, x.i, LEFT(x.t, 400), x.st, LEFT(x.d, 2000), @by FROM OPENJSON(@j) WITH (s NVARCHAR(40) '$.s', i NVARCHAR(200) '$.i', t NVARCHAR(MAX) '$.t', st NVARCHAR(20) '$.st', d NVARCHAR(MAX) '$.d') AS x;
COMMIT;
'@)
}

function Get-EpsOnboardingOverview {
    # the Get started page: every step with its stored items and a state per step (the worst of its items)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Step, Item, Title, State, Detail, CheckedAtUtc, CheckedBy FROM eps.OnboardingCheck ORDER BY CheckId')
    # GROUP-SAME-NAME-1: a row an older version stored as "missing" with several groups of the name is "check" - no Create until the next check
    foreach ($r in $rows) { if ("$($r.State)" -eq 'missing' -and "$($r.Detail)" -match '^\d+ (groups|administrative units) have this name') { $r.State = 'check' } }
    # 2.1.146: a group is never a Get Started finding - the rows an older version stored are left out at once, not after the next check; each
    # right goes to the module that needs it
    $modOn = @{ reports = ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'IdentityReport.Enabled' -Default 'true')" -eq 'true') }
    $rightOf = (Get-EpsOnboardingDefaults).rightModule
    $rows = @(foreach ($r in $rows) {
        if ("$($r.Item)" -like 'group:*' -or "$($r.Item)" -like 'au:*') { continue }
        $m = if ("$($r.Step)" -eq 'rights') { "$($rightOf["$($r.Item)"])" } else { '' }
        # 2.1.148: Intune is no switch. A right only Intune needs is named, and never keeps Get Started open
        if ($m -eq 'intune') { if ("$($r.State)" -eq 'missing') { $r.State = 'check'; $r.Detail = "$($r.Detail) - needed only for Intune assignments" }; $m = '' }
        if ($modOn.ContainsKey($m)) { if (-not $modOn[$m]) { continue } } elseif ($m) { $r.Step = "rights-$m" }
        $r })
    $rank = @{ missing = 4; check = 3; unknown = 2; ok = 1; info = 0 }
    $steps = @(foreach ($s in $script:EpsOnboardingSteps) {
        $it = @($rows | Where-Object { "$($_.Step)" -eq $s.key })
        $worst = if ($it.Count) { @($it | Sort-Object { $rank["$($_.State)"] } -Descending)[0].State } else { 'unknown' }
        [ordered]@{ key = $s.key; title = $s.title; what = $s.what; state = $(if ($worst -eq 'info') { 'ok' } else { "$worst" })
                    counts = [ordered]@{ ok = @($it | Where-Object State -eq 'ok').Count; missing = @($it | Where-Object State -eq 'missing').Count; check = @($it | Where-Object State -eq 'check').Count; unknown = @($it | Where-Object State -eq 'unknown').Count }
                    items = @($it | ForEach-Object { [ordered]@{ item = "$($_.Item)"; title = "$($_.Title)"; state = "$($_.State)"; detail = "$($_.Detail)" } }) } })
    @{ Steps = $steps; CheckedAtUtc = $(if ($rows.Count) { $rows[0].CheckedAtUtc }); CheckedBy = $(if ($rows.Count) { "$($rows[0].CheckedBy)" }) }
}

# ---- RIGHTS-1.7 point 2: the optional components, their state and their missing rights (Administration > Optional components) ----
function Get-EpsOptionalComponentView {
    <# PURE. engine/rights/eps-rights.json + what is stored -> one row per optional component.
       -Settings: name -> value. -CheckRows: eps.OnboardingCheck (Step, Item, State, Detail - the engine's own read of its rights).
       State: on | off | not readable (the web app cannot see it). A right: ok | missing | unknown | not read (nothing here
       reads it: its own script reads it back). Missing = held by nobody while the component is on. Reads only; nothing is
       granted or removed from here (framework RIGHTS-1.7 points 3 and 5). #>
    param([Parameter(Mandatory)]$Catalog, [hashtable]$Settings = @{}, [object[]]$CheckRows = @(), [int]$Workers = 0, [int]$MailboxConditions = 0,
          # 2.1.106: Get-EpsGraphWriteNeed's answer (the engine's write-need test); $null = not read (on = needed, as before)
          $GraphWriteNeed = $null,
          # 2.1.152 BREAKGLASS-PAGE-1: the break-glass alarm as the engine last read it ($true = its rules were read, $false = no alarm / no right yet, $null = never read)
          $BreakGlassAlarmOn = $null,
          # 2.1.111 CUSTOMER-TRUST-LAYER-1: the layer as the update job last read it - $true on, $false off, $null not read
          $TrustLayerOn = $null)
    # 2.1.80: 'operator' rows are what the PERSON running a setup script needs - never a right the component holds
    $allRights = @(@($Catalog.identities.rights) + @($Catalog.invardiaSupportApp.rights) + @($Catalog.onPremises.identities.rights) | Where-Object { "$($_.kind)" -ne 'operator' })
    $find = { param($step, $item) @($CheckRows | Where-Object { "$($_.Step)" -eq $step -and "$($_.Item)" -eq $item })[0] }
    $stateOf = {
        param($entry)
        $row = switch -Regex ("$($entry.kind)|$($entry.right)") {
            '^graph\|'                 { & $find 'rights' "graph:$($entry.right)"; break }
            '^directoryRole\|Exchange' { & $find 'rights' 'exchange'; break }
            '^exchange\|Application Mail\.Send' { & $find 'mail' 'sender'; break }
            default                    { $null }
        }
        if ($row) { "$($row.State)" } else { 'not read' }
    }
    foreach ($component in @($Catalog.optionalComponents)) {
        # 2.1.103 DEFAULTS-ON-1: a switch never stored takes the catalog's default (several are ON by default now)
        # 2.1.104 (review leftover (a)): ... except the read-time rule of Get-EpsInstallAwareDefault - a tagging switch never set
        # with its Mode stored as 'Apply' is OFF
        $valOf = { param($k) if ($Settings.ContainsKey($k) -and "$($Settings[$k])" -ne '') { "$($Settings[$k])" }
                   elseif ($k -cmatch '^(User|Device)Tagging\.Enabled$' -and "$($Settings["$($Matches[1])Tagging.Mode"])".Trim() -eq 'Apply') { 'false' }
                   elseif (Get-Command Get-EpsSettingEntry -ErrorAction SilentlyContinue) { $e0 = Get-EpsSettingEntry $k; if ($e0) { "$($e0.default)" } } }
        $switchedOn = @(@($component.switches) | Where-Object { $_ -and "$(& $valOf "$($_.setting)")".Trim() -eq "$($_.on)" } | ForEach-Object { "$($_.setting)" })
        $state = if ("$($component.alsoOnWhen)" -eq 'notReadable') { 'not readable' }
                 elseif ("$($component.alsoOnWhen)" -eq 'trustLayer') { if ($null -eq $TrustLayerOn) { 'not readable' } elseif ($TrustLayerOn) { 'on' } else { 'off' } }
                 elseif ("$($component.alsoOnWhen)" -eq 'breakGlassAlarm') { if ($null -eq $BreakGlassAlarmOn) { 'not readable' } elseif ($BreakGlassAlarmOn) { 'on' } else { 'off' } }   # 2.1.152
                 elseif ($switchedOn.Count) { 'on' }
                 elseif ("$($component.alsoOnWhen)" -eq 'mailboxRules' -and $MailboxConditions -gt 0) { 'on' }
                 elseif ("$($component.alsoOnWhen)" -eq 'workerReports' -and $Workers -gt 0) { 'on' }
                 else { 'off' }
        $entries = @($allRights | Where-Object { "$($_.featureKey)" -ceq "$($component.key)" })
        # 2.1.106 (Invardia ruling 2026-12-08: the rights inventory reports a feature WRITE right whose writes are off as "not
        # needed (feature off)", never "missing"): a component's need follows the SAME test as the engine's Graph write rights
        # (Get-EpsGraphWriteNeed over $script:EpsGraphWriteNeedSql, 2.1.105) - tagging Enabled AND Mode Apply, the tamper monitor
        # only with its automatic restore, the stale clean-up's disable as is. 'state' stays what the switches say (the GUI
        # shows a component in Preview as ON); the rights judgement reads 'rightsNeed': needed | not needed (feature off) |
        # not needed while in Preview | not needed while nothing writes | unknown. -GraphWriteNeed not given / not Known = the
        # earlier meaning (on = needed).
        $wnRole = $null
        if ($GraphWriteNeed -and $GraphWriteNeed.Known -and $GraphWriteNeed.Roles) {
            foreach ($entry in $entries) { if ("$($entry.kind)" -eq 'graph' -and $null -ne $GraphWriteNeed.Roles["$($entry.right)"]) { $wnRole = $GraphWriteNeed.Roles["$($entry.right)"]; break } }
        }
        $rightsNeed = if ($state -eq 'not readable') { 'unknown' }
                      elseif ($state -ne 'on') { 'not needed (feature off)' }
                      elseif ($wnRole -and -not $wnRole.Needed) { if (@($switchedOn | Where-Object { $_ -cmatch '^(User|Device)Tagging\.Enabled$' }).Count) { 'not needed while in Preview' } else { 'not needed while nothing writes' } }
                      else { 'needed' }
        $rights = @(foreach ($entry in $entries) {
            $rightState = & $stateOf $entry
            $note = $null
            # not needed: a right not held reads as the reason, never 'missing'; one held reads 'info' - kept, nothing is removed
            # (RIGHTS-1.7 point 5); a right this page cannot read stays 'not read'
            if ($rightsNeed -like 'not needed*') {
                if ($rightState -in 'missing', 'info') { $rightState = $rightsNeed }
                elseif ($rightState -eq 'ok') { $rightState = 'info'; $note = "held, $rightsNeed - kept, nothing is removed" }
            }
            $r0 = [ordered]@{ right = "$($entry.right)"; scope = "$($entry.scope)"; feature = "$($entry.feature)"; state = $rightState }
            if ($note) { $r0.note = $note }
            $r0
        })
        $missing = @(if ($state -eq 'on' -and $rightsNeed -eq 'needed') { $rights | Where-Object { $_.state -eq 'missing' } | ForEach-Object { $_.right } })
        $command = if ($component.script) { "./$($component.script.name) -TenantId <tenant id> -SubscriptionId <subscription id>$(if ("$($component.script.arguments)".Trim()) { " $($component.script.arguments)" })" }
        [ordered]@{ key = "$($component.key)"; title = "$($component.title)"; what = "$($component.what)"; state = $state; switchedOnBy = $switchedOn
                    rightsNeed = $rightsNeed; rightsWhy = $(if ($wnRole) { "$($wnRole.Why)" })
                    rights = $rights; missing = $missing; script = $(if ($component.script) { "$($component.script.name)" }); command = $command; how = "$($component.how)" }
    }
}

function Get-EpsOptionalComponents {
    # the page's data: only what the web app may read already (settings, the stored rights check, the workers' heartbeat)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $catalog = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'rights\eps-rights.json') -Raw | ConvertFrom-Json -Depth 30
    $settings = @{}; foreach ($row in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Name, Value FROM eps.Setting')) { $settings["$($row.Name)"] = "$($row.Value)" }
    $checks = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Step, Item, State, Detail, CheckedAtUtc FROM eps.OnboardingCheck WHERE Step IN ('rights', 'mail')")
    $workers = [int]@(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT COUNT(*) AS n FROM eps.WorkerHeartbeat')[0].n
    $mailbox = [int]@(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT COUNT(*) AS n FROM eps.UserTagRuleCondition WHERE ConditionType LIKE 'Mailbox[_]%'")[0].n
    # 2.1.111 CUSTOMER-TRUST-LAYER-1: on / off as the update job last stored it (never read = not readable)
    $tlOn = try { $tlt = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'trust.layer'")"; if ($tlt -match '"enabled"\s*:\s*true') { $true } elseif ($tlt -match '"enabled"\s*:\s*false') { $false } else { $null } } catch { $null }
    # 2.1.106: the write rights' need - the same SQL and test as the tenant check and the heartbeat (a failed read = $null: the
    # earlier meaning, never a guessed "not needed")
    $gwn = try { Get-EpsGraphWriteNeed -Row @(Invoke-EpsSql -ConnectionString $ConnectionString -Query $script:EpsGraphWriteNeedSql)[0] } catch { $null }
    @{ components = @(Get-EpsOptionalComponentView -Catalog $catalog -Settings $settings -CheckRows $checks -Workers $workers -MailboxConditions $mailbox -TrustLayerOn $tlOn -BreakGlassAlarmOn $(if (Get-Command Get-EpsBreakGlassAlarmOn -ErrorAction SilentlyContinue) { Get-EpsBreakGlassAlarmOn -ConnectionString $ConnectionString }) -GraphWriteNeed $gwn)
       checkedAtUtc = $(if ($checks.Count) { $checks[0].CheckedAtUtc }) }
}

# ---- the break-glass account list, edited in the GUI (until now only the v1 import filled it) ------------------------------
function Save-EpsBreakGlassAccount {
    <#
      Adds or changes ONE break-glass account in EPS's list (eps.BreakGlassAccount) - the list every Conditional Access
      check and the stage move's break-glass check use. EPS's own data: nothing in the tenant changes (creating the account
      itself is the break-glass step's create, DESIGN §5.1a). Turning one off keeps it in the list (Enabled = 0).
      Journaled. Returns @{ Result = ok | unchanged; Before; After }.
      2.1.128 BG-ID-STORE-1: a new UPN is a new row (no stored id yet; the engine's next live read stores it). 2.1.131 BG-REUSE-1 (build (2)
      review A MEDIUM) SUPERSEDES "switching the account on or off clears its stored id": the stored id is KEPT on the on / off switch
      (as for a name / method / placement change) - a cleared id was re-filled silently on re-enable with whoever has the name now
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$UserPrincipalName, [string]$DisplayName, [string]$Method,
          [string]$Placement, [bool]$Enabled = $true, [Parameter(Mandatory)][string]$Actor)
    $upn = $UserPrincipalName.Trim().ToLowerInvariant()
    $cur = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ u = $upn } -Query "SELECT UserPrincipalName, DisplayName, AuthenticationMethod, Placement, Enabled FROM eps.BreakGlassAccount WHERE UserPrincipalName = @u AND Directory = 'Entra'")[0]
    $before = if ($cur) { [ordered]@{ upn = [string]$cur.UserPrincipalName; displayName = $(if ($cur.DisplayName -isnot [DBNull]) { [string]$cur.DisplayName }); method = $(if ($cur.AuthenticationMethod -isnot [DBNull]) { [string]$cur.AuthenticationMethod }); placement = $(if ($cur.Placement -isnot [DBNull]) { [string]$cur.Placement }); enabled = [bool]$cur.Enabled } }
    $after = [ordered]@{ upn = $upn; displayName = $(if ($DisplayName) { $DisplayName.Trim() }); method = $(if ($Method) { $Method }); placement = $(if ($Placement) { $Placement.Trim() }); enabled = $Enabled }
    if ($before -and ($before | ConvertTo-Json -Compress) -eq ($after | ConvertTo-Json -Compress)) { return @{ Result = 'unchanged'; Before = $before; After = $after } }
    $p = @{ u = $upn; n = $(if ($after.displayName) { $after.displayName } else { [DBNull]::Value }); m = $(if ($after.method) { $after.method } else { [DBNull]::Value }); pl = $(if ($after.placement) { $after.placement } else { [DBNull]::Value }); e = $Enabled } +
         (New-EpsJournalParameters -Actor $Actor -Entity 'BreakGlassAccount' -Key $upn -Action $(if ($cur) { 'Update' } else { 'Create' }) -Before $(if ($before) { $before | ConvertTo-Json -Compress }) -After ($after | ConvertTo-Json -Compress))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
IF EXISTS (SELECT 1 FROM eps.BreakGlassAccount WHERE UserPrincipalName = @u)
    UPDATE eps.BreakGlassAccount SET DisplayName = @n, AuthenticationMethod = @m, Placement = @pl, Enabled = @e, UpdatedAtUtc = SYSUTCDATETIME() WHERE UserPrincipalName = @u;
ELSE
    INSERT INTO eps.BreakGlassAccount (UserPrincipalName, DisplayName, AuthenticationMethod, Placement, Enabled) VALUES (@u, @n, @m, @pl, @e);
$(Get-EpsJournalSql)
COMMIT;
"@)
    @{ Result = 'ok'; Before = $before; After = $after }
}

function Save-EpsAdSyncedState {
    # ENGINE (SQL). Keeps what Get-EpsAdSyncedUsersState just found, so the next process does not read every user again: "none|<the newest change seen, less
    # an hour>" while nobody is AD-synced, else "some" (that read ends at the first AD-synced user). Never throws
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        $m = if ($script:EpsAdSyncedMemo) { $script:EpsAdSyncedMemo[$ConnectionString] }; if (-not $m -or $null -eq $m.Value) { return }
        $at = [datetime]::MinValue
        $v = if ($m.Value) { 'some' } elseif ([datetime]::TryParse(("$($m.Stamp)" -split '\|')[0], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$at)) { "none|$($at.AddHours(-1).ToString('yyyy-MM-ddTHH:mm:ss'))" } else { return }
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $v } -Query "MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT N'people.adsynced' AS Name) AS s ON t.Name = s.Name WHEN MATCHED AND t.Value <> @v THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'people.adsynced', @v);")
    } catch { }
}
function Get-EpsAdSyncedUsersState {
    <# SQL READ (web and engine, 2.1.135): does the tenant have AD-synced users? From the targeting read's users (eps.TgtObject, the
       stored onPremisesSyncEnabled; the JSON is written compressed by the engine). $true = at least one; $false = users read, none
       synced; $null = no user read yet (not known - never a guess). #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    # 2.1.134 review B MEDIUM (performance): the AttrJson LIKE reads every stored user - so it runs only when the users changed. The
    # stamp is the newest user ChangedAtUtc (a seek on IX_TgtObject_Type); the answer is kept per process until the stamp moves
    $stamp = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT CONVERT(NVARCHAR(40), MAX(ChangedAtUtc), 126) + N'|' + CONVERT(NVARCHAR(20), COUNT_BIG(*)) FROM eps.TgtObject WHERE ObjectType = N'user'")"
    if (-not $script:EpsAdSyncedMemo) { $script:EpsAdSyncedMemo = @{} }
    $memo = $script:EpsAdSyncedMemo[$ConnectionString]
    if ($memo -and $memo.Stamp -eq $stamp) { return $memo.Value }
    # 2.1.159: where nobody is AD-synced the read below goes through every user (2.6 s on 100,000). The engine keeps that answer and up to when it
    # holds (Save-EpsAdSyncedState); then only the users changed since are looked at (a seek on IX_TgtObject_Type). No kept answer = the full read
    $since = [datetime]::MinValue
    if ($stamp) {
        $kept = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'people.adsynced'")"
        if ($kept -match '^none\|(\S+)$' -and [datetime]::TryParse($Matches[1], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$since)) {
            $new = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ s = $since } -Query "SELECT CASE WHEN EXISTS (SELECT 1 FROM eps.TgtObject WHERE ObjectType = N'user' AND ChangedAtUtc >= @s AND Deleted = 0 AND AttrJson LIKE N'%`"onPremisesSyncEnabled`":true%') THEN 1 ELSE 0 END")
            $script:EpsAdSyncedMemo[$ConnectionString] = @{ Stamp = $stamp; Value = ($new -eq 1) }
            return ($new -eq 1)
        }
    }
    $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query @"
SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM eps.TgtObject WHERE ObjectType = N'user') THEN -1
            WHEN EXISTS (SELECT 1 FROM eps.TgtObject WHERE ObjectType = N'user' AND Deleted = 0 AND AttrJson LIKE N'%"onPremisesSyncEnabled":true%') THEN 1
            ELSE 0 END
"@
    $r = if ($null -eq $v -or $v -is [DBNull] -or [int]$v -lt 0) { $null } else { [int]$v -eq 1 }
    $script:EpsAdSyncedMemo[$ConnectionString] = @{ Stamp = $stamp; Value = $r }
    $r
}

function Remove-EpsBreakGlassAccount {
    <#
      2.1.135 (owner 2026-12-14 on a customer install: "i need the ability to adjust the bga accounts, as these were created by mistake in the dev
      tenant"): REMOVE one entry from EPS's break-glass list - a SuperAdmin's request the engine applies. Only an entry that is switched
      off (In use unticked): one in use is refused with that reason (switch it off first - the checks stop using it - then remove it).
      EPS's own data: nothing in the tenant changes (the account itself stays in Entra). Journaled (Delete, with the row as it was).
      Returns @{ Result = ok | missing | refused; Reason; Before }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$UserPrincipalName, [Parameter(Mandatory)][string]$Actor)
    $upn = $UserPrincipalName.Trim().ToLowerInvariant()
    $cur = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ u = $upn } -Query "SELECT UserPrincipalName, DisplayName, AuthenticationMethod, Placement, Enabled, Directory FROM eps.BreakGlassAccount WHERE UserPrincipalName = @u")[0]
    if (-not $cur) { return @{ Result = 'missing'; Reason = "$upn is not in the break-glass list (removed already? reload the page)" } }
    if ([bool]$cur.Enabled) { return @{ Result = 'refused'; Reason = "$upn is in use - the checks still use it. Edit it, untick In use and Save first; then Remove it" } }
    $before = [ordered]@{ upn = [string]$cur.UserPrincipalName; displayName = $(if ($cur.DisplayName -isnot [DBNull]) { [string]$cur.DisplayName }); method = $(if ($cur.AuthenticationMethod -isnot [DBNull]) { [string]$cur.AuthenticationMethod }); placement = $(if ($cur.Placement -isnot [DBNull]) { [string]$cur.Placement }); enabled = $false; directory = [string]$cur.Directory }
    $p = @{ u = $upn } + (New-EpsJournalParameters -Actor $Actor -Entity 'BreakGlassAccount' -Key $upn -Action 'Delete' -Before ($before | ConvertTo-Json -Compress) -After $null)
    # the row goes only while it is still switched off (a switch-on in between wins: nothing is removed)
    $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.BreakGlassAccount WHERE UserPrincipalName = @u AND Enabled = 0;
DECLARE @n INT = @@ROWCOUNT;
IF @n = 1 BEGIN
$(Get-EpsJournalSql)
END
COMMIT;
SELECT @n;
"@)
    if ($n -ne 1) { return @{ Result = 'refused'; Reason = "$upn was switched on meanwhile - nothing was removed" } }
    # 2.1.147: ... and its last known id and answer go too, so the name added again by hand is a new entry, never a "reused" name
    try { Set-EpsBreakGlassReuseEntry -ConnectionString $ConnectionString -Key (Get-EpsBreakGlassUpnKey $upn) -Remove } catch { }
    @{ Result = 'ok'; Before = $before }
}

function Get-EpsBreakGlassTagState {
    <# SQL READ (web and engine, 2.1.148). Per Entra account on the break-glass list: its break-glass tag and whether it is in the break-glass
       group now, from what the targeting read stored (the account by its stored id, never a search over all users). Not read yet = unknown, said so.
       -> @{ <upn, lower case> = @{ InUse; Gone; TagLevel (good | bad | unknown); TagText; GroupLevel; GroupText } } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [hashtable]$Gone)
    if ($null -eq $Gone) { $Gone = Get-EpsBreakGlassGone -ConnectionString $ConnectionString }
    $cond = if (Get-Command Get-EpsBreakGlassGroupSql -ErrorAction SilentlyContinue) { Get-EpsBreakGlassGroupSql -ConnectionString $ConnectionString } else { "(DefinitionId LIKE N'BreakGlassAccounts%')" }
    $out = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @"
WITH bgGroups AS (SELECT ObjectId FROM eps.TgtGroupSnap WHERE MemberCount IS NOT NULL AND $cond AND (DefinitionId = N'BreakGlassAccounts_All' OR DisplayName LIKE N'%BreakGlassAccounts[-_]All%'))
SELECT b.UserPrincipalName, b.Enabled, o.AttrJson AS BgAttrs,
       ISNULL((SELECT TOP (1) t.Attribute FROM eps.TagType t WHERE t.ObjectType = N'User' AND t.Name = N'Classification'), N'extensionAttribute6') AS BgAttribute,
       (SELECT COUNT(*) FROM bgGroups) AS BgGroups,
       (SELECT COUNT(*) FROM bgGroups g JOIN eps.TgtMemberSnap m ON m.GroupObjectId = g.ObjectId AND m.MemberId = b.ObjectId) AS BgIn
FROM eps.BreakGlassAccount b LEFT JOIN eps.TgtObject o ON o.ObjectId = b.ObjectId AND o.Deleted = 0
WHERE b.Directory = 'Entra'
"@ | Where-Object { $_ })) {
        $k = "$($r.UserPrincipalName)".Trim().ToLowerInvariant(); if (-not $k) { continue }
        $a = if ($r.BgAttrs -is [string] -and $r.BgAttrs) { try { $r.BgAttrs | ConvertFrom-Json -AsHashtable } catch { $null } }
        $known = $a -and $a.ContainsKey("$($r.BgAttribute)"); $v = if ($known) { "$($a["$($r.BgAttribute)"])".Trim() } else { '' }
        $tag = if (-not $known) { @('unknown', 'Not read yet') } elseif ($v -ieq 'Break_Glass_Account') { @('good', $v) } else { @('bad', 'No break-glass tag yet') }
        $n = [int]$r.BgGroups; $in = [int]$r.BgIn
        $grp = if ($n -lt 1) { @('unknown', 'No break-glass group read yet') } elseif (-not $a) { @('unknown', 'Not read yet') } elseif ($in -ge $n) { @('good', 'Yes') } elseif ($in) { @('bad', "In $in of $n groups") } else { @('bad', 'Not yet') }
        $out[$k] = @{ InUse = [bool]$r.Enabled; Gone = [bool]"$($Gone[$k])"; TagLevel = $tag[0]; TagText = $tag[1]; GroupLevel = $grp[0]; GroupText = $grp[1] }
    }
    $out
}

function Get-EpsBreakGlassAccounts {
    param([Parameter(Mandatory)][string]$ConnectionString)
    # 2.1.147 BG-GONE-1: InEntra / InEntraLevel (good | bad | unknown) / InEntraAtUtc / InEntraSinceUtc = what the engine's last check found
    # ('' for an account not in use); Gone = its open finding (deleted | disabled | missing)
    $alive = Get-EpsBreakGlassAliveState -ConnectionString $ConnectionString; $gone = Get-EpsBreakGlassGone -ConnectionString $ConnectionString
    $tags = Get-EpsBreakGlassTagState -ConnectionString $ConnectionString -Gone $gone   # 2.1.148: its tag, and in the break-glass group now ('' for an account not in use)
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT UserPrincipalName, DisplayName, AuthenticationMethod, ClassificationTagValue, AuthenticationTagValue, Placement, Enabled, UpdatedAtUtc FROM eps.BreakGlassAccount WHERE Directory = 'Entra' ORDER BY UserPrincipalName" | Where-Object { $_ } | ForEach-Object {
        $v = if ([bool]$_.Enabled) { ConvertTo-EpsBreakGlassAliveView -Entry $alive[(Get-EpsBreakGlassUpnKey "$($_.UserPrincipalName)")] } else { @{ Level = ''; Text = '' } }
        $x = if ([bool]$_.Enabled) { $tags["$($_.UserPrincipalName)".Trim().ToLowerInvariant()] }; if (-not $x) { $x = @{} }
        $_ | Add-Member -Force -PassThru -NotePropertyMembers @{ TagNow = "$($x.TagText)"; TagLevel = "$($x.TagLevel)"; GroupNow = "$($x.GroupText)"; GroupLevel = "$($x.GroupLevel)"; InEntra = $v.Text; InEntraLevel = $v.Level; InEntraAtUtc = $v.AtUtc; InEntraSinceUtc = $v.SinceUtc; Gone = "$($gone["$($_.UserPrincipalName)".Trim().ToLowerInvariant()])" } })
}
