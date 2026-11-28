# EntraPolicySuite -- RIGHTS-1.8 (framework, Invardia 2026-11-10; 2.1.76): every update run reads each identity's LIVE Azure
# and Graph rights against the approved list (engine/rights/eps-rights.json), READ ONLY, and reports MISSING / EXTRA /
# UNREAD per identity as a setup step. EPS grants nothing (RIGHTS-1: a product never grants a right, Invardia does): a
# MISSING right names the Invardia Support-app step; an EXTRA right is REPORTED ONLY, nothing is removed (RIGHTS-LIVE-1
# point 5). The read is the update job's (id-eps-updater): Contributor on the group reads the role assignments of every
# identity in it, Application.Read.All reads every identity's Graph app roles. The result is stored as eps.UplinkState
# 'setup.rights'; the heartbeat's setup steps live-rights-<role> are built from it (Get-EpsSetupSteps -LiveRights).
# 2.1.78: a job-queue row is judged PER QUEUE (Get-EpsRightsJobQueues; Invardia 2026-11-27 "yes, report per queue").
# Judged here: the rows of kind azure / keyVault (a scope in the install's group) and graph (Microsoft Graph app roles).
# Every other kind (SQL, Exchange RBAC, groups, ownership, federated credentials) is checked where it is made.

Set-StrictMode -Off

function Resolve-EpsRightScope {
    <#
      PURE. One listed scope ('<acr>', '<rg>', '<kv>/secrets/uplink-key', '<rg>/containerApps/ca-eps-web',
      '<st>/queues/eps-<job> (each job queue)', '<st>/containers/eps-signin-sessions (...)') -> its ARM path in THIS install:
      @{ Readable; Path; Prefix } - Prefix = a family of resources ('eps-<job>': every queue whose name starts 'eps-'). A
      scope that is not one of those (a customer's own workspace / data collection rule, outside the install's group) =
      Readable $false: it is never judged here (named as not read).
    #>
    param([AllowEmptyString()][string]$Scope, [Parameter(Mandatory)][string]$ResourceGroupPath, [Parameter(Mandatory)]$Names)
    $s = ("$Scope" -replace '\s*\(.*$', '').Trim()
    $no = @{ Readable = $false; Path = ''; Prefix = $false }
    if ($s -notmatch '^<(acr|rg|kv|st)>(/(.+))?$') { return $no }
    $kind = $Matches[1]; $sub = "$($Matches[3])"
    $rg = $ResourceGroupPath.TrimEnd('/')
    $base = switch ($kind) {
        'acr' { "$rg/providers/Microsoft.ContainerRegistry/registries/$($Names.Registry)" }
        'rg'  { $rg }
        'kv'  { "$rg/providers/Microsoft.KeyVault/vaults/$($Names.KeyVault)" }
        'st'  { "$rg/providers/Microsoft.Storage/storageAccounts/$($Names.Storage)" }
    }
    if (-not $sub) { return @{ Readable = $true; Path = $base; Prefix = $false } }
    $path = switch -Regex ("$kind|$sub") {
        '^st\|queues/(.+)$'          { "$base/queueServices/default/queues/$($Matches[1])"; break }
        '^st\|containers/(.+)$'      { "$base/blobServices/default/containers/$($Matches[1])"; break }
        '^kv\|secrets/(.+)$'         { "$base/secrets/$($Matches[1])"; break }
        '^rg\|containerApps/(.+)$'   { "$rg/providers/Microsoft.App/containerApps/$($Matches[1])"; break }
        default                      { '' }
    }
    if (-not $path) { return $no }
    # '<job>' (or any other placeholder) inside a name = every resource whose name starts with what comes before it
    $i = $path.IndexOf('<')
    if ($i -ge 0) { return @{ Readable = $true; Path = $path.Substring(0, $i); Prefix = $true } }
    @{ Readable = $true; Path = $path; Prefix = $false }
}

function Test-EpsRightScopeCovers {
    <#
      PURE. Does a role held at -Held cover the listed scope (-Path, -Prefix)? Held AT the scope, or ABOVE it (a parent:
      the group, the subscription) = covered. A family (-Prefix): held on one of its members, or above the family's folder.
      Case-insensitive, trailing '/' ignored.
    #>
    param([AllowEmptyString()][string]$Held, [AllowEmptyString()][string]$Path, [bool]$Prefix = $false)
    $h = "$Held".Trim().TrimEnd('/').ToLowerInvariant(); $e = "$Path".Trim().TrimEnd('/').ToLowerInvariant()
    if (-not $h -or -not $e) { return $false }
    if ($Prefix) { return [bool]($e.StartsWith("$h/") -or (Test-EpsRightFamilyMember -Held $h -Prefix $e)) }
    [bool]($h -eq $e -or $e.StartsWith("$h/"))
}

function Test-EpsRightFamilyMember {
    # PURE. Is -Held one member of the family -Prefix (a job queue 'eps-<job>')? A non-job queue (eps-wake, eps-supportread)
    # and anything below a member are not (review Z L3)
    param([AllowEmptyString()][string]$Held, [AllowEmptyString()][string]$Prefix)
    $h = "$Held".Trim().TrimEnd('/').ToLowerInvariant(); $e = "$Prefix".Trim().ToLowerInvariant()
    if (-not $e -or -not $h.StartsWith($e)) { return $false }
    $name = $h.Substring($h.LastIndexOf('/') + 1)
    [bool]($h.LastIndexOf('/') -lt $e.Length -and $script:EpsRightsNonJobQueues -notcontains $name)
}

function Get-EpsRightsLiveExpected {
    <#
      PURE. The judged rows of ONE identity (-Identity = its entry in eps-rights.json): @{ Kind (azure | graph); Right; Scope
      (the listed text); Path; Prefix; Readable; Judged = yes | no | unknown } - Judged: 'always' = yes; 'feature' = yes when
      -Features[featureKey] is 'on', no when 'off', unknown otherwise (the feature's state not read).
    #>
    param([Parameter(Mandatory)]$Identity, [Parameter(Mandatory)][string]$ResourceGroupPath, [Parameter(Mandatory)]$Names, [hashtable]$Features = @{},
          # 2.1.78 (2.1.76 two-agent check R1, Invardia 2026-11-27 "yes, report per queue"): the install's job queues
          # (Get-EpsRightsJobQueues). Given, a family row ('eps-<job>') becomes ONE ROW PER QUEUE, each judged on its own -
          # a role lost on one queue is MISSING on that queue. Not given: the family row as before (held on any member)
          [string[]]$JobQueues = @())
    foreach ($r in @($Identity.rights)) {
        $k = "$($r.kind)"
        if ($k -notin 'azure', 'keyVault', 'graph') { continue }
        $judged = if ("$($r.when)" -ne 'feature') { 'yes' } else { $st = "$($Features["$($r.featureKey)"])"; if ($st -eq 'on') { 'yes' } elseif ($st -eq 'off') { 'no' } else { 'unknown' } }
        $sc = if ($k -eq 'graph') { @{ Readable = $true; Path = ''; Prefix = $false } } else { Resolve-EpsRightScope -Scope "$($r.scope)" -ResourceGroupPath $ResourceGroupPath -Names $Names }
        $kind = $(if ($k -eq 'graph') { 'graph' } else { 'azure' })
        $qs = @($JobQueues | Where-Object { "$_" -match '^eps-[a-z0-9-]+$' -and $script:EpsRightsNonJobQueues -notcontains "$_" })
        if ($sc.Prefix -and $qs.Count -and "$($sc.Path)" -match '/queues/eps-$') {
            $folder = "$($sc.Path)".Substring(0, "$($sc.Path)".LastIndexOf('/') + 1)
            foreach ($q in $qs) { [pscustomobject]@{ Kind = $kind; Right = "$($r.right)"; Scope = "<st>/queues/$q"; Path = "$folder$q"; Prefix = $false; Readable = [bool]$sc.Readable; Judged = $judged } }
            continue
        }
        [pscustomobject]@{ Kind = $kind; Right = "$($r.right)"; Scope = "$($r.scope)"; Path = $sc.Path; Prefix = [bool]$sc.Prefix; Readable = [bool]$sc.Readable; Judged = $judged }
    }
}

function Get-EpsRightsJobQueues {
    # The install's job queues: one per IMPLEMENTED job of the schedule (as the install creates and grants them -
    # EPS-Install.ps1, the queues step). Empty when the schedule is not loaded (the family row is then judged as before)
    if (-not (Get-Command Get-EpsDefaultJobSchedule -ErrorAction SilentlyContinue) -or -not (Get-Command Get-EpsJobQueueName -ErrorAction SilentlyContinue)) { return @() }
    @(Get-EpsDefaultJobSchedule | Where-Object Implemented | ForEach-Object { Get-EpsJobQueueName -AcaJobName $_.AcaJobName })
}

function Get-EpsRightShortScope {
    <# PURE. A held / listed ARM scope in a few words for a step's detail - review Z L2: no name the customer chose or the
       install generated leaves the install (no management group, subscription, group, registry, account or vault name);
       only the product's own fixed names (queues eps-*, the container, the secret, the web app) are named. #>
    param([AllowEmptyString()][string]$Path)
    $p = @("$Path".Trim('/') -split '/' | Where-Object { $_ })
    if ("$Path" -match '(?i)/providers/Microsoft\.Management/managementGroups/') { return 'a management group' }
    if ($p.Count -lt 2) { return 'the tenant root' }
    if ($p.Count -eq 2 -and $p[0] -eq 'subscriptions') { return 'the subscription' }
    if ($p.Count -eq 4 -and $p[2] -eq 'resourceGroups') { return 'the group' }
    switch ("$($p[-2])".ToLowerInvariant()) {
        'registries'      { return 'the registry' }
        'storageaccounts' { return 'the storage account' }
        'vaults'          { return 'the Key Vault' }
        'workspaces'      { return 'a Log Analytics workspace' }
        'datacollectionrules' { return 'a data collection rule' }
    }
    # review Z L-b: only the product's own fixed names are printed (eps-* queues / containers, ca-eps-web, uplink-key);
    # any other resource is named by its kind (a SQL server's name carries the install's token)
    # review Y (round 2): the job-queue family ('.../queues/eps-') reads "each job queue (eps-*)"; a resource of another
    # kind is named by its type only - no "in the group" (it may sit elsewhere)
    if ("$($p[-2])" -eq 'queues' -and "$($p[-1])" -eq 'eps-') { return 'each job queue (eps-*)' }
    if ("$($p[-1])" -match '^(eps-[a-z0-9-]+|ca-eps-[a-z0-9-]+|caj-eps-[a-z0-9-]+|uplink-key)$') { return "$($p[-2])/$($p[-1])" }
    "a resource of type $($p[-2])"
}

# review Z L3: the queues of the install that are NOT job queues - never part of the family 'eps-<job>'. Review Z N1: NOT
# eps-wake - Wake is a job (caj-eps-wake, EPS-Scheduler); the engine holds its three queue roles on it like on every job queue
$script:EpsRightsNonJobQueues = @('eps-supportread')

function Compare-EpsLiveRights {
    <#
      PURE. One identity: the judged rows (Get-EpsRightsLiveExpected) against what it HOLDS -> @{ Missing; Extra; Unread }
      (lists of short texts). -HeldAzure = @(@{ RoleName; Scope }), -HeldGraph = Graph app role values; -AzureRead /
      -GraphRead $false = that half could not be read (its rows are Unread, never Missing). MISSING = a judged row nothing
      held covers. EXTRA = a held role no listed row of the same right matches (at its scope or a member of its family) -
      also a broader grant than listed; reported only. A row whose feature is off is not judged (nor is it extra); a row
      whose feature state is unknown, or whose scope is outside the group, is Unread.
    #>
    param([object[]]$Expected = @(), [object[]]$HeldAzure = @(), [string[]]$HeldGraph = @(), [bool]$AzureRead = $true, [bool]$GraphRead = $true)
    $missing = [System.Collections.Generic.List[string]]::new(); $extra = [System.Collections.Generic.List[string]]::new(); $unread = [System.Collections.Generic.List[string]]::new()
    foreach ($x in @($Expected | Where-Object { $_ })) {
        $where = if ($x.Readable) { Get-EpsRightShortScope $x.Path } else { [regex]::Replace("$($x.Scope)", '\s*\(.*$', '') }
        $label = if ($x.Kind -eq 'graph') { "Graph $($x.Right)" } else { "$($x.Right) on $where" }
        if ($x.Judged -eq 'no') { continue }
        if ($x.Judged -eq 'unknown') { $unread.Add("$label (its feature's state not read)"); continue }
        if ($x.Kind -eq 'graph') {
            if (-not $GraphRead) { $unread.Add($label); continue }
            if (@($HeldGraph) -notcontains $x.Right) { $missing.Add($label) }
            continue
        }
        if (-not $x.Readable) { $unread.Add("$label (outside the install's group)"); continue }
        if (-not $AzureRead) { $unread.Add($label); continue }
        $cov = @(@($HeldAzure) | Where-Object { $_ -and "$($_.RoleName)" -eq $x.Right -and (Test-EpsRightScopeCovers -Held "$($_.Scope)" -Path $x.Path -Prefix $x.Prefix) })
        if (-not $cov.Count) { $missing.Add($label) }
    }
    if ($AzureRead) {
        $az = @($Expected | Where-Object { $_ -and $_.Kind -eq 'azure' -and $_.Readable })
        # review Z L4: a role listed on a scope this read cannot place (the customer's own workspace / rule) is never extra
        $outside = @($Expected | Where-Object { $_ -and $_.Kind -eq 'azure' -and -not $_.Readable } | ForEach-Object { $_.Right })
        foreach ($h in @(@($HeldAzure) | Where-Object { $_ })) {
            $hs = "$($h.Scope)".Trim().TrimEnd('/').ToLowerInvariant()
            # review Z L-a: only when the held scope IS such a resource (a workspace / a data collection rule) - a broader
            # grant of the same role (the group, the subscription) is still extra
            if ($outside -contains "$($h.RoleName)" -and $hs -match '/providers/microsoft\.(operationalinsights/workspaces|insights/datacollectionrules)/[^/]+$') { continue }
            $match = @($az | Where-Object { $_.Right -eq "$($h.RoleName)" -and $(if ($_.Prefix) { Test-EpsRightFamilyMember -Held $hs -Prefix $_.Path } else { $hs -eq "$($_.Path)".TrimEnd('/').ToLowerInvariant() }) })
            if (-not $match.Count) { $extra.Add("$($h.RoleName) on $(Get-EpsRightShortScope "$($h.Scope)")") }
        }
    }
    if ($GraphRead) {
        $listed = @($Expected | Where-Object { $_ -and $_.Kind -eq 'graph' } | ForEach-Object { $_.Right })
        foreach ($g in @(@($HeldGraph) | Where-Object { $_ } | Sort-Object -Unique)) { if ($listed -notcontains $g) { $extra.Add("Graph $g") } }
    }
    @{ Missing = @($missing | Sort-Object -Unique); Extra = @($extra | Sort-Object -Unique); Unread = @($unread | Sort-Object -Unique) }
}

function Get-EpsRightsLiveState {
    <#
      PURE. One identity's state (review Y M2): missing = something missing; unknown = a half that HAS judged rows (an Azure
      row in the group, or a Graph row) was not read - nothing is known about those rights, so never 'ok'; ok = everything judged
      was read and found. Rows not read only because their feature state is unknown or their scope is outside the group do
      not make it unknown (they are named in the detail).
    #>
    param([object[]]$Expected = @(), $Compared, [bool]$AzureRead = $true, [bool]$GraphRead = $true)
    if (@($Compared.Missing).Count) { return 'missing' }
    $judgedAz = @($Expected | Where-Object { $_ -and $_.Kind -eq 'azure' -and $_.Readable -and $_.Judged -eq 'yes' }).Count
    $judgedG = @($Expected | Where-Object { $_ -and $_.Kind -eq 'graph' -and $_.Judged -eq 'yes' }).Count
    if (($judgedAz -and -not $AzureRead) -or ($judgedG -and -not $GraphRead)) { return 'unknown' }
    'ok'
}

function ConvertTo-EpsRightsLiveFact {
    <#
      PURE. The per-identity results -> the stored fact { checkedUtc; identities: [{ role; state; missing; extra; unread }] }
      that fits eps.UplinkState.Value (4000 characters): each list is cut to its first items (with '+ N more') until it fits.
      state = missing (something missing) | unknown (the identity itself not read) | ok.
    #>
    param([object[]]$Results = @(), [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxChars = 3900)
    $cut = { param($list, $n) $l = @($list); if ($l.Count -le $n) { $l } else { @($l[0..($n - 1)]) + @("+ $($l.Count - $n) more") } }
    foreach ($n in 8, 5, 3, 1) {
        $ids = @(foreach ($r in @($Results | Where-Object { $_ })) {
            [ordered]@{ role = "$($r.Role)"; state = "$($r.State)"; missing = @(& $cut $r.Missing $n); extra = @(& $cut $r.Extra $n); unread = @(& $cut $r.Unread $n) }
        })
        $fact = [ordered]@{ checkedUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); identities = $ids }
        if ((ConvertTo-Json -InputObject $fact -Depth 6 -Compress).Length -le $MaxChars) { return $fact }
    }
    [ordered]@{ checkedUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); identities = @(foreach ($r in @($Results | Where-Object { $_ })) { [ordered]@{ role = "$($r.Role)"; state = "$($r.State)"; missing = @("$(@($r.Missing).Count) missing"); extra = @("$(@($r.Extra).Count) extra"); unread = @("$(@($r.Unread).Count) not read") } }) }
}

function Get-EpsRightsLiveFact {
    <#
      RIGHTS-1.8 point 1: as the update job (id-eps-updater, the caller's token provider), READ ONLY: for every identity of
      eps-rights.json with Azure or Graph rows - its managed identity, its role assignments (ARM, filtered by its principal:
      at, above and below the group), its Microsoft Graph app role assignments - compared with its list. -Features =
      featureKey -> on | off | <other> (Get-EpsOptionalComponents; $null = every feature row Unread). Never throws:
      @{ Fact; Reason } (Fact $null = nothing could be read at all).
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [hashtable]$Features = @{}, [string]$CatalogPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'rights\eps-rights.json'), [datetime]$NowUtc = [datetime]::UtcNow,
          # review Z L1: the engine's Graph roles are checked by the engine itself on every heartbeat (graph-<role>, how
          # customer: Grant-EpsEnginePermissions, which also honours -ExcludeGraphRole) - not judged twice here
          [string[]]$GraphCheckedElsewhere = @('engine'),
          # review Z L6: the whole read has a budget; past it the identities left are NOT READ (the update goes on)
          [int]$BudgetSeconds = 300)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    try {
        $cat = Get-Content -LiteralPath $CatalogPath -Raw | ConvertFrom-Json -Depth 30
        $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        $graphSp = $null; $graphRoles = @{}
        try {
            $graphSp = @(Invoke-EpsGraph -Path "v1.0/servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'&`$select=id,appRoles" -All)[0]
            foreach ($a in @($graphSp.appRoles)) { $graphRoles["$($a.id)"] = "$($a.value)" }
        } catch { $graphSp = $null }
        $defs = @{}
        # review Y M3: a role definition is read by its GUID AT THE GROUP (Contributor there reads every built-in role and
        # every custom role assignable there) - never the subscription / management-group path the assignment names, which
        # the updater may not read; a name not read = that identity's Azure half NOT READ (never a guess)
        $roleName = { param($defId) $g = "$defId".Trim().TrimEnd('/').Split('/')[-1].ToLowerInvariant()
            if ($g -notmatch '^[0-9a-f-]{36}$') { return '' }
            if (-not $defs.ContainsKey($g)) { $defs[$g] = try { "$((Invoke-EpsArm -Path "$rg/providers/Microsoft.Authorization/roleDefinitions/$g" -ApiVersion $script:EpsApi.rbac).properties.roleName)" } catch { '' } }
            $defs[$g] }
        $jq = @(Get-EpsRightsJobQueues)
        # 2.1.79 (2.1.78 two-agent check B L1): judge only the job queues this install HAS - an install made before a job
        # existed and only updated since has no queue for it (an update never creates queues). A job queue that does not
        # exist is NOT READ with "re-run the install" (a Support-app grant cannot fix it), never MISSING. A list that cannot
        # be read (or reads empty) changes nothing: every schedule queue is judged, as in 2.1.78
        $absentQ = @(); $haveQ = @()
        if ($jq.Count -and $n.Storage) {
            $haveQ = @(try { @(Get-EpsArmAll -Path "$rg/providers/Microsoft.Storage/storageAccounts/$($n.Storage)/queueServices/default/queues" -ApiVersion "$($script:EpsApi.st)") | ForEach-Object { "$($_.name)".ToLowerInvariant() } | Where-Object { $_ } } catch { })
            if ($haveQ.Count) { $absentQ = @($jq | Where-Object { $haveQ -notcontains $_ }); $jq = @($jq | Where-Object { $haveQ -contains $_ }) }
        }
        $results = foreach ($idn in @($cat.identities)) {
            $exp = @(Get-EpsRightsLiveExpected -Identity $idn -ResourceGroupPath $rg -Names $n -Features $Features -JobQueues $jq)
            $famRow = [bool]@(@($idn.rights) | Where-Object { "$($_.scope)" -match '<st>/queues/eps-<job>' }).Count
            # 2.1.79 review A L1: the list was read and NO job queue of the schedule exists - no family row is judged (it would
            # read as MISSING next to the "re-run the install" lines); the absent queues are named below
            if ($haveQ.Count -and -not $jq.Count) { $exp = @($exp | Where-Object { -not $_.Prefix }) }
            # 2.1.79 review B M: ANY row on a job queue the install does not have - not only the family rows (e.g. the web
            # identity's Sender on eps-wake) - is NOT READ with "re-run the install", never MISSING (a grant cannot fix it)
            $absNames = @(if ($famRow) { $absentQ }) + @(foreach ($x in $exp) { if (-not $x.Prefix -and $absentQ.Count -and "$($x.Path)" -match '/queueServices/default/queues/([^/]+)$' -and $absentQ -contains $Matches[1].ToLowerInvariant()) { $Matches[1].ToLowerInvariant() } })
            $absNames = @($absNames | Where-Object { $_ } | Sort-Object -Unique)
            if ($absNames.Count) { $exp = @($exp | Where-Object { -not ("$($_.Path)" -match '/queueServices/default/queues/([^/]+)$' -and $absNames -contains $Matches[1].ToLowerInvariant()) }) }
            if ($GraphCheckedElsewhere -contains "$($idn.role)") { $exp = @($exp | Where-Object { $_.Kind -ne 'graph' }) }
            if (-not "$($idn.identity)".Trim()) { continue }
            # 2.1.79 re-review B M: an identity whose ONLY rows are on job queues the install lacks still reports (unknown,
            # the remedy) - never dropped from the result because the absent-queue filter emptied its rows
            if (-not $exp.Count) {
                if ($absNames.Count) { [pscustomobject]@{ Role = "$($idn.role)"; State = 'unknown'; Missing = @(); Extra = @(); Unread = @($absNames | ForEach-Object { "the job queue $_ does not exist in this install - re-run the install to create it" }) } }
                continue
            }
            if ($clock.Elapsed.TotalSeconds -ge $BudgetSeconds) { [pscustomobject]@{ Role = "$($idn.role)"; State = 'unknown'; Missing = @(); Extra = @(); Unread = @("not read this run (the read's $BudgetSeconds s budget ran out)") }; continue }
            # review Y LOW: "not found" (no such identity in the group) is said apart from "could not be read" (a refusal)
            $miErr = ''
            $mi = try { Invoke-EpsArm -Path "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($idn.identity)" -ApiVersion $script:EpsApi.mi -AllowNotFound } catch { $miErr = (("$($_.Exception.Message)") -split "`n")[0]; $null }
            $pid0 = "$($mi.properties.principalId)".Trim()
            if (-not $pid0) { [pscustomobject]@{ Role = "$($idn.role)"; State = 'unknown'; Missing = @(); Extra = @(); Unread = @($(if ($miErr) { "the identity $($idn.identity) could not be read" } else { "the identity $($idn.identity) was not found in the group" })) }; continue }
            $azRead = $true; $held = @()
            try {
                $ra = @(Get-EpsArmAll -Path "$rg/providers/Microsoft.Authorization/roleAssignments?`$filter=principalId eq '$pid0'" -ApiVersion $script:EpsApi.rbac)
                $held = @(foreach ($a in $ra) { if ("$($a.properties.principalId)" -eq $pid0) { @{ RoleName = (& $roleName "$($a.properties.roleDefinitionId)"); Scope = "$($a.properties.scope)" } } })
                if (@($held | Where-Object { -not "$($_.RoleName)" }).Count) { $azRead = $false }
            } catch { $azRead = $false }
            # an identity whose Graph roles are checked elsewhere: its Graph half is not read at all (no row, so no extra either)
            $gSkip = $GraphCheckedElsewhere -contains "$($idn.role)"
            $gRead = [bool]$graphSp -and -not $gSkip; $hg = @()
            if ($gRead) {
                try { $hg = @(@(Invoke-EpsGraph -Path "v1.0/servicePrincipals/$pid0/appRoleAssignments" -All) | Where-Object { "$($_.resourceId)" -eq "$($graphSp.id)" } | ForEach-Object { $graphRoles["$($_.appRoleId)"] } | Where-Object { $_ }) }
                catch { $gRead = $false }
            }
            $c = Compare-EpsLiveRights -Expected $exp -HeldAzure $held -HeldGraph $hg -AzureRead $azRead -GraphRead $gRead
            $absentHere = [bool]$absNames.Count
            # first in the detail (review B L4: the step text is cut at 200 characters - the remedy must survive the cut)
            if ($absentHere) { $c.Unread = @(@($absNames | ForEach-Object { "the job queue $_ does not exist in this install - re-run the install to create it" }) + @($c.Unread)) }
            $st = Get-EpsRightsLiveState -Expected $exp -Compared $c -AzureRead $azRead -GraphRead $gRead
            # a job queue that does not exist is never 'ok' (its job cannot start) - unknown, with the reason in the detail
            if ($absentHere -and $st -eq 'ok') { $st = 'unknown' }
            [pscustomobject]@{ Role = "$($idn.role)"; State = $st; Missing = $c.Missing; Extra = $c.Extra; Unread = $c.Unread }
        }
        $fact = ConvertTo-EpsRightsLiveFact -Results @($results) -NowUtc $NowUtc
        $sum = @($fact.identities | ForEach-Object { "$($_.role) $($_.state)" }) -join ', '
        @{ Fact = $fact; Reason = "the identities' live rights against eps-rights.json: $sum" }
    } catch { @{ Fact = $null; Reason = "not read: $((("$($_.Exception.Message)") -split "`n")[0])" } }
}
