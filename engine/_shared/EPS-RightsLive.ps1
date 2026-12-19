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
      -Features[featureKey] is 'on', no when 'off' (2.1.106: or 'not needed ...' - the feature is on but writes nothing), unknown
      otherwise (the feature's state not read).
    #>
    param([Parameter(Mandatory)]$Identity, [Parameter(Mandatory)][string]$ResourceGroupPath, [Parameter(Mandatory)]$Names, [hashtable]$Features = @{},
          # 2.1.78 (2.1.76 two-agent check R1, Invardia 2026-11-27 "yes, report per queue"): the install's job queues
          # (Get-EpsRightsJobQueues). Given, a family row ('eps-<job>') becomes ONE ROW PER QUEUE, each judged on its own -
          # a role lost on one queue is MISSING on that queue. Not given: the family row as before (held on any member)
          [string[]]$JobQueues = @())
    foreach ($r in @($Identity.rights)) {
        $k = "$($r.kind)"
        if ($k -notin 'azure', 'keyVault', 'graph') { continue }
        $judged = if ("$($r.when)" -ne 'feature') { 'yes' } else { $st = "$($Features["$($r.featureKey)"])"; if ($st -eq 'on') { 'yes' } elseif ($st -eq 'off' -or $st -like 'not needed*') { 'no' } else { 'unknown' } }
        $sc = if ($k -eq 'graph') { @{ Readable = $true; Path = ''; Prefix = $false } } else { Resolve-EpsRightScope -Scope "$($r.scope)" -ResourceGroupPath $ResourceGroupPath -Names $Names }
        $kind = $(if ($k -eq 'graph') { 'graph' } else { 'azure' })
        # 2.1.120 (owner decision d9d532f5, RIGHTS-1 point 7b): a family row may name job queues it does NOT cover
        # ('exceptQueues': the engine's Processor + Reader never on eps-update, the update job's own queue) - those queues are
        # not judged for it, and the role held there is not on its list (EXTRA, reported only)
        $except = @(@($r.exceptQueues) | Where-Object { "$_" -match '^eps-[a-z0-9-]+$' } | ForEach-Object { "$_".ToLowerInvariant() })
        $qs = @($JobQueues | Where-Object { "$_" -match '^eps-[a-z0-9-]+$' -and $script:EpsRightsNonJobQueues -notcontains "$_" -and $except -notcontains "$_".ToLowerInvariant() })
        if ($sc.Prefix -and $qs.Count -and "$($sc.Path)" -match '/queues/eps-$') {
            $folder = "$($sc.Path)".Substring(0, "$($sc.Path)".LastIndexOf('/') + 1)
            foreach ($q in $qs) { [pscustomobject]@{ Kind = $kind; Right = "$($r.right)"; Scope = "<st>/queues/$q"; Path = "$folder$q"; Prefix = $false; Readable = [bool]$sc.Readable; Judged = $judged; Except = @() } }
            continue
        }
        [pscustomobject]@{ Kind = $kind; Right = "$($r.right)"; Scope = "$($r.scope)"; Path = $sc.Path; Prefix = [bool]$sc.Prefix; Readable = [bool]$sc.Readable; Judged = $judged; Except = $except }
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
$script:EpsRightsNonJobQueues = @('eps-supportread', 'eps-support-query')   # 2.1.118: + the support query job's own queue (PRIVATE-SUPPORT-READ-1 v2; SUP-02's old one may still be there)

# 2.1.120 (Invardia task af12e3e3, decided by Invardia 2026-12-11): the detail of a dormant identity's step - the shared state
# list has no 'waiting', so the state is n/a with these words
$script:EpsDormantGrantText = "approved, waiting for Invardia's grant step"

function Test-EpsRightsDormantNone {
    <# PURE (2.1.120, af12e3e3). Does an identity hold NONE of its approved rights? True only when its judged rows were all
       READ (its Azure half, and its Graph half where it has Graph rows) and EVERY judged row is missing - then a dormant
       identity reads n/a. Any approved right held (or a half not read, or nothing to judge) = $false: judged normally. #>
    param([object[]]$Expected = @(), $Compared, [bool]$AzureRead = $true, [bool]$GraphRead = $true)
    $az = @($Expected | Where-Object { $_ -and $_.Kind -eq 'azure' -and $_.Readable -and $_.Judged -eq 'yes' })
    $gr = @($Expected | Where-Object { $_ -and $_.Kind -eq 'graph' -and $_.Judged -eq 'yes' })
    if (-not ($az.Count + $gr.Count)) { return $false }
    if (($az.Count -and -not $AzureRead) -or ($gr.Count -and -not $GraphRead)) { return $false }
    @($Compared.Missing).Count -ge ($az.Count + $gr.Count)
}

# ---- RIGHTS-1 v2 point 9 (2.1.120): every row of eps-rights.json carries a STABLE id - never its position -----------------
# '<role>.<first 10 hex of SHA-256 over the UTF-8 bytes of identity|kind|resourceApi|right|scope>', lower case. identity = the
# identity's standard name (id-eps-<role>); kind = the contract's kind name: azure / keyVault -> azure-rbac, graph ->
# graph-app-role, defender -> defender-app-role, directoryRole -> entra-directory-role; the Exchange app role
# Exchange.ManageAsApp is read live as an app role -> graph-app-role on 'Office 365 Exchange Online'; any other kind (Exchange
# RBAC, sql, group, owner, federatedCredential) hashes its own kind word. resourceApi = the app role's API (Microsoft Graph,
# WindowsDefenderATP, Office 365 Exchange Online), empty for every other kind. scope = an Azure row's scope words as written
# (its note included), 'tenant' for an app role and a directory role, EMPTY for an Exchange RBAC / SQL row (its row text is
# the right), else the row's scope as written. Invardia matches rows by content; the id is only a label.
function Get-EpsRightsRowKey {
    <# PURE. One row of an identity (-Row as eps-rights.json writes it) + the identity's standard name -> the five-field text. #>
    param([Parameter(Mandatory)][string]$Identity, [Parameter(Mandatory)]$Row)
    $k = "$($Row.kind)"; $right = "$($Row.right)"; $scope = if ($Row.PSObject.Properties['scope']) { "$($Row.scope)" } else { '' }
    switch -CaseSensitive ($k) {
        { $_ -in 'azure', 'keyVault' } { if (-not $scope) { throw "rights row '$right' of $Identity`: an Azure row needs its scope" }; return "$Identity|azure-rbac||$right|$scope" }
        'graph'         { return "$Identity|graph-app-role|Microsoft Graph|$right|tenant" }
        'defender'      { return "$Identity|defender-app-role|WindowsDefenderATP|$right|tenant" }
        'directoryRole' { return "$Identity|entra-directory-role||$right|tenant" }
        'exchange'      { if ($right -match '^Exchange\.ManageAsApp\b') { return "$Identity|graph-app-role|Office 365 Exchange Online|Exchange.ManageAsApp|tenant" }; return "$Identity|exchange||$right|" }
        'sql'           { return "$Identity|sql||$right|" }
        default         { return "$Identity|$k||$right|$scope" }
    }
}

function Get-EpsRightsRowId {
    <# PURE. '<role>.<first 10 hex of SHA-256 over the UTF-8 bytes of -Key>', lower case (the vector of the shared form:
       role updater, key 'id-sit-updater|azure-rbac||AcrPull|resource' -> updater.6571eb4cea). #>
    param([Parameter(Mandatory)][string]$Role, [Parameter(Mandatory)][string]$Key)
    $h = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Key))
    "$Role.$(([Convert]::ToHexString($h)).Substring(0, 10).ToLowerInvariant())"
}

function Get-EpsRightsRowIds {
    <# PURE. The rights list (parsed) -> @(@{ Path; Role; Key; Id; Has }) for every row that carries an id: each identity's
       rights[] and proposedRights.rights[] (Path = where it is, for a message; Has = the id the row writes now). #>
    param([Parameter(Mandatory)]$List)
    foreach ($idn in @($List.identities)) {
        $i = 0
        foreach ($r in @($idn.rights)) { $key = Get-EpsRightsRowKey -Identity "$($idn.identity)" -Row $r; [pscustomobject]@{ Path = "$($idn.role).rights[$i] $($r.right)"; Role = "$($idn.role)"; Key = $key; Id = (Get-EpsRightsRowId -Role "$($idn.role)" -Key $key); Has = "$($r.id)" }; $i++ }
    }
    $i = 0
    foreach ($r in @($List.proposedRights.rights)) { $key = Get-EpsRightsRowKey -Identity "$($r.identity)" -Row $r; [pscustomobject]@{ Path = "proposedRights[$i] $($r.right)"; Role = "$($r.role)"; Key = $key; Id = (Get-EpsRightsRowId -Role "$($r.role)" -Key $key); Has = "$($r.id)" }; $i++ }
}

function Select-EpsRightsKeptUntilQueueRead {
    <# PURE (2.1.120, Invardia with owner decision d9d532f5). Which of an identity's EXTRA lines are a role it still holds on a
       queue its own row EXCEPTS ('exceptQueues' - the engine's Message Processor + Reader on eps-update) while the update job
       does not read that queue as the update identity yet (-UpdateQueueReader not 'updater'): those are KEPT until the
       update-queue-reader step is ok - info, never counted as an extra right. Once the updater reads, nothing is kept. #>
    param([Parameter(Mandatory)]$Identity, [string[]]$Extra = @(), [string]$UpdateQueueReader = '')
    if ("$UpdateQueueReader" -eq 'updater') { return @() }
    $want = @(foreach ($r in @($Identity.rights)) { foreach ($q in @(@($r.exceptQueues) | Where-Object { "$_" -match '^eps-[a-z0-9-]+$' })) { "$($r.right) on queues/$q" } })
    @($Extra | Where-Object { $want -contains "$_" })
}

function Select-EpsRightsKeptPerChange {
    <# PURE (2.1.158). Which of the ENGINE's EXTRA lines are a right of the per-change list that is held from before 2.1.156 or granted for a change
       that goes on (-Names, Get-EpsTgtPerChangeKept: the answer the pages show) - information, never counted as an extra right. A right left behind,
       and any other right, stays extra #>
    param([Parameter(Mandatory)]$Identity, [string[]]$Extra = @(), [string[]]$Names = @())
    if ("$($Identity.role)" -cne 'engine') { return @() }
    $want = @($Names | Where-Object { "$_" } | ForEach-Object { "Graph $_" })
    @($Extra | Where-Object { $want -ccontains "$_" })
}

function Compare-EpsLiveRights {    <#
      PURE. One identity: the judged rows (Get-EpsRightsLiveExpected) against what it HOLDS -> @{ Missing; Extra; Unread }
      (lists of short texts). -HeldAzure = @(@{ RoleName; Scope }), -HeldGraph = Graph app role values; -AzureRead /
      -GraphRead $false = that half could not be read (its rows are Unread, never Missing). MISSING = a judged row nothing
      held covers. EXTRA = a held role no listed row of the same right matches (at its scope or a member of its family) -
      also a broader grant than listed; reported only. A row whose feature is off is not judged (nor is it extra); a row
      whose feature state is unknown, or whose scope is outside the group, is Unread.
    #>
    param([object[]]$Expected = @(), [object[]]$HeldAzure = @(), [string[]]$HeldGraph = @(), [bool]$AzureRead = $true, [bool]$GraphRead = $true)
    $missing = [System.Collections.Generic.List[string]]::new(); $extra = [System.Collections.Generic.List[string]]::new(); $unread = [System.Collections.Generic.List[string]]::new()
    $notNeeded = [System.Collections.Generic.List[string]]::new()
    # 2.1.120: a family row's 'exceptQueues' - a role held on one of those queues neither covers it nor matches it
    $notExcept = { param($x, $heldScope) if (-not $x.Prefix -or -not @($x.Except).Count) { return $true }; $leaf = ("$heldScope".Trim().TrimEnd('/') -split '/')[-1].ToLowerInvariant(); @($x.Except) -notcontains $leaf }
    foreach ($x in @($Expected | Where-Object { $_ })) {
        $where = if ($x.Readable) { Get-EpsRightShortScope $x.Path } else { [regex]::Replace("$($x.Scope)", '\s*\(.*$', '') }
        $label = if ($x.Kind -eq 'graph') { "Graph $($x.Right)" } else { "$($x.Right) on $where" }
        # 2.1.106 (Invardia ruling 2026-12-08): a feature right whose feature is off (or writes nothing) is REPORTED "not needed
        # (feature off)" - never missing; one still held says so: kept, nothing is removed (RIGHTS-1.7 point 5)
        if ($x.Judged -eq 'no') {
            $isHeld = if ($x.Kind -eq 'graph') { $GraphRead -and @($HeldGraph) -contains $x.Right } else { $AzureRead -and $x.Readable -and @(@($HeldAzure) | Where-Object { $_ -and "$($_.RoleName)" -eq $x.Right -and (Test-EpsRightScopeCovers -Held "$($_.Scope)" -Path $x.Path -Prefix $x.Prefix) }).Count }
            $notNeeded.Add($(if ($isHeld) { "$label (held, kept - nothing is removed)" } else { $label }))
            continue
        }
        if ($x.Judged -eq 'unknown') { $unread.Add("$label (its feature's state not read)"); continue }
        if ($x.Kind -eq 'graph') {
            if (-not $GraphRead) { $unread.Add($label); continue }
            if (@($HeldGraph) -notcontains $x.Right) { $missing.Add($label) }
            continue
        }
        if (-not $x.Readable) { $unread.Add("$label (outside the install's group)"); continue }
        if (-not $AzureRead) { $unread.Add($label); continue }
        $cov = @(@($HeldAzure) | Where-Object { $_ -and "$($_.RoleName)" -eq $x.Right -and (Test-EpsRightScopeCovers -Held "$($_.Scope)" -Path $x.Path -Prefix $x.Prefix) -and (& $notExcept $x "$($_.Scope)") })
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
            $match = @($az | Where-Object { $_.Right -eq "$($h.RoleName)" -and $(if ($_.Prefix) { (Test-EpsRightFamilyMember -Held $hs -Prefix $_.Path) -and (& $notExcept $_ $hs) } else { $hs -eq "$($_.Path)".TrimEnd('/').ToLowerInvariant() }) })
            if (-not $match.Count) { $extra.Add("$($h.RoleName) on $(Get-EpsRightShortScope "$($h.Scope)")") }
        }
    }
    if ($GraphRead) {
        $listed = @($Expected | Where-Object { $_ -and $_.Kind -eq 'graph' } | ForEach-Object { $_.Right })
        foreach ($g in @(@($HeldGraph) | Where-Object { $_ } | Sort-Object -Unique)) { if ($listed -notcontains $g) { $extra.Add("Graph $g") } }
    }
    @{ Missing = @($missing | Sort-Object -Unique); Extra = @($extra | Sort-Object -Unique); Unread = @($unread | Sort-Object -Unique); NotNeeded = @($notNeeded | Sort-Object -Unique) }
}

# 2.1.103 SECURITY-BASELINE-1 point 4 (framework §12.11f): an internet-facing identity ("internetFacing": true in
# eps-rights.json) that HOLDS a Never right - a role that lets it become another identity or reach the vault's secrets, or any
# Graph write permission - is a SECURITY finding, reported (setup step + heartbeat); the updater never removes or grants it
# (it holds no role-assignment write): Invardia support removes it through the Support app and reads it back.
$script:EpsNeverRoles = @('Owner', 'Contributor', 'User Access Administrator', 'Role Based Access Control Administrator',
    'Container Apps Jobs Contributor', 'Container Apps Jobs Operator', 'Container Apps Contributor', 'Container Apps ManagedEnvironments Contributor',
    'AcrPush', 'AcrDelete', 'Managed Identity Operator', 'Managed Identity Contributor', 'Key Vault Administrator', 'Key Vault Secrets Officer',
    'Key Vault Secrets User', 'Key Vault Data Access Administrator', 'Key Vault Contributor')
function Get-EpsNeverRightFindings {
    <# PURE. -InternetFacing identity + what it HOLDS (Azure: @{ RoleName; Scope }, Graph: app role values) -> the SECURITY
       findings (one line each); none for an identity that is not internet-facing. #>
    param([bool]$InternetFacing, [object[]]$HeldAzure = @(), [string[]]$HeldGraph = @())
    if (-not $InternetFacing) { return @() }
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($h in @($HeldAzure | Where-Object { $_ })) { if ($script:EpsNeverRoles -contains "$($h.RoleName)") { $out.Add("SECURITY: $($h.RoleName) on $(Get-EpsRightShortScope "$($h.Scope)") - never allowed on an internet-facing identity") } }
    foreach ($g in @($HeldGraph | Where-Object { $_ } | Sort-Object -Unique)) { if ("$g" -match '(?i)\.ReadWrite\b|ReadWrite\.|^Mail\.Send|\.Send$|ManageAsApp') { $out.Add("SECURITY: Graph $g - a Graph write permission is never allowed on an internet-facing identity") } }
    @($out)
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

function Test-EpsChangeRightsGate {
    <#
      PURE. CHANGE-PREREQ-1 point 6 (framework, owner 2026-11-09 "so dont do any chg where we have not controlled these
      delegations are in place"; EPS 2.1.121): may a CHANGE (the update job's install of a new version) run at this install?
      RIGHTS-WARN-1 (owner 2026-12-18, relayed by Invardia: "it is blocking rollouts more than it protects"; SUPERSEDES the
      "stops" / "holds" below): the answer is now a WARNING only - Ok = $false comes with Warn = $true and a text that says the
      update goes on; the update job logs it, names it in the update run and keeps the 24 h alert, and installs anyway.
      -Fact = this run's live rights read (Get-EpsRightsLiveFact .Fact, the same read the live-rights-<role> setup steps show).
      An identity whose state is 'missing' stops the change - the plain reason names each such identity and what it lacks, and
      that Invardia's Support-app step grants it; the change runs by itself once the rights read back complete. 'unknown' /
      'n/a' / 'ok' do not stop it (an unread identity is said by its own setup step; a read that failed as a whole = -Fact
      $null = not judged here). -Version = the version the change would install (named in the reason). -> @{ Ok; Reason; Missing }
      ~~SEC-LANE-1 v2: a four-part IMAGE-ONLY version with the package's image-only marker was not held (ImageOnlyExempt,
      -ImageOnlyMarker)~~ - DROPPED 2.1.141 (SHARED-METHOD-1 v2): EPS has no image-only update path any more; a security image
      is swapped by the shared image-update job, which this gate never judges. A security RELEASE stays exempt (below).
      NARROWED (Invardia rulings 2026-12-11; 2.1.121):
        (a) -TargetRights = the TARGET version's own rights list (ConvertTo-EpsRightsNeedMap of the eps-rights.json in its
            signed package): only a right that list needs for that identity counts; $null = not known = every right counts;
        (b) an identity that is not set up at the install (its unread line "the identity <name> was not found", or n/a) is
            n/a - never a hold; one that could not be read (or not in the read's budget) is UNKNOWN and counts under (c);
        (c) -Counts = Step-EpsRightsUnknownCount's per-right counter: the same right reading 'unknown' -RunsToHold (3) runs in a
            row holds - only for an identity that EXISTS; -ReadFails = runs in a row whose whole read failed (-Fact $null, or
            no identity could be read): -RunsToHold of them hold too (the read itself names no identity).
      -SecurityRelease (2.1.121 correctness review, BLOCKING; CHANGE-PREREQ-1 v2 point 6 "Never held: an image-only patch and a
      security release (SEC-LANE-1 v2, SECURITY-NO-ASK-1) - point 6 holds feature changes only"): $true = the TARGET's own
      signed package carries the security marker for THIS version (Test-EpsSecurityReleaseMarker on the package the signed
      manifest names - size + SHA-256 + VERSION checked); then a three-part version is NOT held either: Ok, SecurityExempt, the
      fixed line "security release: not held by CHANGE-PREREQ-1 (SEC-LANE-1, SECURITY-NO-ASK-1) (<version>)". The caller passes
      $true only on a marker read from that verified package; a package that could not be read is never a security release.
      RightsInPlace = $true ONLY on the pass because every right the new version needs is held - the one result that ends a
      hold (Step-EpsRightsHoldAlert -Judged); an exemption or a "not judged here" pass never ends it.
      -> @{ Ok; Reason; Missing (roles); Unknown (roles); SecurityExempt?; RightsInPlace? }
    #>
    # -StoreFailed (2.1.122): this run's hold counters could not be read or stored - -ReadFails then counts those runs too
    param($Fact, [string]$Version = '', [string]$InstalledVersion = '', $TargetRights = $null, $Counts = $null, [int]$ReadFails = 0, [int]$RunsToHold = 3, [bool]$SecurityRelease = $false, [switch]$StoreFailed)
    $what = [System.Collections.Generic.List[string]]::new(); $missR = [System.Collections.Generic.List[string]]::new(); $unkR = [System.Collections.Generic.List[string]]::new()
    $unkWhat = [System.Collections.Generic.List[string]]::new(); $readWhy = ''
    if (-not $Fact) {
        if ($ReadFails -lt $RunsToHold) { return @{ Ok = $true; Reason = "the live rights were not read this run - not judged here (the setup steps say it; $ReadFails of $RunsToHold runs in a row)"; Missing = @(); Unknown = @() } }
        $readWhy = if ($StoreFailed) { "the rights hold counters could not be read or stored $ReadFails runs in a row" } else { "the live rights read failed $ReadFails runs in a row" }
    } else {
        $cnt = ConvertTo-EpsRightsCountMap $Counts
        $judgedIds = 0
        foreach ($idn in @(@($Fact.identities) | Where-Object { $_ })) {
            $role = "$($idn.role)"
            if (-not (Test-EpsRightsIdentityExists -Identity $idn)) { continue }   # (b)
            $judgedIds++
            if ("$($idn.state)" -eq 'missing') {
                $need = @(@($idn.missing) | Where-Object { $_ -and (Test-EpsRightNeededByTarget -Role $role -Label "$_" -Need $TargetRights) })
                if ($need.Count) { $missR.Add($role); $what.Add("$($role): $((@($need) | Select-Object -First 3) -join '; ')") }
            }
            $long = @(foreach ($u in @($idn.unread)) { $k = Get-EpsRightsUnknownKey -Role $role -Line "$u"; if ($k -and [int]$cnt[$k] -ge $RunsToHold -and (Test-EpsRightNeededByTarget -Role $role -Label "$u" -Need $TargetRights)) { "$u" } })
            if ($long.Count) { $unkR.Add($role); $unkWhat.Add("$($role): $((@($long) | Select-Object -First 3) -join '; ')") }
        }
        # 2.1.121 review: a read in which NO identity could be read counts as a failed read (Step-EpsRightsUnknownCount) - the
        # same -RunsToHold runs in a row hold
        # 2.1.122: no identity judged at all = not judged here (never "the rights are in place"); counted as a failed read
        if (-not $judgedIds -and $ReadFails -lt $RunsToHold) { return @{ Ok = $true; Reason = "no identity of this install could be judged this run - not judged here ($ReadFails of $RunsToHold runs in a row)"; Missing = @(); Unknown = @() } }
        if (-not $judgedIds -and -not $StoreFailed) { $readWhy = "no identity of this install could be judged $ReadFails runs in a row" }
        elseif ($ReadFails -ge $RunsToHold) { $readWhy = if ($StoreFailed) { "the rights hold counters could not be read or stored $ReadFails runs in a row" } else { "the live rights could not be read for any identity $ReadFails runs in a row" } }
    }
    if (-not $missR.Count -and -not $unkR.Count -and -not $readWhy) { return @{ Ok = $true; RightsInPlace = $true; Reason = 'every right the new version needs is held (read live this run)'; Missing = @(); Unknown = @() } }
    if ($SecurityRelease) {
        return @{ Ok = $true; SecurityExempt = $true; Reason = "security release: not held by CHANGE-PREREQ-1 (SEC-LANE-1, SECURITY-NO-ASK-1) ($Version)"; Missing = @($missR); Unknown = @($unkR) }
    }
    $roles = @(@($missR) + @($unkR) | Sort-Object -Unique)
    $parts = @(
        if ($missR.Count) { "a right this install needs reads back MISSING ($($what -join ' | '))" }
        if ($unkR.Count) { "a right this install needs could not be read for $RunsToHold runs in a row ($($unkWhat -join ' | '))" }
        if ($readWhy) { $readWhy })
    # RIGHTS-WARN-1 (owner 2026-12-18, relayed by Invardia: "it is blocking rollouts more than it protects"): Ok = $false is now a
    # WARNING (Warn = $true) - the caller never holds the update on it; the text says the update goes on
    $head = if ($Version -and $Version -ne $InstalledVersion) { "update to $Version installs anyway" } elseif ($Version) { "version $Version runs on" } else { 'nothing is stopped' }
    $txt = "CHANGE-PREREQ-1 warning: $head - $($parts -join '; '). Invardia's Support-app step grants it$(if ($roles.Count) { " (setup step$(if ($roles.Count -gt 1) { 's' }) $(@($roles | ForEach-Object { "live-rights-$_" }) -join ', '))" }); a step that needs the missing right waits for the grant and says so, every other step goes on (a rights check warns, it never blocks)"
    if ($txt.Length -gt 900) { $txt = $txt.Substring(0, 897) + '...' }
    # 2.1.155 reviewer B: the Runs page shows Reason - plain words for an admin; the rule id and the setup step names stay in LogText
    # (the internal log line only)
    $plain = @(@($what) + @($unkWhat) + @(if ($readWhy) { $readWhy }) | Where-Object { $_ })
    $say = "A permission this version needs is missing or could not be read: $($plain -join '; '). The update installs anyway; a step that needs it waits for the grant. Invardia support grants it with the Support app."
    if ($say.Length -gt 900) { $say = $say.Substring(0, 897) + '...' }
    @{ Ok = $false; Warn = $true; Reason = $say; LogText = $txt; Missing = @($missR); Unknown = @($unkR) }
}

# ---- CHANGE-PREREQ-1 point 6, NARROWED (Invardia rulings 2026-12-11; 2.1.121): the helpers of Test-EpsChangeRightsGate ----------
$script:EpsRightsHoldStateName = 'update.rightsHold'   # eps.UplinkState: { counts; readFails; heldSince; alertSentUtc; targetVersion }

function ConvertTo-EpsRightsNeedMap {
    <# PURE. (a) A rights list (eps-rights.json, parsed) -> @{ <role> = @{ azure = @(<role names>); graph = @(<app role values>) } }
       - the rows the live read judges (azure / keyVault / graph), per identity. #>
    param($List)
    $m = @{}
    foreach ($idn in @($List.identities)) {
        if (-not $idn -or -not "$($idn.role)".Trim()) { continue }
        $m["$($idn.role)"] = @{
            azure = @(@($idn.rights) | Where-Object { $_ -and "$($_.kind)" -in 'azure', 'keyVault' } | ForEach-Object { "$($_.right)" })
            graph = @(@($idn.rights) | Where-Object { $_ -and "$($_.kind)" -eq 'graph' } | ForEach-Object { "$($_.right)" }) }
    }
    $m
}

function Read-EpsReleaseRightsNeed {
    <# (a) The TARGET version's own rights list from its unpacked, signature-checked package (-Root = Save-EpsReleaseArchive's
       Root): engine/rights/eps-rights.json -> @{ Map (ConvertTo-EpsRightsNeedMap; $null = not read); Reason }. Never throws. #>
    param([Parameter(Mandatory)][string]$Root)
    $p = Join-Path (Join-Path (Join-Path $Root 'engine') 'rights') 'eps-rights.json'
    if (-not (Test-Path -LiteralPath $p)) { return @{ Map = $null; Reason = 'the package carries no engine/rights/eps-rights.json' } }
    try {
        $l = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json -Depth 30
        if (-not @($l.identities).Count) { return @{ Map = $null; Reason = 'the package''s rights list names no identity' } }
        @{ Map = (ConvertTo-EpsRightsNeedMap -List $l); Reason = "the package's rights list: $(@($l.identities).Count) identities" }
    } catch { @{ Map = $null; Reason = "the package's rights list could not be read: $((("$($_.Exception.Message)") -split "`n")[0])" } }
}

# 2.1.121 review (LOW): the target's need map, cached per package (eps.UplinkState 'update.rightsNeed' = { sha256; map }) - a held
# install downloads the target's package once per target version, not every run
$script:EpsRightsNeedCacheName = 'update.rightsNeed'
function ConvertTo-EpsRightsNeedCacheText {
    <# PURE. -> the JSON to store ('' when it does not fit eps.UplinkState.Value, or there is nothing to store).
       2.1.121 correctness review (BLOCKING): -Security = the package's security marker as read from the SAME verified package
       (Test-EpsSecurityReleaseMarker) - stored with it as { sha256; map; security }. -Map $null (the package carries no rights
       list it could read) is stored as map null only together with -Security; it reads back as "every right counts". #>
    # 2.1.122 review Q3: -Part = the target's rights list cut down to the rights only it adds (Get-EpsRightsCatalogPartText),
    # -PartKey = which extra it was cut for (Get-EpsRightsExtraKey) - stored with it so a held update with added rights reads
    # them without downloading the package again; when the whole entry does not fit, the part is left out (never the rest)
    param([string]$Sha256, $Map, [int]$MaxChars = 3900, [Nullable[bool]]$Security = $null, [string]$Part = '', [string]$PartKey = '')
    if ($Sha256 -notmatch '^[0-9a-fA-F]{64}$') { return '' }
    if ($Map -isnot [System.Collections.IDictionary] -and -not ($null -eq $Map -and $null -ne $Security)) { return '' }
    $m = $null
    if ($Map -is [System.Collections.IDictionary]) {
        $m = [ordered]@{}
        foreach ($k in @($Map.Keys | Sort-Object)) { $m["$k"] = [ordered]@{ azure = @(@($Map[$k].azure) | Where-Object { $_ } | ForEach-Object { "$_" }); graph = @(@($Map[$k].graph) | Where-Object { $_ } | ForEach-Object { "$_" }) } }
    }
    $o = [ordered]@{ sha256 = $Sha256.ToLowerInvariant(); map = $m }
    if ($null -ne $Security) { $o.security = [bool]$Security }
    $t = ConvertTo-Json -Compress -Depth 5 -InputObject $o
    if ($Part -and $PartKey -match '^[0-9a-f]{64}$') {
        $o.partKey = $PartKey; $o.part = $Part
        $tp = ConvertTo-Json -Compress -Depth 5 -InputObject $o
        if ($tp.Length -le $MaxChars) { return $tp }
    }
    if ($t.Length -gt $MaxChars) { '' } else { $t }
}
function ConvertFrom-EpsRightsNeedCacheEntry {
    <# PURE. 2.1.121 correctness review: the stored text + the target package's SHA-256 -> @{ Map (ConvertTo-EpsRightsNeedMap's
       shape; $null = every right counts); Security ([bool], the package's own marker) } - or $null when it is not this
       package's entry (another sha256, nothing stored, unreadable, or written without the security marker: read the package). #>
    param([AllowEmptyString()][AllowNull()][string]$Text, [string]$Sha256)
    if (-not "$Text".Trim().StartsWith('{') -or $Sha256 -notmatch '^[0-9a-fA-F]{64}$') { return $null }
    $j = try { "$Text" | ConvertFrom-Json -AsHashtable } catch { $null }
    if ($j -isnot [System.Collections.IDictionary] -or "$($j['sha256'])" -cne $Sha256.ToLowerInvariant() -or -not $j.Contains('security') -or $j['security'] -isnot [bool]) { return $null }
    $m = $null
    if ($null -ne $j['map']) {
        if ($j['map'] -isnot [System.Collections.IDictionary]) { return $null }
        $m = @{}
        foreach ($k in @($j['map'].Keys)) { $v = $j['map'][$k]; if ($v -isnot [System.Collections.IDictionary]) { return $null }; $m["$k"] = @{ azure = @(@($v['azure']) | Where-Object { $_ } | ForEach-Object { "$_" }); graph = @(@($v['graph']) | Where-Object { $_ } | ForEach-Object { "$_" }) } }
    }
    # 2.1.122 review Q3: the cut-down rights list stored with it (Part; '' when none) and the extra it was cut for (PartKey)
    $pk = "$($j['partKey'])"; $pt = if ($pk -match '^[0-9a-f]{64}$' -and $j['part'] -is [string]) { "$($j['part'])" } else { '' }
    @{ Map = $m; Security = [bool]$j['security']; Part = $pt; PartKey = $(if ($pt) { $pk } else { '' }) }
}
function ConvertFrom-EpsRightsNeedCacheText {
    # PURE. The stored text + the target package's SHA-256 -> the need map (ConvertTo-EpsRightsNeedMap's shape), or $null when it
    # is not this package's (another sha256, nothing stored, unreadable)
    param([AllowEmptyString()][AllowNull()][string]$Text, [string]$Sha256)
    if (-not "$Text".Trim().StartsWith('{') -or $Sha256 -notmatch '^[0-9a-fA-F]{64}$') { return $null }
    $j = try { "$Text" | ConvertFrom-Json -AsHashtable } catch { $null }
    if ($j -isnot [System.Collections.IDictionary] -or "$($j['sha256'])" -cne $Sha256.ToLowerInvariant() -or $j['map'] -isnot [System.Collections.IDictionary]) { return $null }
    $m = @{}
    foreach ($k in @($j['map'].Keys)) { $v = $j['map'][$k]; if ($v -isnot [System.Collections.IDictionary]) { return $null }; $m["$k"] = @{ azure = @(@($v['azure']) | Where-Object { $_ } | ForEach-Object { "$_" }); graph = @(@($v['graph']) | Where-Object { $_ } | ForEach-Object { "$_" }) } }
    $m
}

function Test-EpsRightNeededByTarget {
    <# PURE. (a) Does the target's list (-Need, ConvertTo-EpsRightsNeedMap) need the right one live-read line names for -Role?
       A line is "Graph <value>" or "<role name> on <where>" (a trailing "(...)" note ignored); "+ N more" (a cut list) counts.
       -Need $null = the target's list is not known = every right counts. A role the target's list does not have = not needed.
       2.1.121 correctness + security reviews (MEDIUM): ANY label that is not a recognised right line ("Graph <value>" or
       "<role name> on <where>") counts as NEEDED - e.g. the stored read's last-resort summary "2 missing" / "3 not read"
       (ConvertTo-EpsRightsLiveFact) says only that rights are missing / unread, not which: every right counts (fail-safe). #>
    param([string]$Role, [AllowEmptyString()][string]$Label, $Need)
    if ($null -eq $Need) { return $true }
    $n = $Need["$Role"]
    if (-not $n) { return $false }
    # 2.1.121 review: the identity itself not read (could not be read / the read's budget) = each of its rights unknown - needed
    # when the target's list needs any right for that identity
    if ("$Label" -match '^the identity \S+ could not be read|^not read this run \(the read''s \d+ s budget ran out\)') { return [bool](@($n.azure).Count + @($n.graph).Count) }
    $l = ("$Label" -replace '\s*\(.*$', '').Trim()
    if ($l -match '^\+ \d+ more$') { return $true }
    if ($l -match '^Graph (\S.*)$') { return (@($n.graph) -contains $Matches[1].Trim()) }
    $i = $l.IndexOf(' on ')
    if ($i -le 0) { return $true }   # not a recognised right line (a cut summary "N missing" / "N not read", anything else) = needed
    @($n.azure) -contains $l.Substring(0, $i).Trim()
}

function Test-EpsRightsIdentityExists {
    <# PURE. (b) Is this identity of the stored fact SET UP at the install? Not when it is n/a (dormant / not judged), or when its
       read says it was not found (the identity is not set up) - then it never holds. 2.1.121 review (BLOCKING): an identity
       that could not be read, or was not read in the read's time budget, is UNKNOWN, never absent - it counts (its per-right
       counter steps; Test-EpsRightNeededByTarget counts its unread line as every right the target needs for it). #>
    param($Identity)
    if (-not $Identity -or "$($Identity.state)" -eq 'n/a') { return $false }
    -not @(@($Identity.unread) | Where-Object { "$_" -match '^the identity \S+ was not found' }).Count
}

function Test-EpsRightsIdentityUnread {
    # PURE. Was this identity as a whole NOT read this run (could not be read / not read in the read's budget)? Its rights are unknown.
    param($Identity)
    if (-not $Identity) { return $false }
    [bool]@(@($Identity.unread) | Where-Object { "$_" -match '^the identity \S+ could not be read|^not read this run \(the read''s \d+ s budget ran out\)' }).Count
}

function Get-EpsRightsUnknownKey {
    <# PURE. (c) The counter key of ONE unread line of an identity: '<role>|<line>' - '' for a line that is never a right reading
       'unknown': a scope outside the install's group (never read here, by design), a job queue the install lacks (re-run the
       install), a not-needed or dormant line. A cut list's "+ N more" is one key per role. #>
    param([string]$Role, [AllowEmptyString()][string]$Line)
    $l = "$Line".Trim()
    if (-not $l -or $l -match "\(outside the install's group\)$|^the job queue \S+ does not exist|^approved, waiting for Invardia's grant step") { return '' }
    if ($l -match '^\+ \d+ more$') { $l = '+ more' }
    $k = "$Role|$l"
    if ($k.Length -gt 160) { $k = $k.Substring(0, 160) }
    $k
}

function ConvertTo-EpsRightsCountMap {
    # PURE. A stored counter object (hashtable or the JSON's object) -> @{ key = [int] } (case-sensitive keys kept as written)
    param($Counts)
    $m = [ordered]@{}
    if ($Counts -is [System.Collections.IDictionary]) { foreach ($k in @($Counts.Keys)) { $m["$k"] = [int]$Counts[$k] } }
    elseif ($Counts) { foreach ($p in @($Counts.PSObject.Properties)) { $m["$($p.Name)"] = [int]$p.Value } }
    $m
}

function ConvertFrom-EpsRightsHoldState {
    # PURE. eps.UplinkState 'update.rightsHold' text -> [ordered]@{ counts; readFails; heldSince; alertSentUtc } (unreadable = empty)
    param([AllowEmptyString()][AllowNull()][string]$Text)
    $j = try { if ("$Text".Trim().StartsWith('{')) { "$Text" | ConvertFrom-Json } } catch { $null }
    # (ConvertFrom-Json turns an ISO time into a [datetime] - written back as the ISO UTC text)
    $iso = { param($v) if ($v -is [datetime]) { $v.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } elseif ("$v" -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { "$v" } else { $null } }
    # targetVersion (2.1.121 correctness review, LOW): the version the hold is for - another target version is a new hold
    [ordered]@{ counts = (ConvertTo-EpsRightsCountMap $(if ($j) { $j.counts })); readFails = $(if ($j -and "$($j.readFails)" -match '^\d{1,6}$') { [int]$j.readFails } else { 0 })
        heldSince = $(if ($j) { & $iso $j.heldSince } else { $null })
        alertSentUtc = $(if ($j) { & $iso $j.alertSentUtc } else { $null })
        # 2.1.122 review Q8: true while the alert is marked but its send is not confirmed (absent = confirmed, as before)
        alertPending = [bool]($j -and $j.alertPending -eq $true)
        targetVersion = $(if ($j -and "$($j.targetVersion)" -match '^\d{1,6}(\.\d{1,6}){2,3}$') { "$($j.targetVersion)" } else { $null }) }
}

function ConvertTo-EpsRightsHoldStateText {
    # PURE. The state -> its JSON for eps.UplinkState.Value (4000 characters): the counters cut (highest first) until it fits
    param($State, [int]$MaxChars = 3900)
    $c = ConvertTo-EpsRightsCountMap $State.counts
    $keys = @($c.Keys | Sort-Object @{ Expression = { [int]$c[$_] }; Descending = $true }, @{ Expression = { "$_" }; Descending = $false })
    for ($n = $keys.Count; $n -ge 0; $n--) {
        $cc = [ordered]@{}; foreach ($k in @($keys | Select-Object -First $n)) { $cc[$k] = [int]$c[$k] }
        $t = ConvertTo-Json -Compress -InputObject ([ordered]@{ counts = $cc; readFails = [int]$State.readFails; heldSince = $State.heldSince; alertSentUtc = $State.alertSentUtc; alertPending = [bool]$State.alertPending; targetVersion = $State.targetVersion })
        if ($t.Length -le $MaxChars) { return $t }
    }
    ConvertTo-Json -Compress -InputObject ([ordered]@{ counts = [ordered]@{}; readFails = [int]$State.readFails; heldSince = $State.heldSince; alertSentUtc = $State.alertSentUtc; alertPending = [bool]$State.alertPending; targetVersion = $State.targetVersion })
}

function Step-EpsRightsUnknownCount {
    <# PURE. (c) One run's live rights read (-Fact; $null = the whole read failed) + the stored state -> the new state: each
       '<role>|<unread line>' of an identity that EXISTS counts one more run in a row (a right no longer unread drops out = the
       row is broken); readFails +1 on a failed read, 0 on a read. A failed read leaves the per-right counters as they were
       (that run read nothing). heldSince / alertSentUtc are carried. At most -MaxKeys counters. #>
    param($Fact, $State, [int]$MaxKeys = 30)
    $s = if ($State) { $State } else { ConvertFrom-EpsRightsHoldState -Text '' }
    $prev = ConvertTo-EpsRightsCountMap $s.counts
    if (-not $Fact) { return [ordered]@{ counts = $prev; readFails = [int]$s.readFails + 1; heldSince = $s.heldSince; alertSentUtc = $s.alertSentUtc; alertPending = [bool]$s.alertPending; targetVersion = $s.targetVersion } }
    $all = [ordered]@{}
    $judged = 0; $unreadIds = 0
    foreach ($idn in @(@($Fact.identities) | Where-Object { $_ })) {
        if (-not (Test-EpsRightsIdentityExists -Identity $idn)) { continue }
        $judged++; if (Test-EpsRightsIdentityUnread -Identity $idn) { $unreadIds++ }
        foreach ($u in @($idn.unread)) {
            $k = Get-EpsRightsUnknownKey -Role "$($idn.role)" -Line "$u"
            if (-not $k -or $all.Contains($k)) { continue }
            $all[$k] = $(if ($prev.Contains($k)) { [int]$prev[$k] } else { 0 }) + 1
        }
    }
    # 2.1.121 review (LOW): more than -MaxKeys counters = the HIGHEST counts are kept first (ties by name), so a right near
    # -RunsToHold is never the one dropped
    $new = [ordered]@{}
    foreach ($k in @($all.Keys | Sort-Object @{ Expression = { [int]$all[$_] }; Descending = $true }, @{ Expression = { "$_" }; Descending = $false } | Select-Object -First $MaxKeys)) { $new[$k] = [int]$all[$k] }
    # 2.1.121 review (BLOCKING): a read in which EVERY identity there is could not be read counts as a failed read too
    # 2.1.122 (security review LOW): a read that judged NO identity at all (every one n/a or "was not found" - e.g. a wrong
    # resource group) is a failed read too, never "the rights are in place"
    $rf = if (-not $judged -or $unreadIds -eq $judged) { [int]$s.readFails + 1 } else { 0 }
    [ordered]@{ counts = $new; readFails = $rf; heldSince = $s.heldSince; alertSentUtc = $s.alertSentUtc; alertPending = [bool]$s.alertPending; targetVersion = $s.targetVersion }
}

# ---- CHANGE-PREREQ-1 v2 point 6 (c), 2.1.122: the hold counters' OWN store (eps.UplinkState 'update.rightsHold') -----------------
# A store that cannot be read or written is never a reset: that run counts as a FAILED READ (readFails + 1, in memory for the run),
# the stored counters are never overwritten from an unread state, and readFails is advanced IN PLACE on the server (JSON_MODIFY -
# no client read needed) so 3 runs in a row without a readable store hold the update.
function Read-EpsRightsHoldStore {
    <# The stored hold state. -> @{ Ok; State; Reason }: Ok with the parsed state (no row = a fresh, empty state); NOT Ok when the
       store cannot be read (an error) or its text is not a state object - never an empty state passed off as read.
       -Sql { param($q, $p) } = seam (returns the scalar). Never throws. (Self-contained: the update tests load it on its own.) #>
    param([string]$ConnectionString, [scriptblock]$Sql)
    $rhsName = 'update.rightsHold'
    $rhsRead = 'SELECT Value FROM eps.UplinkState WHERE Name = @n'
    if (-not $Sql) { $Sql = { param($q, $p) Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query $q } }
    $txt = $null
    try { $txt = & $Sql $rhsRead @{ n = $rhsName } }
    catch { return @{ Ok = $false; State = $null; Reason = "the store could not be read: $((("$($_.Exception.Message)") -split "`n")[0])" } }
    if ($null -eq $txt -or $txt -is [DBNull] -or -not "$txt".Trim()) { return @{ Ok = $true; State = (ConvertFrom-EpsRightsHoldState -Text ''); Reason = 'no stored state (fresh)' } }
    $j = try { "$txt" | ConvertFrom-Json -ErrorAction Stop } catch { $null }
    if ($null -eq $j -or $j -isnot [System.Management.Automation.PSCustomObject]) { return @{ Ok = $false; State = $null; Reason = 'the stored text is not a hold state' } }
    @{ Ok = $true; State = (ConvertFrom-EpsRightsHoldState -Text "$txt"); Reason = 'read' }
}

function Step-EpsRightsHoldStoreFail {
    <# PURE. A run whose store could not be read or written counts as a FAILED READ: readFails + 1 (or the server's in-place count,
       -StoredReadFails, when that is higher); the counters, heldSince and alertSentUtc are kept as they are (never reset). #>
    param($State, $StoredReadFails = $null)
    $s = if ($State) { $State } else { ConvertFrom-EpsRightsHoldState -Text '' }
    $rf = [int]$s.readFails + 1
    $srv = 0; if ($null -ne $StoredReadFails -and [int]::TryParse("$StoredReadFails", [ref]$srv) -and $srv -gt $rf) { $rf = $srv }
    [ordered]@{ counts = (ConvertTo-EpsRightsCountMap $s.counts); readFails = $rf; heldSince = $s.heldSince; alertSentUtc = $s.alertSentUtc; alertPending = [bool]$s.alertPending; targetVersion = $s.targetVersion }
}

function Write-EpsRightsHoldStore {
    <# The state written (MERGE). -> $true | $false (never throws). -Sql { param($q, $p) } = seam. #>
    param([string]$ConnectionString, [Parameter(Mandatory)]$State, [scriptblock]$Sql)
    $rhsName = 'update.rightsHold'
    $rhsWrite = 'MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);'
    if (-not $Sql) { $Sql = { param($q, $p) Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query $q } }
    try { [void](& $Sql $rhsWrite @{ n = $rhsName; v = (ConvertTo-EpsRightsHoldStateText -State $State) }); $true } catch { $false }
}

function Add-EpsRightsHoldStoreFail {
    <# The store could not be READ: readFails + 1 IN PLACE on the server (JSON_MODIFY - the stored counters untouched, no client
       read needed); a row whose text is not a state object (or no row) gets -State (this run's fail state: nothing readable was
       there to keep). -> the stored readFails after the step, or $null when that write failed too. -Sql { param($q, $p) } = seam
       (returns the scalar). Never throws. #>
    param([string]$ConnectionString, [Parameter(Mandatory)]$State, [scriptblock]$Sql)
    $rhsName = 'update.rightsHold'
    $rhsFail = @'
SET NOCOUNT ON;
UPDATE eps.UplinkState
   SET Value = JSON_MODIFY(Value, '$.readFails', ISNULL(TRY_CONVERT(INT, JSON_VALUE(Value, '$.readFails')), 0) + 1), UpdatedAtUtc = SYSUTCDATETIME()
 WHERE Name = @n AND ISJSON(Value) = 1 AND LEFT(LTRIM(Value), 1) = N'{';
IF @@ROWCOUNT = 0
    MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name
    WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME()
    WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);
SELECT TRY_CONVERT(INT, JSON_VALUE(Value, '$.readFails')) AS ReadFails FROM eps.UplinkState WHERE Name = @n;
'@
    if (-not $Sql) { $Sql = { param($q, $p) Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query $q } }
    try {
        $n = & $Sql $rhsFail @{ n = $rhsName; v = (ConvertTo-EpsRightsHoldStateText -State $State) }
        $i = 0; if ($null -ne $n -and $n -isnot [DBNull] -and [int]::TryParse("$n", [ref]$i)) { $i } else { $null }
    } catch { $null }
}


function Save-EpsRightsHoldRunState {
    <# 2.1.122 review Q4: this run's hold state written (Write-EpsRightsHoldStore). When the store was READ but cannot be WRITTEN,
       the run counts as a failed read AND readFails is advanced in place on the server (Add-EpsRightsHoldStoreFail), so 3 runs in a
       row with an unwritable store reach 3 even though each run's good live read set its own count to 0.
       -> @{ Ok; State; Stored } (Stored = the server's readFails after the in-place step, $null when that failed too).
       -Sql / -SqlFail = the seams of the two writes. Never throws. #>
    param([string]$ConnectionString, [Parameter(Mandatory)]$State, [scriptblock]$Sql, [scriptblock]$SqlFail)
    if (Write-EpsRightsHoldStore -ConnectionString $ConnectionString -State $State -Sql $Sql) { return @{ Ok = $true; State = $State; Stored = $null } }
    $srv = Add-EpsRightsHoldStoreFail -ConnectionString $ConnectionString -State (Step-EpsRightsHoldStoreFail -State $State) -Sql $SqlFail
    @{ Ok = $false; State = (Step-EpsRightsHoldStoreFail -State $State -StoredReadFails $srv); Stored = $srv }
}

# ---- 2.1.122 (correctness review MEDIUM): the rights ONLY the target version adds ------------------------------------------------
function Get-EpsRightsNeedExtra {
    <# PURE. The rights the TARGET's need map (ConvertTo-EpsRightsNeedMap) names that the RUNNING version's does not - per role
       @{ azure; graph } (a role the running list lacks: all its rights). Only roles with something extra. #>
    param($Target, $Running)
    $x = [ordered]@{}
    if ($Target -isnot [System.Collections.IDictionary]) { return $x }
    foreach ($role in @($Target.Keys | Sort-Object)) {
        $t = $Target[$role]; $r = if ($Running -is [System.Collections.IDictionary]) { $Running["$role"] } else { $null }
        $az = @(@($t.azure) | Where-Object { $_ -and (-not $r -or @($r.azure) -notcontains $_) } | Sort-Object -Unique)
        $gr = @(@($t.graph) | Where-Object { $_ -and (-not $r -or @($r.graph) -notcontains $_) } | Sort-Object -Unique)
        if ($az.Count -or $gr.Count) { $x["$role"] = @{ azure = $az; graph = $gr } }
    }
    $x
}

function Select-EpsRightsCatalogPart {
    <# PURE. The target's rights list (parsed eps-rights.json) cut down to the -Extra rights only (Get-EpsRightsNeedExtra): the
       identities that have extra rights, each with only those Azure / Key Vault / Graph rows; everything else in the list kept,
       so Get-EpsRightsLiveFact reads it as it reads the shipped list. #>
    param([Parameter(Mandatory)]$Catalog, [Parameter(Mandatory)]$Extra)
    $c = $Catalog | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30
    $ids = @(foreach ($idn in @($c.identities)) {
        $e = $Extra["$($idn.role)"]; if (-not $e) { continue }
        $idn.rights = @(@($idn.rights) | Where-Object { $_ -and ((("$($_.kind)" -in 'azure', 'keyVault') -and @($e.azure) -contains "$($_.right)") -or ("$($_.kind)" -eq 'graph' -and @($e.graph) -contains "$($_.right)")) })
        if (@($idn.rights).Count) { $idn } })
    $c.identities = $ids
    $c
}

function Get-EpsRightsExtraKey {
    <# PURE. 2.1.122 review Q3: a stable SHA-256 (lower-case hex) of the -Extra rights (Get-EpsRightsNeedExtra) - the cached
       cut-down list is used only for the same extra. #>
    param($Extra)
    $o = [ordered]@{}
    if ($Extra -is [System.Collections.IDictionary]) { foreach ($k in @($Extra.Keys | Sort-Object)) { $o["$k"] = [ordered]@{ azure = @(@($Extra[$k].azure) | Where-Object { $_ } | ForEach-Object { "$_" } | Sort-Object); graph = @(@($Extra[$k].graph) | Where-Object { $_ } | ForEach-Object { "$_" } | Sort-Object) } } }
    $b = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -Depth 5 -InputObject $o))
    -join ([Security.Cryptography.SHA256]::HashData($b) | ForEach-Object { $_.ToString('x2') })
}

function Get-EpsRightsCatalogPartText {
    <# PURE. 2.1.122 review Q3: Select-EpsRightsCatalogPart as compact JSON for the cache - { identities } only (what
       Get-EpsRightsLiveFact reads), each row without its documentation fields (feature, approval, recorded). #>
    param([Parameter(Mandatory)]$Catalog, [Parameter(Mandatory)]$Extra)
    $c = Select-EpsRightsCatalogPart -Catalog $Catalog -Extra $Extra
    foreach ($idn in @($c.identities)) { foreach ($r in @($idn.rights)) { foreach ($f in 'feature', 'approval', 'recorded') { if ($r.PSObject.Properties[$f]) { $r.PSObject.Properties.Remove($f) } } } }
    ConvertTo-Json -Compress -Depth 30 -InputObject ([ordered]@{ identities = @($c.identities) })
}
function Join-EpsRightsExtraFact {
    <# PURE. This run's live read (-Fact) with the read of the rights only the target adds (-ExtraFact; $null = they could not
       be read: each such identity is then UNKNOWN with one fixed line, so it counts under (c) - 3 runs in a row hold). #>
    param($Fact, $ExtraFact, $Extra)
    $add = if ($ExtraFact) { @(@($ExtraFact.identities) | Where-Object { $_ }) } else {
        @(foreach ($role in @($Extra.Keys)) { [ordered]@{ role = "$role"; state = 'unknown'; missing = @(); extra = @(); unread = @("the identity $role could not be read (the rights only the new version adds)") } }) }
    [ordered]@{ checkedUtc = $Fact.checkedUtc; identities = @(@($Fact.identities) + $add) }
}

function Invoke-EpsRightsHoldAlertOnce {
    <# (d), 2.1.122 (correctness review LOW): the 24 h alert is MARKED before it is sent - alertSentUtc stored first (-Store
       { param($state) -> $true/$false }), then -Send { -> @{ Sent; Reason } }; a mark that cannot be stored sends nothing this
       run (tried next run); a send that fails clears the mark again (stored), so it is retried. -> @{ State; Sent; Reason } #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][scriptblock]$Store, [Parameter(Mandatory)][scriptblock]$Send, [datetime]$NowUtc = [datetime]::UtcNow)
    $State.alertSentUtc = $NowUtc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture); $State.alertPending = $true
    if (-not (& $Store $State)) { $State.alertSentUtc = $null; $State.alertPending = $false; return @{ State = $State; Sent = $false; Reason = 'the alert mark could not be stored - not sent this run (tried again next run)' } }
    $r = try { & $Send } catch { @{ Sent = $false; Reason = "the alert could not be sent: $((("$($_.Exception.Message)") -split "`n")[0])" } }
    # 2.1.122 review Q8: a confirmed send clears alertPending (stored); a failed send clears the mark - if that store fails too, the
    # pending mark is treated as clear after 1 h (Step-EpsRightsHoldAlert), so the alert is retried, never lost
    if ($r.Sent) { $State.alertPending = $false; [void](& $Store $State) } else { $State.alertSentUtc = $null; $State.alertPending = $false; [void](& $Store $State) }
    @{ State = $State; Sent = [bool]$r.Sent; Reason = "$($r.Reason)" }
}

function Step-EpsRightsHoldAlert {
    <# PURE. (d) ONE EPS alert after -Hours (24) of the SAME hold, never again while that hold lasts: -Held = this run held the
       feature update. Held: heldSince = the first held run's time (kept); Due when held >= -Hours and no alert was sent for this
       hold (alertSentUtc empty) - the caller marks alertSentUtc once the alert went. Not held = the hold ended: both cleared (a
       later hold is a new one). -> @{ State; Due; Hours }
       -Judged (2.1.121 review MEDIUM): did this run judge the gate at all? A run that never judged it (no 'available' update, an
       Invardia error, the ring held) leaves heldSince / alertSentUtc untouched and is never Due - only a run that judged the
       gate and PASSED ends the hold. 2.1.121 correctness review (LOW): the caller passes -Judged only for a hold or a pass
       because the rights are in place (Test-EpsChangeRightsGate RightsInPlace) - a security exemption never
       clears the hold. -TargetVersion (LOW): the version this run's hold is for, kept in the state (targetVersion); a hold
       for ANOTHER target version is a new hold (heldSince from now, its alert not sent yet). '' = not tied (as before). #>
    param($State, [bool]$Held, [datetime]$NowUtc = [datetime]::UtcNow, [double]$Hours = 24, [bool]$Judged = $true, [string]$TargetVersion = '', [double]$PendingHours = 1)
    $s = [ordered]@{ counts = $State.counts; readFails = [int]$State.readFails; heldSince = $State.heldSince; alertSentUtc = $State.alertSentUtc; alertPending = [bool]$State.alertPending; targetVersion = $State.targetVersion }
    if (-not $Judged) { return @{ State = $s; Due = $false; Hours = 0 } }
    if (-not $Held) { $s.heldSince = $null; $s.alertSentUtc = $null; $s.alertPending = $false; $s.targetVersion = $null; return @{ State = $s; Due = $false; Hours = 0 } }
    if ($TargetVersion -and "$($s.targetVersion)" -cne $TargetVersion) { $s.heldSince = $null; $s.alertSentUtc = $null; $s.alertPending = $false; $s.targetVersion = $TargetVersion }
    $now = $NowUtc.ToUniversalTime()
    $since = [datetime]::MinValue
    if (-not ("$($s.heldSince)" -and [datetime]::TryParse("$($s.heldSince)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$since))) { $since = $now; $s.heldSince = $now.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    $h = ($now - $since).TotalHours
    # 2.1.122 review Q8: a mark older than -PendingHours (1) whose send was never confirmed (alertPending) counts as clear - the
    # alert is tried again (its send failed and the mark could not be cleared, or the run ended between the two)
    $stale = $false; $at = [datetime]::MinValue
    if ($s.alertPending -and "$($s.alertSentUtc)" -and [datetime]::TryParse("$($s.alertSentUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$at)) { $stale = ($now - $at).TotalHours -ge $PendingHours }
    @{ State = $s; Due = [bool]($h -ge $Hours -and (-not "$($s.alertSentUtc)" -or $stale)); Hours = $h }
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
            $one = [ordered]@{ role = "$($r.Role)"; state = "$($r.State)"; missing = @(& $cut $r.Missing $n); extra = @(& $cut $r.Extra $n); unread = @(& $cut $r.Unread $n) }
            # 2.1.106: the feature rights not needed now (feature off / writes nothing) - said, never missing; left out when none
            if (@($r.NotNeeded | Where-Object { $_ }).Count) { $one.notNeeded = @(& $cut @($r.NotNeeded | Where-Object { $_ }) $n) }
            # 2.1.120: the rights kept until the update job reads its own queue (info, never an extra-right gap)
            if (@($r.Kept | Where-Object { $_ }).Count) { $one.kept = @($r.Kept | Where-Object { $_ }) }
            # 2.1.158: the rights held from before 2.1.156 or granted for a change that goes on (info, never extra)
            if (@($r.PerChange | Where-Object { $_ }).Count) { $one.perChange = @($r.PerChange | Where-Object { $_ }) }
            # 2.1.103 SECURITY-BASELINE-1 pt 4: the SECURITY findings are never cut away (at most 5, always kept)
            if (@($r.Security | Where-Object { $_ }).Count) { $one.security = @(@($r.Security | Where-Object { $_ }) | Select-Object -First 5) }
            $one
        })
        $fact = [ordered]@{ checkedUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); identities = $ids }
        if ((ConvertTo-Json -InputObject $fact -Depth 6 -Compress).Length -le $MaxChars) { return $fact }
    }
    [ordered]@{ checkedUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); identities = @(foreach ($r in @($Results | Where-Object { $_ })) { [ordered]@{ role = "$($r.Role)"; state = "$($r.State)"; missing = @("$(@($r.Missing).Count) missing"); extra = @("$(@($r.Extra).Count) extra"); unread = @("$(@($r.Unread).Count) not read") } }) }
}

$script:EpsRetiredSupportIdentity = 'id-eps-support'   # the earlier support read job's identity (its name is fixed: EPS-Install.ps1 LegacySupportReadIdentity)
function Get-EpsRetiredIdentityFact {
    <#
      2.1.159 (Invardia 2026-12-19): is the earlier support identity still used for anything? Only asked once the support query has proved
      itself. READS ONLY, as the update job: its role assignments and every job and app in the group that runs as it. EPS never deletes the
      identity or one of its roles. -> { name; state: unused (no role, no job, no app) | held | unknown; roles; usedBy } - what cannot be read is never "unused".
    #>
    param([Parameter(Mandatory)][string]$ResourceGroupPath, [AllowEmptyString()][string]$PrincipalId, [Parameter(Mandatory)][scriptblock]$RoleName, [string]$Name = $script:EpsRetiredSupportIdentity)
    $o = [ordered]@{ name = $Name; state = 'unknown'; roles = @(); usedBy = @() }
    if (-not "$PrincipalId".Trim()) { return $o }
    try {
        $o.roles = @(foreach ($a in @(Get-EpsArmAll -Path "$ResourceGroupPath/providers/Microsoft.Authorization/roleAssignments?`$filter=principalId eq '$PrincipalId'" -ApiVersion $script:EpsApi.rbac)) {
            if ("$($a.properties.principalId)" -eq $PrincipalId) { $r = "$(& $RoleName "$($a.properties.roleDefinitionId)")"; if ($r) { $r } else { 'a role' } } }) | Select-Object -Unique -First 5
        $o.usedBy = @(foreach ($t in @(@('jobs', $script:EpsApi.acajob), @('containerApps', $script:EpsApi.aca))) {
            foreach ($x in @(Get-EpsArmAll -Path "$ResourceGroupPath/providers/Microsoft.App/$($t[0])" -ApiVersion $t[1])) {
                $u = $x.identity.userAssignedIdentities
                $ids = @(if ($u -is [System.Collections.IDictionary]) { $u.Keys } elseif ($u) { $u.PSObject.Properties.Name })
                if (@($ids | Where-Object { "$_" -match "(?i)/userAssignedIdentities/$([regex]::Escape($Name))$" }).Count) { "$($x.name)" } } }) | Select-Object -First 5
        $o.roles = @($o.roles | Where-Object { $_ }); $o.usedBy = @($o.usedBy | Where-Object { $_ })
        $o.state = if ($o.roles.Count -or $o.usedBy.Count) { 'held' } else { 'unused' }
    } catch { $o.state = 'unknown'; $o.roles = @(); $o.usedBy = @() }
    $o
}

function Get-EpsRightsLiveFact {    <#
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
          [int]$BudgetSeconds = 300,
          # 2.1.120 (Invardia, with owner decision d9d532f5): who reads the update job's queue now (Invoke-EpsUpdateQueueReadConverge:
          # updater | engine | none | ''). Until it is 'updater', a role an identity still holds on a queue its row EXCEPTS (the engine's
          # Processor + Reader on eps-update) is KEPT - info, never counted as an extra right; once it is 'updater' it is plain extra
          [string]$UpdateQueueReader = '',
          # 2.1.158: the engine's rights of the per-change list that are no extra right now (Get-EpsTgtPerChangeKept); none = every one counts as extra
          [string[]]$PerChangeKept = @(),
          # 2.1.140 review B3 (SUPPORT-NONE-QUEUE-1): $true = the update job deleted eps-support-query because the support level
          # is none (its stored state 'update.supportQuery' reads job 'off'). $null = read that state with -ConnectionString;
          # not readable = $false (the rows are judged, never hidden on doubt). Review B round 2: the caller passes its own
          # connection (the update job's) - no environment fallback; no connection given = judged (fail closed)
          [AllowNull()][object]$SupportQueryOff = $null, [string]$ConnectionString = '')
    $clock = [Diagnostics.Stopwatch]::StartNew()
    # 2.1.159: has the support query proved itself (the database setup job's record)? Then the earlier support identity's list is no longer
    # expected of it: a role taken away is never "missing" again (nobody is asked to give it back) - what it still has is said on its own.
    # No connection, or not readable = not proved: judged as before
    $oldSupportDone = $false; $retired = $null
    if ("$ConnectionString".Trim() -and (Get-Command Invoke-EpsSql -ErrorAction SilentlyContinue)) { try { $oldSupportDone = [bool]"$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'supportquery.proven'")".Trim() } catch { $oldSupportDone = $false } }
    if ($null -eq $SupportQueryOff) {
        $SupportQueryOff = $false
        if ("$ConnectionString".Trim() -and (Get-Command Invoke-EpsSql -ErrorAction SilentlyContinue)) {
            try { $sqRow = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'update.supportQuery'")"; if ($sqRow.Trim()) { $SupportQueryOff = ("$(($sqRow | ConvertFrom-Json -AsHashtable)['job'])" -ceq 'off') } } catch { $SupportQueryOff = $false }
        }
    }
    try {
        $cat = Get-Content -LiteralPath $CatalogPath -Raw | ConvertFrom-Json -Depth 30
        $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        $graphSp = $null; $graphRoles = @{}
        try {
            $graphSp = @(Invoke-EpsGraph -Path "servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'&`$select=id,appRoles" -All)[0]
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
            # 2.1.140 SUPPORT-NONE-QUEUE-1: at support level none the update job deletes eps-support-query on purpose - a row on
            # that queue while the queue list was read and it is not there is not judged (nothing to hold a right on; never
            # MISSING, never a grant step). The update job makes the queue again from the read level up.
            # review B3: ONLY at level none (the queue deleted by the update job) - at any other level a missing queue is judged
            if ($SupportQueryOff -eq $true -and $haveQ.Count -and $haveQ -notcontains 'eps-support-query') { $exp = @($exp | Where-Object { "$($_.Path)" -notmatch '/queueServices/default/queues/eps-support-query$' }) }
            # 2.1.140 review B round 2 (blocking): SUP-02's old queue eps-supportread is deleted at level none and NEVER made again
            # (and was always absent on an install made after 2.1.119 or retired after the proof). A row on it while the queue list
            # was read and the queue is not there is not judged - no level condition: a right on a queue that does not exist can
            # never be granted, so a MISSING here would hold every later feature update (Test-EpsChangeRightsGate) for good.
            # The list not readable = judged as before.
            if ($haveQ.Count -and $haveQ -notcontains 'eps-supportread') { $exp = @($exp | Where-Object { "$($_.Path)" -notmatch '/queueServices/default/queues/eps-supportread$' }) }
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
            # 2.1.120 (Invardia task af12e3e3, UPLINK-SETUP; decided by Invardia 2026-12-11): an approved identity that Invardia's
            # grant step creates and grants LATER ('dormantUntilGranted') and that does not exist yet = n/a "approved, waiting for
            # Invardia's grant step" - never unknown (identity-permissions is then derived from the other identities)
            $dormant = [bool]($idn.PSObject.Properties['dormantUntilGranted'] -and $idn.dormantUntilGranted -eq $true)
            # 2.1.159: the earlier support identity - an installation that never had it, or where somebody removed it, has nothing to judge; after the
            # support query proved itself it is looked at once, for what still uses it
            if ("$($idn.identity)" -ceq $script:EpsRetiredSupportIdentity) {
                if (-not $pid0 -and -not $miErr) { continue }
                if ($oldSupportDone) { $retired = Get-EpsRetiredIdentityFact -ResourceGroupPath $rg -PrincipalId $pid0 -RoleName $roleName; continue }
            }
            if (-not $pid0 -and $dormant -and -not $miErr) { [pscustomobject]@{ Role = "$($idn.role)"; State = 'n/a'; Missing = @(); Extra = @(); Unread = @($script:EpsDormantGrantText); Dormant = 'absent' }; continue }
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
                try { $hg = @(@(Invoke-EpsGraph -Path "servicePrincipals/$pid0/appRoleAssignments" -All) | Where-Object { "$($_.resourceId)" -eq "$($graphSp.id)" } | ForEach-Object { $graphRoles["$($_.appRoleId)"] } | Where-Object { $_ }) }
                catch { $gRead = $false }
            }
            $c = Compare-EpsLiveRights -Expected $exp -HeldAzure $held -HeldGraph $hg -AzureRead $azRead -GraphRead $gRead
            $keptQ = @(Select-EpsRightsKeptUntilQueueRead -Identity $idn -Extra @($c.Extra) -UpdateQueueReader $UpdateQueueReader)
            if ($keptQ.Count) { $c.Extra = @(@($c.Extra) | Where-Object { $keptQ -notcontains $_ }) }
            $keptP = @(Select-EpsRightsKeptPerChange -Identity $idn -Extra @($c.Extra) -Names $PerChangeKept)
            if ($keptP.Count) { $c.Extra = @(@($c.Extra) | Where-Object { $keptP -notcontains $_ }) }
            $absentHere = [bool]$absNames.Count
            # first in the detail (review B L4: the step text is cut at 200 characters - the remedy must survive the cut)
            if ($absentHere) { $c.Unread = @(@($absNames | ForEach-Object { "the job queue $_ does not exist in this install - re-run the install to create it" }) + @($c.Unread)) }
            $st = Get-EpsRightsLiveState -Expected $exp -Compared $c -AzureRead $azRead -GraphRead $gRead
            # a job queue that does not exist is never 'ok' (its job cannot start) - unknown, with the reason in the detail
            if ($absentHere -and $st -eq 'ok') { $st = 'unknown' }
            # 2.1.120 (af12e3e3): a dormant identity that EXISTS but holds NONE of its approved rights (every judged row read and
            # missing) = n/a "approved, waiting for Invardia's grant step"; as soon as it holds ANY, judged normally (a partial
            # grant = missing). A right it holds that is not on its list is still reported (extra), never hidden
            # 2.1.103 SECURITY-BASELINE-1 pt 4: a Never right on an internet-facing identity = a SECURITY finding (reported only).
            # 2.1.120 (reviewer C Low): checked BEFORE the dormant n/a - a dormant identity that holds a Never right is never n/a,
            # it is judged normally with the finding (an n/a can never hide a dangerous right)
            $sec = @(Get-EpsNeverRightFindings -InternetFacing ([bool]($idn.internetFacing -eq $true)) -HeldAzure $(if ($azRead) { $held } else { @() }) -HeldGraph $(if ($gRead) { $hg } else { @() }))
            if ($dormant -and -not $sec.Count -and (Test-EpsRightsDormantNone -Expected $exp -Compared $c -AzureRead $azRead -GraphRead $gRead)) {
                [pscustomobject]@{ Role = "$($idn.role)"; State = 'n/a'; Missing = @(); Extra = $c.Extra; Unread = @($script:EpsDormantGrantText); NotNeeded = $c.NotNeeded; Security = $sec; Dormant = 'ungranted' }
                continue
            }
            [pscustomobject]@{ Role = "$($idn.role)"; State = $st; Missing = $c.Missing; Extra = $c.Extra; Unread = $c.Unread; NotNeeded = $c.NotNeeded; PerChange = $keptP; Security = $sec; Kept = $keptQ }
        }
        # 2.1.103: room for the names block below (eps.UplinkState keeps 4000 characters)
        $fact = ConvertTo-EpsRightsLiveFact -Results @($results) -NowUtc $NowUtc -MaxChars 3400
        # 2.1.103 NAMING (framework §12.11c point 7, the 'identity-names' setup step): every role's identity by its standard
        # name (id-eps-<role>, read above - found or not) and the identity an earlier version used (id-eps-tick, before 2.0.56)
        # holding no rights any more; a refused / failed read = $null (unknown), never a guessed ok
        # 2.1.105 (Invardia alignment, a customer install's 'identity-names' unknown after its 2.1.103 update): the roles part is built from
        # the reads above and is ALWAYS written; a failure reading the earlier identity is said in the fact (oldRead false + why)
        # and in the run's reason - never a silent catch that drops the whole names block
        $namesWhy = ''
        # (2.1.120 af12e3e3: a dormant identity Invardia's grant step has not created yet = found 'dormant' - not a naming gap)
        $nm = [ordered]@{ roles = @(foreach ($r in @($results | Where-Object { $_ })) { [ordered]@{ role = "$($r.Role)"; found = $(if ("$($r.Dormant)" -eq 'absent') { 'dormant' } elseif (@(@($r.Unread) -match '^the identity \S+ was not found').Count) { 'no' } elseif (@(@($r.Unread) -match '^the identity \S+ could not be read|budget ran out').Count) { 'unknown' } else { 'yes' }) } }); old = @(); oldRead = $true }
        try {
            $oldIds = @(@($n.LegacyTickIdentity, 'id-eps-tick') | Where-Object { "$_" } | Select-Object -Unique)
            $nm.old = @(foreach ($oi in $oldIds) {
                $om = Invoke-EpsArm -Path "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$oi" -ApiVersion $script:EpsApi.mi -AllowNotFound
                if (-not $om) { continue }
                $op = "$($om.properties.principalId)".Trim()
                $cnt = if ($op) { @(Get-EpsArmAll -Path "$rg/providers/Microsoft.Authorization/roleAssignments?`$filter=principalId eq '$op'" -ApiVersion $script:EpsApi.rbac | Where-Object { "$($_.properties.principalId)" -eq $op }).Count } else { 0 }
                [ordered]@{ name = "$oi"; rights = [int]$cnt }
            })
        } catch { $nm.oldRead = $false; $nm.old = @(); $namesWhy = " (the earlier identity id-eps-tick could not be read: $((("$($_.Exception.Message)") -split "`n")[0]))" }
        $fact.names = $nm
        if ($retired) { $fact.retired = $retired }   # 2.1.159
        $sum = @($fact.identities | ForEach-Object { "$($_.role) $($_.state)" }) -join ', '
        @{ Fact = $fact; Reason = "the identities' live rights against eps-rights.json: $sum; names: $(@($nm.roles).Count) role(s) read$namesWhy" }
    } catch { @{ Fact = $null; Reason = "not read: $((("$($_.Exception.Message)") -split "`n")[0])" } }
}
