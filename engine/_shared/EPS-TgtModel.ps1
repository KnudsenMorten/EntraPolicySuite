# EntraPolicySuite -- TARGETING PACKAGES, the CORE model (2.1.94; internal/specs/targeting-release-a-contract.md "FULL scope",
# the agreed design internal/TARGETING-ADJUSTMENTS.md v5). PURE functions + the read functions the web routes call (SQL
# SELECT only - every write is the engine's, EPS-TgtSync.ps1 / the WRITE builder's files, from signed requests).
#
#   content      engine/targeting/packages.json + definitions.json (shipped), or the customer's copy in eps.Tgt* (SQL)
#   naming       ConvertTo-EpsTgtName (build) / ConvertFrom-EpsTgtName (parse by DICTIONARY, longest token first, never a
#                split on the separator - Windows_Client and Internal-Developers contain it); PolicyRef = an OPTIONAL dimension
#   generator    New-EpsTgtFilter -> ONE expression tree per definition = the EPS filter; ConvertTo-EpsTgtRuleText renders the
#                SAME tree as the Entra dynamic rule (one source of truth, spec "Dimension builder"); New-EpsTgtRule = both
#   rules        ConvertFrom-EpsTgtRule parses an Entra rule into the same tree (live rules, fixed rules, drift)
#   classes      Get-EpsTgtOperatorClass: RoundTrip | EntraOnly (devicePhysicalIds, memberOf, -match, -any/-all) | EpsOnly
#                (eps.*: primary-user membership) - a Dynamic+Assigned definition must be RoundTrip (item 3)
#   anchored     device profile tokens are delimiter-anchored (_Tier2_, string-edge aware); a value that is a substring of
#                another value of the same dimension is refused (item 4: Tier2 vs Tier20)
#   evaluation   Test-EpsTgtMember: an object against a definition / tree - FAIL CLOSED (item 8): an attribute the object
#                does not carry is Unavailable, never "not a member"
# Nothing here writes to Entra or Intune. Dot-source EPS-SqlStore.ps1 first for the read functions.

Set-StrictMode -Off
if (-not (Get-Command Get-EpsBreakGlassGroupSql -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'EPS-DeployReady.ps1') }   # 2.1.146: the break-glass groups under every name, the CA number in a name

$script:EpsTgtRoot = Join-Path (Split-Path -Parent $PSScriptRoot) 'targeting'
$script:EpsTgtShipped = $null
$script:EpsTgtRuleMax = 3072   # Entra's dynamic membership rule limit (spec)
# the attributes TargetingSync reads into eps.TgtObject (the EPS filter evaluates these; a RoundTrip attribute is one EPS can read)
$script:EpsTgtUserAttributes = @('id', 'displayName', 'userPrincipalName', 'accountEnabled', 'userType', 'mail', 'department', 'companyName', 'jobTitle', 'employeeType', 'country', 'usageLocation', 'onPremisesSyncEnabled', 'onPremisesExtensionAttributes')
$script:EpsTgtDeviceAttributes = @('id', 'displayName', 'accountEnabled', 'deviceId', 'operatingSystem', 'operatingSystemVersion', 'trustType', 'profileType', 'managementType', 'enrollmentProfileName', 'deviceOwnership', 'isCompliant', 'isManaged', 'extensionAttributes', 'physicalIds', 'mdmAppId')
# not $select-able on users/delta / devices/delta (v1.0): managementType is a beta-only device property (v1.0 refuses it in
# $select), physicalIds and mdmAppId (the rule's device.deviceManagementAppId) are not tracked by devices/delta - read in the
# FULL reconcile from the list endpoint (beta/devices?$select=id,...) and kept between reconciles; a delta never fails on them.
$script:EpsTgtDeltaOnlyInFull = @{ user = @(); device = @('managementType', 'physicalIds', 'mdmAppId') }
# 2.1.96 (first live sync on internal: "device.enrollmentProfileName ... not read - not evaluated (9)"): a delta $select
# Graph accepts is not a promise it RETURNS the attribute (devices/delta left enrollmentProfileName and extensionAttributes
# out; users/delta can leave onPremisesExtensionAttributes out). The full reconcile's list read therefore reads EVERY
# attribute the rules read (Get-EpsTgtFullListSelect), so each synced object carries them - fail closed only for what Graph
# truly does not give.
$script:EpsTgtFullListPath = @{ user = 'users'; device = 'devices' }
# 2.1.135 (owner decision e8f81315 A): the persona -in lists of the all-users / non-managed groups name the values the tagging writes for a
# non-managed user (NonManaged_User_Cloud / NonManaged_User_AD_Synced) in place of NonManaged_User / Non_Managed_User. They are used ONLY
# after a SuperAdmin of this install approved them (eps.UplinkState
# 'nonmanaged.approval', written by the engine from the approval request) - until then every rule, every EPS-filled group and every plan
# stays exactly as it was (nothing widens by itself). The -startsWith prefixes of the pilot rings and the composed MFA values
# ({Persona}_{Source}_MFA) are built from NonManaged_User and are right as they are - only an -in / -eq list of the persona is changed.
$script:EpsNonManagedOldValues = @('NonManaged_User', 'Non_Managed_User')
$script:EpsNonManagedValues = @('NonManaged_User_AD_Synced', 'NonManaged_User_Cloud')
$script:EpsNonManagedStateName = 'nonmanaged.approval'

# NONMANAGED-EXCLUDES-1: OFF in 2.1.138, for every install - a constant, not a setting. The approval does not yet show the policies that
# EXCLUDE these groups, so it must not be possible to approve. While it is off there is no mail, no notice and no list, the approval is
# refused, and a stored approval is ignored: every rule and every membership is as without the feature. A caller that cannot find this
# function counts as off. The tests of the feature itself put $true in its place.
function Test-EpsNonManagedFeature { $false }

function ConvertTo-EpsTgtNonManagedValues {
    # PURE. A persona's -in / -eq values -> the same list with NonManaged_User (and Non_Managed_User) replaced by the two values the
    # tagging writes, each once, in their place; a list without them is returned as it is
    param([AllowEmptyCollection()][object[]]$Values = @())
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($v in @($Values)) {
        if ($script:EpsNonManagedOldValues -contains "$v") { foreach ($n in $script:EpsNonManagedValues) { if (-not $out.Contains($n)) { $out.Add($n) } } }
        elseif (-not $out.Contains("$v")) { $out.Add("$v") }
    }
    $out.ToArray()   # callers wrap it in @()
}

function Get-EpsTgtNonManagedApproved {
    # SQL READ. The approval of this install ($null = none): @{ By; AtUtc; Users; Policies } from eps.UplinkState - a row that cannot be
    # read, or a value that is not the engine's JSON, counts as NOT approved (fail closed: nothing widens)
    param([string]$ConnectionString)
    if (-not $ConnectionString -or -not (Test-EpsNonManagedFeature)) { return $null }
    try {
        $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsNonManagedStateName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n'
        if ($null -eq $v -or $v -is [DBNull] -or -not "$v".Trim()) { return $null }
        $o = "$v" | ConvertFrom-Json
        # 2.1.139 NONMANAGED-EXCLUDES-1: only an approval made while the policies that EXCLUDE these groups were shown counts
        if ("$($o.approved)" -ne 'True' -or -not "$($o.by)" -or "$($o.excludesShown)" -ne 'True') { return $null }
        @{ By = "$($o.by)"; AtUtc = "$($o.atUtc)"; Users = $o.users; Policies = $o.policies }
    } catch { $null }
}

function Use-EpsTgtContentNonManaged {
    # the content with the non-managed approval of this install: a COPY carrying NonManagedApproved = $true when approved, else the same
    # object (the shipped content is shared per process and never changed)
    param([Parameter(Mandatory)]$Content, [string]$ConnectionString)
    if (-not (Get-EpsTgtNonManagedApproved -ConnectionString $ConnectionString)) { return $Content }
    $c2 = @{}; foreach ($k in $Content.Keys) { $c2[$k] = $Content[$k] }
    $c2.NonManagedApproved = $true
    $c2
}
# Entra rule property -> the Graph property TargetingSync stores (device.deviceOSType = operatingSystem ...)
$script:EpsTgtRuleToGraph = @{ 'objectid' = 'id'; 'deviceostype' = 'operatingSystem'; 'deviceosversion' = 'operatingSystemVersion'; 'devicetrusttype' = 'trustType'; 'devicephysicalids' = 'physicalIds'; 'deviceid' = 'deviceId'; 'devicemanagementappid' = 'mdmAppId' }
# 2.1.110 (owner 2026-12-09 "bug: include those attributes in the default template ... for intune": the Autopilot order-id groups and the
# Entra-joined / hybrid-joined Windows groups could get no Assigned twin): devicePhysicalIds (physicalIds) and deviceManagementAppId
# (mdmAppId) are read by the full device reconcile (EpsTgtDeltaOnlyInFull) and compared element by element (Invoke-EpsTgtCompare),
# so with -eq / -contains / -startsWith they are RoundTrip; -any / -all / -match stay EntraOnly (operator list below).
$script:EpsTgtEntraOnlyAttributes = @('memberof', 'proxyaddresses', 'othermails', 'assignedplans', 'systemlabels')
$script:EpsTgtEntraOnlyOperators = @('-match', '-notmatch', '-any', '-all')
$script:EpsTgtOperators = @('-eq', '-ne', '-startsWith', '-notStartsWith', '-contains', '-notContains', '-in', '-notIn', '-match', '-notMatch', '-any', '-all', '-le', '-ge')
# 2.1.95 (review N): the most synced objects a WEB request evaluates a group's scope over (Get-EpsTgtMembers) - above it only
# the group's own members; the engine has no such bound
$script:EpsTgtWebScopeMax = 5000

# ==================================================================================================== content =====
function Get-EpsTgtShippedContent {
    <# PURE (reads the shipped files once per process). -> @{ Version; Packages = [ordered]@{ id -> package }; Definitions =
       [ordered]@{ id -> definition }; RingSets = @() } - the JSON objects as written, plus each package's parse index. #>
    param([string]$Root = $script:EpsTgtRoot, [switch]$Reload)
    if ($script:EpsTgtShipped -and -not $Reload -and $Root -eq $script:EpsTgtRoot) { return $script:EpsTgtShipped }
    $readShipped = {
        $pk = Get-Content -LiteralPath (Join-Path $Root 'packages.json') -Raw | ConvertFrom-Json -Depth 30
        $df = Get-Content -LiteralPath (Join-Path $Root 'definitions.json') -Raw | ConvertFrom-Json -Depth 30
        New-EpsTgtContent -Packages @($pk.packages) -Definitions @($df.definitions) -RingSets @($df.ringSets) -Version ([int]$pk.version)
    }
    # 2.1.150: in the web app ONE copy for all its workers (EPS-SqlStore.ps1 Get-EpsSharedRead)
    $c = if (-not $Reload -and $Root -eq $script:EpsTgtRoot -and ($global:EpsWebShared -is [System.Collections.IDictionary])) { Get-EpsSharedRead -SharedKey 'tgt.shipped' -SharedBuild $readShipped } else { & $readShipped }
    if ($Root -eq $script:EpsTgtRoot) { $script:EpsTgtShipped = $c }
    $c
}

function New-EpsTgtContent {
    # PURE: packages + definitions (+ ring sets) -> the model's content object with each package indexed for parsing
    param([object[]]$Packages = @(), [object[]]$Definitions = @(), [object[]]$RingSets = @(), [int]$Version = 1)
    # 2.1.95: the name index is built on first use (Get-EpsTgtNameIndex) - only the name parse needs it (the sync, the engine);
    # building it for every definition made the web app's first Targeting page take seconds of the one request thread
    $c = @{ Version = $Version; Packages = [ordered]@{}; Definitions = [ordered]@{}; RingSets = @($RingSets); NameIndex = $null }
    foreach ($p in $Packages) { if ($p -and $p.id) { $c.Packages["$($p.id)"] = (Initialize-EpsTgtPackage -Package $p) } }
    foreach ($d in $Definitions) { if ($d -and $d.id) { $c.Definitions["$($d.id)"] = $d } }
    $c
}

function Get-EpsTgtNameIndex {
    # the name index of -Content, built once on first use: every designed name AND every built name (normalized, the accepted
    # prefix normalised away - Get-EpsTgtNameKey: a v1 Entra-CA- / Intune_ name and its EPS_Entra_CA_ / EPS_Intune_ form are one
    # key) -> @{ Id = the definition id; GroupType }
    param([Parameter(Mandatory)]$Content)
    if ($null -ne $Content.NameIndex) { return $Content.NameIndex }
    # 2.1.95 (review M): ONE index per content version + name prefixes in this process (a prefixed copy of the same content
    # gets the index already built - never rebuilt per request)
    $sig = "$($Content.Stamp)|$($Content.Version)|$(@($Content.Definitions.Keys).Count)|$(@(foreach ($p in $Content.Packages.Values) { "$($p.Id):$(@($p.Prefixes | ForEach-Object { $_.Prefix }) -join ',')>$($p.TargetPrefix)" }) -join ';')"
    if (-not $script:EpsTgtNameIndexCache) { $script:EpsTgtNameIndexCache = @{} }
    if (-not "$($Content.Stamp)") { $sig = $null }   # a content made in memory (the shipped files, a test) keeps its own index only
    if ($sig -and $script:EpsTgtNameIndexCache.ContainsKey($sig)) { $Content.NameIndex = $script:EpsTgtNameIndexCache[$sig]; return $Content.NameIndex }
    $ix = @{}
    foreach ($d in $Content.Definitions.Values) {
        $pk = $Content.Packages["$($d.package)"]; if (-not $pk) { continue }
        foreach ($gt in @($d.groupTypes)) {
            $names = @()
            if ($d.names -and $d.names.$gt) { $names += "$($d.names.$gt)" }
            try { $names += (ConvertTo-EpsTgtName -Definition $d -GroupType $gt -Package $pk) } catch { }
            if ("$($d.policyRef)" -and "$($pk.Raw.policyRefAfter)") { try { $names += (ConvertTo-EpsTgtName -Definition $d -GroupType $gt -Package $pk -PolicyFirst) } catch { } }   # NAME-ORDER-1: both orders are the same group
            foreach ($n in $names) { $k = Get-EpsTgtNameKey -Name $n -Package $pk; if (-not $ix.ContainsKey($k)) { $ix[$k] = @{ Id = "$($d.id)"; GroupType = $gt } } }
        }
    }
    $Content.NameIndex = $ix
    if ($script:EpsTgtNameIndexCache.Count -ge 8) { $script:EpsTgtNameIndexCache.Clear() }
    if ($sig) { $script:EpsTgtNameIndexCache[$sig] = $ix }
    $ix
}

function Initialize-EpsTgtPackage {
    # PURE: a package object -> @{ Id; Raw; Separator; Alt; Slots; Dims (ordered by id); SlotDim; Tokens (longest first); PrefixSlots;
    # Prefixes (the accepted name prefixes, longest first - the defaults; Use-EpsTgtContentPrefixes applies the settings); TargetPrefix }
    param([Parameter(Mandatory)]$Package)
    if ($Package -is [hashtable] -and $Package.ContainsKey('Tokens')) { return $Package }
    # the separator EPS BUILDS with is '_' (Test-EpsTgtNamePart, owner 2026-12-06): a package (custom or customer-edited) with a '-'
    # separator builds with '_' and keeps its '-' as a parse alternative only - its v1 names still parse
    $alt = [System.Collections.Generic.List[string]]::new(); foreach ($a in @($Package.altSeparators)) { if ("$a") { $alt.Add("$a") } }
    $sep = "$($Package.separator)"
    if (-not $sep -or -not (Test-EpsTgtNamePart -Text $sep).Ok) { if ($sep -and $sep -ne '_' -and $alt -notcontains $sep) { $alt.Add($sep) }; $sep = '_' }
    if ($alt -notcontains '-' -and $sep -eq '_') { $alt.Add('-') }
    $alt = @($alt | Where-Object { $_ -ne $sep })
    $slots = @([regex]::Matches("$($Package.template)", '\{([^}]+)\}') | ForEach-Object { $_.Groups[1].Value -replace '\.\.\.$', '' })
    $dims = [ordered]@{}; $slotDim = @{}
    foreach ($d in @($Package.dimensions)) { $dims["$($d.id)"] = $d; if ("$($d.slot)" -and "$($d.slot)" -ne 'Dimensions') { $slotDim["$($d.slot)"] = $d } }
    $tokens = [System.Collections.Generic.List[object]]::new()
    foreach ($d in @($Package.dimensions | Where-Object { "$($_.slot)" -eq 'Dimensions' -and -not $_.freeText })) {
        foreach ($v in @($d.values)) { foreach ($t in @(@($v.token) + @($v.aliases))) { if ("$t") { $tokens.Add([pscustomobject]@{ Dim = "$($d.id)"; Value = "$($v.id)"; Token = (ConvertTo-EpsTgtNormalName -Name "$t" -Separator $sep -Alt $alt) }) } } }
    }
    # the prefix slots: the template's leading fixed slots (CA {Prefix}-{Product}, Intune {Product}) - a group's ACCEPTED NAME PREFIX stands
    # for them (owner 2026-12-06: "i want to mirate from entra-ca- to eps-entra-ca-"; Get-EpsTgtPrefixes); the parse matches the prefix,
    # never these slots one by one, and a built name starts with the TARGET prefix
    $pSlots = [System.Collections.Generic.List[string]]::new()
    foreach ($sl in $slots) { if ($sl -in 'Prefix', 'Product') { $pSlots.Add($sl) } else { break } }
    $o = @{ Id = "$($Package.id)"; Raw = $Package; Separator = $sep; Alt = $alt; Slots = $slots; Dims = $dims; SlotDim = $slotDim
       Tokens = @($tokens | Sort-Object @{ Expression = { $_.Token.Length }; Descending = $true }, Token)
       PrefixSlots = @($pSlots); Prefixes = @(); TargetPrefix = '' }
    $px = Get-EpsTgtPrefixes -Package $o.Id
    if ($pSlots.Count -and $px.Target) { $o = New-EpsTgtPrefixedPackage -Package $o -Accepted $px.Accepted -Target $px.Target }
    $o
}

function ConvertTo-EpsTgtNormalName {
    # PURE: every alternative separator read as the package's separator (Intune_Admins-Internal_All = Intune_Admins_Internal_All)
    param([AllowEmptyString()][string]$Name, $Package, [string]$Separator, [string[]]$Alt)
    if ($Package) { $Separator = $Package.Separator; $Alt = $Package.Alt }
    $n = "$Name"; foreach ($a in @($Alt)) { if ("$a") { $n = $n.Replace("$a", $Separator) } }
    $n
}

function Get-EpsTgtPackageObject {
    # PURE: a package id / object -> the indexed package from -Content (default the shipped content)
    param($Package, $Content)
    if ($Package -is [hashtable] -and $Package.ContainsKey('Tokens')) { return $Package }
    if (-not $Content) { $Content = Get-EpsTgtShippedContent }
    $id = if ($Package -is [string]) { $Package } else { "$($Package.id)" }
    $p = $Content.Packages[$id]
    if (-not $p) { throw "targeting package '$id' does not exist" }
    $p
}

function Get-EpsTgtDimensionValue {
    # PURE: the value object of a dimension, by value id (or $null)
    param([Parameter(Mandatory)]$Package, [Parameter(Mandatory)][string]$DimensionId, [AllowEmptyString()][string]$ValueId)
    $d = $Package.Dims[$DimensionId]; if (-not $d) { return $null }
    foreach ($dv in $d.values) { if ($dv -and "$($dv.id)" -eq $ValueId) { return $dv } }   # a plain loop: asked thousands of times for one page
    $null
}

function Get-EpsTgtDefaultValue {
    param([Parameter(Mandatory)]$Dimension)
    foreach ($dv in $Dimension.values) { if ($dv.default) { return $dv } }
    $null
}

# ===================================================================================================== naming =====
function ConvertTo-EpsTgtSpec {
    # PURE: a definition -> the full slot/dimension spec (dimension id -> value id) the name is built from
    param([Parameter(Mandatory)]$Definition, [Parameter(Mandatory)]$Package, [string]$GroupType)
    $s = [ordered]@{}
    if ($Definition.dims -is [System.Collections.IDictionary]) { foreach ($k in @($Definition.dims.Keys)) { $s[$k] = "$($Definition.dims[$k])" } }
    elseif ($Definition.dims) { foreach ($p in @($Definition.dims.PSObject.Properties)) { $s[$p.Name] = "$($p.Value)" } }
    if ($Definition.policyRef -and -not $s.Contains('PolicyRef')) { $s.PolicyRef = "$($Definition.policyRef)" }
    if ($Definition.lifecycle) { $s.Lifecycle = "$($Definition.lifecycle)" }
    if ($Definition.role) { $s.Role = "$($Definition.role)" }
    if ($GroupType) { $s.GroupType = $GroupType }
    $s
}

function Get-EpsTgtOrderNames {
    # PURE. NAME-ORDER-1: each definition with a policy number -> "<id>|<type>" -> @{ Old (the policy number first); New (who it is for first) }, where the two differ.
    # Worked out once per content (the content is the same object until its version changes): the Groups page asks on every read
    param([Parameter(Mandatory)]$Content)
    if ($script:EpsTgtOrderMemo -and [object]::ReferenceEquals($script:EpsTgtOrderMemo.Content, $Content)) { return $script:EpsTgtOrderMemo.Map }
    $map = @{}
    foreach ($d in @($Content.Definitions.Values | Where-Object { "$($_.policyRef)" -and "$($_.id)" -notlike 'BreakGlassAccounts*' })) {
        $pk = $Content.Packages["$($d.package)"]; if (-not $pk -or -not "$($pk.Raw.policyRefAfter)") { continue }
        foreach ($t in 'Dynamic', 'Assigned') { try { $o = "$(ConvertTo-EpsTgtName -Definition $d -GroupType $t -Package $pk -PolicyFirst)"; $n = "$(ConvertTo-EpsTgtName -Definition $d -GroupType $t -Package $pk)"; if ($o -cne $n) { $map["$($d.id)|$t"] = @{ Old = $o; New = $n } } } catch { } }
    }
    $script:EpsTgtOrderMemo = @{ Content = $Content; Map = $map }
    $map
}

function ConvertTo-EpsTgtName {
    <# PURE. Builds a group name from a definition (or a -Spec of dimension id -> value id) and the package template. An
       empty token (Prod, Include, a dimension not shown) is left out with its separator. Throws on a value the
       dictionary does not have. -GroupType Dynamic | Assigned. The name starts with the package's TARGET prefix (owner 2026-12-06:
       "default prefix is eps-": EPS_Entra_CA_..., EPS_Intune_...), with the prefix slots the spec asks for (an SSPR definition ->
       EPS_Entra_SSPR_; Get-EpsTgtBuildPrefix); -Prefix overrides the target. Every name is built with "_" only - a v1 "-" in a token
       or a policy scope becomes "_", and a name that still holds one is refused (Test-EpsTgtNamePart; owner 2026-12-06: "dash doesnt
       work for all things inside intune" / "maybe we should make it with underscore also for ca"). #>
    param($Definition, $Spec, [string]$GroupType, $Package, $Content, [string]$Prefix,
          [switch]$PolicyFirst)   # NAME-ORDER-1: the name of before 2.1.149, the policy number before who it is for
    if (-not $Package) { $Package = if ($Definition) { $Definition.package } else { $Spec.Package } }
    $pk = Get-EpsTgtPackageObject -Package $Package -Content $Content
    if ($Definition) { $Spec = ConvertTo-EpsTgtSpec -Definition $Definition -Package $pk -GroupType $GroupType } elseif ($GroupType) { $cp = [ordered]@{}; foreach ($k in @($Spec.Keys)) { $cp[$k] = $Spec[$k] }; $cp.GroupType = $GroupType; $Spec = $cp }
    $parts = [System.Collections.Generic.List[string]]::new()
    $tokOf = { param($dim, $valueId)
        if ($dim.freeText) { return "$valueId" }
        if ($dim.pattern) { return "$valueId" }
        # 2.1.159: a value's token is looked up by its id, listed once per dimension of a package object - this runs for every part of every name
        $tix = $nameMemo.Tok["$($dim.id)"]
        if (-not $tix -or -not [object]::ReferenceEquals($tix.Dim, $dim)) { $tix = @{ Dim = $dim; Map = @{} }; foreach ($vx in $dim.values) { if ($vx -and -not $tix.Map.ContainsKey("$($vx.id)")) { $tix.Map["$($vx.id)"] = "$($vx.token)" } }; $nameMemo.Tok["$($dim.id)"] = $tix }
        if (-not $tix.Map.ContainsKey("$valueId")) { throw "'$valueId' is not a value of $($pk.Id) dimension '$($dim.id)'" }
        $tix.Map["$valueId"] }
    if (-not $script:EpsTgtNameMemo -or -not [object]::ReferenceEquals($script:EpsTgtNameMemo.Package, $pk)) {
        $script:EpsTgtNameMemo = @{ Package = $pk; Prefix = @{}; Tok = @{}; Dims = @($pk.Dims.Values | Where-Object { "$($_.slot)" -eq 'Dimensions' } | Sort-Object { [int]$_.position }) } }
    $nameMemo = $script:EpsTgtNameMemo
    $usePx = @($pk.PrefixSlots).Count -and ($Prefix -or "$($pk.TargetPrefix)")
    # NAME-ORDER-1 (owner 2026-12-17): the policy number stands after who the group is for (the package's policyRefAfter), when the name has both
    $refAfter = if ($PolicyFirst) { '' } else { "$($pk.Raw.policyRefAfter)" }; $refTok = ''
    if ($refAfter -and $Spec.Contains($refAfter) -and "$($Spec[$refAfter])" -and $pk.Dims[$refAfter] -and $pk.SlotDim['PolicyRef']) { $refTok = "$($Spec["$($pk.SlotDim['PolicyRef'].id)"])" }
    foreach ($slot in $pk.Slots) {
        if ($refTok -and $slot -eq 'PolicyRef') { continue }
        if ($usePx -and $slot -in @($pk.PrefixSlots)) { continue }   # the prefix stands for these slots
        if ($slot -eq 'Dimensions') {
            foreach ($d in $nameMemo.Dims) {
                if (-not $Spec.Contains("$($d.id)")) { continue }
                if ($d.shownInName -eq $false) { continue }
                $t = & $tokOf $d $Spec["$($d.id)"]; if ("$t") { $parts.Add("$t") }
                if ($refTok -and "$($d.id)" -eq $refAfter) { $parts.Add($refTok) }
            }
            continue
        }
        $d = $pk.SlotDim[$slot]; if (-not $d) { continue }
        $val = $Spec["$($d.id)"]
        if (-not "$val") { $dv = Get-EpsTgtDefaultValue -Dimension $d; if ($dv) { $val = "$($dv.id)" } elseif ($d.optional) { continue } else { throw "the $($pk.Id) name needs a $slot" } }
        if ($d.shownInName -eq $false) { continue }
        $t = & $tokOf $d $val; if ("$t") { $parts.Add("$t") }
    }
    $name = $parts -join $pk.Separator
    if ($usePx) {
        # the prefix slots must still be values of their dimensions (a wrong Product is refused as before)
        foreach ($sl in @($pk.PrefixSlots)) { $d = $pk.SlotDim[$sl]; if ($d -and $Spec.Contains("$($d.id)") -and "$($Spec["$($d.id)"])") { [void](& $tokOf $d $Spec["$($d.id)"]) } }
        # 2.1.159: the prefix is the same for every name with the same values in the prefix slots - worked out once per package object

        $pmk = "$Prefix|$(@(foreach ($sl in @($pk.PrefixSlots)) { $d = $pk.SlotDim[$sl]; if ($d) { "$($Spec["$($d.id)"])" } }) -join '|')"
        if (-not $nameMemo.Prefix.ContainsKey($pmk)) { $nameMemo.Prefix[$pmk] = Get-EpsTgtBuildPrefix -Package $pk -Spec $Spec -Prefix $Prefix }
        $name = $nameMemo.Prefix[$pmk] + $name
    }
    # every name EPS builds uses '_' only (owner 2026-12-06): a v1 '-' in a token or a policy scope becomes the separator; what still
    # holds a '-' is refused (Test-EpsTgtNamePart)
    foreach ($a in @($pk.Alt)) { if ("$a") { $name = $name.Replace("$a", $pk.Separator) } }
    $chk = Test-EpsTgtNamePart -Text $name
    if (-not $chk.Ok) { throw "the $($pk.Id) name '$name' is refused: $($chk.Reason)" }
    $name
}

function Test-EpsTgtNamePart {
    <# PURE: the ONE check for every text that shapes a group name EPS builds - a name, the package separator, a template, a value token,
       a target prefix, a proposal's name parts (owner 2026-12-06: "update the docs of why and limit the dash in the naming"). A '-' is
       refused. -> @{ Ok; Reason } #>
    param([AllowEmptyString()][string]$Text)
    if ("$Text".Contains('-')) { return @{ Ok = $false; Reason = 'Use _ instead of - : Intune refuses - in Autopilot profile names, which device groups match on' } }
    @{ Ok = $true; Reason = '' }
}

function Test-EpsTgtContentNames {
    <# PURE: the name parts of a content (shipped or the customer's copy) against Test-EpsTgtNamePart - each package's separator and
       template as written, and every dimension value's token (its aliases are the v1 spellings the parser still reads, never built).
       -> @('CA value Persona/Users-Internal: token ''Users-Internal'' - <reason>', ...) - empty = clean #>
    param([Parameter(Mandatory)]$Content)
    @(foreach ($pk in @($Content.Packages.Values)) {
        $raw = $pk.Raw
        foreach ($x in @(@{ What = 'separator'; Text = "$($raw.separator)" }, @{ What = 'template'; Text = "$($raw.template)" })) {
            $r = Test-EpsTgtNamePart -Text $x.Text; if (-not $r.Ok) { "$($pk.Id) $($x.What) '$($x.Text)' - $($r.Reason)" }
        }
        foreach ($d in @($pk.Dims.Values)) { foreach ($v in @($d.values)) {
            $r = Test-EpsTgtNamePart -Text "$($v.token)"; if (-not $r.Ok) { "$($pk.Id) value $($d.id)/$($v.id): token '$($v.token)' - $($r.Reason)" }
        } }
    })
}

function ConvertFrom-EpsTgtName {
    <# PURE. Parses a group name into its dimensions by DICTIONARY match (longest token first; never a split on the
       separator). The template's fixed slots before {Dimensions...} are matched from the left, those after it from the
       right, the rest token by token from the dictionary; a free-text dimension (CA's policy scope) only takes what no
       dictionary value matches, and only when the dimension it requires (PolicyRef) was found. -Package: the package
       id (default: every package of -Content, the first that parses). A package with name prefixes (CA, Intune) first
       matches the LONGEST accepted prefix (Get-EpsTgtPrefixes; case-insensitive; EPS_Intune_ before Intune_, Intune- for
       v1's dashed names) - every accepted prefix maps onto the SAME definition, the prefix is not a dimension; it sets
       the prefix slots (Entra-SSPR- = Product SSPR) and is recorded in Prefix. -> [pscustomobject]@{ Name; PackageId;
       Parsed; Reason; Prefix; Dims (ordered: dimension id -> value id, the slots included); GroupType; Lifecycle; Role;
       PolicyRef; Target; DefinitionId; Unmanaged } #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Name, $Package, $Content)
    if (-not $Content) { $Content = Get-EpsTgtShippedContent }
    $cands = if ($Package) { @(Get-EpsTgtPackageObject -Package $Package -Content $Content) } else { @($Content.Packages.Values) }
    $first = $null
    foreach ($pk in $cands) {
        $r = ConvertFrom-EpsTgtNameIn -Name $Name -Package $pk -Content $Content
        if ($r.Parsed) { return $r }
        if (-not $first -or ($r.Reason -notmatch '^not a ' -and $first.Reason -match '^not a ')) { $first = $r }
    }
    if (-not $first) { $first = [pscustomobject]@{ Name = $Name; PackageId = $null; Parsed = $false; Reason = 'no targeting package'; Prefix = $null; Dims = [ordered]@{}; GroupType = $null; Lifecycle = $null; Role = $null; PolicyRef = $null; Target = $null; DefinitionId = $null; Unmanaged = $true } }
    $first
}

function ConvertFrom-EpsTgtNameIn {
    # PURE: the parse of ONE package (ConvertFrom-EpsTgtName)
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Name, [Parameter(Mandatory)]$Package, $Content)
    $pk = $Package; $sep = $pk.Separator
    $s = ConvertTo-EpsTgtNormalName -Name $Name -Package $pk
    $out = [pscustomobject]@{ Name = $Name; PackageId = $pk.Id; Parsed = $false; Reason = ''; Prefix = $null; Dims = [ordered]@{}; GroupType = $null; Lifecycle = $null; Role = $null; PolicyRef = $null; Target = $null; DefinitionId = $null; Unmanaged = $true }
    $fail = { param($why) $out.Reason = $why; $out }
    $ci = [StringComparison]::OrdinalIgnoreCase
    $bound = { param($p) $p -ge $s.Length -or $s[$p] -eq $sep[0] }
    $tokensOf = { param($dim) @(foreach ($v in @($dim.values)) { foreach ($t in @(@($v.token) + @($v.aliases))) { if ("$t") { [pscustomobject]@{ Value = "$($v.id)"; Token = (ConvertTo-EpsTgtNormalName -Name "$t" -Package $pk) } } } }) | Sort-Object { $_.Token.Length } -Descending }
    $di = [array]::IndexOf([string[]]$pk.Slots, 'Dimensions')
    $left = if ($di -ge 0) { @($pk.Slots[0..($di - 1)] | Where-Object { $_ }) } else { @($pk.Slots) }
    if ($di -eq 0) { $left = @() }
    $right = if ($di -ge 0 -and $di -lt $pk.Slots.Count - 1) { @($pk.Slots[($di + 1)..($pk.Slots.Count - 1)]) } else { @() }
    $pos = 0; $end = $s.Length
    $named = 0   # tokens read beyond the fixed prefix / product / group type (a bare 'Entra-CA-Dynamic' names nothing)
    if (@($pk.Prefixes).Count -and @($pk.PrefixSlots).Count) {
        # the accepted name prefix (longest first) stands for the prefix slots: Entra-CA- and EPS_Entra_CA_ are the same name space
        $pm = Get-EpsTgtPrefixMatch -Name $Name -Package $pk
        if (-not $pm) { return (& $fail "not a $($pk.Id) name: it does not start with an accepted prefix ($(@($pk.Prefixes | ForEach-Object { $_.Prefix }) -join ', '))") }
        $out.Prefix = $pm.Prefix
        foreach ($k in @($pm.Values.Keys)) { $out.Dims[$k] = $pm.Values[$k] }
        $pos = [math]::Min($end, $pm.Prefix.Length)
        $left = @($left | Where-Object { $_ -notin @($pk.PrefixSlots) })
    }
    foreach ($slot in $left) {
        $d = $pk.SlotDim[$slot]; if (-not $d) { continue }
        $hit = $null
        if ($d.pattern) {
            $m = [regex]::Match($s.Substring($pos, $end - $pos), "^(?:$($d.pattern))", 'IgnoreCase')
            if ($m.Success -and (& $bound ($pos + $m.Length))) { $hit = [pscustomobject]@{ Value = $m.Value.ToUpperInvariant(); Token = $m.Value } }
        } else {
            foreach ($t in (& $tokensOf $d)) { if ($pos + $t.Token.Length -le $end -and [string]::Compare($s, $pos, $t.Token, 0, $t.Token.Length, $ci) -eq 0 -and (& $bound ($pos + $t.Token.Length))) { $hit = $t; break } }
        }
        if ($hit) { $out.Dims["$($d.id)"] = $hit.Value; $pos = [math]::Min($end, $pos + $hit.Token.Length + 1); if ($slot -notin 'Prefix', 'Product') { $named++ }; continue }
        $dv = Get-EpsTgtDefaultValue -Dimension $d
        if ($dv -and -not "$($dv.token)") { $out.Dims["$($d.id)"] = "$($dv.id)"; continue }
        if ($d.optional) { continue }
        return (& $fail "not a $($pk.Id) name: no $slot at '$($s.Substring($pos, [math]::Min(40, $end - $pos)))'")
    }
    for ($i = $right.Count - 1; $i -ge 0; $i--) {
        $slot = $right[$i]; $d = $pk.SlotDim[$slot]; if (-not $d) { continue }
        $hit = $null
        foreach ($t in (& $tokensOf $d)) {
            $st = $end - $t.Token.Length
            if ($st -ge $pos -and [string]::Compare($s, $st, $t.Token, 0, $t.Token.Length, $ci) -eq 0 -and ($st -eq $pos -or $s[$st - 1] -eq $sep[0])) { $hit = $t; break }
        }
        if ($hit) { $out.Dims["$($d.id)"] = $hit.Value; $end = [math]::Max($pos, $end - $hit.Token.Length - 1); if ($slot -ne 'GroupType') { $named++ }; continue }
        $dv = Get-EpsTgtDefaultValue -Dimension $d
        if ($dv -and -not "$($dv.token)") { $out.Dims["$($d.id)"] = "$($dv.id)"; continue }
        if ($d.optional) { continue }
        return (& $fail "no $slot at the end of the name (expected $(@($d.values | Where-Object { "$($_.token)" } | ForEach-Object { "$($_.token)" }) -join ' / '))")
    }
    # the middle: dictionary tokens, longest first; free text only where no value matches
    $free = @($pk.Dims.Values | Where-Object { $_.freeText })
    $freeOpen = $null
    while ($pos -lt $end) {
        $hit = $null
        foreach ($t in $pk.Tokens) {
            if ($out.Dims.Contains($t.Dim)) { continue }
            # 2.1.152: a dimension only one product uses (the registration Level) is read only in that product's names - its words (MFA) stay free text elsewhere
            $rq = "$($pk.Dims[$t.Dim].requiresProduct)"; if ($rq -and "$($out.Dims['Product'])" -ne $rq) { continue }
            $L = $t.Token.Length
            if ($pos + $L -le $end -and [string]::Compare($s, $pos, $t.Token, 0, $L, $ci) -eq 0 -and ($pos + $L -eq $end -or $s[$pos + $L] -eq $sep[0])) { $hit = $t; break }
        }
        if ($hit) { $out.Dims[$hit.Dim] = $hit.Value; $pos = [math]::Min($end, $pos + $hit.Token.Length + 1); $freeOpen = $null; $named++; continue }
        # NAME-ORDER-1: the policy number right after who the group is for
        $rd = if ("$($pk.Raw.policyRefAfter)") { $pk.SlotDim['PolicyRef'] }
        if ($rd -and $rd.pattern -and -not $out.Dims.Contains("$($rd.id)") -and $out.Dims.Contains("$($pk.Raw.policyRefAfter)")) {
            $rm = [regex]::Match($s.Substring($pos, $end - $pos), "^(?:$($rd.pattern))", 'IgnoreCase')
            if ($rm.Success -and ($pos + $rm.Length -eq $end -or $s[$pos + $rm.Length] -eq $sep[0])) { $out.Dims["$($rd.id)"] = $rm.Value.ToUpperInvariant(); $pos = [math]::Min($end, $pos + $rm.Length + 1); $freeOpen = $null; $named++; continue }
        }
        $nx = $s.IndexOf($sep, $pos); if ($nx -lt 0 -or $nx -gt $end) { $nx = $end }
        $word = $s.Substring($pos, $nx - $pos)
        $f = @($free | Where-Object { (-not $_.requires -or $out.Dims.Contains("$($_.requires)")) -and (-not $out.Dims.Contains("$($_.id)") -or $freeOpen -eq "$($_.id)") })[0]
        if (-not $f) { return (& $fail "'$word' is not in the $($pk.Id) dictionary") }
        $fid = "$($f.id)"
        $out.Dims[$fid] = if ($out.Dims.Contains($fid)) { "$($out.Dims[$fid])$sep$word" } else { $word }
        $freeOpen = $fid; $pos = [math]::Min($end, $nx + 1); $named++
    }
    # a bare prefix + group type ('Entra-CA-Dynamic', 'Intune_Assigned') is not a targeting name: it names nothing
    if (-not $named) { return (& $fail "not a $($pk.Id) name: only the prefix and the group type - no target, dimension, lifecycle or role") }
    $out.Parsed = $true; $out.Unmanaged = $false
    $out.GroupType = $out.Dims['GroupType']; $out.Lifecycle = $out.Dims['Lifecycle']; $out.Role = $out.Dims['Role']; $out.PolicyRef = $out.Dims['PolicyRef']
    $tdim = @($pk.Dims.Values | Where-Object { "$($_.id)" -eq 'Target' })[0]
    if ($tdim -and $out.Dims.Contains('Target')) { $tv = @($tdim.values | Where-Object { "$($_.id)" -eq "$($out.Dims['Target'])" })[0]; if ($tv.target) { $out.Target = "$($tv.target)" } }
    if (-not $out.Target) { $out.Target = if ($out.Dims.Contains('Persona')) { 'User' } elseif (@($pk.Dims.Values | Where-Object { "$($_.appliesTo)" -eq 'Device' -and "$($_.slot)" -eq 'Dimensions' -and $out.Dims.Contains("$($_.id)") }).Count) { 'Device' } else { 'User' } }
    # the definition: the name index first (designed + built names), else the name rebuilt from what was parsed
    if ($Content) {
        $nix = Get-EpsTgtNameIndex -Content $Content
        $hitDef = $nix[(Get-EpsTgtNameKey -Name $Name -Package $pk)]
        if (-not $hitDef) { try { $rb = ConvertTo-EpsTgtName -Spec $out.Dims -Package $pk; $hitDef = $nix[(Get-EpsTgtNameKey -Name $rb -Package $pk)] } catch { } }
        if ($hitDef) { $out.DefinitionId = $hitDef.Id }
    }
    $out
}

function Get-EpsTgtDefinitionDims {
    # PURE: a definition's dims as an ordered dictionary (dimension id -> value id), the slots included (for comparisons)
    param([Parameter(Mandatory)]$Definition, [string]$GroupType)
    $pk = Get-EpsTgtPackageObject -Package "$($Definition.package)"
    $s = ConvertTo-EpsTgtSpec -Definition $Definition -Package $pk -GroupType $GroupType
    foreach ($slot in $pk.Slots) { $d = $pk.SlotDim[$slot]; if ($d -and -not $s.Contains("$($d.id)")) { $dv = Get-EpsTgtDefaultValue -Dimension $d; if ($dv) { $s["$($d.id)"] = "$($dv.id)" } } }
    $s
}

function Get-EpsTgtStandardName {
    <# PURE. 2.1.110 TGT-USED-IS-MANAGED-1: the standard name proposed for a group whose name does not parse - the package's target prefix, the
       words of its own name (its accepted prefix and its type / exclude words taken off, '-' as the package separator), the role's
       token (Excluded) and the group type. Proposed ONLY when the result parses as a name of the package. -> @{ Ok; Name; Reason } #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)]$Package, [string]$Role, [string]$GroupType, $Content)
    $pk = $Package; $sep = "$($pk.Separator)"; if (-not $sep) { $sep = '_' }
    $pm = if (@($pk.Prefixes).Count) { Get-EpsTgtPrefixMatch -Name $Name -Package $pk }
    $rest = if ($pm) { $Name.Substring([math]::Min($Name.Length, $pm.Prefix.Length)) } else { $Name }
    $tokOf = { param($dim, $val) $d = $pk.Dims[$dim]; $v = if ($d) { @($d.values | Where-Object { "$($_.id)" -eq $val })[0] }; if ($v -and "$($v.token)") { "$($v.token)" } elseif ($v) { '' } else { $val } }
    $typeTok = & $tokOf 'GroupType' $(if ($GroupType -eq 'Dynamic') { 'Dynamic' } else { 'Assigned' })
    $roleTok = if ($Role -eq 'Exclude') { & $tokOf 'Role' 'Exclude' } else { '' }
    $drop = @('Dynamic', 'Assigned', 'Excluded', 'Exclude', $typeTok, $roleTok) | Where-Object { $_ }
    $words = @($rest -split '[-_\s]+' | Where-Object { $_ -and $_ -notin $drop })
    if (-not $words.Count) { return @{ Ok = $false; Name = ''; Reason = 'the name has no words of its own to keep' } }
    $px = if ("$($pk.TargetPrefix)") { "$($pk.TargetPrefix)" } elseif ($pm) { "$($pm.Prefix)" -replace '-', $sep } else { '' }
    $new = $px + (@(@($words) + @($roleTok, $typeTok | Where-Object { $_ })) -join $sep)
    $np = Test-EpsTgtNamePart -Text $new; if (-not $np.Ok) { return @{ Ok = $false; Name = $new; Reason = $np.Reason } }
    $p = ConvertFrom-EpsTgtName -Name $new -Package $pk -Content $Content
    if (-not $p.Parsed) { return @{ Ok = $false; Name = $new; Reason = "no standard name could be worked out ($($p.Reason)) - type one that follows the $($pk.Id) naming" } }
    @{ Ok = $true; Name = $new; Reason = '' }
}

function Test-EpsTgtNameLimits {
    # PURE (spec: unique and within Entra's limits before a group is created): displayName <= 256, mailNickname <= 64
    param([Parameter(Mandatory)][string]$Name, [string[]]$Existing = @())
    $why = [System.Collections.Generic.List[string]]::new()
    if ($Name.Length -gt 256) { $why.Add("the name is $($Name.Length) characters (Entra allows 256)") }
    $nick = ($Name -replace '[^A-Za-z0-9_\-\.]', '')
    if ($nick.Length -gt 64) { $nick = $nick.Substring(0, 50) + '-' + ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Name))).Replace('-', '').Substring(0, 8)).ToLowerInvariant() }
    if (@($Existing | Where-Object { "$_" -ieq $Name }).Count) { $why.Add('a group with this name exists') }
    [pscustomobject]@{ Ok = -not $why.Count; Reasons = @($why); MailNickname = $nick }
}

# ================================================================================================ rule trees =====
# A tree node is a hashtable: @{ t = 'and' | 'or'; items = @(...) } | @{ t = 'not'; item = ... } |
# @{ t = 'cmp'; attr = 'user.extensionAttribute6'; op = '-in'; value = <string | bool | $null | array> } |
# @{ t = 'any' | 'all'; attr = 'device.devicePhysicalIds'; inner = <cmp on '_' / 'group.objectId'> }

function New-EpsTgtCmp { param([string]$Attr, [string]$Op, $Value) @{ t = 'cmp'; attr = $Attr; op = $Op; value = $Value } }
function New-EpsTgtAnd { param([object[]]$Items) $i = @($Items | Where-Object { $null -ne $_ }); if ($i.Count -eq 1) { return $i[0] }; @{ t = 'and'; items = $i } }
function New-EpsTgtOr { param([object[]]$Items) $i = @($Items | Where-Object { $null -ne $_ }); if ($i.Count -eq 1) { return $i[0] }; @{ t = 'or'; items = $i } }
function New-EpsTgtValueCmp {
    # one attribute against one or more values: -eq for one, -in for several
    param([string]$Attr, [object[]]$Values)
    $v = @($Values)
    if ($v.Count -eq 1) { New-EpsTgtCmp $Attr '-eq' $v[0] } else { New-EpsTgtCmp $Attr '-in' $v }
}

function Test-EpsTgtHandOnly {
    # PURE. Nobody is expected in this definition's group by attributes (New-EpsTgtFilter gives none): a person fills it. A filter that cannot be made = $false.
    # 2.1.159: worked out once per definition of a content, as Get-EpsTgtPurposeText
    param([Parameter(Mandatory)]$Definition, [Parameter(Mandatory)]$Content)
    $own = [object]::ReferenceEquals($Content.Definitions["$($Definition.id)"], $Definition)
    if ($own) {
        if (-not $script:EpsTgtHandMemo -or -not [object]::ReferenceEquals($script:EpsTgtHandMemo.Content, $Content)) { $script:EpsTgtHandMemo = @{ Content = $Content; Map = @{} } }
        if ($script:EpsTgtHandMemo.Map.ContainsKey("$($Definition.id)")) { return $script:EpsTgtHandMemo.Map["$($Definition.id)"] }
    }
    $no = [bool]$(try { $null -eq (New-EpsTgtFilter -Definition $Definition -Stage 'Pilot1' -Content $Content) } catch { $false })
    if ($own) { $script:EpsTgtHandMemo.Map["$($Definition.id)"] = $no }
    $no
}
function New-EpsTgtFilter {
    <# PURE. THE GENERATOR: a definition -> ONE expression tree. The same tree is the EPS filter (Test-EpsTgtMember) and,
       rendered, the Entra dynamic rule (ConvertTo-EpsTgtRuleText) - one source (spec). Returns $null for a definition
       with no rule (a Manual group with no lifecycle: nobody is expected by attributes).
       -Stage: for the per-stage widened Pilot group (Initial / Pilot1 / Pilot2 / Pilot3; default Pilot1). #>
    param([Parameter(Mandatory)]$Definition, $Package, [string]$Stage = 'Pilot1', $Content)
    $pk = Get-EpsTgtPackageObject -Package $(if ($Package) { $Package } else { "$($Definition.package)" }) -Content $Content
    # 2.1.135 e8f81315 A: the persona's -in values with the real non-managed tag values ONLY once this install approved them
    $nmOn = [bool]($Content -and $Content.NonManagedApproved)
    $nmVals = { param($dimId, $vals) if ($nmOn -and "$dimId" -eq 'Persona') { @(ConvertTo-EpsTgtNonManagedValues -Values @($vals)) } else { @($vals) } }
    if ("$($Definition.fixedRule)".Trim()) { return (ConvertFrom-EpsTgtRule -Rule "$($Definition.fixedRule)") }
    $spec = ConvertTo-EpsTgtSpec -Definition $Definition -Package $pk
    $target = if ("$($Definition.target)" -eq 'Device') { 'Device' } else { 'User' }
    $basis = "$($Definition.basis)"; if (-not $basis) { $basis = 'attributes' }
    $lc = "$($Definition.lifecycle)"; $lcDim = $pk.Dims['Lifecycle']
    $lcVal = if ($lcDim) { @($lcDim.values | Where-Object { "$($_.id)" -eq $lc })[0] }
    $pilot = $lcVal -and ($lcVal.stage -or ([int]$lcVal.ring -ge 1 -and [int]$lcVal.ring -le 3))
    # a Manual group (hand-picked: exclusions, pilot picks) outside a pilot ring expects nobody by attributes - EPS only reports it
    if (($basis -eq 'none' -or "$($Definition.assignmentMode)" -eq 'Manual') -and -not $pilot) { return $null }
    $items = [System.Collections.Generic.List[object]]::new()
    $personaVal = if ($spec.Contains('Persona')) { Get-EpsTgtDimensionValue -Package $pk -DimensionId 'Persona' -ValueId $spec['Persona'] }
    # the base clauses (accountEnabled) unless the definition or its persona says not
    $useBase = $Definition.base -ne $false -and -not ($personaVal -and $personaVal.requireEnabled -eq $false)
    if ($useBase -and $pk.Raw.baseClauses -and $pk.Raw.baseClauses.$target) { foreach ($b in @($pk.Raw.baseClauses.$target)) { $items.Add((New-EpsTgtCmp "$($b.attr)" "$($b.op)" $b.value)) } }
    $absorbed = @{}
    foreach ($d in @($pk.Dims.Values | Where-Object { $_.compose -and $spec.Contains("$($_.id)") })) { foreach ($a in @($d.absorbs)) { $absorbed["$a"] = $true } }
    if ($pilot) {
        # pilot rings read the lifecycle tag: <persona classification>_Req_<method>_PilotN (v1 ext8) - persona = startsWith,
        # the ring = contains "_pilotN", CUMULATIVE (owner 2026-12-06: pilot2 includes pilot1)
        $lcAttr = "$($pk.Raw.lifecycleAttribute)"
        if ($personaVal -and @($personaVal.matchValues).Count -and -not $personaVal.attr) {
            $items.Add((New-EpsTgtOr @(foreach ($mv in @($personaVal.matchValues)) { New-EpsTgtCmp $lcAttr '-startsWith' "$mv" })))
        }
        $n = if ($lcVal.stage) { switch ($Stage) { 'Pilot3' { 3 } 'Pilot2' { 2 } default { 1 } } } else { [int]$lcVal.ring }
        $rings = @($lcDim.values | Where-Object { [int]$_.ring -ge 1 -and [int]$_.ring -le $n } | Sort-Object { [int]$_.ring })
        $items.Add((New-EpsTgtOr @(foreach ($r in $rings) { foreach ($mv in @($r.matchValues)) { New-EpsTgtCmp $lcAttr '-contains' "$mv" } })))
        return (New-EpsTgtAnd @($items))
    }
    if ($basis -eq 'profile') {
        $toks = @($pk.Dims.Values | Where-Object { "$($_.operator)" -eq 'token' -and $spec.Contains("$($_.id)") } | Sort-Object { [int]$_.profileOrder })
        $attrs = @(if ($Definition.profileAttributes) { @($Definition.profileAttributes) } else { @($pk.Raw.profileAttributes) })
        $match = "$($Definition.match)"; if (-not $match) { $match = 'contains' }
        $joined = (@(foreach ($d in $toks) { "$((Get-EpsTgtDimensionValue -Package $pk -DimensionId "$($d.id)" -ValueId $spec["$($d.id)"]).token)" }) -join '_')
        $per = @(foreach ($a in $attrs) {
            switch ($match) {
                'exact' { New-EpsTgtCmp $a '-eq' $joined }
                'prefix' { New-EpsTgtCmp $a '-startsWith' $joined }
                default { New-EpsTgtAnd @(foreach ($d in $toks) { New-EpsTgtAnchoredCmp -Attr $a -Dimension $d -Token "$((Get-EpsTgtDimensionValue -Package $pk -DimensionId "$($d.id)" -ValueId $spec["$($d.id)"]).token)" }) }
            } })
        if ($per.Count) { $items.Add((New-EpsTgtOr $per)) }
        if ($Definition.osAttribute -and $spec.Contains('OS')) { $ov = Get-EpsTgtDimensionValue -Package $pk -DimensionId 'OS' -ValueId $spec['OS']; foreach ($k in @($ov.attr.PSObject.Properties)) { $items.Add((New-EpsTgtValueCmp $k.Name @($k.Value))) } }
    }
    # attribute dimensions (both bases): a composed dimension (CA Method on ext7 = {Persona}_{Source}_{Method}) absorbs its parts
    # 2.1.99 TGT-RULE-BUILDER-1 (owner 2026-12-07: "the logic must be configrable like with a configurator where i can finetune the
    # conditions basedon the chosen dimensions with contains, equal, etc"): a definition's conditions.<dimension> = { op, values }
    # OVERRIDES the dimension's default operator (and, with values, its match values) - the same tree gives the Entra rule and
    # EPS's own evaluation. A dimension with a condition and no value in the name is a condition only (not in the name).
    foreach ($d in @($pk.Dims.Values | Where-Object { "$($_.slot)" -eq 'Dimensions' -and -not $_.freeText -and ($spec.Contains("$($_.id)") -or (Get-EpsTgtDefCondition -Definition $Definition -DimensionId "$($_.id)")) } | Sort-Object { [int]$_.position })) {
        if ($absorbed["$($d.id)"]) { continue }
        if ($basis -eq 'profile' -and "$($d.operator)" -eq 'token') { continue }
        $cond = Get-EpsTgtDefCondition -Definition $Definition -DimensionId "$($d.id)"
        $v = if ($spec.Contains("$($d.id)")) { Get-EpsTgtDimensionValue -Package $pk -DimensionId "$($d.id)" -ValueId $spec["$($d.id)"] }
        if ($spec.Contains("$($d.id)") -and -not $v) { throw "'$($spec["$($d.id)"])' is not a value of $($pk.Id) dimension '$($d.id)'" }
        if ($cond -and "$($d.sourceAttribute)" -and "$($d.operator)" -ne 'token' -and -not ($v -and $v.attr)) {
            $dflt = @(if ($v -and $d.compose) { $null } elseif ($v) { @(& $nmVals "$($d.id)" @($v.matchValues)) })
            if ($v -and $d.compose) {
                # the composed values as the default path builds them (below), then the operator / values of the condition
                $pv0 = $personaVal; $bm0 = if ($pv0 -and $pv0.byMethod) { $pv0.byMethod."$($v.id)" }
                $dflt = [System.Collections.Generic.List[string]]::new()
                if ($bm0) { foreach ($x in @($bm0)) { $dflt.Add("$x") } }
                else {
                    $srcs0 = if ($spec.Contains('Source')) { @(Get-EpsTgtDimensionValue -Package $pk -DimensionId 'Source' -ValueId $spec['Source']) } elseif ($pk.Dims['Source']) { @($pk.Dims['Source'].values) } else { @() }
                    foreach ($p0 in @(if ($pv0) { @($pv0.matchValues) } else { @() })) { foreach ($sv0 in $srcs0) { foreach ($mv0 in @($v.matchValues)) { $dflt.Add(("$($d.compose)" -replace '\{Persona\}', "$p0" -replace '\{Source\}', "$(@($sv0.matchValues)[0])" -replace '\{Method\}', "$mv0")) } } }
                }
                $dflt = @($dflt)
            }
            $use = if (@($cond.Values).Count) { @($cond.Values) } else { @($dflt) }
            $cl = New-EpsTgtOpClause -Attr "$($d.sourceAttribute)" -Op $cond.Op -Values $use
            if ($cl) { $items.Add($cl) }
            continue
        }
        if (-not $v) { continue }   # a condition on a dimension that cannot take one (validation says why) adds nothing
        if ($d.compose) {
            $vals = [System.Collections.Generic.List[string]]::new()
            $pv = $personaVal
            $bm = if ($pv -and $pv.byMethod) { $pv.byMethod."$($v.id)" }
            if ($bm) { foreach ($x in @($bm)) { $vals.Add("$x") } }
            else {
                $srcDim = $pk.Dims['Source']
                $srcs = if ($spec.Contains('Source')) { @(Get-EpsTgtDimensionValue -Package $pk -DimensionId 'Source' -ValueId $spec['Source']) } elseif ($srcDim) { @($srcDim.values) } else { @() }
                foreach ($p in @(if ($pv) { @($pv.matchValues) } else { @() })) { foreach ($sv in $srcs) { foreach ($mv in @($v.matchValues)) { $vals.Add(("$($d.compose)" -replace '\{Persona\}', "$p" -replace '\{Source\}', "$(@($sv.matchValues)[0])" -replace '\{Method\}', "$mv")) } } }
            }
            if ($vals.Count) { $items.Add((New-EpsTgtValueCmp "$($d.sourceAttribute)" @($vals))) }
            continue
        }
        if ($v.attr) { foreach ($k in @($v.attr.PSObject.Properties)) { $items.Add((New-EpsTgtValueCmp $k.Name @($k.Value))) }; continue }
        if ("$($d.operator)" -eq 'token') { continue }   # a profile token has no meaning on the attribute basis
        if (@($v.matchValues).Count -and "$($d.sourceAttribute)") {
            $op = "$($d.operator)"; if (-not $op) { $op = '-in' }
            if ($op -eq '-in') { $items.Add((New-EpsTgtCmp "$($d.sourceAttribute)" '-in' @(& $nmVals "$($d.id)" @($v.matchValues)))) }
            else { $items.Add((New-EpsTgtOr @(foreach ($mv in @($v.matchValues)) { New-EpsTgtCmp "$($d.sourceAttribute)" $op "$mv" }))) }
        }
    }
    if (-not $items.Count) { return $null }
    New-EpsTgtAnd @($items)
}

# 2.1.99 TGT-RULE-BUILDER-1: the conditions an operator picks per dimension (owner 2026-12-07: "contains, equal, etc"), in plain words
$script:EpsTgtConditionOps = [ordered]@{ '-eq' = 'equals'; '-ne' = 'does not equal'; '-startsWith' = 'starts with'; '-contains' = 'contains'; '-in' = 'is one of'; '-match' = 'matches' }

function Get-EpsTgtDefCondition {
    <# PURE: the condition a definition sets for one dimension (definition.conditions.<dimensionId> = { op, values }) ->
       @{ Op (the canonical operator, or what was given when unknown); Values (non-empty strings); Known } or $null #>
    param($Definition, [Parameter(Mandatory)][string]$DimensionId)
    if (-not $Definition) { return $null }
    $c = $Definition.conditions; if (-not $c) { return $null }
    $x = if ($c -is [System.Collections.IDictionary]) { $c[$DimensionId] } else { $p = $c.PSObject.Properties[$DimensionId]; if ($p) { $p.Value } }
    if ($null -eq $x) { return $null }
    $op = "$(if ($x -is [System.Collections.IDictionary]) { $x['op'] } else { $x.op })".Trim()
    $vals = @(@(if ($x -is [System.Collections.IDictionary]) { $x['values'] } else { $x.values }) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { "$_" })
    $canon = @($script:EpsTgtConditionOps.Keys | Where-Object { $_ -ieq $op })[0]
    @{ Op = $(if ($canon) { $canon } else { $op }); Values = $vals; Known = [bool]$canon }
}

function New-EpsTgtOpClause {
    <# PURE: one attribute, one condition, its values -> a tree node. -eq / -in = one value -eq, several -in; -ne = -ne, several
       -notIn (none of them); -startsWith / -contains / -match = any of the values (or). No value = $null. #>
    param([Parameter(Mandatory)][string]$Attr, [Parameter(Mandatory)][string]$Op, [object[]]$Values = @())
    $v = @($Values | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { "$_" })
    if (-not $v.Count) { return $null }
    switch ($Op) {
        { $_ -in '-eq', '-in' } { return (New-EpsTgtValueCmp $Attr $v) }
        '-ne' { if ($v.Count -eq 1) { return (New-EpsTgtCmp $Attr '-ne' $v[0]) }; return (New-EpsTgtCmp $Attr '-notIn' $v) }
        default { return (New-EpsTgtOr @(foreach ($x in $v) { New-EpsTgtCmp $Attr $Op $x })) }
    }
}

function New-EpsTgtAnchoredCmp {
    <# PURE (item 4): a delimiter-anchored profile token match - '_Tier2_' in the middle; at the left edge 'Physical_'
       (-startsWith); a token that may END the profile string (Tier, Language: 'Physical_ENT_iOS_Client_Tier2') is
       anchored on the left only ('_Tier2'), which is why a value that is a substring of another is refused. #>
    param([string]$Attr, $Dimension, [string]$Token)
    switch ("$($Dimension.edge)") {
        'left' { New-EpsTgtCmp $Attr '-startsWith' "$($Token)_" }
        'right' { New-EpsTgtCmp $Attr '-contains' "_$Token" }
        default { New-EpsTgtCmp $Attr '-contains' "_$($Token)_" }
    }
}

function Test-EpsTgtAnchoredValues {
    <# PURE (item 4): the values of each anchored (token) dimension - and a -NewToken being added - must not be a substring
       of another value of the SAME dimension (Tier2 vs Tier20), aliases included. -> @{ Ok; Conflicts = @('Dim: a in b') } #>
    param([Parameter(Mandatory)]$Package, [string]$DimensionId, [string]$NewToken)
    $pk = Get-EpsTgtPackageObject -Package $Package
    $bad = [System.Collections.Generic.List[string]]::new()
    foreach ($d in @($pk.Dims.Values | Where-Object { "$($_.operator)" -eq 'token' -and (-not $DimensionId -or "$($_.id)" -eq $DimensionId) })) {
        $toks = [System.Collections.Generic.List[object]]::new()
        foreach ($v in @($d.values)) { foreach ($t in @(@($v.token) + @($v.aliases))) { if ("$t") { $toks.Add([pscustomobject]@{ V = "$($v.id)"; T = "$t" }) } } }
        if ($NewToken) { $toks.Add([pscustomobject]@{ V = '(new)'; T = $NewToken }) }
        foreach ($a in $toks) { foreach ($b in $toks) {
            if ($a.V -eq $b.V) { continue }
            if ($b.T.IndexOf($a.T, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $bad.Add("$($d.id): '$($a.T)' is part of '$($b.T)'") }
        } }
    }
    @{ Ok = -not $bad.Count; Conflicts = @($bad | Select-Object -Unique) }
}

function ConvertTo-EpsTgtRuleValue {
    param($v)
    if ($null -eq $v) { return 'null' }
    if ($v -is [bool]) { return $(if ($v) { 'true' } else { 'false' }) }
    if ($v -is [int] -or $v -is [long] -or $v -is [double]) { return "$v" }
    '"' + ("$v" -replace '"', '\"') + '"'
}

function ConvertTo-EpsTgtRuleText {
    <# PURE: a tree -> the Entra dynamic membership rule text, '(attr -op value) and ((x) or (y))'. Throws on an EPS-only
       attribute (it has no Entra rule). #>
    param([Parameter(Mandatory)]$Node, [switch]$Inner)
    switch ("$($Node.t)") {
        'cmp' {
            if ("$($Node.attr)" -like 'eps.*') { throw "'$($Node.attr)' is read by EPS only - it has no Entra dynamic rule" }
            $val = if ($Node.op -in '-in', '-notIn') { '[' + (@(@($Node.value) | ForEach-Object { ConvertTo-EpsTgtRuleValue $_ }) -join ',') + ']' } else { ConvertTo-EpsTgtRuleValue $Node.value }
            $txt = "$($Node.attr) $($Node.op) $val"
            if ($Inner) { return $txt }
            return "($txt)"
        }
        'and' { return (@($Node.items | ForEach-Object { $x = ConvertTo-EpsTgtRuleText -Node $_; if ($_.t -in 'and', 'or') { "($x)" } else { $x } }) -join ' and ') }
        'or' { return (@($Node.items | ForEach-Object { $x = ConvertTo-EpsTgtRuleText -Node $_; if ($_.t -in 'and', 'or') { "($x)" } else { $x } }) -join ' or ') }
        'not' { $x = ConvertTo-EpsTgtRuleText -Node $Node.item; return "not ($x)" }
        { $_ -in 'any', 'all' } { return "($($Node.attr) -$($Node.t) ($(ConvertTo-EpsTgtRuleText -Node $Node.inner -Inner)))" }
    }
    throw "a rule node of kind '$($Node.t)' cannot be written"
}

function ConvertFrom-EpsTgtRule {
    <# PURE: an Entra dynamic membership rule -> a tree (the same shape New-EpsTgtFilter makes). Reads and / -and, or / -or,
       not / -not, brackets, "strings" (\" escaped), [lists], true / false / null, the comparison operators and -any / -all
       with an inner clause (with or without brackets). Operators are case-insensitive; -and binds tighter than -or
       (Entra). Throws with the position on what it cannot read. #>
    param([Parameter(Mandatory)][string]$Rule)
    $toks = [System.Collections.Generic.List[object]]::new()
    $i = 0; $s = $Rule
    while ($i -lt $s.Length) {
        $ch = $s[$i]
        if ([char]::IsWhiteSpace($ch)) { $i++; continue }
        if ($ch -in '(', ')', '[', ']', ',') { $toks.Add(@{ k = "$ch"; v = "$ch"; p = $i }); $i++; continue }
        if ($ch -eq '"') {
            $sb = [System.Text.StringBuilder]::new(); $i++
            while ($i -lt $s.Length -and $s[$i] -ne '"') { if ($s[$i] -eq '\' -and $i + 1 -lt $s.Length -and $s[$i + 1] -eq '"') { [void]$sb.Append('"'); $i += 2; continue }; [void]$sb.Append($s[$i]); $i++ }
            if ($i -ge $s.Length) { throw "rule: a string is not closed (from position $($toks.Count))" }
            $i++; $toks.Add(@{ k = 'str'; v = $sb.ToString(); p = $i }); continue
        }
        $m = [regex]::Match($s.Substring($i), '^-?[A-Za-z_][\w\.]*')
        if (-not $m.Success) { $m = [regex]::Match($s.Substring($i), '^-?\d+(\.\d+)?') }
        if (-not $m.Success) { throw "rule: cannot read '$($s.Substring($i, [math]::Min(20, $s.Length - $i)))' at position $i" }
        $w = $m.Value
        $toks.Add(@{ k = 'word'; v = $w; p = $i }); $i += $w.Length
    }
    $st = @{ i = 0 }
    $peek = { if ($st.i -lt $toks.Count) { $toks[$st.i] } else { $null } }
    $next = { $t = & $peek; $st.i++; $t }
    $isWord = { param($t, [string[]]$w) $t -and $t.k -eq 'word' -and ($w -contains "$($t.v)".ToLowerInvariant()) }
    $parseValue = {
        $t = & $next
        if (-not $t) { throw 'rule: a value is missing at the end' }
        if ($t.k -eq 'str') { return $t.v }
        if ($t.k -eq '[') {
            $list = [System.Collections.Generic.List[object]]::new()
            while ($true) { $p = & $peek; if (-not $p) { throw 'rule: a list is not closed' }; if ($p.k -eq ']') { [void](& $next); break }; if ($p.k -eq ',') { [void](& $next); continue }; $list.Add((& $parseValue)) }
            return , @($list)
        }
        if ($t.k -eq 'word') { switch ("$($t.v)".ToLowerInvariant()) { 'true' { return $true } 'false' { return $false } 'null' { return $null } default { if ($t.v -match '^-?\d+(\.\d+)?$') { return [double]$t.v }; return "$($t.v)" } } }
        throw "rule: unexpected '$($t.v)' where a value belongs"
    }
    $canon = @{}; foreach ($o in $script:EpsTgtOperators) { $canon[$o.ToLowerInvariant()] = $o }
    $parseCmp = {
        $a = & $next
        if (-not $a -or $a.k -ne 'word') { throw "rule: an attribute is expected at position $(if ($a) { $a.p } else { 'end' })" }
        $o = & $next
        $op = if ($o -and $o.k -eq 'word') { $canon["$($o.v)".ToLowerInvariant()] }
        if (-not $op) { throw "rule: '$($o.v)' after $($a.v) is not an operator" }
        if ($op -in '-any', '-all') {
            $br = (& $peek); $wrapped = $br -and $br.k -eq '('
            if ($wrapped) { [void](& $next) }
            $inner = & $parseCmp
            if ($wrapped) { $c = & $next; if (-not $c -or $c.k -ne ')') { throw 'rule: a bracket after -any / -all is not closed' } }
            return @{ t = $op.Substring(1); attr = "$($a.v)"; inner = $inner }
        }
        $v = & $parseValue
        @{ t = 'cmp'; attr = "$($a.v)"; op = $op; value = $v }
    }
    $parseOr = $null
    $parseUnary = {
        $p = & $peek
        if (& $isWord $p @('not', '-not')) { [void](& $next); return @{ t = 'not'; item = (& $parseUnary) } }
        if ($p -and $p.k -eq '(') { [void](& $next); $e = & $parseOr; $c = & $next; if (-not $c -or $c.k -ne ')') { throw 'rule: a bracket is not closed' }; return $e }
        & $parseCmp
    }
    $parseAnd = { $items = [System.Collections.Generic.List[object]]::new(); $items.Add((& $parseUnary)); while (& $isWord (& $peek) @('and', '-and')) { [void](& $next); $items.Add((& $parseUnary)) }; if ($items.Count -eq 1) { $items[0] } else { @{ t = 'and'; items = @($items) } } }
    $parseOr = { $items = [System.Collections.Generic.List[object]]::new(); $items.Add((& $parseAnd)); while (& $isWord (& $peek) @('or', '-or')) { [void](& $next); $items.Add((& $parseAnd)) }; if ($items.Count -eq 1) { $items[0] } else { @{ t = 'or'; items = @($items) } } }
    $tree = & $parseOr
    if ($st.i -lt $toks.Count) { throw "rule: unexpected '$($toks[$st.i].v)' after the end of the rule" }
    $tree
}

function Get-EpsTgtRuleAttributes {
    # PURE: every attribute a tree reads (attr of each comparison / -any / -all)
    param($Node)
    if (-not $Node) { return @() }
    switch ("$($Node.t)") {
        'cmp' { return @("$($Node.attr)") }
        'not' { return @(Get-EpsTgtRuleAttributes $Node.item) }
        { $_ -in 'any', 'all' } { return @("$($Node.attr)") }
        default { return @($Node.items | ForEach-Object { Get-EpsTgtRuleAttributes $_ } | Select-Object -Unique) }
    }
}

# ============================================================================================ operator classes =====
function Get-EpsTgtOperatorClass {
    <# PURE (item 3): RoundTrip = EPS reads the attribute and evaluates the operator exactly as Entra does; EntraOnly =
       only Entra can evaluate it (devicePhysicalIds, memberOf, -match, -any / -all, an attribute EPS does not read);
       EpsOnly = only EPS has it (eps.*: primary-user membership, an EPS tag). #>
    param([Parameter(Mandatory)][string]$Attribute, [string]$Operator = '-eq')
    if ($Attribute -like 'eps.*') { return 'EpsOnly' }
    $p = ($Attribute -split '\.', 2)[-1].ToLowerInvariant()
    if ("$Operator".ToLowerInvariant() -in $script:EpsTgtEntraOnlyOperators) { return 'EntraOnly' }
    if ($p -in $script:EpsTgtEntraOnlyAttributes) { return 'EntraOnly' }
    $graph = if ($script:EpsTgtRuleToGraph.ContainsKey($p)) { $script:EpsTgtRuleToGraph[$p] } else { $p }
    $known = @($script:EpsTgtUserAttributes + $script:EpsTgtDeviceAttributes | ForEach-Object { "$_".ToLowerInvariant() })
    if ($p -match '^extensionattribute([1-9]|1[0-5])$' -or $known -contains "$graph".ToLowerInvariant()) { return 'RoundTrip' }
    'EntraOnly'
}

function Get-EpsTgtFilterClass {
    # PURE: the class of a whole tree = the most restrictive of its parts (RoundTrip < EntraOnly / EpsOnly; both = Mixed)
    param($Node)
    $acc = [System.Collections.Generic.HashSet[string]]::new()
    $walk = $null
    $walk = { param($n) if (-not $n) { return }
        switch ("$($n.t)") { 'cmp' { [void]$acc.Add((Get-EpsTgtOperatorClass -Attribute "$($n.attr)" -Operator "$($n.op)")) } 'not' { & $walk $n.item } 'any' { [void]$acc.Add('EntraOnly') } 'all' { [void]$acc.Add('EntraOnly') } default { foreach ($x in @($n.items)) { & $walk $x } } } }
    & $walk $Node
    if ($acc.Contains('EntraOnly') -and $acc.Contains('EpsOnly')) { return 'Mixed' }
    if ($acc.Contains('EntraOnly')) { return 'EntraOnly' }
    if ($acc.Contains('EpsOnly')) { return 'EpsOnly' }
    'RoundTrip'
}

function Test-EpsTgtRoundTrip {
    <# PURE (item 3): a definition with BOTH Dynamic and Assigned groups must be RoundTrip - the Entra rule and the EPS
       filter must mean the same - else saving it is refused. -> @{ Ok; Class; Reason } #>
    # -Content (2.1.99): the content the definition's package is in (a custom package is not in the shipped files)
    param([Parameter(Mandatory)]$Definition, [string]$Stage = 'Pilot1', $Content)
    $f = New-EpsTgtFilter -Definition $Definition -Stage $Stage -Content $Content
    $cls = if ($f) { Get-EpsTgtFilterClass $f } else { 'RoundTrip' }
    $both = @($Definition.groupTypes) -contains 'Dynamic' -and @($Definition.groupTypes) -contains 'Assigned'
    if ($both -and $cls -ne 'RoundTrip') { return @{ Ok = $false; Class = $cls; Reason = "a definition with a Dynamic AND an EPS-assigned group must use attributes EPS and Entra both read ($cls)" } }
    if (@($Definition.groupTypes) -contains 'Dynamic' -and $cls -in 'EpsOnly', 'Mixed') { return @{ Ok = $false; Class = $cls; Reason = 'an Entra dynamic group cannot use an EPS-only attribute (Entra has no rule for it)' } }
    @{ Ok = $true; Class = $cls; Reason = '' }
}

function New-EpsTgtRule {
    <# PURE. THE DIMENSION GENERATOR's one call: a definition -> the Entra dynamic rule AND the EPS filter from ONE tree.
       -> [pscustomobject]@{ DefinitionId; Rule (text, $null when there is none or it is EPS-only); Filter (the tree);
       Class; Valid; Reasons; Length; DesignedRule; SameAsDesigned (the v1 rule, read into a tree, equals this one) } #>
    param([Parameter(Mandatory)]$Definition, [string]$Stage = 'Pilot1', $Content)
    $why = [System.Collections.Generic.List[string]]::new()
    $f = New-EpsTgtFilter -Definition $Definition -Stage $Stage -Content $Content
    $cls = if ($f) { Get-EpsTgtFilterClass $f } else { 'RoundTrip' }
    $txt = $null
    if ($f -and $cls -notin 'EpsOnly', 'Mixed') { $txt = ConvertTo-EpsTgtRuleText -Node $f }
    elseif ($f) { $why.Add('EPS-only attributes: an EPS-assigned group only (Entra has no rule for them)') }
    if ($txt -and $txt.Length -gt $script:EpsTgtRuleMax) { $why.Add("the rule is $($txt.Length) characters (Entra allows $($script:EpsTgtRuleMax))") }
    $rt = Test-EpsTgtRoundTrip -Definition $Definition -Stage $Stage -Content $Content
    if (-not $rt.Ok) { $why.Add($rt.Reason) }
    $designed = if ($Definition.lifecycle -eq 'Pilot' -and $Definition.stageRules -and $Definition.stageRules.$Stage) { "$($Definition.stageRules.$Stage)" } else { "$($Definition.designedRule)" }
    $same = $null
    if ($designed.Trim() -and $f) { $same = try { (ConvertTo-EpsTgtCanonical (ConvertFrom-EpsTgtRule -Rule $designed)) -eq (ConvertTo-EpsTgtCanonical $f) } catch { $false } }
    [pscustomobject]@{ DefinitionId = "$($Definition.id)"; Rule = $txt; Filter = $f; Class = $cls; Valid = -not $why.Count; Reasons = @($why); Length = $(if ($txt) { $txt.Length } else { 0 }); DesignedRule = $(if ($designed.Trim()) { $designed } else { $null }); SameAsDesigned = $same }
}

function ConvertTo-EpsTgtCanonical {
    # PURE: a tree -> a canonical string (case-folded attributes / operators, sorted and/or items, flattened) for equality
    param($Node)
    if (-not $Node) { return '' }
    switch ("$($Node.t)") {
        'cmp' {
            $v = if ($Node.value -is [array]) { '[' + ((@($Node.value) | ForEach-Object { "$_".ToLowerInvariant() } | Sort-Object) -join ',') + ']' } else { "$($Node.value)".ToLowerInvariant() }
            $op = "$($Node.op)".ToLowerInvariant(); if ($op -eq '-in' -and @($Node.value).Count -eq 1) { $op = '-eq'; $v = "$(@($Node.value)[0])".ToLowerInvariant() }
            return "$("$($Node.attr)".ToLowerInvariant()) $op $v"
        }
        'not' { return "not($(ConvertTo-EpsTgtCanonical $Node.item))" }
        { $_ -in 'any', 'all' } { return "$("$($Node.attr)".ToLowerInvariant()) -$($Node.t) ($(ConvertTo-EpsTgtCanonical $Node.inner))" }
        default {
            $flat = [System.Collections.Generic.List[string]]::new()
            foreach ($x in @($Node.items)) { if ($x.t -eq $Node.t) { foreach ($y in @($x.items)) { $flat.Add((ConvertTo-EpsTgtCanonical $y)) } } else { $flat.Add((ConvertTo-EpsTgtCanonical $x)) } }
            return "$($Node.t)(" + ((@($flat) | Sort-Object -Unique) -join ';') + ')'
        }
    }
}

# ================================================================================================= evaluation =====
function Get-EpsTgtObjectValue {
    <# PURE: the value of a rule attribute on an object (a Graph user / device, a hashtable or eps.TgtObject's AttrJson):
       -> @{ Has; Value }. 'user.extensionAttribute6' reads extensionAttribute6, else onPremisesExtensionAttributes /
       extensionAttributes .extensionAttribute6; device.deviceOSType reads operatingSystem (Graph's name); eps.<x> reads
       <x>. Has = $false when the object does not carry it at all (FAIL CLOSED, item 8). #>
    param($Object, [Parameter(Mandatory)][string]$Attribute)
    $p = if ($Attribute -like 'eps.*') { $Attribute.Substring(4) } else { ($Attribute -split '\.', 2)[-1] }
    $get = { param($o, $n)
        if ($null -eq $o) { return @{ Has = $false } }
        if ($o -is [System.Collections.IDictionary]) { foreach ($k in $o.Keys) { if ("$k" -ieq $n) { return @{ Has = $true; Value = $o[$k] } } }; return @{ Has = $false } }
        $pp = $o.PSObject.Properties[$n]; if ($pp) { return @{ Has = $true; Value = $pp.Value } }
        @{ Has = $false } }
    $r = & $get $Object $p
    if ($r.Has) { return $r }
    $g = $script:EpsTgtRuleToGraph["$p".ToLowerInvariant()]
    if ($g) { $r = & $get $Object $g; if ($r.Has) { return $r } }
    if ($p -match '^(?i)extensionAttribute([1-9]|1[0-5])$') {
        foreach ($c in 'onPremisesExtensionAttributes', 'extensionAttributes') { $cr = & $get $Object $c; if ($cr.Has -and $null -ne $cr.Value) { $x = & $get $cr.Value $p; return @{ Has = $true; Value = $(if ($x.Has) { $x.Value } else { $null }) } } }
    }
    if ("$p" -ieq 'objectId') { return (& $get $Object 'id') }
    @{ Has = $false }
}

function Invoke-EpsTgtCompare {
    # PURE: one comparison, case-insensitive as Entra. A collection value (devicePhysicalIds) matches when any element does.
    param($Value, [string]$Op, $Expected)
    $o = $Op.ToLowerInvariant()
    $isNull = { param($x) $null -eq $x -or ($x -is [string] -and $x -eq '') }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string] -and $o -notin '-ne', '-notcontains', '-notstartswith', '-notin', '-notmatch') {
        foreach ($e in @($Value)) { if (Invoke-EpsTgtCompare -Value $e -Op $Op -Expected $Expected) { return $true } }; return $false
    }
    # gate round 4 (reviewer A, LOW 4): a negative operator on a collection = NO element matches the positive one - judged per
    # element, never on the elements joined into one string
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $pos = @{ '-ne' = '-eq'; '-notcontains' = '-contains'; '-notstartswith' = '-startsWith'; '-notin' = '-in'; '-notmatch' = '-match' }[$o]
        foreach ($e in @($Value)) { if (Invoke-EpsTgtCompare -Value $e -Op $pos -Expected $Expected) { return $false } }; return $true
    }
    switch ($o) {
        '-eq' { if ($null -eq $Expected) { return (& $isNull $Value) }; if (& $isNull $Value) { return $false }; return ("$Value" -ieq "$Expected") }
        '-ne' { return -not (Invoke-EpsTgtCompare -Value $Value -Op '-eq' -Expected $Expected) }
        '-startswith' { if (& $isNull $Value) { return $false }; return "$Value".StartsWith("$Expected", [StringComparison]::OrdinalIgnoreCase) }
        '-notstartswith' { return -not (Invoke-EpsTgtCompare -Value $Value -Op '-startsWith' -Expected $Expected) }
        '-contains' { if (& $isNull $Value) { return $false }; return ("$Value".IndexOf("$Expected", [StringComparison]::OrdinalIgnoreCase) -ge 0) }
        '-notcontains' { return -not (Invoke-EpsTgtCompare -Value $Value -Op '-contains' -Expected $Expected) }
        '-in' { if (& $isNull $Value) { return $false }; foreach ($e in @($Expected)) { if ("$Value" -ieq "$e") { return $true } }; return $false }
        '-notin' { return -not (Invoke-EpsTgtCompare -Value $Value -Op '-in' -Expected $Expected) }
        '-match' { if (& $isNull $Value) { return $false }; return [regex]::IsMatch("$Value", "$Expected", 'IgnoreCase') }
        '-notmatch' { return -not (Invoke-EpsTgtCompare -Value $Value -Op '-match' -Expected $Expected) }
        '-le' { return ([double]"0$Value" -le [double]$Expected) }
        '-ge' { return ([double]"0$Value" -ge [double]$Expected) }
    }
    throw "the operator '$Op' cannot be evaluated"
}

function Invoke-EpsTgtEval {
    # PURE: a tree against an object -> $true / $false; adds each attribute the object does not carry to -Missing
    param($Node, $Object, [System.Collections.Generic.HashSet[string]]$Missing)
    switch ("$($Node.t)") {
        'and' { $r = $true; foreach ($x in @($Node.items)) { if (-not (Invoke-EpsTgtEval $x $Object $Missing)) { $r = $false } }; return $r }
        'or' { $r = $false; foreach ($x in @($Node.items)) { if (Invoke-EpsTgtEval $x $Object $Missing) { $r = $true } }; return $r }
        'not' { return -not (Invoke-EpsTgtEval $Node.item $Object $Missing) }
        'cmp' { $v = Get-EpsTgtObjectValue -Object $Object -Attribute "$($Node.attr)"; if (-not $v.Has) { [void]$Missing.Add("$($Node.attr)"); return $false }; return [bool](Invoke-EpsTgtCompare -Value $v.Value -Op "$($Node.op)" -Expected $Node.value) }
        { $_ -in 'any', 'all' } {
            $v = Get-EpsTgtObjectValue -Object $Object -Attribute "$($Node.attr)"; if (-not $v.Has) { [void]$Missing.Add("$($Node.attr)"); return $false }
            $els = @($v.Value | Where-Object { $null -ne $_ })
            $ok = @(foreach ($e in $els) { [bool](Invoke-EpsTgtCompare -Value $e -Op "$($Node.inner.op)" -Expected $Node.inner.value) })
            if ($Node.t -eq 'any') { return ($ok -contains $true) }; return ($els.Count -gt 0 -and $ok -notcontains $false)
        }
    }
    throw "a rule node of kind '$($Node.t)' cannot be evaluated"
}

function Test-EpsTgtMember {
    <# PURE. THE EPS FILTER: is -Object in scope of -Definition (or a -Filter tree / an Entra -Rule)? FAIL CLOSED (item 8):
       when the object does not carry an attribute the filter reads, the answer is UNAVAILABLE - with -Detailed it comes
       back as Member = $null + Unavailable = the attributes; without -Detailed it THROWS 'EPS-TGT-UNAVAILABLE: ...', so a
       caller can never take it for "not a member". A definition with no filter (Manual) -> $false (nobody by attributes).
       -> [bool], or with -Detailed [pscustomobject]@{ Member; Unavailable } #>
    param($Definition, $Filter, [string]$Rule, [Parameter(Mandatory)]$Object, [string]$Stage = 'Pilot1', [switch]$Detailed)
    if (-not $Filter) { $Filter = if ($Rule) { ConvertFrom-EpsTgtRule -Rule $Rule } elseif ($Definition) { New-EpsTgtFilter -Definition $Definition -Stage $Stage } }
    if (-not $Filter) { if ($Detailed) { return [pscustomobject]@{ Member = $false; Unavailable = @() } }; return $false }
    $miss = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $r = Invoke-EpsTgtEval $Filter $Object $miss
    if ($miss.Count) {
        if ($Detailed) { return [pscustomobject]@{ Member = $null; Unavailable = @($miss) } }
        throw "EPS-TGT-UNAVAILABLE: the object does not carry $(@($miss) -join ', ') - not evaluated (fail closed)"
    }
    if ($Detailed) { return [pscustomobject]@{ Member = [bool]$r; Unavailable = @() } }
    [bool]$r
}

# ============================================================================== guidance (CA view, pure) ==========
function Get-EpsTgtCaGuidance {
    <# PURE (contract "CA guidance"): the DEFAULT implementation guidance from a policy's grant controls - Recommended =
       a phishing-resistant authentication strength (FIDO / WHfB / passkey); Minimum = MFA, a password change or block;
       else Optional. -OptionalNumbers: the owner's list (empty today). #>
    param($Policy, [string[]]$OptionalNumbers = @())
    $num = Get-EpsCaPolicyNumber "$($Policy.displayName)"
    if ($num -and $OptionalNumbers -contains $num) { return 'Optional' }
    $g = $Policy.grantControls
    $str = "$($g.authenticationStrength.displayName) $(@($g.authenticationStrength.allowedCombinations) -join ' ')"
    if ($str -match '(?i)phishing|fido|passkey|windowsHelloForBusiness|x509CertificateMultiFactor') { return 'Recommended' }
    $bc = @($g.builtInControls | ForEach-Object { "$_".ToLowerInvariant() })
    if ($bc -contains 'mfa' -or $bc -contains 'passwordchange' -or $bc -contains 'block' -or "$($g.authenticationStrength.id)") { return 'Minimum' }
    'Optional'
}

function Test-EpsTgtCaBreakGlass {
    <# PURE (contract): an enabled or report-only policy is 'ok' when its excludeUsers / excludeGroups hold the break-glass
       group or one of the break-glass accounts, else 'missing'; a disabled policy = 'n/a'. #>
    param($Policy, [string[]]$BreakGlassGroupIds = @(), [string[]]$BreakGlassUserIds = @())
    if ("$($Policy.state)" -eq 'disabled') { return 'n/a' }
    $u = $Policy.conditions.users
    $xg = @($u.excludeGroups | ForEach-Object { "$_".ToLowerInvariant() }); $xu = @($u.excludeUsers | ForEach-Object { "$_".ToLowerInvariant() })
    foreach ($g in $BreakGlassGroupIds) { if ($xg -contains "$g".ToLowerInvariant()) { return 'ok' } }
    foreach ($x in $BreakGlassUserIds) { if ($xu -contains "$x".ToLowerInvariant()) { return 'ok' } }
    'missing'
}

# ======================================================================= the CORE read functions (SQL SELECT) =====
function Get-EpsTgtContent {
    <# The content the engine and the views use: the customer's copy in SQL (eps.TgtPackage / TgtDimension /
       TgtDimensionValue / TgtDefinition / TgtRingSet, written by Sync-EpsTgtShippedContent) when it is there, else the
       shipped files. Never throws for a database without the tables (before the schema): the shipped content. #>
    param([string]$ConnectionString, [switch]$NoCache)
    if (-not $ConnectionString) { return (Get-EpsTgtShippedContent) }
    # 2.1.95 (review N): the model is kept per database until its VERSION STAMP changes (one cheap query: the counts and
    # checksums of the content tables and the name-prefix settings) - never re-parsed on a timer inside a web request (the web
    # app answers one request at a time; a replica whose health probe waits 3 x 3 s is restarted). An engine run's -NoCache
    # reads it again; a stamp that cannot be read falls back to 60 s.
    $stamp = Get-EpsTgtContentStamp -ConnectionString $ConnectionString
    # 2.1.150: in the web app the content of a stamp is held ONCE for all its workers (EPS-SqlStore.ps1 Get-EpsSharedRead); a worker
    # keeps no copy of its own
    $shareIt = $stamp -and -not $NoCache -and $global:EpsWebShared -is [System.Collections.IDictionary]
    if ($shareIt) { $sh = Get-EpsSharedRead -SharedKey 'tgt.sql' -SharedStamp "$ConnectionString|$stamp"; if ($null -ne $sh) { $script:EpsTgtSqlCache = $null; return $sh } }
    $c0 = $script:EpsTgtSqlCache
    if (-not $NoCache -and $c0 -and $c0.Cs -eq $ConnectionString -and $(if ($stamp) { $c0.Stamp -ceq $stamp } else { ([datetime]::UtcNow - $c0.At).TotalSeconds -lt 60 })) { return $c0.Content }
    # 2.1.147 (review A): the content is KEPT under the stamp just read, so it is built from what is stored NOW, never from the settings one
    # request read earlier (Start-EpsSettingBatch) - a prefix saved in between would stay old under the new stamp
    $batch = $script:EpsSettingBatch; $script:EpsSettingBatch = $null
    try {
        $pk = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT PackageId, ContentJson FROM eps.TgtPackage WHERE Enabled = 1')
        # (2.1.94, owner 2026-12-06) each package's name prefixes from the settings - a copy, the shipped content is never changed
        if (-not $pk.Count) {
            # 2.1.116 item 33: the tenant's own name tokens first (a copy), then the prefixes
            $sc = Use-EpsTgtContentPrefixes -Content (Use-EpsTgtContentTokens -Content (Get-EpsTgtShippedContent) -ConnectionString $ConnectionString) -ConnectionString $ConnectionString
            $sc = Use-EpsTgtContentPilotStages -Content (Use-EpsTgtContentNonManaged -Content $sc -ConnectionString $ConnectionString) -ConnectionString $ConnectionString   # 2.1.135 e8f81315 A + D9 stored pilot stages
            if ($shareIt) { Set-EpsSharedRead -SharedKey 'tgt.sql' -SharedStamp "$ConnectionString|$stamp" -Value $sc } else { $script:EpsTgtSqlCache = @{ Cs = $ConnectionString; At = [datetime]::UtcNow; Content = $sc; Stamp = "$stamp" } }
            return $sc
        }
        $dims = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT PackageId, DimensionId, Position, ContentJson FROM eps.TgtDimension')
        $vals = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT PackageId, DimensionId, ValueId, SortOrder, ContentJson FROM eps.TgtDimensionValue ORDER BY PackageId, DimensionId, SortOrder')
        $defs = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT ContentJson FROM eps.TgtDefinition WHERE Enabled = 1')
        $rs = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT RingSetId, PackageId, Purpose, Cumulative, Members FROM eps.TgtRingSet')
        $packages = foreach ($p in $pk) {
            $o = "$($p.ContentJson)" | ConvertFrom-Json -Depth 30
            $dl = foreach ($d in @($dims | Where-Object { $_.PackageId -eq $p.PackageId })) {
                $do = "$($d.ContentJson)" | ConvertFrom-Json -Depth 30
                $vl = @(foreach ($v in @($vals | Where-Object { $_.PackageId -eq $p.PackageId -and $_.DimensionId -eq $d.DimensionId })) { "$($v.ContentJson)" | ConvertFrom-Json -Depth 30 })
                $do | Add-Member -NotePropertyName values -NotePropertyValue $vl -Force; $do }
            $o | Add-Member -NotePropertyName dimensions -NotePropertyValue @($dl) -Force; $o
        }
        $ring = @(foreach ($r in $rs) { [pscustomobject]@{ id = $r.RingSetId; package = $r.PackageId; purpose = $r.Purpose; cumulative = [bool]$r.Cumulative; members = @("$($r.Members)" | ConvertFrom-Json) } })
        $cc = New-EpsTgtContent -Packages @($packages) -Definitions @(if ($defs.Count) { ConvertFrom-Json "[$(@($defs | ForEach-Object { "$($_.ContentJson)" }) -join ',')]" -Depth 30 }) -RingSets $ring
        $cc = Use-EpsTgtContentTokens -Content $cc -ConnectionString $ConnectionString   # 2.1.116 item 33
        $cc = Use-EpsTgtContentPrefixes -Content $cc -ConnectionString $ConnectionString
        $cc = Use-EpsTgtContentPilotStages -Content (Use-EpsTgtContentNonManaged -Content $cc -ConnectionString $ConnectionString) -ConnectionString $ConnectionString   # 2.1.135 e8f81315 A + D9 stored pilot stages
        $cc.Stamp =$(if ($stamp) { "sql:$stamp" } else { '' })
        if ($shareIt) { Set-EpsSharedRead -SharedKey 'tgt.sql' -SharedStamp "$ConnectionString|$stamp" -Value $cc } else { $script:EpsTgtSqlCache = @{ Cs = $ConnectionString; At = [datetime]::UtcNow; Content = $cc; Stamp = "$stamp" } }
        $cc
    } catch { Get-EpsTgtShippedContent } finally { $script:EpsSettingBatch = $batch }
}

function Get-EpsTgtContentStamp {
    # 2.1.95 (review N): the version stamp of the Targeting content in SQL - the row counts and checksums of the five content
    # tables and the name-prefix settings, in ONE query. '' = it cannot be read (an older schema, a lost connection)
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query @'
SELECT CONCAT(
  (SELECT CONCAT(COUNT_BIG(*), ':', CHECKSUM_AGG(CAST(HASHBYTES('SHA2_256', CONCAT(PackageId, N'|', Enabled, N'|', ContentJson)) AS INT))) FROM eps.TgtPackage), '|',
  (SELECT CONCAT(COUNT_BIG(*), ':', CHECKSUM_AGG(CAST(HASHBYTES('SHA2_256', CONCAT(PackageId, N'|', DimensionId, N'|', Position, N'|', ContentJson)) AS INT))) FROM eps.TgtDimension), '|',
  (SELECT CONCAT(COUNT_BIG(*), ':', CHECKSUM_AGG(CAST(HASHBYTES('SHA2_256', CONCAT(PackageId, N'|', DimensionId, N'|', ValueId, N'|', SortOrder, N'|', ContentJson)) AS INT))) FROM eps.TgtDimensionValue), '|',
  (SELECT CONCAT(COUNT_BIG(*), ':', CHECKSUM_AGG(CAST(HASHBYTES('SHA2_256', CONCAT(DefinitionId, N'|', Enabled, N'|', ContentJson)) AS INT))) FROM eps.TgtDefinition), '|',
  (SELECT CONCAT(COUNT_BIG(*), ':', CHECKSUM_AGG(CAST(HASHBYTES('SHA2_256', CONCAT(RingSetId, N'|', PackageId, N'|', Purpose, N'|', Cumulative, N'|', Members)) AS INT))) FROM eps.TgtRingSet), '|',
  (SELECT CONCAT(COUNT_BIG(*), ':', CHECKSUM_AGG(CAST(HASHBYTES('SHA2_256', CONCAT(Name, N'|', CONVERT(NVARCHAR(MAX), Value))) AS INT))) FROM eps.Setting WHERE Name LIKE N'Targeting.Prefixes.%' OR Name LIKE N'Targeting.TargetPrefix.%' OR Name LIKE N'Targeting.Tokens.%'), '|',
  (SELECT CONCAT(COUNT_BIG(*), ':', CHECKSUM_AGG(CAST(HASHBYTES('SHA2_256', CONCAT(Name, N'|', CONVERT(NVARCHAR(MAX), Value))) AS INT))) FROM eps.UplinkState WHERE Name = N'nonmanaged.approval' OR Name LIKE N'groups.pilotstage.%'))
'@)".Trim()
    } catch { '' }
}

function Get-EpsTgtDimensions {
    # the GUI's Dimensions page (read only in 2.1.94): [{ package, id, name, appliesTo, sourceAttribute, operator, position,
    # shownInName, defaultColumn, slot, values: [{ id, display, token, matchValues }] }]
    param([string]$ConnectionString, [string]$Package, $Content)   # -Content: the content the caller has just read
    $c = if ($Content) { $Content } else { Get-EpsTgtContent -ConnectionString $ConnectionString }
    @(foreach ($pk in $c.Packages.Values) {
        if ($Package -and $pk.Id -ne $Package) { continue }
        foreach ($d in $pk.Dims.Values) {
            [pscustomobject]@{ package = $pk.Id; id = "$($d.id)"; name = "$($d.name)"; slot = "$($d.slot)"; appliesTo = "$($d.appliesTo)"; sourceAttribute = "$($d.sourceAttribute)"; operator = "$($d.operator)"
                position = [int]$d.position; shownInName = $d.shownInName -ne $false; defaultColumn = [bool]$d.defaultColumn; freeText = [bool]$d.freeText
                values = @(foreach ($v in @($d.values)) { [pscustomobject]@{ id = "$($v.id)"; display = "$($v.display)"; token = "$($v.token)"; matchValues = @($v.matchValues) } }) }
        }
    })
}

function Get-EpsTgtPackages {
    # GET /api/targeting/packages: [{ id, name, product, separator, template, enabled, edition, dimensions, counts }]
    param([string]$ConnectionString)
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString
    $counts = @{}
    if ($ConnectionString) {
        try { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT PackageId, COUNT(*) AS Groups, SUM(CASE WHEN Unmanaged = 0 THEN 1 ELSE 0 END) AS Managed, SUM(CASE WHEN Unmanaged = 1 THEN 1 ELSE 0 END) AS Unm, SUM(CASE WHEN GroupType = 'Dynamic' THEN 1 ELSE 0 END) AS Dyn, SUM(CASE WHEN GroupType = 'Assigned' THEN 1 ELSE 0 END) AS Asg FROM eps.TgtGroupSnap WHERE PackageId IS NOT NULL GROUP BY PackageId")) { $counts["$($r.PackageId)"] = $r } } catch { }
    }
    $flags = @{}
    if ($ConnectionString) { try { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT PackageId, DryRun, WritesEnabled, SecondApprover, ContentVersion FROM eps.TgtPackage')) { $flags["$($r.PackageId)"] = $r } } catch { } }
    # 2.1.147: the dimension rows and the number of definitions per package come from the content alone - kept per worker with the very
    # content object they were made from (Get-EpsTgtContent gives a new one as soon as its version stamp changes)
    $kp = $script:EpsTgtPackageRows
    if (-not $kp -or -not [object]::ReferenceEquals($kp.Content, $c)) {
        $kp = @{ Content = $c; Dims = @{}; Defs = @{} }; $dims = @(Get-EpsTgtDimensions -ConnectionString $ConnectionString -Content $c)
        foreach ($pk in $c.Packages.Values) { $kp.Dims["$($pk.Id)"] = @($dims | Where-Object package -eq $pk.Id | Where-Object { $_.slot -eq 'Dimensions' } | Sort-Object position) }
        foreach ($d in $c.Definitions.Values) { $kp.Defs["$($d.package)"] = 1 + [int]$kp.Defs["$($d.package)"] }
        $script:EpsTgtPackageRows = $kp
    }
    @(foreach ($pk in $c.Packages.Values) {
        $n = $counts[$pk.Id]; $f = $flags[$pk.Id]
        [pscustomobject]@{ id = $pk.Id; name = "$($pk.Raw.name)"; product = "$($pk.Raw.product)"; separator = $pk.Separator; template = "$($pk.Raw.template)"; enabled = $pk.Raw.enabled -ne $false; edition = "$($pk.Raw.edition)"
            allowedGroupTypes = @($pk.Raw.allowedGroupTypes); dryRun = $(if ($f) { [bool]$f.DryRun } else { $true }); writesEnabled = $(if ($f) { [bool]$f.WritesEnabled } else { $false }); secondApprover = $(if ($f) { [bool]$f.SecondApprover } else { $false })
            presets = @($pk.Raw.presets); definitions = [int]$kp.Defs["$($pk.Id)"]
            # 2.1.99 TGT-CUSTOM-PACKAGE-1: a custom package's purpose and what its editor was saved with (prefix, shared dimensions)
            purpose = "$($pk.Raw.purpose)"; customSpec = $(if ("$($pk.Raw.product)" -eq 'Custom') { $pk.Raw.customSpec } else { $null }); contentVersion = $(if ($f) { [int]$f.ContentVersion } else { 1 })
            dimensions = @($kp.Dims["$($pk.Id)"])
            counts = [pscustomobject]@{ groups = [int]$(if ($n) { $n.Groups } else { 0 }); managed = [int]$(if ($n) { $n.Managed } else { 0 }); unmanaged = [int]$(if ($n) { $n.Unm } else { 0 }); dynamic = [int]$(if ($n) { $n.Dyn } else { 0 }); assigned = [int]$(if ($n) { $n.Asg } else { 0 }) } }
    })
}

function Get-EpsTgtPurposeText {
    # PURE. What a group is for, in plain words, from its definition's dimensions ("Admins, all", "Internal admins, MFA", "Internal
    # users, pilot of CA200"). A purpose a person wrote is shown as it is - only the shipped "Target Users for <an old group name>" texts are replaced
    param($Definition, $Content)
    # 2.1.159: worked out once per definition of a content (the content is the same object until its version changes); a changed copy of a definition is not kept
    if ($Definition -and $Content -and [object]::ReferenceEquals($Content.Definitions["$($Definition.id)"], $Definition)) {
        if (-not $script:EpsTgtPurposeMemo -or -not [object]::ReferenceEquals($script:EpsTgtPurposeMemo.Content, $Content)) { $script:EpsTgtPurposeMemo = @{ Content = $Content; Map = @{} } }
        $pmap = $script:EpsTgtPurposeMemo.Map; $pid1 = "$($Definition.id)"
        if (-not $pmap.ContainsKey($pid1)) { $pmap[$pid1] = "$(Get-EpsTgtPurposeWords -Definition $Definition -Content $Content)" }
        return $pmap[$pid1]
    }
    Get-EpsTgtPurposeWords -Definition $Definition -Content $Content
}
function Get-EpsTgtPurposeWords {
    # PURE. The words of Get-EpsTgtPurposeText, worked out
    param($Definition, $Content)
    $p = "$($Definition.purpose)".Trim()
    if (-not $Definition -or $p -notmatch '^(Target( Users| device)? for |Devices (within|in) |Excluded Users for |Pilot Users for |All Break Glass)') { return $p }
    if ("$($Definition.id)" -eq 'SSPR_All') { return 'MFA and password reset registration' }
    $dims = [ordered]@{}; if ($Definition.dims -is [System.Collections.IDictionary]) { foreach ($k in $Definition.dims.Keys) { $dims["$k"] = "$($Definition.dims[$k])" } } else { foreach ($x in @($Definition.dims.PSObject.Properties)) { $dims["$($x.Name)"] = "$($x.Value)" } }
    $pk = if ($Content) { $Content.Packages["$($Definition.package)"] }
    $say = { param($k) $v = "$($dims[$k])"; $h = if ($pk -and $pk.Dims[$k]) { @($pk.Dims[$k].values | Where-Object { "$($_.id)" -eq $v })[0] }; if ($h -and "$($h.display)") { "$($h.display)" } else { $v -replace '[-_]', ' ' } }
    $who = if ($dims['Persona']) { & $say 'Persona' } else { '' }
    if ($dims['PolicyRef']) { $w9 = "$(if ("$($Definition.role)" -eq 'Exclude') { 'excluded from' } else { 'pilot of' }) $($dims['PolicyRef'])"; return $(if ($who) { "$who, $w9" } else { $w9.Substring(0, 1).ToUpperInvariant() + $w9.Substring(1) }) }
    $rest = @(foreach ($k in $dims.Keys) { if ($k -in 'Persona', 'Scope', 'Target', 'PolicyName' -or -not $dims[$k]) { continue }; & $say $k })
    if ("$($dims['Scope'])" -notin '', 'All' -and -not $who) { $rest += ("$($dims['Scope'])" -replace '_', ' ').ToLowerInvariant() }
    if ("$($dims['Target'])" -eq 'UserTarget') { $rest += 'users' }
    $parts = @(@($who) + $rest | Where-Object { $_ })
    if (-not $parts.Count) { return $(if ("$($dims['Target'])" -eq 'Devices') { 'All devices' } else { $p }) }
    if ($who -and -not $rest.Count) { $parts += 'all' }
    $parts -join ', '
}

function ConvertTo-EpsTgtGroupRow {
    # one eps.TgtGroupSnap row (+ link counts, twin) -> the contract's grid row
    param($Row, $Content, [hashtable]$Links = @{}, [hashtable]$Twins = @{})
    # 2.1.159: what is the same for many rows is worked out once per content: the parsed dimensions of a text, and a dimension's value -> its words
    if (-not $script:EpsTgtRowMemo -or -not [object]::ReferenceEquals($script:EpsTgtRowMemo.Content, $Content)) { $script:EpsTgtRowMemo = @{ Content = $Content; Dims = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal); Words = @{} } }
    $memo = $script:EpsTgtRowMemo
    $dims = [ordered]@{}
    $dtx = "$($Row.Dims)"; $raw = $null
    if (-not $memo.Dims.TryGetValue($dtx, [ref]$raw)) { $raw = if ($dtx) { try { $dtx | ConvertFrom-Json -AsHashtable } catch { @{} } } else { @{} }; $memo.Dims[$dtx] = $raw }
    $pk = if ($Row.PackageId -and $Content) { $Content.Packages["$($Row.PackageId)"] }
    foreach ($k in $raw.Keys) {
        $disp = "$($raw[$k])"
        if ($pk -and $pk.Dims[$k]) {
            $wk = "$($Row.PackageId)|$k"; $wm = $memo.Words[$wk]
            if (-not $wm) { $wm = @{}; foreach ($v in $pk.Dims[$k].values) { if ($v -and -not $wm.ContainsKey("$($v.id)")) { $wm["$($v.id)"] = "$($v.display)" } }; $memo.Words[$wk] = $wm }
            $dw = $wm[$disp]; if ($dw) { $disp = $dw }
        }
        $dims[$k] = $disp
    }
    $def = if ($Row.DefinitionId -and $Content) { $Content.Definitions["$($Row.DefinitionId)"] }
    $purpose = if ($def) { Get-EpsTgtPurposeText -Definition $def -Content $Content } else { '' }
    $l = $Links["$($Row.ObjectId)".ToLowerInvariant()]
    $mode = if ("$($Row.GroupType)" -eq 'Dynamic') { 'Dynamic' } else { 'Assigned' }
    # the prefix the group has (eps.TgtGroupSnap.Prefix) and the one EPS would give it: the package's target with the group's own prefix
    # slots (an SSPR group -> EPS_Entra_SSPR_) - the grid's Prefix column and its "Not on the target prefix" filter
    $tp = ''
    if ($pk -and "$($pk.TargetPrefix)") {
        $mk = "$($pk.Id)|$($pk.TargetPrefix)|$(@(foreach ($s in @($pk.PrefixSlots)) { $sd = $pk.SlotDim[$s]; if ($sd) { "$($raw["$($sd.id)"])" } }) -join ',')"
        if (-not $script:EpsTgtTargetPrefixMemo) { $script:EpsTgtTargetPrefixMemo = @{} }
        if (-not $script:EpsTgtTargetPrefixMemo.ContainsKey($mk)) { $script:EpsTgtTargetPrefixMemo[$mk] = try { Get-EpsTgtBuildPrefix -Package $pk -Spec $raw } catch { "$($pk.TargetPrefix)" } }
        $tp = "$($script:EpsTgtTargetPrefixMemo[$mk])"
    }
    [pscustomobject]@{
        objectId = "$($Row.ObjectId)"; name = "$($Row.DisplayName)"; definitionId = "$($Row.DefinitionId)"; packageId = "$($Row.PackageId)"
        prefix = "$($Row.Prefix)"; targetPrefix = $tp; newName = (Test-EpsTgtNewName -Name "$($Row.DisplayName)" -Prefix $tp); hasDynamic = $(if ($def) { @($def.groupTypes) -contains 'Dynamic' } else { $null })   # 2.1.146: may a new assignment use it (the chosen prefix and type)
        purpose = $purpose; lifecycle = "$($Row.Lifecycle)"; target = "$($Row.Target)"; role = "$($Row.Role)"; policyRef = "$($Row.PolicyRef)"
        purposeLong = $purpose
        dims = $dims; groupType = "$($Row.GroupType)"; mode = $mode; assignmentMode = $(if ($def -and $mode -eq 'Assigned') { "$($def.assignmentMode)" } else { '' })
        assignMode = $(if ($def -and $mode -eq 'Assigned') { "$($def.assignmentMode)" } else { '' })   # the name the page reads (tgtModeText)
        unmanagedMembers = $null   # members outside the definition's scope: per group in its member list (GET .../members, state unmanaged), not counted per row
        twinObjectId = "$($Twins["$($Row.ObjectId)".ToLowerInvariant()])"
        usedByCa = [int]$(if ($l) { $l.Ca } else { 0 }); usedByIntune = [int]$(if ($l) { $l.Intune } else { 0 })
        expected = $Row.ExpectedCount; actual = $Row.MemberCount; missing = $null; extra = $null; processingState = "$($Row.ProcessingState)"; roleAssignable = [bool]$Row.RoleAssignable
        unmanaged = [bool]$Row.Unmanaged; parseReason = "$($Row.ParseReason)"; seenAtUtc = $Row.SeenAtUtc
        # 2.1.110 TGT-USED-IS-MANAGED-1: managed because a policy or an Intune assignment uses it (its name does not follow the naming)
        adoptedByUse = ("$($Row.AdoptedBy)" -eq 'use')
    }
}

function Get-EpsTgtGroupModes {
    # SQL READ (2.1.138). The mode each EPS (Assigned) group really has - the one the membership engine works by (eps.TgtGroupInstance);
    # a definition's mode is only what a NEW group gets. Not readable = none (the definition's is shown, as before)
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$ObjectId)
    $m = @{}; $w = if ($ObjectId) { ' AND ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @i)' } else { '' }
    try { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $(if ($ObjectId) { @{ i = $ObjectId } } else { @{} }) -Query "SELECT CONVERT(NVARCHAR(36), ObjectId) AS ModeGroupId, AssignmentMode AS GroupMode FROM eps.TgtGroupInstance WHERE AssignmentMode IS NOT NULL$w")) { if ($r -and $r.ModeGroupId) { $m["$($r.ModeGroupId)".ToLowerInvariant()] = "$($r.GroupMode)" } } } catch { }
    $m
}

function Set-EpsTgtRowMode {
    # PURE. A grid row's assignMode = the group's own mode; handAllowed = people may add members by hand here: the group (or its definition) says
    # so, and the next run would not take them out again
    param([Parameter(Mandatory)]$Row, [hashtable]$Modes = @{})
    $own = $Modes["$($Row.objectId)".ToLowerInvariant()]; $def = "$($Row.assignMode)"
    if ($own -and "$($Row.mode)" -eq 'Assigned') { $Row.assignMode = $own; $Row.assignmentMode = $own }
    $hv = ([bool]("$($Row.mode)" -eq 'Assigned' -and "$($Row.assignMode)" -ne 'AutoEnforce' -and ("$($Row.assignMode)" -match '(?i)manual' -or $def -match '(?i)manual')))
    $hp = $Row.PSObject.Properties['handAllowed']; if ($hp) { $hp.Value = $hv } else { $Row.PSObject.Properties.Add([psnoteproperty]::new('handAllowed', $hv)) }   # (Add-Member cost more than the rest of the row)
}

function Get-EpsTgtGroups {
    # GET /api/targeting/groups?package=: every snapshot group of the package (or all), as grid rows (the route pages + filters)
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Package, [switch]$UnmanagedOnly)
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString
    $q = 'SELECT ObjectId, DisplayName, Description, DefinitionId, PackageId, GroupType, Lifecycle, Role, Target, PolicyRef, Dims, ProcessingState, RoleAssignable, MemberCount, ExpectedCount, Unmanaged, ParseReason, Prefix, SeenAtUtc, AdoptedBy FROM eps.TgtGroupSnap WHERE (@p IS NULL OR PackageId = @p OR (PackageId IS NULL AND @u = 1)) AND (@u = 0 OR Unmanaged = 1) ORDER BY DisplayName'
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $(if ($Package) { $Package } else { $null }); u = [int][bool]$UnmanagedOnly } -Query $q)
    # 2.1.146: who is missing and who is extra, by person - read apart: the columns are not there while an update has not changed the database yet
    $gap = @{}; try { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT ObjectId, MissingCount, ExtraCount FROM eps.TgtGroupSnap WHERE MissingCount IS NOT NULL AND ExtraCount IS NOT NULL')) { $gap["$($r.ObjectId)".ToLowerInvariant()] = $r } } catch { }
    $links = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT ObjectId, SUM(CASE WHEN TargetKind = 'CA' THEN 1 ELSE 0 END) AS Ca, SUM(CASE WHEN TargetKind = 'Intune' THEN 1 ELSE 0 END) AS Intune FROM eps.TgtLinkSnap GROUP BY ObjectId")) { $links["$($r.ObjectId)".ToLowerInvariant()] = $r }
    $twins = @{}
    foreach ($g in @($rows | Where-Object { $_.DefinitionId } | Group-Object DefinitionId)) {
        # 2.1.146 NEW-NAMES-1: every group of the definition gets the twin with the chosen prefix (an old-name one only when there is no other)
        $px = "$($c.Packages["$(@($g.Group)[0].PackageId)"].TargetPrefix)"
        $d = Select-EpsTgtOfType -Groups $g.Group -Type 'Dynamic' -Prefix $px; $a = Select-EpsTgtOfType -Groups $g.Group -Type 'Assigned' -Prefix $px
        if ($d -and $a) { foreach ($y in $g.Group) { if ("$($y.GroupType)" -eq 'Dynamic') { $twins["$($y.ObjectId)".ToLowerInvariant()] = "$($a.ObjectId)" } elseif ("$($y.GroupType)" -eq 'Assigned') { $twins["$($y.ObjectId)".ToLowerInvariant()] = "$($d.ObjectId)" } } }
    }
    # 2.1.103 review B: an Assigned group whose filling an operator paused (Targeting.Fill.Paused.<group>) - the page shows Resume, not Pause
    $paused = @{}
    try { foreach ($s in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Name, Value FROM eps.Setting WHERE Name LIKE N'Targeting.Fill.Paused.%'")) { if ("$($s.Value)".Trim() -eq 'true') { $paused["$($s.Name)".Substring('Targeting.Fill.Paused.'.Length).ToLowerInvariant()] = $true } } } catch { }
    $modes = Get-EpsTgtGroupModes -ConnectionString $ConnectionString
    @(foreach ($r in $rows) { $o = ConvertTo-EpsTgtGroupRow -Row $r -Content $c -Links $links -Twins $twins; $o | Add-Member -NotePropertyName fillPaused -NotePropertyValue ([bool]$paused["$($r.ObjectId)".ToLowerInvariant()]) -Force; $gp = $gap["$($r.ObjectId)".ToLowerInvariant()]; if ($gp) { $o.missing = $gp.MissingCount; $o.extra = $gp.ExtraCount }; Set-EpsTgtRowMode -Row $o -Modes $modes; $o })
}

function Get-EpsTgtUnmanaged {
    # GET /api/targeting/unmanaged?package=: groups in the targeting name space that do not parse (EPS never touches them)
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Package)
    @(Get-EpsTgtGroups -ConnectionString $ConnectionString -Package $Package -UnmanagedOnly)
}

function Get-EpsTgtGroup {
    # GET /api/targeting/groups/{objectId}: the row + its rule, generated rule (when it has a definition) and links
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$ObjectId)
    $g = [guid]::Empty; if (-not [guid]::TryParse($ObjectId, [ref]$g)) { return $null }
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = $g } -Query 'SELECT ObjectId, DisplayName, Description, DefinitionId, PackageId, GroupType, Lifecycle, Role, Target, PolicyRef, Dims, MembershipRule, ProcessingState, RoleAssignable, MemberCount, ExpectedCount, Unmanaged, ParseReason, EpsTag, Prefix, SeenAtUtc FROM eps.TgtGroupSnap WHERE ObjectId = @id')[0]
    if (-not $r) { return $null }
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString
    $links = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = $g } -Query 'SELECT l.TargetKind, l.TargetId, l.TargetName, l.TargetType, l.Role, l.FilterId, l.FilterMode, l.Intent, l.ExpectedBy, l.SeenAtUtc, f.Name AS FilterName FROM eps.TgtLinkSnap l LEFT JOIN eps.TgtFilterSnap f ON f.FilterId = l.FilterId WHERE l.ObjectId = @id ORDER BY l.TargetKind, l.TargetName')
    $tw = if ($r.DefinitionId) { Select-EpsTgtOfType -Type $(if ("$($r.GroupType)" -eq 'Dynamic') { 'Assigned' } else { 'Dynamic' }) -Prefix "$($c.Packages["$($r.PackageId)"].TargetPrefix)" -Groups @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = "$($r.DefinitionId)"; id = $g } -Query 'SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, DisplayName, GroupType FROM eps.TgtGroupSnap WHERE DefinitionId = @d AND ObjectId <> @id') }
    $twin = if ($tw) { "$($tw.Id)" } else { $null }
    $row = ConvertTo-EpsTgtGroupRow -Row $r -Content $c -Links @{ "$($r.ObjectId)".ToLowerInvariant() = [pscustomobject]@{ Ca = @($links | Where-Object TargetKind -eq 'CA').Count; Intune = @($links | Where-Object TargetKind -eq 'Intune').Count } } -Twins @{ "$($r.ObjectId)".ToLowerInvariant() = "$twin" }
    Set-EpsTgtRowMode -Row $row -Modes (Get-EpsTgtGroupModes -ConnectionString $ConnectionString -ObjectId $ObjectId)
    $gen = $null
    $def = if ($r.DefinitionId) { $c.Definitions["$($r.DefinitionId)"] }
    if ($def) { $gen = try { New-EpsTgtRule -Definition $def -Content $c } catch { $null } }
    $row | Add-Member -NotePropertyName rule -NotePropertyValue "$($r.MembershipRule)"
    $row | Add-Member -NotePropertyName generatedRule -NotePropertyValue $(if ($gen) { $gen.Rule } else { $null })
    $row | Add-Member -NotePropertyName ruleClass -NotePropertyValue $(if ($gen) { $gen.Class } else { $null })
    $row | Add-Member -NotePropertyName ruleDrift -NotePropertyValue $(if ($gen -and $gen.Rule -and "$($r.MembershipRule)".Trim()) { try { (ConvertTo-EpsTgtCanonical (ConvertFrom-EpsTgtRule -Rule "$($r.MembershipRule)")) -ne (ConvertTo-EpsTgtCanonical $gen.Filter) } catch { $true } } else { $null })
    # 2.1.116 item 3: a rule a person set by hand in Entra Policy Suite (eps.GroupRuleOverride, the Groups page) is DECLARED drift -
    # shown with who set it, never a second source; and Entra's own check of a sample where EPS and the group differ (eps.TgtSpotCheck)
    $ovr = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = "$($r.DisplayName)" } -Query 'SELECT SetBy, Reason, SetAtUtc FROM eps.GroupRuleOverride WHERE Name = @n' } catch { @() })[0]
    $row | Add-Member -NotePropertyName ruleDeclared -NotePropertyValue $(if ($ovr) { [pscustomobject]@{ by = "$($ovr.SetBy)"; reason = $(if ($ovr.Reason -is [string]) { "$($ovr.Reason)" } else { '' }); atUtc = $ovr.SetAtUtc } } else { $null })
    $sc = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = $g } -Query 'SELECT MemberName, CONVERT(NVARCHAR(40), MemberId) AS MemberId, EpsSays, EntraSays, InGroup, CheckedAtUtc FROM eps.TgtSpotCheck WHERE GroupObjectId = @id ORDER BY MemberName' } catch { @() })
    $row | Add-Member -NotePropertyName spotCheck -NotePropertyValue $(if ($sc.Count) { [pscustomobject]@{ atUtc = ($sc | Measure-Object -Property CheckedAtUtc -Maximum).Maximum
        agree = @($sc | Where-Object { $null -ne $_.EntraSays -and $_.EntraSays -isnot [DBNull] -and [bool]$_.EntraSays -eq [bool]$_.EpsSays }).Count
        differ = @($sc | Where-Object { $null -ne $_.EntraSays -and $_.EntraSays -isnot [DBNull] -and [bool]$_.EntraSays -ne [bool]$_.EpsSays }).Count
        rows = @($sc | ForEach-Object { [pscustomobject]@{ name = $(if ($_.MemberName -is [string] -and $_.MemberName) { "$($_.MemberName)" } else { "$($_.MemberId)" }); eps = [bool]$_.EpsSays; entra = $(if ($_.EntraSays -is [bool]) { [bool]$_.EntraSays } else { $null }); inGroup = [bool]$_.InGroup } }) } } else { $null })
    $row | Add-Member -NotePropertyName description -NotePropertyValue "$($r.Description)"
    # the twin (the same definition, the other group type) as the group panel links it: { objectId, name }
    $row | Add-Member -NotePropertyName twin -NotePropertyValue $(if ($tw) { [pscustomobject]@{ objectId = "$($tw.Id)"; name = "$($tw.DisplayName)" } } else { $null })
    # the group panel's parity (the grid's comes from the route): none before the first full sync has ended (item 39)
    $row | Add-Member -Force -NotePropertyName parity -NotePropertyValue $(if (Test-EpsTgtFullSyncDone -ConnectionString $ConnectionString) { Get-EpsTgtParityColour -Expected $r.ExpectedCount -Actual $r.MemberCount -ProcessingState "$($r.ProcessingState)" } else { $null })
    $row | Add-Member -NotePropertyName links -NotePropertyValue @(foreach ($l in $links) { [pscustomobject]@{ kind = "$($l.TargetKind)"; targetId = "$($l.TargetId)"; targetName = "$($l.TargetName)"; targetType = "$($l.TargetType)"; role = "$($l.Role)"; filter = $(if ($l.FilterId -is [string] -and $l.FilterId) { if ($l.FilterName -is [string] -and $l.FilterName) { "$($l.FilterName)" } else { "$($l.FilterId)" } } else { '' }); filterId = "$($l.FilterId)"; filterMode = "$($l.FilterMode)"; intent = "$($l.Intent)"; expectedBy = "$($l.ExpectedBy)" } })
    $row
}

# =========================================================== name prefixes (2.1.94; owner 2026-12-06: "can we support to filter or read groups
# with a different naming convention. fx i want to mirate from entra-ca- to eps-entra-ca-" / "and intune- to eps-intune_" / "default prefix
# is eps-" / "correction: eps_ for intune"). Every ACCEPTED prefix of a package maps onto the same definitions; every name EPS builds gets
# the TARGET prefix. Read only: renaming the existing groups is a later release (Get-EpsTgtRenamePreview shows what it would do).
function Get-EpsTgtSettingOr {
    # a setting (Get-EpsSetting, EPS-Scheduler) when there is a database, else the default; a failed read = the default
    param([string]$ConnectionString, [Parameter(Mandatory)][string]$Name, [string]$Default)
    if (-not $ConnectionString) { return $Default }
    try {
        $v = if (Get-Command Get-EpsSetting -ErrorAction SilentlyContinue) { Get-EpsSetting -ConnectionString $ConnectionString -Name $Name -Default $Default }
             else { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $Name } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n' }
        $v = "$v".Trim().Trim('"').Trim()
        if ($v) { $v } else { $Default }
    } catch { $Default }
}

function Get-EpsTgtPrefixes {
    <# The name prefixes of a package: Accepted = every prefix a group of the package may carry (longest first, the target always in it),
       Target = the prefix every name EPS builds gets. From the settings Targeting.Prefixes.<package> (a comma list) and
       Targeting.TargetPrefix.<package>; without a connection string (pure calls, the shipped content) the defaults. A prefix that is not
       letters, digits, '-' and '_' only, does not end with '-' or '_' (every package separator is one of them) or is over 40 characters
       is ignored with a warning (-Log; the TargetingSync's log). A package without prefixes (none but CA and Intune today) -> Target ''.
       -> @{ Package; Accepted = @(); Target; Warnings = @() } #>
    param([string]$ConnectionString, [Parameter(Mandatory)][string]$Package, [scriptblock]$Log = { param($l, $m) })
    $acc = $null; $tgt = $null
    if ($Package -eq 'CA') {
        $acc = Get-EpsTgtSettingOr -ConnectionString $ConnectionString -Name 'Targeting.Prefixes.CA' -Default 'EPS_Entra_CA_,Entra-CA-,Entra-SSPR-'
        $tgt = Get-EpsTgtSettingOr -ConnectionString $ConnectionString -Name 'Targeting.TargetPrefix.CA' -Default 'EPS_Entra_CA_'
    } elseif ($Package -eq 'Intune') {
        $acc = Get-EpsTgtSettingOr -ConnectionString $ConnectionString -Name 'Targeting.Prefixes.Intune' -Default 'EPS_Intune_,Intune_,Intune-'
        $tgt = Get-EpsTgtSettingOr -ConnectionString $ConnectionString -Name 'Targeting.TargetPrefix.Intune' -Default 'EPS_Intune_'
    } else { return @{ Package = $Package; Accepted = @(); Target = ''; Warnings = @() } }
    $warn = [System.Collections.Generic.List[string]]::new()
    $okPx = { param($p) "$p".Length -le 40 -and "$p" -match '^[A-Za-z0-9_-]+$' -and "$p" -match '[-_]$' }
    $list = [System.Collections.Generic.List[string]]::new()
    foreach ($p in @("$acc" -split ',')) {
        $p = $p.Trim(); if (-not $p) { continue }
        if (-not (& $okPx $p)) { $warn.Add("targeting: the $Package name prefix '$p' is ignored - letters, digits, '-' and '_' only, ending with '-' or '_', at most 40 characters"); continue }
        if (-not @($list | Where-Object { $_ -ieq $p }).Count) { $list.Add($p) }
    }
    $t = "$tgt".Trim()
    # the target is what every NEW name starts with: '_' only (Test-EpsTgtNamePart); an accepted prefix may be a v1 dashed one
    $tOk = Test-EpsTgtNamePart -Text $t
    if (-not (& $okPx $t) -or -not $tOk.Ok) {
        $fb = if ($ConnectionString) { (Get-EpsTgtPrefixes -Package $Package).Target } else { '' }
        $warn.Add("targeting: the $Package target prefix '$t' is ignored ($(if (-not $tOk.Ok) { $tOk.Reason } else { "letters, digits and '_' only, ending with '_', at most 40 characters" })) - '$fb' is used")
        $t = $fb
    }
    if ($t -and -not @($list | Where-Object { $_ -ieq $t }).Count) { $list.Add($t) }
    foreach ($w in $warn) { & $Log 'Warning' $w }
    @{ Package = $Package; Accepted = @($list | Sort-Object -Stable @{ Expression = { $_.Length }; Descending = $true }); Target = $t; Warnings = @($warn) }
}

# 2.1.146 NEW-NAMES-1 (DESIGN 15.2b; owner 2026-12-17: "keep in mind that the ca + intune must use the new groups"): several groups can carry
# ONE definition - v1's Intune_X beside EPS_Intune_X. A new use takes the one with the chosen prefix. A package in this list has no
# fallback to an old name.
$script:EpsTgtNewNamesOnly = @('CA', 'Intune')

function Test-EpsTgtNewName {
    # PURE. Does the group carry the chosen prefix (the package's target prefix; SSPR's EPS_Entra_SSPR_ belongs to EPS_Entra_CA_)?
    param([AllowEmptyString()][string]$Name, [AllowEmptyString()][string]$Prefix)
    if (-not $Name -or -not $Prefix) { return $false }
    $Name.StartsWith($Prefix, [StringComparison]::OrdinalIgnoreCase) -or ($Prefix -match '(?i)_CA_$' -and $Name.StartsWith(($Prefix -replace '(?i)_CA_$', '_Registration_'), [StringComparison]::OrdinalIgnoreCase)) -or ($Prefix -match '(?i)_CA_$' -and $Name.StartsWith(($Prefix -replace '(?i)_CA_$', '_SSPR_'), [StringComparison]::OrdinalIgnoreCase))
}

function Select-EpsTgtOfType {
    # PURE. The group of -Type among the groups of ONE definition (rows with DisplayName, GroupType): the one with the chosen prefix first;
    # none = another one, but never with -NewOnly (then $null: it is created, an old name is not offered)
    param([object[]]$Groups = @(), [Parameter(Mandatory)][string]$Type, [AllowEmptyString()][string]$Prefix, [switch]$NewOnly)
    $of = @($Groups | Where-Object { $_ -and "$($_.GroupType)" -eq $Type })
    $new = @($of | Where-Object { Test-EpsTgtNewName -Name "$($_.DisplayName)" -Prefix $Prefix })
    if ($new.Count) { return $new[0] }
    if ($NewOnly -or -not $of.Count) { return $null }
    $of[0]
}

function Get-EpsTgtChosenType {
    # SQL READ. The chosen group type of a package: EpsAssigned = Assigned, EntraDynamic = Dynamic, '' = not chosen
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Package = 'CA')
    $v = if (Get-Command Get-EpsPackageGroupType -ErrorAction SilentlyContinue) { Get-EpsPackageGroupType -ConnectionString $ConnectionString -Package $Package } else { "$(Get-EpsTgtSettingOr -ConnectionString $ConnectionString -Name 'CA.GroupType' -Default '')".Trim() }
    switch ("$v") { 'EpsAssigned' { 'Assigned' } 'EntraDynamic' { 'Dynamic' } default { '' } }
}

function Get-EpsTgtPrefixValues {
    # PURE: the values of the package's prefix slots (CA: Prefix + Product, Intune: Product) a name prefix stands for - a word of the prefix
    # that is a token of the slot's dimension (EPS_Entra_SSPR_ / Entra-SSPR- -> Product SSPR), else the slot's default (EPS_Entra_CA_, Contoso_CA_ -> CA)
    param([Parameter(Mandatory)]$Package, [AllowEmptyString()][string]$Prefix)
    $words = @("$Prefix" -split '[-_]' | Where-Object { $_ })
    $o = [ordered]@{}
    foreach ($slot in @($Package.PrefixSlots)) {
        $d = $Package.SlotDim[$slot]; if (-not $d) { continue }
        $v = @($d.values | Where-Object { $vv = $_; @(@($vv.token) + @($vv.aliases) | Where-Object { "$_" -and $words -contains "$_" }).Count })[0]
        if (-not $v) { $v = Get-EpsTgtDefaultValue -Dimension $d }
        if ($v) { $o["$($d.id)"] = "$($v.id)" }
    }
    $o
}

function New-EpsTgtPrefixedPackage {
    <# PURE: an indexed package -> a COPY with its name prefixes: Prefixes = [{ Prefix; Norm; Values }] = the accepted ones, the target
       and the target's variants for the other prefix-slot values (EPS_Entra_CA_ -> EPS_Entra_SSPR_, so an SSPR group EPS builds parses
       back), longest first; TargetPrefix = the target. #>
    param([Parameter(Mandatory)]$Package, [string[]]$Accepted = @(), [string]$Target)
    $p = @{}; foreach ($k in $Package.Keys) { $p[$k] = $Package[$k] }
    $all = [System.Collections.Generic.List[string]]::new()
    $add = { param($x) if ("$x" -and -not @($all | Where-Object { $_ -ieq "$x" }).Count) { $all.Add("$x") } }
    foreach ($a in @($Accepted)) { & $add $a }
    if ($Target) {
        & $add $Target
        $tv = Get-EpsTgtPrefixValues -Package $p -Prefix $Target
        foreach ($slot in @($p.PrefixSlots)) {
            $d = $p.SlotDim[$slot]; if (-not $d) { continue }
            $cur = @($d.values | Where-Object { "$($_.id)" -eq "$($tv["$($d.id)"])" })[0]
            if (-not $cur -or -not "$($cur.token)") { continue }
            $rx = "(?i)(?<=^|[-_])$([regex]::Escape("$($cur.token)"))(?=[-_]|$)"
            if ($Target -notmatch $rx) { continue }
            foreach ($v in @($d.values)) { if ("$($v.id)" -ne "$($cur.id)" -and "$($v.token)") { & $add ([regex]::Replace($Target, $rx, "$($v.token)")) } }
        }
    }
    $p.Prefixes = @(@(foreach ($x in $all) { [pscustomobject]@{ Prefix = $x; Norm = (ConvertTo-EpsTgtNormalName -Name $x -Package $p); Values = (Get-EpsTgtPrefixValues -Package $p -Prefix $x) } }) | Sort-Object -Stable @{ Expression = { $_.Prefix.Length }; Descending = $true })
    $p.TargetPrefix = "$Target"
    $p
}

function Get-EpsTgtPrefixMatch {
    # PURE: the longest accepted prefix a name starts with, case-insensitive (the exact spelling first - Intune- before Intune_ for v1's
    # dashed names -, then with the separators normalised), or $null
    param([AllowEmptyString()][string]$Name, [Parameter(Mandatory)]$Package)
    foreach ($x in @($Package.Prefixes)) { if ($Name.StartsWith($x.Prefix, [StringComparison]::OrdinalIgnoreCase)) { return $x } }
    $n = ConvertTo-EpsTgtNormalName -Name $Name -Package $Package
    foreach ($x in @($Package.Prefixes)) { if ($n.StartsWith($x.Norm, [StringComparison]::OrdinalIgnoreCase)) { return $x } }
    $null
}

function Get-EpsTgtNameKey {
    # PURE: the name index key = the package, the prefix slots' values and the rest of the name (separators normalised, lower case) - ONE key
    # for a name under any accepted prefix (Entra-CA-X = EPS_Entra_CA_X; Intune_X = Intune-X = EPS_Intune_X; Entra-SSPR-X stays SSPR)
    param([AllowEmptyString()][string]$Name, [Parameter(Mandatory)]$Package)
    $n = ConvertTo-EpsTgtNormalName -Name $Name -Package $Package
    $m = if (@($Package.Prefixes).Count) { Get-EpsTgtPrefixMatch -Name $Name -Package $Package }
    if (-not $m) { return "$($Package.Id)||$($n.ToLowerInvariant())" }
    "$($Package.Id)|$(@($m.Values.Values) -join ',')|$($n.Substring([math]::Min($n.Length, $m.Prefix.Length)).ToLowerInvariant())"
}

function Get-EpsTgtBuildPrefix {
    # PURE: the prefix a NEW name gets - the target (or -Prefix) with the prefix slots the spec asks for (an SSPR definition under
    # EPS_Entra_CA_ -> EPS_Entra_SSPR_); else the first accepted prefix that carries them; else the target as it is
    param([Parameter(Mandatory)]$Package, $Spec, [string]$Prefix)
    $base = if ($Prefix) { $Prefix } else { "$($Package.TargetPrefix)" }
    $want = [ordered]@{}
    foreach ($slot in @($Package.PrefixSlots)) {
        $d = $Package.SlotDim[$slot]; if (-not $d) { continue }
        $id = "$($d.id)"
        $want[$id] = if ($Spec -and $Spec.Contains($id) -and "$($Spec[$id])") { "$($Spec[$id])" } else { "$((Get-EpsTgtDefaultValue -Dimension $d).id)" }
    }
    $same = { param($vals) -not @($want.Keys | Where-Object { "$($vals[$_])" -ne "$($want[$_])" }).Count }
    $have = Get-EpsTgtPrefixValues -Package $Package -Prefix $base
    if (& $same $have) { return $base }
    $cand = $base
    foreach ($k in @($want.Keys)) {
        $from = Get-EpsTgtDimensionValue -Package $Package -DimensionId $k -ValueId "$($have[$k])"; $to = Get-EpsTgtDimensionValue -Package $Package -DimensionId $k -ValueId "$($want[$k])"
        if ($from -and $to -and "$($from.token)" -and "$($to.token)") { $cand = [regex]::Replace($cand, "(?i)(?<=^|[-_])$([regex]::Escape("$($from.token)"))(?=[-_]|$)", "$($to.token)") }
    }
    if (& $same (Get-EpsTgtPrefixValues -Package $Package -Prefix $cand)) { return $cand }
    foreach ($x in @($Package.Prefixes)) { if (& $same $x.Values) { return $x.Prefix } }
    $base
}

function Use-EpsTgtContentPrefixes {
    # the content with each package's prefixes from the settings: the SAME object when they are what it has, else a copy (the shipped
    # content is shared per process and never changed)
    param([Parameter(Mandatory)]$Content, [string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    if (-not $ConnectionString) { return $Content }
    $pks = [ordered]@{}; $changed = $false
    foreach ($id in @($Content.Packages.Keys)) {
        $p = $Content.Packages[$id]; $pks[$id] = $p
        if (-not @($p.PrefixSlots).Count) { continue }
        $px = Get-EpsTgtPrefixes -ConnectionString $ConnectionString -Package $id -Log $Log
        if (-not $px.Target) { continue }
        $np = New-EpsTgtPrefixedPackage -Package $p -Accepted $px.Accepted -Target $px.Target
        if ((@($np.Prefixes | ForEach-Object { $_.Prefix }) -join '|') -cne (@($p.Prefixes | ForEach-Object { $_.Prefix }) -join '|') -or $np.TargetPrefix -cne "$($p.TargetPrefix)") { $pks[$id] = $np; $changed = $true }
    }
    if (-not $changed) { return $Content }
    $c2 = @{}; foreach ($k in $Content.Keys) { $c2[$k] = $Content[$k] }
    $c2.Packages = $pks
    $c2
}

# =========================================================== 2.1.116 item 33 (TARGETING-ADJUSTMENTS v5: "Per-tenant name tokens (Danish/English)" -
# phase 1, naming). A tenant gives its OWN name token to a dimension value (setting Targeting.Tokens.<package>, a list of
# "<dimension>/<value>=<token>", e.g. "Language/Danish=Dansk"): the names EPS builds use it, and the token the value had (shipped or the
# customer's copy) stays an ALIAS, so every name and rule written with it still parses into the same value. A device profile dimension
# (operator 'token') matches its token in the profile string, so its rule follows the tenant's token too. Changing this setting
# changes nothing in the tenant: a group's name changes only through the rename preview, its rule only through the rule preview.
function ConvertFrom-EpsTgtTokenSetting {
    # PURE. 'Language/Danish=Dansk; Tier/Tier3=T3' (';' or ',' or new lines between entries) -> @{ Items = @(@{ Dim; Value; Token }); Errors = @() }
    param([AllowEmptyString()][string]$Text)
    $items = [System.Collections.Generic.List[object]]::new(); $err = [System.Collections.Generic.List[string]]::new()
    foreach ($e in @("$Text" -split '[;,\r\n]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        if ($e -match '^([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})\s*=\s*(.*)$') { $items.Add(@{ Dim = $Matches[1]; Value = $Matches[2]; Token = $Matches[3].Trim() }) }
        else { $err.Add("'$e' is not <dimension>/<value>=<token>") }
    }
    @{ Items = @($items); Errors = @($err) }
}

function Get-EpsTgtBaseToken {
    # PURE: the token a value has without the tenant's own (the shipped / customer copy's token)
    param($Value)
    if ($Value.PSObject.Properties['baseToken']) { "$($Value.baseToken)" } else { "$($Value.token)" }
}

function Test-EpsTgtTokenOverrides {
    <# PURE. The tenant's name tokens of ONE package (-Package: indexed, Initialize-EpsTgtPackage) -> @{ Ok; Reasons }. Each: a name
       dimension of the package with a value dictionary (not free text, not a pattern), a value that HAS a token (an empty token - Prod,
       Include - stays empty), a token of letters, digits and '_' (1-60, not starting or ending with '_', no '-': Test-EpsTgtNamePart),
       at most one per value, never the token or alias of ANOTHER value of the same dimension (a name must parse back to one value), and
       in a device profile dimension (operator 'token') never a part of another value's token or the other way round (item 4: Tier2 vs
       Tier20 - the rule matches by text). #>
    param([Parameter(Mandatory)]$Package, [object[]]$Items = @())
    $why = [System.Collections.Generic.List[string]]::new(); $seen = @{}
    $want = @{}; foreach ($it in @($Items)) { $want["$($it.Dim)/$($it.Value)".ToLowerInvariant()] = "$($it.Token)" }
    foreach ($it in @($Items)) {
        $k = "$($it.Dim)/$($it.Value)"
        if ($seen.ContainsKey($k.ToLowerInvariant())) { $why.Add("$k is given twice"); continue }; $seen[$k.ToLowerInvariant()] = 1
        $d = $Package.Dims["$($it.Dim)"]
        if (-not $d -or $d.freeText -or $d.pattern -or -not @($d.values).Count) { $why.Add("$k`: '$($it.Dim)' is not a dimension of the $($Package.Id) package with values"); continue }
        $v = @($d.values | Where-Object { "$($_.id)" -ceq "$($it.Value)" })[0]
        if (-not $v) { $why.Add("$k`: '$($it.Value)' is not a value of $($d.name)"); continue }
        if (-not (Get-EpsTgtBaseToken $v)) { $why.Add("$k`: this value is left out of the name - it takes no token"); continue }
        $t = "$($it.Token)"
        if ($t -cnotmatch '^[A-Za-z0-9](?:[A-Za-z0-9_]{0,58}[A-Za-z0-9])?$') { $why.Add("$k`: the token '$t' is letters, digits and _ (1 to 60, not starting or ending with _)"); continue }
        $np = Test-EpsTgtNamePart -Text $t; if (-not $np.Ok) { $why.Add("$k`: $($np.Reason)"); continue }
        # the tokens of the dimension's OTHER values as they would be (their own new token, else their token) + their aliases
        $others = @(foreach ($o in @($d.values | Where-Object { "$($_.id)" -cne "$($v.id)" })) {
            $ok = "$($d.id)/$($o.id)".ToLowerInvariant()
            $ot = if ($want.ContainsKey($ok)) { $want[$ok] } else { Get-EpsTgtBaseToken $o }
            [pscustomobject]@{ Id = "$($o.id)"; Tokens = @(@($ot) + @(Get-EpsTgtBaseToken $o) + @($o.aliases) | Where-Object { "$_" } | ForEach-Object { ConvertTo-EpsTgtNormalName -Name "$_" -Package $Package } | Select-Object -Unique) } })
        $tn = ConvertTo-EpsTgtNormalName -Name $t -Package $Package
        $clash = @($others | Where-Object { @($_.Tokens) -icontains $tn })
        if ($clash.Count) { $why.Add("$k`: '$t' is already the token of $(@($clash | ForEach-Object { "$($d.id)/$($_.Id)" }) -join ', ')"); continue }
        if ("$($d.operator)" -eq 'token') {
            $sub = @($others | Where-Object { $o = $_; @($o.Tokens | Where-Object { "$_".IndexOf($tn, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or $tn.IndexOf("$_", [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count })
            if ($sub.Count) { $why.Add("$k`: '$t' and the token of $(@($sub | ForEach-Object { "$($d.id)/$($_.Id)" }) -join ', ') contain one another - a device profile is matched by its text, so they must not (Tier2 vs Tier20)") }
        }
    }
    @{ Ok = -not $why.Count; Reasons = @($why) }
}

function Get-EpsTgtTokenOverrides {
    # the tenant's name tokens of a package from the settings (Targeting.Tokens.<package>) -> @{ Items; Errors }; no database = none
    param([string]$ConnectionString, [Parameter(Mandatory)][string]$Package)
    if (-not $ConnectionString) { return @{ Items = @(); Errors = @() } }
    ConvertFrom-EpsTgtTokenSetting -Text (Get-EpsTgtSettingOr -ConnectionString $ConnectionString -Name "Targeting.Tokens.$Package" -Default '')
}

function New-EpsTgtTokenPackage {
    # PURE. A copy of an indexed package with the tenant's tokens (-Items, checked already): each value's token replaced, the token it
    # had kept as baseToken and as an alias; the copy indexed again (Initialize-EpsTgtPackage) with the package's prefixes kept
    param([Parameter(Mandatory)]$Package, [object[]]$Items = @())
    $raw = (ConvertTo-Json -InputObject $Package.Raw -Depth 30 -Compress) | ConvertFrom-Json -Depth 30
    foreach ($it in @($Items)) {
        $d = @($raw.dimensions | Where-Object { "$($_.id)" -ceq "$($it.Dim)" })[0]; if (-not $d) { continue }
        $v = @($d.values | Where-Object { "$($_.id)" -ceq "$($it.Value)" })[0]; if (-not $v) { continue }
        $old = Get-EpsTgtBaseToken $v
        $v | Add-Member -Force -NotePropertyName baseToken -NotePropertyValue $old
        $v | Add-Member -Force -NotePropertyName aliases -NotePropertyValue @(@(@($v.aliases) + @($old)) | Where-Object { "$_" -and "$_" -cne "$($it.Token)" } | Select-Object -Unique)
        $v | Add-Member -Force -NotePropertyName token -NotePropertyValue "$($it.Token)"
    }
    $np = Initialize-EpsTgtPackage -Package $raw
    if (@($Package.PrefixSlots).Count -and "$($Package.TargetPrefix)") { $np = New-EpsTgtPrefixedPackage -Package $np -Accepted @($Package.Prefixes | ForEach-Object { "$($_.Prefix)" }) -Target "$($Package.TargetPrefix)" }
    $np
}

function Use-EpsTgtContentTokens {
    # the content with each package's tenant tokens (Targeting.Tokens.<package>): the SAME object when there are none, else a copy (the
    # shipped content is shared per process and never changed). Entries that do not pass Test-EpsTgtTokenOverrides are left out and said.
    param([Parameter(Mandatory)]$Content, [string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    if (-not $ConnectionString) { return $Content }
    $pks = [ordered]@{}; $changed = $false
    foreach ($id in @($Content.Packages.Keys)) {
        $p = $Content.Packages[$id]; $pks[$id] = $p
        $ov = Get-EpsTgtTokenOverrides -ConnectionString $ConnectionString -Package $id
        foreach ($e in @($ov.Errors)) { & $Log 'Warning' "name tokens of $id`: $e - left out" }
        $good = [System.Collections.Generic.List[object]]::new()
        foreach ($it in @($ov.Items)) { $t = Test-EpsTgtTokenOverrides -Package $p -Items @(@($good) + @($it)); if ($t.Ok) { $good.Add($it) } else { & $Log 'Warning' "name tokens of $id`: $(@($t.Reasons)[-1]) - left out" } }
        if (-not $good.Count) { continue }
        $pks[$id] = New-EpsTgtTokenPackage -Package $p -Items @($good); $changed = $true
    }
    if (-not $changed) { return $Content }
    $c2 = @{}; foreach ($k in $Content.Keys) { $c2[$k] = $Content[$k] }
    $c2.Packages = $pks; $c2.NameIndex = $null
    $c2
}

function Get-EpsTgtRenamePreview {
    <# GET /api/targeting/packages/{pkg}/rename-preview - READ ONLY, nothing is renamed: every managed group of the package that is not on
       its target prefix (an Intune name with a '-' too: Intune names are built with '_' only), with the name EPS would give it - built from
       the name's own dimensions (else its definition + group type) on the target prefix, checked against Entra's limits and for a clash
       with an existing group name or another new name. A group kept only by its EPS: tag under a name outside the prefixes is not listed.
       -> [pscustomobject]@{ package; targetPrefix; acceptedPrefixes; total; renamable; note; rows = [{ objectId, name, newName, prefix,
       targetPrefix, definitionId, groupType, ok, reason }] } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Package)
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString
    $pk = $c.Packages[$Package]; if (-not $pk) { throw "targeting package '$Package' does not exist" }
    $all = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT ObjectId, DisplayName, DefinitionId, PackageId, GroupType, Prefix, Unmanaged FROM eps.TgtGroupSnap')
    $taken = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in $all) { [void]$taken.Add("$($r.DisplayName)") }
    $newSeen = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @($all | Where-Object { "$($_.PackageId)" -eq $Package -and -not [bool]$_.Unmanaged } | Sort-Object DisplayName)) {
        $name = "$($r.DisplayName)"
        $p = ConvertFrom-EpsTgtName -Name $name -Package $pk -Content $c
        $px = if ("$($r.Prefix)") { "$($r.Prefix)" } else { "$($p.Prefix)" }
        if (-not $px) { continue }
        $def = if ("$($r.DefinitionId)") { $c.Definitions["$($r.DefinitionId)"] }
        $spec = if ($p.Parsed) { $p.Dims } elseif ($def) { ConvertTo-EpsTgtSpec -Definition $def -Package $pk -GroupType "$($r.GroupType)" } else { $null }
        $tp = Get-EpsTgtBuildPrefix -Package $pk -Spec $spec
        $dashed = $name.Contains('-')   # names are built with '_' only (Test-EpsTgtNamePart): a dashed name is off the target naming too
        if ($px -ieq $tp -and -not $dashed) { continue }
        $why = [System.Collections.Generic.List[string]]::new(); $new = $null
        try {
            if ($p.Parsed) { $new = ConvertTo-EpsTgtName -Spec $p.Dims -Package $pk -Prefix $tp }
            elseif ($def) { $new = ConvertTo-EpsTgtName -Definition $def -GroupType "$($r.GroupType)" -Package $pk -Prefix $tp }
            else { $why.Add('the name does not parse and the group has no definition') }
        } catch { $why.Add("the new name cannot be built: $($_.Exception.Message)") }
        if ($new) {
            foreach ($w in @((Test-EpsTgtNameLimits -Name $new).Reasons)) { $why.Add("$w") }
            if ($new -ine $name -and $taken.Contains($new)) { $why.Add('a group with this name exists') }
            if ($newSeen.ContainsKey($new)) { $why.Add("another group would get the same name ($($newSeen[$new]))") } else { $newSeen[$new] = $name }
        }
        $rows.Add([pscustomobject]@{ objectId = "$($r.ObjectId)"; name = $name; newName = $(if ($new) { $new } else { '' }); prefix = $px; targetPrefix = $tp
            definitionId = "$($r.DefinitionId)"; groupType = "$($r.GroupType)"; ok = -not $why.Count; reason = ($why -join '; ') })
    }
    [pscustomobject]@{ package = $Package; targetPrefix = "$($pk.TargetPrefix)"; acceptedPrefixes = @($pk.Prefixes | ForEach-Object { $_.Prefix }); total = $rows.Count
        renamable = @($rows | Where-Object { $_.ok }).Count; note = 'A SuperAdmin renames them with Rename (2.1.103): the plan first, one group at a time, read back.'; rows = @($rows) }
}

function Get-EpsTgtMembers {
    <# GET /api/targeting/groups/{objectId}/members: the member snapshot [{ id, displayName, type, state, addedBy, seenAtUtc }]
       (the route filters by view, pages and exports). state (from the definition's EPS filter over eps.TgtObject, FAIL CLOSED
       - no answer = $null for every row): expected = a member in scope; unmanaged = a member out of scope; missing = in scope
       but not a member (rows built from eps.TgtObject; only when the group's full member list was read, <= 5000).
       addedBy: rule (a Dynamic group) | eps (the membership engine's last applied live write added it) | '' #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$ObjectId)
    $g = [guid]::Empty; if (-not [guid]::TryParse($ObjectId, [ref]$g)) { return @() }
    $grp = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = $g } -Query 'SELECT DisplayName, DefinitionId, GroupType, MembershipRule, MemberCount, Unmanaged FROM eps.TgtGroupSnap WHERE ObjectId = @id')[0]
    $mem = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = $g } -Query 'SELECT MemberId, DisplayName, MemberType, SeenAtUtc FROM eps.TgtMemberSnap WHERE GroupObjectId = @id ORDER BY DisplayName')
    $eps = @{}
    if ($grp -and "$($grp.GroupType)" -ne 'Dynamic') {
        foreach ($l in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = $g } -Query "SELECT CONVERT(NVARCHAR(40), MemberId) AS MemberId, Action FROM eps.GroupMemberChange WHERE GroupObjectId = @id AND Status = 'Applied' AND Mode = 'Live' ORDER BY AtUtc, ChangeId")) { $eps["$($l.MemberId)".ToLowerInvariant()] = "$($l.Action)" }
    }
    $added = { param($id) if ($grp -and "$($grp.GroupType)" -eq 'Dynamic') { 'rule' } elseif ($eps["$id".ToLowerInvariant()] -eq 'Add') { 'eps' } else { '' } }
    $scope = $null; $fullScope = $false
    if ($grp -and $grp.DefinitionId -is [string] -and $grp.Unmanaged -ne $true) {
        $c = Get-EpsTgtContent -ConnectionString $ConnectionString
        $def = $c.Definitions["$($grp.DefinitionId)"]
        if ($def) {
            $twin = if ("$($grp.GroupType)" -ne 'Dynamic') { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ d = "$($grp.DefinitionId)" } -Query "SELECT TOP (1) MembershipRule FROM eps.TgtGroupSnap WHERE DefinitionId = @d AND GroupType = 'Dynamic'" }
            $basis = Get-EpsTgtGroupScopeBasis -Definition $def -Content $c -Rule $(if ($grp.MembershipRule -is [string]) { $grp.MembershipRule }) -TwinRule $(if ($twin -is [string]) { $twin })
            if ("$($grp.GroupType)" -eq 'Dynamic') { $basis = Use-EpsTgtOwnRule -Basis $basis -Own (Get-EpsTgtOwnRules -ConnectionString $ConnectionString) -Name "$($grp.DisplayName)" -GroupType 'Dynamic' -LiveRule "$($grp.MembershipRule)" -Lifecycle "$($def.lifecycle)" }
            $stage = $basis.Stage
            # 2.1.95 (review N): this runs inside a web request (one at a time; the health probe waits behind it) - the work is
            # BOUNDED: every synced object of the target type only up to $script:EpsTgtWebScopeMax (then "missing" is listed
            # too); above that only the group's own members are evaluated (expected / unmanaged, no "missing" list); a group
            # with more members than that gets no member state (the counts and parity stay the engine's)
            $types = @(switch ("$($def.target)") { 'Device' { 'device' } 'Both' { 'user', 'device' } default { 'user' } })
            $total = 0; foreach ($t in $types) { $total += [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ t = $t } -Query 'SELECT COUNT(*) FROM eps.TgtObject WHERE ObjectType = @t AND Deleted = 0') }
            $objs = @{}
            if ($total -le $script:EpsTgtWebScopeMax) { foreach ($t in $types) { $objs[$t] = @(Get-EpsTgtScopeObjects -ConnectionString $ConnectionString -Type $t) }; $fullScope = $true }
            elseif ($mem.Count -le $script:EpsTgtWebScopeMax) { $ids = @($mem | ForEach-Object { "$($_.MemberId)" }); foreach ($t in $types) { $objs[$t] = @(Get-EpsTgtScopeObjects -ConnectionString $ConnectionString -Type $t -Ids $ids) } }
            if ($objs.Count) {
                $s = Get-EpsTgtInScope -Definition $def -Stage $stage -Objects $objs -Content $c -Rule "$($basis.Rule)"
                if ($s.Ok) { $scope = $s }
            }
        }
    }
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($m in $mem) {
        $id = "$($m.MemberId)".ToLowerInvariant(); [void]$seen.Add($id)
        $st = if (-not $scope) { $null } elseif ($scope.Ids.Contains($id)) { 'expected' } elseif ("$($m.MemberType)" -in 'user', 'device') { 'unmanaged' } else { $null }
        $rows.Add([pscustomobject]@{ id = $id; displayName = "$($m.DisplayName)"; type = "$($m.MemberType)"; state = $st; addedBy = (& $added $id); seenAtUtc = $m.SeenAtUtc })
    }
    # missing: only against a full member list (a group over 5000 members has no list - its "missing" would be everybody)
    $listRead = $grp -and $grp.MemberCount -isnot [DBNull] -and $null -ne $grp.MemberCount -and [int]$grp.MemberCount -le 5000 -and ($mem.Count -gt 0 -or [int]$grp.MemberCount -eq 0)
    if ($scope -and $listRead -and $fullScope) {
        foreach ($id in @($scope.Ids | Sort-Object { $scope.Names[$_].Name })) {
            if ($seen.Contains($id)) { continue }
            $rows.Add([pscustomobject]@{ id = $id; displayName = "$($scope.Names[$id].Name)"; type = "$($scope.Names[$id].Type)"; state = 'missing'; addedBy = ''; seenAtUtc = $null })
        }
    }
    @($rows)
}

function Get-EpsTgtCaView {
    <# GET /api/targeting/ca: [{ policyId, number, name, state, guidance, guidanceSource, lifecycle, linked: [{ objectId, name,
       role, groupType, unmanaged }], targetingCheck, breakGlass }]. The guidance override is the setting
       Targeting.CaGuidance.<policyId> (the existing settings route, journaled). #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $pol = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT PolicyId, Number, DisplayName, State, GrantControls, AuthStrength, Guidance, GuidanceSource, BreakGlass, SeenAtUtc FROM eps.TgtCaSnap ORDER BY Number, DisplayName')
    $ov = @{}; foreach ($s in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Name, Value FROM eps.Setting WHERE Name LIKE 'Targeting.CaGuidance.%'")) { $ov["$($s.Name)".Substring(21).ToLowerInvariant()] = "$($s.Value)".Trim('"') }
    $ln = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT l.TargetId, l.ObjectId, l.Role, l.FilterId, l.FilterMode, l.Intent, g.DisplayName, g.GroupType, g.Lifecycle, g.Unmanaged, g.PackageId, g.DefinitionId, g.MemberCount, g.ExpectedCount, g.ProcessingState, CAST(NULL AS NVARCHAR(400)) AS FilterName FROM eps.TgtLinkSnap l LEFT JOIN eps.TgtGroupSnap g ON g.ObjectId = l.ObjectId WHERE l.TargetKind = 'CA'")
    $lc = Get-EpsTgtLinkContext -ConnectionString $ConnectionString
    $byPol = @{}; foreach ($l in $ln) { $k = "$($l.TargetId)".ToLowerInvariant(); if (-not $byPol[$k]) { $byPol[$k] = [System.Collections.Generic.List[object]]::new() }; $byPol[$k].Add($l) }
    @(foreach ($p in $pol) {
        $links = @($byPol["$($p.PolicyId)".ToLowerInvariant()] | Where-Object { $_ })
        $inc = @($links | Where-Object { $_.Role -eq 'Include' })
        $lifecycle = if (@($inc | Where-Object { "$($_.Lifecycle)" -like 'Pilot*' }).Count) { 'Pilot' } elseif ($inc.Count) { 'Prod' } else { '' }
        $items = @(foreach ($l in $links) { ConvertTo-EpsTgtLinkItem -Link $l -Context $lc -Package 'CA' })
        $warn = @($items | Where-Object { $_.unmanaged } | ForEach-Object { "$(if ($_.name) { $_.name } else { $_.objectId }) is not a managed targeting group" }) + @($items | Where-Object { $_.allowed -eq $false } | ForEach-Object { "$($_.name): a $($_.groupType) group is not allowed in this package" })
        $o = $ov["$($p.PolicyId)".ToLowerInvariant()]
        $sw = @($items | Where-Object { $_.switchAllowed })
        [pscustomobject]@{ policyId = "$($p.PolicyId)"; number = "$($p.Number)"; name = "$($p.DisplayName)"; state = "$($p.State)"
            guidance = $(if ($o) { $o } else { "$($p.Guidance)" }); guidanceSource = $(if ($o) { 'override' } else { 'default' }); lifecycle = $lifecycle
            linked = $items
            targetingCheck = $(if ($warn.Count) { 'warning' } else { 'ok' }); targetingNotes = @($warn); targetingWarnings = @($warn); breakGlass = "$($p.BreakGlass)"; seenAtUtc = $p.SeenAtUtc
            parity = $(if ($lc.Full) { Get-EpsTgtWorstColour @($items | Where-Object { $_.role -eq 'Include' } | ForEach-Object { $_.parity }) } else { $null })
            switchAllowed = [bool]$sw.Count; switchReason = $(if ($sw.Count) { '' } else { "$(@($items | Where-Object { $_.switchReason } | ForEach-Object { $_.switchReason })[0])" }) }
    })
}

function Get-EpsTgtLinkContext {
    # what the CA / Intune views need about every snapshot group: its twin (the same definition, the other type), the
    # content (allowed group types, assignment modes) and whether the first full sync has ended (item 39)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString
    $g = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, DisplayName, PackageId, DefinitionId, GroupType, MemberCount, ExpectedCount, ProcessingState FROM eps.TgtGroupSnap WHERE DefinitionId IS NOT NULL AND Unmanaged = 0')
    $twin = @{}
    foreach ($x in @($g | Group-Object DefinitionId)) {
        $px = "$($c.Packages["$(@($x.Group)[0].PackageId)"].TargetPrefix)"   # 2.1.146 NEW-NAMES-1: the twin with the chosen prefix first
        $d = Select-EpsTgtOfType -Groups $x.Group -Type 'Dynamic' -Prefix $px; $a = Select-EpsTgtOfType -Groups $x.Group -Type 'Assigned' -Prefix $px
        if ($d -and $a) { foreach ($y in $x.Group) { if ("$($y.GroupType)" -eq 'Dynamic') { $twin["$($y.Id)".ToLowerInvariant()] = $a } elseif ("$($y.GroupType)" -eq 'Assigned') { $twin["$($y.Id)".ToLowerInvariant()] = $d } } }
    }
    @{ Content = $c; Twins = $twin; Full = (Test-EpsTgtFullSyncDone -ConnectionString $ConnectionString) }
}

function ConvertTo-EpsTgtLinkItem {
    <# PURE. One CA / Intune link row (eps.TgtLinkSnap + its eps.TgtGroupSnap columns) -> the item the views carry: objectId /
       groupObjectId, name / groupName, role, groupType, mode (an Assigned group's assignment mode), filter (its name),
       filterId, filterMode, intent, unmanaged, allowed (the package allows the group type), twinObjectId, parity, and
       switchAllowed / switchReason (a Dynamic group whose Assigned twin is green - the preview checks the switch rules). #>
    param([Parameter(Mandatory)]$Link, [Parameter(Mandatory)][hashtable]$Context, [string]$Package)
    $known = $null -ne $Link.DisplayName -and "$($Link.DisplayName)" -ne ''
    $unm = (-not $known) -or $Link.Unmanaged -eq $true
    $def = if ($Link.DefinitionId) { $Context.Content.Definitions["$($Link.DefinitionId)"] }
    $pk = if ($Link.PackageId) { $Context.Content.Packages["$($Link.PackageId)"] } elseif ($Package) { $Context.Content.Packages[$Package] }
    $types = if ($pk) { @($pk.Raw.allowedGroupTypes | Where-Object { $_ }) } else { @() }
    $par = if ($Context.Full) { Get-EpsTgtParityColour -Expected $Link.ExpectedCount -Actual $Link.MemberCount -ProcessingState "$($Link.ProcessingState)" } else { $null }
    $tw = $Context.Twins["$($Link.ObjectId)".ToLowerInvariant()]
    $twPar = if ($tw -and $Context.Full) { Get-EpsTgtParityColour -Expected $tw.ExpectedCount -Actual $tw.MemberCount -ProcessingState "$($tw.ProcessingState)" } else { $null }
    # the switch HINT keeps its tolerance (within 2 members / 2 %: the live switch rules decide) - green is now exact only (review B M2)
    $twTol = $false
    if ($tw -and $Context.Full -and $null -ne $tw.ExpectedCount -and $tw.ExpectedCount -isnot [DBNull] -and $null -ne $tw.MemberCount -and $tw.MemberCount -isnot [DBNull] -and "$($tw.ProcessingState)" -in '', 'On', 'Evaluated', 'Succeeded') {
        $dd = [Math]::Abs([double]$tw.ExpectedCount - [double]$tw.MemberCount)
        $twTol = $dd -le 2 -or ([double]$tw.ExpectedCount -gt 0 -and $dd / [double]$tw.ExpectedCount -le 0.02)
    }
    # 2.1.146 NEW-NAMES-1: a policy or an Intune assignment is never switched to a group with an old name
    $twOld = [bool]($tw -and $pk -and $script:EpsTgtNewNamesOnly -contains "$($pk.Id)" -and -not (Test-EpsTgtNewName -Name "$($tw.DisplayName)" -Prefix "$($pk.TargetPrefix)"))
    $swOk = "$($Link.GroupType)" -eq 'Dynamic' -and $tw -and $twTol -and -not $twOld
    $why = if ("$($Link.GroupType)" -ne 'Dynamic') { '' } elseif (-not $tw) { 'No EPS-assigned group of this group' } elseif ($twOld) { 'Its EPS-assigned group has an old name - create the group with the chosen prefix first' } elseif (-not $Context.Full) { 'Not before the first full sync has ended' } elseif (-not $twTol) { "The members of the EPS-assigned group do not match yet ($(if ($twPar) { $twPar } else { 'no count yet' }))" } else { '' }
    $mode = if ("$($Link.GroupType)" -eq 'Assigned' -and $def) { "$($def.assignmentMode)" } else { '' }
    [pscustomobject]@{ objectId = "$($Link.ObjectId)"; definitionId = "$($Link.DefinitionId)"; groupObjectId = "$($Link.ObjectId)"; name = "$($Link.DisplayName)"; groupName = "$($Link.DisplayName)"; role = "$($Link.Role)"; groupType = "$($Link.GroupType)"
        mode = $mode; filter = $(if ($Link.FilterId) { if ($Link.FilterName) { "$($Link.FilterName)" } else { "$($Link.FilterId)" } } else { '' }); filterId = "$($Link.FilterId)"; filterMode = "$($Link.FilterMode)"; intent = "$($Link.Intent)"
        unmanaged = [bool]$unm; allowed = $(if (-not $known -or -not $types.Count) { $null } else { $types -contains "$($Link.GroupType)" })
        twinObjectId = $(if ($tw) { "$($tw.Id)" } else { '' }); parity = $par; switchAllowed = [bool]$swOk; switchReason = $why
        # 2.1.111 (the policy's Targeting card): the members it has and the members expected; $null = not read (never 0)
        members = $(if ($Link.MemberCount -is [int]) { [int]$Link.MemberCount } else { $null }); expected = $(if ($Link.ExpectedCount -is [int]) { [int]$Link.ExpectedCount } else { $null })
        # 2.1.111 review B: the twin's exact gap (its members against its expected number) - $null = not known (never 0)
        twinGap = $(if ($tw -and $tw.MemberCount -is [int] -and $tw.ExpectedCount -is [int]) { [Math]::Abs([int]$tw.MemberCount - [int]$tw.ExpectedCount) } else { $null }) }
}

# 2.1.146 INTUNE-DEFAULTS-1 (owner 2026-12-17: "i am missing what this is for"): Microsoft's built-in enrollment defaults always apply to
# everybody and cannot be assigned to a group, so nothing lists, counts, reports or assigns them
$script:EpsTgtIntuneDefaultWhy = 'a Microsoft default applies to everybody and cannot be assigned to a group'
function Test-EpsTgtIntuneDefault {
    # PURE. By its id, the part after the guid: <guid>_Default... or <guid>_WindowsRestore (a person's own one ends in _Limit, _SinglePlatformRestriction, ...)
    param([AllowEmptyString()][string]$Id)
    $Id -match '(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_(Default[a-z0-9]*|WindowsRestore)$'
}

# 2.1.151 INTUNE-SUGGEST-1 (owner 2026-12-18: "and default groups" / "i asked for this in design 1 month ago"): the Intune package group an
# Intune object should have, by its kind and platform (the shipped definitions from v1's Intune_Targeting_locked.config). Only a
# suggestion: nothing is linked by itself - "Link suggested group" opens the same Assign to a group (the one shared check).
function Get-EpsTgtIntuneSuggestedDefinition {
    # PURE. -> the definition id ('' = no suggestion: a policy set is assigned through its own items)
    param([string]$ObjectType, [string]$Platform)
    $t = "$ObjectType"; $p = "$Platform"
    if ($t -match '^(?i)policySets?$') { return '' }
    if ($t -match '(?i)ManagedAppProtections?$|^targetedManagedAppConfigurations?$|^enrollmentConfiguration|^deviceEnrollmentConfigurations$') { return 'Intune_Users_All' }
    if ($t -match '(?i)^(deviceShellScripts?|deviceCustomAttributeShellScripts?)$') { return 'Intune_macOS_All' }
    if ($t -match '(?i)^(autopilotProfile|windowsAutopilotDeploymentProfiles|windows(Feature|Quality|Driver)UpdateProfiles?|deviceManagementScripts?|deviceHealthScripts?|intents?)$') { return 'Intune_Windows_Client_All' }
    if ($p -match '(?i)mac') { return 'Intune_macOS_All' }
    if ($p -match '(?i)ios|ipad') { return 'Intune_iOS_All' }
    if ($p -match '(?i)android') { return 'Intune_Android_All' }
    if ($p -match '(?i)^webApp$') { return 'Intune_Users_All' }
    if ($p -match '(?i)windows|win32|winGet|officeSuite|microsoftStore|edge|update') { return 'Intune_Windows_Client_All' }
    'Intune_Devices_All'
}

function Get-EpsTgtSuggestedState {
    # PURE (2.1.151). The suggested group's state in plain words: linked | ready | not created | names or type not chosen | not known | '' (none)
    param([string]$DefinitionId, $Ready, $Group, [object[]]$Assignments = @())
    if (-not $DefinitionId) { return '' }
    if (-not $Ready) { return 'not known' }
    if (-not $Ready.PrefixChosen -or -not $Ready.TypeChosen) { return 'names or type not chosen' }
    if (-not $Group) { return 'not known' }
    $gid = "$($Group.ObjectId)".ToLowerInvariant()
    if ($gid -and @($Assignments | Where-Object { $_ -and "$($_.objectId)".ToLowerInvariant() -eq $gid -and "$($_.role)" -eq 'Include' }).Count) { return 'linked' }
    if ("$($Group.State)" -eq 'ready') { return 'ready' }
    if ("$($Group.State)" -eq 'missing') { return 'not created' }
    "$($Group.State)"
}

function Get-EpsTgtIntuneView {
    <# GET /api/targeting/intune: @{ readable; reason; rows = [{ objectId, name, objectType, platform, assignments: [{ groupObjectId,
       groupName, role, groupType, filter, intent }], lifecycle, targetingCheck, lastModified }] } - readable = $false (with
       the reason) while the Intune read rights are not granted yet (the part's state, item 8) #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $parts = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Part, Result, Reason, LastRunUtc FROM eps.TgtSyncState WHERE Part LIKE 'intune.%'")
    $refused = @($parts | Where-Object { $_.Result -ne 'ok' })
    $objs = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT ObjectId, Name, ObjectType, Platform, LastModifiedUtc, Assignments, Readable, Reason FROM eps.TgtIntuneSnap ORDER BY ObjectType, Name')
    $nAll = $objs.Count; $objs = @($objs | Where-Object { -not (Test-EpsTgtIntuneDefault "$($_.ObjectId)") })
    $ln = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT l.TargetId, l.ObjectId, l.Role, l.FilterId, l.FilterMode, l.Intent, g.DisplayName, g.GroupType, g.Lifecycle, g.Unmanaged, g.PackageId, g.DefinitionId, g.MemberCount, g.ExpectedCount, g.ProcessingState, f.Name AS FilterName FROM eps.TgtLinkSnap l LEFT JOIN eps.TgtGroupSnap g ON g.ObjectId = l.ObjectId LEFT JOIN eps.TgtFilterSnap f ON f.FilterId = l.FilterId WHERE l.TargetKind = 'Intune'")
    $lc = Get-EpsTgtLinkContext -ConnectionString $ConnectionString
    $by = @{}; foreach ($l in $ln) { $k = "$($l.TargetId)".ToLowerInvariant(); if (-not $by[$k]) { $by[$k] = [System.Collections.Generic.List[object]]::new() }; $by[$k].Add($l) }
    # 2.1.151 INTUNE-SUGGEST-1: each object's suggested package group - its name and whether it is in the tenant, from the one shared check
    # (Get-EpsDeployReady: the chosen prefix and type, the group by its stored id). Read once for the few definitions suggested.
    $sugOf = @{}; foreach ($o in $objs) { $sugOf["$($o.ObjectId)"] = Get-EpsTgtIntuneSuggestedDefinition -ObjectType "$($o.ObjectType)" -Platform "$($o.Platform)" }
    $sugDefs = @($sugOf.Values | Where-Object { $_ } | Select-Object -Unique)
    $sugRd = $null
    if ($sugDefs.Count) { try { $sugRd = Get-EpsDeployReady -ConnectionString $ConnectionString -Module 'Intune' -Needs @($sugDefs | ForEach-Object { @{ DefinitionId = $_; Role = 'include' } }) } catch { $sugRd = $null } }
    $sugG = @{}; if ($sugRd) { foreach ($g in @($sugRd.Groups)) { if ($g) { $sugG["$($g.DefinitionId)"] = $g } } }
    # 2.1.162 INTUNE-MOVE-1 (DESIGN 24.11, owner 2026-12-20 on this list: EPS_Intune_Windows_Client_All_Assigned suggested for an object on
    # Intune_Autopilot_ENT_Windows_Client_EntraJoined_Tier2_Danish_Dynamic, "Gap 0" and "Targeting check OK"): an object that uses an Entra dynamic group is
    # suggested ONLY that group's exact twin (the EPS-assigned group of the same definition: the same people), with the member difference against it from the
    # stored lists, by count - never a wider or narrower group. No twin = no suggestion, said. The kind / platform default stays for an object on no dynamic group.
    $twinOf = @{}; $twinDiff = @{}
    try {
        foreach ($mr in @(Get-EpsTgtMoveRows -ConnectionString $ConnectionString)) { $tw = "$($mr.twinObjectId)"; if ($tw -and -not @($mr.assigned | Where-Object { "$($_.id)" -ieq $tw }).Count) { $tw = '' }; $twinOf["$($mr.objectId)".ToLowerInvariant()] = @{ To = $tw; ToName = "$($mr.twinName)" } }
        if (Get-Command Get-EpsCaMovePairDiff -ErrorAction SilentlyContinue) {
            $tp = @(foreach ($l in $ln) { $k0 = "$($l.ObjectId)".ToLowerInvariant(); $t0 = $twinOf[$k0]; if ($t0 -and $t0.To) { @{ Slot = "$($l.Role)".ToLowerInvariant(); From = $k0; To = $t0.To } } })
            $twinDiff = Get-EpsCaMovePairDiff -ConnectionString $ConnectionString -Pairs $tp
        }
    } catch { $twinOf = @{}; $twinDiff = @{} }
    $rows = @(foreach ($o in $objs) {
        $a = @($by["$($o.ObjectId)".ToLowerInvariant()] | Where-Object { $_ })
        $inc = @($a | Where-Object Role -eq 'Include')
        $items = @(foreach ($x in $a) { ConvertTo-EpsTgtLinkItem -Link $x -Context $lc -Package 'Intune' })
        $warn = @($items | Where-Object { $_.unmanaged } | ForEach-Object { "$(if ($_.name) { $_.name } else { $_.objectId }) is not a managed targeting group" }) + @($items | Where-Object { $_.allowed -eq $false } | ForEach-Object { "$($_.name): a $($_.groupType) group is not allowed in this package" })
        $sd = "$($sugOf["$($o.ObjectId)"])"; $sg = $sugG[$sd]
        $sName = if ($sg -and "$($sg.Name)") { "$($sg.Name)" } else { $sd }; $sId = if ($sg -and "$($sg.ObjectId)") { "$($sg.ObjectId)" } else { '' }
        $sState = Get-EpsTgtSuggestedState -DefinitionId $sd -Ready $sugRd -Group $sg -Assignments $items
        # 2.1.162 INTUNE-MOVE-1 (DESIGN 24.11): on an Entra dynamic group = the exact twin only, with its difference (twinGap: people only in one of the two, summed;
        # $null = not known), never the kind / platform default
        $dl = @($a | Where-Object { $twinOf.ContainsKey("$($_.ObjectId)".ToLowerInvariant()) })
        $tws = @(foreach ($l in $dl) { $k0 = "$($l.ObjectId)".ToLowerInvariant(); $t0 = $twinOf[$k0]; $d0 = if ($t0.To) { $twinDiff["$("$($l.Role)".ToLowerInvariant())|$k0|$("$($t0.To)".ToLowerInvariant())"] }
            [ordered]@{ slot = "$($l.Role)".ToLowerInvariant(); fromId = $k0; fromName = "$($l.DisplayName)"; toId = "$($t0.To)"; toName = "$(if ($t0.To) { $t0.ToName })"; known = [bool]($d0 -and $d0.Known); onlyOld = $(if ($d0 -and $d0.Known) { [int]$d0.OnlyOld }); onlyNew = $(if ($d0 -and $d0.Known) { [int]$d0.OnlyNew }) } })
        $sKind = 'default'; $twinGap = $null
        if ($tws.Count) {
            $sKind = 'twin'; $sd = ''; $mk = @($tws | Where-Object { $_.toId }); $none = @($tws | Where-Object { -not $_.toId } | ForEach-Object { $_.fromName })
            $sName = (@($mk | ForEach-Object { $_.toName } | Select-Object -Unique) -join ', '); $sId = $(if ($mk.Count) { $mk[0].toId } else { '' })
            if ($mk.Count -and -not @($mk | Where-Object { -not $_.known }).Count) { $twinGap = [int](@($mk | ForEach-Object { [int]$_.onlyOld + [int]$_.onlyNew }) | Measure-Object -Sum).Sum }
            $sState = "$(if (-not $mk.Count) { '' } elseif ($null -eq $twinGap) { 'members not known' } elseif ($twinGap -eq 0) { 'the same people' } elseif ($twinGap -eq 1) { '1 person differs' } else { "$twinGap people differ" })$(if ($none.Count) { "$(if ($mk.Count) { '; ' })no EPS-assigned twin yet for $($none -join ', ')" })"
        }
        [pscustomobject]@{ objectId = "$($o.ObjectId)"; name = "$($o.Name)"; objectType = "$($o.ObjectType)"; platform = "$($o.Platform)"; readable = [bool]$o.Readable; reason = "$($o.Reason)"
            assignments = $items
            lifecycle = $(if (@($inc | Where-Object { "$($_.Lifecycle)" -like 'Pilot*' }).Count) { 'Pilot' } elseif ($inc.Count) { 'Prod' } else { '' })
            targetingCheck = $(if (-not $a.Count) { '' } elseif ($warn.Count) { 'warning' } else { 'ok' }); targetingWarnings = @($warn)
            parity = $(if ($lc.Full) { Get-EpsTgtWorstColour @($items | Where-Object { $_.role -eq 'Include' } | ForEach-Object { $_.parity }) } else { $null })
            lastModified = $o.LastModifiedUtc
            suggestedDefinitionId = $sd; suggestedGroup = $sName; suggestedGroupId = $sId; suggestedState = $sState
            suggestedKind = $sKind; twins = @($tws); twinGap = $twinGap }
    })
    [pscustomobject]@{ readable = -not $refused.Count -and [bool]$parts.Count; reason = $(if (-not $parts.Count) { 'not read yet - the targeting sync has not run' } elseif ($refused.Count) { (@($refused | ForEach-Object { "$($_.Part): $($_.Reason)" }) -join '; ') } else { '' }); microsoftDefaults = ($nAll - $objs.Count); rows = $rows }
}

function Get-EpsTgtSyncState {
    # GET /api/targeting/sync: per part, the last run / result / reason (+ the delta links' last delta and full read)
    param([Parameter(Mandatory)][string]$ConnectionString)
    [pscustomobject]@{
        parts = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Part, LastRunUtc, Result, Reason, Items FROM eps.TgtSyncState ORDER BY Part' | ForEach-Object { [pscustomobject]@{ part = "$($_.Part)"; lastRunUtc = $_.LastRunUtc; result = "$($_.Result)"; reason = "$($_.Reason)"; items = $_.Items } })
        delta = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Resource, LastDeltaUtc, LastFullUtc, LastResult FROM eps.TgtDeltaLink ORDER BY Resource' | ForEach-Object { [pscustomobject]@{ resource = "$($_.Resource)"; lastDeltaUtc = $_.LastDeltaUtc; lastFullUtc = $_.LastFullUtc; result = "$($_.LastResult)" } })
    }
}

function Export-EpsTgtDefinitions {
    # item 29 (phase 1, export): the package's definitions as JSON with the id map (definition id -> group object ids)
    param([string]$ConnectionString, [Parameter(Mandatory)][string]$Package)
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString
    $pk = $c.Packages[$Package]; if (-not $pk) { throw "targeting package '$Package' does not exist" }
    $map = @{}
    if ($ConnectionString) { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $Package } -Query 'SELECT DefinitionId, ObjectId, GroupType FROM eps.TgtGroupSnap WHERE PackageId = @p AND DefinitionId IS NOT NULL')) { $k = "$($r.DefinitionId)"; if (-not $map[$k]) { $map[$k] = [ordered]@{} }; $map[$k]["$($r.GroupType)"] = "$($r.ObjectId)" } }
    [ordered]@{ package = $pk.Raw; definitions = @($c.Definitions.Values | Where-Object { "$($_.package)" -eq $Package }); ringSets = @($c.RingSets | Where-Object { "$($_.package)" -eq $Package }); idMap = $map; exportedAtUtc = [datetime]::UtcNow.ToString('o') } | ConvertTo-Json -Depth 30
}

# ======================================================= scope + parity (the expected members, item 12 / 39) =====
function Get-EpsTgtParityColour {
    <# PURE. The web's rule (EPS-WebApi Get-EpsWebTgtParity): green only at an exact gap of 0 (2.1.111), yellow up to 2 members or 5 %, red above; a
       Paused / errored dynamic group is never green; NULL expected or actual = no colour ($null). #>
    param($Expected, $Actual, [string]$ProcessingState)
    if ($null -eq $Expected -or $null -eq $Actual -or $Expected -is [DBNull] -or $Actual -is [DBNull] -or "$Expected" -eq '' -or "$Actual" -eq '') { return $null }
    $e = [double]$Expected; $a = [double]$Actual; $d = [Math]::Abs($e - $a)
    # 2.1.111 review B M2 (owner: "green if 0"): green ONLY at an exact gap of 0; up to 2 members or 5 % = yellow ("Small difference"), above = red
    $col = if ($d -eq 0) { 'green' } elseif ($d -le 2 -or ($e -gt 0 -and $d / $e -le 0.05)) { 'yellow' } else { 'red' }
    if ($col -eq 'green' -and $ProcessingState -and $ProcessingState -notin 'On', 'Evaluated', 'Succeeded') { $col = 'yellow' }
    $col
}

function Get-EpsTgtWorstColour {
    # PURE: the worst of several parity colours (red > yellow > green); none with a colour = $null
    param([object[]]$Colours = @())
    $rank = @{ green = 1; yellow = 2; red = 3 }
    $c = @($Colours | Where-Object { $_ -and $rank.ContainsKey("$_") } | Sort-Object { $rank["$_"] } -Descending)
    if ($c.Count) { "$($c[0])" } else { $null }
}

function Test-EpsTgtFullSyncDone {
    # item 39: the first sync has ended = users AND devices have had a completed full read (eps.TgtDeltaLink.LastFullUtc)
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(DISTINCT Resource) FROM eps.TgtDeltaLink WHERE Resource IN ('users', 'devices') AND LastFullUtc IS NOT NULL") -eq 2 } catch { $false }
}

function Get-EpsTgtGroupStage {
    <# PURE. The -Stage New-EpsTgtFilter needs for a group: a stage-type lifecycle (the widened Pilot group) is at the stage its
       live rule shows (the highest _pilotN; an Assigned twin reads its Dynamic twin's rule); $null = it cannot be told (fail
       closed); any other lifecycle = 'Pilot1' (not read by the generator). #>
    param([Parameter(Mandatory)]$Definition, $Content, [string]$Rule, [string]$TwinRule)
    $pk = try { Get-EpsTgtPackageObject -Package "$($Definition.package)" -Content $Content } catch { $null }
    $lcDim = if ($pk) { $pk.Dims['Lifecycle'] }
    $lcVal = if ($lcDim) { @($lcDim.values | Where-Object { "$($_.id)" -eq "$($Definition.lifecycle)" })[0] }
    if (-not ($lcVal -and $lcVal.stage)) { return 'Pilot1' }
    foreach ($r in @($Rule, $TwinRule)) {
        # 2.1.96: the legacy hyphen form ("-pilot1", v1 drift) tells the stage too
        $n = @([regex]::Matches("$r", '(?i)[_\-]pilot(\d)') | ForEach-Object { [int]$_.Groups[1].Value } | Sort-Object -Descending)
        if ($n.Count) { return "Pilot$([math]::Min(3, [math]::Max(1, $n[0])))" }
    }
    # 2.1.135 D9: an EPS-filled pilot group with no Entra dynamic group reads the stage its policy's stage move STORED (Prod = the
    # widest ring, Pilot3); none stored = $null (fail closed, as before)
    $sv = if ($Content -and $Content.PilotStages) { "$($Content.PilotStages["$($Definition.id)"])" } else { '' }
    if ($sv -in 'Pilot1', 'Pilot2', 'Pilot3') { return $sv }
    if ($sv -eq 'Prod') { return 'Pilot3' }
    $null
}

function Use-EpsTgtContentPilotStages {
    # the content with the pilot stages the stage moves stored (eps.UplinkState 'groups.pilotstage.<CAnnn>' -> definition <CAnnn>_Pilot):
    # a COPY carrying PilotStages when there is one, else the same object
    param([Parameter(Mandatory)]$Content, [string]$ConnectionString)
    if (-not $ConnectionString) { return $Content }
    $m = @{}
    try { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Name, Value FROM eps.UplinkState WHERE Name LIKE N'groups.pilotstage.%'")) { $t = "$($r.Name)".Substring(18); $v = if ($r.Value -is [DBNull]) { '' } else { "$($r.Value)".Trim() }; if ($t -match '^CA\d{3}$' -and $v -in 'Pilot1', 'Pilot2', 'Pilot3', 'Prod') { $m["$($t)_Pilot"] = $v } } } catch { }
    if (-not $m.Count) { return $Content }
    $c2 = @{}; foreach ($k in $Content.Keys) { $c2[$k] = $Content[$k] }
    $c2.PilotStages = $m
    $c2
}

function Get-EpsTgtOwnRules {
    # SQL READ (2.1.146). The rules a person set for a group in Entra Policy Suite (eps.GroupRuleOverride): group name -> rule. Who is expected in such a
    # group follows that rule, not the definition's
    param([Parameter(Mandatory)][string]$ConnectionString)
    $own = @{}; try { foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Name AS OwnName, MembershipRule AS OwnRule FROM eps.GroupRuleOverride')) { if ($x -and "$($x.OwnName)" -and "$($x.OwnRule)".Trim()) { $own["$($x.OwnName)"] = "$($x.OwnRule)" } } } catch { }
    $own
}

function Use-EpsTgtOwnRule {
    # PURE. The basis of an Entra dynamic group with an own rule: that rule (a pilot group: its live rule, the own rule widened for the stage)
    param([Parameter(Mandatory)]$Basis, [hashtable]$Own = @{}, [string]$Name, [string]$GroupType, [string]$LiveRule, [string]$Lifecycle)
    if ($GroupType -ne 'Dynamic' -or -not $Name -or -not $Own[$Name]) { return $Basis }
    @{ Stage = $Basis.Stage; Rule = $(if ($Lifecycle -like 'Pilot*' -and $LiveRule) { $LiveRule } else { $Own[$Name] }) }
}

function Get-EpsTgtGroupScopeBasis {
    <# PURE (2.1.96). What a group's expected members are evaluated by: @{ Stage; Rule }. Rule = the group's live rule (or
       its Dynamic twin's) AS WRITTEN, when the definition is a widened Pilot group (stage-type lifecycle) whose live rule is
       not in the generator's form (no "_pilotN": the legacy "-pilot1" drift, or no ring number at all) - EPS evaluates
       what Entra evaluates and never fixes the rule. Otherwise Rule = $null and the generator's filter at Stage is used.
       Stage $null + Rule $null = it cannot be told (fail closed). #>
    param([Parameter(Mandatory)]$Definition, $Content, [string]$Rule, [string]$TwinRule)
    $stage = Get-EpsTgtGroupStage -Definition $Definition -Content $Content -Rule $Rule -TwinRule $TwinRule
    $pk = try { Get-EpsTgtPackageObject -Package "$($Definition.package)" -Content $Content } catch { $null }
    $lcDim = if ($pk) { $pk.Dims['Lifecycle'] }
    $lcVal = if ($lcDim) { @($lcDim.values | Where-Object { "$($_.id)" -eq "$($Definition.lifecycle)" })[0] }
    if (-not ($lcVal -and $lcVal.stage)) { return @{ Stage = $stage; Rule = $null } }
    $live = @(@($Rule, $TwinRule) | Where-Object { "$_".Trim() })[0]
    if ($live -and "$live" -notmatch '(?i)_pilot\d') { return @{ Stage = $stage; Rule = "$live" } }
    @{ Stage = $stage; Rule = $null }
}

function Get-EpsTgtScopeObjects {
    # the synced users / devices (eps.TgtObject, not deleted) with their attributes parsed: [@{ Id; Name; Type; Attr }]
    # -Ids (2.1.95): only these objects (the members of one group - the web's bounded member view)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('user', 'device')][string]$Type, [string[]]$Ids)
    $p = @{ t = $Type }; $q = 'SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, DisplayName, AttrJson FROM eps.TgtObject WHERE ObjectType = @t AND Deleted = 0'
    if ($PSBoundParameters.ContainsKey('Ids')) { $p.j = (ConvertTo-Json -InputObject @($Ids | Where-Object { $_ }) -Compress); $q += ' AND ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))' }
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query $q | ForEach-Object {
        @{ Id = "$($_.Id)".ToLowerInvariant(); Name = "$($_.DisplayName)"; Type = $Type; Attr = $(if ($_.AttrJson -is [string] -and $_.AttrJson) { try { $_.AttrJson | ConvertFrom-Json -AsHashtable } catch { $null } } else { $null }) } })
}

function Get-EpsTgtInScope {
    <# PURE. Which of -Objects (Get-EpsTgtScopeObjects, per type in -Objects.<type>) are in scope of -Definition at -Stage.
       FAIL CLOSED (item 8): no filter, no stage, no synced object of a type the definition targets, an object without its
       attributes or ANY Unavailable answer = Ok $false with the reason (never an empty "nobody"). -> @{ Ok; Reason; Ids
       (HashSet of lower-case ids); Names (id -> @{ Name; Type }) } #>
    # -Rule (2.1.96, Get-EpsTgtGroupScopeBasis): the group's live rule evaluated AS WRITTEN instead of the generator's filter
    param([Parameter(Mandatory)]$Definition, [string]$Stage, [Parameter(Mandatory)][hashtable]$Objects, $Content, [hashtable]$FilterCache, [string]$Rule)
    $no = { param($w) @{ Ok = $false; Reason = $w; Ids = $null; Names = @{} } }
    if ($Rule) {
        $key = "rule|$Rule"
        $f = if ($FilterCache -and $FilterCache.ContainsKey($key)) { $FilterCache[$key] } else { $x = try { ConvertFrom-EpsTgtRule -Rule $Rule } catch { $null }; if ($FilterCache) { $FilterCache[$key] = $x }; $x }
        if (-not $f) { return (& $no 'the group''s live rule cannot be read') }
    } else {
        if (-not $Stage) { return (& $no 'the pilot stage of the group cannot be told from its rule') }
        $key = "$($Definition.id)|$Stage"
        $f = if ($FilterCache -and $FilterCache.ContainsKey($key)) { $FilterCache[$key] } else { $x = try { New-EpsTgtFilter -Definition $Definition -Stage $Stage -Content $Content } catch { $null }; if ($FilterCache) { $FilterCache[$key] = $x }; $x }
    }
    if (-not $f) { return (& $no 'the definition has no filter (nobody is expected by attributes)') }
    $types = switch ("$($Definition.target)") { 'Device' { @('device') } 'Both' { @('user', 'device') } default { @('user') } }
    $ids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $names = @{}
    foreach ($t in $types) {
        $list = @($Objects[$t])
        if (-not $list.Count) { return (& $no "no $t has been synced yet") }
        foreach ($o in $list) {
            if ($null -eq $o.Attr) { return (& $no "a $t without its attributes ($($o.Name))") }
            $r = Test-EpsTgtMember -Filter $f -Object $o.Attr -Detailed
            if ($null -eq $r.Member) { return (& $no "the $t attribute(s) $(@($r.Unavailable) -join ', ') are not read - not evaluated") }
            if ($r.Member) { [void]$ids.Add($o.Id); $names[$o.Id] = @{ Name = $o.Name; Type = $t } }
        }
    }
    @{ Ok = $true; Reason = ''; Ids = $ids; Names = $names }
}

# ================================================= 2.1.99: definitions editor, configurator, custom packages ==========
# Owner 2026-12-07: "where i define as he design defines" (TGT-DEFINITIONS-EDIT-1) / "the logic must be configrable like with a
# configurator ..." (TGT-RULE-BUILDER-1) / "where is the confiurator for custom packages" (TGT-CUSTOM-PACKAGE-1). PURE functions and
# SQL READS only (the web app calls them); every save is the engine's (EPS-TgtWebBridge.ps1, from a signed request).
$script:EpsTgtDefIdPattern = '^[A-Za-z0-9][A-Za-z0-9_.\-]{0,199}$'   # the EPS:<id> description tag reads [A-Za-z0-9_-.]
$script:EpsTgtAssignModes = @('AutoReport', 'AutoEnforce', 'AutoAllowManual', 'Manual')
# DESIGN §14 web budget: the configurator's expected members are evaluated in the web request only up to this many synced objects
# and this many milliseconds - above either, the engine counts them when the definition is saved
$script:EpsTgtPreviewMaxObjects = 2000
$script:EpsTgtPreviewBudgetMs = 1500

function Get-EpsTgtPropValue {
    # PURE: a property of a hashtable or an object ($null when it is not there)
    param($Obj, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Obj) { return $null }
    if ($Obj -is [System.Collections.IDictionary]) { foreach ($k in @($Obj.Keys)) { if ("$k" -ieq $Name) { return $Obj[$k] } }; return $null }
    $p = $Obj.PSObject.Properties[$Name]; if ($p) { $p.Value } else { $null }
}

function Get-EpsTgtPropNames {
    param($Obj)
    if ($null -eq $Obj) { return @() }
    if ($Obj -is [System.Collections.IDictionary]) { return @($Obj.Keys | ForEach-Object { "$_" }) }
    @($Obj.PSObject.Properties | ForEach-Object { $_.Name })
}

function Get-EpsTgtConfiguratorMeta {
    <# PURE. What the configurator offers for one package: its targets, stages, roles, group types, the conditions (plain words)
       and each name dimension with its values - configurable = it reads an attribute EPS and Entra both read (a device profile
       token, a free-text policy scope or a dimension read through another one is not; why says so). #>
    param([Parameter(Mandatory)]$Content, [Parameter(Mandatory)][string]$Package)
    $pk = $Content.Packages[$Package]; if (-not $pk) { return $null }
    $absorbedBy = @{}; foreach ($d in @($pk.Dims.Values)) { foreach ($a in @($d.absorbs)) { if ("$a") { $absorbedBy["$a"] = "$($d.name)" } } }
    $vals = { param($d) @(foreach ($v in @($d.values)) { [ordered]@{ id = "$($v.id)"; display = "$(if ($v.display) { $v.display } else { $v.id })"; token = "$($v.token)"; matchValues = @($v.matchValues | Where-Object { $null -ne $_ } | ForEach-Object { "$_" }); pilot = [bool]($v.stage -or ([int]$v.ring -ge 1 -and [int]$v.ring -le 3)); default = [bool]$v.default } }) }
    $dims = @(foreach ($d in @($pk.Dims.Values | Where-Object { "$($_.slot)" -eq 'Dimensions' } | Sort-Object { [int]$_.position })) {
        $why = if ($d.freeText) { 'part of the group name only (it reads no attribute)' }
               elseif ("$($d.operator)" -eq 'token') { 'matched as a token of the device profile name - the order of the tokens decides, not a condition' }
               elseif (-not "$($d.sourceAttribute)") { "read through $(if ($absorbedBy["$($d.id)"]) { $absorbedBy["$($d.id)"] } else { 'another dimension' }) - set the condition there" }
               else { '' }
        [ordered]@{ id = "$($d.id)"; name = "$($d.name)"; appliesTo = "$($d.appliesTo)"; sourceAttribute = "$($d.sourceAttribute)"; defaultOperator = $(if ("$($d.operator)") { "$($d.operator)" } else { '-in' })
            position = [int]$d.position; inName = $d.shownInName -ne $false; freeText = [bool]$d.freeText; configurable = -not $why; why = $why
            composed = $(if ($d.compose) { "$($d.sourceAttribute) holds $($d.compose)" } else { '' }); absorbs = @($d.absorbs | Where-Object { $_ } | ForEach-Object { "$_" }); values = @(& $vals $d) }
    })
    $types = @($pk.Raw.allowedGroupTypes | Where-Object { $_ } | ForEach-Object { "$_" }); if (-not $types.Count) { $types = @('Dynamic', 'Assigned') }
    [ordered]@{ package = $pk.Id; name = "$($pk.Raw.name)"; separator = $pk.Separator; template = "$($pk.Raw.template)"; allowedGroupTypes = $types
        targets = @('User', 'Device', 'Both'); assignModes = @($script:EpsTgtAssignModes)
        lifecycles = @(if ($pk.Dims['Lifecycle']) { & $vals $pk.Dims['Lifecycle'] }); roles = @(if ($pk.Dims['Role']) { & $vals $pk.Dims['Role'] } else { [ordered]@{ id = 'Include'; display = 'Include' }, [ordered]@{ id = 'Exclude'; display = 'Exclude' } })
        policyRef = $(if ($pk.Dims['PolicyRef']) { [ordered]@{ pattern = "$($pk.Dims['PolicyRef'].pattern)"; optional = [bool]$pk.Dims['PolicyRef'].optional } } else { $null })
        operators = @(foreach ($k in $script:EpsTgtConditionOps.Keys) { [ordered]@{ op = $k; words = $script:EpsTgtConditionOps[$k] } })
        dimensions = $dims }
}

function ConvertTo-EpsTgtDefinitionObject {
    <# PURE. The editor's definition (JSON from the page) -> the definition object the model reads: id, package, purpose, target,
       role, lifecycle, dims (dimension id -> value id), conditions (dimension id -> { op, values }), policyRef, groupTypes,
       assignmentMode. -Base: the definition it edits (or duplicates) - every field the editor does not show (basis, profile
       attributes, ring set ...) is kept from it. -DropDesigned: the v1 names and rule are left out (the name changed / a copy). #>
    # -Content: a NEW definition (no -Base) gets its basis from its package - device profile tokens = 'profile' (contains), else
    # 'attributes'
    param($InputObject, [Parameter(Mandatory)][string]$PackageId, $Base, [switch]$DropDesigned, $Content)
    $o = [ordered]@{}
    if ($Base) { foreach ($n in (Get-EpsTgtPropNames $Base)) { $o[$n] = Get-EpsTgtPropValue $Base $n } }
    if ($DropDesigned) { foreach ($n in 'names', 'designedRule', 'stageRules') { $o.Remove($n) } }
    $id = "$(Get-EpsTgtPropValue $InputObject 'id')".Trim(); if ($id) { $o.id = $id }
    $o.package = $PackageId
    foreach ($k in 'purpose', 'target', 'role', 'lifecycle', 'policyRef', 'assignmentMode') {
        $v = Get-EpsTgtPropValue $InputObject $k
        if ($null -ne $v) { if ("$v".Trim()) { $o[$k] = "$v".Trim() } else { $o.Remove($k) } }
    }
    $gt = Get-EpsTgtPropValue $InputObject 'groupTypes'
    if ($null -ne $gt) { $o.groupTypes = @(@($gt) | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique) }
    $dm = Get-EpsTgtPropValue $InputObject 'dims'
    if ($null -ne $dm) {
        $h = [ordered]@{}; foreach ($k in (Get-EpsTgtPropNames $dm)) { $v = "$(Get-EpsTgtPropValue $dm $k)".Trim(); if ($v) { $h[$k] = $v } }
        # the editor shows the name dimensions only: the base's other name parts (its policy, an SSPR product) are kept; the
        # policy field of the editor wins over the base's
        if ($Base -and $Base.dims) {
            $pk0 = if ($Content) { $Content.Packages[$PackageId] }
            foreach ($k in (Get-EpsTgtPropNames $Base.dims)) {
                if ($h.Contains($k)) { continue }
                $slot = if ($pk0 -and $pk0.Dims[$k]) { "$($pk0.Dims[$k].slot)" } elseif ($k -in 'PolicyRef', 'Product', 'Target') { 'Other' } else { 'Dimensions' }
                if ($slot -eq 'Dimensions') { continue }
                if ($k -eq 'PolicyRef' -and $null -ne (Get-EpsTgtPropValue $InputObject 'policyRef')) { continue }
                $h[$k] = "$(Get-EpsTgtPropValue $Base.dims $k)"
            }
        }
        $pr = "$(Get-EpsTgtPropValue $InputObject 'policyRef')".Trim(); if ($pr -and -not $h.Contains('PolicyRef') -and $Base -and $Base.dims -and $null -ne (Get-EpsTgtPropValue $Base.dims 'PolicyRef')) { $h['PolicyRef'] = $pr }
        $o.dims = [pscustomobject]$h
    }
    $cd = Get-EpsTgtPropValue $InputObject 'conditions'
    if ($null -ne $cd) {
        $h = [ordered]@{}
        foreach ($k in (Get-EpsTgtPropNames $cd)) {
            $x = Get-EpsTgtPropValue $cd $k; $op = "$(Get-EpsTgtPropValue $x 'op')".Trim()
            if (-not $op) { continue }
            $h[$k] = [pscustomobject][ordered]@{ op = $op; values = @(@(Get-EpsTgtPropValue $x 'values') | Where-Object { $null -ne $_ -and "$_".Trim() -ne '' } | ForEach-Object { "$_".Trim() }) }
        }
        if ($h.Count) { $o.conditions = [pscustomobject]$h } else { $o.Remove('conditions') }
    }
    if (-not $Base -and -not $o.Contains('basis')) {
        $pk = if ($Content) { $Content.Packages[$PackageId] }
        $tok = $pk -and @((Get-EpsTgtPropNames $o.dims) | Where-Object { $pk.Dims[$_] -and "$($pk.Dims[$_].operator)" -eq 'token' }).Count
        $o.basis = if ($tok) { 'profile' } else { 'attributes' }
        if ($tok) { $o.match = 'contains'; $o.base = $false }
    }
    [pscustomobject]$o
}

function Get-EpsTgtDefinitionNames {
    # PURE: the names a definition builds, one per group type -> [ordered] type -> name; a type that cannot be built -> @{ Error }
    param([Parameter(Mandatory)]$Definition, [Parameter(Mandatory)]$Content, [string[]]$GroupTypes)
    if (-not $GroupTypes) { $GroupTypes = @($Definition.groupTypes) }
    $n = [ordered]@{}
    foreach ($t in @($GroupTypes | Where-Object { $_ })) { $n["$t"] = try { ConvertTo-EpsTgtName -Definition $Definition -GroupType "$t" -Content $Content } catch { @{ Error = "$((("$($_.Exception.Message)") -split "`n")[0])" } } }
    $n
}

function Test-EpsTgtDefinitionInput {
    <# PURE. A definition as the editor saves it, checked against its package (-Content):
         the id, target, role, stage, group types (the package's allowed ones), the dimension values, the conditions (a dimension
         that can take one, a known condition, at most 50 values of at most 256 characters, a pattern that compiles, none on a
         pilot ring - a pilot group reads the stage tag), the names (Entra's limits, no other definition builds the same name),
         the rule (Entra's 3072 characters, EPS and Entra read the same for a Dynamic + Assigned pair).
       -Before: the definition as it is (an edit); -GroupNames: the groups it has now (@{ Name; GroupType }) - then its name
       parts cannot change (a duplicate makes a new one). -Mode new | edit | duplicate.
       -> @{ Ok; Reasons; Names; Rule; Class; Length; NameChanged; Filter } #>
    param([Parameter(Mandatory)]$Definition, [Parameter(Mandatory)]$Content, [ValidateSet('new', 'edit', 'duplicate')][string]$Mode = 'new', $Before, [object[]]$GroupNames = @())
    $why = [System.Collections.Generic.List[string]]::new()
    $out = @{ Ok = $false; Reasons = $why; Names = [ordered]@{}; Rule = $null; Class = $null; Length = 0; NameChanged = $false; Filter = $null }
    $id = "$($Definition.id)"
    if ($id -notmatch $script:EpsTgtDefIdPattern) { $why.Add('the id: letters, digits, _ . - (at most 200), starting with a letter or digit') }
    $pk = $Content.Packages["$($Definition.package)"]
    if (-not $pk) { $why.Add("the package '$($Definition.package)' does not exist"); return $out }
    if ("$($Definition.target)" -and "$($Definition.target)" -notin 'User', 'Device', 'Both') { $why.Add('the target: User, Device or Both') }
    $roleDim = $pk.Dims['Role']
    if ("$($Definition.role)" -and "$($Definition.role)" -notin 'Include', 'Exclude') { $why.Add('the role: Include or Exclude') }
    if ($roleDim -and "$($Definition.role)" -and -not (Get-EpsTgtDimensionValue -Package $pk -DimensionId 'Role' -ValueId "$($Definition.role)")) { $why.Add("the role '$($Definition.role)' is not one of the package") }
    $lcVal = $null
    if ("$($Definition.lifecycle)") {
        $lcVal = if ($pk.Dims['Lifecycle']) { Get-EpsTgtDimensionValue -Package $pk -DimensionId 'Lifecycle' -ValueId "$($Definition.lifecycle)" }
        if (-not $lcVal) { $why.Add("the stage '$($Definition.lifecycle)' is not one of the package") }
    }
    $allowed = @($pk.Raw.allowedGroupTypes | Where-Object { $_ }); if (-not $allowed.Count) { $allowed = @('Dynamic', 'Assigned') }
    $types = @($Definition.groupTypes | Where-Object { $_ })
    if (-not $types.Count) { $why.Add('at least one group type: Dynamic and / or Assigned') }
    foreach ($t in $types) { if ("$t" -notin 'Dynamic', 'Assigned') { $why.Add("the group type '$t': Dynamic or Assigned") } elseif ($allowed -notcontains "$t") { $why.Add("the $($pk.Id) package does not allow $t groups") } }
    if ("$($Definition.assignmentMode)" -and "$($Definition.assignmentMode)" -notin $script:EpsTgtAssignModes) { $why.Add("the mode of the EPS-assigned group: $($script:EpsTgtAssignModes -join ', ')") }
    if ("$($Definition.purpose)".Length -gt 1000) { $why.Add('the purpose: at most 1000 characters') }
    if ("$($Definition.policyRef)" -and $pk.Dims['PolicyRef'] -and "$($pk.Dims['PolicyRef'].pattern)" -and "$($Definition.policyRef)" -notmatch "^(?:$($pk.Dims['PolicyRef'].pattern))$") { $why.Add("the policy: $($pk.Dims['PolicyRef'].pattern) (for example CA251)") }
    $dimsHave = @(Get-EpsTgtPropNames $Definition.dims)
    foreach ($k in $dimsHave) {
        $d = $pk.Dims[$k]
        if (-not $d) { $why.Add("'$k' is not a dimension of the $($pk.Id) package"); continue }
        if ("$($d.slot)" -in 'Lifecycle', 'Role', 'GroupType') { $why.Add("'$k' is set by its own field (stage, role, group type), not as a dimension"); continue }
        $v = "$(Get-EpsTgtPropValue $Definition.dims $k)"
        if ("$($d.pattern)") { if ($v -notmatch "^(?:$($d.pattern))$") { $why.Add("$($d.name) '$v': $($d.pattern)") }; continue }
        # a free-text part (CA's policy scope): v1 wrote it with '-', EPS builds the name with '_' (ConvertTo-EpsTgtName)
        if ($d.freeText) { if ($v -notmatch '^[A-Za-z0-9_\-]{1,80}$') { $why.Add("$($d.name): letters, digits and _ (at most 80)") }; continue }
        if (-not (Get-EpsTgtDimensionValue -Package $pk -DimensionId $k -ValueId $v)) { $why.Add("'$v' is not a value of $($d.name)") }
    }
    $pilot = $lcVal -and ($lcVal.stage -or ([int]$lcVal.ring -ge 1 -and [int]$lcVal.ring -le 3))
    foreach ($k in @(Get-EpsTgtPropNames $Definition.conditions)) {
        $d = $pk.Dims[$k]
        if (-not $d -or "$($d.slot)" -ne 'Dimensions') { $why.Add("a condition on '$k': not a dimension of the $($pk.Id) package"); continue }
        $c = Get-EpsTgtDefCondition -Definition $Definition -DimensionId $k
        if (-not $c.Known) { $why.Add("$($d.name): the condition '$($c.Op)' is not one of $(@($script:EpsTgtConditionOps.Values) -join ', ')"); continue }
        if ($d.freeText -or "$($d.operator)" -eq 'token' -or -not "$($d.sourceAttribute)") { $why.Add("$($d.name) takes no condition: $(if ($d.freeText) { 'it is part of the name only' } elseif ("$($d.operator)" -eq 'token') { 'it is a token of the device profile name' } else { 'it is read through another dimension' })"); continue }
        $absorber = @($pk.Dims.Values | Where-Object { @($_.absorbs) -contains $k -and $dimsHave -contains "$($_.id)" })[0]
        if ($absorber) { $why.Add("$($d.name) is read through $($absorber.name) here - set the condition on $($absorber.name)"); continue }
        if ($pilot) { $why.Add("$($d.name): a pilot group reads the stage tag, so it takes no condition - use Production for a group with conditions"); continue }
        if ("$($Definition.fixedRule)".Trim()) { $why.Add("$($d.name): this definition has a fixed rule - a condition would not change it"); continue }
        if ($dimsHave -notcontains $k -and -not @($c.Values).Count) { $why.Add("$($d.name): give the value(s) to compare with") }
        if (@($c.Values).Count -gt 50) { $why.Add("$($d.name): at most 50 values") }
        foreach ($x in @($c.Values)) {
            if ("$x".Length -gt 256) { $why.Add("$($d.name): a value is longer than 256 characters"); break }
            if ("$x" -match '[\x00-\x1f"]') { $why.Add("$($d.name): a value holds a control character or a double quote"); break }
            if ($c.Op -eq '-match') { try { [void][regex]::new("$x") } catch { $why.Add("$($d.name): '$x' is not a valid pattern"); break } }
        }
    }
    if ($why.Count) { return $out }
    $names = Get-EpsTgtDefinitionNames -Definition $Definition -Content $Content -GroupTypes $types
    $out.Names = $names
    $mine = @{}; foreach ($t in $names.Keys) { $n = $names[$t]; if ($n -is [hashtable]) { $why.Add("the $t name cannot be built: $($n.Error)"); continue }; foreach ($r in @((Test-EpsTgtNameLimits -Name "$n").Reasons)) { $why.Add("the $t name: $r") }; $mine[(Get-EpsTgtNameKey -Name "$n" -Package $pk)] = $t }
    # no other definition builds (or was designed with) the same name
    if ($mine.Count) {
        $nix = Get-EpsTgtNameIndex -Content $Content
        foreach ($k in $mine.Keys) { $hit = $nix[$k]; if ($hit -and "$($hit.Id)" -ne $id) { $why.Add("the $($mine[$k]) name is the name of another definition ($($hit.Id))") } }
    }
    # an edit of a definition that has groups keeps its name parts (the groups are found by their names)
    if ($Before -and $Mode -eq 'edit') {
        $old = Get-EpsTgtDefinitionNames -Definition $Before -Content $Content -GroupTypes @('Dynamic', 'Assigned')
        $new = Get-EpsTgtDefinitionNames -Definition $Definition -Content $Content -GroupTypes @('Dynamic', 'Assigned')
        $out.NameChanged = [bool]@('Dynamic', 'Assigned' | Where-Object { "$($old[$_])" -ne "$($new[$_])" }).Count
        if ($out.NameChanged -and @($GroupNames).Count) { $why.Add("it has groups ($(@($GroupNames | ForEach-Object { "$($_.Name)" }) -join ', ')): the dimensions, stage, role and policy that make its name cannot change - Duplicate it to make a new definition") }
    }
    $rule = try { New-EpsTgtRule -Definition $Definition -Content $Content } catch { $why.Add("the rule cannot be made: $((("$($_.Exception.Message)") -split "`n")[0])"); $null }
    if ($rule) {
        $out.Rule = $rule.Rule; $out.Class = $rule.Class; $out.Length = $rule.Length; $out.Filter = $rule.Filter
        foreach ($r in @($rule.Reasons)) { if ($types -contains 'Dynamic' -or $r -notmatch 'EPS-only') { $why.Add("$r") } }
        if ($types -contains 'Dynamic' -and -not $rule.Rule) { $why.Add('an Entra dynamic group needs a rule: pick at least one dimension value or condition (a group filled by hand expects nobody by attributes)') }
    }
    $out.Ok = -not $why.Count
    $out
}

function Get-EpsTgtCreateHash {
    # PURE: what a group create was previewed with - the group type, name and rule of each group, as one short hash (the engine
    # refuses the create when the definition gives something else by then)
    param([object[]]$Items = @())
    $s = (@($Items | Sort-Object { "$($_.Type)" } | ForEach-Object { "$($_.Type)|$($_.Name)|$($_.Rule)" }) -join "`n")
    ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($s)))).Replace('-', '').Substring(0, 24).ToLowerInvariant()
}

function Get-EpsTgtExpectedPreview {
    <# The expected members of a definition from EPS's own evaluation over eps.TgtObject (the same evaluation as TargetingSync's
       counts and the membership engine) - BOUNDED for the web's one request thread (DESIGN §14): at most -MaxObjects synced
       objects and -BudgetMs; above either, Computed = $false and the note says the engine counts it at the save. FAIL CLOSED: an
       object without an attribute the filter reads = no count (Reason). -Unbounded: the engine's own count (no limit).
       -> @{ Computed; Count; Sample = @(@{ name; type }); Total; Reason; Note } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Definition, [Parameter(Mandatory)]$Content, [int]$MaxObjects = $script:EpsTgtPreviewMaxObjects, [int]$BudgetMs = $script:EpsTgtPreviewBudgetMs, [int]$SampleSize = 25, [switch]$Unbounded)
    $no = { param($w, $n) @{ Computed = $false; Count = $null; Sample = @(); Total = $null; Reason = $w; Note = $n } }
    $f = try { New-EpsTgtFilter -Definition $Definition -Stage 'Pilot1' -Content $Content } catch { return (& $no "the filter cannot be made: $((("$($_.Exception.Message)") -split "`n")[0])" '') }
    if (-not $f) { return (& $no '' 'nobody is expected by attributes (a group filled by hand: people keep it)') }
    $types = switch ("$($Definition.target)") { 'Device' { @('device') } 'Both' { @('user', 'device') } default { @('user') } }
    $total = 0
    foreach ($t in $types) { $total += [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ t = $t } -Query 'SELECT COUNT(*) FROM eps.TgtObject WHERE ObjectType = @t AND Deleted = 0') }
    if (-not $total) { return (& $no 'no user or device has been synced yet - the count shows after the targeting sync' '') }
    if (-not $Unbounded -and $total -gt $MaxObjects) { return @{ Computed = $false; Count = $null; Sample = @(); Total = $total; Reason = ''; Note = "$total synced objects - more than this page counts at once ($MaxObjects): the engine counts the expected members when the definition is saved, and on every targeting sync" } }
    $sw = [System.Diagnostics.Stopwatch]::StartNew(); $n = 0
    $sample = [System.Collections.Generic.List[object]]::new()
    foreach ($t in $types) {
        foreach ($o in @(Get-EpsTgtScopeObjects -ConnectionString $ConnectionString -Type $t)) {
            if (-not $Unbounded -and $sw.ElapsedMilliseconds -gt $BudgetMs) { return @{ Computed = $false; Count = $null; Sample = @(); Total = $total; Reason = ''; Note = 'counting takes longer than this page waits: the engine counts the expected members when the definition is saved, and on every targeting sync' } }
            if ($null -eq $o.Attr) { return (& $no "a $t without its attributes ($($o.Name)) - not counted (fail closed)" '') }
            $r = Test-EpsTgtMember -Filter $f -Object $o.Attr -Detailed
            if ($null -eq $r.Member) { return (& $no "the $t attribute(s) $(@($r.Unavailable) -join ', ') are not read - not counted (fail closed)" '') }
            if ($r.Member) { $n++; if ($sample.Count -lt $SampleSize) { $sample.Add([ordered]@{ name = "$($o.Name)"; type = $t }) } }
        }
    }
    @{ Computed = $true; Count = $n; Sample = @($sample | Sort-Object { $_.name }); Total = $total; Reason = ''; Note = '' }
}

function Get-EpsTgtDefinitionRows {
    <# SQL READ. The definitions of one package for Targeting Groups > Definitions, searched and paged (the names are built for
       the page only): [{ id, purpose, target, role, lifecycle, dims (display), conditions (plain words), groupTypes,
       assignmentMode, shipped, customerEdited, version, names, groups: [{ objectId, name, groupType }] }] -> @{ Total; Rows } #>
    param([string]$ConnectionString, [Parameter(Mandatory)][string]$Package, [string]$Search, [int]$Page = 1, [int]$PageSize = 100)
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString
    $pk = $c.Packages[$Package]; if (-not $pk) { return @{ Total = 0; Rows = @() } }
    $flags = @{}; $groups = @{}
    if ($ConnectionString) {
        try { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $Package } -Query 'SELECT DefinitionId, Shipped, CustomerEdited, Version FROM eps.TgtDefinition WHERE PackageId = @p')) { $flags["$($r.DefinitionId)"] = $r } } catch { }
        try { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $Package } -Query 'SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, DisplayName, DefinitionId, GroupType FROM eps.TgtGroupSnap WHERE PackageId = @p AND DefinitionId IS NOT NULL')) { $k = "$($r.DefinitionId)"; if (-not $groups[$k]) { $groups[$k] = [System.Collections.Generic.List[object]]::new() }; $groups[$k].Add([ordered]@{ objectId = "$($r.Id)"; name = "$($r.DisplayName)"; groupType = "$($r.GroupType)"; newName = (Test-EpsTgtNewName -Name "$($r.DisplayName)" -Prefix "$($pk.TargetPrefix)") }) } } catch { }
    }
    $q = "$Search".Trim().ToLowerInvariant()
    $all = @($c.Definitions.Values | Where-Object { $d0 = $_; "$($d0.package)" -eq $Package -and (-not $q -or "$($d0.id) $($d0.purpose) $($d0.lifecycle) $($d0.role) $(@(foreach ($k0 in (Get-EpsTgtPropNames $d0.dims)) { Get-EpsTgtPropValue $d0.dims $k0 }) -join ' ')".ToLowerInvariant().Contains($q)) } | Sort-Object { "$($_.id)" })
    $size = [math]::Max(1, [math]::Min(500, $PageSize)); $skip = ([math]::Max(1, $Page) - 1) * $size
    # 2.1.150: the page by index, never Select-Object - it writes a type name into every object it passes, and the definitions are the
    # content the web app's workers share (measured: "Collection was modified" when four pages were read at once)
    $pageOf = if ($skip -lt $all.Count) { @($all[$skip..([math]::Min($all.Count, $skip + $size) - 1)]) } else { @() }
    $rows = @(foreach ($d in $pageOf) {
        $f = $flags["$($d.id)"]
        $dd = [ordered]@{}; foreach ($k in (Get-EpsTgtPropNames $d.dims)) { $v = Get-EpsTgtDimensionValue -Package $pk -DimensionId $k -ValueId "$(Get-EpsTgtPropValue $d.dims $k)"; $dd[$k] = $(if ($v -and "$($v.display)") { "$($v.display)" } else { "$(Get-EpsTgtPropValue $d.dims $k)" }) }
        $cw = @(foreach ($k in (Get-EpsTgtPropNames $d.conditions)) { $x = Get-EpsTgtDefCondition -Definition $d -DimensionId $k; if ($x) { "$(if ($pk.Dims[$k]) { $pk.Dims[$k].name } else { $k }) $(if ($script:EpsTgtConditionOps[$x.Op]) { $script:EpsTgtConditionOps[$x.Op] } else { $x.Op }) $(if (@($x.Values).Count) { @($x.Values) -join ', ' } else { '(its value)' })" } })
        $nm = Get-EpsTgtDefinitionNames -Definition $d -Content $c
        [ordered]@{ id = "$($d.id)"; packageId = $Package; purpose = "$($d.purpose)"; target = "$(if ($d.target) { $d.target } else { 'User' })"; role = "$(if ($d.role) { $d.role } else { 'Include' })"; lifecycle = "$(if ($d.lifecycle) { $d.lifecycle } else { 'Prod' })"
            policyRef = "$($d.policyRef)"; dims = $dd; conditions = $cw; groupTypes = @($d.groupTypes); assignmentMode = "$($d.assignmentMode)"
            shipped = $(if ($f) { [bool]$f.Shipped } else { $true }); customerEdited = $(if ($f) { [bool]$f.CustomerEdited } else { $false }); version = $(if ($f) { [int]$f.Version } else { 1 })
            names = [ordered]@{ Dynamic = $(if ($nm['Dynamic'] -is [string]) { $nm['Dynamic'] } else { '' }); Assigned = $(if ($nm['Assigned'] -is [string]) { $nm['Assigned'] } else { '' }) }
            groups = @($groups["$($d.id)"] | Where-Object { $_ }) }
    })
    @{ Total = $all.Count; Rows = $rows }
}

function Get-EpsTgtDefinitionDetail {
    <# SQL READ. One definition for the editor: the definition as the model reads it, its version / shipped / edited flags, its
       groups, the package's configurator choices and the preview (names, rule, expected members - bounded). $null = none. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$DefinitionId)
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString
    $d = $c.Definitions[$DefinitionId]; if (-not $d) { return $null }
    $f = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = $DefinitionId } -Query 'SELECT Shipped, CustomerEdited, Version FROM eps.TgtDefinition WHERE DefinitionId = @d' } catch { @() })[0]
    $groups = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = $DefinitionId } -Query 'SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, DisplayName, GroupType, MembershipRule FROM eps.TgtGroupSnap WHERE DefinitionId = @d' } catch { @() }) | ForEach-Object { [ordered]@{ objectId = "$($_.Id)"; name = "$($_.DisplayName)"; groupType = "$($_.GroupType)"; newName = (Test-EpsTgtNewName -Name "$($_.DisplayName)" -Prefix "$($c.Packages["$($d.package)"].TargetPrefix)") } }
    $pv = Get-EpsTgtDefinitionPreview -ConnectionString $ConnectionString -Definition $d -Content $c -Mode 'edit' -Before $d -GroupNames @($groups | ForEach-Object { @{ Name = $_.name; GroupType = $_.groupType } })
    [ordered]@{ definition = $d; packageId = "$($d.package)"; version = $(if ($f) { [int]$f.Version } else { 1 }); shipped = $(if ($f) { [bool]$f.Shipped } else { $true }); customerEdited = $(if ($f) { [bool]$f.CustomerEdited } else { $false })
        groups = @($groups); meta = (Get-EpsTgtConfiguratorMeta -Content $c -Package "$($d.package)"); preview = $pv }
}

function Get-EpsTgtDefinitionPreview {
    <# The configurator's live answer (web, SQL reads only): the checks of Test-EpsTgtDefinitionInput, the names, the Entra rule
       and the expected members (bounded, Get-EpsTgtExpectedPreview) - the same definition gives all three. -> [ordered]@{ ok;
       reasons; names; rule; ruleClass; ruleLength; expected; expectedNote; expectedReason; sample; total } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Definition, [Parameter(Mandatory)]$Content, [string]$Mode = 'new', $Before, [object[]]$GroupNames = @())
    $t = Test-EpsTgtDefinitionInput -Definition $Definition -Content $Content -Mode $Mode -Before $Before -GroupNames $GroupNames
    $e = if ($t.Ok -or $t.Rule) { Get-EpsTgtExpectedPreview -ConnectionString $ConnectionString -Definition $Definition -Content $Content } else { @{ Computed = $false; Note = 'shown once the checks pass' } }
    [ordered]@{ ok = [bool]$t.Ok; reasons = @($t.Reasons); names = $t.Names; rule = $t.Rule; ruleClass = $t.Class; ruleLength = [int]$t.Length; nameChanged = [bool]$t.NameChanged
        expected = $(if ($e.Computed) { [int]$e.Count } else { $null }); expectedNote = "$($e.Note)"; expectedReason = "$($e.Reason)"; sample = @($e.Sample); total = $e.Total }
}

# ---- custom packages (Pro; TGT-CUSTOM-PACKAGE-1) -------------------------------------------------------------------------------
# 2.1.142 PUB-6 points 1-4: New-EpsTgtCustomPackageObject moved to the Pro package (pro/engine/EPS-ProTgtPackage.ps1); the
# Community copy carries no custom-package code
