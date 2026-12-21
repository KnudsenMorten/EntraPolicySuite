# EntraPolicySuite -- the optional Intune baseline ([INV]), 2.1.152 INTUNE-BASELINE-1.
#
#   Owner 2026-12-18: "make a new concept with new naming with [INV] in the display name and dump new concept to json + include into
#   eps package for intune as an optional configuration where i can deploy a baseline to a customer if they dont have any, operator
#   controlled". The concept is this product's file engine/intune/inv-intune-baseline.json - the ONLY source of the [INV] baseline
#   (Invardia confirmed 2026-12-20: it keeps no copy). It changes only in an EPS release (2.1.162: concept v2).
#
#   The rules this file keeps (the concept's deployRules + the approved EPS design):
#     * operator controlled: nothing here runs by itself. The deploy runs ONLY from a SuperAdmin's signed request (eps.TgtSwitch Kind
#       IntuneBaseline, Job TargetingSwitch), under the per-change Intune write grant (eps.TgtWriteGrant, the same path as an Intune
#       assign) - no standing right. An update never starts it.
#     * it CREATES only objects named "[INV] ...": the only writes are a POST to an Intune collection (the create), the followUp POSTs
#       and the assignment of the object this run just created. There is no PATCH, PUT or DELETE in this file; an object that is not
#       one this run created is never written. An [INV] object of the same name that is there already is SKIPPED, never overwritten.
#     * blocked: a verifyBeforeDeploy policy not proven yet (engine/intune/proven.json, changed only by a release), a tenant switch it
#       needs that is read as off, a {{ref:}} that has no object, a {{resolve}} the engine could not resolve.
#     * tenant-wide switches (Entra LAPS, the Defender connector, "no compliance policy = noncompliant", the enrollment restrictions)
#       are READ and shown, never changed.
#     * Graph beta only (Invoke-EpsGraph / Get-EpsGraphUri).
#
#   PURE: Get-EpsIbConcept, Get-EpsIbProven, ConvertTo-EpsIbPath, Test-EpsIbName, Get-EpsIbOrder, Get-EpsIbRights, Get-EpsIbRefs,
#         Resolve-EpsIbBody, Get-EpsIbPlan, Add-EpsIbTemplateReferences, ConvertTo-EpsIbTemplateDefaults, Get-EpsIbSummary,
#         Get-EpsIbAssignBody, Select-EpsIbTemplate, Select-EpsIbFeatureVersion.
#   ENGINE (Graph): Get-EpsIbExisting, Get-EpsIbPrereqs, Resolve-EpsIbAtDeploy, Invoke-EpsIbCheck, New-EpsIbRequest,
#         Invoke-EpsIbDeploy. WEB (SQL + files only): Get-EpsIbWebView.

Set-StrictMode -Off

$script:EpsIbDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'intune'
$script:EpsIbPrefix = '[INV] '
$script:EpsIbKind = 'IntuneBaseline'
$script:EpsIbType = 'intuneBaseline'
$script:EpsIbCheckSetting = 'IntuneBaseline.LastCheck'
# the Intune collections the concept creates in (beta, relative): the name property and the write right of a create there
$script:EpsIbCollections = [ordered]@{
    'deviceManagement/notificationMessageTemplates'        = @{ Name = 'displayName'; Right = 'DeviceManagementServiceConfig.ReadWrite.All'; Assign = '' }
    'deviceManagement/deviceCompliancePolicies'            = @{ Name = 'displayName'; Right = 'DeviceManagementConfiguration.ReadWrite.All'; Assign = 'assignments' }
    'deviceManagement/configurationPolicies'               = @{ Name = 'name'; Right = 'DeviceManagementConfiguration.ReadWrite.All'; Assign = 'assignments' }
    'deviceManagement/deviceConfigurations'                = @{ Name = 'displayName'; Right = 'DeviceManagementConfiguration.ReadWrite.All'; Assign = 'assignments' }
    'deviceManagement/windowsFeatureUpdateProfiles'        = @{ Name = 'displayName'; Right = 'DeviceManagementConfiguration.ReadWrite.All'; Assign = 'assignments' }
    'deviceManagement/windowsAutopilotDeploymentProfiles'  = @{ Name = 'displayName'; Right = 'DeviceManagementServiceConfig.ReadWrite.All'; Assign = 'PerItem' }
    'deviceManagement/deviceEnrollmentConfigurations'      = @{ Name = 'displayName'; Right = 'DeviceManagementServiceConfig.ReadWrite.All'; Assign = 'enrollmentConfigurationAssignments' }
    'deviceAppManagement/iosManagedAppProtections'         = @{ Name = 'displayName'; Right = 'DeviceManagementApps.ReadWrite.All'; Assign = 'assignments' }
    'deviceAppManagement/androidManagedAppProtections'     = @{ Name = 'displayName'; Right = 'DeviceManagementApps.ReadWrite.All'; Assign = 'assignments' }
}
# the tenant switches a policy needs (read, shown, never changed): policy key -> prerequisite keys
#   (2.1.162: concept v2 adds win-es-tamper - tamper protection from Intune needs the Defender connector too)
$script:EpsIbNeeds = @{ 'win-es-laps' = @('entraLaps'); 'win-es-edr' = @('mdeConnector'); 'win-cmp-mde' = @('mdeConnector'); 'win-es-tamper' = @('mdeConnector') }
$script:EpsIbPrereqNames = [ordered]@{
    entraLaps        = 'Microsoft Entra LAPS is on (Entra ID > Devices > Device settings)'
    mdeConnector     = 'The Microsoft Defender for Endpoint connector in Intune is on'
    noPolicyNoncompliant = 'Devices with no compliance policy are marked as not compliant (Intune > Compliance settings)'
    enrollmentRestrictions = 'The default enrollment restrictions (Intune > Enrollment) - read only, the baseline never changes them'
}

# ---- PURE ---------------------------------------------------------------------------------------------------------------------
function Get-EpsIbConcept {
    # PURE (a file read). The concept as this release ships it (the product file is its only source).
    param([string]$Path = (Join-Path $script:EpsIbDir 'inv-intune-baseline.json'))
    Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json -Depth 100
}

function Get-EpsIbProven {
    # PURE (a file read). The keys proven by a live deploy in a test tenant (a release changes the file; default: none).
    param([string]$Path = (Join-Path $script:EpsIbDir 'proven.json'))
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    try { @((Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json).proven | Where-Object { $_ } | ForEach-Object { "$_" }) } catch { @() }
}

function ConvertTo-EpsIbPath {
    <# PURE. A concept endpoint -> @{ Path (beta, relative); Collection; Sub } or $null when it is not a beta address of a collection
       the baseline creates in (or that collection's /{id}/<sub> for a followUp). GRAPH-BETA-1: only https://graph.microsoft.com/beta/. #>
    param([string]$Endpoint)
    $m = [regex]::Match("$Endpoint", '^https://graph\.microsoft\.com/beta/(?<p>[A-Za-z]+/[A-Za-z]+)(?:/\{id\}/(?<s>[A-Za-z]+))?$')
    if (-not $m.Success) { return $null }
    $c = $m.Groups['p'].Value
    if (-not $script:EpsIbCollections.Contains($c)) { return $null }
    @{ Path = $c; Collection = $c; Sub = $(if ($m.Groups['s'].Success) { $m.Groups['s'].Value } else { '' }) }
}

function Test-EpsIbName {
    # PURE. Only an "[INV] " name is ever created
    param([string]$Name)
    "$Name".StartsWith($script:EpsIbPrefix, [StringComparison]::Ordinal) -and "$Name".Length -gt $script:EpsIbPrefix.Length
}

function Get-EpsIbOrder {
    # PURE. The policies in deployOrder (then by key, so the order is the same every time)
    param([object[]]$Policies = @())
    @($Policies | Where-Object { $_ } | Sort-Object @{ Expression = { [int]$_.deployOrder } }, @{ Expression = { "$($_.key)" } })
}

function Get-EpsIbRights {
    # PURE. The Intune write rights a deploy of -Policies needs (one grant per right, for this one change)
    param([object[]]$Policies = @())
    @($Policies | Where-Object { $_ } | ForEach-Object { $p = ConvertTo-EpsIbPath $_.graph.endpoint; if ($p) { $script:EpsIbCollections[$p.Collection].Right } } | Sort-Object -Unique)
}

function Get-EpsIbRefs {
    # PURE. The display names a policy's body refers to with {{ref:<displayName>}}
    param($Policy)
    $j = ConvertTo-Json -InputObject $Policy.body -Depth 100 -Compress
    @([regex]::Matches($j, '\{\{ref:(?<n>[^}]+)\}\}') | ForEach-Object { $_.Groups['n'].Value } | Select-Object -Unique)
}

function Resolve-EpsIbBody {
    <# PURE. A body (object) -> its JSON text with every {{ref:<name>}} replaced by -Refs[<name>] (an object id) and every {{resolve}} by
       -Resolved. -> @{ Ok; Json; Reason }. A ref or resolve with no value = not Ok (the policy is not created). #>
    param($Body, [hashtable]$Refs = @{}, [string]$Resolved)
    $j = ConvertTo-Json -InputObject $Body -Depth 100 -Compress
    $miss = [System.Collections.Generic.List[string]]::new()
    $esc = { param($v) (ConvertTo-Json -InputObject "$v" -Compress).Trim('"') }
    $j = [regex]::Replace($j, '\{\{ref:(?<n>[^}]+)\}\}', { param($m) $n = $m.Groups['n'].Value; $hit = $null; foreach ($k in $Refs.Keys) { if ("$k" -ieq $n) { $hit = $Refs[$k] } }; if ($hit) { & $esc $hit } else { $miss.Add("{{ref:$n}}"); $m.Value } })
    if ($j -match '\{\{resolve\}\}') { if ("$Resolved".Trim()) { $j = $j.Replace('{{resolve}}', (& $esc "$Resolved".Trim())) } else { $miss.Add('{{resolve}}') } }
    if ($miss.Count) { return @{ Ok = $false; Json = $j; Reason = "not resolved: $(@($miss | Select-Object -Unique) -join ', ')" } }
    if ($j -match '\{\{') { return @{ Ok = $false; Json = $j; Reason = 'a placeholder is left in the body' } }
    @{ Ok = $true; Json = $j; Reason = '' }
}

function Get-EpsIbPlan {
    <#
      PURE. What a deploy of -Picked (keys) would do, per policy in deployOrder:
        create  - not there, may be made;
        skip    - an [INV] object with this name is there (never overwritten);
        blocked - not made: not an [INV] name / not a beta address the baseline creates in / verifyBeforeDeploy and not proven /
                  a tenant switch it needs is read as off / a {{ref:}} object that is neither there nor made earlier in this deploy /
                  (with -Deploy) a {{resolve}} with no value / (with -Deploy) its Intune kind could not be read.
      -Existing: lower-case name -> object id (the [INV] objects there now). -Unread: collections that could not be read.
      -Prereqs: key -> on | off | unknown. -Resolved: policy key -> value. -Groups: policy key -> group ids.
    #>
    param([Parameter(Mandatory)]$Concept, [string[]]$Picked = @(), [hashtable]$Existing = @{}, [string[]]$Proven = @(), [hashtable]$Prereqs = @{},
          [hashtable]$Resolved = @{}, [hashtable]$Groups = @{}, [string[]]$Unread = @(), [switch]$Deploy)
    $pick = @($Picked | Where-Object { $_ } | ForEach-Object { "$_" })
    $made = @{}   # lower-case name -> 'there' | 'made': what a {{ref:}} of a later policy can use
    foreach ($k in $Existing.Keys) { $made["$k".ToLowerInvariant()] = 'there' }
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($p in (Get-EpsIbOrder @($Concept.policies | Where-Object { $pick -contains "$($_.key)" }))) {
        $name = "$($p.displayName)"; $lk = $name.ToLowerInvariant()
        $r = [ordered]@{ key = "$($p.key)"; displayName = $name; deployOrder = [int]$p.deployOrder; deployment = "$($p.deployment)"; platform = "$($p.platform)"; area = "$($p.area)"
            action = 'create'; reason = ''; notes = @(); groups = @($Groups["$($p.key)"] | Where-Object { $_ }); existingId = '' }
        $path = ConvertTo-EpsIbPath $p.graph.endpoint
        $bodyName = "$(if ($p.body.name) { $p.body.name } else { $p.body.displayName })"
        if (-not (Test-EpsIbName $name) -or ($bodyName -and $bodyName -cne $name)) { $r.action = 'blocked'; $r.reason = 'not an [INV] name - Entra Policy Suite creates only [INV] objects' }
        elseif (-not $path -or "$($p.graph.method)" -ne 'POST' -or $path.Sub) { $r.action = 'blocked'; $r.reason = 'not a Microsoft Graph beta address the baseline creates in' }
        elseif ($Existing.ContainsKey($lk) -or @($Existing.Keys | Where-Object { "$_" -ieq $name }).Count) { $r.action = 'skip'; $r.reason = 'an [INV] object with this name is there already - it is never overwritten'; $r.existingId = "$(@($Existing.GetEnumerator() | Where-Object { "$($_.Key)" -ieq $name } | ForEach-Object { $_.Value })[0])" }
        elseif ($Unread -contains $path.Collection) { if ($Deploy) { $r.action = 'blocked'; $r.reason = "the [INV] objects of this kind could not be read ($($path.Collection)) - nothing is created without that read" } else { $r.notes += 'not read yet: the engine reads the tenant again before it creates anything' } }
        if ($r.action -eq 'create' -and $p.verifyBeforeDeploy -eq $true -and $Proven -notcontains "$($p.key)") { $r.action = 'blocked'; $r.reason = 'its settings are not proven in a test tenant yet - it is offered once a release marks it proven' }
        if ($r.action -eq 'create') {
            foreach ($n in @($script:EpsIbNeeds["$($p.key)"])) { if (-not $n) { continue }; $st = "$($Prereqs[$n])"
                if ($st -eq 'off') { $r.action = 'blocked'; $r.reason = "needs: $($script:EpsIbPrereqNames[$n]) - a tenant setting Entra Policy Suite never changes"; break }
                if ($st -ne 'on') { $r.notes += "needs: $($script:EpsIbPrereqNames[$n]) (not read)" } }
        }
        if ($r.action -eq 'create') {
            foreach ($ref in (Get-EpsIbRefs $p)) { if (-not $made.ContainsKey("$ref".ToLowerInvariant())) { $r.action = 'blocked'; $r.reason = "needs $ref first - pick it too (or it must be there)"; break } }
        }
        if ($r.action -eq 'create' -and (ConvertTo-Json -InputObject $p.body -Depth 100 -Compress) -match '\{\{resolve\}\}') {
            $rv = "$($Resolved["$($p.key)"])"
            if ($rv) { $r.notes += "resolved: $rv" } elseif ($Deploy) { $r.action = 'blocked'; $r.reason = 'a value resolved at deploy time could not be resolved (template or Windows version)' } else { $r.notes += 'a value is resolved by the engine (Check the tenant shows it)' }
        }
        if ($r.action -eq 'create') { $made[$lk] = 'made' }
        $rows.Add([pscustomobject]$r)
    }
    $rows.ToArray()
}

function Get-EpsIbSummary {
    # PURE. Counts per result: create / skip / blocked (a plan) or created / skipped / blocked / failed (a report)
    param([object[]]$Rows = @())
    $o = [ordered]@{}; foreach ($r in @($Rows | Where-Object { $_ })) { $a = "$(if ($r.result) { $r.result } else { $r.action })"; $o[$a] = 1 + [int]$o[$a] }; $o
}

function Add-EpsIbTemplateReferences {
    <# PURE. Each setting of a configurationPolicies body gets its settingInstanceTemplateReference from the template's settingTemplates,
       matched by settingDefinitionId. A definition the template does not know = not Ok (the policy is not created; an EPS release fixes the JSON).
       -> @{ Ok; Reason; Body } #>
    param([Parameter(Mandatory)]$Body, [object[]]$SettingTemplates = @())
    $map = @{}; foreach ($t in @($SettingTemplates | Where-Object { $_ })) { $i = $t.settingInstanceTemplate; if ($i -and $i.settingDefinitionId) { $map["$($i.settingDefinitionId)".ToLowerInvariant()] = $i } }
    $unknown = [System.Collections.Generic.List[string]]::new()
    foreach ($s in @($Body.settings | Where-Object { $_ })) {
        $si = $s.settingInstance; $t = $map["$($si.settingDefinitionId)".ToLowerInvariant()]
        if (-not $t) { $unknown.Add("$($si.settingDefinitionId)"); continue }
        $si | Add-Member -NotePropertyName settingInstanceTemplateReference -NotePropertyValue ([pscustomobject]@{ settingInstanceTemplateId = "$($t.settingInstanceTemplateId)" }) -Force
        $vt = $null; foreach ($vn in 'choiceSettingValueTemplate', 'simpleSettingValueTemplate') { if ($t.$vn) { $vt = $t.$vn } }
        if ($vt -and $vt.settingValueTemplateId) { foreach ($vn in 'choiceSettingValue', 'simpleSettingValue') { if ($si.$vn) { $si.$vn | Add-Member -NotePropertyName settingValueTemplateReference -NotePropertyValue ([pscustomobject]@{ settingValueTemplateId = "$($vt.settingValueTemplateId)"; useTemplateDefault = $false }) -Force } } }
    }
    if ($unknown.Count) { return @{ Ok = $false; Reason = "the template does not know: $(@($unknown | Select-Object -First 5) -join ', ')$(if ($unknown.Count -gt 5) { " and $($unknown.Count - 5) more" })"; Body = $Body } }
    @{ Ok = $true; Reason = ''; Body = $Body }
}

function ConvertTo-EpsIbTemplateDefaults {
    <# PURE. settingsSource templateDefaults: the template's defaults as the settings (top-level choice and simple settings that carry a
       default), minus -Exclude definition prefixes (the areas the [INV] ES policies own). -> @{ Settings; Left (count not mapped) } #>
    param([object[]]$SettingTemplates = @(), [string[]]$Exclude = @())
    $out = [System.Collections.Generic.List[object]]::new(); $left = 0
    foreach ($t in @($SettingTemplates | Where-Object { $_ })) {
        $i = $t.settingInstanceTemplate; $d = "$($i.settingDefinitionId)"
        if (-not $d -or @($Exclude | Where-Object { $_ -and $d.StartsWith("$_", [StringComparison]::OrdinalIgnoreCase) }).Count) { continue }
        $ref = [pscustomobject]@{ settingInstanceTemplateId = "$($i.settingInstanceTemplateId)" }
        if ($i.choiceSettingValueTemplate -and $i.choiceSettingValueTemplate.defaultValue.settingDefinitionOptionId) {
            $v = $i.choiceSettingValueTemplate
            $out.Add([pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSetting'; settingInstance = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'; settingDefinitionId = $d; settingInstanceTemplateReference = $ref
                choiceSettingValue = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingValue'; value = "$($v.defaultValue.settingDefinitionOptionId)"; children = @(); settingValueTemplateReference = [pscustomobject]@{ settingValueTemplateId = "$($v.settingValueTemplateId)"; useTemplateDefault = $true } } } })
        } elseif ($i.simpleSettingValueTemplate -and $null -ne $i.simpleSettingValueTemplate.defaultValue -and $null -ne $i.simpleSettingValueTemplate.defaultValue.value) {
            $v = $i.simpleSettingValueTemplate; $dt = "$($v.defaultValue.'@odata.type')" -replace 'DefaultValue$', 'Value' -replace 'ConstantValue$', 'Value'
            if (-not $dt) { $left++; continue }
            $out.Add([pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSetting'; settingInstance = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance'; settingDefinitionId = $d; settingInstanceTemplateReference = $ref
                simpleSettingValue = [pscustomobject]@{ '@odata.type' = $dt; value = $v.defaultValue.value; settingValueTemplateReference = [pscustomobject]@{ settingValueTemplateId = "$($v.settingValueTemplateId)"; useTemplateDefault = $true } } } })
        } else { $left++ }
    }
    @{ Settings = $out.ToArray(); Left = $left }
}

function Get-EpsIbAssignBody {
    # PURE. The assignment list of a new object: each picked group as an include (no filter); none = $null (deployed unassigned)
    param([string[]]$GroupIds = @(), [string]$Collection)
    $g = @($GroupIds | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    if (-not $g.Count) { return $null }
    $list = @($g | ForEach-Object { [ordered]@{ '@odata.type' = $(if ($Collection -eq 'deviceManagement/deviceEnrollmentConfigurations') { '#microsoft.graph.enrollmentConfigurationAssignment' } elseif ($Collection -eq 'deviceManagement/windowsAutopilotDeploymentProfiles') { '#microsoft.graph.windowsAutopilotDeploymentProfileAssignment' } else { $null }); target = [ordered]@{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = $_ } } } | ForEach-Object { if (-not $_['@odata.type']) { $_.Remove('@odata.type') }; $_ })
    , $list
}

function Select-EpsIbTemplate {
    # PURE. The newest configurationPolicyTemplates entry whose displayName starts with -Prefix (by version, then id) -> its id or ''
    param([object[]]$Templates = @(), [string]$Prefix)
    if (-not $Prefix) { return '' }
    $c = @($Templates | Where-Object { $_ -and "$($_.displayName)".StartsWith($Prefix, [StringComparison]::OrdinalIgnoreCase) -and "$($_.lifecycleState)" -notmatch '(?i)deprecated|retired' })
    if (-not $c.Count) { return '' }
    "$(@($c | Sort-Object @{ Expression = { [int]("0$($_.version)" -replace '\D', '') } }, @{ Expression = { "$($_.id)" } } -Descending)[0].id)"
}

function Select-EpsIbFeatureVersion {
    # PURE. The newest "Windows 11, version <YYHn>" feature update the catalog lists -> its version text or ''
    param([object[]]$CatalogItems = @())
    $c = @($CatalogItems | Where-Object { $_ -and "$($_.'@odata.type')" -match 'featureUpdateCatalogItem' -and "$($_.version)$($_.displayName)" -match 'Windows 11, version \d{2}H\d' })
    if (-not $c.Count) { return '' }
    $n = @($c | Sort-Object @{ Expression = { "$($_.releaseDateTime)" } }, @{ Expression = { "$($_.version)" } } -Descending)[0]
    $m = [regex]::Match("$($n.version) $($n.displayName)", 'Windows 11, version \d{2}H\d'); "$($m.Value)"
}

# ---- ENGINE (Graph READ) --------------------------------------------------------------------------------------------------------
function Get-EpsIbExisting {
    <# ENGINE (Graph READ). The [INV] objects there now in each collection -Policies create in -> @{ Names (lower-case name -> id);
       Unread (collections whose read failed) }. Never throws. #>
    param([object[]]$Policies = @())
    $names = @{}; $unread = [System.Collections.Generic.List[string]]::new()
    foreach ($c in @($Policies | ForEach-Object { (ConvertTo-EpsIbPath $_.graph.endpoint).Collection } | Where-Object { $_ } | Sort-Object -Unique)) {
        $np = $script:EpsIbCollections[$c].Name
        try { foreach ($o in @(Invoke-EpsGraph -Path "$($c)?`$select=id,$np" -All)) { $n = "$($o.$np)"; if (Test-EpsIbName $n) { $names[$n.ToLowerInvariant()] = "$($o.id)" } } }
        catch { $unread.Add($c) }
    }
    @{ Names = $names; Unread = $unread.ToArray() }
}

function Get-EpsIbPrereqs {
    <# ENGINE (Graph READ). The tenant switches the baseline needs - read, shown, NEVER changed. -> @( @{ key; name; state = on | off |
       unknown; text } ). A read that fails = unknown (said, never guessed). #>
    $rows = [System.Collections.Generic.List[object]]::new()
    $add = { param($k, $s, $t) $rows.Add([ordered]@{ key = $k; name = $script:EpsIbPrereqNames[$k]; state = $s; text = $t }) }
    try { $d = Invoke-EpsGraph -Path 'policies/deviceRegistrationPolicy'; $on = $d.localAdminPassword.isEnabled -eq $true; & $add 'entraLaps' $(if ($on) { 'on' } else { 'off' }) $(if ($on) { 'on' } else { 'off - turn it on in Entra before the LAPS policy is deployed' }) }
    catch { & $add 'entraLaps' 'unknown' "could not be read ($((("$($_.Exception.Message)") -split '->')[-1].Trim()))" }
    try { $m = @(Invoke-EpsGraph -Path 'deviceManagement/mobileThreatDefenseConnectors' -All); $on = [bool]@($m | Where-Object { "$($_.partnerState)" -in 'available', 'enabled' }).Count; & $add 'mdeConnector' $(if ($on) { 'on' } else { 'off' }) $(if ($on) { 'connected' } else { 'no connector is connected' }) }
    catch { & $add 'mdeConnector' 'unknown' "could not be read ($((("$($_.Exception.Message)") -split '->')[-1].Trim()))" }
    try { $s = Invoke-EpsGraph -Path 'deviceManagement/settings'; $on = $s.secureByDefault -eq $true; & $add 'noPolicyNoncompliant' $(if ($on) { 'on' } else { 'off' }) $(if ($on) { 'not compliant' } else { 'compliant (Microsoft recommends: not compliant)' }) }
    catch { & $add 'noPolicyNoncompliant' 'unknown' "could not be read ($((("$($_.Exception.Message)") -split '->')[-1].Trim()))" }
    try { $e = @(Invoke-EpsGraph -Path 'deviceManagement/deviceEnrollmentConfigurations?$select=id,displayName,priority' -All); & $add 'enrollmentRestrictions' 'on' "$($e.Count) enrollment configuration(s), the defaults included - unchanged" }
    catch { & $add 'enrollmentRestrictions' 'unknown' "could not be read ($((("$($_.Exception.Message)") -split '->')[-1].Trim()))" }
    $rows.ToArray()
}

function Resolve-EpsIbAtDeploy {
    <# ENGINE (Graph READ). The {{resolve}} value of each policy that has one (the newest baseline template id, the newest Windows 11
       feature update) -> @{ Values (key -> value); Errors (key -> reason) } #>
    param([object[]]$Policies = @())
    $vals = @{}; $errs = @{}; $tpl = $null; $cat = $null
    foreach ($p in @($Policies | Where-Object { $_ -and $_.resolveAtDeploy })) {
        $k = "$($p.key)"
        try {
            if ($p.resolveAtDeploy.template) {
                if ($null -eq $tpl) { $tpl = @(Invoke-EpsGraph -Path "deviceManagement/configurationPolicyTemplates?`$filter=templateFamily eq 'baseline'&`$select=id,displayName,version,lifecycleState" -All) }
                $pre = [regex]::Match("$($p.resolveAtDeploy.template)", 'starts with "(?<p>[^"]+)"').Groups['p'].Value
                $v = Select-EpsIbTemplate -Templates $tpl -Prefix $pre; if ($v) { $vals[$k] = $v } else { $errs[$k] = "no template starts with ""$pre""" }
            } elseif ($p.resolveAtDeploy.featureUpdateVersion) {
                if ($null -eq $cat) { $cat = @(Invoke-EpsGraph -Path 'deviceManagement/windowsUpdateCatalogItems' -All) }
                $v = Select-EpsIbFeatureVersion -CatalogItems $cat; if ($v) { $vals[$k] = $v } else { $errs[$k] = 'no Windows 11 feature update is listed' }
            }
        } catch { $errs[$k] = "could not be read ($((("$($_.Exception.Message)") -split '->')[-1].Trim()))" }
    }
    @{ Values = $vals; Errors = $errs }
}

function Save-EpsIbCheck {
    # SQL. The last Check the tenant (read only) for the page: eps.Setting IntuneBaseline.LastCheck (JSON)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Check, [string]$Actor)
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsIbCheckSetting; v = (ConvertTo-Json -InputObject $Check -Depth 20 -Compress); b = "$Actor" } -Query @'
MERGE eps.Setting AS t USING (SELECT @n AS Name) AS s ON t.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = @b
WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, N'Platform', @v, @b);
'@)
}

function Get-EpsIbLastCheck {
    param([Parameter(Mandatory)][string]$ConnectionString)
    $v = try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsIbCheckSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n' } catch { $null }
    if ($v -is [string] -and $v.Trim()) { try { return ($v | ConvertFrom-Json -Depth 20) } catch { } }
    $null
}

function Invoke-EpsIbCheck {
    <# ENGINE (POST /api/intune/baseline/check, an Admin's signed request): READS the tenant - the [INV] objects there, the tenant switches,
       the values resolved at deploy - and keeps the answer for the page. Writes nothing in the tenant. #>
    param([Parameter(Mandatory)]$Ctx, $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'the check runs only in the engine, from a signed request' } }
    $cs = $Ctx.Ctx.ConnectionString; $c = Get-EpsIbConcept
    $ex = Get-EpsIbExisting -Policies @($c.policies); $pr = Get-EpsIbPrereqs; $rs = Resolve-EpsIbAtDeploy -Policies @($c.policies)
    $chk = [ordered]@{ atUtc = [DateTime]::UtcNow.ToString('o'); by = "$($Ctx.Caller.identity)"; conceptVersion = "$($c.version)"; existing = $ex.Names; unread = @($ex.Unread); prereqs = @($pr); resolved = $rs.Values; resolveErrors = $rs.Errors }
    Save-EpsIbCheck -ConnectionString $cs -Check $chk -Actor "$($Ctx.Caller.identity)"
    @{ Result = 'ok'; Text = "Read: $(@($ex.Names.Keys).Count) [INV] object(s) there, $(@($pr | Where-Object { $_.state -eq 'on' }).Count) of $(@($pr).Count) tenant switches on. Nothing in the tenant was changed."; After = @{ existing = @($ex.Names.Keys).Count; unread = @($ex.Unread) } }
}

# ---- WEB half of the deploy, run in the engine from the SuperAdmin's signed request: a prepared request, waiting for its grants ----
function New-EpsIbRequest {
    <# ENGINE (POST /api/intune/baseline/deploy, a SuperAdmin's signed request). -Picks @( @{ key; groups = @(ids) } ). The plan made from
       the last Check; nothing to create = refused. Else ONE eps.TgtSwitch row (Kind IntuneBaseline) that waits for the per-change Intune
       write grant of each right it needs (NeedsDelegation) - the same grant path as an Intune assign; nothing is written in the tenant here. #>
    param([Parameter(Mandatory)]$Ctx, [object[]]$Picks = @(), [string]$FeatureUpdateVersion, $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a baseline deploy is prepared only in the engine, from a signed request' } }
    $cs = $Ctx.Ctx.ConnectionString; $who = "$($Ctx.Caller.identity)"; $oid = "$($Ctx.Caller.objectId)"
    if ((Get-EpsWebRole -ConnectionString $cs -Identity $who -ObjectId $oid) -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'deploying the Intune baseline needs the Entra Policy Suite SuperAdmin role' } }
    $c = Get-EpsIbConcept; $keys = @($c.policies | ForEach-Object { "$($_.key)" })
    $sel = @($Picks | Where-Object { $_ -and $keys -contains "$($_.key)" })
    if (-not $sel.Count -or $sel.Count -ne @($Picks | Where-Object { $_ }).Count) { return @{ Result = 'refused'; Reason = 'pick one or more policies of the baseline' } }
    $groups = @{}; foreach ($s in $sel) { $groups["$($s.key)"] = @($s.groups | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique) }
    $chk = Get-EpsIbLastCheck -ConnectionString $cs
    if (-not $chk) { return @{ Result = 'refused'; Reason = 'check the tenant first (Check the tenant) - the plan needs its read' } }
    $ex = @{}; if ($chk.existing) { foreach ($pp in $chk.existing.PSObject.Properties) { $ex[$pp.Name] = "$($pp.Value)" } }
    $pq = @{}; foreach ($x in @($chk.prereqs)) { $pq["$($x.key)"] = "$($x.state)" }
    $rv = @{}; if ($chk.resolved) { foreach ($pp in $chk.resolved.PSObject.Properties) { $rv[$pp.Name] = "$($pp.Value)" } }
    if ($FeatureUpdateVersion) { if ($FeatureUpdateVersion -notmatch '^Windows 11, version \d{2}H\d$') { return @{ Result = 'refused'; Reason = 'the Windows version: "Windows 11, version <YYHn>"' } }; $rv['win-upd-feature'] = $FeatureUpdateVersion }
    $plan = Get-EpsIbPlan -Concept $c -Picked @($sel | ForEach-Object { "$($_.key)" }) -Existing $ex -Proven (Get-EpsIbProven) -Prereqs $pq -Resolved $rv -Groups $groups -Unread @($chk.unread)
    $mk = @($plan | Where-Object { $_.action -eq 'create' })
    if (-not $mk.Count) { return @{ Result = 'refused'; Reason = "nothing to create: $(@($plan | ForEach-Object { "$($_.displayName): $($_.action) - $($_.reason)" }) -join '; ')" } }
    $rights = Get-EpsIbRights -Policies @($c.policies | Where-Object { @($mk | ForEach-Object { $_.key }) -contains "$($_.key)" })
    $reason = "$($Ctx.Body.reason)".Trim(); if (-not $reason) { $reason = 'no reason given' }
    $req = [ordered]@{ kind = $script:EpsIbKind; conceptVersion = "$($c.version)"; policies = @($sel | ForEach-Object { [ordered]@{ key = "$($_.key)"; groups = @($groups["$($_.key)"]) } }); resolved = $rv; rights = @($rights); package = 'Intune'; requesterId = $oid }
    $tn = "Intune baseline [INV]: $($mk.Count) to create"
    $id = Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ tn = $tn; rj = ($req | ConvertTo-Json -Compress -Depth 10); pv = (ConvertTo-Json -InputObject @($plan) -Depth 10 -Compress); by = $who; r = $reason } -Query @'
INSERT INTO eps.TgtSwitch (Kind, TargetKind, PackageId, TargetId, TargetType, TargetName, RequestJson, PreviewJson, Status, ResultText, RequestedBy, Reason)
OUTPUT INSERTED.SwitchId
VALUES (N'IntuneBaseline', N'Intune', N'Intune', N'inv-intune-baseline', N'intuneBaseline', @tn, @rj, @pv, N'NeedsDelegation', N'waiting for the write grant of this change', @by, @r)
'@
    @{ Result = 'needsdelegation'; SwitchId = "$id"; Right = ($rights -join ', '); Text = "Prepared as change $($id): $($mk.Count) [INV] polic$(if ($mk.Count -eq 1) { 'y' } else { 'ies' }) to create. Intune is written only under a write right granted for this one change ($($rights -join ', ')) - it waits for it on Pending changes."; After = @{ switchId = "$id"; create = @($mk | ForEach-Object { $_.key }) } }
}

function Get-EpsIbGrantRights {
    # SQL READ. The rights a prepared baseline change needs and which of them have their grant now -> @{ Need; Granted; Missing }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Row)
    $need = @((ConvertFrom-Json "$($Row.RequestJson)").rights | Where-Object { $_ } | ForEach-Object { "$_" })
    $have = @($need | Where-Object { (Test-EpsTgtIntuneWriteGrant -ConnectionString $ConnectionString -OperationId "$($Row.SwitchId)" -Right $_).Ok })
    @{ Need = $need; Granted = $have; Missing = @($need | Where-Object { $have -notcontains $_ }) }
}

# ---- ENGINE: the deploy ---------------------------------------------------------------------------------------------------------
function Invoke-EpsIbDeploy {
    <#
      ENGINE, from Invoke-EpsTgtSwitch (Job TargetingSwitch, the requester's signed request): ONE prepared baseline change. The row claimed
      atomically; the signer = the requester, a SuperAdmin now; every right it needs granted for THIS change (and in the engine's token);
      the tenant read again (the [INV] objects, the switches, the resolved values); then per policy in deployOrder: skip / blocked /
      create (POST) -> read back -> followUp -> assign the picked groups. Every grant is used once, whatever the end. Returns @{ Result; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Row, [Parameter(Mandatory)]$Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" })
    $sid = "$($Row.SwitchId)"
    $won = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$sid } -Query "UPDATE eps.TgtSwitch SET Status = N'Applying' WHERE SwitchId = @i AND Kind = N'IntuneBaseline' AND Status IN (N'Prepared', N'NeedsDelegation')")
    if ($won -ne 1) { return @{ Result = 'refused'; Reason = 'another engine run took this request first - nothing was written here' } }
    $save = { param($st, $tx, $af) Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId $sid -Status $st -Text $tx -After $af -Row $Row }
    $grants = [System.Collections.Generic.List[string]]::new()
    try {
        if (-not $Confirmation.Allow) { & $save 'Refused' "$($Confirmation.Text)" $null; return @{ Result = 'refused'; Reason = "$($Confirmation.Text)" } }
        $signer = "$($Confirmation.Identity)"
        if (-not $signer -or $signer -ine "$($Row.RequestedBy)") { $t = "the request was made by $($Row.RequestedBy) - only the requester runs it"; & $save 'Refused' $t $null; return @{ Result = 'refused'; Reason = $t } }
        $req = ConvertFrom-Json "$($Row.RequestJson)"
        if ((Get-EpsWebRole -ConnectionString $ConnectionString -Identity $signer -ObjectId "$($Confirmation.ObjectId)") -ne 'SuperAdmin') { $t = 'deploying the Intune baseline needs the Entra Policy Suite SuperAdmin role'; & $save 'Refused' $t $null; return @{ Result = 'refused'; Reason = $t } }
        foreach ($rt in @($req.rights | Where-Object { $_ })) {
            $g = Test-EpsTgtIntuneWriteGrant -ConnectionString $ConnectionString -OperationId $sid -Right "$rt" -CheckToken
            if (-not $g.Ok) { & $save 'NeedsDelegation' $g.Reason $null; return @{ Result = 'needsdelegation'; Reason = $g.Reason; Right = "$rt" } }
            $grants.Add("$($g.GrantId)")
        }
        $c = Get-EpsIbConcept
        if ("$($c.version)" -ne "$($req.conceptVersion)") { $t = "the baseline is version $($c.version) now, the request was made for $($req.conceptVersion) - prepare it again"; & $save 'Refused' $t $null; return @{ Result = 'refused'; Reason = $t } }
        $keys = @($req.policies | ForEach-Object { "$($_.key)" }); $groups = @{}; foreach ($p in @($req.policies)) { $groups["$($p.key)"] = @($p.groups | Where-Object { $_ }) }
        $pol = @($c.policies | Where-Object { $keys -contains "$($_.key)" })
        & $Log 'Info' "Intune baseline: change $sid, $($pol.Count) picked - reading the tenant again"
        $ex = Get-EpsIbExisting -Policies $pol; $pr = Get-EpsIbPrereqs; $rs = Resolve-EpsIbAtDeploy -Policies $pol
        $pq = @{}; foreach ($x in @($pr)) { $pq["$($x.key)"] = "$($x.state)" }
        $rv = @{}; foreach ($k in $rs.Values.Keys) { $rv[$k] = $rs.Values[$k] }
        if ($req.resolved -and "$($req.resolved.'win-upd-feature')") { $rv['win-upd-feature'] = "$($req.resolved.'win-upd-feature')" }   # the version the operator confirmed
        $plan = Get-EpsIbPlan -Concept $c -Picked $keys -Existing $ex.Names -Proven (Get-EpsIbProven) -Prereqs $pq -Resolved $rv -Groups $groups -Unread @($ex.Unread) -Deploy
        $refs = @{}; foreach ($k in $ex.Names.Keys) { $refs[$k] = $ex.Names[$k] }
        $report = [System.Collections.Generic.List[object]]::new()
        foreach ($row in $plan) {
            $p = @($pol | Where-Object { "$($_.key)" -eq $row.key })[0]
            $o = [ordered]@{ key = $row.key; displayName = $row.displayName; result = ''; reason = ''; id = ''; assigned = 0; notes = @($row.notes) }
            if ($row.action -eq 'skip') { $o.result = 'skipped'; $o.reason = $row.reason; $o.id = $row.existingId; $report.Add($o); continue }
            if ($row.action -eq 'blocked') { $o.result = 'blocked'; $o.reason = $row.reason; $report.Add($o); continue }
            $path = ConvertTo-EpsIbPath $p.graph.endpoint; $col = $script:EpsIbCollections[$path.Collection]
            try {
                $body = ConvertFrom-Json (ConvertTo-Json -InputObject $p.body -Depth 100 -Compress) -Depth 100   # a copy - the concept is never changed
                if ($path.Collection -eq 'deviceManagement/configurationPolicies' -and $p.templateReference) {
                    $tid = "$(if ("$($p.templateReference.templateId)" -eq '{{resolve}}') { $rv[$row.key] } else { $p.templateReference.templateId })"
                    if ($tid -notmatch '^[A-Za-z0-9_-]{1,80}$') { throw 'the template id could not be resolved' }
                    $st = @(Invoke-EpsGraph -Path "deviceManagement/configurationPolicyTemplates('$tid')/settingTemplates?`$expand=settingDefinitions" -All)
                    if ("$($p.settingsSource)" -eq 'templateDefaults') {
                        $td = ConvertTo-EpsIbTemplateDefaults -SettingTemplates $st -Exclude @($p.resolveAtDeploy.excludeDefinitionPrefixes)
                        $body.settings = @($td.Settings); if ($td.Left) { $o.notes += "$($td.Left) template setting(s) without a simple default left at Microsoft's default" }
                    } else {
                        $tr = Add-EpsIbTemplateReferences -Body $body -SettingTemplates $st
                        if (-not $tr.Ok) { $o.result = 'blocked'; $o.reason = "$($tr.Reason) - the baseline needs a fix in a new release"; $report.Add($o); continue }
                        $body = $tr.Body
                    }
                }
                $rb = Resolve-EpsIbBody -Body $body -Refs $refs -Resolved "$($rv[$row.key])"
                if (-not $rb.Ok) { $o.result = 'blocked'; $o.reason = $rb.Reason; $report.Add($o); continue }
                $chkName = "$((ConvertFrom-Json $rb.Json).$($col.Name))"
                if ($chkName -cne $row.displayName -or -not (Test-EpsIbName $chkName)) { $o.result = 'blocked'; $o.reason = 'not an [INV] name - Entra Policy Suite creates only [INV] objects'; $report.Add($o); continue }
                & $Log 'Info' "  create: $($row.displayName)"
                $new = Invoke-EpsGraph -Method 'POST' -Path "$($path.Collection)" -Body $rb.Json
                $nid = "$($new.id)"
                if (-not $nid) { throw 'the tenant answered without an id' }
                $o.id = $nid; $refs[$row.displayName.ToLowerInvariant()] = $nid
                # SHOWN-LATER-1 (2.1.159): made (its id is in the answer); not shown at once = read again. Only another name is a fault
                $ws = Wait-EpsWriteShows -Read { Invoke-EpsGraph -Path "$($path.Collection)/$nid" } -Shown { param($x) "$($x.$($col.Name))" -ceq $row.displayName }; $back = $ws.Value
                if (-not $ws.Shown -and -not $back) { $o.notes += $script:EpsNotShownText }
                elseif ("$($back.$($col.Name))" -cne $row.displayName) { $o.result = 'failed'; $o.reason = "created as $nid, but the read back shows another name ('$($back.$($col.Name))') - check it in Intune"; $report.Add($o); continue }
                foreach ($f in @($p.followUp | Where-Object { $_ })) {
                    $fp = ConvertTo-EpsIbPath $f.endpoint
                    if (-not $fp -or $fp.Collection -ne $path.Collection -or -not $fp.Sub -or "$($f.method)" -ne 'POST') { $o.notes += 'a followUp call was left out: not a beta address under the new object'; continue }
                    [void](Invoke-EpsGraph -Method 'POST' -Path "$($path.Collection)/$nid/$($fp.Sub)" -Body (ConvertTo-Json -InputObject $f.body -Depth 50 -Compress))
                }
                $al = Get-EpsIbAssignBody -GroupIds @($groups[$row.key]) -Collection $path.Collection
                if ($al -and -not $col.Assign) { $o.notes += 'this kind takes no groups - left unassigned' }
                elseif ($al) {
                    try {
                        if ($col.Assign -eq 'PerItem') { foreach ($a in $al) { [void](Invoke-EpsGraph -Method 'POST' -Path "$($path.Collection)/$nid/assignments" -Body (ConvertTo-Json -InputObject $a -Depth 10 -Compress)) } }
                        else { [void](Invoke-EpsGraph -Method 'POST' -Path "$($path.Collection)/$nid/assign" -Body (ConvertTo-Json -Depth 10 -Compress -InputObject @{ $col.Assign = @($al) })) }
                        $o.assigned = @($al).Count
                    } catch { $o.notes += "created, but not assigned: $((("$($_.Exception.Message)") -split '->')[-1].Trim()) - assign it on Intune > Assignments" }
                }
                $o.result = 'created'; $o.reason = $(if ($o.assigned) { "created and read back, assigned to $($o.assigned) group(s)" } else { 'created and read back, unassigned' })
            } catch {
                $o.result = 'failed'; $o.reason = "the tenant refused it: $((("$($_.Exception.Message)") -split '->')[-1].Trim())$(if ($o.id) { " (created as $($o.id) before the error)" })"
            }
            & $Log $(if ($o.result -eq 'created') { 'Info' } else { 'Warning' }) "  $($row.displayName): $($o.result) - $($o.reason)"
            $report.Add($o)
        }
        $sum = Get-EpsIbSummary -Rows @($report)
        $txt = "Intune baseline: $(@($sum.Keys | ForEach-Object { "$($sum[$_]) $_" }) -join ', ')"
        $after = [ordered]@{ report = @($report); prereqs = @($pr); summary = $sum }
        $st = if ([int]$sum['created'] -gt 0 -or -not [int]$sum['failed']) { 'Applied' } else { 'Failed' }
        & $save $st $txt $after
        @{ Result = $(if ($st -eq 'Applied') { 'ok' } else { 'failed' }); Reason = $txt; After = $after }
    } catch {
        $e = (("$($_.Exception.Message)") -split "`n")[0]
        try { & $save 'Failed' "the run stopped: $e" $null } catch { }
        throw
    } finally {
        # the grants are for ONE run of this change - used whatever the run ended in
        foreach ($g in $grants) { if ($g) { try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = [guid]$g } -Query 'UPDATE eps.TgtWriteGrant SET UsedAtUtc = SYSUTCDATETIME() WHERE GrantId = @g') } catch { } } }
    }
}

# ---- WEB (SQL + files, no Graph) ------------------------------------------------------------------------------------------------
function Get-EpsIbWebView {
    <# WEB (GET /api/intune/baseline). The baseline, what the last Check read, the plan of -Picked (default: the core policies), the
       suggested groups (EPS_Intune_ first, any group allowed) and the baseline changes. Read only. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Picked = @())
    $c = Get-EpsIbConcept; $proven = Get-EpsIbProven; $chk = Get-EpsIbLastCheck -ConnectionString $ConnectionString
    $ex = @{}; $pq = @{}; $rv = @{}; $unread = @()
    if ($chk) {
        if ($chk.existing) { foreach ($pp in $chk.existing.PSObject.Properties) { $ex[$pp.Name] = "$($pp.Value)" } }
        foreach ($x in @($chk.prereqs)) { $pq["$($x.key)"] = "$($x.state)" }
        if ($chk.resolved) { foreach ($pp in $chk.resolved.PSObject.Properties) { $rv[$pp.Name] = "$($pp.Value)" } }
        $unread = @($chk.unread)
    } else {
        # no Check yet: the [INV] objects the last targeting read saw (the engine reads again before it creates anything)
        foreach ($r in @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT ObjectId, Name FROM eps.TgtIntuneSnap WHERE Name LIKE N'[[]INV] %'" } catch { @() })) { $ex["$($r.Name)".ToLowerInvariant()] = "$($r.ObjectId)" }
    }
    $keys = @($c.policies | ForEach-Object { "$($_.key)" })
    $pick = @($Picked | Where-Object { $keys -contains "$_" }); if (-not $pick.Count) { $pick = @($c.policies | Where-Object { "$($_.deployment)" -eq 'core' } | ForEach-Object { "$($_.key)" }) }
    $plan = Get-EpsIbPlan -Concept $c -Picked $pick -Existing $ex -Proven $proven -Prereqs $pq -Resolved $rv -Unread $unread
    $grp = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (300) CONVERT(NVARCHAR(36), ObjectId) AS id, DisplayName AS name FROM eps.TgtGroupSnap WHERE DisplayName LIKE N'EPS[_]Intune[_]%' ORDER BY DisplayName" } catch { @() }) | ForEach-Object { [ordered]@{ id = "$($_.id)"; name = "$($_.name)" } }
    $chg = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (10) SwitchId, Status, ResultText, RequestedBy, RequestedAtUtc, AppliedAtUtc, AfterJson FROM eps.TgtSwitch WHERE Kind = N'IntuneBaseline' ORDER BY SwitchId DESC" } catch { @() }) | ForEach-Object {
        [ordered]@{ id = "$($_.SwitchId)"; status = "$($_.Status)"; text = "$($_.ResultText)"; by = "$($_.RequestedBy)"; atUtc = $_.RequestedAtUtc; appliedAtUtc = $(if ($_.AppliedAtUtc -is [DateTime]) { $_.AppliedAtUtc }); report = @(if ($_.AfterJson -is [string] -and "$($_.AfterJson)".Trim()) { try { @((ConvertFrom-Json "$($_.AfterJson)" -Depth 20).report) } catch { @() } } else { @() }) } }
    [ordered]@{
        name = "$($c.name)"; version = "$($c.version)"; generated = "$($c.generated)"; namingPattern = "$($c.namingScheme.pattern)"
        policies = @(Get-EpsIbOrder @($c.policies) | ForEach-Object { [ordered]@{ key = "$($_.key)"; displayName = "$($_.displayName)"; description = "$($_.description)"; platform = "$($_.platform)"; area = "$($_.area)"; deployment = "$($_.deployment)"; risk = "$($_.risk)"; deployOrder = [int]$_.deployOrder; verifyBeforeDeploy = ($_.verifyBeforeDeploy -eq $true); proven = ($proven -contains "$($_.key)"); legacy = [bool]"$($_.legacyReason)" } })
        picked = $pick; plan = @($plan); summary = (Get-EpsIbSummary -Rows @($plan))
        check = $(if ($chk) { [ordered]@{ atUtc = "$($chk.atUtc)"; by = "$($chk.by)"; prereqs = @($chk.prereqs); resolved = $chk.resolved; resolveErrors = $chk.resolveErrors; unread = @($chk.unread) } } else { $null })
        prereqNames = $script:EpsIbPrereqNames; suggestedGroups = @($grp); changes = @($chg)
    }
}
