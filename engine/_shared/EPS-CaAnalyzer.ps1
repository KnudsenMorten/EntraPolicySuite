# EntraPolicySuite -- the CA Policy Analyzer (DESIGN §5.7; owner 2026-10-30: "ca policy analyzer", his "ca monitor").
# Ported 1:1 from v1 C:\SCRIPTS\Entra-Policy-Suite\CAPolicyEvaluator\CAPolicyEvaluator.ps1 - REST, no module.
#
# READ ONLY: it reads Conditional Access policies, users, groups, roles, risk, Intune compliance and sign-in logs, and
# calls Graph's What-If evaluate API (a simulation). It never writes a policy - DESIGN §5.1's hard rule holds.
#
# Two modes, per policy:
#   WhatIf      - PREDICTION: the policy's in-scope users, a simulated sign-in built from the policy's OWN conditions
#                 (+ each user's REAL user risk and REAL device compliance), POST /identity/conditionalAccess/evaluate
#                 per user in $batch of 20. BLOCKED / ALLOWED / NOT_IN_SCOPE / ERROR.
#   SignInLogs  - OBSERVATION: the real sign-ins of a window, fetched ONCE for every policy of the run; per user the
#                 LATEST outcome decides. BLOCKED / REGRESSED / CHALLENGED (impacted), RECOVERED / OK / NO_SIGNIN.
# Fixed against v1 (docs/REQUIREMENTS.md §2): device compliance is read with $batch (v1: one call per user); the batch
# counter counts what the worker writes; DeviceManagementManagedDevices.Read.All is in the rights list.

Set-StrictMode -Off
if (-not (Get-Command Split-EpsCaPolicyName -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'EPS-DeployReady.ps1') }   # 2.1.146: the one reader of a policy's name

$script:EpsCaGuid = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
$script:EpsCaExchangeOnline = '00000002-0000-0ff1-ce00-000000000000'
$script:EpsCaImpacted = 'BLOCKED', 'REGRESSED', 'CHALLENGED', 'SPN_BLOCKED', 'SPN_REGRESSED', 'SPN_CHALLENGED'

function Get-EpsCaValue {
    # a property of a Graph object (PSCustomObject or hashtable), $null when missing
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [Collections.IDictionary]) { return $Object[$Name] }
    $Object.$Name
}

# ---- which policies -------------------------------------------------------------------------------------------------
function Select-EpsCaPolicies {
    # ids (exact), names (exact, one match each), prefixes (CA006 -> CA006-Initial-..., CA006-Prod-..., never CA0060) and
    # wildcards (CA2* = a whole series; owner 2026-10-30 "ca2xx in one monitor") against the tenant's policy list.
    # Returns @{ Ids; Errors; Unmatched }.
    # + personas (owner 2026-11-02, CA-PERSONA): every policy the persona takes NOW (its picked policies + its name rules),
    # resolved at each run so a change to the persona joins. -PersonaList: the personas in force (Get-EpsCaPersonaList);
    # none given = no personas (2.0.25, owner 2026-11-02: "templates is a import only feature" - the run never reads the
    # template catalog). -Excludes (CA-LIMITS): the monitor's own "left out" policy ids, taken out last, at each run.
    # Returns @{ Ids; Errors; Unmatched; Excluded } (Excluded = the ids the selection took and -Excludes left out).
    # + V1-PARITY P13 (v1's Test-Policies-by-SigninLogs.ps1 -Policies 6,200-249 -PolicyStates): -Numbers = policy numbers
    # (CA006 and its lifecycle variants for 6, never CA0060); -States = only policies in these states (enabled,
    # enabledForReportingButNotEnforced, disabled), applied to the whole selection last.
    param([object[]]$Policies, [string[]]$Ids = @(), [string[]]$Names = @(), [string[]]$Prefixes = @(), [string[]]$Patterns = @(), [string[]]$Personas = @(), [object[]]$PersonaList, [Collections.IDictionary]$PersonaTakes, [string[]]$Excludes = @(),
          [int[]]$Numbers = @(), [string[]]$States = @())
    $out = [System.Collections.Generic.List[string]]::new(); $err = [System.Collections.Generic.List[string]]::new(); $miss = [System.Collections.Generic.List[string]]::new()
    $add = { param($id) if (-not $out.Contains($id)) { $out.Add($id) } }
    if (@($Numbers).Count) {
        $want = [System.Collections.Generic.HashSet[int]]::new([int[]]@($Numbers))
        $m = @($Policies | Where-Object { (Split-EpsCaPolicyName "$($_.displayName)").Bare -match '^(?i)CA(\d{3})(?=$|[^0-9A-Za-z])' -and $want.Contains([int]$Matches[1]) } | Sort-Object displayName)
        if (-not $m.Count) { $miss.Add("number(s) $(ConvertTo-EpsCaNumberText $Numbers)") } else { foreach ($x in $m) { & $add $x.id } }
    }
    foreach ($id in $Ids) { if ($id -notmatch $script:EpsCaGuid) { $err.Add("'$id' is not a policy id"); continue }; if (@($Policies | Where-Object { $_.id -eq $id }).Count) { & $add $id } else { $miss.Add($id) } }
    foreach ($n in $Names) {
        $m = @($Policies | Where-Object { $_.displayName -ieq $n })
        if (-not $m.Count) { $miss.Add($n) } elseif ($m.Count -gt 1) { $err.Add("'$n' matches $($m.Count) policies - name it by id") } else { & $add $m[0].id }
    }
    foreach ($p in $Prefixes) {
        # a full policy number (CA006) takes its lifecycle variants and never a longer number (CA0060); a shorter series
        # (ca2, CA20) takes every policy that starts with it (owner 2026-11-02: "when i write fx ca2 it should show all ca2xx")
        $whole = $p -match '^(?i)CA\d{3}$'
        # 2.1.146: EPS_CA006-... counts as CA006-... (the one reader of a policy's name)
        $m = @($Policies | Where-Object { @(foreach ($dn in @("$($_.displayName)", (Split-EpsCaPolicyName "$($_.displayName)").Bare | Select-Object -Unique)) { if ($dn -like "$([WildcardPattern]::Escape($p))*" -and (-not $whole -or $dn.Length -eq $p.Length -or $dn.Substring($p.Length, 1) -notmatch '[0-9A-Za-z]')) { 1 } }).Count } | Sort-Object displayName)
        if (-not $m.Count) { $miss.Add("$p*") } else { foreach ($x in $m) { & $add $x.id } }
    }
    foreach ($w in $Patterns) {
        $wp = [WildcardPattern]::new($w, [Management.Automation.WildcardOptions]::IgnoreCase)
        $m = @($Policies | Where-Object { $wp.IsMatch([string]$_.displayName) -or $wp.IsMatch((Split-EpsCaPolicyName "$($_.displayName)").Bare) } | Sort-Object displayName)
        if (-not $m.Count) { $miss.Add($w) } else { foreach ($x in $m) { & $add $x.id } }
    }
    if (@($Personas).Count) {
        $takes = if ($null -ne $PersonaTakes) { $PersonaTakes } else { Resolve-EpsCaPersonaPolicies -Policies $Policies -Personas @($PersonaList | Where-Object { $_ }) }
        foreach ($pe in $Personas) {
            $key = @($takes.Keys | Where-Object { $_ -ieq $pe })[0]
            $m = if ($key) { @($takes[$key]) } else { @() }
            if (-not $m.Count) { $miss.Add("persona $pe") } else { foreach ($x in $m) { & $add $x } }
        }
    }
    $left = [System.Collections.Generic.List[string]]::new()
    if (@($Excludes).Count) {
        $ex = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Excludes | ForEach-Object { "$_".Trim() } | Where-Object { $_ }), [StringComparer]::OrdinalIgnoreCase)
        foreach ($id in @($out)) { if ($ex.Contains($id)) { [void]$out.Remove($id); $left.Add($id) } }
    }
    $stateOut = [System.Collections.Generic.List[string]]::new()
    if (@($States).Count) {
        foreach ($id in @($out)) { $p = @($Policies | Where-Object { "$($_.id)" -ieq $id })[0]; if ($p -and "$($p.state)" -notin $States) { [void]$out.Remove($id); $stateOut.Add($id) } }
    }
    @{ Ids = @($out); Errors = @($err); Unmatched = @($miss); Excluded = @($left); NotInState = @($stateOut) }
}

$script:EpsCaPolicyStates = @('enabled', 'enabledForReportingButNotEnforced', 'disabled')

function ConvertFrom-EpsCaNumberRanges {
    # V1-PARITY P13: v1's policy number list '6,200-249' -> the numbers (0-999), or @{ Error }. Pure.
    param([string]$Text)
    $nums = [System.Collections.Generic.SortedSet[int]]::new()
    foreach ($part in @("$Text" -split '[,;\s]+' | Where-Object { $_ })) {
        if ($part -match '^(?i)(?:CA)?(\d{1,3})$') { [void]$nums.Add([int]$Matches[1]); continue }
        if ($part -match '^(?i)(?:CA)?(\d{1,3})-(?:CA)?(\d{1,3})$') {
            $lo = [int]$Matches[1]; $hi = [int]$Matches[2]
            if ($lo -gt $hi) { return @{ Error = "'$part': the range runs from the lower number to the higher" } }
            for ($i = $lo; $i -le $hi; $i++) { [void]$nums.Add($i) }; continue
        }
        return @{ Error = "'$part' is not a policy number or a range (e.g. 6,200-249)" }
    }
    @{ Numbers = @($nums) }
}

function ConvertTo-EpsCaNumberText {
    # the numbers back as ranges (6, 200-249) - for a message
    param([int[]]$Numbers)
    $n = @($Numbers | Sort-Object -Unique); $parts = @(); $i = 0
    while ($i -lt $n.Count) { $j = $i; while ($j + 1 -lt $n.Count -and $n[$j + 1] -eq $n[$j] + 1) { $j++ }; $parts += $(if ($j -gt $i) { "$($n[$i])-$($n[$j])" } else { "$($n[$i])" }); $i = $j + 1 }
    $parts -join ','
}

# ---- the personas (CA-PERSONA, owner 2026-11-02: "it should be possible edit/delete/create existing monitors persona. this
# functionality replaces the series button") ------------------------------------------------------------------------------
# A persona = a name + picked policies (ids) + name rules (CA2 = every CA2xx; CA006 = the CA006 variants, never CA0060;
# CA6* a wildcard) - minus its EXCLUDE list (CA-LIMITS, 2.0.25). The template library is an IMPORT only (owner
# 2026-11-02: "templates is a import only feature. then it is the real policies in scope for mgmt and monitor, not the
# templates"): the ONE seed imports each template persona as the REAL policies its numbers match at that moment (picked
# ids) + the numbers as rules (Users-Internal = CA200, CA201, ...), so a later real policy with that number joins. After
# the seed nothing reads the catalog for personas, monitors or the analyzer; the seed marker records the library version
# it imported (owner: "templates can be used for updates ... always operator controlled").
$script:EpsCaPersonaNamePattern = '^[A-Za-z0-9_.-]{1,100}$'
# a monitor name (owner 2026-11-09 "why is space not allowed"): it may hold spaces; the same shape the job takes as EPS_CA_MONITOR
$script:EpsCaMonitorNamePattern = '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}$'
$script:EpsCaPersonaSeedMarker = 'CaAnalyzer.PersonasSeeded'

function Get-EpsCaTemplatePersonas {
    # the template personas as persona definitions - read ONLY by the one-time seed (Initialize-EpsCaPersonas)
    param($Catalog = (Get-EpsCaTemplateCatalog))
    $by = [ordered]@{}
    foreach ($t in @($Catalog.templates | Sort-Object { "$($_.id)" })) {
        if (-not "$($t.persona)") { continue }
        $n = ConvertTo-EpsCaPersonaName "$($t.persona)"
        if (-not $by.Contains($n)) { $by[$n] = [System.Collections.Generic.List[string]]::new() }
        if (-not $by[$n].Contains("$($t.id)")) { $by[$n].Add("$($t.id)") }
    }
    @(foreach ($k in $by.Keys) { [pscustomobject]@{ Name = $k; PolicyIds = @(); Rules = @($by[$k]); ExcludeIds = @(); Source = 'template'; UpdatedAtUtc = $null; UpdatedBy = $null } })
}

function ConvertTo-EpsCaSeedPersonas {
    # the IMPORT (seed only): each template persona -> the real policies its numbers match NOW (picked ids) + the numbers
    # as rules. -Policies: the tenant's real policies (id + displayName).
    param([object[]]$Policies = @(), $Catalog = (Get-EpsCaTemplateCatalog))
    $tp = @(Get-EpsCaTemplatePersonas -Catalog $Catalog)
    $takes = Resolve-EpsCaPersonaPolicies -Policies $Policies -Personas $tp
    @(foreach ($p in $tp) { [pscustomobject]@{ Name = $p.Name; PolicyIds = @($takes[$p.Name]); Rules = @($p.Rules); ExcludeIds = @(); Source = 'template'; UpdatedAtUtc = $null; UpdatedBy = $null } })
}

function Get-EpsCaPersonaList {
    # the personas in force: eps.CaPersona, as it is - empty is empty (2.0.25: no fallback to the template catalog)
    param([Parameter(Mandatory)][string]$ConnectionString)
    Use-EpsCaNameRoot -ConnectionString $ConnectionString
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Name, PolicyIdsJson, RulesJson, ExcludeIdsJson, Source, UpdatedAtUtc, UpdatedBy FROM eps.CaPersona ORDER BY Name')
    $arr = { param($j) if ($j -is [string] -and $j.Trim()) { @(@($j | ConvertFrom-Json) | ForEach-Object { "$_" } | Where-Object { $_ }) } else { @() } }
    @(foreach ($r in $rows) { [pscustomobject]@{ Name = [string]$r.Name; PolicyIds = @(& $arr $r.PolicyIdsJson); Rules = @(& $arr $r.RulesJson); ExcludeIds = @(& $arr $r.ExcludeIdsJson); Source = [string]$r.Source
        UpdatedAtUtc = $(if ($r.UpdatedAtUtc -is [datetime]) { $r.UpdatedAtUtc }); UpdatedBy = $(if ($r.UpdatedBy -is [string]) { $r.UpdatedBy }); Managed = $true } })
}

# CA-PERSONA-SOURCE (owner 2026-11-03: "the persona detection is not working ... make sure the template also reflects it"
# / "add the persona into the template scripts" / "o guess from the name and add to template so it is in there for the
# future"): a policy's persona is its TEMPLATE's persona (engine/ca/templates.json, from the template's name); a policy
# without a template: the persona its own name says. Managed personas (eps.CaPersona) come first: only a policy that no
# managed persona takes falls back.
function Get-EpsCaKnownPersonas {
    # every persona the template library names (v1's spelling slips folded)
    param($Catalog = (Get-EpsCaTemplateCatalog))
    @($Catalog.templates | ForEach-Object { ConvertTo-EpsCaPersonaName "$($_.persona)" } | Where-Object { $_ } | Sort-Object -Unique)
}

function Get-EpsCaPersonaFromName {
    # a policy or template name -> the persona it names: CAnnn[-<stage>]-<persona>-... = the longest known persona the rest
    # starts with (Users-Internal-Developers before Users-Internal); $null when none
    param([string]$Name, [string[]]$Known = @(Get-EpsCaKnownPersonas))
    $rest = (Split-EpsCaPolicyName "$Name").Bare -replace '^(?i)CA\d{3}-(Initial|Pilot[123]|Prod|v\d+(?:\.\d+)*)-', '' -replace '^(?i)CA\d{3}-', ''
    @($Known | Sort-Object Length -Descending | Where-Object { $rest -like "$_-*" -or $rest -eq $_ })[0]
}

function Get-EpsCaEffectivePersonaList {
    <#
      The personas a policy is shown and picked by: the managed ones (eps.CaPersona) + for every policy NO managed persona
      takes, its template's persona (or, without a template, the persona its name says), as a persona that is not managed
      (Managed = $false, Source 'template'). A name the managed list already has is not added again: the operator's own
      persona of that name decides (he left the policy out).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Policies = @(), $Catalog = (Get-EpsCaTemplateCatalog))
    $list = @(Get-EpsCaPersonaList -ConnectionString $ConnectionString)
    $takes = Resolve-EpsCaPersonaPolicies -Policies $Policies -Personas $list
    $taken = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($k in $takes.Keys) { foreach ($id in $takes[$k]) { [void]$taken.Add("$id") } }
    $managed = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); foreach ($p in $list) { [void]$managed.Add($p.Name) }
    $known = @(Get-EpsCaKnownPersonas -Catalog $Catalog)
    $virt = [ordered]@{}
    foreach ($p in @($Policies)) {
        if ($taken.Contains("$($p.id)")) { continue }
        $nm = Get-EpsCaNameMatch -DisplayName "$($p.displayName)" -Catalog $Catalog
        $per = if ($nm.Template -and "$($nm.Template.persona)") { ConvertTo-EpsCaPersonaName "$($nm.Template.persona)" } else { Get-EpsCaPersonaFromName -Name "$($p.displayName)" -Known $known }
        if (-not $per -and (Split-EpsCaPolicyName "$($p.displayName)").Bare -match '^(?i)CA0\d\d(\b|-|\s)') { $per = 'Global' }   # owner 2026-11-03: "the ca0xx are global policies"
        if (-not $per -or $managed.Contains($per)) { continue }
        if (-not $virt.Contains($per)) { $virt[$per] = [System.Collections.Generic.List[string]]::new() }
        $virt[$per].Add("$($p.id)")
    }
    @($list) + @(foreach ($k in $virt.Keys) { [pscustomobject]@{ Name = $k; PolicyIds = @($virt[$k]); Rules = @(); ExcludeIds = @(); Source = 'template'; UpdatedAtUtc = $null; UpdatedBy = $null; Managed = $false } })
}

function Get-EpsCaPersonaSeed {
    # the seed marker (eps.Setting CaAnalyzer.PersonasSeeded = {"at","library","personas"}); $null = never seeded
    param([Parameter(Mandatory)][string]$ConnectionString)
    $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsCaPersonaSeedMarker } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n'
    if ($null -eq $v -or $v -is [DBNull]) { return $null }
    try { "$v" | ConvertFrom-Json } catch { [pscustomobject]@{ at = $null; library = $null; personas = $null } }
}

function Test-EpsCaNameRule {
    # one name rule against one policy name: a wildcard (* ?), or a prefix - a full number (CA006) never takes a longer
    # number (CA0060); a shorter series (CA2) takes every policy that starts with it. The engine's ONE rule, also for the
    # older series of a monitor (Select-EpsCaPolicies -Prefixes / -Patterns).
    param([string]$Name, [string]$Rule)
    $bare = (Split-EpsCaPolicyName $Name).Bare
    if ($bare -cne $Name -and (Test-EpsCaNameRule -Name $bare -Rule $Rule)) { return $true }   # 2.1.146: EPS_CA006-... counts as CA006-...
    if ($Rule -match '[*?]') { return [WildcardPattern]::new($Rule, [Management.Automation.WildcardOptions]::IgnoreCase).IsMatch($Name) }
    if (-not $Name.StartsWith($Rule, [StringComparison]::OrdinalIgnoreCase)) { return $false }
    if ($Rule -notmatch '^(?i)CA\d{3}$') { return $true }
    $Name.Length -eq $Rule.Length -or $Name.Substring($Rule.Length, 1) -notmatch '[0-9A-Za-z]'
}

function Resolve-EpsCaPersonaPolicies {
    # each persona -> the ids of the policies it takes NOW: its picked policies that still exist + every policy a rule
    # takes, minus its exclude list (CA-LIMITS). -Policies: objects with id + displayName. Returns an ordered name ->
    # string[] (the policies' own ids). -RuleTakes (optional, filled): name -> the ids its RULES take, before the excludes
    # (the persona editor shows such a policy ticked; unticking it puts it on the exclude list).
    param([object[]]$Policies = @(), [object[]]$Personas = @(), [Collections.IDictionary]$RuleTakes)
    $byId = @{}; foreach ($p in $Policies) { $byId["$($p.id)".ToLowerInvariant()] = "$($p.id)" }
    $sorted = @($Policies | Sort-Object { "$($_.displayName)" })
    $out = [ordered]@{}
    foreach ($pe in @($Personas | Where-Object { $_ })) {
        $ids = [System.Collections.Generic.List[string]]::new(); $ruled = [System.Collections.Generic.List[string]]::new()
        foreach ($id in @($pe.PolicyIds)) { $hit = $byId["$id".ToLowerInvariant()]; if ($hit -and -not $ids.Contains($hit)) { $ids.Add($hit) } }
        # the rules compiled once (Test-EpsCaNameRule's logic, inline: a page load resolves every persona)
        $rules = @(foreach ($r in @(@($pe.Rules) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })) {
            if ($r -match '[*?]') { @{ W = [WildcardPattern]::new($r, [Management.Automation.WildcardOptions]::IgnoreCase) } } else { @{ P = $r; Whole = ($r -match '^(?i)CA\d{3}$') } } })
        if ($rules.Count) {
            foreach ($p in $sorted) {
                $full = "$($p.displayName)"; $bare = (Split-EpsCaPolicyName $full).Bare
                $both = if ($bare -ceq $full) { @($full) } else { @($full, $bare) }   # 2.1.146: EPS_CA006-... counts as CA006-...
                foreach ($r in $rules) {
                    $hit = $false
                    foreach ($n in $both) {
                        $hit = if ($r.W) { $r.W.IsMatch($n) } elseif (-not $n.StartsWith($r.P, [StringComparison]::OrdinalIgnoreCase)) { $false } elseif (-not $r.Whole -or $n.Length -eq $r.P.Length) { $true } else { "$($n[$r.P.Length])" -notmatch '[0-9A-Za-z]' }
                        if ($hit) { break }
                    }
                    if ($hit) { if (-not $ids.Contains("$($p.id)")) { $ids.Add("$($p.id)") }; $ruled.Add("$($p.id)"); break }
                }
            }
        }
        $ex = @($pe.ExcludeIds | ForEach-Object { "$_".ToLowerInvariant() } | Where-Object { $_ })
        $out["$($pe.Name)"] = @($ids | Where-Object { $ex -notcontains $_.ToLowerInvariant() })
        if ($null -ne $RuleTakes) { $RuleTakes["$($pe.Name)"] = @($ruled) }
    }
    $out
}

function Get-EpsCaPersonaView {
    # the analyzer page (read only, from SQL): the policies with the personas and the monitors each is in NOW, the personas
    # with what they take now and the monitors that name them (CA-PERSONA / CA-MONADD, owner 2026-11-02)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT PolicyId, DisplayName, State, ModifiedAtUtc, SeenAtUtc FROM eps.CaPolicy ORDER BY DisplayName')
    $pol = @($rows | ForEach-Object { [pscustomobject]@{ id = "$($_.PolicyId)".ToLowerInvariant(); displayName = "$($_.DisplayName)" } })
    $list = @(Get-EpsCaEffectivePersonaList -ConnectionString $ConnectionString -Policies $pol)
    $ruled = [ordered]@{}
    $takes = Resolve-EpsCaPersonaPolicies -Policies $pol -Personas $list -RuleTakes $ruled
    $s = { param($v) @(@($v) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
    $inMon = @{}; $inPer = @{}; $usedBy = @{}
    foreach ($k in $takes.Keys) { foreach ($id in $takes[$k]) { if (-not $inPer[$id]) { $inPer[$id] = [System.Collections.Generic.List[string]]::new() }; $inPer[$id].Add($k) } }
    foreach ($mo in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Name, Definition FROM eps.CaMonitor ORDER BY Name')) {
        $d = try { "$($mo.Definition)" | ConvertFrom-Json } catch { $null }
        if (-not $d) { continue }
        $sel = Select-EpsCaPolicies -Policies $pol -Ids @(& $s $d.policyIds) -Names @(& $s $d.policyNames) -Prefixes @(& $s $d.policyPrefixes) -Patterns @(& $s $d.policyPatterns) -Personas @(& $s $d.personas) -PersonaList $list -PersonaTakes $takes -Excludes @(& $s $d.excludePolicyIds)
        foreach ($id in $sel.Ids) { $k = "$id".ToLowerInvariant(); if (-not $inMon[$k]) { $inMon[$k] = [System.Collections.Generic.List[string]]::new() }; $inMon[$k].Add([string]$mo.Name) }
        foreach ($pn in @(& $s $d.personas)) { $k = $pn.ToLowerInvariant(); if (-not $usedBy[$k]) { $usedBy[$k] = [System.Collections.Generic.List[string]]::new() }; $usedBy[$k].Add([string]$mo.Name) }
    }
    $prow = @(foreach ($r in @(ConvertTo-EpsWebValue $rows)) {
        $k = "$($r.PolicyId)".ToLowerInvariant()
        $r | Add-Member -NotePropertyName Personas -NotePropertyValue @(if ($inPer[$k]) { $inPer[$k] }) -Force
        $r | Add-Member -NotePropertyName Monitors -NotePropertyValue @(if ($inMon[$k]) { $inMon[$k] }) -Force
        $r })
    $pers = @(foreach ($p in $list) { [ordered]@{ name = $p.Name; source = $p.Source; managed = [bool]$p.Managed; policyIds = @($p.PolicyIds); rules = @($p.Rules); excludeIds = @($p.ExcludeIds); takes = @($takes[$p.Name])
        ruleTakes = @($ruled[$p.Name]); monitors = @(if ($usedBy[$p.Name.ToLowerInvariant()]) { $usedBy[$p.Name.ToLowerInvariant()] })
        updatedAtUtc = $(if ($p.UpdatedAtUtc) { [datetime]::SpecifyKind($p.UpdatedAtUtc, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'") }); updatedBy = $p.UpdatedBy } })
    # seeded: the one-time import happened (the marker), or rows exist (a 2.0.24 install before its marker is written)
    $seed = Get-EpsCaPersonaSeed -ConnectionString $ConnectionString
    @{ Policies = $prow; Personas = $pers; Seeded = ($null -ne $seed -or [bool]@($list | Where-Object { $_.Managed }).Count); Seed = $seed }
}

function Get-EpsCaPolicyPersonaMap {
    # policy id (lower case) -> the MANAGED personas that take it now (CA-LIMITS fix 3: the Conditional Access page's
    # Persona column). From eps.CaPersona + the real policies only - never the template catalog.
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Policies)
    $list = @(Get-EpsCaEffectivePersonaList -ConnectionString $ConnectionString -Policies @($Policies))
    $map = @{}
    if (-not $list.Count) { return $map }
    $takes = Resolve-EpsCaPersonaPolicies -Policies @($Policies) -Personas $list
    foreach ($k in $takes.Keys) { foreach ($id in $takes[$k]) { $x = "$id".ToLowerInvariant(); if (-not $map[$x]) { $map[$x] = [System.Collections.Generic.List[string]]::new() }; $map[$x].Add($k) } }
    $map
}

function Get-EpsCaMonitorPersonas {
    # the personas a monitor's stored definition names (the JSON the GUI saved)
    param([string]$Definition)
    $d = try { $Definition | ConvertFrom-Json } catch { $null }
    @(@($d.personas) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
}

function ConvertTo-EpsCaPersonaBody {
    # a persona from the GUI, validated: @{ Ok; PolicyIds; Rules; ExcludeIds; NewName; Error }. excludeIds (CA-LIMITS):
    # policies a rule takes that stay out; a picked policy is never also excluded (picking it takes it off the list)
    param($Body, [string]$Name)
    if ("$Name" -notmatch $script:EpsCaPersonaNamePattern) { return @{ Ok = $false; Error = 'a persona name is 1-100 letters, digits, - _ or .' } }
    $s = { param($v) @(@($v) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
    $ids = @(& $s $Body.policyIds | Select-Object -Unique); $rules = @(& $s $Body.rules | Select-Object -Unique)
    $exc = @(& $s $Body.excludeIds | Select-Object -Unique)
    if ($exc.Count -gt 500) { return @{ Ok = $false; Error = 'at most 500 left-out policies in one persona' } }
    foreach ($x in $exc) { if ($x -notmatch $script:EpsCaGuid) { return @{ Ok = $false; Error = "'$x' is not a policy id" } } }
    $exc = @($exc | Where-Object { $ids -notcontains $_ })
    $nn = "$($Body.newName)".Trim()
    if ($nn -and $nn -notmatch $script:EpsCaPersonaNamePattern) { return @{ Ok = $false; Error = 'the new name: 1-100 letters, digits, - _ or .' } }
    if (-not $ids.Count -and -not $rules.Count) { return @{ Ok = $false; Error = 'a persona takes at least one policy or one name rule (e.g. CA2 = every CA2xx)' } }
    if ($ids.Count -gt 500) { return @{ Ok = $false; Error = 'at most 500 picked policies in one persona' } }
    if ($rules.Count -gt 100) { return @{ Ok = $false; Error = 'at most 100 name rules in one persona' } }
    foreach ($x in $ids) { if ($x -notmatch $script:EpsCaGuid) { return @{ Ok = $false; Error = "'$x' is not a policy id" } } }
    foreach ($x in $rules) {
        if ($x -match '[\u0000-\u001f,]' -or $x.Length -gt 100) { return @{ Ok = $false; Error = "the rule '$x' has a control character or a comma, or is too long" } }
        if ($x -match '^[*?]*$') { return @{ Ok = $false; Error = "'$x' would take every policy - name a series, e.g. CA2 or CA2*" } }
    }
    @{ Ok = $true; PolicyIds = $ids; Rules = $rules; ExcludeIds = $exc; NewName = $nn }
}

function Initialize-EpsCaPersonas {
    # the ONE seed (engine only) - an IMPORT of the template personas against the REAL policies (ConvertTo-EpsCaSeedPersonas),
    # done exactly once: the marker eps.Setting CaAnalyzer.PersonasSeeded = {"at","library","personas"} says it
    # happened and which template library it imported (CA-LIMITS fix 4: an empty list after the seed stays empty). Rows
    # already there without a marker (a 2.0.24 install) are kept as they are and only the marker is written. The first
    # analyzer run or persona change after the upgrade does it. Returns the number of personas written (0 = none).
    # -Policies: the real policies (id + displayName); none given = the list the engine last read (eps.CaPolicy).
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Policies)
    if ($null -ne (Get-EpsCaPersonaSeed -ConnectionString $ConnectionString)) { return 0 }   # seeded: the catalog is not read
    if ($null -eq $Policies) { $Policies = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT PolicyId, DisplayName FROM eps.CaPolicy' | ForEach-Object { [pscustomobject]@{ id = "$($_.PolicyId)".ToLowerInvariant(); displayName = "$($_.DisplayName)" } }) }
    $cat = Get-EpsCaTemplateCatalog
    $seed = @(ConvertTo-EpsCaSeedPersonas -Policies $Policies -Catalog $cat)
    $j = ConvertTo-Json -InputObject @($seed | ForEach-Object { @{ n = $_.Name; i = (ConvertTo-Json -InputObject @($_.PolicyIds) -Compress); r = (ConvertTo-Json -InputObject @($_.Rules) -Compress) } }) -Compress -Depth 4
    $p = @{ j = $j; m = $script:EpsCaPersonaSeedMarker; lib = "$($cat.library)"; at = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }
    [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query @'
SET XACT_ABORT ON;
BEGIN TRAN;
DECLARE @n INT = 0;
IF NOT EXISTS (SELECT 1 FROM eps.Setting WITH (UPDLOCK, HOLDLOCK) WHERE Name = @m)
BEGIN
    IF NOT EXISTS (SELECT 1 FROM eps.CaPersona WITH (UPDLOCK, HOLDLOCK))
    BEGIN
        INSERT INTO eps.CaPersona (Name, PolicyIdsJson, RulesJson, ExcludeIdsJson, Source, UpdatedBy)
        SELECT x.n, x.i, x.r, N'[]', 'template', N'import (the template library, once)' FROM OPENJSON(@j) WITH (n NVARCHAR(100) '$.n', i NVARCHAR(MAX) '$.i', r NVARCHAR(MAX) '$.r') AS x;
        SET @n = @@ROWCOUNT;
    END
    INSERT INTO eps.Setting (Name, Feature, Value, UpdatedBy)
    VALUES (@m, 'CAPolicyAnalyzer', N'{"at":"' + @at + N'","library":"' + STRING_ESCAPE(@lib, 'json') + N'","personas":' + CAST(@n AS NVARCHAR(10)) + N'}', N'engine (persona import)');
END
COMMIT;
SELECT @n;
'@)
}

# ---- template updates (TEMPLATE-UPDATES, owner 2026-11-02: "templates can be used for updates if new features are added
# but always operator controlled. easy to see chg is importantant") ----------------------------------------------------------
# eps.CaTemplateTaken records, per template, what this install has TAKEN: the template as it was (the "before" of the next
# update) and the persona its number was taken into. A release with a newer library changes NOTHING by itself: the view
# compares the shipped library with what was taken and lists what is new / changed / removed, with a readable before /
# after, and the persona changes. The operator takes what he wants: a persona change is applied to eps.CaPersona (or
# skipped), a template change is only marked as seen - policies are shown and exported, never written (Test-EpsNoCaWrite).
# The baseline is written once, by the engine: the library the install imported (2.0.26 ships the same library 2.0-v1 that
# every earlier install imported, so its baseline is exact).
$script:EpsCaTemplateFields = 'version', 'name', 'persona', 'breakGlassPolicy', 'incomplete', 'groups', 'body', 'prod'
$script:EpsCaTemplateIdRx = '^CA\d{3}$'

function ConvertTo-EpsCaSorted {
    # a value with its keys sorted and its lists of plain values sorted - the same template always gives the same JSON
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string] -or $Value -is [ValueType]) { return $Value }
    if ($Value -is [System.Collections.IDictionary] -or $Value -is [System.Management.Automation.PSCustomObject]) {
        $keys = if ($Value -is [System.Collections.IDictionary]) { @($Value.Keys) } else { @($Value.PSObject.Properties.Name) }
        $o = [ordered]@{}
        foreach ($k in @($keys | Sort-Object { "$_" } -CaseSensitive)) { $o["$k"] = ConvertTo-EpsCaSorted $(if ($Value -is [System.Collections.IDictionary]) { $Value[$k] } else { $Value.$k }) }
        return $o
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = @(foreach ($i in $Value) { , (ConvertTo-EpsCaSorted $i) })
        if (-not @($items | Where-Object { $null -ne $_ -and $_ -isnot [string] -and $_ -isnot [ValueType] }).Count) { $items = @($items | Sort-Object { "$_" } -CaseSensitive) }
        return , @($items)
    }
    $Value
}

function ConvertTo-EpsCaTemplateRecord {
    # the parts of a template an update compares: @{ Json; Hash; Persona } (Persona: the persona name as a persona is named)
    param([Parameter(Mandatory)]$Template)
    $o = [ordered]@{}
    foreach ($k in $script:EpsCaTemplateFields) { $v = if ($Template -is [System.Collections.IDictionary]) { $Template[$k] } else { $Template.$k }; if ($null -ne $v) { $o[$k] = $v } }
    $j = ConvertTo-Json -InputObject (ConvertTo-EpsCaSorted $o) -Compress -Depth 30
    @{ Json = $j; Hash = (-join ([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($j)) | ForEach-Object { $_.ToString('x2') }))
       Persona = $(if ("$($o['persona'])") { ConvertTo-EpsCaPersonaName "$($o['persona'])" } else { '' }) }
}

function Format-EpsCaTemplateValue {
    # one compared value (compact JSON) as an operator reads it: a list = its items, a value = itself, nothing = (none)
    param([string]$Json)
    if (-not $Json) { return '(none)' }
    $v = try { $Json | ConvertFrom-Json -AsHashtable -Depth 30 -NoEnumerate } catch { return $Json }
    if ($null -eq $v) { return '(none)' }
    if ($v -is [string] -or $v -is [ValueType]) { return "$v" }
    if ($v -is [System.Collections.IList]) {
        if (-not $v.Count) { return '(none)' }
        if (-not @($v | Where-Object { $null -ne $_ -and $_ -isnot [string] -and $_ -isnot [ValueType] }).Count) { return (@($v | ForEach-Object { "$_" }) -join ', ') }
    }
    ConvertTo-Json -InputObject $v -Compress -Depth 30
}

function Get-EpsCaTemplateChanges {
    # the changed fields of one template, side by side: @{ field; before; after } - readable, never raw JSON of the whole
    param([string]$BeforeJson, [string]$AfterJson)
    $b = if ($BeforeJson) { $BeforeJson | ConvertFrom-Json -AsHashtable -Depth 30 } else { [ordered]@{} }
    $a = if ($AfterJson) { $AfterJson | ConvertFrom-Json -AsHashtable -Depth 30 } else { [ordered]@{} }
    # down to the leaves on BOTH sides: a section only one side has (a new sessionControls) is told setting by setting
    $walk = $null
    $walk = { param($x, $y, [string]$path)
        $mx = $x -is [System.Collections.IDictionary]; $my = $y -is [System.Collections.IDictionary]
        if (($mx -or $null -eq $x) -and ($my -or $null -eq $y) -and ($mx -or $my)) {
            foreach ($k in @(@(if ($mx) { $x.Keys }) + @(if ($my) { $y.Keys }) | Select-Object -Unique | Sort-Object)) {
                & $walk $(if ($mx) { $x[$k] }) $(if ($my) { $y[$k] }) $(if ($path) { "$path.$k" } else { "$k" })
            }
            return
        }
        $ja = if ($null -eq $x) { '' } else { ConvertTo-Json -InputObject $x -Compress -Depth 30 }
        $jb = if ($null -eq $y) { '' } else { ConvertTo-Json -InputObject $y -Compress -Depth 30 }
        if ($ja -cne $jb) { [ordered]@{ path = $path; before = $ja; after = $jb } }
    }
    @(foreach ($d in @(& $walk $b $a '')) {
        $f = "$($d.path)"
        $f = if ($f -like 'body.*') { $f.Substring(5) } elseif ($f -like 'prod.*') { 'at Prod: ' + $f.Substring(5) } elseif ($f -like 'groups.*') { 'group names: ' + $f.Substring(7) } else { $f }
        [ordered]@{ field = $f; before = (Format-EpsCaTemplateValue $d.before); after = (Format-EpsCaTemplateValue $d.after) } })
}

function Initialize-EpsCaTemplateBaseline {
    # the ONE baseline (engine only): when nothing is recorded yet, every shipped template is recorded as taken - the
    # library the install imported. Returns the number of templates recorded (0 = recorded before).
    param([Parameter(Mandatory)][string]$ConnectionString, $Catalog = (Get-EpsCaTemplateCatalog))
    $rows = @(foreach ($t in @($Catalog.templates)) { $r = ConvertTo-EpsCaTemplateRecord $t; @{ i = "$($t.id)"; v = "$($t.version)"; j = $r.Json; h = $r.Hash; p = $r.Persona } })
    $p = @{ j = (ConvertTo-Json -InputObject @($rows) -Compress -Depth 4); lib = "$($Catalog.library)" }
    [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query @'
SET XACT_ABORT ON;
BEGIN TRAN;
DECLARE @n INT = 0;
IF NOT EXISTS (SELECT 1 FROM eps.CaTemplateTaken WITH (UPDLOCK, HOLDLOCK))
BEGIN
    INSERT INTO eps.CaTemplateTaken (TemplateId, Version, TemplateJson, TemplateHash, Persona, Library, TakenBy)
    SELECT x.i, x.v, x.j, x.h, x.p, @lib, N'baseline (the library this install imported)'
    FROM OPENJSON(@j) WITH (i NVARCHAR(20) '$.i', v NVARCHAR(20) '$.v', j NVARCHAR(MAX) '$.j', h CHAR(64) '$.h', p NVARCHAR(100) '$.p') AS x;
    SET @n = @@ROWCOUNT;
END
COMMIT;
SELECT @n;
'@)
}

function Get-EpsCaTemplateUpdates {
    <#
      What a newer template library brings, against what this install has taken (read only, SQL + the shipped catalog):
        Templates: @{ id; kind = new | changed | removed; versionBefore; versionAfter; nameBefore; nameAfter; changes;
                      policies = the real policies with that CA number, each with how it differs from the NEW template }
        Personas:  @{ name; add = CA numbers the library puts in it; remove = numbers it takes out; exists; has }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, $Catalog = (Get-EpsCaTemplateCatalog))
    $taken = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TemplateId, Version, TemplateJson, TemplateHash, Persona, Library, TakenAtUtc, TakenBy FROM eps.CaTemplateTaken')) { $taken["$($r.TemplateId)".ToUpperInvariant()] = $r }
    $str = { param($x) if ($null -eq $x -or $x -is [DBNull]) { $null } else { [string]$x } }
    $libs = @($taken.Values | Where-Object { & $str $_.TemplateJson } | Group-Object { "$($_.Library)" } | Sort-Object Count -Descending | ForEach-Object Name)
    $out = @{ Recorded = [bool]$taken.Count; Library = "$($Catalog.library)"; Taken = @($libs); Templates = @(); Personas = @() }
    if (-not $taken.Count) { return $out }
    $pol = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT PolicyId, DisplayName, State, ReviewJson FROM eps.CaPolicy ORDER BY DisplayName')) {
        $rv = if (& $str $r.ReviewJson) { try { $r.ReviewJson | ConvertFrom-Json -AsHashtable -Depth 20 } catch { @{} } } else { @{} }
        $k = "$($rv.templateId)".ToUpperInvariant(); if (-not $k) { continue }
        if (-not $pol[$k]) { $pol[$k] = [System.Collections.Generic.List[object]]::new() }
        $pol[$k].Add([ordered]@{ policyId = "$($r.PolicyId)".ToLowerInvariant(); displayName = [string]$r.DisplayName; state = [string]$r.State; stage = $rv.stage
            matches = [bool]$rv.matches; diffCount = [int]$rv.diffCount; diff = @(@($rv.diff) | Where-Object { $_ } | ForEach-Object { [ordered]@{ setting = $_.path; template = $_.expected; tenant = $_.actual } }) })
    }
    $tpl = [System.Collections.Generic.List[object]]::new()
    $shipPersona = @{}; $ship = @{}
    foreach ($t in @($Catalog.templates | Sort-Object { "$($_.id)" })) {
        $id = "$($t.id)".ToUpperInvariant(); $rec = ConvertTo-EpsCaTemplateRecord $t; $ship[$id] = $true; $shipPersona[$id] = $rec.Persona
        $row = $taken[$id]; $bj = if ($row) { & $str $row.TemplateJson }
        if ($bj -and "$($row.TemplateHash)" -eq $rec.Hash) { continue }
        $tpl.Add([ordered]@{ id = $id; kind = $(if ($bj) { 'changed' } else { 'new' }); versionBefore = $(if ($bj) { & $str $row.Version }); versionAfter = "$($t.version)"
            nameBefore = $(if ($bj) { "$(($bj | ConvertFrom-Json).name)" }); nameAfter = "$($t.name)"; persona = $rec.Persona
            changes = @(if ($bj) { Get-EpsCaTemplateChanges -BeforeJson $bj -AfterJson $rec.Json }); policies = @(if ($pol[$id]) { $pol[$id] }) })
    }
    foreach ($id in @($taken.Keys | Sort-Object)) {
        $row = $taken[$id]; $bj = & $str $row.TemplateJson
        if ($ship[$id] -or -not $bj) { continue }
        $tpl.Add([ordered]@{ id = $id; kind = 'removed'; versionBefore = (& $str $row.Version); versionAfter = $null; nameBefore = "$(($bj | ConvertFrom-Json).name)"; nameAfter = $null
            persona = ''; changes = @(); policies = @(if ($pol[$id]) { $pol[$id] }) })
    }
    # persona changes: a number whose shipped persona differs from the persona it was taken into (not taken = none)
    $chg = [ordered]@{}
    $addTo = { param($n, $side, $id) if (-not $n) { return }; if (-not $chg.Contains($n)) { $chg[$n] = @{ add = [System.Collections.Generic.List[string]]::new(); remove = [System.Collections.Generic.List[string]]::new() } }; $chg[$n][$side].Add($id) }
    foreach ($id in @(@($ship.Keys) + @($taken.Keys) | Select-Object -Unique | Sort-Object)) {
        $now = if ($ship[$id]) { "$($shipPersona[$id])" } else { '' }
        $was = if ($taken[$id]) { "$(& $str $taken[$id].Persona)" } else { '' }
        if ($now -ceq $was) { continue }
        & $addTo $was 'remove' $id; & $addTo $now 'add' $id
    }
    $managed = @{}; foreach ($p in @(Get-EpsCaPersonaList -ConnectionString $ConnectionString)) { $managed[$p.Name.ToLowerInvariant()] = $p }
    $out.Personas = @(foreach ($n in $chg.Keys) {
        $m = $managed[$n.ToLowerInvariant()]
        [ordered]@{ name = $n; add = @($chg[$n].add); remove = @($chg[$n].remove); exists = [bool]$m; rules = @(if ($m) { $m.Rules }) } })
    $out.Templates = $tpl.ToArray()
    $out
}

# TEMPLATES-TRIAGE-1 (owner 2026-12-20: "i need a sorted view so i can see any updates like pending new policies like or updates
# to existing"; DESIGN 24.8 step 2): ONE status per template row, in the words the admin sees, with its order (pending first).
function Get-EpsCaTemplateStatus {
    <#
      Pure. -InTenant: a policy of yours carries the number; -Incomplete: the template needs an input first; -Retire: the
      library recommends to retire it; -UpdateWaiting: a changed template with a policy of yours (Get-EpsCaTemplateUpdates,
      kind 'changed' with policies). First match wins: Update available > Recommended to retire > In the tenant > Needs an
      input > New. Returns @{ status; order }.
    #>
    param([bool]$InTenant, [bool]$Incomplete, [bool]$Retire, [bool]$UpdateWaiting)
    $s = if ($UpdateWaiting) { 'Update available' } elseif ($Retire) { 'Recommended to retire' } elseif ($InTenant) { 'In the tenant' } elseif ($Incomplete) { 'Needs an input' } else { 'New - not in your tenant' }
    $order = @{ 'Update available' = 1; 'New - not in your tenant' = 2; 'Needs an input' = 3; 'Recommended to retire' = 4; 'In the tenant' = 5 }
    [ordered]@{ status = $s; order = [int]$order[$s] }
}

function Add-EpsCaTemplateStatus {
    <#
      Pure. Joins the Templates rows (each: id, inTenant (text or bool), incomplete, retire) with what Get-EpsCaTemplateUpdates
      knows (-Updates: its result, or $null when it could not be read) and sets on each row: status, statusOrder ('1'..'5', the
      sort key) and updatePolicies (the policies the update touches). Returns @{ Rows; New = rows New (the Deploy new policies
      count); Updates = rows Update available; UpdatesPending = what the Updates view lists (templates + persona changes) }.
    #>
    param([object[]]$Rows = @(), $Updates)
    $chg = @{}
    foreach ($t in @(if ($Updates) { $Updates.Templates })) { if ($t -and "$($t.kind)" -eq 'changed' -and @($t.policies | Where-Object { $_ }).Count) { $chg["$($t.id)".ToUpperInvariant()] = @($t.policies | Where-Object { $_ }) } }
    $n = 0; $u = 0
    foreach ($r in @($Rows | Where-Object { $_ })) {
        $id = "$($r.id)".ToUpperInvariant()
        $s = Get-EpsCaTemplateStatus -InTenant ([bool]"$($r.inTenant)" -and "$($r.inTenant)" -ne 'False') -Incomplete ([bool]$r.incomplete) -Retire ([bool]"$($r.retire)") -UpdateWaiting ([bool]$chg[$id])
        $set = @{ status = $s.status; statusOrder = "$($s.order)"; updatePolicies = @(foreach ($p in @($chg[$id] | Where-Object { $_ })) { [ordered]@{ id = "$($p.policyId)"; name = "$($p.displayName)" } }) }
        foreach ($k in $set.Keys) { if ($r -is [System.Collections.IDictionary]) { $r[$k] = $set[$k] } else { $r | Add-Member -NotePropertyName $k -NotePropertyValue $set[$k] -Force } }
        if ($s.order -eq 2) { $n++ } elseif ($s.order -eq 1) { $u++ }
    }
    @{ Rows = @($Rows); New = $n; Updates = $u; UpdatesPending = $(if ($Updates) { @($Updates.Templates).Count + @($Updates.Personas).Count } else { 0 }) }
}

function Invoke-EpsCaTemplateTake {
    <#
      The operator takes (engine only, from his signed request): -Templates = CA numbers whose new / changed / removed
      template he has seen (recorded as taken - nothing else changes; policies are never written); -Personas = @{ name;
      apply } - apply: the persona's numbers are added to / removed from eps.CaPersona as rules (a persona that does not
      exist is created; a removed number also drops the policies picked by that number); skip: recorded as taken only.
      One transaction, journaled (eps.ConfigChange). Returns @{ Templates; Personas; Applied; Skipped; NotPending; Changes }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Templates = @(), [object[]]$Personas = @(), [Parameter(Mandatory)][string]$Actor, $Catalog = (Get-EpsCaTemplateCatalog))
    [void](Initialize-EpsCaTemplateBaseline -ConnectionString $ConnectionString -Catalog $Catalog)
    $u = Get-EpsCaTemplateUpdates -ConnectionString $ConnectionString -Catalog $Catalog
    $byT = @{}; foreach ($t in $u.Templates) { $byT[$t.id] = $t }
    $byP = @{}; foreach ($p in $u.Personas) { $byP[$p.name.ToLowerInvariant()] = $p }
    $ship = @{}; foreach ($t in @($Catalog.templates)) { $ship["$($t.id)".ToUpperInvariant()] = $t }
    $res = @{ Templates = [System.Collections.Generic.List[string]]::new(); Applied = [System.Collections.Generic.List[string]]::new(); Skipped = [System.Collections.Generic.List[string]]::new(); NotPending = [System.Collections.Generic.List[string]]::new(); Changes = [System.Collections.Generic.List[object]]::new() }
    $sql = [System.Text.StringBuilder]::new(); $prm = @{ by = $Actor; lib = "$($Catalog.library)" }; $k = 0
    $jids = Get-EpsJournalIds   # 2.1.138 CONFIG-1.1: one commit id for all of it
    $journal = { param($entity, $key, $action, $before, $after)
        $prm["e$k"] = $entity; $prm["k$k"] = $key; $prm["a$k"] = $action; $prm["b$k"] = $before; $prm["f$k"] = $after
        [void]$sql.Append("INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, BeforeJson, AfterJson, Source$($jids.Cols)) VALUES (@by, @e$k, @k$k, @a$k, @b$k, @f$k, '$($jids.Source)'$($jids.Vals)); ") }
    foreach ($id in @($Templates | ForEach-Object { "$_".Trim().ToUpperInvariant() } | Where-Object { $_ } | Select-Object -Unique)) {
        $t = $byT[$id]
        if (-not $t) { $res.NotPending.Add($id); continue }
        $prm["t$k"] = $id
        if ($t.kind -eq 'removed') {
            [void]$sql.Append("UPDATE eps.CaTemplateTaken SET Version = NULL, TemplateJson = NULL, TemplateHash = NULL, Library = @lib, TakenAtUtc = SYSUTCDATETIME(), TakenBy = @by WHERE TemplateId = @t$k; ")
        } else {
            $rec = ConvertTo-EpsCaTemplateRecord $ship[$id]
            $prm["v$k"] = "$($ship[$id].version)"; $prm["j$k"] = $rec.Json; $prm["h$k"] = $rec.Hash
            [void]$sql.Append("MERGE eps.CaTemplateTaken AS x USING (SELECT @t$k AS TemplateId) AS s ON x.TemplateId = s.TemplateId WHEN MATCHED THEN UPDATE SET Version = @v$k, TemplateJson = @j$k, TemplateHash = @h$k, Library = @lib, TakenAtUtc = SYSUTCDATETIME(), TakenBy = @by WHEN NOT MATCHED THEN INSERT (TemplateId, Version, TemplateJson, TemplateHash, Persona, Library, TakenBy) VALUES (@t$k, @v$k, @j$k, @h$k, NULL, @lib, @by); ")
        }
        & $journal 'CaTemplateTaken' $id 'Update' (@{ kind = $t.kind; version = $t.versionBefore } | ConvertTo-Json -Compress) (@{ version = $t.versionAfter; library = "$($Catalog.library)" } | ConvertTo-Json -Compress)
        $res.Templates.Add($id); $res.Changes.Add([ordered]@{ template = $id; kind = $t.kind }); $k++
    }
    $policies = $null
    foreach ($pe in @($Personas | Where-Object { $_ })) {
        $n = "$($pe.name)".Trim(); $p = $byP[$n.ToLowerInvariant()]
        if (-not $p) { $res.NotPending.Add("persona $n"); continue }
        $apply = $pe.apply -eq $true
        # the persona each number is taken into now: its shipped persona (a removed template: none)
        foreach ($id in @(@($p.add) + @($p.remove) | Select-Object -Unique)) {
            $prm["t$k"] = $id; $prm["p$k"] = $(if ($ship[$id]) { (ConvertTo-EpsCaTemplateRecord $ship[$id]).Persona } else { '' })
            [void]$sql.Append("MERGE eps.CaTemplateTaken AS x USING (SELECT @t$k AS TemplateId) AS s ON x.TemplateId = s.TemplateId WHEN MATCHED THEN UPDATE SET Persona = @p$k, TakenAtUtc = SYSUTCDATETIME(), TakenBy = @by WHEN NOT MATCHED THEN INSERT (TemplateId, Persona, Library, TakenBy) VALUES (@t$k, @p$k, @lib, @by); ")
            $k++
        }
        if (-not $apply) { & $journal 'CaTemplateTaken' "persona $($p.name)" 'Update' (@{ add = @($p.add); remove = @($p.remove) } | ConvertTo-Json -Compress) (@{ skipped = $true } | ConvertTo-Json -Compress); $k++; $res.Skipped.Add($p.name); $res.Changes.Add([ordered]@{ persona = $p.name; applied = $false }); continue }
        $cur = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = $p.name } -Query 'SELECT Name, PolicyIdsJson, RulesJson, ExcludeIdsJson FROM eps.CaPersona WHERE Name = @n')[0]
        $arr = { param($j) if ($j -is [string] -and $j.Trim()) { @(@($j | ConvertFrom-Json) | ForEach-Object { "$_" } | Where-Object { $_ }) } else { @() } }
        $rules = [System.Collections.Generic.List[string]]::new(); foreach ($r in @(if ($cur) { & $arr $cur.RulesJson })) { $rules.Add($r) }
        $ids = @(if ($cur) { & $arr $cur.PolicyIdsJson }); $exc = @(if ($cur) { & $arr $cur.ExcludeIdsJson })
        foreach ($id in $p.add) { if (-not @($rules | Where-Object { $_ -ieq $id }).Count) { $rules.Add($id) } }
        if (@($p.remove).Count) {
            foreach ($id in $p.remove) { foreach ($r in @($rules | Where-Object { $_ -ieq $id })) { [void]$rules.Remove($r) } }
            if ($null -eq $policies) { $policies = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT PolicyId, DisplayName FROM eps.CaPolicy') }
            $drop = @($policies | Where-Object { $dn = "$($_.DisplayName)"; @($p.remove | Where-Object { Test-EpsCaNameRule -Name $dn -Rule $_ }).Count } | ForEach-Object { "$($_.PolicyId)".ToLowerInvariant() })
            $ids = @($ids | Where-Object { $drop -notcontains "$_".ToLowerInvariant() })
        }
        $before = if ($cur) { [ordered]@{ name = $p.name; policyIds = @(& $arr $cur.PolicyIdsJson); rules = @(& $arr $cur.RulesJson); excludeIds = $exc } | ConvertTo-Json -Compress -Depth 4 }
        $after = [ordered]@{ name = $p.name; policyIds = @($ids); rules = @($rules); excludeIds = $exc } | ConvertTo-Json -Compress -Depth 4
        $prm["n$k"] = $p.name; $prm["i$k"] = (ConvertTo-Json -InputObject @($ids) -Compress); $prm["r$k"] = (ConvertTo-Json -InputObject @($rules) -Compress)
        if (-not $rules.Count -and -not $ids.Count -and $cur) {
            [void]$sql.Append("DELETE FROM eps.CaPersona WHERE Name = @n$k; ")   # the library took every number out: the persona goes too
            & $journal 'CaPersona' $p.name 'Delete' $before $null
        } elseif ($cur) {
            [void]$sql.Append("UPDATE eps.CaPersona SET PolicyIdsJson = @i$k, RulesJson = @r$k, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = @by WHERE Name = @n$k; ")
            & $journal 'CaPersona' $p.name 'Update' $before $after
        } elseif ($rules.Count) {
            [void]$sql.Append("INSERT INTO eps.CaPersona (Name, PolicyIdsJson, RulesJson, ExcludeIdsJson, Source, UpdatedBy) VALUES (@n$k, @i$k, @r$k, N'[]', 'template', @by); ")
            & $journal 'CaPersona' $p.name 'Create' $null $after
        }
        $k++; $res.Applied.Add($p.name); $res.Changes.Add([ordered]@{ persona = $p.name; applied = $true; add = @($p.add); remove = @($p.remove) })
    }
    if ($sql.Length) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $prm -Query "SET XACT_ABORT ON; BEGIN TRAN; $($sql.ToString()) COMMIT;") }
    $res
}

# ---- who a policy targets -------------------------------------------------------------------------------------------
function Get-EpsCaTargeting {
    param([Parameter(Mandatory)]$Policy)
    $uc = Get-EpsCaValue (Get-EpsCaValue $Policy 'conditions') 'users'
    $iu = @((Get-EpsCaValue $uc 'includeUsers') | Where-Object { $_ }); $ig = @((Get-EpsCaValue $uc 'includeGroups') | Where-Object { $_ }); $ir = @((Get-EpsCaValue $uc 'includeRoles') | Where-Object { $_ })
    $ca = Get-EpsCaValue (Get-EpsCaValue $Policy 'conditions') 'clientApplications'
    $is = @((Get-EpsCaValue $ca 'includeServicePrincipals') | Where-Object { $_ -and $_ -ne 'None' })
    $users = (@($iu | Where-Object { $_ -ne 'None' }).Count + $ig.Count + $ir.Count) -gt 0
    @{ Users = $users; All = ($iu -contains 'All'); IncludeUsers = $iu; IncludeGroups = $ig; IncludeRoles = $ir
       ExcludeUsers = @((Get-EpsCaValue $uc 'excludeUsers') | Where-Object { $_ }); ExcludeGroups = @((Get-EpsCaValue $uc 'excludeGroups') | Where-Object { $_ }); ExcludeRoles = @((Get-EpsCaValue $uc 'excludeRoles') | Where-Object { $_ })
       Spns = ($is.Count -gt 0 -or $null -ne (Get-EpsCaValue $ca 'servicePrincipalFilter')); IncludeSpns = $is
       ExcludeSpns = @((Get-EpsCaValue $ca 'excludeServicePrincipals') | Where-Object { $_ }); SpnFilter = (Get-EpsCaValue $ca 'servicePrincipalFilter') }
}

# CA-DAILY-ANALYSIS-1 (2.1.138): one run over every policy reads the tenant's users and each group / role ONCE - the run sets this to
# @{ Users = $null; Sets = @{} } and clears it; $null (every other run) = read as before
$script:EpsCaScopeCache = $null
function Get-EpsCaCachedIds {
    param([Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][scriptblock]$Read)
    $c = $script:EpsCaScopeCache; if (-not $c) { return @(& $Read) }
    if (-not $c.Sets.ContainsKey($Key)) { $c.Sets[$Key] = @(& $Read) }
    @($c.Sets[$Key])
}
function Get-EpsCaScopedUsersCached {
    # Get-EpsCaScopedUsers for the daily run (its defaults: members, enabled accounts): the same include / exclude rules, against the
    # tenant's user list read once - no read per user
    param([Parameter(Mandatory)]$Targeting, [hashtable]$Notes)
    $c = $script:EpsCaScopeCache
    if ($null -eq $c.Users) {
        $q = "users?`$select=id,userPrincipalName,displayName,userType,accountEnabled&`$top=$(Get-EpsGraphPageSize)&`$filter=" + [uri]::EscapeDataString("userType eq 'Member' and accountEnabled eq true")
        $h = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($u in @(Invoke-EpsGraph -Path $q -All -Eventual)) { if ($u.id -and "$($u.userType)" -eq 'Member' -and $u.accountEnabled -ne $false) { $h["$($u.id)"] = $u } }
        $c.Users = $h
    }
    $ex = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($u in $Targeting.ExcludeUsers) { if ($u -match $script:EpsCaGuid) { [void]$ex.Add($u) } }
    foreach ($g in $Targeting.ExcludeGroups) { foreach ($i in (Get-EpsCaCachedIds "g:$g" { Get-EpsCaGroupUserIds $g })) { [void]$ex.Add($i) } }
    foreach ($r in $Targeting.ExcludeRoles) { foreach ($i in (Get-EpsCaCachedIds "r:$r" { Get-EpsCaRoleUserIds $r })) { [void]$ex.Add($i) } }
    if ($Targeting.All -or (-not @($Targeting.IncludeUsers | Where-Object { $_ -ne 'None' }).Count -and -not $Targeting.IncludeGroups.Count -and -not $Targeting.IncludeRoles.Count)) {
        return @(foreach ($u in $c.Users.Values) { if (-not $ex.Contains([string]$u.id)) { $u } })
    }
    if ($Targeting.IncludeUsers -contains 'GuestsOrExternalUsers' -and $Notes) { $Notes['guests'] = "the policy targets 'GuestsOrExternalUsers': guests are not enumerated one by one" }
    $inc = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($u in $Targeting.IncludeUsers) { if ($u -match $script:EpsCaGuid) { [void]$inc.Add($u) } }
    foreach ($g in $Targeting.IncludeGroups) { foreach ($i in (Get-EpsCaCachedIds "g:$g" { Get-EpsCaGroupUserIds $g })) { [void]$inc.Add($i) } }
    foreach ($r in $Targeting.IncludeRoles) { foreach ($i in (Get-EpsCaCachedIds "r:$r" { Get-EpsCaRoleUserIds $r })) { [void]$inc.Add($i) } }
    @(foreach ($i in $inc) { if (-not $ex.Contains($i) -and $c.Users.ContainsKey($i)) { $c.Users[$i] } })
}
function Get-EpsCaGroupUserIds { param([string]$GroupId) @(Invoke-EpsGraph -Path "groups/$GroupId/transitiveMembers/microsoft.graph.user?`$select=id&`$top=999" -All | ForEach-Object { $_.id } | Where-Object { $_ }) }
function Get-EpsCaRoleUserIds {
    # a CA policy names a role by its template id; members of the ACTIVE directoryRole (a role never activated has none)
    param([string]$RoleTemplateId)
    $r = try { Invoke-EpsGraph -Path "directoryRoles(roleTemplateId='$RoleTemplateId')?`$select=id" } catch { $null }
    if (-not $r) { return @() }
    @(Invoke-EpsGraph -Path "directoryRoles/$($r.id)/members/microsoft.graph.user?`$select=id&`$top=999" -All | ForEach-Object { $_.id } | Where-Object { $_ })
}

function Get-EpsCaScopedUsers {
    # the policy's in-scope users: include users / groups (nested) / roles, minus the excludes; 'All' = the tenant.
    # Guests and disabled accounts are left out unless asked (v1's defaults).
    param([Parameter(Mandatory)]$Targeting, [switch]$IncludeGuests, [switch]$IncludeDisabled, [hashtable]$Notes)
    if ($script:EpsCaScopeCache -and -not $IncludeGuests -and -not $IncludeDisabled) { return @(Get-EpsCaScopedUsersCached -Targeting $Targeting -Notes $Notes) }   # 2.1.138
    $sel = 'id,userPrincipalName,displayName,userType,accountEnabled'
    $keep = { param($u) ($IncludeGuests -or "$($u.userType)" -eq 'Member') -and ($IncludeDisabled -or $u.accountEnabled -ne $false) }
    if ($Targeting.All -or (-not @($Targeting.IncludeUsers | Where-Object { $_ -ne 'None' }).Count -and -not $Targeting.IncludeGroups.Count -and -not $Targeting.IncludeRoles.Count)) {
        $f = @(); if (-not $IncludeGuests) { $f += "userType eq 'Member'" }; if (-not $IncludeDisabled) { $f += 'accountEnabled eq true' }
        $q = "users?`$select=$sel&`$top=$(Get-EpsGraphPageSize)" + $(if ($f) { '&$filter=' + [uri]::EscapeDataString($f -join ' and ') })
        $all = @(Invoke-EpsGraph -Path $q -All -Eventual)
        $ex = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($u in $Targeting.ExcludeUsers) { if ($u -match $script:EpsCaGuid) { [void]$ex.Add($u) } }
        foreach ($g in $Targeting.ExcludeGroups) { foreach ($i in Get-EpsCaGroupUserIds $g) { [void]$ex.Add($i) } }
        foreach ($r in $Targeting.ExcludeRoles) { foreach ($i in Get-EpsCaRoleUserIds $r) { [void]$ex.Add($i) } }
        return @($all | Where-Object { -not $ex.Contains([string]$_.id) -and (& $keep $_) })
    }
    $inc = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($u in $Targeting.IncludeUsers) { if ($u -match $script:EpsCaGuid) { [void]$inc.Add($u) } }
    if ($Targeting.IncludeUsers -contains 'GuestsOrExternalUsers' -and $Notes) { $Notes['guests'] = "the policy targets 'GuestsOrExternalUsers': guests are not enumerated one by one" }
    foreach ($g in $Targeting.IncludeGroups) { foreach ($i in Get-EpsCaGroupUserIds $g) { [void]$inc.Add($i) } }
    foreach ($r in $Targeting.IncludeRoles) { foreach ($i in Get-EpsCaRoleUserIds $r) { [void]$inc.Add($i) } }
    foreach ($u in $Targeting.ExcludeUsers) { [void]$inc.Remove($u) }
    foreach ($g in $Targeting.ExcludeGroups) { foreach ($i in Get-EpsCaGroupUserIds $g) { [void]$inc.Remove($i) } }
    foreach ($r in $Targeting.ExcludeRoles) { foreach ($i in Get-EpsCaRoleUserIds $r) { [void]$inc.Remove($i) } }
    $ids = @($inc)
    $out = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $ids.Count; $i += 20) {
        $slice = $ids[$i..([Math]::Min($i + 19, $ids.Count - 1))]
        $reqs = @(for ($j = 0; $j -lt $slice.Count; $j++) { @{ id = "$j"; method = 'GET'; url = "/users/$($slice[$j])?`$select=$sel" } })
        $resp = Invoke-EpsGraph -Method POST -Path '$batch' -Body @{ requests = $reqs }
        foreach ($r in @($resp.responses)) { if ([int]$r.status -eq 200 -and $r.body -and (& $keep $r.body)) { $out.Add($r.body) } }
    }
    @($out)
}

# ---- the simulated sign-in (WhatIf) ---------------------------------------------------------------------------------
function New-EpsCaSignInConditions {
    # mirrors EXACTLY what the policy sets (a field the policy leaves unset is not sent - it would test a condition the
    # policy does not have); what cannot be simulated is listed, never guessed. -Simulate pins a scenario (v1's
    # -Simulate* parameters: country, ipAddress, devicePlatform, clientAppType, signInRiskLevel, userRiskLevel,
    # insiderRiskLevel, authenticationFlow, deviceCompliant, applicationIds).
    param([Parameter(Mandatory)]$Policy, [hashtable]$Simulate = @{})
    $c = Get-EpsCaValue $Policy 'conditions'
    $s = [ordered]@{}; $unresolved = [System.Collections.Generic.List[string]]::new(); $warn = [System.Collections.Generic.List[string]]::new()
    $apps = @((Get-EpsCaValue $c 'clientAppTypes') | Where-Object { $_ })
    if ($apps.Count -and -not ($apps.Count -eq 1 -and $apps[0] -eq 'all')) { $s.clientAppType = if ($apps.Count -eq 1 -and $apps[0] -eq 'browser') { 'browser' } else { 'mobileAppsAndDesktopClients' } }
    $plat = @((Get-EpsCaValue (Get-EpsCaValue $c 'platforms') 'includePlatforms') | Where-Object { $_ -and $_ -ne 'all' })
    if ($plat.Count) { $s.devicePlatform = [string]$plat[0] }
    $sr = @((Get-EpsCaValue $c 'signInRiskLevels') | Where-Object { $_ }); if ($sr.Count) { $s.signInRiskLevel = [string]$sr[0] }
    $ir = @((Get-EpsCaValue $c 'insiderRiskLevels') | Where-Object { $_ }); if ($ir.Count) { $s.insiderRiskLevel = [string]$ir[0] }
    $spr = @((Get-EpsCaValue $c 'servicePrincipalRiskLevels') | Where-Object { $_ }); if ($spr.Count) { $s.servicePrincipalRiskLevel = [string]$spr[0] }
    $tm = "$(Get-EpsCaValue (Get-EpsCaValue $c 'authenticationFlows') 'transferMethods')"
    $tm1 = @($tm -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })[0]; if ($tm1) { $s.authenticationFlow = @{ transferMethod = $tm1 } }
    $loc = @((Get-EpsCaValue (Get-EpsCaValue $c 'locations') 'includeLocations') | Where-Object { $_ })
    if ($loc.Count -and $loc -notcontains 'All') {
        $concrete = @($loc | Where-Object { $_ -ne 'AllTrusted' })
        $cc = @($concrete | Where-Object { $_ -match '^[A-Za-z]{2}$' })[0]
        if ($cc) { $s.country = $cc.ToUpperInvariant() } elseif ($concrete.Count) { $unresolved.Add("locations: the named / IP location '$($concrete[0])' cannot be reduced to one country or IP") }
    }
    if (Get-EpsCaValue (Get-EpsCaValue $c 'devices') 'deviceFilter') { $unresolved.Add('device filter: a device attribute rule the evaluate API cannot simulate') }
    $forceRisk = $false
    foreach ($k in 'country', 'ipAddress', 'devicePlatform', 'clientAppType', 'signInRiskLevel', 'insiderRiskLevel') { if ($Simulate[$k]) { $s[$k] = $(if ($k -eq 'country') { "$($Simulate[$k])".ToUpperInvariant() } else { [string]$Simulate[$k] }) } }
    if ($Simulate.authenticationFlow) { $s.authenticationFlow = @{ transferMethod = [string]$Simulate.authenticationFlow } }
    if ($null -ne $Simulate.deviceCompliant) { $s.deviceInfo = @{ isCompliant = [bool]$Simulate.deviceCompliant } }
    if ($Simulate.userRiskLevel) { $s.userRiskLevel = [string]$Simulate.userRiskLevel; $forceRisk = $true }
    # the app of the simulated sign-in: a real application id (suite aliases like Office365 are not accepted by the API)
    $appsIn = if (@($Simulate.applicationIds | Where-Object { $_ }).Count) { @($Simulate.applicationIds) } else {
        $raw = @((Get-EpsCaValue (Get-EpsCaValue $c 'applications') 'includeApplications') | Where-Object { $_ -and $_ -notin 'All', 'None' })
        $alias = @($raw | Where-Object { $_ -notmatch $script:EpsCaGuid })
        if ($alias.Count) { $warn.Add("the policy targets app alias(es) the evaluate API does not accept ($($alias -join ', ')): simulated against Exchange Online") }
        $g = @($raw | Where-Object { $_ -match $script:EpsCaGuid }); if ($g.Count) { $g } else { @($script:EpsCaExchangeOnline) }
    }
    @{ Conditions = $s; Unresolved = @($unresolved); Warnings = @($warn); Applications = @($appsIn); ForceUserRisk = $forceRisk
       TargetsUserRisk = [bool]@((Get-EpsCaValue $c 'userRiskLevels') | Where-Object { $_ }).Count
       TargetsCompliance = [bool](@((Get-EpsCaValue (Get-EpsCaValue $Policy 'grantControls') 'builtInControls')) -contains 'compliantDevice')
       ForceCompliance = ($null -ne $Simulate.deviceCompliant)
       Platform = $(if ($Simulate.devicePlatform) { "$($Simulate.devicePlatform)" } elseif ($plat.Count -eq 1) { "$($plat[0])" } else { '' }) }
}

function Get-EpsCaGrantOutcome {
    # "the policy applies" -> would the user get through? block never; compliantDevice only with a compliant device we
    # asserted; mfa and the other "require" controls can be satisfied at sign-in (v1: an unknown control too).
    # AND = every control must pass, OR = one.
    param([string[]]$Controls = @(), [string]$Operator = 'OR', $AssertedCompliant)
    $per = @(foreach ($x in $Controls) { switch ($x) { 'block' { $false } 'compliantDevice' { $AssertedCompliant -eq $true } default { $true } } })
    if (-not $per.Count) { return $true }
    if ($Operator -eq 'AND') { -not ($per -contains $false) } else { $per -contains $true }
}

function Get-EpsCaUserRisk {
    # users at risk NOW (riskState atRisk, a level): id (lower) -> level. Needs IdentityRiskyUser.Read.All + Entra P2;
    # without them it throws with the remedy (v1: silently assuming everyone at risk inflated the impact).
    $map = @{}
    try { foreach ($ru in @(Invoke-EpsGraph -Path 'identityProtection/riskyUsers?$select=id,riskLevel,riskState&$top=500' -All)) {
        if ($ru.riskState -eq 'atRisk' -and $ru.riskLevel -and $ru.riskLevel -notin 'none', 'hidden') { $map[([string]$ru.id).ToLowerInvariant()] = [string]$ru.riskLevel } } }
    catch { throw "cannot read the risky users (Identity Protection): needs IdentityRiskyUser.Read.All and an Entra ID P2 licence - $($_.Exception.Message)" }
    $map
}

function Get-EpsCaDeviceCompliance {
    # per user: compliant / noncompliant (has a device on the policy's platform) / outofscope (no device on it - the user
    # does not sign in from that platform, so the policy does not hit them). $batch of 20 users per call (v1: one call
    # each). Needs DeviceManagementManagedDevices.Read.All.
    param([object[]]$Users, [string]$Platform)
    $os = switch ("$Platform".ToLowerInvariant()) { 'windows' { @('windows') } 'windowsphone' { @('windowsphone') } 'ios' { @('ios', 'ipados') } 'macos' { @('macmdm', 'macos') } 'android' { @('android', 'androidforwork', 'androidenterprise') } 'linux' { @('linux') } default { $null } }
    $map = @{}
    for ($i = 0; $i -lt $Users.Count; $i += 20) {
        $slice = @($Users[$i..([Math]::Min($i + 19, $Users.Count - 1))])
        $reqs = @(for ($j = 0; $j -lt $slice.Count; $j++) { @{ id = "$j"; method = 'GET'; url = "/users/$($slice[$j].id)/managedDevices?`$select=id,operatingSystem,complianceState&`$top=100" } })
        $resp = Invoke-EpsGraph -Method POST -Path '$batch' -Body @{ requests = $reqs }
        foreach ($r in @($resp.responses)) {
            $u = $slice[[int]$r.id]; $key = ([string]$u.id).ToLowerInvariant()
            $devs = if ([int]$r.status -eq 200) { @($r.body.value) } else { @() }
            $on = @($devs | Where-Object { -not $os -or ($_.operatingSystem -and @($os | Where-Object { "$($_.operatingSystem)".ToLowerInvariant() -like "*$_*" }).Count) })
            # (the inner $_ above is the os pattern; the device is matched by its operatingSystem)
            $on = @(foreach ($d in $devs) { $o = "$($d.operatingSystem)".ToLowerInvariant(); if (-not $os -or @($os | Where-Object { $o -like "*$_*" }).Count) { $d } })
            $map[$key] = if (-not $on.Count) { 'outofscope' } elseif (@($on | Where-Object { $_.complianceState -in 'compliant', 'inGracePeriod' }).Count) { 'compliant' } else { 'noncompliant' }
        }
    }
    $map
}

function ConvertFrom-EpsCaEvaluation {
    # one user's evaluate answer -> the record. The answer lists EVERY policy that applies: ours is picked by id.
    param([Parameter(Mandatory)]$User, $Body, [Parameter(Mandatory)][string]$PolicyId, [string]$Compliance)
    $base = [ordered]@{ UserId = [string]$User.id; UserPrincipalName = [string]$User.userPrincipalName; DisplayName = [string]$User.displayName; IsSpn = $false }
    $hit = @(@($Body.value) | Where-Object { $_ -and "$($_.id)" -ieq $PolicyId })[0]
    if (-not ($hit -and $hit.policyApplies -eq $true)) {
        $base.Classification = 'NOT_IN_SCOPE'; $base.Impacted = $false
        $base.Reason = if ($hit -and $hit.analysisReasons) { [string]$hit.analysisReasons } else { 'the policy does not apply' }
        return [pscustomobject]$base
    }
    $grant = @($hit.grantControls.builtInControls | Where-Object { $_ })
    $op = if ($hit.grantControls.operator) { [string]$hit.grantControls.operator } else { 'OR' }
    $base.GrantControls = $grant -join ', '
    $base.SessionControls = if ($hit.sessionControls) { (@($hit.sessionControls.PSObject.Properties | Where-Object { $null -ne $_.Value } | ForEach-Object Name) -join ', ') } else { '' }
    if ($Compliance -eq 'outofscope' -and $grant -contains 'compliantDevice') {
        $base.Classification = 'ALLOWED'; $base.Impacted = $false
        $base.Reason = "$($hit.analysisReasons) [no managed device on the policy's platform - the user does not sign in from it]"
        return [pscustomobject]$base
    }
    $asserted = switch ($Compliance) { 'compliant' { $true } 'noncompliant' { $false } default { $null } }
    $pass = Get-EpsCaGrantOutcome -Controls $grant -Operator $op -AssertedCompliant $asserted
    $base.Classification = if ($pass) { 'ALLOWED' } else { 'BLOCKED' }; $base.Impacted = -not $pass
    $extra = if (-not $pass -and $grant -contains 'block') { ' [the policy blocks]' } elseif (-not $pass -and $grant -contains 'compliantDevice') { if ($asserted -eq $false) { ' [no compliant managed device]' } else { ' [device compliance unknown - treated as non-compliant]' } } elseif ($pass -and $asserted -eq $true) { ' [has a compliant managed device]' } else { '' }
    $base.Reason = "$($hit.analysisReasons)$extra"
    [pscustomobject]$base
}

function Invoke-EpsCaWhatIf {
    # every in-scope user through the evaluate API, $batch of 20, a throttled user retried after the longest
    # Retry-After (or a backoff) until it resolves or makes no progress (then ERROR - never a silent "allowed").
    param([Parameter(Mandatory)]$Policy, [object[]]$Users = @(), [Parameter(Mandatory)]$Sim, [hashtable]$UserRisk, [hashtable]$Compliance, [int]$MaxNoProgress = 8, [int]$WaitCapSeconds = 300)
    $records = [System.Collections.Generic.List[object]]::new()
    $ctx = @{ '@odata.type' = '#microsoft.graph.applicationContext'; includeApplications = @($Sim.Applications) }
    for ($i = 0; $i -lt $Users.Count; $i += 20) {
        $pending = [System.Collections.Generic.List[object]]::new(); foreach ($u in @($Users[$i..([Math]::Min($i + 19, $Users.Count - 1))])) { $pending.Add($u) }
        $stall = 0; $last = -1; $tries = 0
        while ($pending.Count) {
            $tries++
            $reqs = @(for ($j = 0; $j -lt $pending.Count; $j++) {
                $u = $pending[$j]; $key = ([string]$u.id).ToLowerInvariant(); $cond = [ordered]@{}; foreach ($k in $Sim.Conditions.Keys) { $cond[$k] = $Sim.Conditions[$k] }
                if ($null -ne $UserRisk) { $cond.userRiskLevel = $(if ($UserRisk.ContainsKey($key)) { $UserRisk[$key] } else { 'none' }) }
                if ($null -ne $Compliance -and $Compliance[$key] -in 'compliant', 'noncompliant') { $cond.deviceInfo = @{ isCompliant = ($Compliance[$key] -eq 'compliant') } }
                @{ id = "$j"; method = 'POST'; url = '/identity/conditionalAccess/evaluate'; headers = @{ 'Content-Type' = 'application/json' }
                   body = @{ signInIdentity = @{ '@odata.type' = '#microsoft.graph.userSignIn'; userId = [string]$u.id }; signInContext = $ctx; signInConditions = $cond; appliedPoliciesOnly = $false } } })
            $resp = try { Invoke-EpsGraph -Method POST -Path '$batch' -Body @{ requests = $reqs } } catch { $e = "$($_.Exception.Message)"; foreach ($u in $pending) { $records.Add([pscustomobject]@{ UserId = [string]$u.id; UserPrincipalName = [string]$u.userPrincipalName; DisplayName = [string]$u.displayName; IsSpn = $false; Classification = 'ERROR'; Impacted = $false; Reason = $e }) }; $pending.Clear(); break }
            $still = [System.Collections.Generic.List[object]]::new(); $ra = 0
            foreach ($r in @($resp.responses)) {
                $u = $pending[[int]$r.id]; $st = [int]$r.status
                if ($st -eq 200) { $records.Add((ConvertFrom-EpsCaEvaluation -User $u -Body $r.body -PolicyId ([string]$Policy.id) -Compliance $(if ($Compliance) { $Compliance[([string]$u.id).ToLowerInvariant()] }))) }
                elseif ($st -in 429, 503) { $still.Add($u); $x = 0; if ([int]::TryParse([string]@((Get-EpsCaValue $r.headers 'Retry-After'))[0], [ref]$x) -and $x -gt $ra) { $ra = $x } }
                else { $records.Add([pscustomobject]@{ UserId = [string]$u.id; UserPrincipalName = [string]$u.userPrincipalName; DisplayName = [string]$u.displayName; IsSpn = $false; Classification = 'ERROR'; Impacted = $false; Reason = "HTTP ${st}: $($r.body.error.message)" }) }
            }
            $pending = $still
            if (-not $pending.Count) { break }
            if ($last -ge 0 -and $pending.Count -ge $last) { $stall++ } else { $stall = 0 }; $last = $pending.Count
            if ($stall -ge $MaxNoProgress -or $tries -gt 60) { foreach ($u in $pending) { $records.Add([pscustomobject]@{ UserId = [string]$u.id; UserPrincipalName = [string]$u.userPrincipalName; DisplayName = [string]$u.displayName; IsSpn = $false; Classification = 'ERROR'; Impacted = $false; Reason = 'still throttled (HTTP 429) after repeated retries' }) }; break }
            Start-Sleep -Seconds ([Math]::Min($WaitCapSeconds, $(if ($ra -gt 0) { $ra } else { [Math]::Max(5, [Math]::Pow(2, [Math]::Min($tries, 6))) })))
        }
    }
    @($records)
}

# ---- the sign-in logs (SignInLogs) ----------------------------------------------------------------------------------
function Split-EpsTimeWindow {
    # contiguous, non-overlapping slices; every slice is [start, end) except the last, which closes the window
    param([Parameter(Mandatory)][datetime]$Start, [Parameter(Mandatory)][datetime]$End, [int]$Hours = 0)
    if ($Hours -le 0 -or $End -le $Start) { return @(@{ Start = $Start; End = $End; IsLast = $true }) }
    $s = [System.Collections.Generic.List[hashtable]]::new(); $c = $Start
    while ($c -lt $End) { $e = $c.AddHours($Hours); $last = $e -ge $End; if ($last) { $e = $End }; $s.Add(@{ Start = $c; End = $e; IsLast = $last }); $c = $e }
    $s.ToArray()
}

function Get-EpsCaSignIns {
    # ONE fetch for every policy of the run: per kind (interactive user, non-interactive user, service principal), the
    # window in slices, every page, de-duplicated by id, kept only when it references one of the run's policies.
    # Returns @{ Rows = @{ kind -> list }; Scanned = n }.
    # -MaxSignIns (V1-PARITY P13, v1's -MaxSignIns): stop after that many sign-ins in all (0 = no cap); Capped says so
    param([Parameter(Mandatory)][datetime]$Start, [Parameter(Mandatory)][datetime]$End, [Parameter(Mandatory)][string[]]$PolicyIds, [string[]]$Kinds = @('user-interactive'), [int]$SliceHours = 0, [int]$MaxSignIns = 0,
          # 2.1.138 CA-DAILY-ANALYSIS-1: every policy of the tenant in one run - a sign-in is kept as its few fields, only under the
          # policies that DECIDED it (success / failure / challenge): @{ ByPolicy = @{ kind -> @{ policy id -> list } } }, Rows stays empty
          [switch]$Slim)
    $ref = [System.Collections.Generic.HashSet[string]]::new([string[]]$PolicyIds, [StringComparer]::OrdinalIgnoreCase)
    $sel = 'id,createdDateTime,userId,userPrincipalName,userDisplayName,appDisplayName,ipAddress,clientAppUsed,conditionalAccessStatus,appliedConditionalAccessPolicies,location,deviceDetail,riskLevelDuringSignIn,riskState,resourceDisplayName,status,isInteractive'
    $types = @{ 'user-interactive' = @('interactiveUser', $sel); 'user-noninteractive' = @('nonInteractiveUser', $sel); 'spn' = @('servicePrincipal', $null) }
    $rows = @{}; $scanned = 0; $capped = $false; $byPol = @{}; $decided = 'success', 'failure', 'reportOnlySuccess', 'reportOnlyFailure', 'reportOnlyInterrupted'
    foreach ($k in $Kinds) {
        $idx = @{}; $byPol[$k] = $idx
        $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $keep = [System.Collections.Generic.List[object]]::new()
        foreach ($sl in (Split-EpsTimeWindow -Start $Start -End $End -Hours $SliceHours)) {
            if ($MaxSignIns -gt 0 -and $scanned -ge $MaxSignIns) { $capped = $true; break }
            $op = if ($sl.IsLast) { 'le' } else { 'lt' }
            $f = "createdDateTime ge $($sl.Start.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')) and createdDateTime $op $($sl.End.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')) and signInEventTypes/any(t:t eq '$($types[$k][0])')"
            $q = "auditLogs/signIns?`$filter=$([uri]::EscapeDataString($f))&`$top=1000" + $(if ($types[$k][1]) { "&`$select=$($types[$k][1])" })
            $room = if ($MaxSignIns -gt 0) { $MaxSignIns - $scanned } else { 0 }
            foreach ($si in @(Invoke-EpsGraph -Path $q -All -MaxItems $room)) {
                if ($si.id -and -not $seen.Add([string]$si.id)) { continue }
                if ($MaxSignIns -gt 0 -and $scanned -ge $MaxSignIns) { $capped = $true; break }
                $scanned++
                if ($Slim) {
                    $hit = @($si.appliedConditionalAccessPolicies | Where-Object { $_.id -and "$($_.result)" -in $decided -and $ref.Contains([string]$_.id) })
                    if (-not $hit.Count) { continue }
                    $lean = [pscustomobject]@{ createdDateTime = $si.createdDateTime; userId = $si.userId; userPrincipalName = $si.userPrincipalName; userDisplayName = $si.userDisplayName; servicePrincipalId = $si.servicePrincipalId; servicePrincipalName = $si.servicePrincipalName
                        appDisplayName = $si.appDisplayName; resourceDisplayName = $si.resourceDisplayName; ipAddress = $si.ipAddress; clientAppUsed = $si.clientAppUsed; riskLevelDuringSignIn = $si.riskLevelDuringSignIn; riskState = $si.riskState
                        location = [pscustomobject]@{ countryOrRegion = $si.location.countryOrRegion; city = $si.location.city }; deviceDetail = [pscustomobject]@{ operatingSystem = $si.deviceDetail.operatingSystem; browser = $si.deviceDetail.browser }
                        status = [pscustomobject]@{ failureReason = $si.status.failureReason }; appliedConditionalAccessPolicies = @($hit | ForEach-Object { [pscustomobject]@{ id = [string]$_.id; result = [string]$_.result; enforcedGrantControls = @($_.enforcedGrantControls) } }) }
                    foreach ($h in $hit) { $pk = "$($h.id)".ToLowerInvariant(); if (-not $idx.ContainsKey($pk)) { $idx[$pk] = [System.Collections.Generic.List[object]]::new() }; $idx[$pk].Add($lean) }
                    continue
                }
                if (@($si.appliedConditionalAccessPolicies | Where-Object { $_.id -and $ref.Contains([string]$_.id) }).Count) { $keep.Add($si) }
            }
        }
        $rows[$k] = $keep
    }
    if ($MaxSignIns -gt 0 -and $scanned -ge $MaxSignIns) { $capped = $true }
    $res = @{ Rows = $rows; Scanned = $scanned; Capped = $capped }; if ($Slim) { $res.ByPolicy = $byPol }
    $res
}

function Measure-EpsCaSignIns {
    # one policy against the shared sign-ins: per user the latest outcome of THIS policy in THIS mode (report-only or
    # enforced - a result of the other mode, from before a state change, is left out and counted). Returns
    # @{ Records; MixedState; InScopeRefs }. Every in-scope user gets a row (NO_SIGNIN = no data, not "safe").
    param([Parameter(Mandatory)]$Policy, [object[]]$ScopedUsers = @(), [Parameter(Mandatory)]$SignIns, [Parameter(Mandatory)]$Targeting,
          # 2.1.138: the in-scope users without a sign-in are only COUNTED (NoSignIn), no row each (the daily run over every policy)
          [switch]$CountNoSignIn)
    $enforced = "$($Policy.state)" -eq 'enabled'
    $pid0 = [string]$Policy.id
    $stats = @{}; $spn = @{}; $mixed = 0; $refs = 0
    $scoped = @{}; foreach ($u in $ScopedUsers) { $scoped[[string]$u.id] = $u }
    $kinds = @(); if ($Targeting.Users) { $kinds += 'user-interactive', 'user-noninteractive' }; if ($Targeting.Spns) { $kinds += 'spn' }
    foreach ($k in $kinds) {
        foreach ($si in @(if ($SignIns.ByPolicy) { if ($SignIns.ByPolicy[$k]) { $SignIns.ByPolicy[$k][$pid0.ToLowerInvariant()] } } else { $SignIns.Rows[$k] })) {
            if ($null -eq $si) { continue }
            $ap = @($si.appliedConditionalAccessPolicies | Where-Object { "$($_.id)" -ieq $pid0 })[0]
            if (-not $ap) { continue }
            $res = [string]$ap.result
            $ro = $res -like 'reportOnly*'
            if ($enforced -and $ro) { $mixed++; continue }; if (-not $enforced -and $res -in 'success', 'failure') { $mixed++; continue }
            $isSpn = $k -eq 'spn'
            $id = if ($isSpn) { [string]$si.servicePrincipalId } else { [string]$si.userId }
            if (-not $id -or (-not $isSpn -and -not $scoped.ContainsKey($id))) { continue }
            if (-not $isSpn) { $refs++ }
            $fail = $res -in 'failure', 'reportOnlyFailure'; $intr = $res -eq 'reportOnlyInterrupted'; $ok = $res -in 'success', 'reportOnlySuccess'
            if (-not ($fail -or $intr -or $ok)) { continue }   # notApplied and the like
            $t = if ($isSpn) { $spn } else { $stats }
            if (-not $t.ContainsKey($id)) { $t[$id] = @{ Id = $id; Name = $(if ($isSpn) { [string]$si.servicePrincipalName } else { [string]$si.userPrincipalName }); Display = $(if ($isSpn) { [string]$si.servicePrincipalName } else { [string]$si.userDisplayName })
                Failures = 0; Successes = 0; Interrupted = 0; Count = 0; Last = [datetime]::MinValue; LastResult = ''; Controls = (@($ap.enforcedGrantControls) -join ', ')
                Countries = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); Ips = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); Si = $null } }
            $r = $t[$id]
            if ($fail) { $r.Failures++ }; if ($ok) { $r.Successes++ }; if ($intr) { $r.Interrupted++ }; $r.Count++
            if ($si.location.countryOrRegion) { [void]$r.Countries.Add([string]$si.location.countryOrRegion) }; if ($si.ipAddress) { [void]$r.Ips.Add([string]$si.ipAddress) }
            # UTC always: ConvertFrom-Json may hand back a LOCAL DateTime for an ISO time
            $d0 = $si.createdDateTime; $when = if ($d0 -is [datetime]) { $d0.ToUniversalTime() } else { [DateTimeOffset]::Parse("$d0", [Globalization.CultureInfo]::InvariantCulture).UtcDateTime }
            if ($when -ge $r.Last) { $r.Last = $when; $r.LastResult = $res; $r.Si = $si }
        }
    }
    $records = [System.Collections.Generic.List[object]]::new()
    $row = { param($r, [bool]$isSpn, [bool]$inScope)
        $hard = $r.LastResult -in 'failure', 'reportOnlyFailure'; $ch = $r.LastResult -eq 'reportOnlyInterrupted'
        $cls = if ($hard) { if ($r.Successes) { 'REGRESSED' } else { 'BLOCKED' } } elseif ($ch) { 'CHALLENGED' } elseif ($r.Failures -or $r.Interrupted) { 'RECOVERED' } else { 'OK' }
        if ($isSpn) { $cls = "SPN_$cls" }
        $si = $r.Si
        [pscustomobject]@{ UserId = $r.Id; UserPrincipalName = $r.Name; DisplayName = $(if ($isSpn) { "$($r.Display) (service principal)" } else { $r.Display }); IsSpn = $isSpn
            Classification = $cls; Impacted = ($inScope -and ($hard -or $ch))
            Reason = "$cls`: latest $($r.LastResult) at $($r.Last.ToString('yyyy-MM-dd HH:mm')) UTC ($($si.appDisplayName)); $($r.Failures) failure(s), $($r.Interrupted) challenge(s), $($r.Successes) success(es) in the window"
            GrantControls = $r.Controls; LastSignInUtc = $r.Last; Country = [string]$si.location.countryOrRegion; City = [string]$si.location.city; IPAddress = [string]$si.ipAddress
            DeviceOS = [string]$si.deviceDetail.operatingSystem; Browser = [string]$si.deviceDetail.browser; ClientApp = [string]$si.clientAppUsed
            Application = $(if ($si.appDisplayName) { [string]$si.appDisplayName } else { [string]$si.resourceDisplayName }); RiskLevel = [string]$si.riskLevelDuringSignIn; RiskState = [string]$si.riskState
            CAResult = $r.LastResult; FailureReason = [string]$si.status.failureReason; SignInCount = $r.Count; CountriesSeen = (@($r.Countries) -join ', '); DistinctIPCount = $r.Ips.Count } }
    $noSignIn = 0
    foreach ($u in $ScopedUsers) {
        $r = $stats[[string]$u.id]
        if (-not $r -and $CountNoSignIn) { $noSignIn++; continue }
        if (-not $r) { $records.Add([pscustomobject]@{ UserId = [string]$u.id; UserPrincipalName = [string]$u.userPrincipalName; DisplayName = [string]$u.displayName; IsSpn = $false; Classification = 'NO_SIGNIN'; Impacted = $false; Reason = 'in scope; no sign-in in the window (no data, not "safe")'; SignInCount = 0 }); continue }
        $records.Add((& $row $r $false $true))
    }
    foreach ($id in $spn.Keys) {
        $in = if ($Targeting.ExcludeSpns -contains $id) { $false } elseif ($Targeting.IncludeSpns -contains 'ServicePrincipalsInMyTenant' -or $Targeting.IncludeSpns -contains $id -or $null -ne $Targeting.SpnFilter) { $true } else { $false }
        $records.Add((& $row $spn[$id] $true $in))
    }
    @{ Records = @($records); MixedState = $mixed; InScopeRefs = $refs; NoSignIn = $noSignIn }
}

# ---- the run ---------------------------------------------------------------------------------------------------------
function Get-EpsCaSummary {
    param([object[]]$Records)
    $r = @($Records)
    $by = [ordered]@{}; foreach ($grp in ($r | Group-Object Classification | Sort-Object Name)) { $by[$grp.Name] = $grp.Count }
    [ordered]@{ InScope = @($r | Where-Object { -not $_.IsSpn }).Count; Impacted = @($r | Where-Object Impacted).Count
                NotImpacted = @($r | Where-Object { -not $_.Impacted -and $_.Classification -ne 'ERROR' }).Count; Errors = @($r | Where-Object Classification -eq 'ERROR').Count; ByClass = $by }
}

function New-EpsCaDailyRequest {
    # CA-DAILY-ANALYSIS-1 (2.1.138, DESIGN §15.9): the daily run's request - the policies are chosen in the run (Get-EpsCaDailyPolicies)
    @{ Daily = $true; Policies = @{ States = @('enabled', 'enabledForReportingButNotEnforced') }; Mode = 'SignInLogs'; LookbackHours = 24; SliceHours = 1; MaxSignIns = [int]$script:EpsCaDaily.MaxSignIns
       IncludeGuests = $false; IncludeDisabled = $false; IncludeNonInteractive = $false; Simulate = @{}; ListOnly = $false; AlertTo = @(); Monitor = $script:EpsCaDaily.Monitor }
}

function Get-EpsCaDailyPolicies {
    <# PURE. The policies of the daily run: On or Report-only, without those a person's own monitor analyzed lately in the state they have
       now (-Recent: PolicyId, PolicyState) - they are not read twice. -> @{ Policies; Off; Covered } (the last two are counts) #>
    param([object[]]$Policies = @(), [object[]]$Recent = @())
    $seen = @{}; foreach ($r in @($Recent | Where-Object { $_ })) { $seen["$($r.PolicyId)".ToLowerInvariant() + '|' + "$($r.PolicyState)"] = $true }
    $live = @($Policies | Where-Object { $_ -and $_.id -and "$($_.state)" -in 'enabled', 'enabledForReportingButNotEnforced' })
    $todo = @($live | Where-Object { -not $seen["$($_.id)".ToLowerInvariant() + '|' + "$($_.state)"] })
    @{ Policies = $todo; Off = @($Policies | Where-Object { $_ }).Count - $live.Count; Covered = $live.Count - $todo.Count }
}

function Remove-EpsCaDailyOlder {
    # after a COMPLETE daily run: the older daily analyses of the policies it analyzed (a policy keeps one daily analysis; a
    # person's own and the monitors' analyses are never touched). As the engine (DELETE on both tables). Returns the count.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId)
    $p = @{ r = $RunId; m = $script:EpsCaDaily.Monitor }
    $in = 'SELECT o.AnalysisId FROM eps.CaAnalysis o WHERE o.Monitor = @m AND o.RunId <> @r AND EXISTS (SELECT 1 FROM eps.CaAnalysis n WHERE n.RunId = @r AND n.PolicyId = o.PolicyId)'
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query "DELETE FROM eps.CaAnalysisResult WHERE AnalysisId IN ($in)")
    [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query "DELETE FROM eps.CaAnalysis WHERE AnalysisId IN ($in)")
}

function Get-EpsCaRequestOffRefusal {
    # PURE. PREVIEW-WHEN-OFF (2.1.88, gate 2): while CAPolicyAnalyzer.Enabled is off only the read of the policy list
    # (listOnly) runs; any other request is refused with this text ($null = it runs). job-entry.ps1 asks it BEFORE a run row
    # or a Graph call (the tick lets an analyzer Preview request through: it may not read the request's scope).
    param([Parameter(Mandatory)][hashtable]$Request, [bool]$FeatureOn)
    if ($FeatureOn -or [bool]$Request.ListOnly) { return $null }
    Get-EpsSwitchedOffText -Key 'CAPolicyAnalyzer.Enabled'   # 2.1.90 UX-C: plain words, no setting key
}

function Invoke-EpsCaPolicyAnalyzer {
    <#
    .SYNOPSIS
        One analyzer run: the tenant's policy list is refreshed (eps.CaPolicy), the request's policies are analysed in its
        mode, each analysis + its per-user rows are stored, and one alert mail goes out when users are impacted.
    .PARAMETER Request
        @{ Policies = @{ Ids; Names; Prefixes }; Mode = WhatIf | SignInLogs; LookbackHours (24); SliceHours (0);
           IncludeGuests; IncludeDisabled; IncludeNonInteractive; Simulate = @{...}; Monitor = <name>; ListOnly }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][hashtable]$Request, [guid]$RunId = [guid]::NewGuid(), [string]$Version = '2.0.0', [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" })
    # the WHOLE body of every policy (one paged GET): the analyzer needs id / name / state, Conditional Access management's
    # read-only review (EPS-CaManage: template, stage, diff, break-glass, the monitor) needs the rest
    $readAt = [datetime]::UtcNow   # 2.1.138: the monitor's own-change rule
    $policies = @(Invoke-EpsGraph -Path 'identity/conditionalAccess/policies' -All)
    & $Log 'Info' "read $($policies.Count) Conditional Access policies (read only - nothing is changed)"
    # LISTONLY-1 (2.1.88, owner at a customer: "why does read the policy list not work" - the list was read, the review
    # written, then the run hung for an hour and the list was never stored): the list is STORED AT ONCE, before any longer
    # step (a policy whose body did not change keeps its last review); the reviews are stored again once they are made
    Save-EpsCaPolicyList -ConnectionString $ConnectionString -Policies $policies
    & $Log 'Info' "stored the policy list ($($policies.Count) policies) - the review of each policy comes next"
    $inv = try { Update-EpsCaInventory -ConnectionString $ConnectionString -Policies $policies -Version $Version -Log $Log -ReadStartedUtc $readAt } catch { & $Log 'Warning' "the Conditional Access review failed (the analysis goes on): $($_.Exception.Message)"; $null }
    if ($inv) { Save-EpsCaPolicyList -ConnectionString $ConnectionString -Policies $policies -Reviews $inv.Reviews; & $Log 'Info' 'stored the review of each policy' }
    # the personas (CA-PERSONA): imported ONCE from the template library against the real policies, then read from
    # eps.CaPersona at each run - a change to a persona joins; the catalog is not read again
    try { $seeded = Initialize-EpsCaPersonas -ConnectionString $ConnectionString -Policies $policies; if ($seeded) { & $Log 'Info' "the persona list starts with $seeded personas imported once from the template library (edit them on the analyzer page)" } }
    catch { & $Log 'Warning' "the persona list could not be imported: $($_.Exception.Message)" }
    # TEMPLATE-UPDATES: the library this install imported is recorded ONCE as taken (a newer library is then only SHOWN)
    try { $base = Initialize-EpsCaTemplateBaseline -ConnectionString $ConnectionString; if ($base) { & $Log 'Info' "recorded the template library $((Get-EpsCaTemplateCatalog).library) as taken ($base templates): a newer library is shown under Conditional Access > Template updates, nothing changes by itself" } }
    catch { & $Log 'Warning' "the template baseline could not be recorded: $($_.Exception.Message)" }
    # LISTONLY-1: "Read the policy list" ends HERE - no policy selection, no sign-in log, no analysis
    if ($Request.ListOnly) { & $Log 'Info' "the policy list only: done ($($policies.Count) policies stored; no sign-ins read, nothing analysed)"; return @{ Analyses = @(); Impacted = 0; ListOnly = $true; Policies = $policies.Count; Codes = @(if ($inv -and $inv.Monitor) { @($inv.Monitor.Codes) } elseif (-not $inv) { 'eps-rule-0102' }) } }
    $daily = [bool]$Request.Daily; $watch = [System.Diagnostics.Stopwatch]::StartNew(); $dl = $null; $bad = [System.Collections.Generic.List[string]]::new()
    if ($daily) {
        # CA-DAILY-ANALYSIS-1 (2.1.138): what a person's monitor analyzed in the last 24 h (a finished run over a day's window) is not read twice
        $recent = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ h = -[int]$script:EpsCaDaily.SeenHours; m = $script:EpsCaDaily.Monitor } -Query "SELECT DISTINCT a.PolicyId, a.PolicyState FROM eps.CaAnalysis a JOIN eps.Run r ON r.RunId = a.RunId WHERE r.Status = N'Succeeded' AND a.Mode = N'SignInLogs' AND a.Monitor IS NOT NULL AND a.Monitor <> @m AND a.Errors = 0 AND a.CreatedAtUtc > DATEADD(HOUR, @h, SYSUTCDATETIME()) AND DATEDIFF(MINUTE, a.WindowStartUtc, a.WindowEndUtc) >= 1380")
        $dl = Get-EpsCaDailyPolicies -Policies $policies -Recent $recent
        & $Log 'Info' "the daily analysis: $(@($dl.Policies).Count) policy(ies) that are on or report-only; left out: $($dl.Off) off, $($dl.Covered) a monitor analyzed in the last $($script:EpsCaDaily.SeenHours) h"
        if (-not @($dl.Policies).Count) { return @{ Analyses = @(); Impacted = 0; Mail = $null; AlertNote = ''; Partial = $false; PartialWhy = ''; PartialKind = ''; Codes = @(); Daily = [ordered]@{ policies = 0; failed = 0; off = $dl.Off; covered = $dl.Covered; signIns = 0; seconds = [int]$watch.Elapsed.TotalSeconds }; DailyFailed = '' } }
        $script:EpsCaScopeCache = @{ Users = $null; Sets = @{} }
    } else { $script:EpsCaScopeCache = $null }
    $plist = if (@($Request.Policies.Personas).Count) { @(Get-EpsCaEffectivePersonaList -ConnectionString $ConnectionString -Policies $policies) } else { @() }
    # the older series of a monitor (policyPrefixes / policyPatterns, before 2.0.24) are still honoured; the monitor's own
    # "left out" policies (excludePolicyIds, CA-LIMITS) are taken out at each run
    $sel = if ($daily) { @{ Ids = @($dl.Policies | ForEach-Object { [string]$_.id }); Errors = @(); Unmatched = @(); Excluded = @(); NotInState = @() } } else { Select-EpsCaPolicies -Policies $policies -Ids @($Request.Policies.Ids) -Names @($Request.Policies.Names) -Prefixes @($Request.Policies.Prefixes) -Patterns @($Request.Policies.Patterns) -Personas @($Request.Policies.Personas) -PersonaList $plist -Excludes @($Request.Policies.Excludes) `
        -Numbers @($Request.Policies.Numbers | Where-Object { $null -ne $_ }) -States @($Request.Policies.States | Where-Object { $_ }) }
    foreach ($e in $sel.Errors) { & $Log 'Warning' $e }; foreach ($u in $sel.Unmatched) { & $Log 'Warning' "no policy matches '$u'" }
    if (@($sel.Excluded).Count) { & $Log 'Info' "$(@($sel.Excluded).Count) policy(ies) left out of this monitor" }
    if (@($sel.NotInState).Count) { & $Log 'Info' "$(@($sel.NotInState).Count) policy(ies) left out: not in the state(s) $(@($Request.Policies.States) -join ', ')" }
    if (-not $sel.Ids.Count) { throw "no policy to analyse ($(@($sel.Errors + $sel.Unmatched) -join '; '))" }
    $mode = if ("$($Request.Mode)" -eq 'WhatIf') { 'WhatIf' } else { 'SignInLogs' }   # SignInLogs is the default (owner 2026-10-30)
    $full = @{}; if ($daily) { foreach ($p0 in @($dl.Policies)) { $full[[string]$p0.id] = $p0 } }   # (the list read above holds every whole body)
    else { foreach ($id in $sel.Ids) { $full[$id] = Invoke-EpsGraph -Path "identity/conditionalAccess/policies/$id" } }
    $shared = $null; $winStart = $null; $winEnd = [datetime]::UtcNow
    if ($mode -eq 'SignInLogs') {
        $hours = if ([int]$Request.LookbackHours -gt 0) { [int]$Request.LookbackHours } else { 24 }
        $winStart = $winEnd.AddHours(-$hours)
        # V1-PARITY P13 (v1's -StartTime / -EndTime): a fixed window instead of "the last N hours"
        if ($Request.WindowStart -and $Request.WindowEnd) { $winStart = ([datetime]$Request.WindowStart).ToUniversalTime(); $winEnd = ([datetime]$Request.WindowEnd).ToUniversalTime(); $hours = ($winEnd - $winStart).TotalHours }
        $tg = @($full.Values | ForEach-Object { Get-EpsCaTargeting $_ })
        $kinds = @(); if (@($tg | Where-Object Users).Count) { $kinds += 'user-interactive'; if ($Request.IncludeNonInteractive) { $kinds += 'user-noninteractive' } }; if (@($tg | Where-Object Spns).Count) { $kinds += 'spn' }
        # SIGNIN-WATCH-1 (DESIGN 24.9; owner 2026-12-20 "problem with the current analyzer is that worst case it is 24 hr old data"):
        # the daily analysis reads the sign-ins the 5-minute store already holds - no read of a day of sign-ins of its own - when the store
        # covers the whole day and was read in the last half hour; the window then ends at the store's "as of". Else the read as before.
        $store = if ($daily -and (Get-Command Get-EpsCaStoreState -ErrorAction SilentlyContinue)) { try { Get-EpsCaStoreState -ConnectionString $ConnectionString -Kinds $kinds -StartUtc $winStart } catch { @{ Covers = $false; Why = "the store could not be read: $($_.Exception.Message)" } } }
        if ($store -and $store.Covers) {
            $winEnd = $store.AsOfUtc; $winStart = $winEnd.AddHours(-$hours)
            $shared = @{ ByPolicy = @{}; Rows = @{}; Scanned = 0; Capped = $false; Store = $true; AsOfUtc = $store.AsOfUtc }
            & $Log 'Info' "sign-ins $($winStart.ToString('u')) .. $($winEnd.ToString('u')): from the 5-minute store (as of $($winEnd.ToString('u'))), read per policy - no read of the sign-in log of its own"
        } else {
        if ($store) { & $Log 'Info' "the sign-ins are read from the sign-in log: $($store.Why)" }
        $shared = Get-EpsCaSignIns -Start $winStart -End $winEnd -PolicyIds $sel.Ids -Kinds $kinds -SliceHours $(if ($daily) { 1 } elseif ($hours -gt 24) { 24 } else { 0 }) -MaxSignIns ([int]$Request.MaxSignIns) -Slim:$daily   # CA-ANALYZER-PARTS (owner 2026-11-03): EPS decides - a day at a time; a stored value is ignored
        & $Log 'Info' "sign-ins $($winStart.ToString('u')) .. $($winEnd.ToString('u')): $($shared.Scanned) scanned once for $($sel.Ids.Count) policy(ies) ($($kinds -join ', '))"
        }
        if ($shared.Capped) { & $Log 'Warning' "the sign-in cap of $([int]$Request.MaxSignIns) was reached - not every sign-in of the window was read" }
    }
    $analyses = [System.Collections.Generic.List[object]]::new(); $impactedTotal = 0
    $readSec = [int]$watch.Elapsed.TotalSeconds
    foreach ($id in $sel.Ids) {
      try {
        $p = $full[$id]; $notes = @{}; $tg = Get-EpsCaTargeting $p
        $users = if ($tg.Users) { @(Get-EpsCaScopedUsers -Targeting $tg -IncludeGuests:([bool]$Request.IncludeGuests) -IncludeDisabled:([bool]$Request.IncludeDisabled) -Notes $notes) } else { @() }
        & $Log 'Info' "$($p.displayName) [$($p.state)]: $($users.Count) in-scope user(s), mode $mode"
        $cond = $null; $unres = @(); $warn = @()
        if ($mode -eq 'WhatIf') {
            if ("$($p.state)" -eq 'disabled') { $warn += 'the policy is DISABLED: the evaluate API does not simulate a disabled policy (every user comes back "policyNotEnabled") - set it to report-only to analyse it' }
            $sim = New-EpsCaSignInConditions -Policy $p -Simulate $(if ($Request.Simulate) { $Request.Simulate } else { @{} })
            $risk = if ($sim.TargetsUserRisk -and -not $sim.ForceUserRisk) { Get-EpsCaUserRisk } else { $null }
            $comp = if ($sim.TargetsCompliance -and -not $sim.ForceCompliance -and $users.Count) { Get-EpsCaDeviceCompliance -Users $users -Platform $sim.Platform } else { $null }
            $records = Invoke-EpsCaWhatIf -Policy $p -Users $users -Sim $sim -UserRisk $risk -Compliance $comp
            $cond = $sim.Conditions + @{ includeApplications = ($sim.Applications -join ', ') }; $unres = $sim.Unresolved; $warn += $sim.Warnings
            if ($sim.TargetsUserRisk) { $warn += $(if ($risk) { "risk-gated: each user evaluated at their ACTUAL user risk today ($($risk.Count) at risk)" } else { 'risk-gated: a fixed user risk was pinned for the scenario' }) }
        } else {
            # SIGNIN-WATCH-1: from the store, one policy's sign-ins at a time (never every policy's people in memory at once)
            if ($shared.Store) { $one = Get-EpsCaSignInsFromStore -ConnectionString $ConnectionString -PolicyIds @($id) -StartUtc $winStart -EndUtc $winEnd; $shared.ByPolicy = $one.ByPolicy; $shared.Scanned = [int]$shared.Scanned + [int]$one.Scanned }
            $m = Measure-EpsCaSignIns -Policy $p -ScopedUsers $users -SignIns $shared -Targeting $tg -CountNoSignIn:$daily; $records = $m.Records
            if ($m.MixedState) { $warn += "the policy's state changed in the window: $($m.MixedState) result(s) of the other mode left out" }
            if ($shared.Capped) { $warn += "the sign-in cap ($([int]$Request.MaxSignIns)) was reached: not every sign-in of the window was read" }
            if ("$($p.state)" -eq 'disabled') { $warn += 'the policy is DISABLED: it produces no sign-in results' }
        }
        if ($notes.guests) { $warn += $notes.guests }
        $sum = Get-EpsCaSummary $records
        if ($daily) {
            # the counts cover everyone; only the impacted people are stored one by one (DESIGN §15.9)
            $sum.InScope = $users.Count; $sum.NotImpacted = [int]$sum.NotImpacted + [int]$m.NoSignIn; if ($m.NoSignIn) { $sum.ByClass['NO_SIGNIN'] = [int]$m.NoSignIn }
            $records = @($records | Where-Object Impacted)
        }
        $aid = Save-EpsCaAnalysis -ConnectionString $ConnectionString -RunId $RunId -Policy $p -Mode $mode -WindowStart $winStart -WindowEnd $(if ($mode -eq 'SignInLogs') { $winEnd }) -Summary $sum -Records $records -Conditions $cond -Unresolved $unres -Warnings $warn -Monitor ([string]$Request.Monitor)
        & $Log $(if ($sum.Impacted) { 'Warning' } else { 'Info' }) "  $($sum.InScope) in scope, $($sum.Impacted) IMPACTED, $($sum.NotImpacted) not, $($sum.Errors) error(s)$(if ($unres) { '; not simulated: ' + ($unres -join '; ') })"
        $impactedTotal += $sum.Impacted
        $analyses.Add([pscustomobject]@{ AnalysisId = $aid; PolicyId = $id; DisplayName = [string]$p.displayName; State = [string]$p.state; Mode = $mode; Summary = $sum })
      } catch {
        # the daily run: one policy that cannot be analyzed never stops the others - it keeps its last number, and the run says which
        if (-not $daily) { throw }
        $bad.Add([string]$full[$id].displayName); & $Log 'Warning' "$($full[$id].displayName): could not be analyzed - $($_.Exception.Message)"
      }
    }
    $script:EpsCaScopeCache = $null
    if ($daily -and $bad.Count -and -not $analyses.Count) { throw "the daily analysis: none of $($bad.Count) policy(ies) could be analyzed - see the log" }
    $mail = $null
    # TRUST-1 point 1: a run whose DATA is not whole - users that could not be evaluated, or the sign-in cap reached (not
    # every sign-in of the window read) - is PARTIAL (PartlyFailed): its analyses are kept, but never shown as the current one
    $partialWhy = @(@(if ($shared -and $shared.Capped) { 'the sign-in cap was reached' }) + @(if (@($analyses | Where-Object { [int]$_.Summary.Errors -gt 0 }).Count) { "$(($analyses | ForEach-Object { [int]$_.Summary.Errors } | Measure-Object -Sum).Sum) user check(s) (users x policies) in $(@($analyses | Where-Object { [int]$_.Summary.Errors -gt 0 }).Count) policy(ies) could not be evaluated (eps-rule-0103)" }))
    if ($partialWhy.Count) { & $Log 'Warning' "the run is partial ($($partialWhy -join '; ')) - its analyses are kept, the policy pages keep showing the last complete one" }
    # Invardia 2026-11-12: the impact mail of a PARTIAL run still goes out (the TRUST-1 security-signal exemption), and its
    # FIRST line says it is partial - a capped count is never presented as the total
    $partialNote = if ($shared -and $shared.Capped) { "partial run: the sign-in limit was reached - $([int]$shared.Scanned) sign-ins read; more may be impacted" }
                   elseif ($partialWhy.Count) { "partial run: $($partialWhy -join '; ') - more may be impacted" } else { '' }
    if ($daily) { & $Log 'Info' "the daily analysis is done: $($analyses.Count) policy(ies), $($bad.Count) could not be analyzed, $([int]$shared.Scanned) sign-ins read once in $readSec s, $([int]$watch.Elapsed.TotalSeconds) s in all; $impactedTotal impacted. No mail: only your own monitors mail." }
    if ($impactedTotal -gt 0 -and -not $daily) {
        $mail = Send-EpsCaAnalyzerAlert -ConnectionString $ConnectionString -Analyses @($analyses | Where-Object { $_.Summary.Impacted -gt 0 }) -Version $Version -Recipients @($Request.AlertTo) -Monitor ([string]$Request.Monitor) -PartialNote $partialNote
        # MAIL-RETRY (2.1.74, Invardia 2026-11-26): the run is marked ONLY when the mail went out; an unmarked run is sent
        # again by the next cycle (Invoke-EpsCaAlertResend) - unless a newer run of the same monitor superseded it
        # (2.1.145: held by the alert level or switched off by every recipient = not mailed = not marked, as the other alerts)
        if ($mail.Sent -and -not $mail.Skipped) { try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $RunId } -Query 'UPDATE eps.Run SET AlertedAtUtc = SYSUTCDATETIME() WHERE RunId = @r') } catch { & $Log 'Warning' "the alert was mailed but could not be marked (it may be sent once more): $($_.Exception.Message)" } }
        # review B: mail is OFF (Mail.Mode none) = the alert is never queued - the run is marked handled at once (a log line says so)
        $off = (-not $mail.Sent) -and $(try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.Setting WHERE Name = N'Mail.Mode'")" -in '', 'none' } catch { $false })
        if ($off) { try { [void](Set-EpsCaAlertHandled -ConnectionString $ConnectionString -RunId $RunId -Message 'alert handled: mail is off - this run''s mail is not sent') } catch { } }
        & $Log 'Info' "alert: $(if ($mail.Skipped) { $mail.Reason } elseif ($mail.Sent) { 'mailed' } elseif ($off) { 'NOT mailed - mail is off; not queued' } else { 'NOT mailed - ' + $mail.Reason + '; tried again next cycle' })"
    }
    @{ Daily = $(if ($daily) { [ordered]@{ policies = $analyses.Count; failed = $bad.Count; off = $dl.Off; covered = $dl.Covered; signIns = [int]$shared.Scanned; readSeconds = $readSec; seconds = [int]$watch.Elapsed.TotalSeconds; impacted = $impactedTotal; source = $(if ($shared -and $shared.Store) { 'store' } else { 'log' }); asOfUtc = $(if ($shared -and $shared.Store) { ([datetime]$shared.AsOfUtc).ToString('o') }) } })
       DailyFailed = $(if ($bad.Count) { "$($bad.Count) policy(ies) could not be analyzed and keep their last number: $(@($bad | Select-Object -First 5) -join ', ')$(if ($bad.Count -gt 5) { ' ...' })" } else { '' })
       Analyses = @($analyses); Impacted = $impactedTotal; Mail = $mail; AlertNote = $partialNote; Partial = [bool]$partialWhy.Count; PartialWhy = ($partialWhy -join '; '); PartialKind = $(if (-not $partialWhy.Count) { '' } elseif ($shared -and $shared.Capped -and $partialWhy.Count -eq 1) { 'cap' } elseif ($shared -and $shared.Capped) { 'cap+errors' } else { 'errors' }); Codes = @(@(if ($inv -and $inv.Monitor) { @($inv.Monitor.Codes) } elseif (-not $inv) { 'eps-rule-0102' }) + @(if (@($analyses | Where-Object { [int]$_.Summary.Errors -gt 0 }).Count) { 'eps-rule-0103' })) }   # TRUST-1: the run's catalogue warning codes; eps-rule-0103 = users not evaluated (Invardia (a): ONE item per signature, never one per run)
}

function Send-EpsCaAnalyzerAlert {
    # one mail per run, only when users are impacted (v1's rule); the details are on the analysis pages
    # -Recipients: the monitor's own (owner 2026-11-02: "i need a way to cntrol the desination of the ca policy analyzer alerts
    # ... as it is different teams"); none = the install's Mail.Recipients. The sender stays the install's mailbox.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][object[]]$Analyses, [string]$Version = '2.0.0', [string[]]$Recipients = @(), [string]$Monitor, [string]$PartialNote = '')
    $cfg = Get-EpsMailConfig -ConnectionString $ConnectionString
    $own = @($Recipients | Where-Object { "$_".Trim() })
    if ($own.Count) { $cfg.Recipients = $own }
    $n = ($Analyses | ForEach-Object { $_.Summary.Impacted } | Measure-Object -Sum).Sum
    $rows = @($Analyses | ForEach-Object { [pscustomobject]@{ Policy = $_.DisplayName; State = $_.State; Method = $(if ($_.Mode -eq 'WhatIf') { 'predicted (What-If)' } else { 'observed (sign-in logs)' }); 'In scope' = $_.Summary.InScope; Impacted = $_.Summary.Impacted; Errors = $_.Summary.Errors } })
    # MAIL-LINK-1 (2.1.108): one policy's result = the link opens that result (#ca/<analysis id>); more = the analyzer page
    $ids = @($Analyses | ForEach-Object { "$($_.AnalysisId)" } | Where-Object { $_ -match '^[0-9a-fA-F-]{36}$' })
    $one = if (@($Analyses).Count -eq 1 -and $ids.Count -eq 1) { $ids[0] } else { '' }
    $subject = New-EpsMailSubject -Environment $cfg.Environment -What "Sign-in impact$(if ($Monitor) { " ($Monitor)" }): $(if ($PartialNote) { 'at least ' })$n impacted user(s) in $(@($Analyses).Count) policy(ies)" -Severity 'Warning'
    # MAI-01 (one layout): every body is New-EpsMailBody, built here, in the function that sends it
    # 2.1.121 walk-through (GUI rule 5): the page is named as the menu names it - "Sign-in impact" - everywhere in the mail
    # (the subject, the summary and the button)
    $mb = @{ Summary = "$(if ($PartialNote) { "$PartialNote. " })Sign-in impact found $(if ($PartialNote) { 'at least ' })$n user(s) a Conditional Access policy would block or challenge. Nothing was changed - Sign-in impact only reads."; Rows = $rows; Columns = @('Policy', 'State', 'Method', 'In scope', 'Impacted', 'Errors')
             WhatToDo = 'Open the Sign-in impact page for the users and the reason per user before changing the policy.'; ButtonText = $(if ($one) { 'Open the result' } else { 'Open Sign-in impact' }); Footer = @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; Version = $Version } }
    # 2.1.120 owner ticket ("it would be nie to show impacted users with less than 50 or a direct link to see
    # more"): the impacted users by name (display name + UPN) - every one below 50, else the first ones and, per policy, a
    # link straight to that result's impacted-users list (#ca/<analysis id> opens on the impacted users). The names are
    # tenant data: only recipients with a role in Entra Policy Suite (eps.WebAccess) get them; any other recipient gets the
    # mail as before (counts + link). Names that cannot be read, or roles that cannot be read = the mail as before.
    $holders = @(Get-EpsCaAlertRoleHolders -ConnectionString $ConnectionString)
    $withRole = @(@($cfg.Recipients) | Where-Object { "$_".Trim() -and $holders -contains "$_".Trim().ToLowerInvariant() })
    $noRole = @(@($cfg.Recipients) | Where-Object { "$_".Trim() -and $holders -notcontains "$_".Trim().ToLowerInvariant() })
    $usersHtml = ''
    if ($withRole.Count -and $ids.Count) {
        $take = if ($n -lt $script:EpsCaAlertUserListMax) { $script:EpsCaAlertUserListMax } else { $script:EpsCaAlertUserListFirst }
        $users = Get-EpsCaAlertImpactedUsers -ConnectionString $ConnectionString -AnalysisIds $ids -Top $take
        if ($null -ne $users) { $usersHtml = New-EpsCaAlertUsersHtml -Analyses $Analyses -Users @($users) -Total ([int]$n) }
    }
    $html = New-EpsMailBody @mb -ButtonPage $(if ($one) { "ca/$one" } else { 'ca' })
    # 2.1.142 MAIL-2 pts 1 + 2: each recipient's Notifications settings (Conditional Access findings on / off, the audience's button)
    if (-not $usersHtml) { return (Send-EpsMail -Config $cfg -Subject $subject -Html $html -PrefType 'ca' -Severity 'warning') }
    $htmlNames = New-EpsMailBody @mb -SummaryHtml $usersHtml -ButtonPage $(if ($one) { "ca/$one" } else { 'ca' })
    $results = @()
    if ($withRole.Count) { $c = $cfg.PSObject.Copy(); $c.Recipients = @($withRole); $results += , (Send-EpsMail -Config $c -Subject $subject -Html $htmlNames -PrefType 'ca' -Severity 'warning') }
    if ($noRole.Count) { $c = $cfg.PSObject.Copy(); $c.Recipients = @($noRole); $results += , (Send-EpsMail -Config $c -Subject $subject -Html $html -PrefType 'ca' -Severity 'warning') }
    # one mail per recipient group; the run counts as mailed only when every group got it (a failed group = sent again)
    @{ Sent = -not @($results | Where-Object { -not $_.Sent }).Count; Skipped = -not @($results | Where-Object { -not $_.Skipped }).Count; Reason = (@($results | ForEach-Object { "$($_.Reason)" }) -join '; ') }
}

# 2.1.120: below this many impacted users every one is named; at or above it the first ones + the list link
$script:EpsCaAlertUserListMax = 50
$script:EpsCaAlertUserListFirst = 20

function Get-EpsCaAlertRoleHolders {
    # the lower-case principals with a role in Entra Policy Suite (eps.WebAccess); @() when they cannot be read. Never throws.
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Principal FROM eps.WebAccess' | ForEach-Object { "$($_.Principal)".Trim().ToLowerInvariant() } | Where-Object { $_ }) } catch { @() }
}

function Get-EpsCaAlertImpactedUsers {
    # the first -Top impacted rows of the given analyses, in the analyses' order then the stored order: AnalysisId,
    # DisplayName, UserPrincipalName, IsSpn. $null when they cannot be read (the mail then goes as before). Never throws.
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$AnalysisIds = @(), [int]$Top = 50)
    $ids = @($AnalysisIds | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' })
    if (-not $ids.Count) { return @() }
    try {
        @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = [math]::Max(1, $Top); j = (ConvertTo-Json -InputObject @($ids) -Compress) } -Query @'
SELECT TOP (@t) CONVERT(NVARCHAR(36), r.AnalysisId) AS AnalysisId, r.DisplayName, r.UserPrincipalName, r.IsSpn
FROM eps.CaAnalysisResult r
JOIN OPENJSON(@j) j ON r.AnalysisId = TRY_CONVERT(UNIQUEIDENTIFIER, j.[value])
WHERE r.Impacted = 1
ORDER BY CONVERT(INT, j.[key]), r.Seq
'@)
    } catch { $null }
}

function New-EpsCaAlertUsersHtml {
    <# PURE. 2.1.120: the impacted users block of the analyzer mail (every value encoded). -Users: the rows read
       (AnalysisId, DisplayName, UserPrincipalName, IsSpn), -Total: the impacted count of the mail. Below
       $script:EpsCaAlertUserListMax every user is listed; at or above it the first $script:EpsCaAlertUserListFirst, then per
       policy a link to its whole impacted-users list (no web address known = the line names the page instead). '' = none. #>
    param([object[]]$Analyses = @(), [object[]]$Users = @(), [int]$Total = 0, [string]$WebUrl = $env:EPS_WEB_URL)
    $rows = @($Users | Where-Object { $_ })
    if (-not $rows.Count) { return '' }
    $cut = $Total -ge $script:EpsCaAlertUserListMax
    if ($cut) { $rows = @($rows | Select-Object -First $script:EpsCaAlertUserListFirst) } else { $rows = @($rows | Select-Object -First ($script:EpsCaAlertUserListMax - 1)) }
    $h = { param($s) [Net.WebUtility]::HtmlEncode("$s") }
    $name = @{}; foreach ($a in @($Analyses)) { $name["$($a.AnalysisId)".ToLowerInvariant()] = "$($a.DisplayName)" }
    $many = @($Analyses).Count -gt 1
    $td = 'border-bottom:1px solid #eee;padding:4px 10px'; $th = 'text-align:left;border-bottom:1px solid #ccc;padding:4px 10px'
    $sb = [Text.StringBuilder]::new()
    [void]$sb.Append("<p><b>$(if ($cut) { "The first $($rows.Count) of $Total impacted users" } else { 'The impacted users' })</b></p>")
    $thP = if ($many) { '<th style="' + $th + '">Policy</th>' } else { '' }
    [void]$sb.Append('<table style="border-collapse:collapse;font-size:13px;margin-bottom:12px"><tr>' + $thP + '<th style="' + $th + '">Display name</th><th style="' + $th + '">User principal name</th></tr>')
    foreach ($u in $rows) {
        $isSpn = $u.IsSpn -isnot [DBNull] -and [bool]$u.IsSpn
        $dn = if ($u.DisplayName -is [DBNull] -or -not "$($u.DisplayName)".Trim()) { '(no name)' } else { "$($u.DisplayName)" }
        $upn = if ($isSpn) { '(service principal)' } elseif ($u.UserPrincipalName -is [DBNull]) { '' } else { "$($u.UserPrincipalName)" }
        $tdP = if ($many) { '<td style="' + $td + '">' + (& $h $name[([string]$u.AnalysisId).ToLowerInvariant()]) + '</td>' } else { '' }
        [void]$sb.Append('<tr>' + $tdP + '<td style="' + $td + '">' + (& $h $dn) + '</td><td style="' + $td + '">' + (& $h $upn) + '</td></tr>')
    }
    [void]$sb.Append('</table>')
    if ($cut) {
        [void]$sb.Append('<p style="font-size:13px">See every impacted user:</p><ul style="font-size:13px">')
        foreach ($a in @($Analyses | Where-Object { [int]$_.Summary.Impacted -gt 0 -and "$($_.AnalysisId)" -match '^[0-9a-fA-F-]{36}$' })) {
            $link = Get-EpsMailLink -WebUrl $WebUrl -Page "ca/$($a.AnalysisId)"
            $txt = "$($a.DisplayName): all $([int]$a.Summary.Impacted) impacted users"
            [void]$sb.Append($(if ($link) { "<li><a href=""$(& $h $link)"" style=""color:#0969da"">$(& $h $txt)</a></li>" } else { "<li>$(& $h $txt) (Sign-in impact page)</li>" }))
        }
        [void]$sb.Append('</ul>')
    }
    $sb.ToString()
}

# ---- MAIL-RETRY (2.1.74, Invardia 2026-11-26): a failed impact mail is sent again --------------------------------------
# The run's own row (eps.Run, Job CAPolicyAnalyzer) carries AlertedAtUtc - set only on a successful send, or when the run is
# HANDLED without a mail (a run log line says why). The next cycle (the end of the next analyzer run, and the tick once an
# hour) sends an un-mailed run that impacted users again, unless (2.1.75 review L2):
#   superseded  a NEWER finished run of the same monitor exists - impacted or not, it is the current picture
#   given up    it ended more than 7 days ago (an ad-hoc run: 24 h) - counted for the heartbeat (Mail.alertsGivenUp)
#   handled     mail is off (Mail.Mode none: never queued - the run itself is marked at once), or its analyses are gone
#               (retention) - nothing left to send
# At most 200 un-mailed runs are read and 20 mails sent per cycle (review B).
# (review L3) a resend first CLAIMS the row (AlertClaimAtUtc, a claim older than 10 min is taken over), so two senders at
# the same time send one mail; a failed send clears the claim. The mail is rebuilt from the stored analyses, so it is the
# same mail; nothing of the mail is stored.
$script:EpsCaAlertGiveUpDays = 7
$script:EpsCaAlertAdHocGiveUpHours = 24
$script:EpsCaAlertGivenUpPrefix = 'alert given up:'

function Split-EpsCaAlertBacklog {
    # PURE. Un-mailed impacted runs (RunId, Monitor, EndedAtUtc, Newer = 1 when a newer finished run of the same monitor
    # exists) -> @{ Resend; Superseded; GivenUp } (in that order of precedence: superseded, then given up, then resend)
    param([object[]]$Rows = @(), [datetime]$NowUtc = [datetime]::UtcNow, [int]$Days = $script:EpsCaAlertGiveUpDays, [int]$AdHocHours = $script:EpsCaAlertAdHocGiveUpHours)
    $out = @{ Resend = [System.Collections.Generic.List[object]]::new(); Superseded = [System.Collections.Generic.List[object]]::new(); GivenUp = [System.Collections.Generic.List[object]]::new() }
    foreach ($r in @($Rows | Where-Object { $_ })) {
        $adhoc = $r.Monitor -is [DBNull] -or -not "$($r.Monitor)"
        $ended = if ($r.EndedAtUtc -and $r.EndedAtUtc -isnot [DBNull]) { [datetime]$r.EndedAtUtc } else { $NowUtc }
        if (-not $adhoc -and [int]"0$($r.Newer)" -gt 0) { $out.Superseded.Add($r) }
        elseif ($ended -le $NowUtc.AddDays(-$Days) -or ($adhoc -and $ended -le $NowUtc.AddHours(-$AdHocHours))) { $out.GivenUp.Add($r) }
        else { $out.Resend.Add($r) }
    }
    @{ Resend = @($out.Resend); Superseded = @($out.Superseded); GivenUp = @($out.GivenUp) }
}

function Get-EpsCaAlertRequest {
    # the recipients of a stored run, as the run had them: a monitor's own (its current definition), an ad-hoc request's own
    # (the request that started the run); none = the install's Mail.Recipients (as Send-EpsCaAnalyzerAlert does)
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Monitor, [guid]$RunId)
    $def = if ($Monitor) { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $Monitor } -Query 'SELECT Definition FROM eps.CaMonitor WHERE Name = @n' }
           else { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ r = $RunId } -Query "SELECT TOP (1) Scope FROM eps.JobRequest WHERE RunId = @r AND Job = N'CAPolicyAnalyzer'" }
    if ($null -eq $def -or $def -is [DBNull] -or -not "$def") { return @() }
    $v = try { ConvertTo-EpsCaRequest -Body ("$def" | ConvertFrom-Json) } catch { $null }
    if ($v -and $v.Ok) { @($v.Request.AlertTo) } else { @() }
}

function Set-EpsCaAlertHandled {
    # marks an un-mailed run as handled WITHOUT a mail (superseded / given up / mail off / analyses gone) + one run log line
    # saying so; the claim goes with it. Returns 1 when this call marked it, 0 when it was marked already.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [Parameter(Mandatory)][string]$Message)
    $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $RunId } -Query 'UPDATE eps.Run SET AlertedAtUtc = SYSUTCDATETIME(), AlertClaimAtUtc = NULL WHERE RunId = @r AND AlertedAtUtc IS NULL')
    if ($n) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $RunId; m = $Message } -Query "INSERT INTO eps.RunLog (RunId, Seq, Level, Message) SELECT @r, ISNULL(MAX(Seq), 0) + 1, N'Warning', @m FROM eps.RunLog WHERE RunId = @r") }
    $n
}

function Get-EpsCaAlertGivenUp {
    # the analyzer alerts given up in the last 7 days (their run log line): @{ GivenUp; OldestUtc } for the heartbeat; $null
    # when it cannot be read. Never throws.
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$Days = $script:EpsCaAlertGiveUpDays)
    try {
        $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = $Days; p = "$($script:EpsCaAlertGivenUpPrefix)%" } -Query "SELECT COUNT(DISTINCT l.RunId) AS GivenUp, MIN(l.AtUtc) AS OldestUtc FROM eps.RunLog l WHERE l.Level = N'Warning' AND l.Message LIKE @p AND l.AtUtc > DATEADD(DAY, -@d, SYSUTCDATETIME())")[0]
        @{ GivenUp = [int]$row.GivenUp; OldestUtc = $(if ($row.OldestUtc -is [DBNull]) { $null } else { $row.OldestUtc }) }
    } catch { $null }
}

function Invoke-EpsCaAlertResend {
    <#
      The next cycle's resend (see above). -Monitor: only that monitor's runs (the end of an analyzer run); none = every
      monitor (the tick). -SkipRunId: a run whose send just failed is not tried again in the same breath (it stays unmarked).
      Never throws. Returns @{ Resent; Failed; Skipped; Superseded; GivenUp; Handled; Claimed; Lines } (Claimed = left to another sender;
      Skipped = held by the alert level or switched off by every recipient: not mailed, so not marked - and never counted as given up).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Monitor, [guid]$SkipRunId = [guid]::Empty, [string]$Version = '2.0.0', [datetime]$NowUtc = [datetime]::UtcNow)
    $out = @{ Resent = 0; Failed = 0; Skipped = 0; Superseded = 0; GivenUp = 0; Handled = 0; Claimed = 0; Lines = [System.Collections.Generic.List[string]]::new() }
    try {
        $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ m = $(if ($Monitor) { $Monitor } else { [DBNull]::Value }) } -Query @'
SELECT TOP (200) r.RunId, r.StartedAtUtc, r.EndedAtUtc, r.SummaryJson, r.Monitor,
       CASE WHEN r.Monitor IS NOT NULL AND EXISTS (
           SELECT 1 FROM eps.Run n
           WHERE n.Job = N'CAPolicyAnalyzer' AND n.EndedAtUtc IS NOT NULL AND n.Status IN (N'Succeeded', N'PartlyFailed')
             AND n.StartedAtUtc > r.StartedAtUtc AND JSON_VALUE(n.Scope, '$.monitor') = r.Monitor) THEN 1 ELSE 0 END AS Newer
FROM (SELECT RunId, StartedAtUtc, EndedAtUtc, SummaryJson, JSON_VALUE(Scope, '$.monitor') AS Monitor
      FROM eps.Run
      WHERE Job = N'CAPolicyAnalyzer' AND EndedAtUtc IS NOT NULL AND Status IN (N'Succeeded', N'PartlyFailed') AND Planned > 0 AND AlertedAtUtc IS NULL) r
WHERE (@m IS NULL OR r.Monitor = @m)
ORDER BY r.StartedAtUtc
'@)
    } catch { $out.Lines.Add("the un-mailed analyzer alerts could not be read: $($_.Exception.Message)"); return $out }
    if (-not $rows.Count) { return $out }
    $b = Split-EpsCaAlertBacklog -Rows $rows -NowUtc $NowUtc
    $who = { param($r) if ($r.Monitor -is [DBNull] -or -not "$($r.Monitor)") { 'this request' } else { "monitor $($r.Monitor)" } }
    $mark = { param($r, $msg, $key, $line)
        try { if (Set-EpsCaAlertHandled -ConnectionString $ConnectionString -RunId ([guid]$r.RunId) -Message $msg) { $out[$key]++ }; $out.Lines.Add("analyzer alert of run $($r.RunId) ($(& $who $r)): $line") }
        catch { $out.Lines.Add("analyzer alert of run $($r.RunId): could not be marked ($line): $($_.Exception.Message)") } }
    foreach ($s in $b.Superseded) { & $mark $s "alert superseded: a newer finished run of $(& $who $s) is the current picture - this run's mail was not sent and is not sent again" 'Superseded' 'superseded by a newer finished run - not sent' }
    foreach ($s in $b.GivenUp) {
        $held = try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ r = [guid]"$($s.RunId)" } -Query "SELECT COUNT(*) FROM eps.RunLog WHERE RunId = @r AND Message LIKE N'alert not mailed: %'") } catch { 0 }
        if ($held) { & $mark $s 'alert handled: nobody wanted this mail (the alert level or the Notifications page) - it is not tried again' 'Handled' 'nobody wanted this mail - handled, not sent'; continue }
        & $mark $s "$($script:EpsCaAlertGivenUpPrefix) this run's mail could not be sent within $(if ($s.Monitor -is [DBNull] -or -not "$($s.Monitor)") { "$($script:EpsCaAlertAdHocGiveUpHours) hours (an ad-hoc run)" } else { "$($script:EpsCaAlertGiveUpDays) days" }) - it is not sent again" 'GivenUp' 'given up - not sent' }
    # review B: at most 20 mails per cycle (the oldest of the 200 rows read first; the next cycle takes the rest)
    # 2.1.75 review B H1: the runs to send again - the backlog's Resend list, without the run whose send just failed, at most 20
    $live = @($b.Resend | Where-Object { $_ -and [guid]"$($_.RunId)" -ne $SkipRunId } | Select-Object -First 20)
    if (-not $live.Count) { return $out }
    $mode = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.Setting WHERE Name = N'Mail.Mode'")" } catch { '?' }
    if ($mode -in '', 'none') {   # not set = none (Get-EpsMailConfig's default); an unreadable setting is NOT taken as off
        foreach ($x in $live) { & $mark $x 'alert handled: mail is off - this run''s mail is not sent' 'Handled' 'mail is off - handled, not sent' }
        return $out
    }
    foreach ($x in $live) {
        $mon = if ($x.Monitor -is [DBNull]) { '' } else { "$($x.Monitor)" }
        $rid = [guid]$x.RunId
        try {
            # L3: claim first - another sender at the same time (the tick, the end of a monitor run) finds the row claimed
            $got = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $rid } -Query 'UPDATE eps.Run SET AlertClaimAtUtc = SYSUTCDATETIME() WHERE RunId = @r AND AlertedAtUtc IS NULL AND (AlertClaimAtUtc IS NULL OR AlertClaimAtUtc < DATEADD(MINUTE, -10, SYSUTCDATETIME()))')
            if ($got -ne 1) { $out.Claimed++; $out.Lines.Add("analyzer alert of run $rid`: another sender has it - not sent here"); continue }
            $an = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = $rid } -Query 'SELECT AnalysisId, DisplayName, PolicyState, Mode, InScope, Impacted, Errors FROM eps.CaAnalysis WHERE RunId = @r AND Impacted > 0 ORDER BY CreatedAtUtc, AnalysisId' |
                ForEach-Object { [pscustomobject]@{ AnalysisId = "$($_.AnalysisId)"; DisplayName = "$($_.DisplayName)"; State = $(if ($_.PolicyState -is [DBNull]) { '' } else { "$($_.PolicyState)" }); Mode = "$($_.Mode)"; Summary = @{ InScope = [int]$_.InScope; Impacted = [int]$_.Impacted; Errors = [int]$_.Errors } } })
            if (-not $an.Count) { & $mark $x 'alert handled: the analyses of this run are gone (retention) - nothing left to send' 'Handled' 'its analyses are gone - handled, not sent'; continue }
            $note = ''; if ($x.SummaryJson -isnot [DBNull] -and "$($x.SummaryJson)") { try { $note = "$((("$($x.SummaryJson)") | ConvertFrom-Json).AlertNote)" } catch { $note = '' } }
            $to = @(Get-EpsCaAlertRequest -ConnectionString $ConnectionString -Monitor $mon -RunId $rid)
            $mail = Send-EpsCaAnalyzerAlert -ConnectionString $ConnectionString -Analyses $an -Version $Version -Recipients $to -Monitor $mon -PartialNote $note
            if ($mail.Sent -and -not $mail.Skipped) {
                [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $rid } -Query 'UPDATE eps.Run SET AlertedAtUtc = SYSUTCDATETIME(), AlertClaimAtUtc = NULL WHERE RunId = @r')
                $out.Resent++
            } else {
                [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $rid } -Query 'UPDATE eps.Run SET AlertClaimAtUtc = NULL WHERE RunId = @r AND AlertedAtUtc IS NULL')
                if ($mail.Skipped) {
                    $out.Skipped++
                    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $rid; m = "alert not mailed: $($mail.Reason)" } -Query "INSERT INTO eps.RunLog (RunId, Seq, Level, Message) SELECT @r, (SELECT ISNULL(MAX(Seq), 0) + 1 FROM eps.RunLog WHERE RunId = @r), N'Info', LEFT(@m, 1000) WHERE NOT EXISTS (SELECT 1 FROM eps.RunLog WHERE RunId = @r AND Message LIKE N'alert not mailed: %')")
                } else { $out.Failed++ }
            }
            $out.Lines.Add("analyzer alert of run $rid$(if ($mon) { " (monitor $mon)" }) sent again: $(if ($mail.Skipped) { $mail.Reason } elseif ($mail.Sent) { 'mailed' } else { 'NOT mailed - ' + $mail.Reason })")
        } catch {
            $out.Failed++; $out.Lines.Add("analyzer alert of run $rid`: the resend failed: $($_.Exception.Message)")
            try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $rid } -Query 'UPDATE eps.Run SET AlertClaimAtUtc = NULL WHERE RunId = @r AND AlertedAtUtc IS NULL') } catch { }
        }
    }
    $out
}

# ---- SQL --------------------------------------------------------------------------------------------------------------
function Save-EpsCaPolicyList {
    # the tenant's policies as last read (the GUI picks from it - the web app never calls Graph)
    # + the whole body and the engine's read-only review of it (-Reviews: "<id>" -> Get-EpsCaReview), schema v12
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Policies = @(), [hashtable]$Reviews = @{})
    # GRAPH-BETA-1 (2.1.150): before the first read on beta replaces the bodies read on v1.0, the stored records are taken over ONCE
    # (Invoke-EpsCaBetaTakeover) - it never stops the read
    if (@($Policies).Count -and (Get-Command Invoke-EpsCaBetaTakeover -ErrorAction SilentlyContinue)) {
        try { [void](Invoke-EpsCaBetaTakeover -ConnectionString $ConnectionString -Policies @($Policies) -Log { param($l, $m) Write-Host "[$l] $m" }) }
        catch { Write-Warning "the stored Conditional Access records could not be taken over to Graph beta this run (tried again at the next read): $((("$($_.Exception.Message)") -split "`n")[0])" }
    }
    $nowIso =[datetime]::UtcNow.ToString('o')   # TRUST-1 point 2: each review carries WHEN it was made (a kept one shows its date)
    $iso = { param($d) if ($d -is [datetime]) { $d.ToUniversalTime().ToString('o') } elseif ($d -is [datetimeoffset]) { $d.UtcDateTime.ToString('o') } else { [string]$d } }
    $json = ConvertTo-Json -InputObject @($Policies | ForEach-Object { $rv = $Reviews["$($_.id)".ToLowerInvariant()]
        @{ id = [string]$_.id; name = [string]$_.displayName; state = [string]$_.state; modified = (& $iso $(if ($_.modifiedDateTime) { $_.modifiedDateTime } else { $_.createdDateTime }))
           body = ($_ | ConvertTo-Json -Compress -Depth 20); review = $(if ($rv) { $rh = ($rv | ConvertTo-Json -Compress -Depth 20) | ConvertFrom-Json -AsHashtable -Depth 20; $rh.reviewedAtUtc = $nowIso; $rh | ConvertTo-Json -Compress -Depth 20 }) } }) -Compress -Depth 4
    if (-not @($Policies).Count) { $json = '[]' }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $json } -Query @'
SET XACT_ABORT ON;
BEGIN TRAN;
-- TRUST-1 point 2 (2.1.15): a policy with NO review this run (its review failed) keeps its last review - only while its
-- body is the same as when that review was made (a changed policy is never described by an old review)
DECLARE @old TABLE (PolicyId UNIQUEIDENTIFIER PRIMARY KEY, BodyJson NVARCHAR(MAX), ReviewJson NVARCHAR(MAX));
INSERT INTO @old (PolicyId, BodyJson, ReviewJson) SELECT PolicyId, BodyJson, ReviewJson FROM eps.CaPolicy;
DELETE FROM eps.CaPolicy;
INSERT INTO eps.CaPolicy (PolicyId, DisplayName, State, ModifiedAtUtc, BodyJson, ReviewJson)
SELECT CAST(x.id AS UNIQUEIDENTIFIER), x.name, x.state, TRY_CAST(x.modified AS DATETIMEOFFSET), x.body,
       COALESCE(x.review, CASE WHEN o.BodyJson = x.body COLLATE Latin1_General_BIN2 THEN o.ReviewJson END)   -- exact (not the collation's case / trailing-space rules)
FROM OPENJSON(@j) WITH (id NVARCHAR(64) '$.id', name NVARCHAR(256) '$.name', state NVARCHAR(60) '$.state', modified NVARCHAR(64) '$.modified',
                        body NVARCHAR(MAX) '$.body', review NVARCHAR(MAX) '$.review') AS x   -- JSON_VALUE stops at 4,000 characters
LEFT JOIN @old o ON o.PolicyId = CAST(x.id AS UNIQUEIDENTIFIER);
COMMIT;
'@)
}

function Save-EpsCaAnalysis {
    param([Parameter(Mandatory)][string]$ConnectionString, [guid]$RunId, [Parameter(Mandatory)]$Policy, [string]$Mode, $WindowStart, $WindowEnd, [Parameter(Mandatory)]$Summary, [object[]]$Records = @(), $Conditions, [string[]]$Unresolved = @(), [string[]]$Warnings = @(), [string]$Monitor)
    $aid = [guid]::NewGuid()
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ a = $aid; r = $RunId; p = [guid][string]$Policy.id; n = [string]$Policy.displayName; s = [string]$Policy.state; m = $Mode
        ws = $WindowStart; we = $WindowEnd; i = [int]$Summary.InScope; im = [int]$Summary.Impacted; ni = [int]$Summary.NotImpacted; e = [int]$Summary.Errors
        c = $(if ($Conditions) { $Conditions | ConvertTo-Json -Compress -Depth 5 }); u = $(if ($Unresolved) { $Unresolved | ConvertTo-Json -Compress -AsArray }); w = $(if ($Warnings) { @($Warnings) | ConvertTo-Json -Compress -AsArray })
        b = ($Summary.ByClass | ConvertTo-Json -Compress); mo = $(if ($Monitor) { $Monitor }) } -Query @'
INSERT INTO eps.CaAnalysis (AnalysisId, RunId, PolicyId, DisplayName, PolicyState, Mode, WindowStartUtc, WindowEndUtc, InScope, Impacted, NotImpacted, Errors, ByClassJson, ConditionsJson, UnresolvedJson, WarningsJson, Monitor)
VALUES (@a, @r, @p, @n, @s, @m, @ws, @we, @i, @im, @ni, @e, @b, @c, @u, @w, @mo)
'@)
    if (-not @($Records).Count) { return $aid }
    $t = [System.Data.DataTable]::new()
    $cols = [ordered]@{ AnalysisId = [guid]; Seq = [int]; UserId = [string]; UserPrincipalName = [string]; DisplayName = [string]; IsSpn = [bool]; Classification = [string]; Impacted = [bool]; Reason = [string]
        GrantControls = [string]; SessionControls = [string]; LastSignInUtc = [datetime]; Country = [string]; City = [string]; IPAddress = [string]; DeviceOS = [string]; Browser = [string]; ClientApp = [string]
        Application = [string]; RiskLevel = [string]; RiskState = [string]; CAResult = [string]; FailureReason = [string]; SignInCount = [int]; CountriesSeen = [string]; DistinctIPCount = [int] }
    foreach ($k in $cols.Keys) { [void]$t.Columns.Add($k, $cols[$k]) }
    $seq = 0
    foreach ($r in $Records) {
        $seq++; $row = $t.NewRow(); $row.AnalysisId = $aid; $row.Seq = $seq
        foreach ($k in @($cols.Keys | Select-Object -Skip 2)) { $v = $r.$k; $row[$k] = if ($null -eq $v -or "$v" -eq '' -or ($v -is [datetime] -and $v -eq [datetime]::MinValue)) { [DBNull]::Value } elseif ($cols[$k] -eq [string]) { $s = [string]$v; if ($s.Length -gt 1000) { $s.Substring(0, 1000) } else { $s } } else { $v } }
        $t.Rows.Add($row)
    }
    $conn = New-EpsSqlConnection -ConnectionString $ConnectionString
    try {
        Open-EpsSqlConnection $conn
        $bc = (($conn.GetType().FullName -replace 'SqlConnection$', 'SqlBulkCopy') -as [type])::new($conn); $bc.DestinationTableName = 'eps.CaAnalysisResult'; $bc.BatchSize = (Get-EpsShrunkSize -Base 5000 -Min 100); $bc.BulkCopyTimeout = 600
        foreach ($c in $t.Columns) { [void]$bc.ColumnMappings.Add($c.ColumnName, $c.ColumnName) }
        $bc.WriteToServer($t)
    } finally { $conn.Dispose() }
    $aid
}

function ConvertTo-EpsCaAnalysisHtml {
    # V1-PARITY P13 (v1's -OutputFormats HTML): one analysis as a self-contained HTML page - the summary, then a table of
    # every user (the impacted first). Every value is encoded; no script, no outside file. Pure.
    param([Parameter(Mandatory)]$Analysis, [object[]]$Rows = @(), [Parameter(Mandatory)][string[]]$Columns)
    $h = { param($s) [Net.WebUtility]::HtmlEncode("$s") }
    $sb = [Text.StringBuilder]::new()
    [void]$sb.Append('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>')
    [void]$sb.Append((& $h "CA Policy Analyzer - $($Analysis.DisplayName)")).Append('</title><style>body{font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#1b1b1b;margin:16px}h1{font-size:18px}table{border-collapse:collapse}th,td{border-bottom:1px solid #ddd;padding:3px 8px;text-align:left;vertical-align:top}th{background:#f3f3f3;position:sticky;top:0}tr.imp td{background:#fff1f0}.meta td{border:0;padding:1px 8px}</style></head><body>')
    [void]$sb.Append('<h1>').Append((& $h "CA Policy Analyzer: $($Analysis.DisplayName)")).Append('</h1><table class="meta">')
    $win = if ($Analysis.WindowStartUtc) { "$(([datetime]$Analysis.WindowStartUtc).ToString('yyyy-MM-dd HH:mm')) - $(([datetime]$Analysis.WindowEndUtc).ToString('yyyy-MM-dd HH:mm')) UTC" } else { '' }
    foreach ($kv in @(@('Policy state', $Analysis.PolicyState), @('Method', $(if ($Analysis.Mode -eq 'WhatIf') { 'predicted (What-If)' } else { 'observed (sign-in logs)' })), @('Window', $win),
                      @('In scope', $Analysis.InScope), @('Impacted', $Analysis.Impacted), @('Not impacted', $Analysis.NotImpacted), @('Errors', $Analysis.Errors), @('Analysed', $(if ($Analysis.CreatedAtUtc) { ([datetime]$Analysis.CreatedAtUtc).ToString('yyyy-MM-dd HH:mm') + ' UTC' })))) {
        if ("$($kv[1])" -ne '') { [void]$sb.Append('<tr><td><b>').Append((& $h $kv[0])).Append('</b></td><td>').Append((& $h $kv[1])).Append('</td></tr>') }
    }
    [void]$sb.Append('</table><p>Read only: the analyzer changes nothing.</p><table><tr>')
    foreach ($c in $Columns) { [void]$sb.Append('<th>').Append((& $h $c)).Append('</th>') }
    [void]$sb.Append('</tr>')
    foreach ($r in $Rows) {
        [void]$sb.Append($(if ($r.Impacted) { '<tr class="imp">' } else { '<tr>' }))
        foreach ($c in $Columns) { $v = $r.$c; if ($v -is [datetime]) { $v = $v.ToString('yyyy-MM-dd HH:mm') }; [void]$sb.Append('<td>').Append((& $h $v)).Append('</td>') }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</table></body></html>')
    $sb.ToString()
}

function ConvertTo-EpsCaRequest {
    # a request from the GUI / a saved monitor -> the analyzer's request, validated: @{ Ok; Request; Error }
    param($Body)
    $s = { param($v) @(@($v) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
    # @(...) around each: a script block that returns an EMPTY array returns $null
    $ids = @(& $s $Body.policyIds); $names = @(& $s $Body.policyNames); $pre = @(& $s $Body.policyPrefixes); $pat = @(& $s $Body.policyPatterns); $per = @(& $s $Body.personas)
    # the monitor's own "left out" policies (CA-LIMITS): ids only, at most 500; they never count as a selection
    $exc = @(& $s $Body.excludePolicyIds | Select-Object -Unique)
    if ($exc.Count -gt 500) { return @{ Ok = $false; Error = 'at most 500 left-out policies' } }
    foreach ($x in $exc) { if ($x -notmatch $script:EpsCaGuid) { return @{ Ok = $false; Error = "excludePolicyIds: '$x' is not a policy id" } } }
    # V1-PARITY P13: policy numbers and ranges (6,200-249) and a state filter, as v1's Test-Policies-by-SigninLogs.ps1
    $nums = @()
    if ("$($Body.policyNumbers)".Trim()) {
        if ("$($Body.policyNumbers)".Length -gt 500) { return @{ Ok = $false; Error = 'policyNumbers: at most 500 characters' } }
        $nr = ConvertFrom-EpsCaNumberRanges "$($Body.policyNumbers)"; if ($nr.Error) { return @{ Ok = $false; Error = "policyNumbers: $($nr.Error)" } }; $nums = @($nr.Numbers)
    }
    $states = @(& $s $Body.policyStates | Select-Object -Unique)
    foreach ($x in $states) { if ($x -notin $script:EpsCaPolicyStates) { return @{ Ok = $false; Error = "policyStates: '$x' is not one of $($script:EpsCaPolicyStates -join ', ')" } } }
    $all = @($ids + $names + $pre + $pat + $per)
    if (-not $all.Count -and -not $nums.Count -and -not $Body.listOnly) { return @{ Ok = $false; Error = 'name at least one policy (an id, an exact name, a persona, a prefix such as CA006 or CA2, a wildcard such as CA2*, or policy numbers such as 6,200-249)' } }
    if ($all.Count -gt 200) { return @{ Ok = $false; Error = 'at most 200 policy names in one run' } }
    foreach ($x in $all) { if ($x -match '[\u0000-\u001f]' -or $x.Length -gt 256) { return @{ Ok = $false; Error = 'a policy name has a control character or is too long' } } }
    foreach ($x in $pat) { if ($x -match '^[*?]*$') { return @{ Ok = $false; Error = "'$x' would match every policy - name a series, e.g. CA2*" } } }
    $slice = 0; if ($null -ne $Body.sliceHours -and "$($Body.sliceHours)" -ne '') { if (-not [int]::TryParse("$($Body.sliceHours)", [ref]$slice) -or $slice -lt 0 -or $slice -gt 168) { return @{ Ok = $false; Error = 'sliceHours: 0 (one pass) to 168' } } }
    foreach ($x in $ids) { if ($x -notmatch $script:EpsCaGuid) { return @{ Ok = $false; Error = "'$x' is not a policy id" } } }
    # WhatIf is PARKED (owner 2026-10-30: "whatif mode is not really used today ... so maybe we skip the whatif. park it for now"):
    # its code stays, it is not offered - only SignInLogs is taken
    $mode = if ("$($Body.mode)" -in '', 'SignInLogs') { 'SignInLogs' } elseif ("$($Body.mode)" -eq 'WhatIf') { return @{ Ok = $false; Error = 'the What-If mode is parked for now - analyse the sign-in logs (put the policy in report-only first)' } } else { return @{ Ok = $false; Error = 'mode is SignInLogs' } }
    $h = 24; if ($null -ne $Body.lookbackHours -and "$($Body.lookbackHours)" -ne '') { if (-not [int]::TryParse("$($Body.lookbackHours)", [ref]$h) -or $h -lt 1 -or $h -gt 720) { return @{ Ok = $false; Error = 'lookbackHours: 1 to 720 (30 days, the sign-in log retention)' } } }
    # V1-PARITY P13 (v1's -StartTime / -EndTime): a fixed window, both ends in UTC, inside the last 30 days, start before end
    $ws = $null; $we = $null
    if ("$($Body.windowStart)" -or "$($Body.windowEnd)") {
        $p1 = [datetimeoffset]::MinValue; $p2 = [datetimeoffset]::MinValue; $inv = [Globalization.CultureInfo]::InvariantCulture; $st = [Globalization.DateTimeStyles]::AssumeUniversal
        $t1 = if ($Body.windowStart -is [datetime]) { $Body.windowStart.ToUniversalTime().ToString('o') } else { "$($Body.windowStart)" }
        $t2 = if ($Body.windowEnd -is [datetime]) { $Body.windowEnd.ToUniversalTime().ToString('o') } else { "$($Body.windowEnd)" }
        if (-not [datetimeoffset]::TryParse($t1, $inv, $st, [ref]$p1) -or -not [datetimeoffset]::TryParse($t2, $inv, $st, [ref]$p2)) { return @{ Ok = $false; Error = 'windowStart and windowEnd: both, as dates and times (UTC)' } }
        $ws = $p1.UtcDateTime; $we = $p2.UtcDateTime; $now = [datetime]::UtcNow
        if ($ws -ge $we) { return @{ Ok = $false; Error = 'windowStart must be before windowEnd' } }
        if ($we -gt $now.AddMinutes(5)) { return @{ Ok = $false; Error = 'windowEnd is in the future' } }
        if ($ws -lt $now.AddDays(-30)) { return @{ Ok = $false; Error = 'windowStart: at most 30 days back (the sign-in log retention)' } }
    }
    # v1's -MaxSignIns: at most that many sign-ins in all (0 or empty = every sign-in of the window)
    $cap = 0; if ($null -ne $Body.maxSignIns -and "$($Body.maxSignIns)" -ne '') { if (-not [int]::TryParse("$($Body.maxSignIns)", [ref]$cap) -or $cap -lt 0 -or $cap -gt 5000000) { return @{ Ok = $false; Error = 'maxSignIns: 0 (no cap) to 5,000,000' } } }
    # the monitor's own alert recipients (mail addresses, at most 20); none = the install's Mail.Recipients
    $to = @(& $s $Body.alertTo)
    if ($to.Count -gt 20) { return @{ Ok = $false; Error = 'at most 20 alert recipients' } }
    foreach ($x in $to) { if ($x -notmatch '^[^@\s<>"'',;]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$') { return @{ Ok = $false; Error = "'$x' is not a mail address" } } }
    $sim = @{}
    if ($Body.simulate) {
        $allowed = @{ country = '^[A-Za-z]{2}$'; ipAddress = '^[0-9a-fA-F:.]{3,45}$'; devicePlatform = '^(android|iOS|windows|windowsPhone|macOS|linux|all)$'; clientAppType = '^(browser|mobileAppsAndDesktopClients)$'
                      signInRiskLevel = '^(none|low|medium|high)$'; userRiskLevel = '^(none|low|medium|high)$'; insiderRiskLevel = '^(minor|moderate|elevated)$'; authenticationFlow = '^(deviceCodeFlow|authenticationTransfer)$' }
        foreach ($p in $Body.simulate.PSObject.Properties) {
            if ($p.Name -eq 'deviceCompliant') { if ($null -ne $p.Value) { $sim.deviceCompliant = [bool]$p.Value }; continue }
            if ($p.Name -eq 'applicationIds') { $a = & $s $p.Value; if (@($a | Where-Object { $_ -notmatch $script:EpsCaGuid }).Count) { return @{ Ok = $false; Error = 'simulate.applicationIds: application ids (GUIDs) only' } }; $sim.applicationIds = $a; continue }
            if (-not $allowed.ContainsKey($p.Name)) { return @{ Ok = $false; Error = "simulate.$($p.Name) is not a scenario field" } }
            if ("$($p.Value)" -and "$($p.Value)" -notmatch $allowed[$p.Name]) { return @{ Ok = $false; Error = "simulate.$($p.Name) '$($p.Value)' is not valid" } }
            if ("$($p.Value)") { $sim[$p.Name] = "$($p.Value)" }
        }
    }
    @{ Ok = $true; Request = @{ Policies = @{ Ids = $ids; Names = $names; Prefixes = $pre; Patterns = $pat; Personas = $per; Excludes = $exc; Numbers = $nums; States = $states }; Mode = $mode; LookbackHours = $h; SliceHours = $slice
                                WindowStart = $ws; WindowEnd = $we; MaxSignIns = $cap
                                IncludeGuests = [bool]$Body.includeGuests; IncludeDisabled = [bool]$Body.includeDisabled
                                IncludeNonInteractive = [bool]$Body.includeNonInteractive; Simulate = $sim; ListOnly = [bool]$Body.listOnly; AlertTo = $to } }
}
