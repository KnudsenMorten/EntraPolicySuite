# EntraPolicySuite -- CUSTOMER-TRUST-LAYER-1 (framework, owner 2026-12-09): a private install may trust the customer's own CA
# certificates (their TLS inspection), as a layer OUTSIDE the image. Owner: "this is an optional security option that must be
# opt-in with support to onboard thrugh the support app + cmdlets during setup" / "no gui option, but info and alerts should be
# shown in gui. we must also get warnings when the cert expire" / "scipt name is fine" (Set-EpsCustomerTrustCa.ps1).
#
# EPS's thin layer over Invardia's shared helper (engine/_shared/vendor/customer-trust/, vendored byte for byte - never edited
# here; a new helper VERSION replaces that folder whole):
#   * the install setting  = the env EPS_CustomerTrust = on on the update job (set / cleared only by Set-EpsCustomerTrustCa.ps1,
#     kept by an install re-run like the image clean-up switch); the bundle = the Key Vault item customer-trust-ca in the
#     install's OWN vault, written by the same script
#   * the layer            = Update-CustomerTrustTemplate on every job (a Key Vault reference read by the job's own identity -
#     only the identities eps-rights.json lists) and on the web app as a VALUE (see $script:EpsCustomerTrustWebApp); env route
#     only (SSL_CERT_DIR=/etc/ssl/certs:/mnt/customer-trust - proven by SI for pwsh 7.6 / .NET 10; no sh entrypoint); each write
#     read back; the switch is read again from ARM just before every write
#   * OFF = nothing is written while nothing carries the layer (the install's bodies are byte-identical); a leftover reference
#     (the switch off, a job still carrying it) is taken off by the updater
#   * the heartbeat field  = TrustLayer from Get-CustomerTrustHeartbeat (never the PEM), stored in eps.UplinkState 'trust.layer'
#     by the updater and refreshed hourly by the support link from its own mount (EPS-Uplink.ps1)
#   * 2.1.115, helper 1.0.4 / framework v5 (points 6, 13-16): the UPDATE job carries the layer by the VALUE route like the web app
#     (no Key Vault reference on it, so it always starts and can heal); it reads the bundle from the vault at run time (the
#     engine identity's existing item right) and classifies that read (Get-CustomerTrustReadState): unreadable = NOTHING is
#     changed anywhere and the block says state 'unreadable' + reason; absent = the layer is taken off (with the removal marker
#     <eps>-customer-trust-removed on the vault: a readable off; without it: "deleted outside setup", what was really removed is
#     said, rightsRemoved false); a value byte-identical to the stored one is carried as-is, an expired certificate never blocks
#     it. -Remove writes the marker, a new setup clears it.
# REST only (Invoke-EpsArm), no module. Dot-sourced by EPS-Install.ps1 (the installer, the updater, the setup scripts) and by
# the engine's jobs (job-entry.ps1).

. (Join-Path $PSScriptRoot 'EPS-ArmList.ps1')   # 2.1.125: Get-EpsArmList - every page of an ARM list
. (Join-Path $PSScriptRoot 'vendor/customer-trust/CustomerTrust.ps1')
. (Join-Path $PSScriptRoot 'EPS-CustomerTrustText.ps1')   # 2.1.115: the shared text set, word for word (CT-SCRIPT / CT-MAIL / CT-GUI / CT-NET)

$script:EpsCustomerTrustSwitch = 'EPS_CustomerTrust'        # the install setting: an env var on the update job; 'on' = the layer is on
$script:EpsCustomerTrustStateName = 'trust.layer'           # eps.UplinkState: the TrustLayer block as last read
$script:EpsCustomerTrustEverName = 'trust.layer.ever'       # eps.UplinkState: '1' once the update job ran with the switch on (never cleared)
$script:EpsCustomerTrustConvergeName = 'trust.layer.converge'   # eps.UplinkState: when the update job last read the apps / jobs (ISO UTC)
$script:EpsCustomerTrustKvApi = '2023-07-01'                # Microsoft.KeyVault (ARM control plane: the vault may be private)
$script:EpsCustomerTrustRoute = 'Env'                       # no native libssl caller in EPS's image: the env route only
$script:EpsCustomerTrustProduct = 'EntraPolicySuite'        # only apps / jobs tagged product = this are ever touched
# 2.1.119 (Invardia's ruling, framework PRIVATE-SUPPORT-READ-1 point 3): the support query job is EXEMPT - its read identity holds NO
# Key Vault right and its one POST goes to invardia.com through the platform CA only; it is never a target (no reference, no mount)
$script:EpsCustomerTrustExempt = [ordered]@{ 'caj-eps-support-query' = 'exempt: posts via the platform CA only' }
$script:EpsCustomerTrustRightsFile = Join-Path (Split-Path -Parent $PSScriptRoot) 'rights/eps-rights.json'
# The web app's identity (id-eps-web) is internet-facing: Key Vault Secrets User on it is a Never role (framework
# SECURITY-BASELINE-1 point 4, Get-EpsNeverRightFindings). The web app DOES call out through TLS (Microsoft's sign-in keys at
# login.microsoftonline.com, the wake queue), so it needs the bundle too: Invardia's ruling 2026-12-09 = the VALUE route - a
# Container Apps setting holding the CHECKED bundle (Test-CustomerTrustPem's NormalizedPem: public CA certificates only),
# written by the update job (from its own mount) and by the setup script, mounted the same way. No Key Vault reference and no
# right on the web identity. EPS_CUSTOMER_TRUST_SHA256 on its containers says which bundle it holds, so a renewed bundle is put
# in on the next run. $false = the web app is left as it is (reported as not mounted, never hidden).
$script:EpsCustomerTrustWebApp = $true
$script:EpsCustomerTrustHashEnv = 'EPS_CUSTOMER_TRUST_SHA256'
$script:EpsCustomerTrustProductCode = 'eps'                # v5 point 16: the removal marker is eps-customer-trust-removed
$script:EpsCustomerTrustKvDataApi = '7.4'                  # the Key Vault data plane (the updater's read of the bundle)

# 2.1.143 (security release; framework v6 point 10, Invardia 2026-12-15, asked by EPS): the shared IMAGE-UPDATE job takes the bundle
# by VALUE too, like the web app and the update job - its identity (id-eps-updater) gets NO new right. The value is the checked bundle,
# read back by SHA-256 against the vault's copy (listSecrets) after each change, and refreshed by the update job in the same pass as
# the web app. Its install key stays a Key Vault reference (only the one customer-trust-ca item is a value). EPS only wires the job
# (Invardia's shared job, EPS-ImageUpdate.ps1); the name is the job's fixed name there ($script:EpsIu.Job).
$script:EpsCustomerTrustValueJobs = @('caj-eps-image-patch')

function Get-EpsCustomerTrustUpdateJobName {
    # PURE. The install's update job (named per install, Names.UpdateJob) - it carries the layer by the VALUE route (v4 point 13)
    param([Parameter(Mandatory)]$Names)
    Get-EpsAcaJobResourceName -Names $Names -Key "$(@(Get-EpsDefaultJobSchedule | Where-Object Job -eq 'Update')[0].AcaJobName)"
}

function Test-EpsCustomerTrustValueTarget {
    # PURE. The web app, the update job and (2.1.143, v6 point 10) the image-update job hold the bundle as their OWN value (no Key
    # Vault reference for it); every other job reads it by reference
    param([Parameter(Mandatory)][hashtable]$Target)
    $Target.Kind -eq 'app' -or "$($Target.Route)" -eq 'Value'
}

function Get-EpsCustomerTrustSwitch {
    # PURE. The install setting on the update job (its ARM body): 'on' when a container carries EPS_CustomerTrust = on, else $null
    param($Job)
    $v = @(@($Job.properties.template.containers | ForEach-Object { $_.env }) | Where-Object { $_ -and "$($_.name)" -ceq $script:EpsCustomerTrustSwitch } | ForEach-Object { "$($_.value)".Trim() })[0]
    if ($v -ceq 'on') { 'on' } else { $null }
}

function Test-EpsCustomerTrustOnHere {
    # the switch as THIS execution got it (the update job's own env)
    "$([Environment]::GetEnvironmentVariable($script:EpsCustomerTrustSwitch))".Trim() -ceq 'on'
}

function ConvertTo-EpsCtHashtable {
    # an ARM answer as nested hashtables (the helper works on hashtables); $null stays $null
    param($Object)
    if ($null -eq $Object) { return $null }
    $Object | ConvertTo-Json -Depth 64 -Compress | ConvertFrom-Json -AsHashtable -Depth 64
}

function Get-EpsCtArmAll {
    # Every item of an ARM list, following nextLink (a copy of EPS-UpdateApply's Get-EpsArmAll, so the setup script needs no
    # more files). Throws when a page fails or the list does not end.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ApiVersion)
    $out = [System.Collections.Generic.List[object]]::new(); $p = $Path; $pages = 0
    while ($p) {
        if (++$pages -gt 50) { throw "the list $Path did not end after 50 pages" }
        $b = Invoke-EpsArm -Path $p -ApiVersion $ApiVersion
        foreach ($x in @($b.value)) { if ($x) { $out.Add($x) } }
        $nl = "$($b.nextLink)".Trim()   # 2.1.123 review: only ARM itself - a nextLink to any other host THROWS (never followed, never read as the end)
        $p = if (-not $nl) { $null } elseif ($nl -match '^https://management\.azure\.com/') { [regex]::Replace($nl, '([?&])api-version=[^&]*&?', '$1').TrimEnd('?', '&') } else { throw "the list $($Path) gave a next page on another host - refused" }
    }
    @($out)
}

function Get-EpsCustomerTrustSecretUrl {
    # PURE. The VERSIONLESS address of the install vault's item (a new version is taken by the next revision)
    param([Parameter(Mandatory)][string]$VaultName)
    "https://$($VaultName.ToLowerInvariant()).vault.azure.net/secrets/$((Get-CustomerTrustConstant).SecretName)"
}

function Get-EpsCustomerTrustReaderNames {
    <# The identity names that may read the item: ONLY those eps-rights.json lists with featureKey customerTrust (+ their old
       names) - never the web identity. Nothing outside the list is ever granted or given a reference. #>
    param([string]$RightsFile = $script:EpsCustomerTrustRightsFile)
    $j = Get-Content -LiteralPath $RightsFile -Raw | ConvertFrom-Json -Depth 30
    @(foreach ($i in @($j.identities)) {
        if ("$($i.role)" -eq 'web' -or "$($i.internetFacing)" -eq 'True') { continue }
        # (2.1.114, Invardia: the key is 'customer-trust', kebab like the item's name; 'customerTrust' still read for one version)
        if (@(@($i.rights) | Where-Object { "$($_.featureKey)" -cin 'customer-trust', 'customerTrust' }).Count) { "$($i.identity)"; @($i.oldNames.identities) | Where-Object { $_ } }
    }) | Sort-Object -Unique
}

function Get-EpsCustomerTrustIdentity {
    <# PURE. The identity an app / job reads the Key Vault reference with: the one it pulls its image with (registries[0].identity,
       the job's own identity), else its only user-assigned identity; $null when it has none. -Resource = the ARM resource as a
       hashtable. #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Resource)
    $rx = '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.ManagedIdentity/userAssignedIdentities/[^/]+$'
    $p = $Resource['properties']
    $reg = if ($p -and $p['configuration'] -and $p['configuration']['registries']) { @($p['configuration']['registries'])[0] } else { $null }
    if ($reg -and "$($reg['identity'])" -match $rx) { return "$($reg['identity'])" }
    $ua = if ($Resource['identity'] -and $Resource['identity']['userAssignedIdentities']) { @($Resource['identity']['userAssignedIdentities'].Keys) } else { @() }
    if ($ua.Count -eq 1 -and "$($ua[0])" -match $rx) { return "$($ua[0])" }
    $null
}

function Get-EpsCustomerTrustTargets {
    <# Every app / job the layer belongs on: each Container Apps job of the install's resource group and the web app, ONLY those
       tagged product = EntraPolicySuite, as read now (every page of the list) - @{ Kind = job | app; Name; Path; Api; Resource }. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)]$Names)
    $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
    $ours = { param($r) "$($r.tags.product)" -ceq $script:EpsCustomerTrustProduct }
    $out = [System.Collections.Generic.List[object]]::new()
    # 2.1.115 (v4 point 13): the update job takes the VALUE route (Route = 'Value'), every other job the Key Vault reference
    $updName = Get-EpsCustomerTrustUpdateJobName -Names $Names
    foreach ($j in @(Get-EpsCtArmAll -Path "$rg/providers/Microsoft.App/jobs" -ApiVersion $script:EpsApi.acajob)) {
        if (-not $j -or "$($j.name)" -cnotmatch '^[a-z0-9][a-z0-9-]{0,62}$' -or -not (& $ours $j)) { continue }
        if ($script:EpsCustomerTrustExempt.Contains("$($j.name)")) { continue }   # 2.1.119: exempt (no Key Vault right; the platform CA only)
        # 2.1.143 (v6 point 10): the image-update job takes the VALUE route too
        $out.Add(@{ Kind = 'job'; Name = "$($j.name)"; Path = "$rg/providers/Microsoft.App/jobs/$($j.name)"; Api = $script:EpsApi.acajob; Resource = (ConvertTo-EpsCtHashtable $j); Route = $(if ("$($j.name)" -ceq $updName -or $script:EpsCustomerTrustValueJobs -ccontains "$($j.name)") { 'Value' } else { 'Env' }) })
    }
    if ("$($Names.WebApp)") {
        $w = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/containerApps/$($Names.WebApp)" -ApiVersion $script:EpsApi.aca -AllowNotFound
        if ($w -and (& $ours $w)) { $out.Add(@{ Kind = 'app'; Name = "$($Names.WebApp)"; Path = "$rg/providers/Microsoft.App/containerApps/$($Names.WebApp)"; Api = $script:EpsApi.aca; Resource = (ConvertTo-EpsCtHashtable $w); Route = 'Value' }) }
    }
    @($out | Sort-Object { "$($_.Kind)|$($_.Name)" })
}

function Get-EpsCustomerTrustWebView {
    <# PURE. The web app's properties as the helper judges them: its customer-trust-ca VALUE (no Key Vault reference - by design,
       see $script:EpsCustomerTrustWebApp) reads as a reference, so Test-CustomerTrustMounted checks the rest of the layer (the
       volume with exactly that one item, the mounts, SSL_CERT_DIR). A copy; $null stays $null. #>
    param($Properties)
    if ($Properties -isnot [System.Collections.IDictionary]) { return $Properties }
    $p = ConvertTo-EpsCtHashtable $Properties
    if ($p['configuration'] -and $p['configuration']['secrets']) {
        foreach ($s in @($p['configuration']['secrets'])) { if ($s -and "$($s['name'])" -ceq (Get-CustomerTrustConstant).SecretName -and -not "$($s['keyVaultUrl'])") { $s['keyVaultUrl'] = 'https://value.vault.azure.net/secrets/customer-trust-ca'; $s['identity'] = 'system' } }
    }
    $p
}

function Test-EpsCustomerTrustWebMounted {
    <# PURE. The web app carries the layer as a VALUE: customer-trust-ca without a Key Vault reference, the helper's volume / mounts /
       env, and - when -PemHash is known - every container says that bundle (EPS_CUSTOMER_TRUST_SHA256). #>
    param($Properties, [string]$PemHash = '')
    if ($Properties -isnot [System.Collections.IDictionary]) { return $false }
    $sec = @(@($Properties['configuration'] | Where-Object { $_ } | ForEach-Object { $_['secrets'] }) | Where-Object { $_ -and "$($_['name'])" -ceq (Get-CustomerTrustConstant).SecretName })
    if (-not $sec.Count -or "$($sec[0]['keyVaultUrl'])") { return $false }
    if (-not (Test-CustomerTrustMounted -Properties (Get-EpsCustomerTrustWebView $Properties) -Route $script:EpsCustomerTrustRoute)) { return $false }
    if ($PemHash) {
        foreach ($c in @($Properties['template']['containers'])) {
            if (-not @(@($c['env']) | Where-Object { $_ -and "$($_['name'])" -ceq $script:EpsCustomerTrustHashEnv -and "$($_['value'])" -ceq $PemHash }).Count) { return $false }
        }
    }
    $true
}

function Test-EpsCustomerTrustAnyLayer {
    # PURE. Does an app / job carry ANY part of the layer (the item, the volume, the env)? - a leftover the updater takes off when off
    param($Properties)
    if ($Properties -isnot [System.Collections.IDictionary]) { return $false }
    $j = $Properties | ConvertTo-Json -Depth 30 -Compress
    $j -match '"customer-trust-ca"|"customer-trust"|/mnt/customer-trust|EPS_CUSTOMER_TRUST_SHA256'
}

function Get-EpsCustomerTrustCheckedPem {
    <# M2 (reviewer A): the text that may go into the web app = Test-CustomerTrustPem's NormalizedPem of the given text; anything
       that is not only readable CA certificates = $null + why (the web app is then left as it is). -> @{ Pem; Why } #>
    # -AllowExpired (2.1.115, v5 point 14): the shape check of the VAULT bundle before the per-app / job decision - an expired
    # certificate is not refused here (a value byte-identical to the stored one is carried as-is; a NEW value is fully checked by
    # the helper's Update-CustomerTrustTemplate -Route Value, expiry included). Expired = the subjects past their date.
    param([AllowEmptyString()][string]$Text, [switch]$AllowExpired)
    if (-not "$Text".Trim()) { return @{ Pem = ''; Why = 'the bundle cannot be read here'; Expired = @() } }
    $c = Test-CustomerTrustPem -Pem $Text -AllowExpired:$AllowExpired
    if (-not $c.Ok) { return @{ Pem = ''; Why = "the bundle is not only readable CA certificates ($(@($c.Errors).Count) problem(s))"; Expired = @() } }
    @{ Pem = $c.NormalizedPem; Why = ''; Expired = @($c.Expired) }
}

function Set-EpsCustomerTrustWebValue {
    <# PURE. The web app's properties with the layer as a VALUE: the helper's Add (volume, mounts, SSL_CERT_DIR) and then the item
       customer-trust-ca set to the CHECKED bundle (-Pem must be a NormalizedPem; no Key Vault reference, no identity),
       EPS_CUSTOMER_TRUST_SHA256 on every container. -> @{ Properties; Needs (the other plain settings the caller fills from
       listSecrets); Changes }. #>
    # 2.1.115 (helper 1.0.4, framework v3 point 10 "never a product's own value step" + v5 point 14): the helper's own value route
    # (Update-CustomerTrustTemplate -Route Value) writes the secret value, the volume, the mount and the env. -StoredPem = the value
    # the app / job stores NOW (listSecrets; '' = none): put into the properties first, so a bundle byte-identical to it is CARRIED
    # as-is (no expiry check - an expired certificate never blocks an update); any other value is fully checked (the helper throws
    # on a refused one - nothing is changed). -VaultName / -Identity are kept for the callers and not used (no Key Vault reference).
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Properties, [Parameter(Mandatory)][string]$Pem, [string]$VaultName = '', [string]$Identity = 'system',
          [AllowEmptyString()][string]$StoredPem = '')
    $name = (Get-CustomerTrustConstant).SecretName
    $in = ConvertTo-EpsCtHashtable $Properties
    if ($StoredPem) {
        if ($in['configuration'] -isnot [System.Collections.IDictionary]) { $in['configuration'] = @{} }
        # (a body built fresh - an install re-run - has no such setting yet: it is added, so the stored copy is what is judged)
        $others = @(@($in['configuration']['secrets']) | Where-Object { $_ -and "$($_['name'])" -cne $name })
        $in['configuration']['secrets'] = @($others) + @([ordered]@{ name = $name; value = $StoredPem })
    }
    $u = Update-CustomerTrustTemplate -Properties $in -Action Add -Route Value -Pem $Pem
    $p = $u.Properties
    $Pem = "$(@(@($p['configuration']['secrets']) | Where-Object { $_ -and "$($_['name'])" -ceq $name })[0]['value'])"
    $h = Get-EpsCustomerTrustPemHash -Pem $Pem
    foreach ($c in @($p['template']['containers'])) {
        $env = [System.Collections.Generic.List[object]]::new()
        foreach ($e in @($c['env'])) { if ($e -and "$($e['name'])" -cne $script:EpsCustomerTrustHashEnv) { $env.Add($e) } }
        $env.Add([ordered]@{ name = $script:EpsCustomerTrustHashEnv; value = $h })
        $c['env'] = $env.ToArray()
    }
    @{ Properties = $p; Needs = @(@($u.NeedsSecretValues) | Where-Object { $_ -cne $name }); Changes = @(@($u.Changes) + @("the bundle set as its own value (SHA-256 $($h.Substring(0, 12))...)$(if ($u.Carried) { ' - carried as it is' })"))
       Carried = [bool]$u.Carried; Expired = @($u.Expired) }
}

function Get-EpsCustomerTrustStoredWebPem {
    # L1 (reviewer A): the value the web app STORES (listSecrets) - '' when it has none or it cannot be read; never logged
    param([Parameter(Mandatory)][string]$AppPath, [string]$ApiVersion = $script:EpsApi.aca)
    $v = @(@((Invoke-EpsArm -Method POST -Path "$AppPath/listSecrets" -ApiVersion $ApiVersion -Body @{}).value) | Where-Object { $_ -and "$($_.name)" -ceq (Get-CustomerTrustConstant).SecretName })[0]
    if ($v -and $null -ne $v.value) { "$($v.value)" } else { '' }
}

function Test-EpsCustomerTrustWebCurrent {
    <# Reviewer A re-check (b): the web app carries the layer as a value AND the value it STORES (listSecrets) is the expected
       bundle (SHA-256) - the env alone could say a bundle the setting no longer holds. Only read when the rest already holds. #>
    param($Properties, [AllowEmptyString()][string]$PemHash = '', [Parameter(Mandatory)][string]$AppPath, [string]$ApiVersion = $script:EpsApi.aca)
    if (-not $PemHash -or -not (Test-EpsCustomerTrustWebMounted -Properties $Properties -PemHash $PemHash)) { return $false }
    (Get-EpsCustomerTrustPemHash -Pem (Get-EpsCustomerTrustStoredWebPem -AppPath $AppPath -ApiVersion $ApiVersion)) -ceq $PemHash
}

function Set-EpsCustomerTrustOnTarget {
    <#
      Adds or removes the layer on ONE app / job: the helper's new properties (a job: the Key Vault reference; the web app: the
      CHECKED bundle as a value, -Pem), the plain settings' values filled from listSecrets (an ARM read carries none - the PATCH
      would lose them; never logged), ONE PATCH of configuration + template, ONE read back (the web app: also the SHA-256 of the
      value it stores, listSecrets). -SwitchPath: the update job - its switch is read from ARM JUST BEFORE the write and must say
      -RequireSwitch (on for an add, off for the updater's removal of a leftover); otherwise nothing is written.
      Never throws: @{ State = ok | converged | error | skipped; Line; Properties (as read back, or as read) }.
    #>
    param([Parameter(Mandatory)][hashtable]$Target, [Parameter(Mandatory)][ValidateSet('Add', 'Remove')][string]$Action, [string]$VaultName = '', [string]$Pem = '',
          [string]$SwitchPath = '', [ValidateSet('', 'on', 'off')][string]$RequireSwitch = '', [int]$PollSeconds = 15)
    $name = $Target.Name; $props = $Target.Resource['properties']; $isApp = Test-EpsCustomerTrustValueTarget -Target $Target
    $hash = if ($Pem) { Get-EpsCustomerTrustPemHash -Pem $Pem } else { '' }
    try {
        # read FRESH just before the write (an image swap or a roll may have moved the template since the list was read - the
        # PATCH carries the whole template, so it must be the one there now)
        $fresh = ConvertTo-EpsCtHashtable (Invoke-EpsArm -Path $Target.Path -ApiVersion $Target.Api -TimeoutRetry 1)
        if ($fresh -and $fresh['properties']) { $Target.Resource = $fresh; $props = $fresh['properties'] }
        $needs = @(); $changes = @()
        if ($Action -eq 'Add' -and $isApp) {
            # the web app and (2.1.115, v4 point 13) the update job: the bundle as their OWN value
            if (-not $Pem) { return @{ State = 'error'; Properties = $props; Line = "WARNING ${name}: the bundle cannot be read here - left as it is; the update job puts it in on its next run" } }
            if (Test-EpsCustomerTrustWebCurrent -Properties $props -PemHash $hash -AppPath $Target.Path -ApiVersion $Target.Api) { return @{ State = 'ok'; Properties = $props; Line = "${name}: carries the layer - nothing to change" } }
            # v5 point 14: the value it stores now - a bundle byte-identical to it is carried as-is (an expired one never blocks)
            $stored = try { Get-EpsCustomerTrustStoredWebPem -AppPath $Target.Path -ApiVersion $Target.Api } catch { '' }
            $wv = Set-EpsCustomerTrustWebValue -Properties $props -Pem $Pem -StoredPem $stored
            $p = $wv.Properties; $needs = @($wv.Needs); $changes = @($wv.Changes)
        } elseif ($Action -eq 'Add') {
            $idn = Get-EpsCustomerTrustIdentity -Resource $Target.Resource
            if (-not $idn) { return @{ State = 'error'; Properties = $props; Line = "WARNING ${name}: it has no managed identity that may read the vault - not changed" } }
            if (@(Get-EpsCustomerTrustReaderNames) -notcontains (($idn -split '/')[-1])) { return @{ State = 'skipped'; Properties = $props; Line = "WARNING ${name}: its identity $(($idn -split '/')[-1]) is not in the rights list for this - left as it is, reported as not mounted" } }
            $u = Update-CustomerTrustTemplate -Properties $props -Action Add -KeyVaultSecretUrl (Get-EpsCustomerTrustSecretUrl -VaultName $VaultName) -Identity $idn -Route $script:EpsCustomerTrustRoute -ExpectedVaultName $VaultName.ToLowerInvariant()
            if (-not $u.Changed) { return @{ State = 'ok'; Properties = $props; Line = "${name}: carries the layer - nothing to change" } }
            $p = $u.Properties; $needs = @($u.NeedsSecretValues); $changes = @($u.Changes)
        } else {
            $u = Update-CustomerTrustTemplate -Properties $props -Action Remove -Route $script:EpsCustomerTrustRoute
            $p = $u.Properties; $needs = @($u.NeedsSecretValues); $changes = @($u.Changes)
            foreach ($c in @($p['template']['containers'])) {
                $keep = @(@($c['env']) | Where-Object { $_ -and "$($_['name'])" -cne $script:EpsCustomerTrustHashEnv })
                if (@($c['env']).Count -ne $keep.Count) { $c['env'] = $keep; $changes += "$($c['name']): env $($script:EpsCustomerTrustHashEnv) removed" }
            }
            if (-not $changes.Count) { return @{ State = 'ok'; Properties = $props; Line = "${name}: does not carry the layer - nothing to change" } }
        }
        # M1 (reviewer A): the switch as it is NOW (another run may have changed it since this one started) - never write against it
        if ($SwitchPath -and $RequireSwitch) {
            $now = if (Get-EpsCustomerTrustSwitch -Job (Invoke-EpsArm -Path $SwitchPath -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1)) { 'on' } else { 'off' }
            if ($now -ne $RequireSwitch) { return @{ State = 'skipped'; Properties = $props; Line = "${name}: not written - the customer trust setting now says $now" } }
        }
        if ($needs.Count) {
            $vals = @{}
            foreach ($s in @((Invoke-EpsArm -Method POST -Path "$($Target.Path)/listSecrets" -ApiVersion $Target.Api -Body @{}).value)) { if ($s -and $null -ne $s.value) { $vals["$($s.name)"] = "$($s.value)" } }
            foreach ($s in @($p['configuration']['secrets'])) {
                if ($s -and $needs -contains "$($s['name'])") {
                    if (-not $vals.ContainsKey("$($s['name'])")) { return @{ State = 'error'; Properties = $props; Line = "WARNING ${name}: the value of its setting '$($s['name'])' could not be read - not changed (a PATCH without it would lose it)" } }
                    $s['value'] = $vals["$($s['name'])"]
                }
            }
        }
        [void](Invoke-EpsArm -Method PATCH -Path $Target.Path -ApiVersion $Target.Api -Body @{ properties = @{ configuration = $p['configuration']; template = $p['template'] } } -PollSeconds $PollSeconds -TimeoutRetry 1)
        $back = ConvertTo-EpsCtHashtable (Invoke-EpsArm -Path $Target.Path -ApiVersion $Target.Api -TimeoutRetry 1)
        $bp = if ($back) { $back['properties'] } else { $null }
        $mounted = if ($isApp) { (Test-EpsCustomerTrustWebMounted -Properties $bp -PemHash $hash) -and ((Get-EpsCustomerTrustPemHash -Pem (Get-EpsCustomerTrustStoredWebPem -AppPath $Target.Path -ApiVersion $Target.Api)) -ceq $hash) }
                   else { ($bp -is [System.Collections.IDictionary]) -and (Test-CustomerTrustMounted -Properties $bp -Route $script:EpsCustomerTrustRoute) }
        $good = if ($Action -eq 'Add') { $mounted } else { -not (Test-EpsCustomerTrustAnyLayer -Properties $bp) }
        if (-not $good) { return @{ State = 'error'; Properties = $bp; Line = "WARNING ${name}: written ($($changes -join '; ')), but it does not read back $(if ($Action -eq 'Add') { 'with' } else { 'without' }) the layer - the next run tries again" } }
        @{ State = 'converged'; Properties = $bp; Line = "${name}: $(if ($Action -eq 'Add') { 'the layer added' } else { 'the layer removed' }) ($($changes.Count) change(s)$(if ($isApp -and $Action -eq 'Add') { '; as its own value - no Key Vault right on its identity' })) - written and read back" }
    } catch {
        @{ State = 'error'; Properties = $props; Line = "WARNING ${name}: $((("$($_.Exception.Message)") -split "`n")[0]) - not changed" }
    }
}

function Get-EpsCustomerTrustUpdateJobPath {
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)]$Names)
    "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$(Get-EpsCustomerTrustUpdateJobName -Names $Names)"
}

function Invoke-EpsCustomerTrustConverge {
    <#
      The layer on every app / job of the install (the updater on each run, the installer after its jobs and web app, the setup
      script). Add (-On $true): the item must be in the install's own vault and enabled, else nothing changes (a reference that
      cannot be read would stop a revision); the web app gets the CHECKED bundle as a value (-Pem: the setup script's cleaned
      bundle, else this job's own mount -PemPath, checked again here); a job whose identity the rights list does not name is left
      as it is. -On $false with Add (the updater, switch off) = only a LEFTOVER is taken off (an app / job that still carries part
      of the layer) - nothing is written where nothing carries it. Remove = the layer off every app / job (the setup script's
      -Remove, after the switch is off). Before EVERY write the switch is read again from ARM (-RequireSwitch). Never throws:
      @{ State = off | ok | converged | error; Lines; Resources (@{ Name; Properties; Route }, for the heartbeat); ArmFailed }.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [bool]$On = $false, [ValidateSet('Add', 'Remove')][string]$Action = 'Add', [int]$PollSeconds = 15, $Names = $null,
          [string]$Pem = '', [string]$PemPath = (Get-CustomerTrustConstant).FilePath,
          # reviewer B re-check: the leftover scan only at an install where the layer was EVER on (the updater's marker
          # trust.layer.ever) - an install that never had it gets NO ARM read at all
          [bool]$ScanLeftovers = $false,
          # 2.1.115 (v4 point 13, v5 points 15-16): the UPDATER reads the bundle from the vault at run time (-ReadBundle; the
          # engine identity's item right, -VaultToken) and acts on that read: unreadable = nothing changed anywhere; absent =
          # the layer taken off (marker = a deliberate removal, else "deleted outside setup"); read = carried everywhere
          [bool]$ReadBundle = $false, [scriptblock]$VaultToken = $null)
    if ($Action -eq 'Add' -and -not $On -and -not $ScanLeftovers) { return @{ State = 'off'; Lines = @(); Resources = @(); ArmFailed = $false } }
    $lines = [System.Collections.Generic.List[string]]::new(); $res = [System.Collections.Generic.List[object]]::new(); $state = if ($Action -eq 'Add' -and -not $On) { 'off' } else { 'ok' }
    $bundle = ''; $decision = $null
    try {
        $n = if ($Names) { $Names } else { Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup }
        $vault = "$($n.KeyVault)"
        $swPath = Get-EpsCustomerTrustUpdateJobPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Names $n
        $webPem = ''; $webWhy = ''
        if ($Action -eq 'Add' -and $On -and $ReadBundle) {
            $rb = Read-EpsCustomerTrustBundle -VaultName $vault -VaultToken $VaultToken
            $tags = $null; $tagsRead = $true
            # 2.1.127 (helper 1.0.5): a DISABLED secret (what -Remove leaves) is decided like an absent one - the marker says
            # whether it was a deliberate removal
            if ($rb.State -in 'absent', 'disabled') {
                $tags = try { (Invoke-EpsArm -Path (Get-EpsCustomerTrustVaultPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $vault) -ApiVersion $script:EpsCustomerTrustKvApi).tags } catch { $tagsRead = $false; $null }
            }
            $decision = if (-not $tagsRead) { [pscustomobject]@{ Action = 'keep'; Deliberate = $false; Heartbeat = 'unreadable'; Reason = "the secret $((Get-CustomerTrustConstant).SecretName) is $(if ($rb.State -eq 'disabled') { 'disabled' } else { 'not there' }), but the vault's tags could not be read - the layer is kept unchanged" } }
                        else { Get-CustomerTrustUpdaterDecision -ReadState $rb.ReadState -Tags $tags -Product $script:EpsCustomerTrustProductCode }
            if ($decision.Action -eq 'keep') {
                # v4 point 13: a failed or denied read NEVER strips or changes the layer - the apps / jobs are only READ (for the
                # heartbeat's enabled), nothing is written
                $kept = try { @(Get-EpsCustomerTrustTargets -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Names $n | ForEach-Object { $pp = $_.Resource['properties']; @{ Name = $_.Name; Properties = $(if ((Test-EpsCustomerTrustValueTarget -Target $_) -and (Test-EpsCustomerTrustWebMounted -Properties $pp)) { Get-EpsCustomerTrustWebView $pp } else { $pp }); Route = $script:EpsCustomerTrustRoute } }) } catch { @() }
                return @{ State = 'unreadable'; Resources = @($kept); ArmFailed = $false; Decision = $decision; Bundle = ''
                          Lines = @("WARNING customer trust layer: $($decision.Reason) - nothing was changed on any app or job") }
            }
            if ($decision.Action -eq 'strip') { return (Invoke-EpsCustomerTrustStrip -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Names $n -Decision $decision -SwitchPath $swPath -PollSeconds $PollSeconds) }
            if ("$($decision.Reason)") { $lines.Add("customer trust layer: $($decision.Reason)") }
            $bundle = $rb.Pem
            $ck = Get-EpsCustomerTrustCheckedPem -Text $bundle -AllowExpired; $webPem = $ck.Pem; $webWhy = $ck.Why
            if (@($ck.Expired).Count) { $lines.Add("WARNING customer trust layer: $(@($ck.Expired).Count) certificate(s) have expired ($(@($ck.Expired | ForEach-Object { "$($_.Subject) on $($_.NotAfter)" }) -join '; ')) - carried as they are (an expired certificate never blocks an update); renew them with Invardia support") }
        } elseif ($Action -eq 'Add' -and $On) {
            $sec = Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.KeyVault/vaults/$vault/secrets/$((Get-CustomerTrustConstant).SecretName)" -ApiVersion $script:EpsCustomerTrustKvApi -AllowNotFound
            if (-not $sec -or $sec.properties.attributes.enabled -eq $false) {
                return @{ State = 'error'; Resources = @(); ArmFailed = $false; Lines = @("WARNING customer trust layer: it is switched on, but the item $((Get-CustomerTrustConstant).SecretName) is $(if ($sec) { 'switched off' } else { 'not' }) in $vault - nothing was changed (Set-EpsCustomerTrustCa.ps1 is run again with Invardia)") }
            }
            $txt = if ($Pem) { $Pem } elseif ($PemPath -and (Test-Path -LiteralPath $PemPath -PathType Leaf)) { [IO.File]::ReadAllText($PemPath) } else { '' }
            # v5 point 14: the shape is checked here; whether the value is NEW (fully checked, expiry included) or carried as it is
            # is decided per app / job against the value it stores (Set-EpsCustomerTrustOnTarget)
            $ck = Get-EpsCustomerTrustCheckedPem -Text $txt -AllowExpired; $webPem = $ck.Pem; $webWhy = $ck.Why; $bundle = $txt
        }
        $hash = if ($webPem) { Get-EpsCustomerTrustPemHash -Pem $webPem } else { '' }
        $targets = @(Get-EpsCustomerTrustTargets -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Names $n)
        $readers = @(Get-EpsCustomerTrustReaderNames)
        # 2.1.119: the exempt jobs are said once, never touched
        if ($On) { foreach ($x in $script:EpsCustomerTrustExempt.Keys) { $lines.Add("${x}: $($script:EpsCustomerTrustExempt[$x])") } }
        foreach ($t in $targets) {
            # (2.1.115: "isApp" = a VALUE target - the web app or the update job)
            $props = $t.Resource['properties']; $isApp = Test-EpsCustomerTrustValueTarget -Target $t
            $view = { param($pp) if ($isApp -and (Test-EpsCustomerTrustWebMounted -Properties $pp -PemHash $hash)) { Get-EpsCustomerTrustWebView $pp } else { $pp } }
            if ($Action -eq 'Add' -and -not $On) {
                # the switch is off: a leftover is taken off (the switch read again from ARM must say off), nothing else is written
                if (Test-EpsCustomerTrustAnyLayer -Properties $props) {
                    $r = Set-EpsCustomerTrustOnTarget -Target $t -Action Remove -SwitchPath $swPath -RequireSwitch 'off' -PollSeconds $PollSeconds
                    $lines.Add("leftover: $($r.Line)")
                    if ($r.State -eq 'error') { $state = 'error' }
                }
                continue
            }
            if ($Action -eq 'Add' -and $t.Kind -eq 'app' -and -not $script:EpsCustomerTrustWebApp) {
                $lines.Add("$($t.Name): left as it is (switched off in this release); reported as not mounted")
                $res.Add(@{ Name = $t.Name; Properties = $props; Route = $script:EpsCustomerTrustRoute }); continue
            }
            if ($Action -eq 'Add' -and $isApp -and -not $webPem) {
                $lines.Add("WARNING $($t.Name): $webWhy - $(if ($t.Kind -eq 'app') { 'the web app' } else { 'it' }) is left as it is (the update job puts the checked bundle in)")
                $state = 'error'; $res.Add(@{ Name = $t.Name; Properties = (& $view $props); Route = $script:EpsCustomerTrustRoute }); continue
            }
            if ($Action -eq 'Add' -and -not $isApp) {
                $idn = Get-EpsCustomerTrustIdentity -Resource $t.Resource
                if ($idn -and $readers -notcontains (($idn -split '/')[-1])) {
                    $lines.Add("WARNING $($t.Name): its identity $(($idn -split '/')[-1]) is not in the rights list for this - left as it is, reported as not mounted")
                    $res.Add(@{ Name = $t.Name; Properties = $props; Route = $script:EpsCustomerTrustRoute }); continue
                }
            }
            $isOn = if ($isApp) { Test-EpsCustomerTrustWebCurrent -Properties $props -PemHash $hash -AppPath $t.Path -ApiVersion $t.Api } else { ($props -is [System.Collections.IDictionary]) -and (Test-CustomerTrustMounted -Properties $props -Route $script:EpsCustomerTrustRoute) }
            if ($Action -eq 'Add' -and $isOn) { $res.Add(@{ Name = $t.Name; Properties = (& $view $props); Route = $script:EpsCustomerTrustRoute }); continue }
            $r = Set-EpsCustomerTrustOnTarget -Target $t -Action $Action -VaultName $vault -Pem $(if ($isApp) { $webPem } else { '' }) -SwitchPath $swPath -RequireSwitch $(if ($Action -eq 'Add') { 'on' } else { 'off' }) -PollSeconds $PollSeconds
            $lines.Add($r.Line)
            if ($r.State -eq 'error') { $state = 'error' } elseif ($r.State -eq 'converged' -and $state -ne 'error') { $state = 'converged' }
            $res.Add(@{ Name = $t.Name; Properties = (& $view $r.Properties); Route = $script:EpsCustomerTrustRoute })
        }
        if (-not @($lines | Where-Object { $_ -notmatch ': exempt: ' }).Count -and $On) { $lines.Add("customer trust layer: every job and the web app carry it (the exempt jobs above aside)") }
    } catch {
        return @{ State = 'error'; Resources = @($res); ArmFailed = $true; Decision = $decision; Bundle = $bundle; Lines = @(@($lines) + @("WARNING customer trust layer: $((("$($_.Exception.Message)") -split "`n")[0]) - the next run tries again")) }
    }
    @{ State = $state; Lines = @($lines); Resources = @($res); ArmFailed = $false; Decision = $decision; Bundle = $bundle }
}

function Get-EpsCustomerTrustVaultPath {
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$VaultName)
    "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.KeyVault/vaults/$VaultName"
}

function Invoke-EpsCustomerTrustVaultGet {
    <# ONE GET on the Key Vault data plane -> @{ Status (0 = no answer); Body }. Never throws, never logs the body. The token:
       -VaultToken (the updater passes the ENGINE identity's - it holds the item right; the updater identity gets no new right),
       else Get-EpsToken for https://vault.azure.net. #>
    param([Parameter(Mandatory)][string]$Uri, [scriptblock]$VaultToken = $null)
    try {
        $tok = if ($VaultToken) { & $VaultToken } else { Get-EpsToken -Resource 'https://vault.azure.net' }
        $r = & $script:EpsHttp 'GET' $Uri @{ Authorization = "Bearer $tok" } $null
        @{ Status = [int]$r.Status; Body = "$($r.Body)" }
    } catch { @{ Status = 0; Body = '' } }
}

# 2.1.127 (Invardia ruling 2026-12-11): the data-plane DELETE / recover calls of 2.1.115 are gone - -Remove disables the secret
# through ARM, and a secret found soft-deleted stops setup with CT-SCRIPT-RECOVER (this script never recovers, never purges)

function Disable-EpsCustomerTrustSecret {
    <#
      2.1.127 (Invardia ruling 2026-12-11, CUSTOMER-TRUST-LAYER-1 "-Remove DISABLES the secret, never deletes it" / CT-SCRIPT-EX-REMOVE):
      -Remove sets attributes.enabled = false on the secret customer-trust-ca through ARM (Microsoft.KeyVault/vaults/secrets PATCH -
      the control plane, so a private vault is reached too; the value is never read) and reads it back disabled. NEVER a delete (a
      deleted secret lands in the vault's soft-delete, which ARM cannot recover) and never a purge. A secret that is not there (or
      only in the deleted secrets) has nothing to disable - said, not an error. Only called once every app and job reads back
      without the layer. Throws when the PATCH does not read back. -> the line.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$VaultName)
    $sn = (Get-CustomerTrustConstant).SecretName
    $path = Get-EpsCustomerTrustItemScope -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $VaultName
    $b0 = Invoke-EpsArm -Path $path -ApiVersion $script:EpsCustomerTrustKvApi -AllowNotFound
    if (-not $b0) { return "${VaultName}/${sn}: not there - nothing to disable" }
    if ($b0.properties.attributes.enabled -ne $false) { [void](Invoke-EpsArm -Method PATCH -Path $path -ApiVersion $script:EpsCustomerTrustKvApi -Body @{ properties = @{ attributes = @{ enabled = $false } } }) }
    $b = Invoke-EpsArm -Path $path -ApiVersion $script:EpsCustomerTrustKvApi -AllowNotFound
    if (-not $b -or $b.properties.attributes.enabled -ne $false) { throw "the secret $sn in $VaultName does not read back as disabled" }
    "${VaultName}/${sn}: disabled (never deleted) and read back$(if ($b0.properties.attributes.enabled -eq $false) { ' (it was disabled already)' })"
}

function Test-EpsCustomerTrustDeletedConflict {
    # PURE. 2.1.127: the ARM write of customer-trust-ca refused because the name is held by a soft-deleted secret (an older delete)
    param([AllowEmptyString()][string]$Message)
    "$Message" -match '(?i)ObjectIsDeletedButRecoverable|deleted but recoverable|is currently in a deleted'
}

function Read-EpsCustomerTrustBundle {
    <#
      2.1.115 (v4 point 13 + v5 point 15): the updater's read of the install vault's secret customer-trust-ca at run time, classified
      by the shared helper (Get-CustomerTrustReadState): ok (the bundle), absent (ONLY SecretNotFound / ResourceNotFound or a bare
      404 on the secret's own path) or unreadable (403, throttling, 5xx, the vault / resource group / subscription gone, no answer).
      Never throws. -> @{ State; ReadState; Pem ('' unless ok); Reason (plain words, no value, no vault name) }
    #>
    param([Parameter(Mandatory)][string]$VaultName, [scriptblock]$VaultToken = $null)
    $base = "https://$($VaultName.ToLowerInvariant()).vault.azure.net/secrets/$((Get-CustomerTrustConstant).SecretName)"
    $r = Invoke-EpsCustomerTrustVaultGet -Uri "$base`?api-version=$($script:EpsCustomerTrustKvDataApi)" -VaultToken $VaultToken
    $rs = Get-CustomerTrustReadState -StatusCode ([int]$r.Status) -Uri $base -Body "$($r.Body)"
    $pem = ''
    if ($rs.State -eq 'ok') {
        $pem = try { "$((("$($r.Body)") | ConvertFrom-Json).value)" } catch { '' }
        if (-not $pem.Trim()) { $rs = [pscustomobject]@{ State = 'unreadable'; Absent = $false; StatusCode = [int]$r.Status; Code = ''; Reason = "Key Vault answered without a value on the secret $((Get-CustomerTrustConstant).SecretName) - the layer is kept unchanged" } }
    }
    @{ State = "$($rs.State)"; ReadState = $rs; Pem = $pem; Reason = "$($rs.Reason)" }
}

function Get-EpsCustomerTrustItemRightCount {
    <# How many read rights (Key Vault Secrets User) are still scoped to the item customer-trust-ca - read only; -1 = could not be
       read. The item's own scope first; when that scope answers no more (the secret is gone), the vault's list filtered to it. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$VaultName)
    $scope = Get-EpsCustomerTrustItemScope -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $VaultName
    $mine = { param($list) @(@($list) | Where-Object { $_ -and "$($_.properties.scope)".TrimEnd('/') -ieq $scope -and "$($_.properties.roleDefinitionId)" -like "*/roleDefinitions/$($script:EpsRole.KvSecretsUser)" }).Count }
    try { return (& $mine @(Get-EpsArmList -Path "$scope/providers/Microsoft.Authorization/roleAssignments" -ApiVersion $script:EpsApi.rbac)) } catch { }
    try { return (& $mine @(Get-EpsArmList -Path "$(Get-EpsCustomerTrustVaultPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $VaultName)/providers/Microsoft.Authorization/roleAssignments" -ApiVersion $script:EpsApi.rbac)) } catch { }
    -1
}

function Invoke-EpsCustomerTrustStrip {
    <#
      2.1.115 (v5 points 15-16): the secret customer-trust-ca is ABSENT (the helper's read state) - the layer is taken off every app
      and job that still carries any part of it (a Key Vault reference to a missing secret stops a job / app from starting), each
      read back (the switch read again from ARM must still say on). Deliberate (the vault carries eps-customer-trust-removed): a
      READABLE off. Deleted outside setup (no marker): what was REALLY removed is said - rightsRemoved is false (the update job holds
      no right to remove rights and gets none; Set-EpsCustomerTrustCa.ps1 -Remove does that) - and the heartbeat stays
      'unreadable' until a read shows no read right on the item any more. Never throws.
      -> @{ State = stripped | error; Lines; Resources; ArmFailed; Decision; Heartbeat = off | unreadable; Reason; Strip = @{ Deliberate;
           Removed; RightsRemoved; RightsLeft } }
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)]$Names,
          [Parameter(Mandatory)]$Decision, [string]$SwitchPath = '', [int]$PollSeconds = 15)
    $lines = [System.Collections.Generic.List[string]]::new(); $res = [System.Collections.Generic.List[object]]::new()
    $removed = [System.Collections.Generic.List[string]]::new(); $state = 'stripped'; $armFailed = $false
    $deliberate = [bool]$Decision.Deliberate
    $sn = (Get-CustomerTrustConstant).SecretName
    try {
        foreach ($t in @(Get-EpsCustomerTrustTargets -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Names $Names)) {
            $props = $t.Resource['properties']
            if (-not (Test-EpsCustomerTrustAnyLayer -Properties $props)) { $res.Add(@{ Name = $t.Name; Properties = $props; Route = $script:EpsCustomerTrustRoute }); continue }
            $r = Set-EpsCustomerTrustOnTarget -Target $t -Action Remove -SwitchPath $SwitchPath -RequireSwitch $(if ($SwitchPath) { 'on' } else { '' }) -PollSeconds $PollSeconds
            $lines.Add("absent: $($r.Line)")
            if ($r.State -eq 'converged') { $removed.Add($t.Name) } elseif ($r.State -eq 'error') { $state = 'error' }
            $res.Add(@{ Name = $t.Name; Properties = $r.Properties; Route = $script:EpsCustomerTrustRoute })
        }
    } catch { $state = 'error'; $armFailed = $true; $lines.Add("WARNING customer trust layer: $((("$($_.Exception.Message)") -split "`n")[0]) - the next run tries again") }
    $left = Get-EpsCustomerTrustItemRightCount -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName "$($Names.KeyVault)"
    $taken = if ($removed.Count) { "the layer taken off $($removed.Count) app(s) / job(s) ($(@($removed) -join ', '))" } else { 'no app or job carried the layer any more' }
    if ($deliberate) {
        $hb = 'off'; $reason = ''
        $lines.Add("customer trust layer: $($Decision.Reason) - the secret $sn is gone: $taken; reported as off")
    } else {
        $rightsWords = if ($left -eq 0) { 'no read right on it is left' } elseif ($left -gt 0) { "$left read right(s) on it are still there" } else { 'the read rights on it could not be read' }
        $hb = if ($left -eq 0 -and $state -ne 'error') { 'off' } else { 'unreadable' }
        $reason = "the secret $sn was deleted outside setup; the layer was taken off; $rightsWords"
        $lines.Add("WARNING customer trust layer: the secret $sn was deleted outside setup (no removal marker): $taken; rightsRemoved: false (the update job holds no right to remove rights - Invardia support runs Set-EpsCustomerTrustCa.ps1 -Remove); $rightsWords")
    }
    @{ State = $state; Lines = @($lines); Resources = @($res); ArmFailed = $armFailed; Decision = $Decision; Bundle = ''; Heartbeat = $hb; Reason = $reason
       Strip = @{ Deliberate = $deliberate; Removed = @($removed); RightsRemoved = $false; RightsLeft = $left } }
}

function Get-EpsCustomerTrustFact {
    <#
      The heartbeat block TrustLayer (framework HEARTBEAT-FIELDS) - built by the helper's Get-CustomerTrustHeartbeat, NEVER the PEM.
      Off = { enabled: false }. On: the bundle as THIS job reads it from its own mount (-PemPath); a job that cannot read it yet
      (its own mount not there) says enabled with no certificate - red at Invardia, never green. -NotMounted (reviewer B M3):
      the apps / jobs could not be read now - the certificates are still reported, the not-mounted list is the last known one.
    #>
    # 2.1.115: -Pem = the bundle as the updater read it from the vault (it wins over the mount); -Unreadable [-Reason] = framework
    # v4 point 6: the helper's state 'unreadable' + reason (nothing listed; enabled while an app / job still carries the layer)
    param([bool]$On, [object[]]$Resources = @(), [string]$PemPath = (Get-CustomerTrustConstant).FilePath, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow, [AllowNull()][string[]]$NotMounted = $null,
          [AllowEmptyString()][string]$Pem = '', [switch]$Unreadable, [AllowEmptyString()][string]$Reason = '')
    if ($Unreadable) { return (Get-CustomerTrustHeartbeat -Pem $null -Resources $Resources -Now $Now -Unreadable -Reason $Reason) }
    if (-not $On) { return (Get-CustomerTrustHeartbeat -Pem $null -Now $Now) }
    $pem = if ("$Pem".Trim()) { $Pem } elseif ($PemPath -and (Test-Path -LiteralPath $PemPath -PathType Leaf)) { [IO.File]::ReadAllText($PemPath) } else { '' }
    $f = if ("$pem".Trim()) { Get-CustomerTrustHeartbeat -Pem $pem -Resources $Resources -Now $Now } else {
        $nm = @(@($Resources | Where-Object { $_ -and "$($_.Name)" -cmatch '^[a-z0-9][a-z0-9-]{0,62}$' -and ($_.Properties -isnot [System.Collections.IDictionary] -or -not (Test-CustomerTrustMounted -Properties $_.Properties -Route $script:EpsCustomerTrustRoute)) } | ForEach-Object { "$($_.Name)" }) | Sort-Object -Unique | Select-Object -First 40)
        [ordered]@{ enabled = $true; certs = @(); notMounted = $nm; invalidBlocks = 0; readUtc = $Now.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    }
    if ($null -ne $NotMounted) { $f['notMounted'] = @(@($NotMounted | Where-Object { "$_" -cmatch '^[a-z0-9][a-z0-9-]{0,62}$' }) | Sort-Object -Unique | Select-Object -First 40) }
    $f
}

function Get-EpsCustomerTrustStoredNotMounted {
    # PURE. The not-mounted list of the last stored block (JSON text) - $null when there is none (never a guess)
    param([AllowEmptyString()][AllowNull()][string]$Text)
    if (-not "$Text".Trim()) { return $null }
    try { $o = "$Text" | ConvertFrom-Json -AsHashtable; if ($o -is [System.Collections.IDictionary] -and $o.Contains('notMounted')) { return [string[]]@($o['notMounted']) }; [string[]]@() } catch { $null }
}

function Invoke-EpsCustomerTrustCheck {
    <# The updater's run (as the updater identity): the converge (on: the layer everywhere; off: only a leftover taken off), then
       the TrustLayer fact from this job's own mount. When the apps / jobs cannot be read (ARM), the certificates are still
       reported and the not-mounted list is the last stored one (-StoredText) - the field never drops and nothing is "resolved"
       falsely. Never throws: @{ State; Lines; Fact ($null = nothing new to store) }. #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [bool]$On = $false, [string]$PemPath = (Get-CustomerTrustConstant).FilePath, [int]$PollSeconds = 15, [AllowEmptyString()][string]$StoredText = '',
          # the layer was on at this install at some time (the updater's marker, set the first time it runs with the switch on;
          # never cleared) - only then does an OFF run look for leftovers
          [bool]$EverOn = $false,
          # 2.1.115 (v4 point 13): ON = the bundle is read from the vault at run time (the update job carries no Key Vault reference);
          # -VaultToken = the engine identity's Key Vault token (it holds the item right)
          [scriptblock]$VaultToken = $null)
    try {
        $c = Invoke-EpsCustomerTrustConverge -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -On $On -PollSeconds $PollSeconds -PemPath $PemPath -ScanLeftovers ($EverOn -or $On) -ReadBundle $On -VaultToken $VaultToken
        $dec = $c.Decision
        $fact = if ($dec -and $dec.Action -eq 'keep') { Get-EpsCustomerTrustFact -On $true -Resources @($c.Resources) -Unreadable -Reason "$($dec.Reason)" }
                elseif ($dec -and $dec.Action -eq 'strip') { if ($c.Heartbeat -eq 'off') { Get-EpsCustomerTrustFact -On $false } else { Get-EpsCustomerTrustFact -On $true -Resources @($c.Resources) -Unreadable -Reason "$($c.Reason)" } }
                elseif ($On -and $c.ArmFailed) { Get-EpsCustomerTrustFact -On $true -Resources @() -PemPath $PemPath -Pem "$($c.Bundle)" -NotMounted (Get-EpsCustomerTrustStoredNotMounted -Text $StoredText) }
                elseif ($On -and -not @($c.Resources).Count) { $null }
                else { Get-EpsCustomerTrustFact -On $On -Resources @($c.Resources) -PemPath $PemPath -Pem "$($c.Bundle)" }
        # Read = the apps / jobs were read this run (the not-mounted list is today's) - the updater keeps its time apart
        # (trust.layer.converge), so the hourly refresh never hides a stopped update job behind a fresh time
        # (2.1.143, v7 point 4: + the bundle as read from the vault - the update job audits an accepted-weak certificate from it)
        @{ State = $c.State; Lines = @($c.Lines); Fact = $fact; Read = (-not $c.ArmFailed); Decision = $dec; Strip = $c.Strip; Bundle = "$($c.Bundle)" }
    } catch { @{ State = 'error'; Fact = $null; Lines = @("WARNING customer trust layer: $((("$($_.Exception.Message)") -split "`n")[0]) - the next run tries again") } }
}

# ---- 2.1.143: CUSTOMER-TRUST-LAYER-1 v7 point 4 (owner 2026-12-09: "it is customercresponsibikity so we cannot req things if we can
# make it work") - a customer-provided self-signed ROOT CA with an RSA key of 1024..2047 bits is accepted WITH A WARNING (the shared
# helper 1.0.6 decides; under 1024 bits and any non-root under 2048 bits stay refused). The setup script shows the warning
# (CT-SCRIPT-WEAK / CT-SCRIPT-WEAK-END), the card shows CT-GUI-WEAK, and the write is recorded in the audit trail as accepted-weak
# (the certificate's subject, SHA-256 thumbprint and key size) - by the UPDATE job, the first time it reads the bundle from the vault
# (the setup script runs outside the install's network and holds no database right). The runtime's TLS level is never lowered here.
$script:EpsCustomerTrustWeakName = 'trust.layer.weak'                     # eps.UplinkState: [{ subject; thumbprint; bits }] as last read
$script:EpsCustomerTrustWeakAction = 'customertrust.accepted-weak'       # the audit action (EPS-Audit.ps1's closed list)

function Get-EpsCustomerTrustAcceptedWeak {
    <# PURE. The bundle (PEM text) -> the certificates the shared helper ACCEPTED WITH A WARNING (AcceptedWeak):
       @(@{ Subject; Thumbprint (SHA-256, lower case); Bits; Warning }). A bundle that is refused or empty = @(). #>
    param([AllowEmptyString()][string]$Pem)
    if (-not "$Pem".Trim()) { return @() }
    $chk = Test-CustomerTrustPem -Pem $Pem -AllowExpired
    if (-not $chk.Ok -or -not $chk.AcceptedWeak) { return @() }
    $bitsOf = @{}
    foreach ($b in @((ConvertFrom-CustomerTrustPemBlock -Pem $Pem).Blocks | Where-Object { $_ -and -not $_.Error -and $_.Cert })) {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($b.Cert); if ($rsa) { $bitsOf["$(Get-CustomerTrustThumbprint -Certificate $b.Cert)"] = Get-CustomerTrustKeySize $rsa; $rsa.Dispose() }
    }
    @(foreach ($c in @($chk.Certs | Where-Object { $_.AcceptedWeak })) { @{ Subject = "$($c.Subject)"; Thumbprint = "$($c.Thumbprint)"; Bits = $(if ($bitsOf.ContainsKey("$($c.Thumbprint)")) { [int]$bitsOf["$($c.Thumbprint)"] } else { $null }); Warning = "$($c.Warning)" } })
}

function Write-EpsCustomerTrustAcceptedWeak {
    <# The update job, after it read the bundle from the vault: keeps the accepted-weak list for the card (eps.UplinkState
       'trust.layer.weak', [] when none) and writes ONE audit row customertrust.accepted-weak per certificate (Target
       CustomerTrustCa|<SHA-256 thumbprint>) that has none yet - subject, thumbprint, key size. Never throws; -> the rows written.
       2.1.145 (as PIM): a row is written again when a certificate BECOMES weak again - it is weak now and was not in the last stored
       list (it was replaced, or the layer was off, and came back). The stored list follows what is MOUNTED, so CT-GUI-WEAK never
       drops while a weak root is still mounted: a bundle that fails the check (the updater never changes the layer on it) or an
       empty read keeps the stored list as it is; -Off (the layer switched off AND proven off this run) clears it to []. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [AllowEmptyString()][string]$Pem, [scriptblock]$Log = { param($l, $m) }, [switch]$Off)
    $n = 0
    $save = { param($j) [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsCustomerTrustWeakName; v = $j } -Query 'MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);') }
    try {
        if ($Off) { & $save '[]'; return 0 }
        if (-not "$Pem".Trim()) { return 0 }   # nothing read this run: the stored list stays
        if (-not (Test-CustomerTrustPem -Pem $Pem -AllowExpired).Ok) { & $Log 'Warning' 'customer trust layer: the bundle in the vault fails the check - the accepted-weak list is kept as it is (what is mounted did not change)'; return 0 }
        $weak = @(Get-EpsCustomerTrustAcceptedWeak -Pem $Pem)
        # the last stored list (as last read): a thumbprint not in it is weak AGAIN (or for the first time) - audited again
        $prevTxt = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsCustomerTrustWeakName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')" } catch { $null }
        # (no stored list - never written, or a read / parse that fails = $null: then only "no row yet" counts, never a duplicate)
        $prev = if (-not "$prevTxt".Trim().StartsWith('[')) { $null } else { try { , @(@("$prevTxt" | ConvertFrom-Json) | Where-Object { $_ } | ForEach-Object { "$($_.thumbprint)".ToLowerInvariant() }) } catch { $null } }
        $j = ConvertTo-Json -InputObject @($weak | ForEach-Object { [ordered]@{ subject = $_.Subject; thumbprint = $_.Thumbprint; bits = $_.Bits } }) -Depth 4 -Compress
        foreach ($w in $weak) {
            $tg = "CustomerTrustCa|$($w.Thumbprint)"
            $again = $null -ne $prev -and @($prev) -notcontains "$($w.Thumbprint)".ToLowerInvariant()
            if (-not $again -and [int]"0$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ a = $script:EpsCustomerTrustWeakAction; t = $tg } -Query 'SELECT COUNT(*) FROM eps.AuditEvent WHERE Action = @a AND Target = @t')" -gt 0) { continue }
            [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action $script:EpsCustomerTrustWeakAction -Actor 'caj-eps-updater (customer trust layer)' -ActorSource 'job' -Target $tg `
                -Reason "CUSTOMER-TRUST-LAYER-1 v7: a self-signed root CA with a $($w.Bits)-bit RSA key, accepted with a warning on the customer's responsibility" -Outcome 'ok' `
                -After ([ordered]@{ subject = $w.Subject; thumbprint = $w.Thumbprint; bits = $w.Bits; warning = $w.Warning }))
            $n++
            & $Log 'Warning' "customer trust layer: accepted-weak - '$($w.Subject)' has a $($w.Bits)-bit RSA key (2048 bits or more is recommended); recorded in the audit trail"
        }
        & $save $j   # after the rows: a row that could not be written is tried again at the next run
    } catch { & $Log 'Warning' "customer trust layer: the accepted-weak record could not be written: $((("$($_.Exception.Message)") -split "`n")[0]) - tried again at the next run" }
    $n
}

function Add-EpsCustomerTrustToBody {
    <# PURE. The installer's job body (before its PUT) with the layer on - so an install re-run never drops it (framework point 5).
       Only called while the switch is on; a body without an identity, or one the rights list does not name, is returned as it is. #>
    param([Parameter(Mandatory)]$Body, [Parameter(Mandatory)][string]$VaultName)
    $b = ConvertTo-EpsCtHashtable $Body
    $idn = Get-EpsCustomerTrustIdentity -Resource $b
    if (-not $idn -or -not $b['properties'] -or @(Get-EpsCustomerTrustReaderNames) -notcontains (($idn -split '/')[-1])) { return $Body }
    $u = Update-CustomerTrustTemplate -Properties $b['properties'] -Action Add -KeyVaultSecretUrl (Get-EpsCustomerTrustSecretUrl -VaultName $VaultName) -Identity $idn -Route $script:EpsCustomerTrustRoute -ExpectedVaultName $VaultName.ToLowerInvariant()
    $b['properties'] = $u.Properties
    $b
}

function Add-EpsCustomerTrustKeepWeb {
    <# L6 / reviewer B M2: the installer's web app body (before its PUT) keeps the layer the RUNNING app carries: its stored value
       (listSecrets), checked again (Test-CustomerTrustPem), re-applied with Set-EpsCustomerTrustWebValue - so an install re-run
       drops nothing before the updater runs. -Existing = the running app as ARM read it ($null = a new app). An app without the
       layer, or a value that is not only CA certificates, = the body as it is. -> @{ Body; Line } #>
    param([Parameter(Mandatory)]$Body, $Existing, [Parameter(Mandatory)][string]$AppPath, [Parameter(Mandatory)][string]$VaultName, [string]$ApiVersion = $script:EpsApi.aca, [string]$What = 'the web app')
    if (-not $Existing) { return @{ Body = $Body; Line = '' } }
    $ex = ConvertTo-EpsCtHashtable $Existing
    if (-not (Test-EpsCustomerTrustWebMounted -Properties $ex['properties'])) { return @{ Body = $Body; Line = '' } }
    $stored = Get-EpsCustomerTrustStoredWebPem -AppPath $AppPath -ApiVersion $ApiVersion
    # 2.1.115 (v5 point 14): the stored copy byte-identical to the vault bundle (its SHA-256 tag, read through ARM) is CARRIED as it
    # is - an expired certificate never blocks a re-run; any other copy is fully checked (expiry included) before it is kept
    $vaultHash = ''
    if ("$AppPath" -match '^(/subscriptions/[^/]+/resourceGroups/[^/]+)/') {
        $vaultHash = try { "$((Invoke-EpsArm -Path "$($Matches[1])/providers/Microsoft.KeyVault/vaults/$VaultName/secrets/$((Get-CustomerTrustConstant).SecretName)" -ApiVersion $script:EpsCustomerTrustKvApi -AllowNotFound).tags.sha256)" } catch { '' }
    }
    $same = "$stored".Trim() -and $vaultHash -and (Get-EpsCustomerTrustPemHash -Pem $stored) -ceq $vaultHash
    $ck = if ($same) { @{ Pem = $stored; Why = '' } } else { Get-EpsCustomerTrustCheckedPem -Text $stored }
    if (-not $ck.Pem) { return @{ Body = $Body; Line = "WARNING customer trust layer: $What's own copy was not kept ($($ck.Why)) - the update job puts it in on its next run" } }
    $b = ConvertTo-EpsCtHashtable $Body
    try { $wv = Set-EpsCustomerTrustWebValue -Properties $b['properties'] -Pem $ck.Pem -StoredPem $(if ($same) { $stored } else { '' }) }
    catch { return @{ Body = $Body; Line = "WARNING customer trust layer: $What's own copy was not kept ($((("$($_.Exception.Message)") -split "`n")[0])) - the update job puts it in on its next run" } }
    $b['properties'] = $wv.Properties
    @{ Body = $b; Line = "customer trust layer: $What keeps its own copy of your root certificates$(if (@($wv.Expired).Count) { " ($(@($wv.Expired).Count) expired - carried as it is; renew it with Invardia support)" })" }
}

function Add-EpsCustomerTrustKeepUpdateJob {
    <# 2.1.115 (v4 point 13): the installer's UPDATE job body (before its PUT) keeps the layer the running update job carries - by the
       VALUE route like the web app (its stored value, never a Key Vault reference: the update job must always start). The move
       from an install before 2.1.115 (its update job still reads the reference, or carries nothing yet): the body gets the
       reference as before (Add-EpsCustomerTrustToBody) so the update job keeps its own TLS trust for its next run, and that run
       replaces it with its own value (read back) - the installer, run from outside the network, cannot read the bundle itself.
       -> @{ Body; Line } #>
    param([Parameter(Mandatory)]$Body, $Existing, [Parameter(Mandatory)][string]$JobPath, [Parameter(Mandatory)][string]$VaultName)
    $ex = if ($Existing) { ConvertTo-EpsCtHashtable $Existing } else { $null }
    if ($ex -and (Test-EpsCustomerTrustWebMounted -Properties $ex['properties'])) {
        return (Add-EpsCustomerTrustKeepWeb -Body $Body -Existing $Existing -AppPath $JobPath -VaultName $VaultName -ApiVersion $script:EpsApi.acajob -What 'the update job')
    }
    @{ Body = (Add-EpsCustomerTrustToBody -Body $Body -VaultName $VaultName); Line = 'customer trust layer: the update job keeps the Key Vault reference until its next run puts its own copy in' }
}

function Get-EpsCustomerTrustSwitchPatch {
    <# PURE. The update job (as ARM read it) -> @{ Template (a copy: EPS_CustomerTrust = on added on the container 'eps', or taken
       off); From; To } or $null when it already says so. Only that env value changes. #>
    param([Parameter(Mandatory)]$Job, [bool]$On)
    $t0 = $Job.properties.template
    if (-not $t0 -or -not @($t0.containers | Where-Object { "$($_.name)" -eq 'eps' }).Count) { return $null }
    $from = if (Get-EpsCustomerTrustSwitch -Job $Job) { 'on' } else { 'off' }
    $to = if ($On) { 'on' } else { 'off' }
    if ($from -eq $to) { return $null }
    $t = ConvertTo-EpsCtHashtable $t0
    $c = @($t['containers'] | Where-Object { "$($_['name'])" -eq 'eps' })[0]
    $env = [System.Collections.Generic.List[object]]::new()
    foreach ($e in @($c['env'])) { if ($e -and "$($e['name'])" -cne $script:EpsCustomerTrustSwitch) { $env.Add($e) } }
    if ($On) { $env.Add([ordered]@{ name = $script:EpsCustomerTrustSwitch; value = 'on' }) }
    $c['env'] = $env.ToArray()
    @{ Template = $t; From = $from; To = $to }
}

function Set-EpsCustomerTrustSwitch {
    <# The install setting on the update job: one read, one template PATCH when it differs, one read back. Throws when it does not
       read back (the setup script stops there). Returns the line to print. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)]$Names, [bool]$On, [int]$PollSeconds = 15)
    $path = Get-EpsCustomerTrustUpdateJobPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Names $Names
    $name = ($path -split '/')[-1]
    $p = Get-EpsCustomerTrustSwitchPatch -Job (Invoke-EpsArm -Path $path -ApiVersion $script:EpsApi.acajob) -On $On
    if (-not $p) { return "${name}: the setting $($script:EpsCustomerTrustSwitch) already says $(if ($On) { 'on' } else { 'off' })" }
    [void](Invoke-EpsArm -Method PATCH -Path $path -ApiVersion $script:EpsApi.acajob -Body @{ properties = @{ template = $p.Template } } -PollSeconds $PollSeconds -TimeoutRetry 1)
    $now = if (Get-EpsCustomerTrustSwitch -Job (Invoke-EpsArm -Path $path -ApiVersion $script:EpsApi.acajob)) { 'on' } else { 'off' }
    if ($now -ne $p.To) { throw "${name}: the setting $($script:EpsCustomerTrustSwitch) was written ($($p.From) -> $($p.To)) but reads back $now" }
    "${name}: the setting $($script:EpsCustomerTrustSwitch) $($p.From) -> $($p.To) - written and read back"
}

function Get-EpsCustomerTrustRunningUpdate {
    # M1 (reviewer A): the update job's execution that runs now ('' = none) - -Remove waits for it (it could put the layer back)
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)]$Names)
    $path = Get-EpsCustomerTrustUpdateJobPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Names $Names
    "$(@(@(Get-EpsCtArmAll -Path "$path/executions" -ApiVersion $script:EpsApi.acajob) | Where-Object { $_ -and "$($_.properties.status)" -in 'Running', 'Processing' } | ForEach-Object { "$($_.name)" })[0])"
}

function Invoke-EpsCustomerTrustRemove {
    <#
      -Remove, in THIS order (reviewer A M1 / B M4): (1) refused while an update execution runs ("wait for the update run <name> to
      end"); (2) the switch OFF first, read back - from here no run puts the layer back; (3) the layer off every app and job, each
      read back (the switch read again from ARM before each write) - not every one = CT-SCRIPT-KEPT, the secret kept; (4) the read
      rights on the item removed, read back; (5) 2.1.127 (Invardia ruling 2026-12-11): the secret DISABLED through ARM (never
      deleted, never purged), read back; (6) the removal marker on the vault, read back. Every step is ARM - a private vault needs
      no data-plane probe any more. Throws on (1) and on a step that does not read back. -> the lines.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)]$Names, [int]$PollSeconds = 15)
    $running = Get-EpsCustomerTrustRunningUpdate -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Names $Names
    if ($running) { throw "wait for the update run $running to end, then run this again - nothing was changed" }
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add((Set-EpsCustomerTrustSwitch -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Names $Names -On $false -PollSeconds $PollSeconds))
    $r = Invoke-EpsCustomerTrustConverge -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Action Remove -Names $Names -PollSeconds $PollSeconds
    foreach ($l in $r.Lines) { $lines.Add($l) }
    # (2.1.115: the shared CT-SCRIPT-KEPT wording - the secret is never deleted while an app or job still carries the layer)
    if ($r.State -eq 'error') { throw "$(Get-EpsCtText -Id 'CT-SCRIPT-KEPT') ($(@($r.Lines | Where-Object { $_ -like 'WARNING*' }) -join ' | '))" }
    foreach ($l in @(Revoke-EpsCustomerTrustReaders -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName "$($Names.KeyVault)")) { $lines.Add($l) }
    # 2.1.127 (Invardia ruling 2026-12-11, CT-SCRIPT-EX-REMOVE): the secret DISABLED through ARM (never deleted), read back
    $lines.Add((Disable-EpsCustomerTrustSecret -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName "$($Names.KeyVault)"))
    # 2.1.115 (v5 point 16): the deliberate-removal marker on the install's OWN vault, every other tag kept, read back
    $lines.Add((Set-EpsCustomerTrustRemovalMarker -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName "$($Names.KeyVault)" -Action Mark))
    @($lines)
}

function Set-EpsCustomerTrustRemovalMarker {
    <#
      2.1.115 (framework CUSTOMER-TRUST-LAYER-1 v5 point 16, shared helper 1.0.4): the tag eps-customer-trust-removed = removed-<UTC>
      on the install's OWN Key Vault - -Action Mark (what -Remove writes), -Action Clear (what a new setup does). A Key Vault PATCH
      replaces the whole tags object, so the helper's Update-CustomerTrustRemovalTag returns them ALL (every other tag kept); one
      PATCH only when it changes, then read back with Test-CustomerTrustRemovalTag. Throws when it does not read back. Returns the line.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$VaultName,
          [Parameter(Mandatory)][ValidateSet('Mark', 'Clear')][string]$Action, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    $path = Get-EpsCustomerTrustVaultPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $VaultName
    $p = $script:EpsCustomerTrustProductCode
    $u = Update-CustomerTrustRemovalTag -Tags (Invoke-EpsArm -Path $path -ApiVersion $script:EpsCustomerTrustKvApi).tags -Product $p -Action $Action -Now $Now
    if ($u.Changed) { [void](Invoke-EpsArm -Method PATCH -Path $path -ApiVersion $script:EpsCustomerTrustKvApi -Body @{ tags = $u.Tags }) }
    $back = Test-CustomerTrustRemovalTag -Tags (Invoke-EpsArm -Path $path -ApiVersion $script:EpsCustomerTrustKvApi).tags -Product $p
    if ($Action -eq 'Mark' -and -not $back.Marked) { throw "the removal marker $($u.Name) on $VaultName does not read back" }
    if ($Action -eq 'Clear' -and $back.Marked) { throw "the removal marker $($u.Name) on $VaultName is still there after it was taken off" }
    if ($Action -eq 'Mark') { "${VaultName}: the removal marker $($u.Name) = $($u.Value) written and read back (every other tag kept)" }
    elseif ($u.Changed) { "${VaultName}: the removal marker $($u.Name) taken off and read back (set up again)" }
    else { "${VaultName}: no removal marker to take off" }
}

function Get-EpsCustomerTrustPemHash {
    # PURE. The SHA-256 (lower-case hex) of the bundle as written - kept as the item's tag and on the web app's container
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Pem)
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Pem))).ToLowerInvariant()
}

function Set-EpsCustomerTrustSecret {
    <# The bundle (ONLY the helper's NormalizedPem) as the item customer-trust-ca in the install's own vault, through ARM (the
       control plane reaches a private vault); read back by its tag sha256 and enabled - the value is never read back or printed. #>
    # 2.1.127 (Invardia ruling 2026-12-11; framework 2026-12-13 "text made consistent"): the ARM PUT is the path (a private vault is
    # reached through ARM) - a secret a -Remove DISABLED gets the new value as a new version, enabled again. A secret found
    # SOFT-DELETED (the conflict ObjectIsDeletedButRecoverable - an older delete; public and private installs alike, ARM cannot
    # recover it) stops setup with the shared CT-SCRIPT-RECOVER text - nothing written, never a recover, never a purge.
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$VaultName, [Parameter(Mandatory)][string]$Pem)
    $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.KeyVault/vaults/$VaultName/secrets/$((Get-CustomerTrustConstant).SecretName)"
    $h = Get-EpsCustomerTrustPemHash -Pem $Pem
    try { [void](Invoke-EpsArm -Method PUT -Path $path -ApiVersion $script:EpsCustomerTrustKvApi -Body @{ tags = @{ sha256 = $h; setBy = 'Set-EpsCustomerTrustCa' }; properties = @{ value = $Pem; contentType = 'application/x-pem-file'; attributes = @{ enabled = $true } } }) }
    catch {
        if (Test-EpsCustomerTrustDeletedConflict -Message "$($_.Exception.Message)") { throw (Get-EpsCtText -Id 'CT-SCRIPT-RECOVER' -Values @{ vault = $VaultName }) }
        throw
    }
    $b = Invoke-EpsArm -Path $path -ApiVersion $script:EpsCustomerTrustKvApi -AllowNotFound
    if (-not $b -or "$($b.tags.sha256)" -ne $h -or $b.properties.attributes.enabled -eq $false) { throw "the item $((Get-CustomerTrustConstant).SecretName) in $VaultName does not read back as written" }
    "$VaultName/$((Get-CustomerTrustConstant).SecretName): written and read back (enabled, SHA-256 $($h.Substring(0, 12))...)"
}

function Get-EpsCustomerTrustItemScope {
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$VaultName)
    "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.KeyVault/vaults/$VaultName/secrets/$((Get-CustomerTrustConstant).SecretName)"
}

function Grant-EpsCustomerTrustReaders {
    <# Key Vault Secrets User on the ONE item customer-trust-ca (never the vault) for each identity that reads the reference - ONLY
       identities eps-rights.json names for it (Get-EpsCustomerTrustReaderNames), only of the install's own resource group, and
       NEVER the web identity (refused by name); each read back. Returns the lines to print; throws when one does not read back. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$VaultName, [string[]]$IdentityIds = @(), [string]$WebIdentityName = 'id-eps-web')
    $sub = "/subscriptions/$SubscriptionId"
    $scope = Get-EpsCustomerTrustItemScope -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $VaultName
    $role = "$sub/providers/Microsoft.Authorization/roleDefinitions/$($script:EpsRole.KvSecretsUser)"
    $allowed = @(Get-EpsCustomerTrustReaderNames)
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($id in @($IdentityIds | Where-Object { $_ } | Sort-Object -Unique)) {
        $leaf = ($id -split '/')[-1]
        if ($leaf -ieq 'id-eps-web' -or $leaf -ieq $WebIdentityName) { $lines.Add("WARNING ${leaf}: the web identity never gets a Key Vault right - not granted (the web app holds its own copy)"); continue }
        if ($allowed -notcontains $leaf) { $lines.Add("WARNING ${leaf}: not in the rights list for this - not granted"); continue }
        if ($id -notlike "$sub/resourceGroups/$ResourceGroup/providers/Microsoft.ManagedIdentity/userAssignedIdentities/*") { $lines.Add("WARNING ${leaf}: not an identity of this install's resource group - not granted"); continue }
        $pid0 = "$((Invoke-EpsArm -Path $id -ApiVersion $script:EpsApi.mi).properties.principalId)"
        if (-not $pid0) { throw "the identity $leaf has no principal id" }
        Invoke-EpsWithRetry { Add-EpsRoleAssignment -Scope $scope -RoleDefinitionId $role -PrincipalId $pid0 }
        $has = @(@(Get-EpsArmList -Path "$scope/providers/Microsoft.Authorization/roleAssignments" -ApiVersion $script:EpsApi.rbac) | Where-Object { $_.properties.principalId -eq $pid0 -and "$($_.properties.roleDefinitionId)" -like "*/roleDefinitions/$($script:EpsRole.KvSecretsUser)" })
        if (-not $has.Count) { throw "$leaf does not hold Key Vault Secrets User on $((Get-CustomerTrustConstant).SecretName) after the grant" }
        $lines.Add("${leaf}: Key Vault Secrets User on the item $((Get-CustomerTrustConstant).SecretName) only - read back")
    }
    @($lines)
}

function Revoke-EpsCustomerTrustReaders {
    <# L4 (reviewer A): -Remove takes the read rights scoped EXACTLY to the item customer-trust-ca off (Key Vault Secrets User only;
       a right on the vault or any other scope is never touched), read back. Returns the lines to print; throws when one stays. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$VaultName)
    $scope = Get-EpsCustomerTrustItemScope -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $VaultName
    $mine = { @(@(@(Get-EpsArmList -Path "$scope/providers/Microsoft.Authorization/roleAssignments" -ApiVersion $script:EpsApi.rbac)) | Where-Object { $_ -and "$($_.properties.scope)".TrimEnd('/') -ieq $scope -and "$($_.properties.roleDefinitionId)" -like "*/roleDefinitions/$($script:EpsRole.KvSecretsUser)" }) }
    $lines = [System.Collections.Generic.List[string]]::new()
    $have = & $mine
    foreach ($a in $have) { [void](Invoke-EpsArm -Method DELETE -Path "$($a.id)" -ApiVersion $script:EpsApi.rbac -AllowNotFound) }
    $left = & $mine
    if ($left.Count) { throw "$($left.Count) read right(s) on $((Get-CustomerTrustConstant).SecretName) are still there after the removal" }
    $lines.Add("$($have.Count) read right(s) on the item $((Get-CustomerTrustConstant).SecretName) removed - read back: none left")
    @($lines)
}
