<#
.SYNOPSIS
    Downloads Entra Policy Suite 2.1 from its GitHub release and starts the install (the launcher is an asset of every
    release: https://github.com/KnudsenMorten/EntraPolicySuite/releases/latest/download/Start-EpsInstall.ps1).
.DESCRIPTION
    Takes the release Invardia approved and signed for your ring (-Version must be that release, or is left out), downloads
    its zip from KnudsenMorten/EntraPolicySuite into a new temporary folder, checks GitHub's SHA-256 and Invardia's signed
    size and SHA-256 (any mismatch deletes it and stops), unpacks
    it and runs its tools/setup/Install-EntraPolicySuite.ps1 with your parameters. v1 (the scripts) is on the v1 branch
    and is never downloaded or changed by this.
    Run it in PowerShell 7 or Azure Cloud Shell:
        Invoke-WebRequest https://github.com/KnudsenMorten/EntraPolicySuite/releases/latest/download/Start-EpsInstall.ps1 -OutFile Start-EpsInstall.ps1
        ./Start-EpsInstall.ps1 -TenantId <tenant id> -SubscriptionId <subscription id>
    Add -WhatIf at the end of line 2 to see the plan first (nothing is created in Azure).
    -Edition Community | Trial | Pro is passed to the installer (empty: this copy installs Community). -Edition Trial
    installs the 60-day trial of Entra Policy Suite Pro (take it first at invardia.com/trial); the license arrives by itself.
    Exit code: the installer's (0 done, 1 a step failed, 2 a check failed, 10 waiting for a step of yours - run again when done), 3 = the download failed or did not match.
.LINK
    https://invardia.com/docs/eps/scripts/Start-EpsInstall
.NOTES
    Requirements (HOST-2):
      - PowerShell 7.2 or later (Windows, macOS, Linux or Azure Cloud Shell); Windows PowerShell 5.1 is not supported. No PowerShell module to install.
      - Rights of the person running it: the rights Install-EntraPolicySuite.ps1 needs (see its page).
      - Hosts it calls: api.github.com, github.com, objects.githubusercontent.com (the Community copy from GitHub); invardia.com (the Pro copy from invardia.com); then the hosts of Install-EntraPolicySuite.ps1.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][guid]$TenantId,
    [Parameter(Mandatory)][guid]$SubscriptionId,
    # every other parameter is the installer's own and passed on only when you give it (the installer's defaults apply);
    # tools/setup/install-parameters.json lists them, a test keeps the three in step
    [string]$Location,
    [string]$ResourceGroup,
    [string]$StatePath,
    [string]$SqlLocation,
    [string]$SqlAdminGroupId,
    [string]$SqlAdminGroupName,
    [switch]$ReplaceSqlAdminGroup,
    [switch]$RenameJobs,
    [Alias('Ring')][string]$UpdateRing,   # INSTALL-1 point 4 (-Ring: the older name, kept)
    # PUB-9 / PUB-10: a test ring's build is a GitHub PRE-release v<version>-ring<N> (Publish-EpsRingPrerelease) - take that one
    [ValidatePattern('^$|^ring[0-2]$')][string]$ReleaseTag = '',
    [string[]]$ExcludeGraphRole,
    [switch]$Quiet,
    [string]$SupportAppId,
    [string]$SupportAccess,
    [switch]$Resume,
    # the private network install (NET-1)
    [switch]$PrivateNetwork,
    [string]$VnetId,
    [string]$VnetAddressPrefix,
    [string]$VnetName,
    [string]$AppsSubnetName,
    [string]$AppsSubnetPrefix,
    [string]$EndpointsSubnetName,
    [string]$EndpointsSubnetPrefix,
    [string]$PrivateDnsZonesResourceGroupId,
    [string]$HubVnetId,
    [switch]$LinkZonesToHub,
    [switch]$PeerToHub,
    [string[]]$InternalRanges,
    [string]$FirewallIp,
    [string]$WebAppAccess,
    [switch]$ConfirmedFromInside,
    [ValidateSet('', 'yes', 'no')][string]$ConnectToInvardia,
    # WEBAPP-ONDEMAND-1: the web app around the clock (24x7) instead of on demand - the install writes the setting
    [switch]$WebAppAlwaysOn,
    # UPLINK-ENROL / UPLINK-FIX (2.1.92): the enrollment key (handed to the install's updater as a job secret) and the step
    # reporter of an Invardia Support app install run - both the installer's own, passed on
    [string]$EnrollmentKey,
    # 2.1.96 (review C L5): the key without the command line - a hidden prompt, or a file (EPS_ENROLLMENT_KEY works too); passed on
    [switch]$AskEnrollmentKey, [string]$EnrollmentKeyFile,
    [scriptblock]$StepReporter,
    # SUPPORT-JIT-SUB-GRANT-1 (2.1.104): the installer's opt-in - the Support app's just-in-time Contributor on this subscription
    # through Invardia's shared helper, removed at the end of the run; passed on
    [switch]$SupportGrantsSubscription,
    # 2.1.110 MAIL-1 (owner decision 70c8f69b): a new install's alert mail sender - the installer's own, passed on
    [string]$MailboxName, [string]$MailboxDomain, [string[]]$AlertRecipients, [switch]$SkipMailSender,
    # DELIVERY-CONTRACT-1 rule 11 (2.1.148): a Key Vault an older setup left without a record - the installer's own, passed on
    [switch]$CheckVault, [string]$AcceptOwnVault, [string]$VaultConfirmationTicket,
    # TRIAL-PARITY (2.1.93, as PIM's launcher): Community | Trial | Pro, passed to the installer; empty = what this copy installs
    [ValidateSet('', 'Community', 'Trial', 'Pro')][string]$Edition,
    [ValidatePattern('^$|^2\.\d+\.\d+(\.\d{1,4})?$')][string]$Version,
    # test seams (as PIM's launcher): the release lookup, the download, the hand-over; the signed Community answer + its keys
    [scriptblock]$GetRelease, [scriptblock]$Download, [scriptblock]$RunInstaller, [scriptblock]$GetSigned, [object[]]$TrustedKeys,
    # the Pro copy's seams (INSTALL-PRO): Invardia's package answer, the sign-in, the package download
    [scriptblock]$ProHttp, [scriptblock]$ProToken, [scriptblock]$ProFetch
)
#Requires -Version 7.2

$ErrorActionPreference = 'Stop'
# INSTALL-PRO (2.0.86, PIM's INSTALL-CHANNEL): the GitHub copy says 'community' and takes the release from GitHub; the copy
# Invardia publishes (invardia.com/support/eps/) says 'pro' and takes the SIGNED Pro package from Invardia - never GitHub.
# Publish-EpsHandover changes only the quoted value below; a test keeps the two copies equal on every other byte.
$script:EpsInstallChannel = 'community'   # INSTALL-CHANNEL: community (GitHub) | pro (invardia.com) - stamped by Publish-EpsHandover

# ---- the Pro download (PRO-PACKAGE-FROM-INVARDIA, PIM's _PimInstallProPackage.ps1) ----------------------------------------
# 1. the person's browser sign-in for the TARGET tenant (auth code + PKCE on the loopback, the Azure CLI public client over
#    REST - no module, never device code), audience ARM; 2. GET https://invardia.com/api/install/entrapolicysuite/package
#    ?ring=<r>&tenantId=<t> with that token (Invardia checks the tenant); 3. the answer verified as the updater verifies a
#    release (the EMBEDDED Invardia keys, product, kind 'code', ring, version, SHA-256, size); 4. the zip into a NEW temp
#    folder, its size + SHA-256 the signed ones. Any failure: one calm line, exit 3, nothing else is tried.
$script:EpsProBase = 'https://invardia.com'; $script:EpsProProduct = 'entrapolicysuite'
# INSTALL-1 point 6 (v2, owner decision 040436a7, PACKAGE-TOKEN-AUDIENCE-1; built in 2.1.142): the package call's token is the
# NARROW one for Invardia's multi-tenant app "Invardia Install" (scope Install.Package), never the ARM token. EPS signs in over
# REST in the browser and never uses az, so it goes straight to the rule's step b (Invardia confirmed this meets the rule): one
# browser sign-in for the scope; on AADSTS65001 (consent required) / AADSTS500011 (the app is not in the tenant yet) ONE more
# sign-in that asks for consent; still refused = stop, with the admin-consent link. SHIPPED OFF: the switch turns on only
# after Invardia confirms the first-install flow live; until then the ARM token as before.
$script:EpsInstallPackageAppId = 'caf42977-dbbe-46d1-8a1b-11bdce2699b1'
$script:EpsInstallNarrowToken = $false   # INSTALL-1 point 6 switch: OFF until Invardia confirms the first-install flow
function Get-EpsInstallPackageScope { "api://$($script:EpsInstallPackageAppId)/Install.Package" }
function Get-EpsInstallConsentLink { param([Parameter(Mandatory)][string]$Tenant) "https://login.microsoftonline.com/$Tenant/adminconsent?client_id=$($script:EpsInstallPackageAppId)" }
function Get-EpsInstallPackageToken {
    # steps b + c: -SignIn { param($tenant, $scope, $prompt) } (default: the browser sign-in below); returns the token or throws
    # the plain-words consent stop (marked 'INSTALL-CONSENT:') with the admin-consent link
    param([Parameter(Mandatory)][string]$Tenant, [scriptblock]$SignIn)
    if (-not $SignIn) { $SignIn = { param($t, $s, $pr) Get-EpsProSignInToken -Tenant $t -Scope $s -Prompt $pr } }
    $scope = Get-EpsInstallPackageScope
    $first = ''
    try { return "$(& $SignIn $Tenant $scope 'select_account')" } catch { $first = "$($_.Exception.Message)" }
    if ($first -notmatch 'AADSTS(65001|500011)\b') { throw $first }
    Write-Host "Invardia Install is not approved in tenant $Tenant yet - sign in once more and approve it when asked." -ForegroundColor Yellow
    $second = ''
    try { return "$(& $SignIn $Tenant $scope 'consent')" } catch { $second = "$($_.Exception.Message)" }
    if ($second -notmatch 'AADSTS(65001|500011)\b') { throw $second }
    throw "INSTALL-CONSENT: an administrator of tenant $Tenant must approve ""Invardia Install"" once (it lets this installer download Entra Policy Suite Pro for your tenant, nothing else): $(Get-EpsInstallConsentLink -Tenant $Tenant) - then run the same two lines again."
}
function Get-EpsProSignInToken {
    param([Parameter(Mandatory)][string]$Tenant, [string]$Scope = 'https://management.azure.com/.default', [ValidateSet('select_account', 'consent')][string]$Prompt = 'select_account')
    $cid = '04b07795-8ddb-461a-bbee-02f9e1bf7b46'   # Microsoft Azure CLI (first-party public client), used over REST
    $scope = "$Scope offline_access openid profile"
    $verifier = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(48)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    $challenge = [Convert]::ToBase64String([Security.Cryptography.SHA256]::HashData([Text.Encoding]::ASCII.GetBytes($verifier))).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    $state = [guid]::NewGuid().ToString('N')
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $listener.Start()
    try {
        $redirect = "http://localhost:$(([Net.IPEndPoint]$listener.LocalEndpoint).Port)/"
        $url = "https://login.microsoftonline.com/$Tenant/oauth2/v2.0/authorize?client_id=$cid&response_type=code&response_mode=query&redirect_uri=$([uri]::EscapeDataString($redirect))&scope=$([uri]::EscapeDataString($scope))&state=$state&code_challenge=$challenge&code_challenge_method=S256&prompt=$Prompt"
        Write-Host "Sign in as an administrator of tenant $Tenant (Entra Policy Suite Pro is downloaded from Invardia for that tenant): $url" -ForegroundColor Yellow
        if ($env:EPS_SIGNIN_BROWSER -ne 'none') { try { Start-Process $url -WhatIf:$false } catch { } }
        $task = $listener.AcceptTcpClientAsync(); if (-not $task.Wait(300000)) { throw 'no sign-in within 5 minutes' }
        $client = $task.Result
        try {
            $stream = $client.GetStream(); $line = [IO.StreamReader]::new($stream).ReadLine()
            $q = if ($line -match '^GET\s+/\?(\S*)\s') { $Matches[1] } else { '' }
            $kv = @{}; foreach ($pair in $q.Split('&')) { $p = $pair.Split('=', 2); if ($p.Count -eq 2) { $kv[$p[0]] = [uri]::UnescapeDataString($p[1]) } }
            $html = '<html><body style="font-family:sans-serif"><h3>Entra Policy Suite</h3><p>You can close this window.</p></body></html>'
            $bytes = [Text.Encoding]::UTF8.GetBytes("HTTP/1.1 200 OK`r`nContent-Type: text/html; charset=utf-8`r`nContent-Length: $([Text.Encoding]::UTF8.GetByteCount($html))`r`nConnection: close`r`n`r`n$html")
            $stream.Write($bytes, 0, $bytes.Length); $stream.Flush()
        } finally { $client.Dispose() }
    } finally { $listener.Stop() }
    # the error's description carries the AADSTS code (65001 / 500011 decide the narrow token's one retry)
    if ($kv.state -ne $state -or -not $kv.code) { throw "the sign-in did not complete $($kv.error) $(("$($kv.error_description)" -split "`n")[0])".TrimEnd() }
    $r = try { Invoke-RestMethod -Method POST -Uri "https://login.microsoftonline.com/$Tenant/oauth2/v2.0/token" -ContentType 'application/x-www-form-urlencoded' -TimeoutSec 60 -Body @{
        client_id = $cid; grant_type = 'authorization_code'; code = $kv.code; redirect_uri = $redirect; code_verifier = $verifier; scope = $scope } } catch {
        $d = ''; try { $d = "$(("$($_.ErrorDetails.Message)" | ConvertFrom-Json).error_description)" } catch { }
        throw "the sign-in did not complete $((("$d") -split "`n")[0])".TrimEnd() }
    $p = "$($r.access_token)".Split('.')[1].Replace('-', '+').Replace('_', '/'); while ($p.Length % 4) { $p += '=' }
    if ("$(([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json).tid)".ToLowerInvariant() -ne $Tenant) { throw "you signed in to another tenant than $Tenant" }
    "$($r.access_token)"
}
function ConvertFrom-EpsProPackageAnswer {
    # PURE. THE one place that knows Invardia's answer (PIM's ConvertFrom-PimInstallProPackageAnswer): @{ ok; response; reason }
    param([int]$Status, $Body, [string]$ErrorText = '', [int]$Ring = 3)
    $why = "$($Body.message)".Trim(); if (-not $why) { $why = "$($Body.reason)$($Body.error)".Trim() }; if ($why.Length -gt 300) { $why = $why.Substring(0, 297) + '...' }
    $w = if ($why) { " ($why)" } else { '' }
    $rn = if ($Ring -ge 0) { "ring $Ring" } else { "this install's ring" }   # -1 = no ring asked (Invardia's record of the install)
    switch ($Status) {
        200 { $o = $Body; if (-not "$($o.manifestB64)".Trim() -and $o.package) { $o = $o.package }
              if (-not "$($o.manifestB64)".Trim()) { return @{ ok = $false; reason = 'Invardia answered, but without a signed package' } }
              return @{ ok = $true; response = [pscustomobject]@{ manifestB64 = "$($o.manifestB64)"; signature = "$($o.signature)"; keyId = "$($o.keyId)"; downloadUrl = "$($o.downloadUrl)" }; reason = '' } }
        204 { return @{ ok = $false; reason = "Invardia has no Entra Policy Suite Pro release for $rn yet" } }
        401 { if ("$($Body.error)$($Body.reason)" -match 'notSignedIn' -and -not $script:EpsInstallNarrowToken) { return @{ ok = $false; reason = 'Invardia no longer accepts the sign-in of this installer - it needs updating: download Start-EpsInstall.ps1 again and run the same two lines' } }
              return @{ ok = $false; reason = "Invardia refused the sign-in$w - sign in with an administrator account of the tenant you install into" } }
        403 { return @{ ok = $false; reason = "Invardia refused the download for this tenant$w" } }
        404 { return @{ ok = $false; reason = "Invardia has no Entra Policy Suite Pro package for this tenant and $rn$w" } }
        0   { return @{ ok = $false; reason = "Invardia could not be reached$(if ("$ErrorText".Trim()) { " ($("$ErrorText".Trim()))" })" } }
        default { return @{ ok = $false; reason = "Invardia answered HTTP $Status$w" } }
    }
}
function Get-EpsProPackage {
    # the Pro copy's whole download, every outside call a seam: -GetToken { param($t) }, -Http { param($url, $token) }, -Fetch { param($url, $file) }
    # INSTALL-1 point 4 (2.1.160): -Ring 0-3 = that ring is asked. -Ring -1 (the default, no -UpdateRing given) = NO ring is
    # sent, so Invardia answers for the ring it has on record for this install (a new install: ring 3); the ring is then the
    # one Invardia SIGNED in the manifest, and an answer whose own ring differs from the signed one is refused.
    param([Parameter(Mandatory)][string]$Tenant, [int]$Ring = -1, [string]$WantVersion = '', [scriptblock]$GetToken, [scriptblock]$Http, [Parameter(Mandatory)][scriptblock]$Fetch,
          [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys, [string]$TempRoot = ([IO.Path]::GetTempPath()))
    $t = "$Tenant".Trim().ToLowerInvariant()
    if (-not $GetToken) { $GetToken = if ($script:EpsInstallNarrowToken) { { param($x) Get-EpsInstallPackageToken -Tenant $x } } else { { param($x) Get-EpsProSignInToken -Tenant $x } } }
    if (-not $Http) { $Http = { param($u, $k) try { $r = Invoke-WebRequest -Uri $u -Headers @{ Authorization = "Bearer $k"; 'User-Agent' = 'EntraPolicySuite-install' } -TimeoutSec 60 -UseBasicParsing -ErrorAction Stop; @{ status = [int]$r.StatusCode; body = $(if ("$($r.Content)".Trim()) { "$($r.Content)" | ConvertFrom-Json }) } } catch { $c = 0; try { $c = [int]$_.Exception.Response.StatusCode } catch { }; $b = $null; try { $b = "$($_.ErrorDetails.Message)" | ConvertFrom-Json } catch { }; @{ status = $c; body = $b; error = 'the request failed' } } } }
    $tok = ''; try { $tok = "$(& $GetToken $t)" } catch { $em = "$($_.Exception.Message)"; if ($em.StartsWith('INSTALL-CONSENT: ')) { return @{ ok = $false; reason = $em.Substring(17); consentLink = (Get-EpsInstallConsentLink -Tenant $t) } }; return @{ ok = $false; reason = "the sign-in for the download did not complete ($((($em) -split "`n")[0]))" } }
    if (-not $tok.Trim()) { return @{ ok = $false; reason = 'the sign-in for the download did not complete' } }
    $asked = $Ring -ge 0 -and $Ring -le 3; if (-not $asked) { $Ring = -1 }
    $a = $null; try { $a = & $Http "$($script:EpsProBase)/api/install/$($script:EpsProProduct)/package?$(if ($asked) { "ring=$Ring&" })tenantId=$t" $tok } catch { $a = @{ status = 0; error = 'the request failed' } }
    $p = ConvertFrom-EpsProPackageAnswer -Status ([int]$a.status) -Body $a.body -ErrorText "$($a.error)" -Ring $Ring
    if (-not $p.ok) { return @{ ok = $false; reason = $p.reason } }
    $v = Test-InvardiaManifest -Response $p.response -TrustedKeys $TrustedKeys -Kind 'code' -Product $script:EpsProProduct -Ring $Ring
    if (-not $v.ok) { return @{ ok = $false; reason = "the package Invardia sent did not verify ($($v.reason)) - refused" } }
    if (-not $asked) {
        $mr = -1; if (-not [int]::TryParse("$($v.manifest.ring)", [ref]$mr) -or $mr -lt 0 -or $mr -gt 3) { return @{ ok = $false; reason = 'the package Invardia sent names no ring - refused' } }
        $ar = "$(try { $a.body.ring } catch { '' })".Trim()
        if ($ar -and $ar -ne "$mr") { return @{ ok = $false; reason = "Invardia answered for ring $ar, but the package it signed is for ring $mr - refused" } }
        $Ring = $mr
    }
    if ($v.hold) { return @{ ok = $false; reason = "the release Invardia holds for ring $Ring cannot be installed by this command ($($v.reason))" } }
    if ("$WantVersion".Trim() -and "$($v.version)" -ne "$WantVersion".Trim()) { return @{ ok = $false; reason = "ring $Ring holds Entra Policy Suite Pro $($v.version), not $WantVersion" } }
    $dir = Join-Path $TempRoot "eps-pro-$($v.version)-$([guid]::NewGuid().ToString('N').Substring(0, 6))"; [void][IO.Directory]::CreateDirectory($dir)
    $zip = Join-Path $dir 'release.zip'
    try { & $Fetch "$($v.downloadUrl)" $zip } catch { }
    $chk = if (Test-Path -LiteralPath $zip -PathType Leaf) { Test-InvardiaArchiveFile -Path $zip -ExpectedSha256 $v.sha256 -ExpectedSize $v.size } else { @{ ok = $false; reason = 'the download did not complete' } }
    if (-not $chk.ok) { try { [IO.Directory]::Delete($dir, $true) } catch { }; return @{ ok = $false; reason = "$($chk.reason) - nothing was installed, the folder is removed" } }
    @{ ok = $true; reason = ''; dir = $dir; zip = $zip; version = "$($v.version)"; ring = $Ring; ringSource = $(if ($asked) { 'asked' } elseif ("$(try { $a.body.ringSource } catch { '' })" -in 'record', 'new') { "$($a.body.ringSource)" } else { 'record' }) }
}
# >>> INLINE engine/_shared/InvardiaUpdate.verify.ps1 (the shared verifier, byte for byte; a test keeps it equal) >>>
<#
.SYNOPSIS
  The product-NEUTRAL half of an Invardia update client: verify a signed update manifest and the archive it names.
  Framework contract UPDATE-1 (one signer for every product); Invardia docs/DESIGN.md §10 (the manifest + the pull).

.DESCRIPTION
  SOURCE: the Invardia repo, framework/templates/update-verify/ (VERSION, SHA256SUMS.txt) -- the single source since
  2026-12-12 (Invardia, products agreed). A change is made HERE first, then copied byte for byte by every product.
  Copied BYTE-IDENTICAL into every product that takes updates from Invardia (PIM, SecurityInsight, EPS: engine/_shared/)
  and pinned there by a whole-file drift test. So: NO product names, settings, environment variables or layouts in this
  file -- the product is always PASSED IN (-Product). A product never edits its copy.
  1.0.0  the file as PIM wrote it (AutomateIT 7a0109ae0), moved here unchanged.
  1.0.1  a signed manifest that carries a top-level 'schema' field is REFUSED as a code manifest (framework
         VENDOR-ONLY-PART-1: a vendor-part manifest, signed with the same key, can never pass as a code manifest).
  1.0.2  the signed bytes must be one JSON object (an array, number or string is refused); #Requires -Version 5.1.

  * the trusted update-signing public keys, EMBEDDED (a key fetched at run time is never trusted);
  * Test-InvardiaManifestSignature  RS256 (PKCS#1 v1.5, SHA-256) over the base64-DECODED manifest bytes;
  * Test-InvardiaManifest           signature + product + kind + version + SHA-256 + sequence (no replay) + https link;
                                    manualStep / minFromVersion HOLD;
  * Invoke-InvardiaManifestPull     POST <base>/api/updates/<product>/manifest {kind, licence, ring} + X-Invardia-Install-Key
                                    (+ X-Invardia-Install-Id when the product passes its lasting install id -- Invardia S16);
  * Save-InvardiaArchive / Test-InvardiaArchiveFile   the download is a zip of the SIGNED size + SHA-256.
  PS 5.1 + 7. No modules. Nothing here writes anything.
#>

$script:InvardiaUpdateDefaultBase = 'https://invardia.com'
# The trusted update-signing public keys (RSA, JWK n/e base64url), Invardia's list at GET /api/updates/keys, EMBEDDED.
# Add a key here -- never remove the old one in the same release.
# CN=Invardia-Updates (RSA 4096, valid to 2036-10-04, cert SHA-1 DDFF1C84930C290ECF234FB4C3F3C1D5B3F532F2), delivered by
# the Invardia session 2026-10-04 and checked here against Invardia's committed public certificate (modulus identical).
# Then verified against the LIVE GET https://invardia.com/api/updates/keys (same keyId, n and e).
$script:InvardiaUpdateTrustedKeys = @(
    @{ keyId = 'https://kv-invardia-gml64wkoe7np.vault.azure.net/keys/invardia-updates'; e = 'AQAB'
       n = 'tLDrlMq1et3H3vIomcjokhFXfkkyaYVT2F-BByLGk8Pa7lrN7xd-53AbJ3keqv0ZZSQG_V0rKFxbt5b0m7YTNKbBUXvsgLLFQQbouDu-Am-8blzNBjIyDKoQKYKYaYfCbL3Tjdil7RD5pFNV6Qt3wW54jzhPEmyArr2xRjVUOg2WYQe9CpD_pd6-ww9dFlGQwtT_VJvLs0xcXsJkitfxe5tJ7PV8BUKoDpXJQNl6j2M6iqILxAujBxFB3_fGHEfooDJGWu1jkqp2mW2yXots_3ZtKUlnAmwANQNAsVWAxLq-8bLy6b3VTIvMMWw9JyZubBhU8OriW3OBKK6O2k5CV_-O5b0zf_TaQSr64Mq2VPtKkzY1weiFRlwDzEfq-aiLzr-HWx1tB43QEISNoBkrdhC-G9wjCQRgWSoINWbnL--2HOnwdivT9GRaJ38Mng9gqPdrPFfrv6t2ZIn6g5X9GOz_ua1Fi0WyfRJ1ICzzQgiivB0bBdlUtxfV89b0TXwIT9JynV7VYS9uv5H56IXpcuDaWzIueq6bVlWqk6p-cEMviDKMdaME3JW_Q-qNBCF1Q-cCAGl269KtFWQt2aLU2f50JkwW8h5slY1I05PXbJaX26n-Zu9pdrq-us3la8D1v_V9ehsR2s6Xj4cKZRZAURd5ut42R8h7EIe7K17KeZE' }
)

function ConvertFrom-InvardiaBase64Url {
    <# PURE. base64url (or plain base64) text -> bytes. #>
    param([AllowEmptyString()][string]$Text)
    $t = "$Text".Trim().Replace('-', '+').Replace('_', '/')
    switch ($t.Length % 4) { 2 { $t += '==' } 3 { $t += '=' } }
    return [Convert]::FromBase64String($t)
}

function Compare-InvardiaReleaseVersion {
    <# PURE. -1 / 0 / 1 for two dotted numeric versions ('2.4.491'); a non-numeric part compares as 0. #>
    param([string]$A, [string]$B)
    $pa = @("$A".Trim() -split '\.'); $pb = @("$B".Trim() -split '\.')
    for ($i = 0; $i -lt [Math]::Max($pa.Count, $pb.Count); $i++) {
        $x = 0; $y = 0
        if ($i -lt $pa.Count) { [void][int]::TryParse($pa[$i], [ref]$x) }
        if ($i -lt $pb.Count) { [void][int]::TryParse($pb[$i], [ref]$y) }
        if ($x -lt $y) { return -1 }; if ($x -gt $y) { return 1 }
    }
    return 0
}

function Test-InvardiaManifestSignature {
    <#
      PURE (crypto only). RS256 over the bytes behind -ManifestB64, signature base64, by the key -KeyId of -TrustedKeys
      (@( @{ keyId; n; e } )). Returns @{ ok; reason }. PS 5.1-safe: RSAParameters + ImportParameters, no ImportFromPem.
    #>
    param([string]$ManifestB64, [string]$Signature, [string]$KeyId, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys)
    $keys = @($TrustedKeys | Where-Object { $_ })
    if (-not $keys.Count) { return @{ ok = $false; reason = 'no trusted update-signing key is embedded in this version yet -- every manifest is refused until one is' } }
    $k = @($keys | Where-Object { "$($_.keyId)" -ceq "$KeyId" })[0]
    if (-not $k) { return @{ ok = $false; reason = "the manifest is signed by key '$KeyId', which this version does not trust" } }
    try {
        $data = [Convert]::FromBase64String("$ManifestB64".Trim())
        $sig = [Convert]::FromBase64String("$Signature".Trim())
        $p = New-Object System.Security.Cryptography.RSAParameters
        $p.Modulus = ConvertFrom-InvardiaBase64Url "$($k.n)"
        $p.Exponent = ConvertFrom-InvardiaBase64Url "$($k.e)"
        $rsa = [System.Security.Cryptography.RSA]::Create()
        try {
            $rsa.ImportParameters($p)
            $ok = $rsa.VerifyData($data, $sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        } finally { $rsa.Dispose() }
        if ($ok) { return @{ ok = $true; reason = '' } }
        return @{ ok = $false; reason = 'the manifest signature does not verify' }
    } catch { return @{ ok = $false; reason = "the manifest signature could not be checked: $($_.Exception.Message)" } }
}

function Test-InvardiaManifest {
    <#
      PURE (given the trusted keys). Everything about a 200 answer, before anything is downloaded. Returns
      @{ ok; hold; reason; version; sequence; sha256; size; downloadUrl; manifest }.
        ok=$false            refused (signature, shape, product, kind, replay) -- nothing moves
        ok=$true, hold=$true  verified, but the release asks for a manual step or a newer starting version -- nothing moves
    #>
    # -Ring (framework UPDATE-1.7, 2026-10-06: the solution decides the ring, Invardia relays): the ring this environment
    # asked for (0-3; every product caller passes the installation's own ring). A manifest for another ring, or one that names
    # no ring, is refused. -1 = the caller names no ring.
    param([Parameter(Mandatory)][object]$Response, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys,
          [string]$Kind = 'code', [int]$AppliedSequence = 0, [string]$RunningVersion = '', [Parameter(Mandatory)][string]$Product, [int]$Ring = -1)
    $no = { param($why) @{ ok = $false; hold = $false; reason = $why; version = ''; sequence = 0; sha256 = ''; size = 0; downloadUrl = ''; manifest = $null } }
    $g = { param($o, $n) if ($null -eq $o) { return $null }; if ($o -is [System.Collections.IDictionary]) { return $o[$n] }; $pp = $o.PSObject.Properties[$n]; if ($pp) { $pp.Value } }
    $b64 = "$(& $g $Response 'manifestB64')".Trim()
    if (-not $b64) { return (& $no 'the answer carries no manifest') }
    $sv = Test-InvardiaManifestSignature -ManifestB64 $b64 -Signature "$(& $g $Response 'signature')" -KeyId "$(& $g $Response 'keyId')" -TrustedKeys $TrustedKeys
    if (-not $sv.ok) { return (& $no $sv.reason) }
    # Only the SIGNED bytes are read; the answer's own 'manifest' object is ignored.
    $m = $null; try { $m = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64)) | ConvertFrom-Json } catch { return (& $no 'the signed manifest is not JSON') }
    # 1.0.2: the signed bytes must be ONE JSON object -- an array (PowerShell 7 unrolls a one-element array), a number or a
    # string is refused.
    $mText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64))
    if (-not $mText.TrimStart().StartsWith('{') -or $m -isnot [System.Management.Automation.PSCustomObject]) { return (& $no 'the signed manifest is not a JSON object') }
    # 1.0.1 (framework VENDOR-ONLY-PART-1): a code manifest never names a schema; one that does (a vendor-part manifest,
    # signed with the same key) is refused here, whatever its other fields say.
    if ($m.PSObject.Properties['schema']) { return (& $no "the signed manifest carries a 'schema' field ('$($m.schema)') -- it is not a $Kind manifest") }
    if ("$($m.product)" -cne $Product) { return (& $no "the manifest is for '$($m.product)', not $Product") }
    if ("$($m.kind)" -cne $Kind) { return (& $no "the manifest is kind '$($m.kind)', not $Kind") }
    if ($Ring -ge 0) {
        $mr = -1; if (-not [int]::TryParse("$($m.ring)", [ref]$mr)) { return (& $no "the manifest names no ring (this environment asked for ring $Ring)") }
        if ($mr -ne $Ring) { return (& $no "the manifest is for ring $mr, not ring $Ring that this environment asked for") }
    }
    $ver = "$($m.version)".Trim(); if ($ver -notmatch '^\d+\.\d+\.\d+(\.\d{1,4})?$') { return (& $no "the manifest names no release version ('$ver')") }
    $sha = "$($m.sha256)".Trim().ToLowerInvariant(); if ($sha -notmatch '^[0-9a-f]{64}$') { return (& $no 'the manifest carries no SHA-256') }
    $seq = 0; if (-not [int]::TryParse("$($m.sequence)", [ref]$seq) -or $seq -lt 1) { return (& $no 'the manifest carries no sequence') }
    if ($seq -lt $AppliedSequence) { return (& $no "REPLAY refused: sequence $seq is lower than the $AppliedSequence already applied here") }
    # F4 (framework UPDATE-1.5, 2026-10-05): the SIGNED size is required -- a manifest without it (or with 0) is refused,
    # so the archive check below always compares the length, never only the hash.
    $size = [int64]0; if (-not [int64]::TryParse("$($m.size)", [ref]$size) -or $size -lt 1) { return (& $no 'the manifest carries no archive size') }
    $url = "$(& $g $Response 'downloadUrl')".Trim()
    if ($url -notmatch '^https://') { return (& $no 'the download link is not https') }
    $r = @{ ok = $true; hold = $false; reason = "signed manifest: $ver (ring $($m.ring), sequence $seq)"; version = $ver; sequence = $seq; sha256 = $sha; size = $size; downloadUrl = $url; manifest = $m }
    if ("$($m.manualStep)".Trim()) { $r.hold = $true; $r.reason = "HELD -- $ver asks for a manual step first: $("$($m.manualStep)".Trim())" ; return $r }
    $mf = "$($m.minFromVersion)".Trim()
    if ($mf -and "$RunningVersion".Trim() -and (Compare-InvardiaReleaseVersion "$RunningVersion" $mf) -lt 0) {
        $r.hold = $true; $r.reason = "HELD -- $ver can only be installed from $mf or later; this environment runs $RunningVersion"; return $r
    }
    return $r
}

function Get-InvardiaPullReason {
    <# PURE. The admin's sentence for a non-200 pull answer. #>
    param([int]$Status, [AllowNull()][object]$Body, [string]$ErrorText = '')
    $why = if ($Body -and $Body.PSObject.Properties['reason']) { " ($($Body.reason))" } else { '' }
    switch ($Status) {
        204 { return 'nothing is released to this environment''s ring yet' }
        401 { return 'Invardia refused the install key (revoked, reset or wrong) -- claim a new one, or set the install key again' }
        403 { return "Invardia refused the licence$why -- updates need a valid Invardia-issued Pro licence for this tenant" }
        404 { return 'Invardia does not know the product' }
        422 { return "Invardia refused the request$why -- the pull must carry this environment's ring (0-3)" }
        429 { return 'Invardia asked to wait (rate limit) -- the next run asks again' }
        0   { return "Invardia could not be reached: $ErrorText" }
        default { return "Invardia answered HTTP $Status$why" }
    }
}

function Invoke-InvardiaManifestPull {
    <# The pull. -Http { param($Method, $Url, $Body, $Headers) } -> @{ status; body; error } (the product's own HTTP helper). #>
    # -Ring (UPDATE-1.7): the environment's OWN ring (0-3), set in the product; Invardia answers with what the product
    # published for that ring (204 when nothing). Required -- Invardia answers 422 without it.
    # -InstallId (Invardia S16): the install's own LASTING id, kept by the product. Sent as X-Invardia-Install-Id only when it
    # is a GUID (lower-cased); '' = no header. Never made up here -- a wrong id would lock the install key.
    param([Parameter(Mandatory)][string]$Product, [Parameter(Mandatory)][scriptblock]$Http, [string]$BaseUrl = '', [Parameter(Mandatory)][string]$InstallKey, [Parameter(Mandatory)][string]$LicenceText, [string]$Kind = 'code',
          [AllowEmptyString()][AllowNull()][string]$InstallId = '',
          [Parameter(Mandatory)][ValidateRange(0, 3)][int]$Ring)
    $base = if ("$BaseUrl".Trim()) { "$BaseUrl".Trim().TrimEnd('/') } else { $script:InvardiaUpdateDefaultBase }
    $h = @{ 'X-Invardia-Install-Key' = $InstallKey }
    $iid = "$InstallId".Trim().ToLowerInvariant()
    if ($iid -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $h['X-Invardia-Install-Id'] = $iid }
    $r = & $Http 'POST' "$base/api/updates/$Product/manifest" @{ kind = $Kind; licence = $LicenceText; ring = $Ring } $h
    $pullStatus = [int]$r.status
    return @{ status = $pullStatus; body = $r.body; reason = $(if ($pullStatus -eq 200) { '' } else { Get-InvardiaPullReason -Status $pullStatus -Body $r.body -ErrorText "$($r.error)" }) }
}

function Save-InvardiaArchive {
    <# Download the release zip and prove it is the one the manifest names (zip magic, size, SHA-256). @{ ok; bytes; reason }. #>
    param([Parameter(Mandatory)][string]$Url, [Parameter(Mandatory)][string]$OutFile, [Parameter(Mandatory)][string]$ExpectedSha256, [int64]$ExpectedSize = 0, [int]$TimeoutSeconds = 300)
    try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 -bor [System.Net.ServicePointManager]::SecurityProtocol } catch { }
    try { Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -TimeoutSec $TimeoutSeconds -ErrorAction Stop }
    catch { return @{ ok = $false; bytes = 0; reason = "download failed: $($_.Exception.Message -replace '\?t=[^\s''"]+', '?t=***')" } }
    return (Test-InvardiaArchiveFile -Path $OutFile -ExpectedSha256 $ExpectedSha256 -ExpectedSize $ExpectedSize)
}

function Test-InvardiaArchiveFile {
    <# PURE (file read). The downloaded file is a zip of the size and SHA-256 the SIGNED manifest names. #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ExpectedSha256, [int64]$ExpectedSize = 0)
    # F4: the signed size is REQUIRED -- no expected size = refused (a caller that has none must not skip the length check)
    if ($ExpectedSize -lt 1) { return @{ ok = $false; bytes = 0; reason = 'no signed archive size to check the download against -- refused' } }
    if (-not (Test-Path -LiteralPath $Path)) { return @{ ok = $false; bytes = 0; reason = 'the download produced no file' } }
    $len = (Get-Item -LiteralPath $Path).Length
    $magic = New-Object byte[] 2
    $fs = [System.IO.File]::OpenRead($Path); try { [void]$fs.Read($magic, 0, 2) } finally { $fs.Dispose() }
    if ($magic[0] -ne 0x50 -or $magic[1] -ne 0x4B) { return @{ ok = $false; bytes = $len; reason = 'the downloaded file is not a zip' } }
    if ($len -ne $ExpectedSize) { return @{ ok = $false; bytes = $len; reason = "the archive is $len bytes, the signed manifest says $ExpectedSize" } }
    $sha = [System.Security.Cryptography.SHA256]::Create(); $fh = [System.IO.File]::OpenRead($Path)
    try { $h = ([BitConverter]::ToString($sha.ComputeHash($fh))).Replace('-', '').ToLowerInvariant() } finally { $fh.Dispose(); $sha.Dispose() }
    if ($h -ne "$ExpectedSha256".Trim().ToLowerInvariant()) { return @{ ok = $false; bytes = $len; reason = "the archive's SHA-256 ($h) is not the one the signed manifest names -- refused" } }
    return @{ ok = $true; bytes = $len; reason = '' }
}
# <<< INLINE <<<
# >>> SCRIPT-LOG engine/_shared/EPS-ScriptLog.ps1 (SECURITY-PACK-1, the shared local log helper, byte for byte; a test keeps it equal) >>>
# SECURITY-PACK-1 (framework §12.10 point 11, "Transcript"; 2.1.142): every script a person runs writes a LOCAL log of what it
# did and prints where it is, so the change can be audited afterwards. ONE shared helper, no module: each published script
# loads it (Start-EpsInstall.ps1 carries it inline, byte for byte - a test keeps the two equal).
#  - The log: <local app data>/Entra Policy Suite/logs/<script>-<UTC time>-<process id>.log (EPS_LOG_DIR overrides the folder).
#  - What it holds: the script, the version, the time, who ran it on which machine, its parameters (any value whose name says
#    key, password, credential or token, any secure string or credential object: replaced by <hidden>), then every line the
#    script and the scripts it calls print (Write-Host, Write-Warning), each with its UTC time.
#  - Never a secret: the hidden values above are also cut from every printed line, and so is anything shaped like a
#    sign-in token.
#  - One log per run: a script another logged script calls writes into the caller's log. The capture lives only as long as
#    the script runs (the two commands it wraps are functions in the script's own scope), so nothing is left behind in the
#    console it was started from.
#  - A log that cannot be written never stops the script: one yellow line says so and the run goes on.
function Start-EpsScriptLog {
    param([Parameter(Mandatory)][string]$Name, [System.Collections.IDictionary]$Parameters = @{}, [switch]$Quiet)
    $shown = [ordered]@{}; $hide = [System.Collections.Generic.List[string]]::new()
    foreach ($k in @($Parameters.Keys | Sort-Object)) {
        $v = $Parameters[$k]
        $byName = "$k" -match '(?i)key|password|secret|credential|token|connectionstring'
        if ($byName -or ("$v" -match '(?i)(password|pwd|sharedaccesskey|accountkey|sig)=') -or $v -is [securestring] -or $v -is [pscredential]) {
            # 2.1.145: hidden in every later line as on the parameters line - each item of a string[]; a short value only when
            # its parameter's name says it is secret (a short value found by its shape alone would cut ordinary words); two values
            # that differ only in case are two values (the list and the replace below are both case-sensitive)
            $shown[$k] = '<hidden>'; foreach ($i in @($v)) { if ($i -is [string] -and $i.Length -and ($byName -or $i.Length -ge 6) -and -not $hide.Contains($i)) { $hide.Add($i) } }
        } elseif ($v -is [scriptblock]) { $shown[$k] = '<script block>' }
        elseif ($v -is [System.Management.Automation.SwitchParameter]) { $shown[$k] = [bool]$v }
        else { $shown[$k] = (@($v) | ForEach-Object { "$_" }) -join ', ' }
    }
    $parent = Get-Variable -Name EpsScriptLogFile -ValueOnly -ErrorAction SilentlyContinue
    if ($parent -and (Test-Path -LiteralPath $parent -PathType Leaf)) {
        # 2.1.145: the called script ADDS its hidden values to the caller's (read through the scopes) - in its own script scope, so
        # the caller's list is as before once it ends; never a list of its own only, that would show the caller's values meanwhile
        $ph = @(Get-Variable -Name EpsScriptLogHidden -ValueOnly -ErrorAction SilentlyContinue); $all = [System.Collections.Generic.List[string]]::new()
        foreach ($h in @(@($ph | ForEach-Object { $_ }) + @($hide))) { if ($h -and -not $all.Contains("$h")) { $all.Add("$h") } }
        $script:EpsScriptLogHidden = @($all)
        Add-EpsScriptLogLine -Text "== $Name started by the script above; parameters: $(($shown.Keys | ForEach-Object { "-$_ $($shown[$_])" }) -join ' ')"
        return $parent
    }
    $dir = if ("$env:EPS_LOG_DIR".Trim()) { "$env:EPS_LOG_DIR".Trim() } else {
        $base = [Environment]::GetFolderPath('LocalApplicationData'); if (-not $base) { $base = [IO.Path]::GetTempPath() }
        Join-Path (Join-Path $base 'Entra Policy Suite') 'logs' }
    $file = Join-Path $dir ('{0}-{1}-{2}.log' -f ($Name -replace '[^A-Za-z0-9_.-]', '_'), [datetime]::UtcNow.ToString('yyyyMMdd-HHmmss'), $PID)
    try {
        [void][IO.Directory]::CreateDirectory($dir)
        $ver = ''; $vf = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'VERSION'   # the release root (engine/_shared or tools/setup -> ..\..)
        if (Test-Path -LiteralPath $vf -PathType Leaf) { $ver = ([IO.File]::ReadAllText((Resolve-Path -LiteralPath $vf).ProviderPath)).Trim() }
        $who = "$([Environment]::UserName)"; if ([Environment]::UserDomainName) { $who = "$([Environment]::UserDomainName)\$who" }
        $head = @("Entra Policy Suite - $Name$(if ($ver) { " $ver" })", "Started (UTC): $([datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss'))",
            "Run by: $who on $([Environment]::MachineName) (PowerShell $($PSVersionTable.PSVersion))",
            "Parameters: $(if ($shown.Count) { ($shown.Keys | ForEach-Object { "-$_ $($shown[$_])" }) -join ' ' } else { '(none)' })", '')
        [IO.File]::WriteAllLines($file, [string[]]$head, [Text.UTF8Encoding]::new($false))
    } catch {
        Microsoft.PowerShell.Utility\Write-Host "No local log of this run could be written ($((("$($_.Exception.Message)") -split "`n")[0])) - the run goes on." -ForegroundColor Yellow
        return ''
    }
    $script:EpsScriptLogFile = $file; $script:EpsScriptLogHidden = @($hide)
    # the two capture functions, in the calling script's own scope (gone when the script ends)
    ${function:script:Write-Host} = ${function:Write-EpsScriptLogHost}
    ${function:script:Write-Warning} = ${function:Write-EpsScriptLogWarning}
    if (-not $Quiet) { Microsoft.PowerShell.Utility\Write-Host "Log of this run: $file" }
    $file
}
function Add-EpsScriptLogLine {
    param([string]$Text)
    $f = Get-Variable -Name EpsScriptLogFile -ValueOnly -ErrorAction SilentlyContinue
    if (-not $f) { return }
    $t = "$Text"
    # review 2.1.142: Get-Variable -ValueOnly hands the list on as ONE object - taken into a variable first, so each hidden value is
    # replaced on its own (with several, "$h" was the whole list joined and nothing was hidden)
    $hl = Get-Variable -Name EpsScriptLogHidden -ValueOnly -ErrorAction SilentlyContinue
    # 2.1.145: the longest first - a short value inside a longer one would cut it and leave the rest readable. Each is replaced by a
    # character no text holds, and that one by <hidden> at the end, so a short value never matches inside the word <hidden>
    foreach ($h in @($hl | Where-Object { $_ } | Sort-Object { "$_".Length } -Descending)) { $t = $t.Replace("$h", "`0") }
    $t = $t.Replace("`0", '<hidden>')
    $t = [regex]::Replace($t, 'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*', '<hidden>')
    try { [IO.File]::AppendAllText($f, "$([datetime]::UtcNow.ToString('HH:mm:ss')) $t$([Environment]::NewLine)", [Text.UTF8Encoding]::new($false)) } catch { }
}
function Write-EpsScriptLogHost {
    [CmdletBinding()]
    param([Parameter(Position = 0, ValueFromPipeline = $true, ValueFromRemainingArguments = $true)][object]$Object, [switch]$NoNewline, [object]$Separator,
        [System.ConsoleColor]$ForegroundColor, [System.ConsoleColor]$BackgroundColor)
    process {
        Add-EpsScriptLogLine -Text ((@($Object) | ForEach-Object { "$_" }) -join $(if ($null -ne $Separator) { "$Separator" } else { ' ' }))
        Microsoft.PowerShell.Utility\Write-Host @PSBoundParameters
    }
}
function Write-EpsScriptLogWarning {
    [CmdletBinding()]
    param([Parameter(Position = 0, ValueFromPipeline = $true, Mandatory = $true)][AllowEmptyString()][string]$Message)
    process {
        Add-EpsScriptLogLine -Text "WARNING: $Message"
        Microsoft.PowerShell.Utility\Write-Warning @PSBoundParameters
    }
}
# <<< SCRIPT-LOG <<<
Write-Host $(if ($script:EpsInstallChannel -eq 'pro') { 'Entra Policy Suite Pro: the signed Pro package from Invardia. Documentation: https://invardia.com/docs/eps/scripts/Start-EpsInstall' } else { 'Documentation: https://invardia.com/docs/eps/scripts/Start-EpsInstall' })   # INS-05 (2.0.97): the Pro copy names its own source; SCRIPT-DOC-1: both print its documentation page
[void](Start-EpsScriptLog -Name 'Start-EpsInstall' -Parameters $PSBoundParameters -Quiet:$Quiet)   # SECURITY-PACK-1 (2.1.142): a local log of this run (the installer it starts writes into the same log), its path printed
# -WhatIf is for the INSTALLER (its plan, nothing changed in Azure); the download, the check and the unpack into a temp
# folder are real, or there is nothing to run (2026-10-30: the preference reached New-Item / Copy-Item and nothing was
# downloaded)
$what = [bool]$WhatIfPreference
$WhatIfPreference = $false
# the PUBLIC repository the release (the zip and this launcher as assets) comes from (public since 2.0.20)
$repo = 'KnudsenMorten/EntraPolicySuite'
if (-not $GetRelease) { $GetRelease = { param($v) Invoke-RestMethod -Uri $(if ($v) { "https://api.github.com/repos/$repo/releases/tags/v$v$(if ($ReleaseTag) { "-$ReleaseTag" })" } else { "https://api.github.com/repos/$repo/releases?per_page=30" }) -Headers @{ 'User-Agent' = 'EntraPolicySuite-install' } } }
if (-not $Download) { $Download = { param($url, $file) Invoke-WebRequest -Uri $url -OutFile $file -Headers @{ 'User-Agent' = 'EntraPolicySuite-install' } } }
if (-not $RunInstaller) { $RunInstaller = { param($script, $params) & $script @params; $LASTEXITCODE } }

if ($script:EpsInstallChannel -eq 'pro') {
    # the Pro copy: the signed package from Invardia (never GitHub); the installer is then run exactly as below
    # INSTALL-1 point 4 (2.1.160): no -UpdateRing = no ring sent (-1): Invardia's record of the install decides, never ring 3 by default
    $pr = if ("$UpdateRing" -match '^[0-3]$') { [int]$UpdateRing } else { -1 }
    $pk = Get-EpsProPackage -Tenant "$TenantId" -Ring $pr -WantVersion "$Version" -Http $ProHttp -GetToken $ProToken -Fetch $(if ($ProFetch) { $ProFetch } else { { param($u, $f) Invoke-WebRequest -Uri $u -OutFile $f -Headers @{ 'User-Agent' = 'EntraPolicySuite-install' } } })
    if (-not $pk.ok) { Write-Host "Entra Policy Suite Pro: $($pk.reason)" -ForegroundColor Red; exit 3 }
    Write-Host "Entra Policy Suite Pro $($pk.version) (ring $($pk.ring)$(if ($pk.ringSource -eq 'record') { ', the ring Invardia has for this install' }), signed by Invardia, SHA-256 checked)"
    Expand-Archive -LiteralPath $pk.zip -DestinationPath $pk.dir -Force
    $installer = Get-ChildItem -LiteralPath $pk.dir -Recurse -Filter 'Install-EntraPolicySuite.ps1' -File | Select-Object -First 1
    if (-not $installer) { Write-Host 'The Pro package has no tools/setup/Install-EntraPolicySuite.ps1.' -ForegroundColor Red; exit 3 }
    $env:EPS_INSTALL_CHANNEL = 'pro'   # read by the installer (this process): the update job then asks Invardia for the licence
} else {
# The first install is checked like every update: the release Invardia SIGNED for the ring (the anonymous Community channel,
# the verifier inlined below with Invardia's embedded keys), then the download's size + SHA-256 the signed ones. Only that
# release installs (Invardia 2026-11-24): an older -Version is refused - install the current release, it updates by itself.
$cr = if ($ReleaseTag -match '^ring([0-2])$') { [int]$Matches[1] } elseif ("$UpdateRing" -match '^[0-3]$') { [int]$UpdateRing } else { 3 }
if (-not $GetSigned) { $GetSigned = { param($r) try { $w = Invoke-WebRequest -Uri "https://invardia.com/api/updates/entrapolicysuite/community/$r" -Headers @{ 'User-Agent' = 'EntraPolicySuite-install' } -UseBasicParsing -TimeoutSec 60 -SkipHttpErrorCheck; @{ status = [int]$w.StatusCode; body = $(try { "$($w.Content)" | ConvertFrom-Json } catch { $null }) } } catch { @{ status = 0; body = $null } } } }
$sg = & $GetSigned $cr
$sv = if ([int]$sg.status -eq 200 -and $sg.body) { Test-InvardiaManifest -Response $sg.body -TrustedKeys $(if ($TrustedKeys) { $TrustedKeys } else { $script:InvardiaUpdateTrustedKeys }) -Kind 'community' -Product 'entrapolicysuite' -Ring $cr } else { @{ ok = $false; reason = "the release Invardia signed for ring $cr could not be read (HTTP $([int]$sg.status))" } }
if (-not $sv.ok) { Write-Host "Entra Policy Suite: $($sv.reason) - nothing run." -ForegroundColor Red; exit 3 }
if ($Version -and $Version -ne $sv.version) { Write-Host "Version $Version is not the release Invardia signed for ring $cr ($($sv.version)). Install the current release (leave out -Version); it updates by itself from then on." -ForegroundColor Red; exit 3 }
$want = $sv.version
$rel = & $GetRelease $want
# exactly the signed v2 release (the repo's v1.0.x releases are never picked); a pre-release ONLY when it is the ring build
# asked for (-ReleaseTag, PUB-9 / PUB-10)
$rel = @($rel | Where-Object { $_.tag_name -match '^v2\.' -and -not $_.draft -and ($_.tag_name -replace '-ring[0-2]$', '') -eq "v$want" -and (-not $_.prerelease -or ($ReleaseTag -and $_.tag_name -eq "v$want-$ReleaseTag")) } | Sort-Object { [version]($_.tag_name.TrimStart('v') -replace '[^0-9.].*$', '') } -Descending)[0]
if (-not $rel) { Write-Host "No Entra Policy Suite v2 release found in $repo$(if ($Version) { " for $Version" })." -ForegroundColor Red; exit 3 }
$asset = @($rel.assets | Where-Object { $_.name -match '^EntraPolicySuite-v2[0-9A-Za-z.+-]*\.zip$' })[0]
if (-not $asset) { Write-Host "Release $($rel.tag_name) has no EntraPolicySuite-v2*.zip asset." -ForegroundColor Red; exit 3 }

$dir = Join-Path ([IO.Path]::GetTempPath()) "eps-release-$($rel.tag_name)-$([guid]::NewGuid().ToString('N').Substring(0, 6))"
New-Item -ItemType Directory -Path $dir | Out-Null
$zip = Join-Path $dir $asset.name
& $Download $asset.browser_download_url $zip
$got = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
$published = if ("$($asset.digest)" -match '^(?i)sha256:([0-9a-f]{64})$') { $Matches[1].ToLowerInvariant() } else { '' }
if (-not $published -or $got -ne $published) {
    [IO.Directory]::Delete($dir, $true)
    Write-Host "The download does not match the release's published SHA-256 ($(if ($published) { $published } else { 'none published' }) vs $got) - deleted, nothing run." -ForegroundColor Red
    exit 3
}
$ac = Test-InvardiaArchiveFile -Path $zip -ExpectedSha256 $sv.sha256 -ExpectedSize $sv.size
if (-not $ac.ok) {
    [IO.Directory]::Delete($dir, $true)
    Write-Host "The download is not the release Invardia signed ($($ac.reason)) - deleted, nothing run." -ForegroundColor Red
    exit 3
}
Write-Host "Release $($rel.tag_name): $($asset.name), SHA-256 $got (signed by Invardia for ring $cr, size and SHA-256 checked)"
Expand-Archive -LiteralPath $zip -DestinationPath $dir -Force
$installer = Get-ChildItem -LiteralPath $dir -Recurse -Filter 'Install-EntraPolicySuite.ps1' -File | Select-Object -First 1
if (-not $installer) { Write-Host 'The release has no tools/setup/Install-EntraPolicySuite.ps1.' -ForegroundColor Red; exit 3 }
}

$pass = @{ TenantId = $TenantId; SubscriptionId = $SubscriptionId }
# the installer's parameters as given (the launcher's own - the version and the test seams - stay here)
foreach ($k in @($PSBoundParameters.Keys)) { if ($k -notin 'TenantId', 'SubscriptionId', 'Version', 'ReleaseTag', 'GetRelease', 'Download', 'RunInstaller', 'GetSigned', 'TrustedKeys', 'ProHttp', 'ProToken', 'ProFetch', 'WhatIf', 'Confirm', 'Verbose', 'Debug', 'ErrorAction', 'WarningAction', 'InformationAction', 'ErrorVariable', 'WarningVariable', 'InformationVariable', 'OutVariable', 'OutBuffer', 'PipelineVariable', 'ProgressAction') { $pass[$k] = $PSBoundParameters[$k] } }
# INSTALL-1 point 4 (2.1.92): an installer made before 2.1.92 (the release of a slower ring) knows only -Ring - pass that name
if ($pass.ContainsKey('UpdateRing') -and -not (Select-String -LiteralPath $installer.FullName -Pattern '\$UpdateRing\b' -Quiet)) { $pass['Ring'] = $pass['UpdateRing']; $pass.Remove('UpdateRing') }
# 2.1.92: an installer made before 2.1.92 takes neither -EnrollmentKey nor -StepReporter - said, and left out (never a failed start)
foreach ($nw in 'EnrollmentKey', 'StepReporter') {
    if ($pass.ContainsKey($nw) -and -not (Select-String -LiteralPath $installer.FullName -Pattern "\`$$nw\b" -Quiet)) { $pass.Remove($nw); Write-Host "This release's installer does not take -$nw - it is left out$(if ($nw -eq 'EnrollmentKey') { ': the install claims its key with its licence instead' })." -ForegroundColor Yellow }
}
# 2.1.148: never left out - dropping -CheckVault would turn a check that only reads into an install
foreach ($nw in 'CheckVault', 'AcceptOwnVault', 'VaultConfirmationTicket') {
    if ($pass.ContainsKey($nw) -and -not (Select-String -LiteralPath $installer.FullName -Pattern "\`$$nw\b" -Quiet)) { Write-Host "This release's installer does not take -$nw. Nothing was changed. Use release 2.1.148 or later." -ForegroundColor Red; exit 2 }
}
# 2.1.96 (review C L5): an installer before 2.1.96 takes neither -AskEnrollmentKey nor -EnrollmentKeyFile - left out the same way
foreach ($nw in 'AskEnrollmentKey', 'EnrollmentKeyFile', 'SupportGrantsSubscription', 'MailboxName', 'MailboxDomain', 'AlertRecipients', 'SkipMailSender') {   # + 2.1.104 SUPPORT-JIT-SUB-GRANT-1, + 2.1.110 MAIL-1
    if ($pass.ContainsKey($nw) -and -not (Select-String -LiteralPath $installer.FullName -Pattern "\`$$nw\b" -Quiet)) { $pass.Remove($nw); Write-Host "This release's installer does not take -$nw - it is left out." -ForegroundColor Yellow }
}
# TRIAL-PARITY (2.1.93): an installer made before 2.1.93 takes no -Edition - a Trial / Pro answer then goes the way such an
# installer knows (the Pro channel: its update job asks Invardia for the license; the trial arrives the same way)
if ($pass.ContainsKey('Edition') -and -not (Select-String -LiteralPath $installer.FullName -Pattern '\$Edition\b' -Quiet)) {
    if ("$($pass['Edition'])" -in 'Trial', 'Pro') { $env:EPS_INSTALL_CHANNEL = 'pro' }
    $pass.Remove('Edition'); Write-Host "This release's installer does not take -Edition$(if ($env:EPS_INSTALL_CHANNEL -eq 'pro') { ': it installs as Pro and asks Invardia for its license (a trial arrives the same way)' } else { ' - it is left out' })." -ForegroundColor Yellow
}
if ($what) { $pass.WhatIf = $true }
exit (& $RunInstaller $installer.FullName $pass)
