# EntraPolicySuite -- who is calling the web app, and what may they do (DESIGN §2; framework §12.11g + §12.11f).
#
# 2.1.35 (owner 2026-11-14, superseding his 2026-10-30 "we are not using easy auth"): the web app runs behind
# Microsoft's BUILT-IN Container Apps sign-in. A browser session's access token for this app's own API scope arrives in
# the platform's X-MS-TOKEN-AAD-ACCESS-TOKEN (its token store); a script / MCP client sends its own 'Authorization:
# Bearer'. The platform's principal headers are never read. (An install not switched yet still runs behind the
# older sign-in front, which forwards the bearer.) Either way the app verifies the token ITSELF on every request (RS256
# against the tenant's keys, issuer pinned to the tenant, audience pinned to this app, exp / nbf, the scope) and refuses
# anything else. The older ID-token form (front < 1.4.0) is NOT accepted: a new product starts on the recommended one.
#
# The same verification is the engine's check of a SIGNED REQUEST (§12.11f item 2): the web app stores the caller's
# EVIDENCE with the time it verified it on every request that leads to an outside change; the job verifies it again
# (iat <= verified <= exp, the user's role; an ID token's signature, issuer and audience) before it acts.
# 2.1.115 SIGNED-EVIDENCE-1 (framework SECURITY-BASELINE-1 v2 point 2): the evidence is never a token the API accepts as a
# bearer - a browser session's ID token from the platform's token store (only when it is the caller's), otherwise the
# verified claims + the SHA-256 of the token (Get-EpsSignedEvidence).
#
# 2.1.42: the token's form, signature, issuer and audience are checked by MICROSOFT's library (JsonWebTokenHandler) - EPS has no hand-written JWT code.

Set-StrictMode -Off
# 2.1.121 SUPPORT-CHANGE-SIGNED-1: the Invardia Support app's signed change requests (checked at the door and again here)
. (Join-Path $PSScriptRoot 'EPS-SupportChange.ps1')

function Get-EpsWebAuthConfig {
    # What a token must say. Both pins are REQUIRED: with no issuer any tenant's token verifies (Entra's keys are shared),
    # with no audience any app's token for this tenant does. Missing = every request refused (fail closed).
    param([string]$TenantId = $env:EPS_TENANT_ID, [string]$ClientId = $env:EPS_WEB_CLIENT_ID, [string]$Scope = $(if ($env:EPS_WEB_SCOPE) { $env:EPS_WEB_SCOPE } else { 'user_impersonation' }))
    $t = "$TenantId".Trim(); $c = "$ClientId".Trim()
    [pscustomobject]@{
        TenantId  = $t
        Issuers   = @(if ($t) { "https://sts.windows.net/$t/"; "https://login.microsoftonline.com/$t/v2.0" })
        Audiences = @(if ($c) { $c; "api://$c" })
        Scope     = "$Scope".Trim()
        JwksUri   = $(if ($t) { "https://login.microsoftonline.com/$t/discovery/v2.0/keys" })
    }
}

$script:EpsJwksCache = @{ Keys = $null; At = [datetime]::MinValue; Refreshed = [datetime]::MinValue; FailedAt = [datetime]::MinValue }
$script:EpsJwksTimeoutSec = 2      # 2.1.96 B-M8: the web app answers one request at a time - a key read never holds it longer
$script:EpsJwksFailBackoffSec = 60 # 2.1.96 B-M8: a failed read is not tried again for a minute (the cached keys, if any, serve)
function Get-EpsJwks {
    # The tenant's signing keys, cached an hour; -Refresh (an unknown kid: Entra rolled its keys) at most every 5 min.
    # 2.1.96 (B-M8): a short timeout, and a FAILED read is remembered for a minute - while Entra cannot be reached, each
    # request does not wait for its own failing read (the keys already held keep serving; none held = every token refused)
    param([Parameter(Mandatory)]$Config, [switch]$Refresh)
    $c = $script:EpsJwksCache; $now = [datetime]::UtcNow
    if (-not $c.ContainsKey('FailedAt')) { $c.FailedAt = [datetime]::MinValue }
    $stale = -not $c.Keys -or ($now - $c.At).TotalHours -ge 1 -or ($Refresh -and ($now - $c.Refreshed).TotalMinutes -ge 5)
    $backoff = ($now - $c.FailedAt).TotalSeconds -lt $script:EpsJwksFailBackoffSec
    if ($stale -and $Config.JwksUri -and -not $backoff) {
        try {
            $r = if ($global:EPS_JwksOverride) { & $global:EPS_JwksOverride $Config.JwksUri } else { Invoke-RestMethod -Uri $Config.JwksUri -TimeoutSec $script:EpsJwksTimeoutSec }
            if (@($r.keys).Count) { $c.Keys = $r; $c.At = $now } else { $c.FailedAt = $now }
        } catch { $c.FailedAt = $now; Write-Warning "[auth] the tenant's signing keys could not be read (not tried again for $($script:EpsJwksFailBackoffSec) s): $($_.Exception.Message)" }
        if ($Refresh) { $c.Refreshed = $now }
    }
    $c.Keys
}

$script:EpsIdentityModelFiles = @('Microsoft.IdentityModel.Abstractions', 'Microsoft.IdentityModel.Logging', 'Microsoft.IdentityModel.Tokens', 'Microsoft.IdentityModel.JsonWebTokens')
function Initialize-EpsIdentityModel {
    <#
      Loads Microsoft's token library once: the container image carries it pinned (EPS_IDENTITYMODEL_DIR, Dockerfile stage
      'idm', each file's SHA-256 checked at build); a .NET SDK's own copy is used where no folder is set (the test runner).
      Not loadable = $false and every token is refused (fail closed).
    #>
    if ('Microsoft.IdentityModel.JsonWebTokens.JsonWebTokenHandler' -as [type]) { return $true }
    $dirs = @(@("$env:EPS_IDENTITYMODEL_DIR") | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
    if (-not $dirs.Count) {
        $dirs = @(Get-ChildItem -Path '/usr/share/dotnet/sdk', "$env:ProgramFiles\dotnet\sdk" -Recurse -Filter 'Microsoft.IdentityModel.JsonWebTokens.dll' -ErrorAction SilentlyContinue |
                  Sort-Object { $_.VersionInfo.FileVersion } -Descending | Select-Object -First 1 | ForEach-Object { $_.DirectoryName })
    }
    foreach ($d in $dirs) {
        try {
            foreach ($n in $script:EpsIdentityModelFiles) { $f = Join-Path $d "$n.dll"; if (Test-Path -LiteralPath $f) { [void][System.Reflection.Assembly]::LoadFrom($f) } }
            if ('Microsoft.IdentityModel.JsonWebTokens.JsonWebTokenHandler' -as [type]) { return $true }
        } catch { Write-Warning "[auth] Microsoft's token library could not be loaded from $d`: $($_.Exception.Message)" }
    }
    $false
}

function Test-EpsTokenWithMicrosoft {
    <#
      The token checked by Microsoft's JsonWebTokenHandler against the tenant's keys: signed (RS256/384/512 only), the
      issuer and the audience pinned. The lifetime is the caller's step (it checks it at its own time). Returns
      @{ valid; reason; unknownKid; payload } - payload = the claims Microsoft read (exp, nbf, iat, tid, scp, oid, ...).
    #>
    param([Parameter(Mandatory)][string]$Token, [Parameter(Mandatory)]$Jwks, [Parameter(Mandatory)]$Config)
    if (-not (Initialize-EpsIdentityModel)) { return @{ valid = $false; reason = 'Microsoft''s token library is not available (failing closed)' } }
    try {
        $ks = [Microsoft.IdentityModel.Tokens.JsonWebKeySet]::new(($Jwks | ConvertTo-Json -Depth 8 -Compress))
        $p = [Microsoft.IdentityModel.Tokens.TokenValidationParameters]::new()
        $p.ValidIssuers = [string[]]@($Config.Issuers); $p.ValidAudiences = [string[]]@($Config.Audiences)
        $p.IssuerSigningKeys = $ks.GetSigningKeys(); $p.ValidAlgorithms = [string[]]@('RS256', 'RS384', 'RS512')
        $p.ValidateIssuer = $true; $p.ValidateAudience = $true; $p.ValidateIssuerSigningKey = $true; $p.RequireSignedTokens = $true
        $p.ValidateLifetime = $false; $p.RequireExpirationTime = $true
        $r = [Microsoft.IdentityModel.JsonWebTokens.JsonWebTokenHandler]::new().ValidateTokenAsync($Token, $p).GetAwaiter().GetResult()
        if (-not $r.IsValid) {
            $ex = $r.Exception; $kind = if ($ex) { $ex.GetType().Name } else { 'invalid' }
            return @{ valid = $false; unknownKid = ($kind -eq 'SecurityTokenSignatureKeyNotFoundException'); reason = "Microsoft's token check refused it: $kind" }
        }
        $c = @{}; foreach ($k in $r.Claims.Keys) { $c[$k] = $r.Claims[$k] }
        @{ valid = $true; reason = 'verified by Microsoft''s token library'; payload = [pscustomobject]$c }
    } catch { @{ valid = $false; reason = "Microsoft's token check failed: $($_.Exception.GetType().Name)" } }
}

function Test-EpsIdentityModelSelfCheck {
    <#
      2.1.43 (Invardia 2026-11-15, the proof standard for a release of the web sign-in library): run at the web app's START,
      with no person. Loads Microsoft's library and sends three made-up credentials through the SAME path a request takes
      (Test-EpsAccessToken), with a throwaway key and made-up tenant / app ids that match nothing real:
        1. one made with the throwaway key  -> must be ACCEPTED (the library loads and the whole path works)
        2. one made with ANOTHER key        -> must be REFUSED by Microsoft's library
        3. one with alg none                -> must be REFUSED
      @{ ok; detail }. Not ok = the caller does not start (fail closed, shows as an unhealthy revision at ring 0).
    #>
    if (-not (Initialize-EpsIdentityModel)) { return @{ ok = $false; detail = 'Microsoft''s library could not be loaded' } }
    $b64u = { param([byte[]]$b) [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
    $tid = [guid]::NewGuid().ToString(); $app = [guid]::NewGuid().ToString()
    $cfg = Get-EpsWebAuthConfig -TenantId $tid -ClientId $app
    $good = [Security.Cryptography.RSA]::Create(2048); $other = [Security.Cryptography.RSA]::Create(2048)
    try {
        $rp = $good.ExportParameters($false)
        $jwks = @{ keys = @(@{ kid = 'selfcheck'; kty = 'RSA'; use = 'sig'; n = (& $b64u $rp.Modulus); e = (& $b64u $rp.Exponent) }) }
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $body = & $b64u ([Text.Encoding]::UTF8.GetBytes(([ordered]@{ iss = "https://login.microsoftonline.com/$tid/v2.0"; tid = $tid; aud = $app; scp = $cfg.Scope
            oid = [guid]::NewGuid().ToString(); preferred_username = 'selfcheck@example.invalid'; name = 'self-check'; iat = $now - 60; nbf = $now - 60; exp = $now + 600 } | ConvertTo-Json -Compress)))
        $make = { param($key, $alg)
            $h = & $b64u ([Text.Encoding]::UTF8.GetBytes((@{ alg = $alg; typ = 'JWT'; kid = 'selfcheck' } | ConvertTo-Json -Compress)))
            if (-not $key) { return "$h.$body." }
            "$h.$body.$(& $b64u ($key.SignData([Text.Encoding]::ASCII.GetBytes("$h.$body"), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)))" }
        $r1 = Test-EpsAccessToken -Token (& $make $good 'RS256') -Jwks $jwks -Config $cfg
        if (-not $r1.trusted) { return @{ ok = $false; detail = "the accepted case was refused: $($r1.reason)" } }
        $r2 = Test-EpsAccessToken -Token (& $make $other 'RS256') -Jwks $jwks -Config $cfg
        if ($r2.trusted -or "$($r2.reason)" -notmatch 'Microsoft') { return @{ ok = $false; detail = "the other-key case was not refused by Microsoft's library: $($r2.reason)" } }
        $r3 = Test-EpsAccessToken -Token (& $make $null 'none') -Jwks $jwks -Config $cfg
        if ($r3.trusted) { return @{ ok = $false; detail = 'the alg none case was accepted' } }
        $v = ([Microsoft.IdentityModel.JsonWebTokens.JsonWebTokenHandler].Assembly.GetName().Version)
        @{ ok = $true; detail = "Microsoft's library $v loaded; 1 accepted, 2 refused as expected" }
    } catch { @{ ok = $false; detail = "the self-check failed: $($_.Exception.GetType().Name): $($_.Exception.Message)" } }
    finally { $good.Dispose(); $other.Dispose() }
}

function Test-EpsAccessToken {
    <#
      PURE given -Jwks: is this the front's access token for THIS app, from THIS tenant, now? @{ trusted; identity;
      objectId; name; reason; exp; iat }. Fails closed on: pins missing, no / malformed token, no keys, bad signature,
      issuer / tid / audience / exp / nbf, no scope or another scope, no user (an app-only token has no scp).
    #>
    param([string]$Token, $Jwks, [Parameter(Mandatory)]$Config, [datetime]$NowUtc = [datetime]::UtcNow, [int]$SkewSeconds = 300)
    $no = { param($why) @{ trusted = $false; identity = ''; objectId = ''; reason = $why } }
    if (-not $Config.Issuers.Count -or -not $Config.Audiences.Count -or -not $Config.Scope) { return (& $no 'the web app is not configured: EPS_TENANT_ID and EPS_WEB_CLIENT_ID must both be set (failing closed)') }
    if (-not "$Token".Trim()) { return (& $no 'no token on the request') }
    if (-not $Jwks) { return (& $no 'the tenant''s signing keys are not available (failing closed)') }
    # 2.1.42 (owner 2026-11-15 "ms standard authn, not our own code"; framework c5704c10, option A): the token's FORM, its
    # SIGNATURE against Entra's keys, the algorithm, the ISSUER and the AUDIENCE are checked by MICROSOFT's library
    # (Microsoft.IdentityModel.JsonWebTokens JsonWebTokenHandler) - no hand-written JWT parsing or signature code. EPS keeps
    # what is authorization or EPS-specific: the lifetime at a GIVEN time (the engine checks a queued request at the time
    # the web app verified it), the tenant id, the scope and that the token names a person.
    $ms = Test-EpsTokenWithMicrosoft -Token $Token -Jwks $Jwks -Config $Config
    if (-not $ms.valid) { $x = & $no $ms.reason; $x.unknownKid = [bool]$ms.unknownKid; return $x }
    $p = $ms.payload
    if ("$($p.exp)" -notmatch '^\d+$') { return (& $no 'no exp claim') }
    $exp = [DateTimeOffset]::FromUnixTimeSeconds([long]$p.exp).UtcDateTime
    if ($NowUtc -gt $exp.AddSeconds($SkewSeconds)) { return (& $no "expired at $($exp.ToString('o'))") }
    if ("$($p.nbf)" -match '^\d+$' -and $NowUtc -lt [DateTimeOffset]::FromUnixTimeSeconds([long]$p.nbf).UtcDateTime.AddSeconds(-$SkewSeconds)) { return (& $no 'not valid yet (nbf)') }
    if ($Config.Issuers -notcontains "$($p.iss)") { return (& $no "issuer '$($p.iss)' is not this tenant") }
    if ("$($p.tid)" -and "$($p.tid)" -ne $Config.TenantId) { return (& $no "tid '$($p.tid)' is not this tenant") }
    if (-not @(@($p.aud) | Where-Object { $Config.Audiences -contains "$_" }).Count) { return (& $no "audience '$(@($p.aud) -join ',')' is not this app") }
    # 2.1.115 (framework SECURITY-BASELINE-1 v2 point 2: "any bearer carrying a nonce"): a token carrying a nonce is an ID token
    if ($null -ne $p.nonce) { return (& $no 'a token carrying a nonce (an ID token) is refused') }
    $scp = @("$($p.scp)" -split '\s+' | Where-Object { $_ })
    if (-not $scp.Count) { return (& $no 'not a user''s access token (no scp - an ID token or an app-only token is refused)') }
    if ($scp -notcontains $Config.Scope) { return (& $no "scope '$($scp -join ' ')' is not '$($Config.Scope)'") }
    # never the email claim: anyone can be given any address (SEC-AUDIT-1 S7)
    $who = @('preferred_username', 'upn', 'unique_name' | ForEach-Object { "$($p.$_)".Trim() } | Where-Object { $_ })[0]
    if (-not $who -or -not "$($p.oid)") { return (& $no 'the token names no user (preferred_username / upn and oid)') }
    @{ trusted = $true; identity = $who.ToLowerInvariant(); objectId = "$($p.oid)".ToLowerInvariant(); name = "$($p.name)"; reason = 'access token verified'
       exp = $exp; iat = $(if ("$($p.iat)" -match '^\d+$') { [DateTimeOffset]::FromUnixTimeSeconds([long]$p.iat).UtcDateTime } else { $null }); claims = $p }
}

# ---- an APPLICATION caller (framework §12.30 / §12.31, API security = Microsoft best practice, owner 2026-11-16) -------
# Two layers, both must agree: (1) Entra - the app role below on EPS's own registration, assignment required on its
# enterprise application, so only an ASSIGNED app gets a token at all; (2) EPS - the app's id in the allow-list
# (Security.ApiApps, a person's list: Reader / Admin; Security.SupportApp, the update's enrolment of the tag-found Invardia
# Support app). Only /api/app/* takes an application; the person pages keep refusing app-only tokens (Test-EpsAccessToken).
$script:EpsApiAppRoleValue = 'EPS.Api.Call'
# the fixed tiers (pure data) travel with the auth code, so every caller of the role check has them
. (Join-Path $PSScriptRoot 'EPS-ApiTiers.ps1')
# PROOF-START-1 (2.1.104): the 'release:' requester of a signed request travels with the auth code too.
# 2.1.126 VENDOR-ONLY-PART-1 point 1: it is a vendor-only script - the solution's vendor/ folder, which only the signed vendor part
# fills (Invardia's own installs; the update unpacks it into the release before the image is built, /app/EntraPolicySuite/vendor).
# A customer install has no vendor/: nothing is loaded, and a 'release:' requester is refused (Test-EpsSignedRequest below).
$script:EpsProofStartPath = Join-Path (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'vendor') 'EPS-ProofStart.ps1'
if (Test-Path -LiteralPath $script:EpsProofStartPath) { . $script:EpsProofStartPath }

function Test-EpsAppAccessToken {
    <#
      PURE given -Jwks: an APPLICATION's access token for THIS app, from THIS tenant, now (rules 1 + 2): Microsoft's library
      (signature, issuer, audience), a v2 token only, tid = this tenant, exp / nbf, idtyp = app REQUIRED, NO scp (a person's
      token is refused here), the Entra app role EPS.Api.Call, the calling app named (azp). @{ trusted; appId; objectId;
      identity ('app:<appId>'); reason; exp; iat }.
    #>
    param([string]$Token, $Jwks, [Parameter(Mandatory)]$Config, [datetime]$NowUtc = [datetime]::UtcNow, [int]$SkewSeconds = 300)
    $no = { param($why) @{ trusted = $false; appId = ''; identity = ''; objectId = ''; reason = $why } }
    if (-not $Config.TenantId -or -not $Config.Audiences.Count) { return (& $no 'the web app is not configured (failing closed)') }
    if (-not "$Token".Trim()) { return (& $no 'no token on the request') }
    if (-not $Jwks) { return (& $no 'the tenant''s signing keys are not available (failing closed)') }
    $ms = Test-EpsTokenWithMicrosoft -Token $Token -Jwks $Jwks -Config $Config
    if (-not $ms.valid) { $x = & $no $ms.reason; $x.unknownKid = [bool]$ms.unknownKid; return $x }
    $p = $ms.payload
    if ("$($p.iss)" -ne "https://login.microsoftonline.com/$($Config.TenantId)/v2.0") { return (& $no 'not a v2 token of this tenant') }
    if ("$($p.tid)" -ne $Config.TenantId) { return (& $no 'tid is not this tenant') }
    if (-not @(@($p.aud) | Where-Object { $Config.Audiences -contains "$_" }).Count) { return (& $no 'audience is not this app') }
    if ("$($p.exp)" -notmatch '^\d+$') { return (& $no 'no exp claim') }
    $exp = [DateTimeOffset]::FromUnixTimeSeconds([long]$p.exp).UtcDateTime
    if ($NowUtc -gt $exp.AddSeconds($SkewSeconds)) { return (& $no 'expired') }
    if ("$($p.nbf)" -match '^\d+$' -and $NowUtc -lt [DateTimeOffset]::FromUnixTimeSeconds([long]$p.nbf).UtcDateTime.AddSeconds(-$SkewSeconds)) { return (& $no 'not valid yet (nbf)') }
    # 2.1.115 (framework SECURITY-BASELINE-1 v2 point 2): a token carrying a nonce is an ID token - never an application's
    # bearer, whatever else it carries (a person's ID token CAN carry roles)
    if ($null -ne $p.nonce) { return (& $no 'a token carrying a nonce (an ID token) is refused on the API for applications') }
    if ("$($p.idtyp)" -ne 'app') { return (& $no 'not an application token (idtyp is not app)') }
    if ("$($p.scp)".Trim()) { return (& $no 'a delegated (person''s) token is refused on the API for applications') }
    if (@($p.roles) -notcontains $script:EpsApiAppRoleValue) { return (& $no "the application is not assigned the $script:EpsApiAppRoleValue role in Entra") }
    $appId = "$($p.azp)".Trim().ToLowerInvariant()
    if ($appId -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { return (& $no 'the token names no calling application (azp)') }
    @{ trusted = $true; appId = $appId; identity = "app:$appId"; objectId = "$($p.oid)".ToLowerInvariant(); reason = 'application token verified'; exp = $exp
       iat = $(if ("$($p.iat)" -match '^\d+$') { [DateTimeOffset]::FromUnixTimeSeconds([long]$p.iat).UtcDateTime } else { $null }); claims = $p }
}

# ---- SIGNED-EVIDENCE-1 (2.1.115, framework SECURITY-BASELINE-1 v2 point 2) ------------------------------------------------
# What a signed request STORES is never a token EPS's API or MCP accepts as a bearer (a database reader must not be able to
# replay it): the person's ID token (a browser session's from the platform's token store, or a script's from the same sign-in,
# X-EPS-ID-TOKEN), verified by Microsoft's library and taken only when its oid AND tid are the verified caller's; otherwise
# the verified claims + the SHA-256 of the token, as JSON - a record only: the engine runs a tenant change ONLY from an ID
# token it verifies again (Test-EpsSignedRequest), and from claims only for the publisher's proof (EPS-ProofStart.ps1).
# The public client EPS's own scripts sign in with (EPS-SignIn.ps1 $script:EpsCliClientId: Microsoft Azure CLI) - the
# audience of a script's ID token
$script:EpsScriptIdTokenClients = @('04b07795-8ddb-461a-bbee-02f9e1bf7b46')
$script:EpsNoProofText = 'the request carries no verifiable sign-in proof - ask again from the web app or the script'
# 2.1.116 (framework SECURITY-BASELINE-1 v3, one ID token per request): an ID token already used for another change
$script:EpsProofUnreadText = 'the sign-in proof of this change could not be checked just now - nothing was changed; try again in a minute'
$script:EpsProofUsedText = 'this sign-in proof was already used for another change - each change needs a fresh one: reload the page, or run the script again'
$script:EpsClaimsOnlyRefused = 0
function New-EpsClaimsEvidence {
    <# PURE. The verified claims of -Claims (the payload Microsoft's library read) + the SHA-256 (lower-case hex) of -Token,
       as compact JSON: { v, form 'claims', oid, tid, appid, azp, idtyp, upn, roles, scp, aud, iss, iat, exp, uti, sha256 }. #>
    param([Parameter(Mandatory)]$Claims, [Parameter(Mandatory)][string]$Token)
    $c = $Claims
    $str = { param($n) $x = $c.$n; if ($null -eq $x) { '' } else { "$x".Trim() } }
    $num = { param($n) $x = "$($c.$n)"; if ($x -match '^\d+$') { [long]$x } else { $null } }
    $list = { param($n) , [string[]]@(@($c.$n) | Where-Object { $null -ne $_ -and "$_".Trim() } | ForEach-Object { "$_".Trim() }) }
    $who = @('preferred_username', 'upn', 'unique_name' | ForEach-Object { & $str $_ } | Where-Object { $_ })[0]
    $o = [ordered]@{ v = 1; form = 'claims'
        oid = (& $str 'oid').ToLowerInvariant(); tid = (& $str 'tid').ToLowerInvariant(); appid = (& $str 'appid').ToLowerInvariant(); azp = (& $str 'azp').ToLowerInvariant()
        idtyp = (& $str 'idtyp'); upn = $(if ($who) { $who.ToLowerInvariant() } else { '' }); roles = (& $list 'roles'); scp = (& $str 'scp'); aud = (& $list 'aud')
        iss = (& $str 'iss'); iat = (& $num 'iat'); exp = (& $num 'exp'); uti = $(if (& $str 'uti') { & $str 'uti' } else { & $str 'jti' })
        sha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Token))).ToLowerInvariant() }
    $o | ConvertTo-Json -Compress -Depth 4
}

function Get-EpsSignedEvidence {
    <# PURE given -Jwks. What New-EpsSignedJobRequest stores for this verified caller -> @{ Evidence; Refresh }.
       Only an ID token Microsoft's library verifies (signature, issuer, tenant, audience = this app or the public client EPS's
       scripts sign in with, exp) and whose oid AND tid are the verified caller's is stored as the proof the engine checks again.
       -FromPlatform (a browser session, the platform's token store -IdToken = X-MS-TOKEN-AAD-ID-TOKEN): the caller's own ID
       token = stored, unless it ends within 10 minutes (or ended) = Refresh (the web app answers 401 'refresh' and the page
       renews its session once); an ID token that is not the caller's = '' (nothing stored). A bearer caller (a script, MCP):
       -ScriptIdToken (X-EPS-ID-TOKEN, from the same browser sign-in) = stored when it verifies, is the caller's and has more
       than 5 minutes left; else the verified claims + SHA-256 - kept for the record only, the engine runs no tenant change
       from them (Test-EpsSignedRequest). #>
    param([Parameter(Mandatory)]$Claims, [Parameter(Mandatory)][string]$Token, [switch]$FromPlatform, [string]$IdToken, [string]$ScriptIdToken,
          [Parameter(Mandatory)]$Config, $Jwks, [datetime]$NowUtc = [datetime]::UtcNow)
    $oid = "$($Claims.oid)".Trim().ToLowerInvariant(); $tid = "$($Claims.tid)".Trim().ToLowerInvariant()
    $mine = { param($t) $t.trusted -and $oid -and "$($t.objectId)" -eq $oid -and $tid -eq "$($Config.TenantId)".ToLowerInvariant() }
    if ($FromPlatform -and "$IdToken".Trim()) {
        $t = Test-EpsIdTokenEvidence -Token "$IdToken".Trim() -Jwks $Jwks -Config $Config -NowUtc $NowUtc -SkewSeconds 300
        if (-not $t.trusted) { return @{ Evidence = ''; Refresh = ("$($t.reason)" -like 'expired*') } }
        if (-not (& $mine $t)) { return @{ Evidence = ''; Refresh = $false } }
        if ($t.exp -lt $NowUtc.AddMinutes(10)) { return @{ Evidence = ''; Refresh = $true } }
        return @{ Evidence = "$IdToken".Trim(); Refresh = $false }
    }
    if (-not $FromPlatform -and "$ScriptIdToken".Trim()) {
        $t = Test-EpsIdTokenEvidence -Token "$ScriptIdToken".Trim() -Jwks $Jwks -Config $Config -NowUtc $NowUtc -SkewSeconds 0
        if ((& $mine $t) -and $t.exp -gt $NowUtc.AddMinutes(5)) { return @{ Evidence = "$ScriptIdToken".Trim(); Refresh = $false } }
    }
    @{ Evidence = (New-EpsClaimsEvidence -Claims $Claims -Token $Token); Refresh = $false }
}

function Test-EpsClaimsEvidence {
    <# PURE. A stored claims evidence (New-EpsClaimsEvidence) at -NowUtc (the database's verification time): its form, the
       SHA-256, tid = this tenant, aud = this app, the issuer, iat / exp around -NowUtc, and per -Kind what the token it was
       made from had to carry: Person = the scope and a named user (no idtyp app); App = a v2 application token (idtyp app,
       no scp, the role EPS.Api.Call, azp); Proof = an application token (no scp) of -AppId. -> @{ trusted; identity;
       objectId; appId; iat; exp; reason } (the token checks' shape). #>
    param([string]$Evidence, [Parameter(Mandatory)]$Config, [ValidateSet('Person', 'App', 'Proof')][string]$Kind = 'Person', [string]$AppId, [datetime]$NowUtc = [datetime]::UtcNow, [int]$SkewSeconds = 30)
    $no = { param($why) @{ trusted = $false; identity = ''; objectId = ''; appId = ''; reason = $why } }
    if (-not $Config.TenantId -or -not @($Config.Audiences).Count) { return (& $no 'the install is not configured (failing closed)') }
    $e = try { "$Evidence" | ConvertFrom-Json -ErrorAction Stop } catch { $null }
    if ($null -eq $e -or $e -isnot [System.Management.Automation.PSCustomObject] -or "$($e.v)" -ne '1' -or "$($e.form)" -ne 'claims') { return (& $no 'not a signed request''s evidence') }
    if ("$($e.sha256)" -notmatch '^[0-9a-f]{64}$') { return (& $no 'the evidence carries no token hash') }
    if ("$($e.tid)" -ne "$($Config.TenantId)".ToLowerInvariant()) { return (& $no 'tid is not this tenant') }
    if (-not @(@($e.aud) | Where-Object { $Config.Audiences -contains "$_" }).Count) { return (& $no 'audience is not this app') }
    if (@($Config.Issuers) -notcontains "$($e.iss)") { return (& $no 'issuer is not this tenant') }
    if ("$($e.exp)" -notmatch '^\d+$') { return (& $no 'no exp claim') }
    $exp = [DateTimeOffset]::FromUnixTimeSeconds([long]$e.exp).UtcDateTime
    if ($NowUtc -gt $exp.AddSeconds($SkewSeconds)) { return (& $no "expired at $($exp.ToString('o'))") }
    $iat = if ("$($e.iat)" -match '^\d+$') { [DateTimeOffset]::FromUnixTimeSeconds([long]$e.iat).UtcDateTime } else { $null }
    $scp = @("$($e.scp)" -split '\s+' | Where-Object { $_ })
    $guid = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    switch ($Kind) {
        'Person' {
            if ("$($e.idtyp)" -eq 'app') { return (& $no 'an application''s claims, not a person''s') }
            if ($scp -notcontains $Config.Scope) { return (& $no "scope '$($scp -join ' ')' is not '$($Config.Scope)'") }
            if (-not "$($e.upn)".Trim() -or -not "$($e.oid)".Trim()) { return (& $no 'the evidence names no user') }
            return @{ trusted = $true; identity = "$($e.upn)".ToLowerInvariant(); objectId = "$($e.oid)".ToLowerInvariant(); appId = ''; reason = 'claims verified'; exp = $exp; iat = $iat }
        }
        'App' {
            if ("$($e.iss)" -ne "https://login.microsoftonline.com/$($Config.TenantId)/v2.0") { return (& $no 'not a v2 token of this tenant') }
            if ("$($e.idtyp)" -ne 'app') { return (& $no 'not an application token (idtyp is not app)') }
            if ($scp.Count) { return (& $no 'a delegated (person''s) token is refused for an application') }
            if (@($e.roles) -notcontains $script:EpsApiAppRoleValue) { return (& $no "the application is not assigned the $script:EpsApiAppRoleValue role in Entra") }
            $a = "$($e.azp)".ToLowerInvariant(); if ($a -notmatch $guid) { return (& $no 'the evidence names no calling application (azp)') }
            return @{ trusted = $true; identity = "app:$a"; objectId = "$($e.oid)".ToLowerInvariant(); appId = $a; reason = 'claims verified'; exp = $exp; iat = $iat }
        }
        'Proof' {
            if ($scp.Count) { return (& $no 'a person''s (delegated) token is never a proof request''s signature') }
            if ("$($e.idtyp)".Trim() -and "$($e.idtyp)" -ne 'app') { return (& $no 'not an application token (idtyp)') }
            $a = "$(if ("$($e.azp)") { $e.azp } else { $e.appid })".ToLowerInvariant(); $want = "$AppId".Trim().ToLowerInvariant()
            if ($want -notmatch $guid -or $a -ne $want) { return (& $no "the evidence is application $(if ($a) { $a } else { '(none)' })'s, not the publisher this install names") }
            return @{ trusted = $true; identity = "$script:EpsProofRequesterPrefix$a"; objectId = ''; appId = $a; uti = "$($e.uti)"; reason = 'claims verified'; exp = $exp; iat = $iat }
        }
    }
}

function Test-EpsIdTokenEvidence {
    <# PURE given -Jwks. An ID token (a browser session's, or a script's from the same sign-in) at -NowUtc: Microsoft's library
       (signature, issuer, audience = this app or the public client EPS's own scripts sign in with - $script:EpsScriptIdTokenClients),
       tid, exp / nbf, a named user - and NOT an access token (an scp or idtyp app = refused: the column never holds one).
       -> @{ trusted; identity; objectId; iat; exp; reason }. #>
    param([string]$Token, $Jwks, [Parameter(Mandatory)]$Config, [datetime]$NowUtc = [datetime]::UtcNow, [int]$SkewSeconds = 30)
    $no = { param($why) @{ trusted = $false; identity = ''; objectId = ''; reason = $why } }
    if (-not $Config.TenantId -or -not @($Config.Audiences).Count) { return (& $no 'the install is not configured (failing closed)') }
    if (-not "$Token".Trim()) { return (& $no 'no ID token') }
    if (-not $Jwks) { return (& $no 'the tenant''s signing keys are not available (failing closed)') }
    $idCfg = [pscustomobject]@{ TenantId = $Config.TenantId; Issuers = @($Config.Issuers); Audiences = @(@($Config.Audiences) + @($script:EpsScriptIdTokenClients) | Where-Object { $_ }) }
    $ms = Test-EpsTokenWithMicrosoft -Token $Token -Jwks $Jwks -Config $idCfg
    if (-not $ms.valid) { $x = & $no $ms.reason; $x.unknownKid = [bool]$ms.unknownKid; return $x }
    $p = $ms.payload
    if ("$($p.tid)" -ne $Config.TenantId) { return (& $no 'tid is not this tenant') }
    if ("$($p.scp)".Trim() -or "$($p.idtyp)" -eq 'app') { return (& $no 'an access token is never a signed request''s evidence') }
    if ("$($p.exp)" -notmatch '^\d+$') { return (& $no 'no exp claim') }
    $exp = [DateTimeOffset]::FromUnixTimeSeconds([long]$p.exp).UtcDateTime
    if ($NowUtc -gt $exp.AddSeconds($SkewSeconds)) { return (& $no "expired at $($exp.ToString('o'))") }
    if ("$($p.nbf)" -match '^\d+$' -and $NowUtc -lt [DateTimeOffset]::FromUnixTimeSeconds([long]$p.nbf).UtcDateTime.AddSeconds(-$SkewSeconds)) { return (& $no 'not valid yet (nbf)') }
    $who = @('preferred_username', 'upn', 'unique_name' | ForEach-Object { "$($p.$_)".Trim() } | Where-Object { $_ })[0]
    if (-not $who -or -not "$($p.oid)") { return (& $no 'the ID token names no user (preferred_username / upn and oid)') }
    @{ trusted = $true; identity = $who.ToLowerInvariant(); objectId = "$($p.oid)".ToLowerInvariant(); reason = 'ID token verified'; exp = $exp
       iat = $(if ("$($p.iat)" -match '^\d+$') { [DateTimeOffset]::FromUnixTimeSeconds([long]$p.iat).UtcDateTime } else { $null }) }
}

function Get-EpsApiAppRole {
    <# Layer 2: the role EPS gives this calling app - Security.SupportApp (the update's Support enrolment) = Support; an
       entry '<appId>:Reader|Admin' of Security.ApiApps (a person's list). Nothing = $null. A store that cannot be read =
       $null (fail closed). -Values: the two settings given (a test); otherwise read from the database. #>
    param([string]$ConnectionString, [Parameter(Mandatory)][string]$AppId, [hashtable]$Values)
    $a = "$AppId".Trim().ToLowerInvariant(); if (-not $a) { return $null }
    try {
        $sup = if ($Values) { "$($Values['Security.SupportApp'])" } else { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Security.SupportApp' -Default '')" }
        $lst = if ($Values) { "$($Values['Security.ApiApps'])" } else { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Security.ApiApps' -Default '[]')" }
        if ($sup.Trim().ToLowerInvariant() -eq $a) { return 'Support' }
        $items = @(try { $lst | ConvertFrom-Json } catch { @() })
        $hit = @($items | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ -match "^$([regex]::Escape($a)):(reader|admin)$" } | ForEach-Object { ($_ -split ':')[1] })
        if ($hit -contains 'admin') { return 'Admin' }; if ($hit -contains 'reader') { return 'Reader' }
        $null
    } catch { Write-Warning "[auth] the API application list could not be read ($($_.Exception.Message)) - refused"; $null }
}

function Resolve-EpsWebCaller {
    # The request's caller; an unknown kid re-reads the keys once (Entra rolls them). The token is the Authorization
    # header's bearer (a script / MCP client, or the sign-in front), else - 2.1.35, Microsoft's built-in Container Apps
    # sign-in (owner 2026-11-14) - the platform's X-MS-TOKEN-AAD-ACCESS-TOKEN from its token store (a browser session).
    # Either way the SAME verification below (signature, issuer, audience, time, scope): a header is never trusted as such.
    # 2.1.115 SIGNED-EVIDENCE-1: the caller carries no token onward - only its EVIDENCE for a signed request (-PlatformIdToken:
    # the platform's X-MS-TOKEN-AAD-ID-TOKEN, used only for a browser session and only when it is the caller's)
    # -ScriptIdToken: a script's X-EPS-ID-TOKEN (the person's ID token from the same browser sign-in), only for a bearer caller.
    # .refresh = the browser session's ID token ends within 10 minutes: a change is answered 401 'refresh' (Invoke-EpsWebRequest)
    param([string]$Authorization, [string]$PlatformAccessToken, [string]$PlatformIdToken, [string]$ScriptIdToken, [Parameter(Mandatory)]$Config)
    $bearer = "$Authorization" -match '^\s*Bearer\s+(\S+)\s*$'
    $tok = if ($bearer) { $Matches[1] } elseif ("$PlatformAccessToken" -match '^\s*(\S+)\s*$') { $Matches[1] } else { '' }
    $callerKeys = Get-EpsJwks -Config $Config
    $r = Test-EpsAccessToken -Token $tok -Jwks $callerKeys -Config $Config
    if (-not $r.trusted -and $r.unknownKid) { $callerKeys = Get-EpsJwks -Config $Config -Refresh; $r = Test-EpsAccessToken -Token $tok -Jwks $callerKeys -Config $Config }
    $ev = if ($r.trusted) { Get-EpsSignedEvidence -Claims $r.claims -Token $tok -FromPlatform:(-not $bearer) -IdToken $PlatformIdToken -ScriptIdToken $ScriptIdToken -Config $Config -Jwks $callerKeys } else { @{ Evidence = ''; Refresh = $false } }
    $r.evidence = "$($ev.Evidence)"; $r.refresh = [bool]$ev.Refresh
    $r.Remove('claims')
    $r
}

# ---- roles (DESIGN §2: SuperAdmin / Admin / Reader, fail closed) ------------------------------------------------------
$script:EpsWebRoleRank = @{ Reader = 1; Admin = 2; SuperAdmin = 3 }

function Test-EpsWebRole {
    param([string]$Have, [Parameter(Mandatory)][string]$Need)
    [int]$script:EpsWebRoleRank["$Have"] -ge [int]$script:EpsWebRoleRank[$Need]
}

function Get-EpsWebRole {
    # Who may do what is a row in eps.WebAccess (by object id, else by UPN) - never a file, never an env value, never a
    # default that elevates: a verified user nobody named is a Reader. A store that cannot be read = Reader (fail closed).
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Identity, [string]$ObjectId)
    # §12.31: an application ('app:<appId>', never a person's UPN) has the role its enrolment gives - Admin for Admin and
    # Support (what each may do on top is EPS-ApiTiers' fixed tier), Reader for Reader, nothing enrolled = Reader. This role is never SuperAdmin; the
    # ONE exception (2.1.110 SUPPORT-SETTABLE-1, owner decision 371072cf): the engine saves a key of the closed support-settable list
    # with the role its catalog entry needs, for that one key only, after Test-EpsSupportSettable passed (EPS-ConfigEngine.ps1).
    if ("$Identity" -like 'app:*') {
        $ar = Get-EpsApiAppRole -ConnectionString $ConnectionString -AppId ("$Identity".Substring(4))
        return $(if ($ar -in 'Admin', 'Support') { 'Admin' } else { 'Reader' })
    }
    try {
        $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ u = $Identity.ToLowerInvariant(); o = "$ObjectId".ToLowerInvariant() } `
            -Query "SELECT Role, CASE WHEN ObjectId IS NULL THEN 1 ELSE 0 END AS ByName FROM eps.WebAccess WHERE (ObjectId IS NOT NULL AND LOWER(CONVERT(NVARCHAR(36), ObjectId)) = @o) OR (ObjectId IS NULL AND LOWER(Principal) = @u)")
        # 2.1.96 (review A low): a row granted to a NAME only (no object id yet) is never honoured for an object that has its OWN
        # access row - that object is known by its id, so the name-only row (a UPN it carries now) belongs to another object
        if ("$ObjectId" -and @($r | Where-Object { [int]$_.ByName -eq 0 }).Count) { $r = @($r | Where-Object { [int]$_.ByName -eq 0 }) }
        $best = @($r | ForEach-Object Role | Sort-Object { -[int]$script:EpsWebRoleRank["$_"] })[0]
        if ($best) { $best } else { 'Reader' }
    } catch { Write-Warning "[auth] eps.WebAccess could not be read ($($_.Exception.Message)) - Reader"; 'Reader' }
}

function Get-EpsJobRequestHash {
    <# PURE (2.1.96 review A-M4). The hash the DATABASE stamps on a request at insert (sql/eps-schema.sql TR_JobRequest_Stamp):
       SHA-256 of the UTF-16LE text Job + U+001F + Mode + U+001F + Scope (a NULL Scope = empty). Upper-case hex. #>
    param($Job, $Mode, $Scope)
    $s = { param($x) if ($null -eq $x -or $x -is [DBNull]) { '' } else { "$x" } }
    $bytes = [Text.Encoding]::Unicode.GetBytes("$(& $s $Job)$([char]0x1F)$(& $s $Mode)$([char]0x1F)$(& $s $Scope)")
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
}

function Test-EpsJobRequestBinding {
    <# 2.1.96 review A-M4: the request row as stored - its database hash recomputed from what the engine will act on (-Job / -Mode
       / -Scope when the caller bound them, else the row's own) - @{ Ok; Reason }. No row, no hash (written before 2.1.96) or a
       different hash = refused. #>
    param([string]$ConnectionString, [Parameter(Mandatory)][string]$RequestId, $Job, $Mode, $Scope, $Bound = @{})
    if (-not $ConnectionString) { return @{ Ok = $false; Reason = 'the request cannot be read back to check what it asks' } }
    $g = [guid]::Empty; if (-not [guid]::TryParse("$RequestId", [ref]$g)) { return @{ Ok = $false; Reason = 'the request has no valid id' } }
    $row = try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = $g } -Query 'SELECT Job, Mode, Scope, RequestHash FROM eps.JobRequest WHERE RequestId = @id')[0] } catch { return @{ Ok = $false; Reason = "the request could not be read back ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
    if (-not $row) { return @{ Ok = $false; Reason = 'the request is not in the database' } }
    $stored = $row.RequestHash
    if ($null -eq $stored -or $stored -is [DBNull] -or -not @($stored).Count) { return @{ Ok = $false; Reason = 'the request carries no database hash of what it asks (written before 2.1.96) - ask again' } }
    # (Invoke-EpsSql hands a VARBINARY back as its bytes, unrolled into an object[] by the pipeline - both forms are bytes)
    $have = if ($stored -is [byte[]]) { [Convert]::ToHexString($stored) } elseif ($stored -is [array]) { [Convert]::ToHexString([byte[]]@($stored)) } else { "$stored".ToUpperInvariant() -replace '^0X', '' }
    $j = if ($Bound.ContainsKey('Job')) { $Job } else { $row.Job }; $m = if ($Bound.ContainsKey('Mode')) { $Mode } else { $row.Mode }; $sc = if ($Bound.ContainsKey('Scope')) { $Scope } else { $row.Scope }
    if ((Get-EpsJobRequestHash -Job $j -Mode $m -Scope $sc) -ne $have) { return @{ Ok = $false; Reason = 'what the request asks (job, mode or scope) is not what was signed - it was changed after it was written' } }
    @{ Ok = $true; Reason = 'bound' }
}

$script:EpsProofMaxHours = 24   # the same as a Pending request's life

function Test-EpsSignedRequest {
    <#
      §12.11f item 2: a request that leads to an outside change carries the requester's evidence (2.1.115: an ID token or the
      verified claims, never an access token) and the time the web app verified it. The engine checks, before it acts: an ID
      token's signature (the tenant's keys), issuer, audience; the claims' tenant, audience, scope / role; that the
      web app's verification time lies inside the token's life (iat <= verified <= exp; NOT "is it valid now" - a queued
      request outlives its token), that the token names -RequestedBy, and that this user holds -NeedRole now.
      @{ valid; reason }.
    #>
    # -RequestId (2.1.96 review A-M4, agreed form): the request row is read again and its DATABASE hash (TR_JobRequest_Stamp: Job +
    # Mode + Scope at insert) recomputed and compared - from -Job / -Mode / -Scope when given (what the engine is about to act on),
    # else from the row itself. A row without a hash, or one whose asked-for change was rewritten after the insert, is refused.
    param([string]$Token, [Nullable[datetime]]$VerifiedAtUtc, [string]$RequestedBy, [Parameter(Mandatory)][string]$NeedRole, [Parameter(Mandatory)]$Config, $Jwks, [string]$ConnectionString,
          [string]$RequestId, $Job, $Mode, $Scope)
    if (-not "$Token") { return @{ valid = $false; noProof = $true; reason = 'the request is not signed (no token)' } }
    if (-not $VerifiedAtUtc) { return @{ valid = $false; reason = 'the request has no verification time' } }
    if ($RequestId) {
        $b = Test-EpsJobRequestBinding -ConnectionString $ConnectionString -RequestId $RequestId -Job $Job -Mode $Mode -Scope $Scope -Bound $PSBoundParameters
        if (-not $b.Ok) { return @{ valid = $false; reason = $b.Reason } }
    }
    $v = [datetime]$VerifiedAtUtc   # not .Value: PowerShell hands a [Nullable[datetime]] parameter over as a plain DateTime
    if ("$RequestedBy" -like 'release:*') {
        # PROOF-START-1 (2.1.104, OFF until the owner's yes): the publisher's proof request - internal only, the install's own
        # switch, proof jobs and modes only, never SuperAdmin (EPS-ProofStart.ps1). Refused whenever the switch is off.
        if (-not $RequestId) { return @{ valid = $false; reason = 'proof request: no request id - it cannot be checked' } }
        # 2.1.126: the proof check is in the vendor part only (vendor/EPS-ProofStart.ps1) - without it, refused
        if (-not (Get-Command Test-EpsProofSignedRequest -ErrorAction SilentlyContinue)) { return @{ valid = $false; reason = 'proof request: this installation has no proof-start part (an Invardia-only vendor script) - refused' } }
        return (Test-EpsProofSignedRequest -Token $Token -VerifiedAtUtc $v -RequestedBy $RequestedBy -NeedRole $NeedRole -Config $Config -Jwks $Jwks -ConnectionString $ConnectionString -RequestId $RequestId)
    }
    # 2.1.115 SIGNED-EVIDENCE-1 (review A, HIGH): claims + hash are written by whoever writes the row - they prove nothing. The
    # engine runs a person's request ONLY from an ID token Microsoft's library verifies again (signature, issuer, tenant,
    # audience); an application's request (the API for applications) and any claims-only row are refused - in every mode
    # (noProof: Confirm-EpsJobRequest refuses it in observe too). An access token is never stored (Get-EpsSignedEvidence).
    # 2.1.121 SUPPORT-CHANGE-SIGNED-1: the ONE exception - the registered Invardia Support app's request whose evidence is Invardia's
    # signed change request (or a close of the support session), verified again here from the stored body bytes, bound to the
    # queued request, the database's receipt time and a one-use journal (Test-EpsSupportChangeEvidence). Anything else from an
    # application stays refused, in every mode.
    if ("$RequestedBy" -like 'app:*' -and $RequestId -and (ConvertFrom-EpsSupportChangeEvidence $Token)) {
        # 2.1.121 (security review, BLOCKING): this evidence is good for ONE kind of request only - the Config job's Apply (the
        # one request the door queues, Submit-EpsAppSupportChange). The row's own Job and Mode are read back here (and the
        # engine's bound ones, when given, must say the same): any other job (TamperMonitor, UserTagging, DeviceTagging, a
        # targeting switch ...) or mode is refused, as is a gate that needs more than Admin (the Support app is never SuperAdmin).
        if ("$NeedRole" -notin 'Reader', 'Admin') { return @{ valid = $false; noProof = $true; reason = "support change refused: this request needs $NeedRole, a support change is never more than Admin" } }
        $jr = try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = [guid]$RequestId } -Query 'SELECT Job, Mode, Scope FROM eps.JobRequest WHERE RequestId = @id')[0] } catch { $null }
        if (-not $jr) { return @{ valid = $false; noProof = $true; reason = 'support change refused: the request row could not be read back' } }
        $jj = @("$($jr.Job)"); if ($PSBoundParameters.ContainsKey('Job')) { $jj += "$Job" }
        $mm = @("$($jr.Mode)"); if ($PSBoundParameters.ContainsKey('Mode')) { $mm += "$Mode" }
        if (@($jj | Where-Object { $_ -cne 'Config' }).Count -or @($mm | Where-Object { $_ -cne 'Apply' }).Count) { return @{ valid = $false; noProof = $true; reason = "support change refused: its evidence is only for the Config job's Apply, the row is $($jj -join '/') $($mm -join '/')" } }
        $sc = if ($PSBoundParameters.ContainsKey('Scope')) { $Scope } else { $jr.Scope }
        $sv = Test-EpsSupportChangeEvidence -Token $Token -ReceivedAtUtc $v -RequestedBy $RequestedBy -ConnectionString $ConnectionString -RequestId $RequestId -Scope $sc -Job "$($jr.Job)" -Mode "$($jr.Mode)"
        if (-not $sv.valid) { return @{ valid = $false; noProof = $true; reason = $sv.reason } }
        if ([int]$script:EpsWebRoleRank["$($sv.role)"] -lt [int]$script:EpsWebRoleRank["$NeedRole"]) { return @{ valid = $false; noProof = $true; reason = "support change refused: the request needs $NeedRole" } }
        return $sv
    }
    if ("$RequestedBy" -like 'app:*' -or "$Token".TrimStart().StartsWith('{')) { return @{ valid = $false; noProof = $true; reason = $script:EpsNoProofText } }
    # 2.1.138 BATCH-PROOF-1: the hard upper limit of a proof - a change never runs more than a day after the person made it
    if (([datetime]::UtcNow - $v).TotalHours -gt $script:EpsProofMaxHours) { return @{ valid = $false; reason = "the request was made more than $($script:EpsProofMaxHours) hours ago ($($v.ToString('yyyy-MM-dd HH:mm')) UTC) - make the change again" } }
    # $v is the DATABASE's time the row was written (schema 11 trigger), so an old token in a new row is out of its life
    $t = Test-EpsIdTokenEvidence -Token $Token -Jwks $Jwks -Config $Config -NowUtc $v -SkewSeconds 30
    if (-not $t.trusted) { return @{ valid = $false; reason = "the requester's token: $($t.reason)" } }
    if ($t.iat -and $v -lt $t.iat.AddSeconds(-60)) { return @{ valid = $false; reason = 'verified before the token was issued' } }
    if ($t.identity -ne "$RequestedBy".ToLowerInvariant()) { return @{ valid = $false; reason = "the token is $($t.identity)'s, the request names $RequestedBy" } }
    $role = $null
    if ($ConnectionString) {
        $role = Get-EpsWebRole -ConnectionString $ConnectionString -Identity $t.identity -ObjectId $t.objectId
        if (-not (Test-EpsWebRole -Have $role -Need $NeedRole)) { return @{ valid = $false; reason = "$($t.identity) is $role now, the request needs $NeedRole" } }
    }
    # role (2.1.96 A-H1): the signer's role NOW - an Apply over many objects needs a SuperAdmin (EPS-Guard)
    @{ valid = $true; reason = "signed by $($t.identity)"; identity = $t.identity; objectId = $t.objectId; role = $role }
}

function Get-EpsOuterProofTime {
    <# SQL READ. 2.1.138 BATCH-PROOF-1 (internal 2026-12-15 14:40Z: in a batch of 35 the switches after the first hour were refused - the person's
       token had expired although their request was verified at the click): a request the ENGINE writes while it applies another one (the
       switch inside a Config request) is judged at the time the DATABASE stamped on that OUTER request - when the person clicked - not at
       the time the inner row was written. Only for the outer request the engine is applying right now: a Config Apply, Running, with its
       own stamp, the same person, the same CorrelationId (the database ties one ID token to one CorrelationId) and still bound to
       what was signed. -> @{ Refuse = why } when the outer request was changed; @{ AtUtc } ; @{} = not one (the row's own time stays) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$OuterId, [Parameter(Mandatory)][string]$InnerId)
    $g = [guid]::Empty; $i = [guid]::Empty
    if (-not [guid]::TryParse($OuterId, [ref]$g) -or -not [guid]::TryParse($InnerId, [ref]$i) -or $g -eq $i) { return @{} }
    $r = try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ o = $g; i = $i } -Query "SELECT o.SignedVerifiedAtUtc AS AtUtc FROM eps.JobRequest o JOIN eps.JobRequest n ON n.RequestId = @i AND n.CorrelationId = o.CorrelationId AND LOWER(n.RequestedBy) = LOWER(o.RequestedBy) WHERE o.RequestId = @o AND o.Job = N'Config' AND o.Mode = N'Apply' AND o.Status = N'Running' AND o.SignedVerifiedAtUtc IS NOT NULL AND o.CorrelationId IS NOT NULL")[0] } catch { $null }
    if (-not $r -or $r.AtUtc -isnot [datetime]) { return @{} }
    $b = Test-EpsJobRequestBinding -ConnectionString $ConnectionString -RequestId $OuterId
    if (-not $b.Ok) { return @{ Refuse = $b.Reason } }
    @{ AtUtc = [datetime]$r.AtUtc }
}

function Confirm-EpsJobRequest {
    <#
      The engine's gate on a request it took (job entry). A request that changes nothing in the tenant (Mode Preview, and the
      caller says so) needs no signature. Every other request is a CHANGE, an unknown or missing Mode included, and runs only with
      a VERIFIED proof of a person who still has the needed role - whatever Security.SignedRequests says (2.1.138, agreed with
      Invardia 2026-12-15: 'observe' used to run a change whose proof did not verify). 'enforce' (the default since 2.0.7,
      SEC-AUDIT-1) and 'observe' differ in the words only. @{ Allow; Text }. -NeedRole: Admin (every request the GUI writes needs Admin).
    #>
    param([Parameter(Mandatory)]$Request, [Parameter(Mandatory)][string]$ConnectionString, [switch]$ChangesOutside, [string]$NeedRole = 'Admin', $Config = (Get-EpsWebAuthConfig),
          # 2.1.138 BATCH-PROOF-1: the id of the request the engine is applying right now, when THIS one was written by it as a step of that
          # one (passed in-process only, never read from a row) - the proof is judged at that request's time. Signature, binding and the
          # person's role NOW are checked as always.
          [string]$ProofOf = '')
    # 2.1.138: only a request whose OWN Mode is Preview can change nothing - a missing or unknown one counts as a change
    $rqMode = if ($Request -is [System.Collections.IDictionary]) { "$($Request['Mode'])" } else { "$($Request.Mode)" }
    if (-not $ChangesOutside -and $rqMode -ceq 'Preview') { return @{ Allow = $true; Text = 'no outside change - no signature needed' } }
    if (-not $script:EpsStoredBearerSwept) { $script:EpsStoredBearerSwept = $true; [void](Clear-EpsStoredBearerEvidence -ConnectionString $ConnectionString); [void](Clear-EpsOldTokenClaims -ConnectionString $ConnectionString); [void](Clear-EpsSupportChangeUse -ConnectionString $ConnectionString) }
    $mode = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Security.SignedRequests' -Default 'enforce')".ToLowerInvariant()
    $jwks = if ($Request.SignedToken -and $Config.JwksUri) { Get-EpsJwks -Config $Config } else { $null }
    # 2.1.96 review A-M4: the request row's database hash is checked against what this request asks (the claimed Mode / Scope /
    # Job when the claim returned them, else the row's own)
    $bind = @{}; foreach ($k in 'Job', 'Mode', 'Scope') { if ($Request -is [System.Collections.IDictionary]) { if ($Request.Contains($k)) { $bind[$k] = $Request[$k] } } elseif ($Request.PSObject.Properties[$k]) { $bind[$k] = $Request.$k } }
    $at = $Request.SignedVerifiedAtUtc; $outer = @{}
    if ($ProofOf -and "$($Request.RequestId)" -and $at) { $outer = Get-EpsOuterProofTime -ConnectionString $ConnectionString -OuterId $ProofOf -InnerId "$($Request.RequestId)"; if ($outer.AtUtc) { $at = $outer.AtUtc } }
    $v = if (-not "$($Request.RequestId)") { @{ valid = $false; reason = 'the request has no id - what it asks cannot be checked' } }
         elseif ($outer.Refuse) { @{ valid = $false; reason = $outer.Refuse } }
         else { Test-EpsSignedRequest -Token $Request.SignedToken -VerifiedAtUtc $at -RequestedBy $Request.RequestedBy -NeedRole $NeedRole -Config $Config -Jwks $jwks -ConnectionString $ConnectionString -RequestId "$($Request.RequestId)" @bind }
    # 2.1.121 SUPPORT-CHANGE-SIGNED-1 point 6(d): a signed support change hands on its one use (SupportUse), which the apply records
    # in the SAME transaction as the change (Invoke-EpsEngineConfigRequest -> Invoke-EpsSupportChangeApply)
    if ($v.valid) { return @{ Allow = $true; Text = "signature ok: $($v.reason)"; Identity = $v.identity; ObjectId = $v.objectId; Verified = $true; Role = $v.role; SupportUse = $v.supportUse } }
    # 2.1.115 SIGNED-EVIDENCE-1 (reviews A HIGH, B LOW): a row with NO proof - no evidence, purged, claims only, or an
    # application's - never runs a tenant change, in observe too; counted and said in the log, as observe does
    if ($v.noProof) {
        $script:EpsClaimsOnlyRefused++
        Write-Host "  [auth] REFUSED request $($Request.RequestId) of $($Request.RequestedBy) (Security.SignedRequests = $mode): $($v.reason) ($script:EpsClaimsOnlyRefused in this run)"
        return @{ Allow = $false; Text = "REFUSED$(if ($mode -eq 'enforce') { ' (Security.SignedRequests = enforce)' } else { ' (observed: a tenant change needs a verifiable sign-in proof in every mode)' }): $($v.reason)" }
    }
    if ($mode -eq 'enforce') { return @{ Allow = $false; Text = "REFUSED (Security.SignedRequests = enforce): $($v.reason)" } }
    # PROOF-START-1: a proof request that does not verify says so
    if ("$($Request.RequestedBy)" -like 'release:*') { return @{ Allow = $false; Text = "REFUSED (a proof request is never run unverified): $($v.reason)" } }
    # 2.1.138: a proof that is there but does not verify, or whose person lost the role, never runs a change - in observe too
    Write-Host "  [auth] REFUSED request $($Request.RequestId) of $($Request.RequestedBy) (Security.SignedRequests = $mode): $($v.reason)"
    @{ Allow = $false; Text = "REFUSED (observed: a tenant change needs a verified sign-in proof in every mode): $($v.reason)" }
}

function Test-EpsStoredBearer {
    <# PURE. Is a stored SignedToken a token the API would take as a bearer (an access token: a JWT whose payload carries scp,
       or idtyp app / roles without a nonce)? Claims JSON, an ID token, nothing = $false. Read by Microsoft's library. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $s = "$Value".Trim()
    if (-not $s.StartsWith('eyJ') -or -not (Initialize-EpsIdentityModel)) { return $false }
    try {
        $cl = @([Microsoft.IdentityModel.JsonWebTokens.JsonWebToken]::new($s).Claims)
        $has = { param($n) [bool]@($cl | Where-Object { $_.Type -eq $n }).Count }
        (& $has 'scp') -or (-not (& $has 'nonce') -and ((& $has 'roles') -or @($cl | Where-Object { $_.Type -eq 'idtyp' -and $_.Value -eq 'app' }).Count))
    } catch { $true }   # a value that starts like a token but cannot be read is no evidence either
}

function Clear-EpsStoredBearerEvidence {
    <# 2.1.115 SIGNED-EVIDENCE-1 (review A, LOW): once per engine run, before its first claim - any WAITING request whose
       SignedToken is a token the API would take as a bearer (written by an older web app during the update) loses it; the
       request is then refused for want of a sign-in proof (ask again). The engine's own rights (SELECT / UPDATE SignedToken). Never throws:
       the number cleared, or -1 when it could not be read. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        $n = 0
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT RequestId, SignedToken FROM eps.JobRequest WHERE SignedToken LIKE N'eyJ%' AND Status IN (N'Pending', N'Dispatched', N'Running')")) {
            if (Test-EpsStoredBearer -Value "$($r.SignedToken)") {
                $n += [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $r.RequestId; t = "$($r.SignedToken)" } -Query 'UPDATE eps.JobRequest SET SignedToken = NULL WHERE RequestId = @id AND SignedToken = @t')
            }
        }
        if ($n) { Write-Host "  [auth] $n waiting request(s) held a token the API accepts - cleared (they are refused: ask again)" }
        $n
    } catch { -1 }
}

function Clear-EpsOldTokenClaims {
    <# 2.1.117 (framework SECURITY-BASELINE-1 v3, one ID token per request): once per engine run, beside the sweep above - the
       claims of eps.SignedTokenUse older than -Days (2) are deleted (each token expired long before: the web app takes none
       with 5 minutes or less left, and Entra's ID tokens live about an hour). Moved out of the schema file's trigger (the schema
       stays additive). The engine's own rights (SELECT / DELETE on eps.SignedTokenUse). Never throws: the number deleted, or -1. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [ValidateRange(1, 30)][int]$Days = 2)
    try {
        $old = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ d = $Days } -Query 'SELECT COUNT(*) FROM eps.SignedTokenUse WHERE UsedAtUtc < DATEADD(DAY, -@d, SYSUTCDATETIME())')
        if (-not $old) { return 0 }
        [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ d = $Days } -Query 'DELETE FROM eps.SignedTokenUse WHERE UsedAtUtc < DATEADD(DAY, -@d, SYSUTCDATETIME())')
    } catch { -1 }
}

function Test-EpsSqlDeadlock {
    # PURE. Is this exception (or one inside it) SQL Server's deadlock victim (error 1205)?
    param($Exception)
    $x = $Exception; $guard = 0
    while ($x -and $guard++ -lt 10) {
        if ($x.PSObject.Properties['Number'] -and "$($x.Number)" -eq '1205') { return $true }
        if ("$($x.Message)" -match '(?i)deadlock victim|deadlocked on') { return $true }
        $x = $x.InnerException
    }
    $false
}

function Request-EpsSignedTokenClaim {
    <# 2.1.118 (framework SECURITY-BASELINE-1 v3, one ID token per change; Invardia §12.32): THE WEB APP's claim of a change
       request's ID token - one atomic step (UPDLOCK + HOLDLOCK, the primary key) records the SHA-256 of the token's SIGNED part
       (the text before its last '.', the same expression as TR_JobRequest_Stamp) in eps.SignedTokenUse under the request's
       correlation id, or finds it already there. -> 'claimed' | 'used' | 'busy' (a deadlock, again after one retry) | 'unread'
       (no connection, or the store could not be written). The reason of a failure goes to the web app's log only. #>
    param([AllowEmptyString()][string]$ConnectionString, [AllowEmptyString()][string]$Token, [Parameter(Mandatory)][guid]$CorrelationId, [ValidateRange(0, 3)][int]$DeadlockRetries = 1)
    if (-not "$ConnectionString".Trim()) { Write-Host '  [auth] the sign-in proof claim: no database connection' -ForegroundColor Red; return 'unread' }
    $try = 0
    while ($true) {
        try {
            $u = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ t = "$Token"; c = $CorrelationId } -Query @'
SET NOCOUNT ON; SET XACT_ABORT ON;
DECLARE @s NVARCHAR(MAX) = CAST(@t AS NVARCHAR(MAX));
DECLARE @h BINARY(32) = CONVERT(BINARY(32), HASHBYTES('SHA2_256', LEFT(@s, DATALENGTH(@s) / 2 - CHARINDEX(N'.', REVERSE(@s)))));
DECLARE @used INT = 0;
BEGIN TRAN;
IF EXISTS (SELECT 1 FROM eps.SignedTokenUse WITH (UPDLOCK, HOLDLOCK) WHERE TokenHash = @h) SET @used = 1;
ELSE INSERT INTO eps.SignedTokenUse (TokenHash, CorrelationId, FirstRequestId) VALUES (@h, @c, @c);
COMMIT;
SELECT @used;
'@)
            return $(if ($u -gt 0) { 'used' } else { 'claimed' })
        } catch {
            $ex = $_.Exception; $m = (("$($ex.Message)") -split "`r?`n")[0]
            if ("$($ex.Message)" -match 'PK_SignedTokenUse') { return 'used' }   # a second insert of the same token in a race
            if (Test-EpsSqlDeadlock -Exception $ex) {
                if ($try++ -lt $DeadlockRetries) { Write-Host "  [auth] the sign-in proof claim met a deadlock - tried once more: $m"; continue }
                Write-Host "  [auth] the sign-in proof claim met a deadlock again - refused (the page asks again): $m" -ForegroundColor Red
                return 'busy'
            }
            Write-Host "  [auth] the sign-in proof claim could not be written: $m" -ForegroundColor Red
            return 'unread'
        }
    }
}
