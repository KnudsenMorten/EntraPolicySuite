# EntraPolicySuite -- the PERSON's sign-in for the install and the support scripts (framework NO-AZ: no module, a
# browser sign-in, never device code). PIM's model (PIM-Rest.ps1): authorization code + PKCE on a loopback port,
# with Microsoft's Azure CLI public client - one sign-in serves ARM, Graph and SQL (each audience is minted from the
# one refresh token, which is kept in memory only, never on disk). In Cloud Shell the shell's own token broker
# (MSI_ENDPOINT) is the person.
# Sets $global:EPS_TokenProvider, which EPS-Graph / EPS-Exchange / EPS-Arm / EPS-SqlStore all use.

Set-StrictMode -Off
$script:EpsCliClientId = '04b07795-8ddb-461a-bbee-02f9e1bf7b46'   # Microsoft Azure CLI (first-party public client)

function Test-EpsCloudShell { [bool]("$env:AZUREPS_HOST_ENVIRONMENT" -match '^cloud-shell' -or $env:ACC_CLOUD) }

function ConvertFrom-EpsJwt {
    # the claims of a token (no signature check: only to read tid / upn / oid / exp of a token we just received)
    param([Parameter(Mandatory)][string]$Token)
    $p = $Token.Split('.')[1].Replace('-', '+').Replace('_', '/')
    switch ($p.Length % 4) { 2 { $p += '==' } 3 { $p += '=' } }
    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json
}

function Get-EpsInteractiveToken {
    <#
    .SYNOPSIS
        A token for -Resource as the signed-in person. The first call opens the browser (auth code + PKCE, loopback);
        later calls for any audience use the refresh token in memory. The token's tenant must be -TenantId.
    #>
    param([Parameter(Mandatory)][string]$Resource, [Parameter(Mandatory)][string]$TenantId, [int]$TimeoutSeconds = 300,
        # CONFIG-IO-1 (2.1.89): a NAMED scope of -Resource instead of '.default' - the web app's own API scope
        # (api://<client id>/user_impersonation, which the install pre-authorises for this public client); '' = '.default'
        [ValidatePattern('^$|^[A-Za-z0-9_.-]{1,100}$')][string]$Scope = '')
    $aud = $Resource.TrimEnd('/')
    if (-not $script:EpsTokens) { $script:EpsTokens = @{} }
    $ck = if ($Scope) { "$aud/$Scope" } else { $aud }
    $c = $script:EpsTokens["$ck|$TenantId"]
    if ($c -and $c.Expires -gt [datetime]::UtcNow.AddMinutes(2)) { return $c.Token }
    if ((Test-EpsCloudShell) -and $env:MSI_ENDPOINT -and -not $Scope) {
        $r = Invoke-RestMethod -Uri "$($env:MSI_ENDPOINT)?resource=$([uri]::EscapeDataString($aud))" -Headers @{ Metadata = 'true' } -TimeoutSec 30
        return (Save-EpsToken $aud $TenantId $r.access_token $r.expires_on)
    }
    $tokenUrl = "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token"
    # (2.1.116: $scopeText - PowerShell names are case-insensitive: assigning '$scope' re-ran -Scope's ValidatePattern and threw)
    $scopeText = if ($Scope) { "$aud/$Scope offline_access openid profile" } else { "$aud/.default offline_access openid profile" }
    $aud = $ck   # the cache key below (Save-EpsToken) names the scope too
    if ($script:EpsRefresh -and $script:EpsRefresh.Tenant -eq $TenantId) {
        try {
            $r = Invoke-RestMethod -Method POST -Uri $tokenUrl -ContentType 'application/x-www-form-urlencoded' -Body @{
                client_id = $script:EpsCliClientId; grant_type = 'refresh_token'; refresh_token = $script:EpsRefresh.Token; scope = $scopeText }
            if ($r.refresh_token) { $script:EpsRefresh.Token = $r.refresh_token }
            return (Save-EpsToken $aud $TenantId $r.access_token ([datetime]::UtcNow.AddSeconds([int]$r.expires_in)) "$($r.id_token)")
        } catch { Write-Verbose "refresh failed, signing in again: $($_.Exception.Message)" }
    }
    # authorization code + PKCE on a loopback port (no device code: framework NO-AZ)
    $verifier = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(48)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    $challenge = [Convert]::ToBase64String([Security.Cryptography.SHA256]::HashData([Text.Encoding]::ASCII.GetBytes($verifier))).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    $state = [guid]::NewGuid().ToString('N')
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $listener.Start()
    try {
        $port = ([Net.IPEndPoint]$listener.LocalEndpoint).Port
        $redirect = "http://localhost:$port/"
        $url = "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/authorize?client_id=$($script:EpsCliClientId)&response_type=code&response_mode=query" +
               "&redirect_uri=$([uri]::EscapeDataString($redirect))&scope=$([uri]::EscapeDataString($scopeText))&state=$state" +
               "&code_challenge=$challenge&code_challenge_method=S256&prompt=select_account"
        Write-Host "Sign in in the browser window that opens (or open this address): $url" -ForegroundColor Cyan
        if ($env:EPS_SIGNIN_BROWSER -ne 'none') { try { Start-Process $url } catch { } }
        $task = $listener.AcceptTcpClientAsync()
        if (-not $task.Wait($TimeoutSeconds * 1000)) { throw "no sign-in within $TimeoutSeconds s" }
        $client = $task.Result
        try {
            $stream = $client.GetStream(); $reader = [IO.StreamReader]::new($stream)
            $line = $reader.ReadLine()
            $q = if ($line -match '^GET\s+/\?(\S*)\s') { $Matches[1] } else { '' }
            $kv = @{}; foreach ($pair in $q.Split('&')) { $p = $pair.Split('=', 2); if ($p.Count -eq 2) { $kv[$p[0]] = [uri]::UnescapeDataString($p[1]) } }
            $msg = if ($kv.code) { 'Signed in. You can close this window.' } else { "Sign-in failed: $($kv.error_description)" }
            $html = "<html><body style='font-family:sans-serif'><h3>Entra Policy Suite</h3><p>$([Net.WebUtility]::HtmlEncode($msg))</p></body></html>"
            $bytes = [Text.Encoding]::UTF8.GetBytes("HTTP/1.1 200 OK`r`nContent-Type: text/html; charset=utf-8`r`nContent-Length: $([Text.Encoding]::UTF8.GetByteCount($html))`r`nConnection: close`r`n`r`n$html")
            $stream.Write($bytes, 0, $bytes.Length); $stream.Flush()
        } finally { $client.Dispose() }
    } finally { $listener.Stop() }
    if ($kv.state -ne $state) { throw 'sign-in answer with a wrong state - refused' }
    if (-not $kv.code) { throw "sign-in failed: $($kv.error) $($kv.error_description)" }
    $r = Invoke-RestMethod -Method POST -Uri $tokenUrl -ContentType 'application/x-www-form-urlencoded' -Body @{
        client_id = $script:EpsCliClientId; grant_type = 'authorization_code'; code = $kv.code; redirect_uri = $redirect; code_verifier = $verifier; scope = $scopeText }
    $claims = ConvertFrom-EpsJwt $r.access_token
    if ($claims.tid -ne $TenantId) { throw "signed in to tenant $($claims.tid), not $TenantId - refused" }
    $script:EpsRefresh = @{ Tenant = $TenantId; Token = $r.refresh_token }
    Save-EpsToken $aud $TenantId $r.access_token ([datetime]::UtcNow.AddSeconds([int]$r.expires_in)) "$($r.id_token)"
}

function Save-EpsToken($aud, $tenant, $token, $expires, $idToken = '') {
    $e = if ($expires -is [datetime]) { $expires } elseif ("$expires" -match '^\d+$') { [DateTimeOffset]::FromUnixTimeSeconds([long]$expires).UtcDateTime } else { [datetime]::UtcNow.AddMinutes(30) }
    $script:EpsTokens["$aud|$tenant"] = @{ Token = $token; Expires = $e; IdToken = "$idToken" }
    $token
}

function Get-EpsInteractiveIdToken {
    <#
      2.1.115 SIGNED-EVIDENCE-1: the person's ID token from the SAME sign-in as Get-EpsInteractiveToken (scope openid; audience =
      the public client the scripts sign in with) - sent to the web app as X-EPS-ID-TOKEN, the proof the engine verifies before
      it makes a change. One with 10 minutes or less left is renewed through the refresh token first. '' when there is none
      (Cloud Shell's token broker gives no ID token - such a change is then refused by the engine: ask again from a sign-in).
    #>
    # -Fresh (2.1.116, framework SECURITY-BASELINE-1 v3 - one ID token per request): never an ID token this function already
    # handed out with -Fresh - one already sent is renewed through the refresh token first ('' when none can be had)
    param([Parameter(Mandatory)][string]$Resource, [Parameter(Mandatory)][string]$TenantId, [string]$Scope = '', [switch]$Fresh)
    $ck = "$(if ($Scope) { "$($Resource.TrimEnd('/'))/$Scope" } else { $Resource.TrimEnd('/') })|$TenantId"
    if (-not $script:EpsIdTokensSent) { $script:EpsIdTokensSent = [System.Collections.Generic.HashSet[string]]::new() }
    $sentKey = { param($v) [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes("$v"))) }
    # (named $readId: PowerShell names are case-insensitive - '$fresh' would BE the -Fresh switch)
    $readId = { if (-not $script:EpsTokens) { return '' }; $c = $script:EpsTokens[$ck]; if (-not $c -or -not "$($c.IdToken)") { return '' }
        if ($Fresh -and $script:EpsIdTokensSent.Contains((& $sentKey "$($c.IdToken)"))) { return '' }
        $x = try { ConvertFrom-EpsJwt "$($c.IdToken)" } catch { $null }
        if ($x -and "$($x.exp)" -match '^\d+$' -and [DateTimeOffset]::FromUnixTimeSeconds([long]$x.exp).UtcDateTime -gt [datetime]::UtcNow.AddMinutes(10)) { "$($c.IdToken)" } else { '' } }
    [void](Get-EpsInteractiveToken -Resource $Resource -TenantId $TenantId -Scope $Scope)
    $t = & $readId
    if (-not $t -and $script:EpsTokens -and $script:EpsTokens.ContainsKey($ck) -and $script:EpsRefresh) {
        $script:EpsTokens.Remove($ck)   # the cached access token is dropped so the next call renews both through the refresh token
        [void](Get-EpsInteractiveToken -Resource $Resource -TenantId $TenantId -Scope $Scope); $t = & $readId
    }
    if ($Fresh -and $t) { [void]$script:EpsIdTokensSent.Add((& $sentKey $t)) }
    "$t"
}

$script:EpsGuidRx = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'

function Test-EpsHandoffToken {
    <#
      PURE. INSTALL-HANDOFF (framework §8.13) checks 1 + 2 on a handed-over token's OWN claims (no signature check: our own
      process boundary - the resource checks the signature on every call):
        1. tid = the install's tenant;
        2. a signed-in USER token (idtyp not 'app', scp present, oid a GUID) - OR (owner decision e05da3df, 2026-12-04:
           "Allow: accept an app token only from the Invardia Support app (exact app id)") an APPLICATION token whose appid /
           azp is EXACTLY -SupportAppId, the Invardia Support app's id recorded for this environment. Every other app token is
           refused, with a plain reason.
        3. (review H S9) the token expires more than 5 minutes from now (its JWT exp; no exp = refused).
      -> @{ Ok; Kind ('user' | 'app' | ''); AppId; ObjectId; TenantMismatch; Reason }. Never throws; no token content in the reason.
    #>
    param([AllowEmptyString()][string]$Token, [Parameter(Mandatory)][string]$TenantId, [AllowEmptyString()][string]$SupportAppId, [datetime]$NowUtc = [datetime]::UtcNow)
    $no = { param($why, [switch]$Tenant) @{ Ok = $false; Kind = ''; AppId = ''; TenantMismatch = [bool]$Tenant; Reason = $why } }
    $c = $null
    if ("$Token" -match '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.') { $c = try { ConvertFrom-EpsJwt "$Token" } catch { $null } }
    if (-not $c) { return (& $no 'the handed-over token cannot be read') }
    if ("$($c.tid)".ToLowerInvariant() -ne "$TenantId".ToLowerInvariant()) { return (& $no "the handed-over token is for tenant $($c.tid), not the install's tenant $TenantId" -Tenant) }
    # check 3: more than 5 minutes left
    $exp = $null; if ("$($c.exp)" -match '^\d{9,11}$') { $exp = [DateTimeOffset]::FromUnixTimeSeconds([int64]"$($c.exp)").UtcDateTime }
    if (-not $exp) { return (& $no 'the handed-over token names no expiry') }
    if ($exp -le $NowUtc.ToUniversalTime().AddMinutes(5)) { return (& $no "the handed-over token expires at $($exp.ToString('u')) - less than 5 minutes from now") }
    $isApp = "$($c.idtyp)" -eq 'app' -or -not "$($c.scp)"
    if (-not $isApp) {
        if ("$($c.oid)" -notmatch $script:EpsGuidRx) { return (& $no 'the handed-over user token carries no object id (oid)') }
        return @{ Ok = $true; Kind = 'user'; AppId = ''; ObjectId = "$($c.oid)".ToLowerInvariant(); TenantMismatch = $false; Reason = 'a signed-in person' }
    }
    $aid = "$(if ("$($c.appid)") { $c.appid } else { $c.azp })".Trim().ToLowerInvariant()
    $sup = "$SupportAppId".Trim().ToLowerInvariant()
    if ($sup -notmatch $script:EpsGuidRx) { return (& $no "an application token (app $aid) - only the Invardia Support app's own token is accepted, and no Support app id is recorded for this environment") }
    if ($aid -ne $sup) { return (& $no "an application token of app $aid - only the Invardia Support app recorded for this environment ($sup) is accepted") }
    @{ Ok = $true; Kind = 'app'; AppId = $aid; ObjectId = "$($c.oid)".ToLowerInvariant(); TenantMismatch = $false; Reason = "the Invardia Support app ($aid)" }
}

$script:EpsHandoffAudiences = @('https://management.azure.com', 'https://graph.microsoft.com', 'https://database.windows.net')

function Resolve-EpsHandoff {
    <#
      INSTALL-HANDOFF check 2 (2.1.89): may the sign-in a caller handed over ($global:EPS_TokenProvider, with
      $global:EPS_InstallPerson naming who it is) be used for -TenantId? The recorded Support app id: -SupportAppId (the
      installer's own parameter, from the install answers), else the app id of the Invardia Support session in this window
      ($global:InvardiaSupportState.AppId - only when that session is for -TenantId; one for another tenant is refused),
      else $global:EPS_SupportAppId (last fallback). The ARM token the provider gives is checked (Test-EpsHandoffToken). A provider that hands
      out no readable token (an Invardia Support session whose every call goes through its audited wrapper,
      $global:EPS_HttpOverride) is accepted only for the declared Support app itself: EPS_InstallPerson an Application whose
      app id (Sid) is the recorded Support app id, in this tenant. -> @{ Use; Person; Kind; TenantMismatch; Reason }.
      No handoff at all = Use $false with no reason (the caller signs in as usual).
    #>
    param([Parameter(Mandatory)][string]$TenantId, [string]$SupportAppId = '')
    if (-not $global:EPS_TokenProvider) { return @{ Use = $false; Reason = '' } }
    $p = $global:EPS_InstallPerson
    if ("$($global:EPS_SignInTenant)" -and "$($global:EPS_SignInTenant)" -ne "$TenantId") { return @{ Use = $false; TenantMismatch = $true; Reason = "the handed-over sign-in is for tenant $($global:EPS_SignInTenant), not $TenantId" } }
    # the Invardia Support session in this window (Connect-InvardiaSupport.ps1: $global:InvardiaSupportState, the PIM
    # Install-PimManager pattern) knows its own app id - read from the session itself, and ONLY when the session is for THIS
    # tenant; a session for another tenant refuses the handoff as a whole. Order: -SupportAppId (explicit) > the session's
    # app id > $global:EPS_SupportAppId (last fallback). An explicit id that differs from the session's app is refused.
    # A signed-in PERSON's own token is the person's (check 2 unchanged for people): the session plays no part in it.
    $tok = try { "$(& $global:EPS_TokenProvider 'https://management.azure.com')" } catch { '' }
    $c0 = if ($tok -match '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.') { try { ConvertFrom-EpsJwt $tok } catch { $null } }
    $personTok = [bool]($c0 -and "$($c0.idtyp)" -ne 'app' -and "$($c0.scp)")
    $isa = $global:InvardiaSupportState
    $sessApp = ''
    if (-not $personTok -and $isa -is [hashtable] -and "$($isa.TenantId)".Trim()) {
        if ("$($isa.TenantId)".Trim().ToLowerInvariant() -ne "$TenantId".Trim().ToLowerInvariant()) { return @{ Use = $false; TenantMismatch = $true; Reason = "the Invardia Support session in this window is for tenant $("$($isa.TenantId)".Trim()), not $TenantId" } }
        if ("$($isa.AppId)".Trim() -match $script:EpsGuidRx) { $sessApp = "$($isa.AppId)".Trim().ToLowerInvariant() }
    }
    if ("$SupportAppId".Trim() -and $sessApp -and "$SupportAppId".Trim().ToLowerInvariant() -ne $sessApp) { return @{ Use = $false; Reason = "this window is the Invardia Support session of app $sessApp, but the Support app recorded for this environment is $("$SupportAppId".Trim().ToLowerInvariant())" } }
    $sup = if ("$SupportAppId".Trim()) { "$SupportAppId".Trim() } elseif ($sessApp) { $sessApp } else { "$($global:EPS_SupportAppId)".Trim() }
    if ($tok -match '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.') {
        $v = Test-EpsHandoffToken -Token $tok -TenantId $TenantId -SupportAppId $sup
        if (-not $v.Ok) { return @{ Use = $false; TenantMismatch = $v.TenantMismatch; Reason = "$($v.Reason) (audience management.azure.com)" } }
        # review H S9: EVERY audience the setup uses (Graph, SQL too) is checked on its own claims - the same tenant (else the
        # whole handoff is refused), the same kind and the same principal as ARM's, more than 5 minutes left; an audience the
        # provider does not hand over (no readable token) is signed in for when it is first needed
        foreach ($aud in @($script:EpsHandoffAudiences | Select-Object -Skip 1)) {
            $ta = try { "$(& $global:EPS_TokenProvider $aud)" } catch { '' }
            if ($ta -notmatch '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.') { continue }
            $va = Test-EpsHandoffToken -Token $ta -TenantId $TenantId -SupportAppId $sup
            if (-not $va.Ok) { return @{ Use = $false; TenantMismatch = $va.TenantMismatch; Reason = "$($va.Reason) (audience $(([uri]$aud).Host))" } }
            if ($va.Kind -ne $v.Kind -or "$($va.AppId)" -ne "$($v.AppId)" -or ($v.ObjectId -and $va.ObjectId -and $va.ObjectId -ne $v.ObjectId)) { return @{ Use = $false; Reason = "the handed-over tokens are not of one principal (audience $(([uri]$aud).Host) differs from management.azure.com)" } }
        }
        # review H S9: the recorded actor (EPS_InstallPerson) must BE the token's principal - a person's oid, the app's appid
        if ($p) {
            if ($v.Kind -eq 'user' -and "$($p.ObjectId)" -match $script:EpsGuidRx -and "$($p.ObjectId)".ToLowerInvariant() -ne $v.ObjectId) { return @{ Use = $false; Reason = "the recorded actor ($($p.ObjectId)) is not the signed-in person of the handed-over token ($($v.ObjectId))" } }
            if ($v.Kind -eq 'app' -and "$($p.Sid)" -and "$($p.Sid)".ToLowerInvariant() -ne $v.AppId) { return @{ Use = $false; Reason = "the recorded actor (app $("$($p.Sid)".ToLowerInvariant())) is not the application of the handed-over token (app $($v.AppId))" } }
            if ($v.Kind -eq 'user' -and "$($p.PrincipalType)" -eq 'Application') { return @{ Use = $false; Reason = 'the recorded actor is an application, but the handed-over token is a person''s' } }
        }
        # review J S7: the recorded actor only when it names its principal (a GUID object id / app id, checked above) - else the
        # audited actor is the token's OWN principal, never an unchecked name
        # scoped read E NIT 3: per kind - a person's token: the recorded ObjectId IS the token's oid; an app token: the recorded Sid IS the token's appid
        $pOk = $p -and $(if ($v.Kind -eq 'app') { "$($p.Sid)" -match $script:EpsGuidRx -and "$($p.Sid)".ToLowerInvariant() -eq "$($v.AppId)".ToLowerInvariant() } else { "$($p.ObjectId)" -match $script:EpsGuidRx -and "$($p.ObjectId)".ToLowerInvariant() -eq "$($v.ObjectId)".ToLowerInvariant() })
        $who = if ($pOk) { $p } elseif ($v.Kind -eq 'app') { $c = ConvertFrom-EpsJwt $tok; [pscustomobject]@{ TenantId = "$($c.tid)"; ObjectId = "$($c.oid)"; Sid = $v.AppId; Upn = "Invardia Support app ($($v.AppId))"; PrincipalType = 'Application' } }
               else { $c = ConvertFrom-EpsJwt $tok; [pscustomobject]@{ TenantId = "$($c.tid)"; ObjectId = "$($c.oid)"; Upn = $(if ($c.upn) { "$($c.upn)" } elseif ($c.preferred_username) { "$($c.preferred_username)" } else { "$($c.unique_name)" }) } }
        return @{ Use = $true; Person = $who; Kind = $v.Kind; Reason = "handed-over sign-in accepted: $($v.Reason)" }
    }
    # no readable token: only the Invardia Support session's audited wrapper, only as the recorded Support app, only this tenant
    if (-not $p -or -not $global:EPS_HttpOverride) { return @{ Use = $false; Reason = 'the handed-over token cannot be read' } }
    if ("$($p.PrincipalType)" -ne 'Application') { return @{ Use = $false; Reason = 'a handed-over sign-in of a person must give a readable token' } }
    if ("$($p.TenantId)" -and "$($p.TenantId)".ToLowerInvariant() -ne "$TenantId".ToLowerInvariant()) { return @{ Use = $false; TenantMismatch = $true; Reason = "the handed-over sign-in is for tenant $($p.TenantId), not $TenantId" } }
    $aid = "$($p.Sid)".Trim().ToLowerInvariant()
    if ($sup -notmatch $script:EpsGuidRx) { return @{ Use = $false; Reason = "an application sign-in (app $aid) - only the Invardia Support app is accepted, and no Support app id is recorded for this environment" } }
    if ($aid -ne $sup.ToLowerInvariant()) { return @{ Use = $false; Reason = "an application sign-in of app $aid - only the Invardia Support app recorded for this environment ($($sup.ToLowerInvariant())) is accepted" } }
    @{ Use = $true; Person = $p; Kind = 'app'; Reason = "handed-over sign-in accepted: the Invardia Support app ($aid)" }
}

$script:EpsHandoffEnvName = 'EPS_HANDOFF_TOKENS'   # INSTALL-HANDOFF (framework §8.13): EPS's mirror of PIM_HANDOFF_TOKENS / SI_HANDOFF_TOKENS, the same contract

function ConvertFrom-EpsHandoffExpiry {
    # PURE. INSTALL-HANDOFF: expires_on = epoch seconds (a number or a digit string) or an ISO date; anything else = $null
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $t = "$Value".Trim()
    if ($t -match '^\d{9,11}$') { return [DateTimeOffset]::FromUnixTimeSeconds([int64]$t).UtcDateTime }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse($t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return $d }
    $null
}

function Read-EpsHandoffEnv {
    <#
      INSTALL-HANDOFF (framework §8.13, 2.1.104): the bootstrap's one sign-in, handed over in the process variable
      EPS_HANDOFF_TOKENS - a JSON object, one entry per audience { access_token, expires_on }. The variable is REMOVED from
      the process the moment it is read (child processes never inherit it). Per audience (keys compared without the trailing
      slash, case-insensitively): check 1 tid = the install's tenant, check 2 a person's token (or the recorded Invardia Support
      app's own app token, owner decision e05da3df), check 3 the earlier of expires_on and the JWT exp more than 5 minutes
      away. A failed check 2 / 3, an unreadable value or a token of another principal than the first accepted one is refused
      for THAT audience only (it falls back to the browser sign-in when first needed); a token for ANOTHER tenant on any
      audience refuses the WHOLE handoff. Never logs a token: only audience names and reasons.
      -> @{ Present; TenantMismatch; Reason; Accepted (audience -> @{ Token; Expires }); Refused (audience -> reason); Kind; Person }
      -Raw: a test passes the text instead of the variable (nothing is removed then).
    #>
    # [object], not [string]: a [string] parameter turns $null into '' and the variable was never read (2.1.104 gate)
    param([Parameter(Mandatory)][string]$TenantId, [string]$SupportAppId = '', [AllowNull()][object]$Raw = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $text = $Raw
    if ($null -eq $Raw) {
        $text = [Environment]::GetEnvironmentVariable($script:EpsHandoffEnvName, 'Process')
        if ($null -ne $text) { [Environment]::SetEnvironmentVariable($script:EpsHandoffEnvName, [NullString]::Value, 'Process') }   # taken out at once ([NullString]: a PowerShell $null becomes '' in a .NET string argument, which leaves the variable set on Linux)
    }
    $out = @{ Present = $false; TenantMismatch = $false; Reason = ''; Accepted = @{}; Refused = [ordered]@{}; Kind = ''; Person = $null }
    if (-not "$text".Trim()) { return $out }
    $out.Present = $true
    $j = try { "$text" | ConvertFrom-Json -AsHashtable -Depth 5 } catch { $null }
    if (-not ($j -is [System.Collections.IDictionary])) { $out.Refused['*'] = 'the handoff is not a JSON object - every audience signs in in the browser'; return $out }
    $first = $null
    foreach ($k in @($j.Keys)) {
        $aud = "$k".Trim().TrimEnd('/').ToLowerInvariant()
        if ($aud -notmatch '^https://[a-z0-9.-]{3,100}$') { $out.Refused["$k".Substring(0, [Math]::Min(60, "$k".Length))] = 'not an audience address'; continue }
        $e = $j[$k]
        $tok = if ($e -is [System.Collections.IDictionary]) { "$($e['access_token'])" } else { '' }
        if (-not $tok) { $out.Refused[$aud] = 'no access_token'; continue }
        $v = Test-EpsHandoffToken -Token $tok -TenantId $TenantId -SupportAppId $SupportAppId -NowUtc $NowUtc
        if ($v.TenantMismatch) { return @{ Present = $true; TenantMismatch = $true; Reason = "$($v.Reason) (audience $aud) - the bootstrap signed in to another tenant than the install names"; Accepted = @{}; Refused = [ordered]@{}; Kind = ''; Person = $null } }
        if (-not $v.Ok) { $out.Refused[$aud] = "$($v.Reason)"; continue }
        $c = ConvertFrom-EpsJwt $tok
        $jwtExp = [DateTimeOffset]::FromUnixTimeSeconds([int64]"$($c.exp)").UtcDateTime
        $eo = ConvertFrom-EpsHandoffExpiry $(if ($e -is [System.Collections.IDictionary]) { $e['expires_on'] })
        $exp = if ($eo -and $eo -lt $jwtExp) { $eo } else { $jwtExp }
        if ($exp -le $NowUtc.ToUniversalTime().AddMinutes(5)) { $out.Refused[$aud] = "expires at $($exp.ToString('u')) - less than 5 minutes from now"; continue }
        if ($first -and ($first.Kind -ne $v.Kind -or "$($first.AppId)" -ne "$($v.AppId)" -or ($first.ObjectId -and $v.ObjectId -and $first.ObjectId -ne $v.ObjectId))) { $out.Refused[$aud] = 'a token of another principal than the other audiences'; continue }
        if (-not $first) {
            $first = $v
            $out.Kind = $v.Kind
            $out.Person = if ($v.Kind -eq 'app') { [pscustomobject]@{ TenantId = "$($c.tid)"; ObjectId = "$($c.oid)"; Sid = $v.AppId; Upn = "Invardia Support app ($($v.AppId))"; PrincipalType = 'Application' } }
                          else { [pscustomobject]@{ TenantId = "$($c.tid)"; ObjectId = "$($c.oid)"; Upn = $(if ($c.upn) { "$($c.upn)" } elseif ($c.preferred_username) { "$($c.preferred_username)" } else { "$($c.unique_name)" }) } }
        }
        $out.Accepted[$aud] = @{ Token = $tok; Expires = $exp }
    }
    $out
}

function Get-EpsSetupToken {
    # INSTALL-HANDOFF: the token source after a handoff - an accepted audience's handed-over token while it has more than 2
    # minutes left, else the browser sign-in pinned to the tenant (a run nobody can answer stops with the audience named)
    param([Parameter(Mandatory)][string]$Resource)
    $aud = "$Resource".Trim().TrimEnd('/').ToLowerInvariant()
    $h = if ($script:EpsHandoffTokens) { $script:EpsHandoffTokens[$aud] } else { $null }
    if ($h -and $h.Expires -gt [datetime]::UtcNow.AddMinutes(2)) { return $h.Token }
    if (Test-EpsNonInteractive) { throw "Refused: no handed-over sign-in for $aud and this run cannot open a browser sign-in (not interactive) - nothing more was changed" }
    Get-EpsInteractiveToken -Resource $Resource -TenantId $global:EPS_SignInTenant
}

function Get-EpsSignInEvent {
    # PURE. INSTALL-HANDOFF: the ONE 'signin' progress event of the tracked install (source + audience names, never a token)
    param([ValidateSet('ok', 'failed')][string]$State = 'ok', [AllowNull()]$SignIn = $script:EpsLastSignIn, [string]$Why = '')
    $src = "$($SignIn.Source)"
    $msg = if ($State -eq 'failed') { "sign-in refused: $Why" } elseif ($src -eq 'handoff') { 'signed in once through Invardia (handoff)' } elseif ($src -eq 'caller') { 'signed in through the Invardia Support session' } else { 'signed in in the browser' }
    $aud = @(@($SignIn.Audiences) | Where-Object { $_ } | ForEach-Object { ([uri]"$_").Host })
    $ref = @(if ($SignIn.Refused) { @($SignIn.Refused.Keys) | ForEach-Object { "$_" } })
    if ($aud.Count) { $msg += " - audiences: $($aud -join ', ')" }
    if ($ref.Count) { $msg += "; browser for: $(@($ref | ForEach-Object { if ($_ -match '^https://') { ([uri]$_).Host } else { $_ } }) -join ', ')" }
    @{ StepId = 'signin'; Title = 'Sign-in'; State = $State; Message = $msg }
}

function Connect-EpsSetupSignIn {
    <#
      The ONE sign-in line of the installer and every setup script (INSTALL-HANDOFF check 2, owner decision e05da3df): a
      handed-over sign-in that passes Resolve-EpsHandoff is used; one for ANOTHER tenant stops the script (throws - nothing
      from it is used); any other refused one is said in plain words and the person signs in in the browser instead
      (framework §8.13 "falls back to the product's own browser sign-in") - only when someone can answer it: a run that is not
      interactive (no user session, redirected input - Test-EpsNonInteractive, PIM's rule) STOPS with the reason, refused or
      no handoff at all. Returns who is signed in.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [string]$SupportAppId = '')
    # INSTALL-HANDOFF (2.1.104): the bootstrap's EPS_HANDOFF_TOKENS first - read once, removed from the process at once;
    # another tenant on any audience stops here, a refused audience falls back to the browser for that audience only
    $env0 = Read-EpsHandoffEnv -TenantId $TenantId -SupportAppId $SupportAppId
    if ($env0.TenantMismatch) { $script:EpsLastSignIn = @{ Source = 'handoff'; Audiences = @(); Refused = $null }; throw "Refused: $($env0.Reason) - nothing from the handoff is used" }
    if ($env0.Present) {
        foreach ($k in @($env0.Refused.Keys)) { Write-Host "Handed-over sign-in for $k refused: $($env0.Refused[$k]) - that audience signs in in the browser when first needed." -ForegroundColor Yellow }
        if ($env0.Accepted.Count) {
            $script:EpsHandoffTokens = $env0.Accepted
            $global:EPS_SignInTenant = $TenantId
            $global:EPS_TokenProvider = { param($Resource) Get-EpsSetupToken -Resource $Resource }
            $global:EPS_InstallPerson = $env0.Person
            $script:EpsLastSignIn = @{ Source = 'handoff'; Audiences = @($env0.Accepted.Keys | Sort-Object); Refused = $env0.Refused }
            return $env0.Person
        }
    }
    $h = Resolve-EpsHandoff -TenantId $TenantId -SupportAppId $SupportAppId
    if ($h.Use) { $script:EpsLastSignIn = @{ Source = 'caller'; Audiences = @(); Refused = $null }; return $h.Person }
    $script:EpsLastSignIn = @{ Source = 'browser'; Audiences = @(); Refused = $(if ($env0.Present) { $env0.Refused }) }
    if ($h.TenantMismatch) { throw "Refused: $($h.Reason) - nothing from that sign-in is used" }
    if ($h.Reason) {
        # gate 9: a run nobody can answer (no user session, redirected input: a job, a runner) never waits on a browser sign-in - it STOPS
        # with the reason (a hang with no output is worse than a plain refusal)
        if (Test-EpsNonInteractive) { throw "Refused: the handed-over sign-in is refused ($($h.Reason)) and this run cannot open a browser sign-in (not interactive) - nothing was changed" }
        Write-Host "The handed-over sign-in is refused: $($h.Reason). Sign in in the browser instead." -ForegroundColor Yellow
        $global:EPS_TokenProvider = $null; $global:EPS_InstallPerson = $null
    }
    elseif (Test-EpsNonInteractive) { throw 'Refused: this run cannot open a browser sign-in (not interactive) and no sign-in was handed over - run it in a PowerShell window, or through an Invardia Support session' }
    Connect-EpsSignedIn -TenantId $TenantId
}

function Get-EpsSupportDeployReportLine {
    <#
      DEPLOY-REPORT-1 (b) (Invardia 2026-12-05): when the install ran through an Invardia Support session on the operator's
      machine - $global:InvardiaSupportState for THIS tenant, the session the sign-in hand-over (Resolve-EpsHandoff) already
      reads - the exact command that writes the deploy report and hands it to Invardia; '' otherwise (a customer's own run
      prints nothing). The installer holds no publisher identity, no secret and sends nothing itself.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][ValidateSet('succeeded', 'stopped')][string]$Result,
        [Nullable[datetime]]$StartedUtc = $null, [Nullable[datetime]]$EndedUtc = $null, [string]$ResourceGroup = '', [string]$Why = '',
        # SUPPORT-JIT-SUB-GRANT-1 pt 4 (2.1.104): "the rights the Support app granted ITSELF" (Invardia's helper's lines) -> part 3
        [string[]]$SupportGrants = @())
    $isa = $global:InvardiaSupportState
    if (-not ($isa -is [hashtable]) -or -not "$TenantId".Trim() -or "$($isa.TenantId)".Trim().ToLowerInvariant() -ne "$TenantId".Trim().ToLowerInvariant()) { return '' }
    $handle = "$($isa.Environment)".Trim()
    if ($handle -notmatch '^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$') { return '' }
    $q = { param($s) "'" + ("$s" -replace '[\r\n]+', ' ' -replace "'", "''") + "'" }
    $cmd = [System.Collections.Generic.List[string]]::new()
    $cmd.Add("pwsh -NoProfile -File internal\tools\New-EpsDeployReport.ps1 -Environment $handle -Result $Result")
    # PowerShell hands a [Nullable[datetime]] parameter in as a plain DateTime (no .Value) - cast, never .Value
    if ($StartedUtc) { $cmd.Add("-Started $(& $q ([datetime]$StartedUtc).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))") }
    if ($EndedUtc) { $cmd.Add("-Ended $(& $q ([datetime]$EndedUtc).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))") }
    if ($ResourceGroup -match '^[A-Za-z0-9._()-]{1,80}$') { $cmd.Add("-ResourceGroup $ResourceGroup") }
    if ($Result -eq 'stopped' -and "$Why".Trim()) { $w = "$Why".Trim(); if ($w.Length -gt 200) { $w = $w.Substring(0, 199) + '~' }; $cmd.Add("-Why $(& $q $w)") }
    $sgl = @($SupportGrants | Where-Object { "$_".Trim() } | Select-Object -First 5 | ForEach-Object { $g = "$_".Trim(); if ($g.Length -gt 300) { $g.Substring(0, 299) + '~' } else { $g } })
    if ($sgl.Count) { $cmd.Add("-SupportGrants $(& $q ($sgl -join ' | '))") }   # ONE argument (pwsh -File takes no array syntax)
    if ($isa.Production) { $cmd.Add('-Production') }
    $cmd.Add('-Send')
    "Invardia Support session - hand the deploy report to Invardia now (DEPLOY-REPORT-1): $($cmd -join ' ')"
}
function Request-EpsSupportSubscriptionGrant {
    <#
      SUPPORT-JIT-SUB-GRANT-1 (framework, owner 2026-12-05; 2.1.104): the installer's opt-in -SupportGrantsSubscription. ONLY
      Invardia's ONE shared helper writes (Grant-InvardiaSupportInstallSubscription in tools/Connect-InvardiaSupport.ps1: under
      the customer's own User Access Administrator at a PARENT scope, support level setup, Contributor on the subscription only,
      through the customer's audit log, read back) - EPS writes no role assignment of its own. Refused (throws, nothing written)
      outside an Invardia Support session for THIS tenant. -> the helper's record, kept in $script:EpsSubGrant for the removal.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [string]$Reason = 'Entra Policy Suite install (SUPPORT-JIT-SUB-GRANT-1)')
    $isa = $global:InvardiaSupportState
    if (-not ($isa -is [hashtable]) -or "$($isa.TenantId)".Trim().ToLowerInvariant() -ne "$TenantId".Trim().ToLowerInvariant()) { throw 'Refused: -SupportGrantsSubscription works only inside an Invardia Support session for this tenant (Connect-InvardiaSupport.ps1) - nothing was granted' }
    if (-not (Get-Command Grant-InvardiaSupportInstallSubscription -ErrorAction SilentlyContinue) -or -not (Get-Command Remove-InvardiaSupportInstallSubscription -ErrorAction SilentlyContinue)) { throw 'Refused: this Invardia Support session has no Grant-InvardiaSupportInstallSubscription (Connect-InvardiaSupport.ps1 2026.12.05 or later) - nothing was granted' }
    # 2.1.138: what this session had BEFORE this run is not this run's to remove; marked before the call, so a grant that was written and
    # then could not be read back (the helper throws) or a Ctrl+C in it is still removed at the end
    $before = @($global:InvardiaSupportJitGrants | Where-Object { $_ -and -not $_.removedUtc } | ForEach-Object { "$($_.assignmentId)" })
    $script:EpsSubGrant = @{ Record = $null; GrantedUtc = [datetime]::UtcNow; Existing = $false; Before = $before }
    $g = Grant-InvardiaSupportInstallSubscription -SubscriptionId "$SubscriptionId" -Reason $Reason
    $script:EpsSubGrant.Record = $g; $script:EpsSubGrant.Existing = [bool]$g.existing
    if ($g.existing -and $before -contains "$($g.assignmentId)") { $script:EpsSubGrant = $null }   # made earlier in this session by someone else: who made it removes it
    $g
}

function Remove-EpsSupportSubscriptionGrant {
    # SUPPORT-JIT-SUB-GRANT-1 pt 3: the end of the run - succeeded OR stopped - removes this session's grant through the same
    # helper (read back there; safe twice). Never throws: a removal that failed is said loudly (Invardia's daily Support-app
    # check finds a grant that outlives its run). Returns the line(s) for the console; $script:EpsSubGrantLines keeps the
    # deploy report's part-3 lines.
    # 2.1.138: only what THIS run made (or adopted) is removed - a grant this session had before it is kept off the helper's list meanwhile;
    # the customer's own grant is never on that list. Nothing removed = nothing said.
    if (-not $script:EpsSubGrant) { return '' }
    $out = ''; $mine = $script:EpsSubGrant; $hid = @(); $list = $global:InvardiaSupportJitGrants
    try {
        if ($list -is [System.Collections.IList] -and -not $list.IsFixedSize -and @($mine.Before).Count) { $hid = @($list | Where-Object { $_ -and -not $_.removedUtc -and @($mine.Before) -contains "$($_.assignmentId)" }); foreach ($h in $hid) { [void]$list.Remove($h) } }
        $gone = @(Remove-InvardiaSupportInstallSubscription)
        if ($gone.Count -or ($mine.Record -and -not $mine.Existing)) { $out = 'The Support app''s own subscription grant for this run is removed (read back).' }
    }
    catch { $out = "WARNING: the Support app's own subscription grant could NOT be removed ($($_.Exception.Message)) - run Remove-InvardiaSupportInstallSubscription in this session now" }
    finally { foreach ($h in $hid) { [void]$list.Add($h) } }
    $script:EpsSubGrantLines = @(if (Get-Command Get-InvardiaSupportSelfGrantReport -ErrorAction SilentlyContinue) { try { @(Get-InvardiaSupportSelfGrantReport) } catch { } })
    $script:EpsSubGrant = $null
    $out
}

function Test-EpsNonInteractive {
    <# Can nobody answer a browser sign-in here? Exactly PIM's rule (review J S6, PIM-ArmSetup.ps1): no user session
       ([Environment]::UserInteractive false) or its input redirected (a job, a runner). The test seam: $script:EpsNonInteractiveOverride. #>
    if ($null -ne $script:EpsNonInteractiveOverride) { return [bool]$script:EpsNonInteractiveOverride }
    if (-not [Environment]::UserInteractive) { return $true }
    try { if ([Console]::IsInputRedirected) { return $true } } catch { }
    $false
}

function Connect-EpsSignedIn {
    # Makes the signed-in person the token source for every EPS library in this process, and returns who it is.
    param([Parameter(Mandatory)][string]$TenantId)
    $global:EPS_SignInTenant = $TenantId
    $global:EPS_TokenProvider = { param($Resource) Get-EpsInteractiveToken -Resource $Resource -TenantId $global:EPS_SignInTenant }
    $c = ConvertFrom-EpsJwt (& $global:EPS_TokenProvider 'https://management.azure.com')
    if (-not ($c.upn -or $c.unique_name -or $c.preferred_username)) { throw 'the install must be run by a person (a user token), not an app' }
    [pscustomobject]@{ TenantId = $c.tid; ObjectId = $c.oid; Upn = $(if ($c.upn) { $c.upn } elseif ($c.preferred_username) { $c.preferred_username } else { $c.unique_name }) }
}
