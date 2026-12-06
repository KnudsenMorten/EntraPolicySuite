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
    $scope = if ($Scope) { "$aud/$Scope offline_access openid profile" } else { "$aud/.default offline_access openid profile" }
    $aud = $ck   # the cache key below (Save-EpsToken) names the scope too
    if ($script:EpsRefresh -and $script:EpsRefresh.Tenant -eq $TenantId) {
        try {
            $r = Invoke-RestMethod -Method POST -Uri $tokenUrl -ContentType 'application/x-www-form-urlencoded' -Body @{
                client_id = $script:EpsCliClientId; grant_type = 'refresh_token'; refresh_token = $script:EpsRefresh.Token; scope = $scope }
            if ($r.refresh_token) { $script:EpsRefresh.Token = $r.refresh_token }
            return (Save-EpsToken $aud $TenantId $r.access_token ([datetime]::UtcNow.AddSeconds([int]$r.expires_in)))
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
               "&redirect_uri=$([uri]::EscapeDataString($redirect))&scope=$([uri]::EscapeDataString($scope))&state=$state" +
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
        client_id = $script:EpsCliClientId; grant_type = 'authorization_code'; code = $kv.code; redirect_uri = $redirect; code_verifier = $verifier; scope = $scope }
    $claims = ConvertFrom-EpsJwt $r.access_token
    if ($claims.tid -ne $TenantId) { throw "signed in to tenant $($claims.tid), not $TenantId - refused" }
    $script:EpsRefresh = @{ Tenant = $TenantId; Token = $r.refresh_token }
    Save-EpsToken $aud $TenantId $r.access_token ([datetime]::UtcNow.AddSeconds([int]$r.expires_in))
}

function Save-EpsToken($aud, $tenant, $token, $expires) {
    $e = if ($expires -is [datetime]) { $expires } elseif ("$expires" -match '^\d+$') { [DateTimeOffset]::FromUnixTimeSeconds([long]$expires).UtcDateTime } else { [datetime]::UtcNow.AddMinutes(30) }
    $script:EpsTokens["$aud|$tenant"] = @{ Token = $token; Expires = $e }
    $token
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
    $h = Resolve-EpsHandoff -TenantId $TenantId -SupportAppId $SupportAppId
    if ($h.Use) { return $h.Person }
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
        [Nullable[datetime]]$StartedUtc = $null, [Nullable[datetime]]$EndedUtc = $null, [string]$ResourceGroup = '', [string]$Why = '')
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
    if ($isa.Production) { $cmd.Add('-Production') }
    $cmd.Add('-Send')
    "Invardia Support session - hand the deploy report to Invardia now (DEPLOY-REPORT-1): $($cmd -join ' ')"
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
