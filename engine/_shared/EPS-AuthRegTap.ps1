# EntraPolicySuite -- Temporary Access Pass in bulk and for ONE break-glass account (2.1.156 AUTHREG-TAP-1).
#
#   Owner: yes to a bulk Temporary Access Pass for the passkey rollout. The security design is Invardia's (binding):
#     * the BROWSER makes an RSA-OAEP 3072 / SHA-256 key pair (WebCrypto, the private key NOT extractable, used once and dropped with
#       the page). The WEB APP writes the browser's public key (SPKI, base64) and its SHA-256 into eps.TapKeyRequest, beside the signed
#       request row it creates under the caller's own token (one transaction). Only the web app may INSERT there; the engine only reads.
#     * the ENGINE checks the evidence token (a SuperAdmin; issued at most 15 minutes before the request; the second factor shown by the sign-in log; the row used
#       once - eps.TapKeyUse), creates the passes (Graph beta users/{id}/authentication/temporaryAccessPassMethods) and encrypts EACH
#       pass on its own to the key in that row.
#     * only ciphertext goes back through SQL (eps.TapSealed): deleted at its first read and by the scheduler's sweep (rows older than
#       30 minutes - the tick runs at least every 15); never in a log, the journal, telemetry, a backup or a configuration export
#       (the backup / export read named tables only: these three are never among them - $script:EpsTapNeverExported).
#     * the browser decrypts and builds the CSV for download ONCE.
#   Guardrails: usable once by default; 1 hour by default, at most 8 hours (refused above, the page and the engine); NEVER for a
#   break-glass account in a bulk run; a person with an Entra admin role (active or eligible, read live) is left out unless named one
#   by one; the journal keeps user, time, lifetime, usable-once, issuer and count only; the preview shows the count and every person
#   left out with the reason. Right: UserAuthMethod-TAP.ReadWrite.All under the per-change write grant (Add-EpsTgtWriteGrant),
#   on Pending changes; SuperAdmin; signed; audited. The tenant's TAP method policy is read and said when it is off.
#   The break-glass page's ONE-account pass is the one exception to "never for break-glass": only from that page, one account, a
#   named confirm, usable once, at most 1 hour (EPS-BreakGlassPage.ps1 calls New-EpsAuthRegSealedTap).
#
#   PURE: Test-EpsTapLifetime, Get-EpsTapKeyInfo, Protect-EpsTapPass, Test-EpsTapEvidence, Get-EpsTapPlan, Select-EpsTapLive, ConvertTo-EpsTapJournal.
#   ENGINE: Get-EpsTapPolicy, Read-EpsTapList, Get-EpsTapTooOldText, Get-EpsTapUserStates, Invoke-EpsTapPrepare, Invoke-EpsTapIssue, New-EpsAuthRegSealedTap, Remove-EpsTapSealedExpired.
#   WEB (SQL only): Get-EpsTapKeyInsertSql (with New-EpsSignedJobRequest), Read-EpsTapSealed, Get-EpsTapWebView.
#   Graph beta only (Invoke-EpsGraph).

Set-StrictMode -Off

$script:EpsTapRight = 'UserAuthMethod-TAP.ReadWrite.All'
$script:EpsTapKind = 'AuthRegTap'
$script:EpsTapDefaultMinutes = 60
$script:EpsTapMinMinutes = 10
$script:EpsTapMaxMinutes = 480          # 8 hours: the operator may raise the lifetime to this, never above
$script:EpsTapBgMaxMinutes = 60         # the break-glass page's one-account pass: at most 1 hour
$script:EpsTapEvidenceMinutes = 15      # the sign-in proof: issued at most this long before the request
$script:EpsTapMfaUnproven = 'MFA could not be proven: the sign-in log of Microsoft Entra shows no second factor used in this sign-in. No pass was made, and the prepared change is kept. Sign out, sign in again with your second factor, wait a few minutes for the log, and try again within 15 minutes of signing in. If Microsoft does not ask for the second factor again, sign in from a new private browser window: there it does'
# the log is late, empty for this sign-in, or not readable: said as that - the person tries again, nothing is prepared once more
$script:EpsTapLogNotReady = 'The sign-in log of Microsoft Entra is not ready yet: it does not show your sign-in. No pass was made, and the prepared change is kept. Wait a few minutes and try again. More than 15 minutes after you signed in, sign in again first'
# the second time within 2 hours: no circle - the log is slow, and later is all there is
$script:EpsTapLogSlow = 'The sign-in log of Microsoft Entra is slow right now: it still does not show your sign-in. No pass was made, and the prepared change is kept. Nothing you change here makes it faster. Come back later today, sign in again with your second factor, and try once more after some minutes'
# 2.1.157 (API review point 4): what counts as a second factor USED in the sign-in is this list, by the names the sign-in log writes
# (read in a live log 2026-12-18; a name that is not here never counts). Alone = multifactor by itself. Second = counts only beside a
# first factor of its own. Never here: a Temporary Access Pass, a text message or phone call, a certificate (the log does not say if it
# was multifactor)
# SEEN in a live log: Passkey (device-bound), Fido Key, Windows Hello for Business, Passwordless phone sign-in, Mobile app notification.
# NOT SEEN in a live log (from documentation or general knowledge; a wrong name only refuses, and the engine's log then names the method):
# Passkey (synced), FIDO2 security key, Authenticator App, OATH verification code, Software OATH token, Hardware OATH token
$script:EpsTapMfaAlone = @('Passkey (device-bound)', 'Passkey (synced)', 'Fido Key', 'FIDO2 security key', 'Windows Hello for Business', 'Passwordless phone sign-in')
$script:EpsTapMfaSecond = @('Mobile app notification', 'Authenticator App', 'OATH verification code', 'Software OATH token', 'Hardware OATH token')
$script:EpsTapSealedKeepMinutes = 30    # a sealed pass not read by then is gone (the sweep; the read refuses it too)
$script:EpsTapRequestMinutes = 10       # a request older than this, by the database's clock, makes no pass any more: its page may be gone
$script:EpsTapReadMinutes = 25          # ... and older than this once the people are read (the page waits as long as the reading shows progress)
$script:EpsTapMakeMinutes = 20          # a run makes passes for this long at most: the first one is still there (30 minutes) when the page reads them
$script:EpsTapBusyWaits = @(2, 4, 8, 16, 30)   # seconds before each new try when Microsoft asks to wait (429) at the create of a pass
$script:EpsTapPreparedDays = 7       # a prepared change nobody used ends after this many days (2.1.157)
$script:EpsTapMaxUsers = 500            # people in one bulk change
$script:EpsTapKeyBits = 3072
$script:EpsTapNeverExported = @('TapKeyRequest', 'TapKeyUse', 'TapSealed')
$script:EpsTapSkipText = [ordered]@{
    notfound   = 'not found'
    unread     = 'could not be read just now - left out'
    self       = 'the person who asks - never in their own bulk run'
    breakglass = 'a break-glass account - never in a bulk run (use Security > Break-glass)'
    passkey    = 'already has a passkey'
    tap        = 'already has a Temporary Access Pass'
    admin      = 'has an Entra admin role (active or eligible) - left out unless you name this person'
}

# ---- PURE ---------------------------------------------------------------------------------------------------------------------
function Test-EpsTapLifetime {
    # PURE. The lifetime asked for (minutes; empty = 1 hour) against -Max -> @{ Ok; Reason; Minutes }
    param($Value, [int]$Max = $script:EpsTapMaxMinutes)
    $n = $script:EpsTapDefaultMinutes
    if ($null -ne $Value -and "$Value".Trim() -ne '') { $x = 0; if (-not [int]::TryParse("$Value", [ref]$x)) { return @{ Ok = $false; Reason = 'lifetimeMinutes: a whole number of minutes' } }; $n = $x }
    if ($n -lt $script:EpsTapMinMinutes -or $n -gt $Max) { return @{ Ok = $false; Reason = "lifetimeMinutes: from $script:EpsTapMinMinutes to $Max minutes" } }
    @{ Ok = $true; Reason = ''; Minutes = $n }
}

function Get-EpsTapKeyInfo {
    # PURE. The browser's public key (SPKI, base64): an RSA key of 3072 bits -> @{ Ok; Reason; Spki (base64, canonical); Sha256 (hex, lower case) }
    param([string]$PublicKey)
    $b64 = "$PublicKey".Trim()
    if (-not $b64 -or $b64.Length -gt 1000) { return @{ Ok = $false; Reason = 'publicKey: the browser''s one-time key (the page sends it)' } }
    $bytes = $null; try { $bytes = [Convert]::FromBase64String($b64) } catch { $bytes = $null }   # assigned, never piped: a piped byte[] becomes object[]
    if (-not $bytes) { return @{ Ok = $false; Reason = 'publicKey: not a key the page made' } }
    $rsa = [System.Security.Cryptography.RSA]::Create()
    try {
        $read = 0
        try { $rsa.ImportSubjectPublicKeyInfo($bytes, [ref]$read) } catch { return @{ Ok = $false; Reason = 'publicKey: not an RSA public key' } }
        if ($read -ne $bytes.Length) { return @{ Ok = $false; Reason = 'publicKey: not an RSA public key' } }
        if ($rsa.KeySize -ne $script:EpsTapKeyBits) { return @{ Ok = $false; Reason = "publicKey: an RSA key of $script:EpsTapKeyBits bits is needed" } }
    } finally { $rsa.Dispose() }
    @{ Ok = $true; Reason = ''; Spki = [Convert]::ToBase64String($bytes); Sha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() }
}

function Protect-EpsTapPass {
    # PURE. -Plain encrypted to the browser's key (RSA-OAEP, SHA-256 - what WebCrypto's RSA-OAEP with hash SHA-256 decrypts) -> base64.
    # The caller drops -Plain right after; nothing here writes or keeps it.
    param([Parameter(Mandatory)][string]$PublicKey, [Parameter(Mandatory)][string]$Plain)
    $rsa = [System.Security.Cryptography.RSA]::Create()
    try {
        $read = 0; $rsa.ImportSubjectPublicKeyInfo([Convert]::FromBase64String($PublicKey), [ref]$read)
        if ($rsa.KeySize -ne $script:EpsTapKeyBits) { throw 'not the 3072-bit key of the request' }
        [Convert]::ToBase64String($rsa.Encrypt([Text.Encoding]::UTF8.GetBytes($Plain), [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256))
    } finally { $rsa.Dispose() }
}

function Test-EpsTapEvidence {
    <# PURE. The request's evidence (the ID token the job gate verified - signature, issuer, tenant, audience, expiry) for a Temporary
       Access Pass - a condition, never the proof of MFA: it was issued at most 15 minutes before -RequestAtUtc (the key row's database time) and not
       after it, and it is the requester's (-ActorObjectId / -Actor). A claims-only record is never enough. -> @{ Ok; Reason; Oid; Upn } #>
    # -AppId / -TenantId: EPS's own web sign-in app and this install's tenant - the token must name exactly these (missing = refused; a
    # script's token, made for another client, never makes a pass)
    param([string]$Token, [Parameter(Mandatory)][datetime]$RequestAtUtc, [string]$Actor, [string]$ActorObjectId, [string]$AppId = $env:EPS_WEB_CLIENT_ID, [string]$TenantId = $env:EPS_TENANT_ID)
    $no = { param($w) @{ Ok = $false; Reason = "the sign-in proof does not allow a Temporary Access Pass: $w"; Oid = ''; Upn = '' } }
    $parts = "$Token".Trim().Split('.')
    if ("$Token".Trim() -notlike 'eyJ*' -or $parts.Count -ne 3) { return (& $no 'it is not a sign-in token - sign in again and ask again') }
    $p = try { $s = $parts[1].Replace('-', '+').Replace('_', '/'); switch ($s.Length % 4) { 2 { $s += '==' } 3 { $s += '=' } }; [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) | ConvertFrom-Json -ErrorAction Stop } catch { $null }
    if (-not $p) { return (& $no 'it cannot be read') }
    if ("$($p.iat)" -notmatch '^\d+$') { return (& $no 'it carries no issue time') }
    $iat = [DateTimeOffset]::FromUnixTimeSeconds([long]$p.iat).UtcDateTime
    $age = ([datetime]::SpecifyKind($RequestAtUtc, 'Utc') - $iat).TotalMinutes
    if ($age -gt $script:EpsTapEvidenceMinutes) { return (& $no "it was issued $([int][math]::Floor($age)) minutes before the request (at most $script:EpsTapEvidenceMinutes) - sign in again, in a new private browser window, so that Microsoft asks for the second factor again") }
    if ($age -lt -5) { return (& $no 'it was issued after the request') }
    $oid = "$($p.oid)".Trim().ToLowerInvariant()
    $who = @('preferred_username', 'upn', 'unique_name' | ForEach-Object { "$($p.$_)".Trim() } | Where-Object { $_ })[0]
    if (-not $oid -or -not $who) { return (& $no 'it names no person') }
    if ("$ActorObjectId".Trim() -and $oid -ne "$ActorObjectId".Trim().ToLowerInvariant()) { return (& $no 'it is another person''s') }
    if ("$Actor".Trim() -and $who -ine "$Actor".Trim()) { return (& $no 'it is another person''s') }
    # 2.1.157 (Invardia ruling 2026-12-18, the second one of the day): the token is NEVER the proof, also not with mfa in its amr (Entra
    # writes that for an earlier sign-in it took over too) - the sign-in log always is (Confirm-EpsTapMfa): NeedLog + what the match needs
    $aud = "$($p.aud)".Trim().ToLowerInvariant(); $tid = "$($p.tid)".Trim().ToLowerInvariant()
    if ($aud -notmatch '^[0-9a-f-]{36}$' -or $aud -ne "$AppId".Trim().ToLowerInvariant()) { return (& $no 'it was not made for the Entra Policy Suite web app - sign in there and ask again') }
    if ($tid -notmatch '^[0-9a-f-]{36}$' -or $tid -ne "$TenantId".Trim().ToLowerInvariant()) { return (& $no 'it is not of this tenant') }
    $ids = @{ Oid = $oid; Upn = $who.ToLowerInvariant(); Sid = "$($p.sid)".Trim(); Uti = "$(if ($p.uti) { $p.uti } else { '' })".Trim(); IatUtc = $iat; RequestAtUtc = [datetime]::SpecifyKind($RequestAtUtc, 'Utc'); AppId = $aud; TenantId = $tid }
    @{ Ok = $false; NeedLog = $true; Reason = $script:EpsTapMfaUnproven } + $ids
}

function Test-EpsTapSignInBelongs {
    <# PURE. Is this sign-in log record the request's OWN sign-in: the same user object id, this app (EPS's sign-in app = the token's aud),
       this tenant (the record's home or resource tenant = the token's tid) and the token's sign-in (uti = uniqueTokenIdentifier, or
       sid = sessionId / correlationId). A missing value never matches. -> $true / $false #>
    param($SignIn, [Parameter(Mandatory)]$Evidence)
    if (-not $SignIn -or -not "$($Evidence.Oid)" -or -not "$($Evidence.AppId)" -or -not "$($Evidence.TenantId)") { return $false }
    if ("$($SignIn.userId)".Trim() -ine "$($Evidence.Oid)" -or "$($SignIn.appId)".Trim() -ine "$($Evidence.AppId)") { return $false }
    if (@("$($SignIn.homeTenantId)".Trim(), "$($SignIn.resourceTenantId)".Trim()) -inotcontains "$($Evidence.TenantId)") { return $false }
    ("$($Evidence.Uti)" -and "$($SignIn.uniqueTokenIdentifier)" -ceq "$($Evidence.Uti)") -or
    ("$($Evidence.Sid)" -and ("$($SignIn.sessionId)" -ieq "$($Evidence.Sid)" -or "$($SignIn.correlationId)" -ieq "$($Evidence.Sid)"))
}

function Test-EpsTapStepMfa {
    <# PURE. Do the steps of ONE sign-in show a second factor used in it: a SUCCEEDED step (a real $true) of a method in EpsTapMfaAlone; or
       of one in EpsTapMfaSecond, when the same sign-in also has its own first factor (a succeeded Password, or the first factor Entra took
       over from before) and the log does not call the step the primary one. A step whose words say it was taken over, remembered or skipped
       never counts. The log leaves authenticationStepRequirement empty today, so it is used only when it says something. #>
    param([object[]]$Steps = @())
    $done = @($Steps | Where-Object { $_ -and $_.succeeded -is [bool] -and $_.succeeded })
    $now = @($done | Where-Object { "$($_.authenticationStepResultDetail)" -notmatch '(?i)\bclaim\b|previously|remembered|skipped|expired|registered device|app password' })
    if (@($now | Where-Object { $script:EpsTapMfaAlone -contains "$($_.authenticationMethod)".Trim() }).Count) { return $true }
    $first = @($done | Where-Object { "$($_.authenticationMethod)".Trim() -eq 'Password' -or "$($_.authenticationStepResultDetail)" -match '(?i)^first factor requirement satisfied' }).Count
    [bool]($first -and @($now | Where-Object { $script:EpsTapMfaSecond -contains "$($_.authenticationMethod)".Trim() -and "$($_.authenticationStepRequirement)" -notmatch '(?i)primary' }).Count)
}

function Test-EpsTapSignInMatch {
    <# PURE. ONE sign-in log record (Graph beta auditLogs/signIns) against the token: the same user object id; the token's sign-in -
       and this app and tenant (Test-EpsTapSignInBelongs); created within 15 minutes of
       the token's iat AND at most 15 minutes before the request; the sign-in itself SUCCEEDED (status.errorCode 0; missing = no);
       authenticationRequirement multiFactorAuthentication; a step that Test-EpsTapStepMfa takes. acrs or auth_time alone never
       count. Anything unclear = $false. #>
    param($SignIn, [Parameter(Mandatory)]$Evidence)
    if (-not (Test-EpsTapSignInBelongs -SignIn $SignIn -Evidence $Evidence)) { return $false }
    $at = try { ([datetimeoffset]::Parse("$(if ($SignIn.createdDateTime -is [datetime]) { ([datetime]$SignIn.createdDateTime).ToString('o') } else { $SignIn.createdDateTime })", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal)).UtcDateTime } catch { $null }
    if (-not $at -or [math]::Abs(($at - [datetime]$Evidence.IatUtc).TotalMinutes) -gt $script:EpsTapEvidenceMinutes) { return $false }
    # 2.1.157: the second factor itself is at most 15 minutes old at the request (the token may be that old as well - never added up)
    if (-not $Evidence.RequestAtUtc) { return $false }
    $age = ([datetime]$Evidence.RequestAtUtc - $at).TotalMinutes
    if ($age -gt $script:EpsTapEvidenceMinutes -or $age -lt -5) { return $false }
    if ("$($SignIn.status.errorCode)" -cne '0') { return $false }
    if ("$($SignIn.authenticationRequirement)" -ne 'multiFactorAuthentication') { return $false }
    Test-EpsTapStepMfa -Steps @($SignIn.authenticationDetails)
}

function Confirm-EpsTapMfa {
    <# ENGINE (Graph beta, read; AuditLog.Read.All is held). The MFA of the request's sign-in, for the bulk passes AND the break-glass pass:
       ALWAYS the sign-in log (Invardia ruling 2026-12-18) - one record of this very sign-in that shows a second factor used in it
       (Test-EpsTapSignInMatch). The log not readable, or without this sign-in = "not ready yet"; the sign-in there without a second
       factor = "not proven". Both fail closed, before the key is used: the prepared change and its grant stay.
       A factor that is not on the list is named, so the person knows which one to use.
       -> @{ Ok; Path = sign-in log | not ready | refused; Reason } - the caller logs the path only, never the token #>
    param([Parameter(Mandatory)]$Evidence)
    if (-not $Evidence.NeedLog -or -not "$($Evidence.Oid)" -or (-not "$($Evidence.Sid)" -and -not "$($Evidence.Uti)")) { return @{ Ok = $false; Path = 'refused'; Reason = $script:EpsTapMfaUnproven } }
    $iat = [datetime]$Evidence.IatUtc
    $from = $iat.AddMinutes(-$script:EpsTapEvidenceMinutes).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture); $to = $iat.AddMinutes($script:EpsTapEvidenceMinutes).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
    $rows = try { @(Invoke-EpsGraph -Path "auditLogs/signIns?`$filter=userId eq '$($Evidence.Oid)' and createdDateTime ge $from and createdDateTime le $to&`$top=50" -All -MaxItems 200) } catch { return @{ Ok = $false; Path = 'not ready'; Reason = $script:EpsTapLogNotReady } }
    $own = @($rows | Where-Object { Test-EpsTapSignInBelongs -SignIn $_ -Evidence $Evidence })
    if (-not $own.Count) { return @{ Ok = $false; Path = 'not ready'; Reason = $script:EpsTapLogNotReady } }
    if (@($own | Where-Object { Test-EpsTapSignInMatch -SignIn $_ -Evidence $Evidence }).Count) { return @{ Ok = $true; Path = 'sign-in log'; Reason = '' } }
    $seen = @($own | ForEach-Object { @($_.authenticationDetails) } | Where-Object { $_ -and $_.succeeded -is [bool] -and $_.succeeded } | ForEach-Object { "$($_.authenticationMethod)".Trim() -replace '[^\w \(\)\.-]', '' } | Where-Object { $_ } | Select-Object -Unique -First 5)
    @{ Ok = $false; Path = 'refused'; Methods = $seen; Reason = "$script:EpsTapMfaUnproven$(if ($seen.Count) { ". The log shows: $($seen -join ', '). What counts: a passkey or security key, Windows Hello for Business, or the Microsoft Authenticator app" })" }
}

function Get-EpsTapLogWaitText {
    # ENGINE (SQL READ). What to say when the log is not ready: the first time "try again in some minutes"; when this person was told so
    # already in the last 2 hours, "the log is slow - later" (never a circle). A failed read = the first text
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RequestId, [Parameter(Mandatory)][string]$Actor)
    $n = try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ r = [guid]$RequestId; me = $Actor } -Query "SELECT COUNT(*) AS Earlier FROM eps.JobRequest WHERE RequestedBy = @me AND RequestId <> @r AND RequestedAtUtc >= DATEADD(HOUR, -2, SYSUTCDATETIME()) AND StatusText LIKE N'%sign-in log of Microsoft Entra is %'") } catch { 0 }
    if ($n -gt 0) { $script:EpsTapLogSlow } else { $script:EpsTapLogNotReady }
}

function Get-EpsTapPlan {
    <# PURE. Who gets a pass. -Users: @{ Id; Upn; Found; Unread; BreakGlass; Passkey; Tap; Admin } as read live. -Mode bulk: left out =
       not found, not read, the person who asks (-RequesterId / -RequesterUpn), a break-glass account, a passkey already, a pass already, an admin role unless named in -ConfirmAdmins (the
       sign-in name, one by one). -Mode breakglass (the break-glass page, ONE account): only not found / not read / a pass already.
       -> @{ Issue = @(@{ Id; Upn; Admin }); Skipped = @(@{ userId; user; reason; text }); IssueCount } #>
    param([object[]]$Users = @(), [string[]]$ConfirmAdmins = @(), [ValidateSet('bulk', 'breakglass')][string]$Mode = 'bulk', [string]$RequesterId, [string]$RequesterUpn)
    $named = @($ConfirmAdmins | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() })
    $issue = [System.Collections.Generic.List[object]]::new(); $skip = [System.Collections.Generic.List[object]]::new()
    foreach ($u in @($Users | Where-Object { $_ })) {
        $upn = "$($u.Upn)".Trim()
        $why = if (-not $u.Found) { 'notfound' } elseif ($u.Unread) { 'unread' }
               elseif ($Mode -eq 'bulk' -and (("$RequesterId".Trim() -and "$($u.Id)" -ieq "$RequesterId".Trim()) -or ("$RequesterUpn".Trim() -and $upn -ieq "$RequesterUpn".Trim()))) { 'self' }
               elseif ($Mode -eq 'bulk' -and $u.BreakGlass) { 'breakglass' }
               elseif ($Mode -eq 'bulk' -and $u.Passkey) { 'passkey' }
               elseif ($u.Tap) { 'tap' }
               elseif ($Mode -eq 'bulk' -and $u.Admin -and $named -notcontains $upn.ToLowerInvariant()) { 'admin' }
               else { '' }
        if ($why) { $skip.Add([ordered]@{ userId = "$($u.Id)"; user = $(if ($upn) { $upn } else { "$($u.Id)" }); reason = $why; text = $script:EpsTapSkipText[$why] }) }
        else { $issue.Add([ordered]@{ Id = "$($u.Id)"; Upn = $upn; Admin = [bool]$u.Admin }) }
    }
    @{ Issue = @($issue); Skipped = @($skip); IssueCount = $issue.Count }
}

function ConvertTo-EpsTapJournal {
    # PURE. What the journal and the audit keep of a pass run: user, time, lifetime, usable-once, issuer and count - never the pass, never the key
    param([string[]]$Users = @(), [int]$LifetimeMinutes, [bool]$UsableOnce, [string]$Issuer, [datetime]$AtUtc = [datetime]::UtcNow)
    [ordered]@{ users = @($Users | Select-Object -First $script:EpsTapMaxUsers); timeUtc = $AtUtc.ToString('o'); lifetimeMinutes = $LifetimeMinutes; usableOnce = $UsableOnce; issuer = "$Issuer"; count = @($Users).Count }
}

function Select-EpsTapLive {
    # PURE. The Temporary Access Pass entries that count as "has a pass already": every entry, except one that Graph says cannot be used
    # (isUsable exactly false) because it expired or was used. An entry without isUsable counts; so does one that is not valid YET or is
    # held back by the tenant's policy - it can still become usable
    param([object[]]$Entries = @())
    @($Entries | Where-Object { $_ -and -not ($_.isUsable -is [bool] -and -not $_.isUsable -and "$($_.methodUsabilityReason)" -notin 'NotYetValid', 'DisabledByPolicy') })
}

# ---- ENGINE: reads (Graph beta) -----------------------------------------------------------------------------------------------
function Get-EpsTapClock {
    # PURE. Seconds on a clock that only goes forward (never the wall clock, which can be set back); a test puts its own here
    [double][System.Diagnostics.Stopwatch]::GetTimestamp() / [System.Diagnostics.Stopwatch]::Frequency
}

function Read-EpsTapList {
    # ENGINE (Graph beta, read only). One list, page by page, each page a call of its own: EVERY page must have its "value" list (an empty one is
    # fine) - a 200 without it says nothing and is thrown, never "none". A next page is followed only on Graph itself. Graph's own errors go on as they are
    param([Parameter(Mandatory)][string]$Path, [switch]$Eventual, [int]$MaxRetry = 6)
    $items = [System.Collections.Generic.List[object]]::new(); $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal); $next = $Path
    while ($next) {
        if (-not $seen.Add($next)) { throw 'Graph gave the same page of a list twice - the list is not read' }
        $o = Invoke-EpsGraph -Path $next -Eventual:$Eventual -MaxRetry $MaxRetry
        if (-not $o -or -not $o.PSObject.Properties['value'] -or $o.value -isnot [array]) { throw 'Graph answered a page without its list - the list is not read' }
        foreach ($v in $o.value) { if ($null -ne $v) { $items.Add($v) } }
        $next = "$($o.'@odata.nextLink')"
        if ($next -and $next -notmatch '^https://graph\.microsoft\.com/') { throw 'Graph gave a next page on another address - the list is not read' }
    }
    $items.ToArray()
}

function Get-EpsTapPolicy {
    # ENGINE (Graph). The tenant's Temporary Access Pass method policy -> @{ Read; On; UsableOnce; MaxMinutes; DefaultMinutes; Text }
    try { $p = Invoke-EpsGraph -Path 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations/temporaryAccessPass' }
    catch { return @{ Read = $false; On = $false; Text = "the Temporary Access Pass policy could not be read ($((("$($_.Exception.Message)") -split '->')[-1].Trim()))" } }
    $on = "$($p.state)" -eq 'enabled'
    $mx = if ("$($p.maximumLifetimeInMinutes)" -match '^\d+$') { [int]$p.maximumLifetimeInMinutes } else { $script:EpsTapMaxMinutes }
    @{ Read = $true; On = $on; UsableOnce = [bool]$p.isUsableOnce; MaxMinutes = $mx; DefaultMinutes = $(if ("$($p.defaultLifetimeInMinutes)" -match '^\d+$') { [int]$p.defaultLifetimeInMinutes } else { 60 })
       Text = $(if ($on) { "Temporary Access Pass is on in this tenant (at most $mx minutes)." } else { 'Temporary Access Pass is OFF in this tenant (Entra admin center > Authentication methods > Temporary Access Pass) - no pass can be made until it is on.' }) }
}

function Get-EpsTapBreakGlassIds {
    # ENGINE (SQL). The break-glass list's object ids and sign-in names (lower case)
    param([Parameter(Mandatory)][string]$ConnectionString)
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT CONVERT(NVARCHAR(40), ObjectId) AS ObjectId, UserPrincipalName FROM eps.BreakGlassAccount WHERE Enabled = 1" | Where-Object { $_ } | ForEach-Object {
        "$($_.ObjectId)".ToLowerInvariant(); "$($_.UserPrincipalName)".Trim().ToLowerInvariant() } | Where-Object { $_ })
}

function Test-EpsTapPimNone {
    # PURE. Does this Graph error CODE mean "nobody is eligible here"? AadPremiumLicenseRequired = the tenant has no licence for PIM (Invardia
    # 2026-12-19). -Group: ResourceTypeNotSupported = a group that PIM for Groups cannot hold, such as a dynamic group (read live 2026-12-19).
    # Only these exact codes; everything else is a failed read
    param([string]$Code, [switch]$Group)
    ($Code -ceq 'AadPremiumLicenseRequired') -or ($Group -and $Code -ceq 'ResourceTypeNotSupported')
}

function Read-EpsTapPim {
    # ENGINE (Graph beta, read only). ONE PIM read of a person's own eligibility; a failed read is thrown on (= not read)
    param([Parameter(Mandatory)][string]$Path)
    try { @(Read-EpsTapList -Path $Path | Where-Object { $_ }) }
    catch {
        $code = "$(if ($_.Exception.Data) { $_.Exception.Data['GraphCode'] })"; if (Test-EpsTapPimNone -Code $code) { return }
        Write-EpsTapReadError -What 'who is eligible for a role' -Code $code; throw
    }
}

function Write-EpsTapReadError { param([string]$What, [string]$Code) Write-Host "  [tap] a read of $What failed (Graph error code: $(if ($Code) { $Code -replace '[^\w.-]', '' } else { 'none' }))" }

function Read-EpsTapBatch {
    <# ENGINE (Graph beta, read only). Many GETs, 20 per $batch call -> @{ path = @{ Ok; Value (a list's items, or the one object); Status; Code } }. Only a plain answer is taken
       from a batch (200 with its list or object and without a next page, "not found", or a code that means none); anything else - a next page, 429, 5xx, no answer, the
       UnknownError that PIM gives in a batch (seen live 2026-12-19) - is read again on its own, every page of it, each with its list (Read-EpsTapList). Never throws: the caller decides what a failed read means (never "none"). #>
    param([string[]]$Paths = @())
    $one = { param($q) $q -match '^(users|servicePrincipals)/[0-9a-fA-F-]{36}\?' }; $cnt = { param($q) $q -match '\$count=true' }
    $out = @{}; $all = @($Paths | Where-Object { $_ } | Select-Object -Unique)
    for ($i = 0; $i -lt $all.Count; $i += 20) {
        $part = @($all[$i..([Math]::Min($i + 19, $all.Count - 1))])
        $ans = try { Invoke-EpsGraph -Method 'POST' -Path '$batch' -Body @{ requests = @(for ($n = 0; $n -lt $part.Count; $n++) { $rq = @{ id = "$n"; method = 'GET'; url = "/$($part[$n])" }; if (& $cnt $part[$n]) { $rq.headers = @{ ConsistencyLevel = 'eventual' } }; $rq }) } } catch { $null }
        $by = @{}; $twice = @{}; foreach ($x in @($ans.responses | Where-Object { $_ })) { if ($by.ContainsKey("$($x.id)")) { $twice["$($x.id)"] = $true }; $by["$($x.id)"] = $x }   # two answers for one question = neither is taken
        if (Get-Command Write-EpsRequestProgress -ErrorAction SilentlyContinue) { Write-EpsRequestProgress -Step 'Reading Microsoft Entra' -Done ([Math]::Min($i + 20, $all.Count)) -Total $all.Count }
        for ($n = 0; $n -lt $part.Count; $n++) {
            $p = $part[$n]; $x = if ($twice["$n"]) { $null } else { $by["$n"] }; $s = if ($x) { [int]$x.status } else { 0 }
            $whole = $s -eq 200 -and $x.body -and $(if (& $one $p) { "$($x.body.id)" } else { $x.body.PSObject.Properties['value'] -and $x.body.value -is [array] })   # a list must be there, also an empty one: a 200 without it says nothing
            if ($whole -and -not $x.body.'@odata.nextLink') { $out[$p] = @{ Ok = $true; Value = @($(if (& $one $p) { $x.body } else { $x.body.value }) | Where-Object { $_ }); Status = 200; Code = '' }; continue }
            if ($x -and $x.body.error.code -and ($s -eq 404 -or ($s -in 400, 403 -and (Test-EpsTapPimNone -Code "$($x.body.error.code)" -Group)))) { $out[$p] = @{ Ok = $false; Value = @(); Status = $s; Code = "$($x.body.error.code)" }; continue }
            # read alone: each one is a sign of life too (the page waits as long as the request shows progress)
            if (Get-Command Write-EpsRequestProgress -ErrorAction SilentlyContinue) { Write-EpsRequestProgress -Step 'Reading Microsoft Entra' -Done ($i + $n) -Total $all.Count }
            $out[$p] = try { @{ Ok = $true; Value = @($(if (& $one $p) { Invoke-EpsGraph -Path $p } else { Read-EpsTapList -Path $p -Eventual:(& $cnt $p) }) | Where-Object { $_ }); Status = 200; Code = '' } }
                       catch { $d = $_.Exception.Data; $ms = [regex]::Match("$($_.Exception.Message)", '-> (\d{3})\b'); @{ Ok = $false; Value = @(); Status = $(if ($d -and $d['GraphStatus']) { [int]$d['GraphStatus'] } elseif ($ms.Success) { [int]$ms.Groups[1].Value } else { 0 }); Code = "$(if ($d) { $d['GraphCode'] })" } }
        }
    }
    $out
}

function Get-EpsTapAdminPaths {
    <# ENGINE (Graph beta, read only; rights the engine holds). Every way to an Entra role that is not the person's own role row: from each
       role holder that is a GROUP (active or eligible) down - the groups inside it, its plain owners (an owner can add themselves), and whoever
       is eligible or active for it through PIM for Groups as a member or an owner, until nothing new comes. -> @{ Groups; People } (sets of object ids): a person is an admin when they
       are in People, or in one of Groups. THROWS when a read fails, or when a holder is neither a group, a user nor an app (a group that
       is not found is never taken for a person): the caller then reads nobody (never a pass on a guess). #>
    $groups = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $people = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $asked = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $stop = { param($what, $r) Write-EpsTapReadError -What $what -Code "$($r.Code)"; throw "the groups that lead to an Entra role could not be read ($what)" }
    # a partner's admin group (a delegated admin relationship) holds a role here but lives in the partner's tenant, and so do its people: they
    # can never get a pass here. Left out only when Graph names the group and ANOTHER organization AND no read here finds it (seen live 2026-12-19)
    $foreign = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    # every tenant has at least one active role holder: an empty answer (also a 200 without a list) is a failed read, never "no admins"
    $active = @(Read-EpsTapList -Path 'roleManagement/directory/roleAssignments?$expand=principal' | Where-Object { $_ -and "$($_.principalId)" })
    if (-not $active.Count) { & $stop 'who holds a role now (the answer was empty)' @{ Code = 'empty' } }
    $next = @($active + @(Read-EpsTapPim -Path 'roleManagement/directory/roleEligibilitySchedules?$expand=principal') |
        ForEach-Object { if ("$($_.principal.'@odata.type')" -eq '#microsoft.graph.group' -and "$($_.principal.organizationId)" -match '^[0-9a-fA-F-]{36}$' -and "$env:EPS_TENANT_ID" -match '^[0-9a-fA-F-]{36}$' -and "$($_.principal.organizationId)" -ine "$env:EPS_TENANT_ID") { [void]$foreign.Add("$($_.principalId)") }; "$($_.principalId)" })
    while ($true) {
        $ids = @($next | Where-Object { $_ -and $asked.Add($_) }); if (-not $ids.Count) { break }
        $next = [System.Collections.Generic.List[string]]::new(); $isGroup = [System.Collections.Generic.List[string]]::new(); $other = [System.Collections.Generic.List[string]]::new()
        $a = Read-EpsTapBatch -Paths @($ids | ForEach-Object { "groups/$_/transitiveMembers/microsoft.graph.group?`$select=id" })
        foreach ($g in $ids) {
            $r = $a["groups/$g/transitiveMembers/microsoft.graph.group?`$select=id"]
            if ($r.Ok) { $isGroup.Add($g); [void]$groups.Add($g); foreach ($m in $r.Value) { $next.Add("$($m.id)") } } elseif ($r.Status -eq 404) { $other.Add($g) } else { & $stop 'the groups inside a role group' $r }
        }
        foreach ($kind in 'users', 'servicePrincipals') {
            if (-not $other.Count) { break }
            $a = Read-EpsTapBatch -Paths @($other | ForEach-Object { "$kind/$($_)?`$select=id" }); $rest = [System.Collections.Generic.List[string]]::new()
            foreach ($g in $other) { $r = $a["$kind/$($g)?`$select=id"]; if ($r.Ok) { [void]$people.Add($g) } elseif ($r.Status -eq 404) { $rest.Add($g) } else { & $stop 'who holds a role' $r } }
            $other = $rest
        }
        $other = @($other | Where-Object { -not $foreign.Contains($_) })
        if ($other.Count) {
            Write-Host "  [tap] these role holders do not exist any more: $($other -join ', ') - remove their role assignments in the Entra admin center (Roles and administrators)"
            $script:EpsTapReadHint = ' A role assignment in Microsoft Entra belongs to something that does not exist any more. Until it is removed, nobody can be checked for an admin role; the engine''s log names it.'
            & $stop "$($other.Count) role holder(s) that are no user, group or app" @{ Code = 'not found' }
        }
        $pq = [ordered]@{}; foreach ($g in $isGroup) { $pq["groups/$g/owners?`$select=id"] = 'owners' }   # GroupMember.Read.All (held) is enough for the owners
        foreach ($g in $isGroup) { foreach ($kind in 'eligibilitySchedules', 'assignmentSchedules') { $pq["identityGovernance/privilegedAccess/group/$($kind)?`$filter=groupId eq '$g'&`$select=principalId,groupId,accessId"] = $g } }
        $a = Read-EpsTapBatch -Paths @($pq.Keys)
        foreach ($q in $pq.Keys) {
            $r = $a[$q]
            if ($pq[$q] -eq 'owners') { if (-not $r.Ok) { & $stop 'the owners of a role group' $r }; foreach ($m in $r.Value) { $next.Add("$($m.id)") }; continue }
            if ($r.Ok) { foreach ($m in $r.Value) { $next.Add("$($m.principalId)") } } elseif (-not (Test-EpsTapPimNone -Code $r.Code -Group)) { & $stop 'PIM for Groups' $r }
        }
    }
    @{ Groups = $groups; People = $people }
}

function Get-EpsTapUserStates {
    <# ENGINE (Graph beta, read only). Each person as read NOW: found, passkey (fido2Methods), a pass already, an Entra admin role ACTIVE
       (transitiveRoleAssignments) or ELIGIBLE (roleEligibilityScheduleInstances), or reached through a group (Get-EpsTapAdminPaths, 2.1.157;
       -NoGroupPaths = not asked: the ONE break-glass account, where the role does not decide), on the break-glass list. A read that fails = Unread
       (left out: never a pass on a guess). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$UserIds = @(), [string[]]$BreakGlass, [switch]$NoGroupPaths)
    $bg = if ($PSBoundParameters.ContainsKey('BreakGlass')) { @($BreakGlass) } else { @(Get-EpsTapBreakGlassIds -ConnectionString $ConnectionString) }
    $script:EpsTapReadHint = ''
    $paths = if ($NoGroupPaths) { $null } else { try { Get-EpsTapAdminPaths } catch { $null } }
    # 2.1.157 (owner 2026-12-19: "remember to scale"): every read of every person in batches of 20, never a call per person and kind
    $ids = @($UserIds | Where-Object { "$_" -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $of = { param($id) $h = [ordered]@{ user = "users/$id`?`$select=id,userPrincipalName,displayName"; fido = "users/$id/authentication/fido2Methods"; tap = "users/$id/authentication/temporaryAccessPassMethods"
            act = "roleManagement/directory/transitiveRoleAssignments?`$filter=principalId eq '$id'&`$count=true"; eli = "roleManagement/directory/roleEligibilityScheduleInstances?`$filter=principalId eq '$id'" }
        if (-not $NoGroupPaths) { $h.grp = "users/$id/transitiveMemberOf/microsoft.graph.group?`$select=id" }; $h }
    $ans = Read-EpsTapBatch -Paths @($ids | ForEach-Object { (& $of $_).Values })
    # 2.1.160: a person Help took back to MFA - the passkeys from before that (on the lost phone) no longer stop a pass; not readable = they do
    $help = if (Get-Command Get-EpsArwBackOnMfa -ErrorAction SilentlyContinue) { try { Get-EpsArwBackOnMfa -ConnectionString $ConnectionString } catch { @{} } } else { @{} }
    foreach ($id in $ids) {
        $s = @{ Id = $id; Upn = ''; Found = $true; Unread = $false; BreakGlass = $false; Passkey = $false; Tap = $false; Admin = $false }
        $q = & $of $id; $r = @{}; foreach ($k in $q.Keys) { $r[$k] = $ans[$q[$k]] }
        if (-not $r.user.Ok) { if ($r.user.Status -eq 404) { $s.Found = $false } else { $s.Unread = $true }; [pscustomobject]$s; continue }
        $s.Upn = "$(@($r.user.Value)[0].userPrincipalName)"
        $s.BreakGlass = ($bg -contains $id) -or ($s.Upn -and $bg -contains $s.Upn.ToLowerInvariant())
        # a tenant without the licence for PIM: nobody is eligible; every other failed read = not read
        $eliNone = -not $r.eli.Ok -and (Test-EpsTapPimNone -Code $r.eli.Code)
        $bad = @($q.Keys | Where-Object { -not $r[$_].Ok -and -not ($_ -eq 'eli' -and $eliNone) })
        if ($bad.Count -or -not $s.Upn -or (-not $NoGroupPaths -and -not $paths)) { $s.Unread = $true; [pscustomobject]$s; continue }
        $hp = $help[$id]; $s.Passkey = [bool]@($r.fido.Value | Where-Object { $_ -and -not ($hp -and $hp.Done -and $hp.At -and ($pc = ConvertTo-EpsArwDate $_.createdDateTime) -and $pc -le $hp.At) }).Count; $s.Tap = [bool]@(Select-EpsTapLive -Entries $r.tap.Value).Count
        $s.Admin = [bool](@($r.act.Value).Count + @($r.eli.Value).Count)
        if (-not $NoGroupPaths -and -not $s.Admin) { $s.Admin = $paths.People.Contains($id) -or [bool]@($r.grp.Value | Where-Object { $paths.Groups.Contains("$($_.id)") }).Count }
        [pscustomobject]$s
    }
}
function Get-EpsTapWaveMissing {
    # ENGINE (SQL). The people of a registration wave who have no active passkey (the wave's own read)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][int]$WaveId)
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ w = $WaveId } -Query "SELECT CONVERT(NVARCHAR(40), UserId) AS UserId FROM eps.AuthRegWaveMember WHERE WaveId = @w AND (State IS NULL OR State <> N'active')" | Where-Object { $_ } | ForEach-Object { "$($_.UserId)".ToLowerInvariant() })
}

# ---- ENGINE: the prepared change (it waits for the per-change write grant) -----------------------------------------------------
function Invoke-EpsTapPrepare {
    <# ENGINE (POST /api/authreg/tap/prepare, a SuperAdmin's signed request). Reads the TAP policy and each person NOW, plans who gets a
       pass, and stores ONE prepared change (eps.TgtSwitch Kind AuthRegTap, NeedsDelegation): it waits for the write grant of
       UserAuthMethod-TAP.ReadWrite.All on Pending changes. No pass is made here. -> a web response #>
    param([Parameter(Mandatory)]$Ctx)
    $cs = $Ctx.Ctx.ConnectionString; $who = "$($Ctx.Caller.identity)"; $oid = "$($Ctx.Caller.objectId)"; $b = $Ctx.Body
    $no = { param($st, $t) New-EpsWebResponse -Status $st -Body @{ error = $t } -Audit @{ Target = 'AuthRegTap|prepare'; Outcome = 'refused'; OutcomeText = $t } }
    if (-not $Ctx.Ctx.Engine) { return (& $no 409 'a Temporary Access Pass change is prepared only in the engine, from a signed request') }
    if ((Get-EpsWebRole -ConnectionString $cs -Identity $who -ObjectId $oid) -ne 'SuperAdmin') { return (& $no 403 'a Temporary Access Pass needs the Entra Policy Suite SuperAdmin role') }
    $lt = Test-EpsTapLifetime -Value $(if ($b) { $b.lifetimeMinutes }); if (-not $lt.Ok) { return (& $no 400 $lt.Reason) }
    $once = -not ($b -and $b.PSObject.Properties.Name -contains 'usableOnce' -and $b.usableOnce -eq $false)
    $ids = @(); $target = 'people'
    if ($b -and "$($b.waveId)" -match '^\d{1,9}$') { $ids = @(Get-EpsTapWaveMissing -ConnectionString $cs -WaveId ([int]$b.waveId)); $target = "wave:$($b.waveId)" }
    else { $ids = @(@($(if ($b) { $b.userIds })) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
    # 2.1.160: one person may be given by sign-in name (the Help for a lost phone)
    if ($ids.Count -eq 1 -and $ids[0] -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') {
        $u0 = try { Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString($ids[0]))?`$select=id" } catch { $null }
        if (-not "$($u0.id)") { return (& $no 404 "$($ids[0]) was not found in Microsoft Entra, or could not be read just now. Nothing was prepared.") }
        $ids = @("$($u0.id)")
    }
    if (-not $ids.Count) { return (& $no 400 'nobody to give a pass to: pick people, or a wave with people still missing') }
    if ($ids.Count -gt $script:EpsTapMaxUsers) { return (& $no 400 "at most $script:EpsTapMaxUsers people in one change - make smaller waves") }
    $pol = Get-EpsTapPolicy
    if (-not $pol.On) { return (& $no 409 "$($pol.Text) Nothing was prepared.") }
    if ($lt.Minutes -gt $pol.MaxMinutes) { return (& $no 400 "lifetimeMinutes: the tenant allows at most $($pol.MaxMinutes) minutes") }
    $confirm = @(@($(if ($b) { $b.confirmAdmins })) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $plan = Get-EpsTapPlan -Users @(Get-EpsTapUserStates -ConnectionString $cs -UserIds $ids) -ConfirmAdmins $confirm -Mode bulk -RequesterId $oid -RequesterUpn $who
    $pv = [ordered]@{ count = $plan.IssueCount; skipped = @($plan.Skipped); policy = $pol.Text; lifetimeMinutes = $lt.Minutes; usableOnce = $once
        admins = @($plan.Issue | Where-Object { $_.Admin } | ForEach-Object { $_.Upn }); users = @($plan.Issue | ForEach-Object { $_.Upn }) }
    if (-not $plan.IssueCount) { return (New-EpsWebResponse -Status 409 -Body @{ error = "Nobody gets a pass: $(@($plan.Skipped | Group-Object reason | ForEach-Object { "$($_.Count) $($script:EpsTapSkipText[$_.Name])" }) -join '; ').$script:EpsTapReadHint"; preview = $pv } -Audit @{ Target = 'AuthRegTap|prepare'; Outcome = 'refused'; OutcomeText = 'nobody to give a pass to'; After = @{ skipped = @($plan.Skipped).Count } }) }
    $req = [ordered]@{ kind = $script:EpsTapKind; mode = 'bulk'; users = @($plan.Issue | ForEach-Object { [ordered]@{ id = $_.Id; upn = $_.Upn; admin = $_.Admin } }); lifetimeMinutes = $lt.Minutes; usableOnce = $once
        confirmAdmins = @($confirm); rights = @($script:EpsTapRight); package = 'CA'; requesterId = $oid }
    $tn = "Temporary Access Pass for $($plan.IssueCount) $(if ($plan.IssueCount -eq 1) { 'person' } else { 'people' })$(if ($target -like 'wave:*') { " (registration wave $($target.Substring(5)))" })"
    $reason = "$(if ($b) { $b.reason })".Trim(); if (-not $reason) { $reason = 'passkey registration' }
    $id = Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ t = $target; tn = $tn; rj = ($req | ConvertTo-Json -Compress -Depth 6); pv = ($pv | ConvertTo-Json -Compress -Depth 6); by = $who; r = $reason; rt = "waiting for the write grant of this change ($script:EpsTapRight)" } -Query @'
INSERT INTO eps.TgtSwitch (Kind, TargetKind, PackageId, TargetId, TargetType, TargetName, RequestJson, PreviewJson, Status, ResultText, RequestedBy, Reason)
OUTPUT INSERTED.SwitchId
VALUES (N'AuthRegTap', N'Entra', N'CA', @t, N'authRegTap', @tn, @rj, @pv, N'NeedsDelegation', @rt, @by, @r)
'@
    $txt = "Prepared as change $($id): a pass for $($plan.IssueCount) $(if ($plan.IssueCount -eq 1) { 'person' } else { 'people' }), $($lt.Minutes) minutes, $(if ($once) { 'usable once' } else { 'usable more than once' }); $(@($plan.Skipped).Count) left out. It waits for its write grant ($script:EpsTapRight) on Pending changes, then you make the passes from this page."
    New-EpsWebResponse -Body @{ ok = $true; switchId = "$id"; preview = $pv; text = $txt } -Audit @{ Target = "TgtSwitch|$id"; After = @{ switchId = "$id"; users = @($pv.users); admins = @($pv.admins); count = $plan.IssueCount; skipped = @($plan.Skipped).Count; lifetimeMinutes = $lt.Minutes; usableOnce = $once } }
}

# ---- ENGINE: making and sealing the passes ------------------------------------------------------------------------------------
function Get-EpsTapKeyRow {
    # ENGINE (SQL READ). The key the web app wrote beside the signed request -> @{ Spki; Sha256; RequestedBy; CreatedAtUtc; AgeSeconds } or $null.
    # 2.1.157: the time is the request row's, which the DATABASE stamps (TR_JobRequest_Stamp) - the key row's own time could be written by the web role.
    # AgeSeconds = how old the request is by the database's own clock ($null = not known)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RequestId)
    $g = [guid]::Empty; if (-not [guid]::TryParse("$RequestId", [ref]$g)) { return $null }
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = $g } -Query 'SELECT k.PublicKeySpki, k.PublicKeySha256, k.RequestedBy, j.RequestedAtUtc AS CreatedAtUtc, DATEDIFF(SECOND, j.RequestedAtUtc, SYSUTCDATETIME()) AS AgeSeconds FROM eps.TapKeyRequest k JOIN eps.JobRequest j ON j.RequestId = k.RequestId WHERE k.RequestId = @r')[0]
    if (-not $r) { return $null }
    @{ Spki = "$($r.PublicKeySpki)"; Sha256 = "$($r.PublicKeySha256)".Trim().ToLowerInvariant(); RequestedBy = "$($r.RequestedBy)"; CreatedAtUtc = [datetime]::SpecifyKind([datetime]$r.CreatedAtUtc, 'Utc'); AgeSeconds = $(if ("$($r.AgeSeconds)" -match '^\d+$') { [long]$r.AgeSeconds }) }
}

function Get-EpsTapTooOldText {
    # ENGINE (SQL READ). Before the key, the change and its grant are used: is the request at most -Minutes old by the database's clock?
    # Asked twice: before the people are read (EpsTapRequestMinutes) and after it (EpsTapReadMinutes) -> '' (go on) or the text why not.
    # Not readable = not made
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RequestId, [int]$Minutes = $script:EpsTapRequestMinutes)
    $k = try { Get-EpsTapKeyRow -ConnectionString $ConnectionString -RequestId $RequestId } catch { $null }
    if (-not $k -or $null -eq $k.AgeSeconds) { return 'It could not be read how long ago you asked. No pass was made, and the prepared change is kept. Ask again' }
    if ($k.AgeSeconds -gt 60 * $Minutes) { return "You asked more than $Minutes minutes ago, so your page may no longer be waiting. No pass was made, and the prepared change is kept. Ask again" }
    ''
}

function Use-EpsTapKeyOnce {
    # ENGINE (SQL). The key row used ONCE: the primary key of eps.TapKeyUse refuses a second use -> $true (first use) / $false
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RequestId)
    try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = [guid]$RequestId } -Query 'INSERT INTO eps.TapKeyUse (RequestId) VALUES (@r)'); $true }
    catch { if ("$($_.Exception.Message)" -match '(?i)PRIMARY KEY|duplicate|2627') { $false } else { throw } }
}

function Test-EpsTapRequestKey {
    <# ENGINE. Everything about the request's key and proof before a pass is made: the key row (web-written), its hash, the same key the
       signed request carries, the requester, the evidence (SuperAdmin, mfa, 15 minutes). -> @{ Ok; Status; Reason; Key } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$RequestId, [string]$PublicKey, [string]$Actor, [string]$ActorObjectId, [string]$Evidence)
    $no = { param($st, $t) @{ Ok = $false; Status = $st; Reason = $t } }
    if ("$RequestId" -notmatch '^[0-9a-fA-F-]{36}$') { return (& $no 409 'the request has no key row - nothing was created') }
    $k = Get-EpsTapKeyRow -ConnectionString $ConnectionString -RequestId $RequestId
    if (-not $k) { return (& $no 409 'the browser''s key was not stored with this request - nothing was created') }
    $ki = Get-EpsTapKeyInfo -PublicKey $k.Spki
    if (-not $ki.Ok -or $ki.Sha256 -ne $k.Sha256) { return (& $no 409 'the stored key does not match its hash - nothing was created') }
    $asked = Get-EpsTapKeyInfo -PublicKey $PublicKey
    if (-not $asked.Ok -or $asked.Sha256 -ne $k.Sha256) { return (& $no 409 'the key of the signed request is not the stored key - nothing was created') }
    if ("$($k.RequestedBy)" -ine "$Actor") { return (& $no 403 'the key row is another person''s - nothing was created') }
    $ev = Test-EpsTapEvidence -Token $Evidence -RequestAtUtc $k.CreatedAtUtc -Actor $Actor -ActorObjectId $ActorObjectId
    if (-not $ev.NeedLog) { Write-Host "  [tap] request $RequestId`: MFA refused (the sign-in proof)"; return (& $no 403 $ev.Reason) }
    $mfa = Confirm-EpsTapMfa -Evidence $ev
    Write-Host "  [tap] request $RequestId`: MFA $(if ($mfa.Ok) { "proven by the $($mfa.Path)" } elseif ($mfa.Path -eq 'not ready') { 'not proven: the sign-in log is not ready' } else { "refused$(if (@($mfa.Methods).Count) { " - methods in the sign-in log: $(@($mfa.Methods) -join ', ')" })" })"   # the path and the method names only - never the token, never a person
    if (-not $mfa.Ok) { return (& $no $(if ($mfa.Path -eq 'not ready') { 409 } else { 403 }) $(if ($mfa.Path -eq 'not ready') { Get-EpsTapLogWaitText -ConnectionString $ConnectionString -RequestId $RequestId -Actor $Actor } else { $mfa.Reason })) }
    if ((Get-EpsWebRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ev.Oid) -ne 'SuperAdmin') { return (& $no 403 'the signer is not an Entra Policy Suite SuperAdmin now - nothing was created') }
    @{ Ok = $true; Status = 200; Reason = ''; Key = $k }
}

function Test-EpsTapStillMine {
    # ENGINE (SQL READ). Is the change still Applying under THIS request? No, or not readable = no pass is made any more (2.1.157: a run that
    # was closed as stopped - after one call that waited over an hour - never goes on making passes behind everyone's back)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$SwitchId, [Parameter(Mandatory)][string]$RequestId)
    try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ i = [long]$SwitchId; q = [guid]$RequestId } -Query "SELECT COUNT(*) AS Mine FROM eps.TgtSwitch WHERE SwitchId = @i AND RequestId = @q AND Status = N'Applying'") -eq 1 } catch { $false }
}

function Invoke-EpsTapSeal {
    <# ENGINE (Graph write + SQL). ONE pass for -UserId, sealed at once: POST users/{id}/authentication/temporaryAccessPassMethods, the
       pass encrypted to -PublicKey and the ciphertext stored (eps.TapSealed); the plain pass leaves this function never and is dropped
       here. -Until: the end of the run's time on Get-EpsTapClock - no try and no wait goes past it (TimeUp). -> @{ Ok; Reason; ExpiresUtc } (never the pass) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RequestId, [Parameter(Mandatory)][string]$UserId, [string]$Upn, [Parameter(Mandatory)][int]$LifetimeMinutes, [bool]$UsableOnce = $true, [Parameter(Mandatory)][string]$PublicKey, [Parameter(Mandatory)][string]$SwitchId, [double]$Until = [double]::MaxValue)
    # Look = a pass may be there that nobody can open: a person must look (said first everywhere)
    $where = 'look at this person''s Authentication methods in the Entra admin center now, and delete a Temporary Access Pass that is there'

    $body = [ordered]@{ lifetimeInMinutes = $LifetimeMinutes; isUsableOnce = $UsableOnce } | ConvertTo-Json -Compress
    $status = { param($er) [int]$(if ($er.Exception.Data -and $er.Exception.Data['GraphStatus']) { $er.Exception.Data['GraphStatus'] } else { 0 }) }
    $timeUp = @{ Ok = $false; Look = $false; TimeUp = $true; Reason = "not made: the $script:EpsTapMakeMinutes minutes of this run were used" }
    # Microsoft asks to wait (429 = not taken): tried again HERE, never inside Invoke-EpsGraph (-MaxRetry 0). EVERY try asks first: has this
    # person a pass already (one made meanwhile), is the change still this run's, is there time left - so a run that was closed while it
    # waited makes nothing, and no wait goes past the run's time
    $r = $null; $tries = 0; $answered = $false
    while (-not $answered) {
        $busy = $false; $has = 0
        try { $has = @(Select-EpsTapLive -Entries @(Read-EpsTapList -Path "users/$UserId/authentication/temporaryAccessPassMethods" -MaxRetry 0)).Count }
        catch { if ((& $status $_) -in 429, 503, 504) { $busy = $true } else { return @{ Ok = $false; Look = $false; Reason = 'not made: it could not be read just now if this person has a pass already' } } }
        if (-not $busy) {
            if ($has) { return @{ Ok = $false; Look = $false; Reason = 'not made: this person has a pass already, made meanwhile' } }
            if (-not (Test-EpsTapStillMine -ConnectionString $ConnectionString -SwitchId $SwitchId -RequestId $RequestId)) { return @{ Ok = $false; Look = $false; Closed = $true; Reason = 'not made: this change was closed meanwhile, or its state could not be read' } }
            if ((Get-EpsTapClock) -ge $Until) { return $timeUp }
            try { $r = Invoke-EpsGraph -Method 'POST' -Path "users/$UserId/authentication/temporaryAccessPassMethods" -Body $body -MaxRetry 0; $answered = $true } catch {
                # a clear refusal (4xx) = not made; no answer, or a fault at Graph's side = not known
                $gs = & $status $_
                if ($gs -eq 429) { $busy = $true }
                elseif ($gs -ge 400 -and $gs -lt 500 -and $gs -ne 408) { return @{ Ok = $false; Look = $false; Reason = "not made: $((("$($_.Exception.Message)") -split '->')[-1].Trim())" } }
                else { return @{ Ok = $false; Look = $true; Reason = "not known if a pass was made (Microsoft Graph gave no clear answer): $where" } }
            }
        }
        if ($busy) {
            if ($tries -ge $script:EpsTapBusyWaits.Count) { return @{ Ok = $false; Look = $false; Reason = "not made: Microsoft asked to wait, also after $tries more tries. Prepare a new change for this person later" } }
            $wait = $script:EpsTapBusyWaits[$tries]
            if ((Get-EpsTapClock) + $wait -ge $Until) { return $timeUp }
            Start-Sleep -Seconds $wait; $tries++
        }
    }
    # 2.1.157 (API review point 5): from here a pass IS there - whatever fails, it is sealed for the browser or deleted again, never left
    $mid = "$($r.id)"; $plain = $null
    try {
        if (-not "$($r.temporaryAccessPass)") { throw 'no pass in the answer' }
        $exp = [datetime]::UtcNow.AddMinutes($LifetimeMinutes)
        if ("$($r.startDateTime)") { try { $exp = ([datetimeoffset]::Parse("$($r.startDateTime)", [Globalization.CultureInfo]::InvariantCulture)).UtcDateTime.AddMinutes([int]$(if ("$($r.lifetimeInMinutes)" -match '^\d+$') { $r.lifetimeInMinutes } else { $LifetimeMinutes })) } catch { } }
        $plain = [ordered]@{ u = "$Upn"; p = "$($r.temporaryAccessPass)" } | ConvertTo-Json -Compress
        if ([Text.Encoding]::UTF8.GetByteCount($plain) -gt 318) { $plain = [ordered]@{ p = "$($r.temporaryAccessPass)" } | ConvertTo-Json -Compress }
        $ct = Protect-EpsTapPass -PublicKey $PublicKey -Plain $plain
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = [guid]$RequestId; u = [guid]$UserId; n = "$Upn"; c = $ct; e = $exp } -Query 'INSERT INTO eps.TapSealed (RequestId, UserId, UserPrincipalName, Ciphertext, ExpiresAtUtc) VALUES (@r, @u, @n, @c, @e)')
        return @{ Ok = $true; Reason = ''; ExpiresUtc = $exp.ToString('o') }
    } catch {
        # never the error's own words (they could carry the pass)
        $gone = $false; if ($mid) { try { [void](Invoke-EpsGraph -Method 'DELETE' -Path "users/$UserId/authentication/temporaryAccessPassMethods/$mid"); $gone = $true } catch { } }
        return @{ Ok = $false; Look = (-not $gone); Reason = $(if ($gone) { 'not made: it could not be stored for your browser, so it was taken away again' } else { "a pass was made that nobody can open, and it could not be taken away: $where" }) }
    } finally { $plain = $null; if ($r) { try { $r.temporaryAccessPass = $null } catch { } }; $r = $null }
}

# ---- one run per change, and its end (2.1.157, API review points 5, 6 and 7) ---------------------------------------------------
function Start-EpsTapChange {
    # ENGINE (SQL). Claims the change for THIS run (only one run gets it), then uses its grant (once) -> @{ Claimed; GrantUsed }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$SwitchId, [string]$GrantId, [string]$RequestId, [switch]$NoGrant)
    $rqId = [guid]::Empty; [void][guid]::TryParse("$RequestId", [ref]$rqId)   # whose run it is: Close-EpsTapDeadChanges asks if that request still runs
    $won = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$SwitchId; q = $rqId } -Query "UPDATE eps.TgtSwitch SET Status = N'Applying', RequestId = @q WHERE SwitchId = @i AND Kind = N'AuthRegTap' AND Status = N'NeedsDelegation'")
    if ($won -ne 1) { return @{ Claimed = $false; GrantUsed = $false } }
    if ($NoGrant) { return @{ Claimed = $true; GrantUsed = $false } }
    $u = try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = [guid]$GrantId } -Query 'UPDATE eps.TgtWriteGrant SET UsedAtUtc = SYSUTCDATETIME() WHERE GrantId = @g AND UsedAtUtc IS NULL') } catch { 0 }
    @{ Claimed = $true; GrantUsed = ($u -eq 1) }
}

function Complete-EpsTapChange {
    # ENGINE (SQL). The end of a claimed change: its result with the sentence about the right still granted (that sentence is never cut).
    # Never throws: the passes made are still handed to the browser -> the full text
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$SwitchId, [Parameter(Mandatory)][string]$Status, [string]$Text, $After, [string]$TargetType = 'authRegTap')
    $left = Get-EpsTapRightLeft -ConnectionString $ConnectionString -SwitchId $SwitchId -TargetType $TargetType
    $room = [math]::Max(0, 1000 - $left.Length); $full = "$(if ($Text.Length -gt $room) { $Text.Substring(0, $room) } else { $Text })$left"; $saved = $false
    foreach ($n in 1, 2) { try { $rowsSet = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$SwitchId; s = $Status; t = $full; a = ($After | ConvertTo-Json -Compress -Depth 4) } -Query 'UPDATE eps.TgtSwitch SET Status = @s, ResultText = @t, AfterJson = @a, AppliedAtUtc = SYSUTCDATETIME() WHERE SwitchId = @i AND Status = N''Applying'''); $saved = $rowsSet -ge 1; break } catch { } }   # no row = the change is not this run's any more: not saved
    if (-not $saved) { Write-Host "  [tap] change $SwitchId`: its result could not be stored" }
    "$Text$left$(if (-not $saved) { ' The result could not be stored with the change; the audit has it.' })"
}

function Close-EpsTapDeadChanges {
    <# ENGINE (SQL; the engine's check, every time). (1) A change still Applying while the request that took it no longer runs = the engine
       stopped in the middle (2.1.157, API review A): Failed, with everyone it was prepared for - some may have a pass - and the sentence about the
       right still granted. (2) A prepared change nobody used for EpsTapPreparedDays days ends. Never throws -> the lines for the log (no names) #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $lines = [System.Collections.Generic.List[string]]::new()
    try {
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (20) s.SwitchId, s.TargetType, s.RequestJson, s.RequestedBy, (SELECT TOP (1) q0.Status + N'|' + ISNULL(q0.StatusText, N'') FROM eps.JobRequest q0 WHERE q0.RequestId = s.RequestId) AS RequestState FROM eps.TgtSwitch s WHERE s.Kind = N'AuthRegTap' AND s.Status = N'Applying' AND NOT EXISTS (SELECT 1 FROM eps.JobRequest q WHERE q.RequestId = s.RequestId AND q.Status IN (N'Pending', N'Dispatched', N'Running')) ORDER BY s.SwitchId" | Where-Object { $_ })) {
            $names = @(try { @((ConvertFrom-Json "$($r.RequestJson)").users | Where-Object { $_ } | ForEach-Object { if ("$($_.upn)") { "$($_.upn)" } else { "$($_.id)" } }) } catch { })
            # the request got its own answer = the run ended and only its result was not stored here: its passes may be good, so nobody is told to delete them
            $ended = "$($r.RequestState)" -match '^(Done|Refused|Failed)\|' -and "$($r.RequestState)" -notmatch '\|the job ended without finishing this request'
            $aft = [ordered]@{ stopped = (-not $ended); resultUnknown = $ended; prepared = $names }
            [void](Complete-EpsTapChange -ConnectionString $ConnectionString -SwitchId "$($r.SwitchId)" -Status 'Failed' -TargetType "$($r.TargetType)" -After $aft -Text $(if ($ended) { "The result is not known here: the run ended, but its result could not be stored with this change. The audit shows which passes were made. It was prepared for: $($names -join ', ')." } else { "The engine stopped in the middle of this run. Some of these people may have a pass that nobody can open - look at each one's Authentication methods in the Entra admin center and delete it: $($names -join ', ')." }))
            if (Get-Command Write-EpsAuditEvent -ErrorAction SilentlyContinue) { try { [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action $(if ("$($r.TargetType)" -eq 'authRegTapBreakGlass') { 'breakglass.tap.request' } else { 'authreg.tap.issue' }) -Actor $(if ("$($r.RequestedBy)") { "$($r.RequestedBy)" } else { 'engine' }) -ActorSource 'job' -Target "TgtSwitch|$($r.SwitchId)" -Outcome 'error' -OutcomeText $(if ($ended) { 'the run ended, its result was not stored with the change' } else { 'the engine stopped in the middle of the run' }) -After $aft) } catch { } }
            $lines.Add("change $($r.SwitchId): $(if ($ended) { 'its run ended but the result was not stored' } else { 'its run stopped in the middle' }) - closed as failed, $($names.Count) person(s) named in it")
        }
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = $script:EpsTapPreparedDays } -Query "SELECT TOP (20) SwitchId, TargetType FROM eps.TgtSwitch WHERE Kind = N'AuthRegTap' AND Status = N'NeedsDelegation' AND RequestedAtUtc < DATEADD(DAY, -@d, SYSUTCDATETIME()) ORDER BY SwitchId" | Where-Object { $_ })) {
            if (-not (Start-EpsTapChange -ConnectionString $ConnectionString -SwitchId "$($r.SwitchId)" -NoGrant).Claimed) { continue }
            [void](Complete-EpsTapChange -ConnectionString $ConnectionString -SwitchId "$($r.SwitchId)" -Status 'Refused' -TargetType "$($r.TargetType)" -After ([ordered]@{ expired = $true }) -Text "Not used within $script:EpsTapPreparedDays days, so it ended. No pass was made. Prepare a new one if it is still needed.")
            $lines.Add("change $($r.SwitchId): not used within $script:EpsTapPreparedDays days - ended")
        }
    } catch { $lines.Add("the check of the Temporary Access Pass changes failed ($((("$($_.Exception.Message)") -split "`n")[0])) - tried again at the next check") }
    $lines.ToArray()
}

function Get-EpsTapRightLeft {
    # ENGINE (SQL READ). " The right granted for this change ... takes it away with: ..." or '' (no grant was recorded). Never throws
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$SwitchId, [string]$TargetType = 'authRegTap')
    if (-not (Get-Command Get-EpsTgtRightLeftText -ErrorAction SilentlyContinue)) { return '' }
    try { "$(Get-EpsTgtRightLeftText -ConnectionString $ConnectionString -SwitchId $SwitchId -Row @{ SwitchId = $SwitchId; TargetType = $TargetType })" } catch { '' }
}

function Invoke-EpsTapIssue {
    <# ENGINE (POST /api/authreg/tap/issue, a SuperAdmin's signed request carrying the browser's key). The prepared change (its write grant
       recorded, read on the engine's token), the key and proof checks (Test-EpsTapRequestKey), the key used once, the TAP policy and each
       person read AGAIN (a person who changed since the preview is left out), then one sealed pass per person. -> a web response #>
    param([Parameter(Mandatory)]$Ctx)
    $cs = $Ctx.Ctx.ConnectionString; $who = "$($Ctx.Caller.identity)"; $oid = "$($Ctx.Caller.objectId)"; $b = $Ctx.Body; $rq = "$($Ctx.Caller.requestId)"
    $sid = "$(if ($b) { $b.switchId })"
    $no = { param($st, $t) New-EpsWebResponse -Status $st -Body @{ error = $t } -Audit @{ Target = "TgtSwitch|$sid"; Outcome = 'refused'; OutcomeText = $t } }
    if (-not $Ctx.Ctx.Engine) { return (& $no 409 'a Temporary Access Pass is made only in the engine, from a signed request') }
    if ($sid -notmatch '^\d{1,18}$') { return (& $no 400 'switchId: the prepared change') }
    $row = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [long]$sid } -Query "SELECT SwitchId, Kind, Status, RequestJson, RequestedBy FROM eps.TgtSwitch WHERE SwitchId = @i AND Kind = N'AuthRegTap'")[0]
    if (-not $row) { return (& $no 404 'no such prepared Temporary Access Pass change') }
    if ("$($row.Status)" -ne 'NeedsDelegation') { return (& $no 409 "this change is $($row.Status) - make a new one") }
    if ("$($row.RequestedBy)" -ine $who) { return (& $no 403 'only the person who prepared it makes the passes (the key is in their browser)') }
    $req = "$($row.RequestJson)" | ConvertFrom-Json
    if ("$($req.mode)" -ne 'bulk') { return (& $no 409 'a break-glass pass is made on Security > Break-glass') }
    $lt = Test-EpsTapLifetime -Value $req.lifetimeMinutes; if (-not $lt.Ok) { return (& $no 400 $lt.Reason) }
    $k = Test-EpsTapRequestKey -ConnectionString $cs -RequestId $rq -PublicKey "$(if ($b) { $b.publicKey })" -Actor $who -ActorObjectId $oid -Evidence "$($Ctx.Caller.evidence)"
    if (-not $k.Ok) { return (& $no $k.Status $k.Reason) }
    $old = Get-EpsTapTooOldText -ConnectionString $cs -RequestId $rq; if ($old) { return (& $no 409 $old) }
    $gr = Test-EpsTgtIntuneWriteGrant -ConnectionString $cs -OperationId $sid -Right $script:EpsTapRight -CheckToken
    if (-not $gr.Ok) { return (& $no 409 "$($gr.Reason) - record the grant on Pending changes, then make the passes again") }
    $pol = Get-EpsTapPolicy
    if (-not $pol.On) { return (& $no 409 "$($pol.Text) Nothing was created.") }
    # the people BEFORE the claim: a short fault at Graph does not use up the change and its grant (each pass asks once more right before it)
    $plan = Get-EpsTapPlan -Users @(Get-EpsTapUserStates -ConnectionString $cs -UserIds @($req.users | ForEach-Object { "$($_.id)" })) -ConfirmAdmins @($req.confirmAdmins) -Mode bulk -RequesterId $oid -RequesterUpn $who
    if (-not $plan.IssueCount -and @($plan.Skipped | Where-Object { $_.reason -eq 'unread' }).Count) { return (& $no 409 "The people could not be read in Microsoft Entra just now. No pass was made, and the prepared change and its grant are kept. Try again in a few minutes$(if ($script:EpsTapReadHint) { ".$script:EpsTapReadHint" })") }
    $old = Get-EpsTapTooOldText -ConnectionString $cs -RequestId $rq -Minutes $script:EpsTapReadMinutes; if ($old) { return (& $no 409 $old) }
    if (-not (Use-EpsTapKeyOnce -ConnectionString $cs -RequestId $rq)) { return (& $no 409 'this key was used already - nothing was created') }
    $run = Start-EpsTapChange -ConnectionString $cs -SwitchId $sid -GrantId "$($gr.GrantId)" -RequestId $rq
    if (-not $run.Claimed) { return (& $no 409 'this change is being made already, or it ended meanwhile - nothing was created here') }
    # from here the change is this run's: whatever happens, its result is written and the grant is used
    $made = [System.Collections.Generic.List[string]]::new(); $failed = [System.Collections.Generic.List[object]]::new(); $expires = $null; $stop = ''; $why = 'the run stopped first'
    $people = @($plan.Issue); $done = 0; $until = (Get-EpsTapClock) + 60 * $script:EpsTapMakeMinutes
    try {
        if (-not $run.GrantUsed) { throw 'the write grant was used already, or it could not be marked as used' }
        [void](Remove-EpsTapSealedExpired -ConnectionString $cs)
        foreach ($u in $people) {
            if ((Get-EpsTapClock) -ge $until) { $stop = 'time'; break }
            # the engine's check closes a request that shows no sign of life for 60 minutes: every person is one
            if (Get-Command Write-EpsRequestProgress -ErrorAction SilentlyContinue) { Write-EpsRequestProgress -Step 'Making passes' -Done $done -Total $people.Count }; $done++
            $s = try { Invoke-EpsTapSeal -ConnectionString $cs -RequestId $rq -UserId $u.Id -Upn $u.Upn -LifetimeMinutes $lt.Minutes -UsableOnce ([bool]$req.usableOnce) -PublicKey $k.Key.Spki -SwitchId $sid -Until $until } catch { @{ Ok = $false; Look = $true; Reason = 'not known if a pass was made: look at this person''s Authentication methods in the Entra admin center now, and delete a Temporary Access Pass that is there' } }
            if ($s.Ok) { $made.Add($u.Upn); $expires = $s.ExpiresUtc } else { $failed.Add([ordered]@{ user = $u.Upn; look = [bool]$s.Look; reason = $s.Reason }) }
            if ($s.Closed) { $stop = 'closed'; break }
            if ($s.TimeUp) { $stop = 'time'; break }
        }
    } catch { $stop = (("$($_.Exception.Message)") -split "`n")[0].Trim() }
    $j = ConvertTo-EpsTapJournal -Users @($made) -LifetimeMinutes $lt.Minutes -UsableOnce ([bool]$req.usableOnce) -Issuer $who
    # who may have a pass that nobody can open comes first; the whole list is kept with the change and in the audit (the text can be cut)
    $tried = @(@($failed | Where-Object { $_.look }) + @($failed | Where-Object { -not $_.look }))
    # the people this run never came to: named like the others, so nobody takes them for done
    $rest = @($people | Select-Object -Skip $done); $more = if ($rest.Count) { "; $($rest.Count) more person(s) were not tried - prepare a new change for them" } else { '' }
    if ($stop -ceq 'time') { $why = "the $script:EpsTapMakeMinutes minutes of this run were used"; $stop = "$script:EpsTapMakeMinutes minutes are used$more" }
    elseif ($stop -ceq 'closed') { $why = 'the change was closed meanwhile'; $stop = "the change was closed meanwhile$more" }
    $failed = @($tried + @($rest | ForEach-Object { [ordered]@{ user = $_.Upn; look = $false; reason = "not tried: $why" } }))
    $after = [ordered]@{}; foreach ($x in $j.Keys) { $after[$x] = $j[$x] }; $after.skipped = @($plan.Skipped).Count; $after.notMade = $failed.Count; $after.notMadeUsers = @($failed)
    # who was left out NOW, with the reason (the preview may have said otherwise)
    $after.skippedUsers = @($plan.Skipped | ForEach-Object { [ordered]@{ user = $_.user; reason = $_.reason; text = $_.text } })
    $out = if (@($plan.Skipped).Count) { " $(@($plan.Skipped).Count) left out ($(@($plan.Skipped | ForEach-Object { "$($_.user): $($_.text)" }) -join '; '))." } else { '' }
    $bad = "$(if ($stop) { " The run stopped: $stop." })$(if ($tried.Count) { " $($tried.Count) not made ($(@($tried | ForEach-Object { "$($_.user): $($_.reason)" }) -join '; '))." })"
    if (-not $made.Count) {
        $txt = Complete-EpsTapChange -ConnectionString $cs -SwitchId $sid -Status 'Failed' -After $after -Text "$(if (@($failed | Where-Object { $_.look }).Count) { 'No pass is confirmed' } else { 'No pass was made' }).$bad$out"
        return (New-EpsWebResponse -Status 502 -Body @{ error = $txt; notMade = @($failed); skipped = @($plan.Skipped) } -Audit @{ Target = "TgtSwitch|$sid"; Outcome = 'error'; OutcomeText = $(if (@($failed | Where-Object { $_.look }).Count) { 'no pass is confirmed' } else { 'no pass was made' }); After = $after })
    }
    $txt = Complete-EpsTapChange -ConnectionString $cs -SwitchId $sid -Status 'Applied' -After $after -Text "$($made.Count) pass$(if ($made.Count -ne 1) { 'es' }) made. Open them on this page now: they can be read once, within $script:EpsTapSealedKeepMinutes minutes.$bad$out"
    New-EpsWebResponse -Body @{ ok = $true; handle = $rq; expiresUtc = $expires; count = $made.Count; skipped = @($plan.Skipped); notMade = @($failed); text = $txt } -Audit @{ Target = "TgtSwitch|$sid"; After = $after }
}

function New-EpsAuthRegSealedTap {
    <# ENGINE. ONE pass for ONE account through the same sealed path - the break-glass page's (Invoke-EpsBreakGlassTap): the key row and
       proof (-Evidence: the signed request's ID token), the key used once, the TAP policy, a pass already there = refused, usable once,
       at most 1 hour. The write grant: a prepared change for this account (-OperationId) with UserAuthMethod-TAP.ReadWrite.All
       recorded; without one, the change is PREPARED here (NeedsDelegation, on Pending changes) and nothing is created.
       -> @{ Ok; Status; Reason; Handle; ExpiresUtc; SwitchId } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$UserId, [Parameter(Mandatory)][int]$LifetimeMinutes, [switch]$UsableOnce,
          [Parameter(Mandatory)][string]$PublicKey, [string]$RequestId = '', [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId = '', [string]$Evidence = '', [string]$Upn = '')
    $no = { param($st, $t) @{ Ok = $false; Status = $st; Reason = $t; Handle = ''; ExpiresUtc = $null } }
    if (-not $UsableOnce) { return (& $no 400 'a break-glass pass is usable once') }
    $lt = Test-EpsTapLifetime -Value $LifetimeMinutes -Max $script:EpsTapBgMaxMinutes; if (-not $lt.Ok) { return (& $no 400 $lt.Reason) }
    if ("$UserId" -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { return (& $no 400 'the account has no object id') }
    $k = Test-EpsTapRequestKey -ConnectionString $ConnectionString -RequestId $RequestId -PublicKey $PublicKey -Actor $Actor -ActorObjectId $ActorObjectId -Evidence $Evidence
    if (-not $k.Ok) { return (& $no $k.Status $k.Reason) }
    $uid = "$UserId".ToLowerInvariant()
    $sw = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = $uid; by = $Actor } -Query "SELECT TOP (1) SwitchId FROM eps.TgtSwitch WHERE Kind = N'AuthRegTap' AND TargetType = N'authRegTapBreakGlass' AND TargetId = @t AND RequestedBy = @by AND Status = N'NeedsDelegation' ORDER BY SwitchId DESC")[0]
    $gr = if ($sw) { Test-EpsTgtIntuneWriteGrant -ConnectionString $ConnectionString -OperationId "$($sw.SwitchId)" -Right $script:EpsTapRight -CheckToken } else { @{ Ok = $false } }
    if (-not $sw) {
        $req = [ordered]@{ kind = $script:EpsTapKind; mode = 'breakglass'; users = @([ordered]@{ id = $uid; upn = $Upn; admin = $true }); lifetimeMinutes = $lt.Minutes; usableOnce = $true; rights = @($script:EpsTapRight); package = 'CA'; requesterId = $ActorObjectId }
        $id = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ t = $uid; tn = "Temporary Access Pass for the break-glass account $Upn"; rj = ($req | ConvertTo-Json -Compress -Depth 5); by = $Actor; rt = "waiting for the write grant of this change ($script:EpsTapRight)" } -Query @'
INSERT INTO eps.TgtSwitch (Kind, TargetKind, PackageId, TargetId, TargetType, TargetName, RequestJson, Status, ResultText, RequestedBy, Reason)
OUTPUT INSERTED.SwitchId
VALUES (N'AuthRegTap', N'Entra', N'CA', @t, N'authRegTapBreakGlass', @tn, @rj, N'NeedsDelegation', @rt, @by, N'break-glass account: register a new key or phone')
'@
        return @{ Ok = $true; Status = 200; Reason = "Prepared as change $($id). It waits for its write grant ($script:EpsTapRight) on Pending changes; then make the pass again here. Nothing was created yet."; Handle = ''; ExpiresUtc = $null; SwitchId = "$id" }
    }
    $old = Get-EpsTapTooOldText -ConnectionString $ConnectionString -RequestId $RequestId; if ($old) { return (& $no 409 $old) }   # before the account is read
    if (-not $gr.Ok) { return (& $no 409 "$($gr.Reason) (change $($sw.SwitchId)) - record the grant on Pending changes, then make the pass again") }
    $pol = Get-EpsTapPolicy
    if (-not $pol.On) { return (& $no 409 "$($pol.Text) Nothing was created.") }
    if ($lt.Minutes -gt $pol.MaxMinutes) { return (& $no 400 "lifetimeMinutes: the tenant allows at most $($pol.MaxMinutes) minutes") }
    $plan = Get-EpsTapPlan -Users @(Get-EpsTapUserStates -ConnectionString $ConnectionString -UserIds @($uid) -BreakGlass @() -NoGroupPaths) -Mode breakglass
    if (@($plan.Skipped | Where-Object { $_.reason -eq 'unread' }).Count) { return (& $no 409 'The account could not be read in Microsoft Entra just now. No pass was made, and the prepared change and its grant are kept. Try again in a few minutes') }
    $old = Get-EpsTapTooOldText -ConnectionString $ConnectionString -RequestId $RequestId -Minutes $script:EpsTapReadMinutes; if ($old) { return (& $no 409 $old) }
    if (-not (Use-EpsTapKeyOnce -ConnectionString $ConnectionString -RequestId $RequestId)) { return (& $no 409 'this key was used already - nothing was created') }
    $run = Start-EpsTapChange -ConnectionString $ConnectionString -SwitchId "$($sw.SwitchId)" -GrantId "$($gr.GrantId)" -RequestId $RequestId
    if (-not $run.Claimed) { return (& $no 409 "change $($sw.SwitchId) is being made already, or it ended meanwhile - nothing was created here") }
    $name = "$Upn"; $s = $null; if (Get-Command Write-EpsRequestProgress -ErrorAction SilentlyContinue) { Write-EpsRequestProgress -Step 'Making the pass' -Done 0 -Total 1 }; $why = ''
    try {
        if (-not $run.GrantUsed) { throw 'the write grant was used already, or it could not be marked as used' }
        [void](Remove-EpsTapSealedExpired -ConnectionString $ConnectionString)
        if (-not $plan.IssueCount) { throw "$(@($plan.Skipped | ForEach-Object { $_.text }) -join '; ')" }
        if (-not $name) { $name = $plan.Issue[0].Upn }
        $s = Invoke-EpsTapSeal -ConnectionString $ConnectionString -RequestId $RequestId -UserId $uid -Upn $name -LifetimeMinutes $lt.Minutes -UsableOnce $true -PublicKey $k.Key.Spki -SwitchId "$($sw.SwitchId)" -Until ((Get-EpsTapClock) + 60 * $script:EpsTapMakeMinutes)
        if (-not $s.Ok) { $why = $s.Reason }
    } catch { $s = $null; $why = (("$($_.Exception.Message)") -split "`n")[0].Trim() }
    $ok = [bool]($s -and $s.Ok)
    $j = ConvertTo-EpsTapJournal -Users @(if ($ok) { $name }) -LifetimeMinutes $lt.Minutes -UsableOnce $true -Issuer $Actor
    if (-not $ok) { $j.notMadeUsers = @([ordered]@{ user = $name; look = [bool]($s -and $s.Look); reason = $why }) }
    $txt = Complete-EpsTapChange -ConnectionString $ConnectionString -SwitchId "$($sw.SwitchId)" -TargetType 'authRegTapBreakGlass' -Status $(if ($ok) { 'Applied' } else { 'Failed' }) -After $j -Text $(if ($ok) { '1 pass made (break-glass account, usable once).' } else { "$(if ($s -and $s.Look) { 'No pass is confirmed' } else { 'No pass was made' }) for the break-glass account: $why. Ask again to prepare a new change." })
    if (-not $ok) { return (& $no 502 $txt) }
    @{ Ok = $true; Status = 200; Reason = (Get-EpsTapRightLeft -ConnectionString $ConnectionString -SwitchId "$($sw.SwitchId)" -TargetType 'authRegTapBreakGlass').Trim(); Handle = "$RequestId"; ExpiresUtc = $s.ExpiresUtc; SwitchId = "$($sw.SwitchId)" }
}

function Remove-EpsTapSealedExpired {
    # ENGINE (SQL). The sweep: every sealed pass older than 30 minutes goes. The engine's check runs it first, at least every 15 minutes: a row is gone
    # within 45 minutes while those checks run. A check that does not run or fails leaves it longer; it is never handed out then either
    # (Read-EpsTapSealed refuses a row over 30 minutes by its age, without any sweep). Never throws -> rows removed (-1 = failed)
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ m = $script:EpsTapSealedKeepMinutes } -Query 'DELETE FROM eps.TapSealed WHERE CreatedAtUtc < DATEADD(MINUTE, -@m, SYSUTCDATETIME())') } catch { -1 }
}

# ---- WEB (SQL only) ------------------------------------------------------------------------------------------------------------
function Get-EpsTapKeyInsertSql {
    # WEB. The key row written in the SAME transaction as the signed request row (New-EpsSignedJobRequest -SealKey). Only the web app's
    # database role may INSERT into eps.TapKeyRequest (sql/eps-grants.json); the engine only reads it.
    'INSERT INTO eps.TapKeyRequest (RequestId, PublicKeySpki, PublicKeySha256, RequestedBy) VALUES (@id, @tkspki, @tksha, @by);'
}

function Read-EpsTapSealed {
    # WEB (SQL). The sealed passes of ONE request of the caller's: read AND deleted in one statement (the first read is the only one);
    # a row older than 30 minutes is never handed out. -> rows @{ user; ciphertext; expiresUtc }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RequestId, [Parameter(Mandatory)][string]$Caller)
    $g = [guid]::Empty; if (-not [guid]::TryParse("$RequestId", [ref]$g)) { return @() }
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = $g; me = $Caller; m = $script:EpsTapSealedKeepMinutes } -Query @'
DELETE FROM eps.TapSealed
OUTPUT DELETED.UserPrincipalName, DELETED.Ciphertext, DELETED.ExpiresAtUtc
WHERE RequestId = @r AND CreatedAtUtc >= DATEADD(MINUTE, -@m, SYSUTCDATETIME())
  AND EXISTS (SELECT 1 FROM eps.TapKeyRequest k WHERE k.RequestId = @r AND k.RequestedBy = @me)
'@ | Where-Object { $_ } | ForEach-Object { [ordered]@{ user = "$($_.UserPrincipalName)"; ciphertext = "$($_.Ciphertext)"; expiresUtc = $_.ExpiresAtUtc } })
}

function Get-EpsTapWebView {
    # WEB (SQL READ). The Temporary Access Pass changes of the last 7 days (newest first): status, count, who is left out and why, the
    # lifetime, usable once; the TAP policy as the last read of Authentication registration found it.
    param([Parameter(Mandatory)][string]$ConnectionString)
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (50) SwitchId, TargetName, TargetType, Status, ResultText, PreviewJson, RequestJson, AfterJson, RequestedBy, RequestedAtUtc, AppliedAtUtc FROM eps.TgtSwitch WHERE Kind = N'AuthRegTap' AND (RequestedAtUtc >= DATEADD(DAY, -7, SYSUTCDATETIME()) OR Status = N'NeedsDelegation') ORDER BY SwitchId DESC" | Where-Object { $_ } | ForEach-Object {
        $pv = try { if ($_.PreviewJson -is [string]) { $_.PreviewJson | ConvertFrom-Json } } catch { $null }
        $rqj = try { if ($_.RequestJson -is [string]) { $_.RequestJson | ConvertFrom-Json } } catch { $null }
        $aj = try { if ($_.AfterJson -is [string]) { $_.AfterJson | ConvertFrom-Json } } catch { $null }
        $sk = if ($aj -and $aj.PSObject.Properties['skippedUsers']) { @($aj.skippedUsers) } elseif ($pv) { @($pv.skipped) } else { @() }   # who was left out when the passes were made, once it ended; else the preview's
        [ordered]@{ switchId = "$($_.SwitchId)"; notMade = @(if ($aj) { $aj.notMadeUsers | Where-Object { $_ } | ForEach-Object { [ordered]@{ user = "$($_.user)"; look = [bool]$_.look; reason = "$($_.reason)" } } }); what = "$($_.TargetName)"; people = @(if ($rqj) { $rqj.users | Where-Object { $_ } | ForEach-Object { [ordered]@{ user = $(if ("$($_.upn)") { "$($_.upn)" } else { "$($_.id)" }); admin = [bool]$_.admin } } }); breakGlass = "$($_.TargetType)" -eq 'authRegTapBreakGlass'; status = "$($_.Status)"; text = "$(if ($_.ResultText -is [string]) { $_.ResultText })"
            count = $(if ($pv) { [int]$pv.count } else { 1 }); skipped = @($sk | Where-Object { $_ }); lifetimeMinutes = $(if ($pv) { [int]$pv.lifetimeMinutes }); usableOnce = $(if ($pv) { [bool]$pv.usableOnce } else { $true })
            admins = @(if ($pv) { $pv.admins }); requestedBy = "$($_.RequestedBy)"; requestedAtUtc = $_.RequestedAtUtc; appliedAtUtc = $(if ($_.AppliedAtUtc -isnot [DBNull]) { $_.AppliedAtUtc }) } })
    $chk = if (Get-Command Get-EpsArLastCheck -ErrorAction SilentlyContinue) { Get-EpsArLastCheck -ConnectionString $ConnectionString } else { $null }
    $tapState = if ($chk -and $chk.tap) { "$($chk.tap.state)" } else { '' }
    [ordered]@{ changes = @($rows); right = $script:EpsTapRight; defaultMinutes = $script:EpsTapDefaultMinutes; maxMinutes = $script:EpsTapMaxMinutes; minMinutes = $script:EpsTapMinMinutes; maxUsers = $script:EpsTapMaxUsers
        policyState = $tapState; policyText = $(if ($tapState -eq 'enabled') { 'Temporary Access Pass is on in this tenant.' } elseif ($tapState) { 'Temporary Access Pass is OFF in this tenant (Entra admin center > Authentication methods > Temporary Access Pass). No pass can be made until it is on.' } else { 'Read the tenant to see if Temporary Access Pass is on.' })
        skipText = $script:EpsTapSkipText }
}

# ---- the web routes (EPS-WebApi.ps1 Get-EpsWebRoutes takes them) --------------------------------------------------------------
function Get-EpsAuthRegTapWebRoutes {
    @(
        @{ Method = 'GET'; Pattern = '^/api/authreg/tap$'; Summary = 'Temporary Access Pass: the prepared and made pass changes of the last 7 days (count, who is left out and why, lifetime) and whether the pass is on in the tenant. Never a pass.'; Public = $false
           Role = 'SuperAdmin'; Mark = 'authreg.tap.view'; Handler = { param($c, $m) New-EpsWebResponse -Body (Get-EpsTapWebView -ConnectionString $c.Ctx.ConnectionString) } }
        @{ Method = 'POST'; Pattern = '^/api/authreg/tap/prepare$'; Summary = 'Prepare Temporary Access Passes for people (or a registration wave''s missing people): the preview with the count and everyone left out, then it waits for its write grant. No pass is made.'; Body = 'userIds or waveId; lifetimeMinutes (10-480, default 60); usableOnce (default true); confirmAdmins: the sign-in names of admins to include; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'authreg.tap.prepare'; Precheck = { param($c, $m)
            $lt = Test-EpsTapLifetime -Value $c.Body.lifetimeMinutes; if (-not $lt.Ok) { return (New-EpsWebResponse -Status 400 -Body @{ error = $lt.Reason }) }
            $null }
           Handler = { param($c, $m) Invoke-EpsTapPrepare -Ctx $c } }
        @{ Method = 'POST'; Pattern = '^/api/authreg/tap/issue$'; Summary = 'Make the passes of a prepared change whose write grant is recorded: each pass is encrypted to this browser''s one-time key and can be read once.'; Body = 'switchId; publicKey: the browser''s one-time key (RSA-OAEP 3072, SPKI base64)'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'authreg.tap.issue'; SealKey = $true; Precheck = { param($c, $m)
            $k = Get-EpsTapKeyInfo -PublicKey "$($c.Body.publicKey)"; if (-not $k.Ok) { return (New-EpsWebResponse -Status 400 -Body @{ error = $k.Reason }) }
            if ("$($c.Body.switchId)" -notmatch '^\d{1,18}$') { return (New-EpsWebResponse -Status 400 -Body @{ error = 'switchId: the prepared change' }) }
            $null }
           Handler = { param($c, $m) Invoke-EpsTapIssue -Ctx $c } }
        @{ Method = 'POST'; Pattern = '^/api/authreg/tap/sealed$'; Summary = 'Read the encrypted passes of your own request ONCE (they are deleted as they are read). Only this browser can open them.'; Body = 'requestId'; Public = $false
           Role = 'SuperAdmin'; Action = 'authreg.tap.read'; Handler = { param($c, $m)
            $rows = @(Read-EpsTapSealed -ConnectionString $c.Ctx.ConnectionString -RequestId "$($c.Body.requestId)" -Caller "$($c.Caller.identity)")
            # the audit: the request and the count - never a ciphertext
            New-EpsWebResponse -Body @{ ok = $true; rows = @($rows); count = $rows.Count } -Audit @{ Target = "JobRequest|$("$($c.Body.requestId)" -replace '[^0-9a-fA-F-]', '')"; After = @{ count = $rows.Count } } } }
    )
}
