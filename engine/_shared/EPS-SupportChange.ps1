# EntraPolicySuite -- the Invardia Support app's CHANGE requests (framework SUPPORT-CHANGE-SIGNED-1, owner decision 500b88c4 A,
# 2.1.121). The Support app is an APPLICATION: its access token says only "the Support app called". A change it asks EPS to make
# (a catalogued fix, a support setting) therefore runs only on Invardia's own signature over the exact change:
#   * the call carries ONE header, X-Invardia-Signed-Request = base64 of { envelopeB64, signature, keyId };
#   * the signature verifies with the pinned SUPPORT-CHANGE key ONLY (the shared helper's Test-SupportChangeSignature over its
#     key file support-signing-keys.json) - never the update key, never the support-query key;
#   * the envelope (invardia.support-change/1, a closed field set) names THIS product, environment and install (the install id
#     is the licence pull's GUID, as the support query uses), the action + target of THIS call, the SHA-256 of the exact body
#     bytes, a SUP ticket, who asked, a life of at most 15 minutes, and a nonce;
#   * the install's own recorded support level is troubleshoot or setup, for the registered Support app;
#   * the request is used ONCE: the engine records its requestId and nonce in eps.SupportChangeUse IN THE SAME SQL TRANSACTION
#     as the change's own writes (point 6 d, Invoke-EpsSupportChangeApply): both commit together or neither does.
# The web app checks it at the door (EPS-WebAppApi.ps1) and queues ONE Config request whose evidence is the signed request + the
# received body bytes; the ENGINE checks it all again from those bytes (Test-EpsSignedRequest -> Test-EpsSupportChangeEvidence),
# re-derives the change from the body, compares it with the queued change, and checks the database's receipt time.
# A request that only ENDS access - the close of the open support session - needs no signature (holding it back could only keep
# access open longer); it is audited, and a close body with any other field is refused.
# Dot-source EPS-SqlStore, EPS-Audit, EPS-Settings and EPS-ApiTiers first (the fix catalog, the support-settable list).

Set-StrictMode -Off
if (-not (Get-Command Test-SupportChangeSignature -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'vendor/support-query/SupportQuery.ps1') }

$script:EpsSupportChangeSchema = 'invardia.support-change/1'
$script:EpsSupportChangeProduct = 'eps'
$script:EpsSupportChangeHeader = 'X-Invardia-Signed-Request'
$script:EpsSupportChangeMaxSec = 900          # expiresAt <= issuedAt + 15 minutes
$script:EpsSupportChangeSkewSec = 120         # issuedAt may be at most 2 minutes in the future
$script:EpsSupportChangeLateHours = 24        # the engine refuses a row more than 24 h past its expiresAt
$script:EpsSupportChangeKeepHours = 48        # journal rows are kept 48 h past expiresAt (the rule asks at least 24 h)
$script:EpsSupportChangeLevels = @('troubleshoot', 'setup')
$script:EpsSupportSessionPath = '/api/app/support/session'
$script:EpsSupportChangeFields = @('schema', 'requestId', 'product', 'environmentId', 'installId', 'action', 'target', 'bodySha256', 'reason', 'ticket', 'requestedBy', 'issuedAt', 'expiresAt', 'nonce')
# the change routes of the API for applications and the action each one is (anything else is no change route)
$script:EpsSupportChangeRoutes = @{ '/api/app/support/fix' = 'fix'; '/api/app/support/setting' = 'setting'; '/api/app/support/session' = 'support-session'; '/api/app/support/access' = 'access-add' }
# 2.1.140 SUPPORT-ADD-PERSON-1 (owner decision 5fc9dae0): Invardia support ADDS an existing person of this tenant with a role, or
# raises their role - signed (action access-add), only at the recorded support level 'setup' inside an open support session with
# the same ticket; written by the Access page's own statement ($script:EpsAccessGrantSql, EPS-WebApi.ps1) as the engine
$script:EpsSupportAccessPath = '/api/app/support/access'
$script:EpsSupportAccessLevel = 'setup'
# Invardia's role names -> EPS's own (docs/DESIGN.md "Invardia support adds a person"): the names are the same in EPS
$script:EpsSupportAccessRoleMap = [ordered]@{ Reader = 'Reader'; Admin = 'Admin'; SuperAdmin = 'SuperAdmin' }
$script:EpsSupportAccessTypes = @('User', 'Group')
$script:EpsSupportAccessScopes = @('all')
$script:EpsSupportAccessTextMax = 1000   # eps.JobRequest.StatusText NVARCHAR(1000): the access-add's result text and its line fit it (review A1)
$script:EpsSupportAccessMark = 'Invardia support, ticket '   # the start of GrantedBy on a row Invardia support wrote (the Access page marks it)
# THE Access page's grant statement (PUT /api/access, EPS-WebApi.ps1, applied by the engine) - one text for both writers. SEC-AUDIT-1
# I1 (2.1.121): the last-SuperAdmin guard is part of the write itself (the other SuperAdmins read under UPDLOCK + HOLDLOCK) - a
# demotion that would leave none changes 0 rows. Kept here, in the engine's file: only the engine runs it.
$script:EpsAccessGrantSql = 'MERGE eps.WebAccess AS d USING (SELECT @p AS Principal, CASE WHEN EXISTS (SELECT 1 FROM eps.WebAccess x WITH (UPDLOCK, HOLDLOCK) WHERE x.Role = ''SuperAdmin'' AND x.Principal <> @p) THEN 1 ELSE 0 END AS OtherSupers) AS s ON d.Principal = s.Principal WHEN MATCHED AND (@r = ''SuperAdmin'' OR d.Role <> ''SuperAdmin'' OR s.OtherSupers = 1) THEN UPDATE SET Role = @r, ObjectId = @o, GrantedBy = @by, GrantedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Principal, ObjectId, Role, GrantedBy) VALUES (@p, @o, @r, @by);'
$script:EpsSupportChangeEvidenceKinds = @('invardia.support-change', 'support-session-close')

function ConvertFrom-EpsSupportChangeHeader {
    <# PURE. The X-Invardia-Signed-Request header: base64 of the JSON { envelopeB64, signature, keyId } (exactly these three
       strings). -> $null (no header), @{ Bad = $true } (not that shape), or @{ Bad = $false; envelopeB64; signature; keyId }. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if (-not "$Value".Trim()) { return $null }
    $b = ConvertFrom-SupportQueryBase64 "$Value".Trim()
    if ($null -eq $b -or $b.Length -gt 32768) { return @{ Bad = $true } }
    $o = try { ConvertFrom-SupportQueryJsonBytes -Bytes $b } catch { $null }
    if ($o -isnot [System.Collections.IDictionary] -or (@($o.Keys | Sort-Object) -join ',') -cne 'envelopeB64,keyId,signature' -or @($o.Values | Where-Object { $_ -isnot [string] }).Count) { return @{ Bad = $true } }
    @{ Bad = $false; envelopeB64 = $o['envelopeB64']; signature = $o['signature']; keyId = $o['keyId'] }
}

function Get-EpsSupportChangeCall {
    <# PURE. What ONE call to a change route asks, read from its EXACT body bytes (strict JSON, case-sensitive keys, a repeated
       key refused): -> @{ Ok; Reason; Action; Target; Close; Body; Reason; Tickets }. Target is what the envelope's target must
       equal: fix { fixId, failureId, itemKey ('' when none) }, setting { name }, support-session { op = 'close' } (a session is
       opened only by Invardia's own record, never by a request). Unknown fields are refused. #>
    param([string]$Path, [byte[]]$BodyBytes)
    $no = { param($why) @{ Ok = $false; Reason = $why } }
    if (@($script:EpsSupportChangeRoutes.Keys) -cnotcontains "$Path") { return (& $no 'not a change route') }
    $action = $script:EpsSupportChangeRoutes["$Path"]
    if ($null -eq $BodyBytes -or $BodyBytes.Length -eq 0 -or $BodyBytes.Length -gt 65536) { return (& $no 'the call has no body') }
    $b = try { ConvertFrom-SupportQueryJsonBytes -Bytes $BodyBytes } catch { $null }
    if ($b -isnot [System.Collections.IDictionary]) { return (& $no 'the body is not a JSON object') }
    $allowed = switch ($action) { 'fix' { @('failureId', 'itemKey', 'fixId', 'reason') } 'setting' { @('key', 'value', 'reason') } 'access-add' { @('principal', 'principalType', 'role', 'scope', 'reason') } default { @('op', 'reason') } }
    $extra = @($b.Keys | Where-Object { $allowed -cnotcontains $_ })
    if ($extra.Count) { return (& $no "unknown field(s): $($extra -join ', ')") }
    $str = { param($k) if (-not $b.ContainsKey($k) -or $null -eq $b[$k]) { '' } elseif ($b[$k] -is [string]) { $b[$k] } else { $null } }
    $why = & $str 'reason'
    if ($null -eq $why) { return (& $no 'reason is not text') }
    $target = $null; $close = $false
    switch ($action) {
        'fix' {
            $fid = & $str 'fixId'; $fail = & $str 'failureId'; $ik = & $str 'itemKey'
            if ($null -eq $fid -or $null -eq $fail -or $null -eq $ik -or -not $fid -or -not $fail) { return (& $no 'a fix names fixId and failureId (and itemKey) as text') }
            $target = [ordered]@{ fixId = $fid; failureId = $fail; itemKey = $ik }
        }
        'setting' {
            $k = & $str 'key'
            if (-not $k) { return (& $no 'a setting names its key as text') }
            if ($b['value'] -is [System.Collections.IDictionary] -or $b['value'] -is [array]) { return (& $no 'a setting value is one value') }
            $target = [ordered]@{ name = $k }
        }
        'access-add' {
            # SUPPORT-ADD-PERSON-1 point 2: exactly { principal, principalType, role, scope } (+ an optional reason), each of its shape
            $pr = & $str 'principal'; $pt = & $str 'principalType'; $ro = & $str 'role'; $sc = & $str 'scope'
            if ($null -eq $pr -or $null -eq $pt -or $null -eq $ro -or $null -eq $sc) { return (& $no 'an access-add names principal, principalType, role and scope as text') }
            if (-not (Test-EpsSupportAccessPrincipalText $pr)) { return (& $no 'principal is an Entra object id or a user principal name') }
            if ($script:EpsSupportAccessTypes -cnotcontains $pt) { return (& $no 'principalType is User or Group') }
            if (@($script:EpsSupportAccessRoleMap.Keys) -cnotcontains $ro) { return (& $no 'role is Reader, Admin or SuperAdmin') }
            if ($script:EpsSupportAccessScopes -cnotcontains $sc) { return (& $no "scope is 'all'") }
            $target = [ordered]@{ principal = $pr; principalType = $pt; role = $ro; scope = $sc }
        }
        default {
            $op = & $str 'op'
            if ($op -cne 'close') { return (& $no "a support session is opened by Invardia's own record; this route only closes it (op = close)") }
            $target = [ordered]@{ op = 'close' }; $close = $true
        }
    }
    $tickets = @([regex]::Matches($why, '\bSUP-[A-Za-z0-9][A-Za-z0-9-]{0,59}') | ForEach-Object { $_.Value.TrimEnd('-') } | Select-Object -Unique)
    @{ Ok = $true; Reason = ''; Action = $action; Target = $target; Close = $close; Body = $b; Text = $why; Tickets = $tickets }
}

function Test-EpsSupportChangeTarget {
    # PURE. The envelope's target equals the call's: the same keys, each the same text (ordinal)
    param($Envelope, [System.Collections.IDictionary]$Call)
    if ($Envelope -isnot [System.Collections.IDictionary]) { return $false }
    if ((@($Envelope.Keys | Sort-Object) -join ',') -cne (@($Call.Keys | Sort-Object) -join ',')) { return $false }
    foreach ($k in $Call.Keys) { if ($Envelope[$k] -isnot [string] -or $Envelope[$k] -cne [string]$Call[$k]) { return $false } }
    $true
}

function ConvertFrom-EpsSupportChangeTime {
    param($Text)
    $d = [DateTimeOffset]::MinValue
    if ($Text -isnot [string] -or $Text -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z\z' -or
        -not [DateTimeOffset]::TryParse($Text, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return $null }
    $d.UtcDateTime
}

function Test-EpsSupportChangeRequest {
    <#
      PURE (the key file is the helper's). SUPPORT-CHANGE-SIGNED-1 point 5 (-Stage door) and point 6 (-Stage engine), in the
      rule's order, stopping at the first failure:
        signature + keyId (the pinned support-change key only) -> schema (closed field set) -> this product, environment and
        install -> time (<= 15 min life; issuedAt not more than 2 min ahead; the door: not expired now; the engine: the
        DATABASE's receipt time inside issuedAt .. expiresAt and the engine not more than 24 h past expiresAt) -> action +
        target = the call's -> bodySha256 = SHA-256 of the body bytes -> a SUP id in the body's reason = the envelope's ticket
        -> the install's recorded support level troubleshoot or setup, for THIS Support app.
      The one use (requestId + nonce) is recorded by the engine with the apply (Invoke-EpsSupportChangeApply). 2.1.122: the door
      and the engine both bind the install id (the door reads the licence pull's install id through its own narrow read,
      Get-EpsAppSupportChangeInstall); an install id that cannot be read refuses the request ('scope').
      -> @{ Ok; Refused (keyId | signature | schema | scope | expired | target | body | ticket | consent); Reason; RequestId;
            Nonce; ExpiresAtUtc; Ticket; RequestedBy; KeyId; Action }
    #>
    param([Parameter(Mandatory)]$Signed, [Parameter(Mandatory)][System.Collections.IDictionary]$Install, [Parameter(Mandatory)][System.Collections.IDictionary]$Call,
          [byte[]]$BodyBytes, [string]$ConsentLevel, [string]$ConsentAppId, [string]$CallerAppId,
          [ValidateSet('door', 'engine')][string]$Stage = 'engine', [datetime]$NowUtc = [datetime]::UtcNow, $ReceivedAtUtc)
    $r = @{ Ok = $false; Refused = $null; Reason = $null; RequestId = $null; Nonce = $null; ExpiresAtUtc = $null; Ticket = $null; RequestedBy = $null; KeyId = $null; Action = $null; SignedReason = $null }
    $refuse = { param($code, $why) $r.Refused = $code; $r.Reason = $why; $r }
    # 1. signature + keyId: the helper's step, the support-change key ONLY
    $in = ConvertFrom-SupportQueryInput $Signed
    $sig = Test-SupportChangeSignature -Request $in
    if (-not $sig.Ok) { return (& $refuse $sig.Refused $sig.Reason) }
    $r.KeyId = $sig.KeyId
    # 2. schema: a closed field set
    $e = try { ConvertFrom-SupportQueryJsonBytes -Bytes $sig.EnvelopeBytes } catch { $null }
    if ($e -isnot [System.Collections.IDictionary]) { return (& $refuse 'schema' 'the envelope is not a JSON object') }
    if ($e['schema'] -cne $script:EpsSupportChangeSchema) { return (& $refuse 'schema' "schema is not '$($script:EpsSupportChangeSchema)'") }
    foreach ($f in $script:EpsSupportChangeFields) { if (-not $e.ContainsKey($f)) { return (& $refuse 'schema' "the envelope has no '$f'") } }
    foreach ($f in $e.Keys) { if ($script:EpsSupportChangeFields -cnotcontains $f) { return (& $refuse 'schema' 'the envelope has a field outside the closed field set') } }
    foreach ($f in $script:EpsSupportChangeFields) { if ($f -ne 'target' -and $e[$f] -isnot [string]) { return (& $refuse 'schema' "'$f' is not a string") } }
    if ($e['target'] -isnot [System.Collections.IDictionary]) { return (& $refuse 'schema' "'target' is not an object") }
    $g = [guid]::Empty
    if (-not [guid]::TryParseExact($e['requestId'], 'D', [ref]$g)) { return (& $refuse 'schema' 'requestId is not a uuid') }
    if ($e['nonce'] -cnotmatch '^[0-9a-f]{32}\z') { return (& $refuse 'schema' 'nonce is not 32 lower-case hex') }
    if ($e['bodySha256'] -cnotmatch '^[0-9a-f]{64}\z') { return (& $refuse 'schema' 'bodySha256 is not 64 lower-case hex') }
    if ($e['action'] -cnotin 'fix', 'setting', 'support-session', 'access-add') { return (& $refuse 'schema' 'action is not fix, setting, support-session or access-add') }
    if ($e['reason'].Length -lt 1 -or $e['reason'].Length -gt 200 -or $e['reason'] -match '\p{Cc}') { return (& $refuse 'schema' 'reason must be 1..200 characters of plain text') }
    if ($e['ticket'] -cnotmatch '^SUP-[A-Za-z0-9][A-Za-z0-9-]{0,59}\z') { return (& $refuse 'schema' "ticket is not 'SUP-...'") }
    if ($e['requestedBy'] -cne 'auto-apply' -and ($e['requestedBy'].Length -gt 320 -or $e['requestedBy'] -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+\z')) { return (& $refuse 'schema' "requestedBy is not an e-mail or 'auto-apply'") }
    $issued = ConvertFrom-EpsSupportChangeTime $e['issuedAt']; $expires = ConvertFrom-EpsSupportChangeTime $e['expiresAt']
    if ($null -eq $issued -or $null -eq $expires) { return (& $refuse 'schema' 'issuedAt / expiresAt is not an ISO UTC time') }
    $r.RequestId = $g.ToString('D'); $r.Nonce = $e['nonce']; $r.ExpiresAtUtc = $expires; $r.Ticket = $e['ticket']; $r.RequestedBy = $e['requestedBy']; $r.Action = $e['action']; $r.SignedReason = $e['reason']
    # 3. this product, environment and install
    if ($e['product'] -cne $script:EpsSupportChangeProduct -or [string]$Install['product'] -cne $script:EpsSupportChangeProduct) { return (& $refuse 'scope' 'the request names another product') }
    $envId = "$($Install['environmentId'])"
    if (-not $envId -or -not [string]::Equals($e['environmentId'], $envId, [StringComparison]::OrdinalIgnoreCase)) { return (& $refuse 'scope' 'the request names another environment') }
    # 2.1.122 SUPPORT-CHANGE-SIGNED-1 point 5: the install id is bound at the door too (no longer only in the engine)
    $iid = "$($Install['installId'])"
    if (-not $iid) { return (& $refuse 'scope' 'the install id of this install could not be read') }
    if (-not [string]::Equals($e['installId'], $iid, [StringComparison]::OrdinalIgnoreCase)) { return (& $refuse 'scope' 'the request names another install') }
    # 4. time
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    if ($expires -le $issued) { return (& $refuse 'expired' 'expiresAt is not after issuedAt') }
    if (($expires - $issued).TotalSeconds -gt $script:EpsSupportChangeMaxSec) { return (& $refuse 'expired' 'the request is valid for more than 15 minutes') }
    if (($issued - $now).TotalSeconds -gt $script:EpsSupportChangeSkewSec) { return (& $refuse 'expired' 'issuedAt is in the future') }
    if ($Stage -eq 'door') {
        if ($now -gt $expires) { return (& $refuse 'expired' 'the request has expired') }
    } else {
        if (-not ($ReceivedAtUtc -is [datetime])) { return (& $refuse 'expired' 'the request row has no receipt time') }
        $rec = [datetime]::SpecifyKind([datetime]$ReceivedAtUtc, 'Utc')
        if (($issued - $rec).TotalSeconds -gt $script:EpsSupportChangeSkewSec -or $rec -gt $expires) { return (& $refuse 'expired' 'the request was received outside its issuedAt .. expiresAt') }
        if (($now - $expires).TotalHours -gt $script:EpsSupportChangeLateHours) { return (& $refuse 'expired' 'the request row is more than 24 hours past its expiry') }
    }
    # 5. action + target = this call
    if ($e['action'] -cne [string]$Call['Action'] -or -not (Test-EpsSupportChangeTarget -Envelope $e['target'] -Call $Call['Target'])) { return (& $refuse 'target' 'the action or target is not the call it came with') }
    # 6. the exact body bytes
    if ($null -eq $BodyBytes -or (ConvertTo-SupportQueryHex ([System.Security.Cryptography.SHA256]::HashData([byte[]]$BodyBytes))) -cne $e['bodySha256']) { return (& $refuse 'body' 'bodySha256 is not the SHA-256 of the body received') }
    # 7. a ticket named in the body is the envelope's ticket
    foreach ($t in @($Call['Tickets'])) { if ($t -and $t -cne $e['ticket']) { return (& $refuse 'ticket' "the body names $t, the signed request $($e['ticket'])") } }
    # 8. the install's own recorded support level, for THIS Support app
    if ("$ConsentLevel".Trim().ToLowerInvariant() -notin $script:EpsSupportChangeLevels) { return (& $refuse 'consent' "the install's recorded support level ($(if ("$ConsentLevel".Trim()) { "$ConsentLevel".Trim() } else { 'unknown' })) is not troubleshoot or setup") }
    # 2.1.140 SUPPORT-ADD-PERSON-1 point 3: adding a person needs the recorded level 'setup' exactly
    if ($e['action'] -ceq 'access-add' -and "$ConsentLevel".Trim().ToLowerInvariant() -cne $script:EpsSupportAccessLevel) { return (& $refuse 'consent' "the install's recorded support level ($("$ConsentLevel".Trim())) is not setup - adding a person needs setup") }
    $ca = "$ConsentAppId".Trim().ToLowerInvariant(); $me = "$CallerAppId".Trim().ToLowerInvariant()
    if (-not $ca -or $ca -ne $me) { return (& $refuse 'consent' 'the install''s support consent is not for this application') }
    $r.Ok = $true
    $r
}

function Get-EpsSupportChangeInner {
    <# PURE given the fix catalog and the settings catalog. The ONE request the engine runs for a call, derived from the call
       alone (Get-EpsSupportChangeCall): -> @{ Ok; Reason; Method; Path; Body (ordered) }. The web app queues exactly this; the
       engine derives it again from the stored body bytes and compares (Test-EpsSupportChangeScope). #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Call)
    $no = { param($why) @{ Ok = $false; Reason = $why } }
    $t = $Call['Target']
    switch ($Call['Action']) {
        'fix' {
            $fid = [string]$t['fixId']; $fx = $script:EpsSupportFixCatalog[$fid]
            if (-not $fx -or @(Get-EpsSupportFixes -FailureKey ([string]$t['failureId'])) -notcontains $fid) { return (& $no "fix '$fid' is not offered for '$($t['failureId'])'") }
            if ((Get-EpsApiTier -Action $fx.Action) -ne 'setting') { return (& $no "fix '$fid' is not tier 1") }
            $key = ([string]$t['itemKey']).Trim()
            if ($key -notmatch $fx.KeyPattern) { return (& $no "itemKey '$key' does not match $($fx.Key)") }
            $body = [ordered]@{ reason = [string]$Call['Text'] }
            switch ($fid) { 'worker.package.retry' { $body.packageId = $key } 'job.rerun' { $body.mode = 'Apply' } }
            return @{ Ok = $true; Method = $fx.Method; Path = $fx.Path.Replace('{key}', $key); Body = $body }
        }
        'setting' {
            $key = ([string]$t['name']).Trim()
            if ($script:EpsSupportSettableKeys -cnotcontains $key) { return (& $no "'$key' is not on the list of settings Invardia support may set") }
            $en = Get-EpsSettingEntry $key
            if (-not $en) { return (& $no "no such setting: $key") }
            $v = ConvertTo-EpsSettingValue -Entry $en -Value $Call['Body']['value']
            if (-not $v.Ok) { return (& $no "$($en.label): $($v.Error)") }
            return @{ Ok = $true; Method = 'PUT'; Path = "/api/settings/$key"; Body = [ordered]@{ value = $v.Value; reason = [string]$Call['Text'] } }
        }
        'access-add' {
            # 2.1.140 SUPPORT-ADD-PERSON-1: the engine's own add (Invoke-EpsSupportAccessAdd) - the call's target and reason, nothing else
            return @{ Ok = $true; Method = 'POST'; Path = $script:EpsSupportAccessPath; Body = [ordered]@{ principal = [string]$t['principal']; principalType = [string]$t['principalType']; role = [string]$t['role']; scope = [string]$t['scope']; reason = [string]$Call['Text'] } }
        }
        'support-session' {
            if (-not $Call['Close']) { return (& $no 'only a close') }
            return @{ Ok = $true; Method = 'POST'; Path = $script:EpsSupportSessionPath; Body = [ordered]@{ op = 'close'; reason = [string]$Call['Text'] } }
        }
    }
    & $no 'not a change'
}

function Get-EpsJsonValueKind {
    <# PURE. The JSON type a value is written as: 'null' | 'string' | 'bool' | 'number' | 'array' | 'object'. A date or a GUID is a
       string (ConvertTo-Json writes them as text; ConvertFrom-Json may read an ISO text back as a date). #>
    param($Value)
    if ($null -eq $Value -or $Value -is [DBNull]) { return 'null' }
    if ($Value -is [string] -or $Value -is [char] -or $Value -is [guid] -or $Value -is [datetime] -or $Value -is [datetimeoffset]) { return 'string' }
    if ($Value -is [bool]) { return 'bool' }
    if ($Value -is [System.Collections.IDictionary] -or $Value -is [System.Management.Automation.PSCustomObject]) { return 'object' }
    if ($Value -is [System.Collections.IEnumerable]) { return 'array' }
    $tc = [Type]::GetTypeCode($Value.GetType())
    if ([int]$tc -ge [int][TypeCode]::SByte -and [int]$tc -le [int][TypeCode]::Decimal) { return 'number' }
    'other'
}

function Test-EpsSupportChangeScope {
    <# PURE. The queued request (its Scope: { method, path, body }) is exactly the derived one: EXACTLY the top-level keys
       method, path and body (2.1.121 security review: any other key - accept, switchId, GoLive, Kind ... - is refused), the
       method, the path, every derived body field (as text, ordinal), and no other body field than those - and, for a setting
       only, 'expected' (the stored value as read at the door). #>
    param($Scope, [Parameter(Mandatory)][System.Collections.IDictionary]$Inner)
    if ($null -eq $Scope) { return $false }
    $s = if ($Scope -is [string]) { try { $Scope | ConvertFrom-Json -AsHashtable } catch { $null } } elseif ($Scope -is [System.Collections.IDictionary]) { $Scope } else { try { $Scope | ConvertTo-Json -Depth 12 -Compress | ConvertFrom-Json -AsHashtable } catch { $null } }
    if ($s -isnot [System.Collections.IDictionary]) { return $false }
    if ((@($s.Keys | ForEach-Object { "$_" } | Sort-Object) -join ',') -cne 'body,method,path') { return $false }
    if ("$($s['method'])".ToUpperInvariant() -cne "$($Inner['Method'])".ToUpperInvariant() -or "$($s['path'])" -cne "$($Inner['Path'])") { return $false }
    $sb = $s['body']; if ($sb -isnot [System.Collections.IDictionary]) { return $false }
    # 2.1.121 security review (LOW): each field must also have the SAME JSON type as the derived one (string / number / bool /
    # array / object / null) - a one-element array never passes as its string
    foreach ($k in $Inner['Body'].Keys) { if (-not $sb.Contains($k) -or (Get-EpsJsonValueKind $sb[$k]) -cne (Get-EpsJsonValueKind $Inner['Body'][$k]) -or "$($sb[$k])" -cne "$($Inner['Body'][$k])") { return $false } }
    $mayExpect = "$($Inner['Path'])".StartsWith('/api/settings/', [StringComparison]::Ordinal)
    -not @($sb.Keys | Where-Object { @($Inner['Body'].Keys) -cnotcontains $_ -and -not ($mayExpect -and $_ -ceq 'expected') }).Count
}

function New-EpsSupportChangeEvidence {
    <# PURE. What the request row keeps as its evidence (SignedToken): the signed request as received (or none, for a close) and
       the RECEIVED body bytes (base64) and route - never a token. #>
    param([string]$Path, [byte[]]$BodyBytes, $Signed, [switch]$Close)
    $o = [ordered]@{ kind = $(if ($Close) { 'support-session-close' } else { 'invardia.support-change' }); path = $Path; bodyB64 = [Convert]::ToBase64String([byte[]]$BodyBytes) }
    if (-not $Close) { $in = ConvertFrom-SupportQueryInput $Signed; $o.signed = [ordered]@{ envelopeB64 = $in.envelopeB64; signature = $in.signature; keyId = $in.keyId } }
    $o | ConvertTo-Json -Compress -Depth 4
}

function ConvertFrom-EpsSupportChangeEvidence {
    # PURE. A request row's evidence written by New-EpsSupportChangeEvidence -> @{ kind; path; bodyB64; signed } or $null
    param([AllowNull()][AllowEmptyString()][string]$Token)
    $s = "$Token".Trim()
    if (-not $s.StartsWith('{')) { return $null }
    $o = try { ConvertFrom-SupportQueryJsonBytes -Bytes ([Text.Encoding]::UTF8.GetBytes($s)) } catch { $null }
    if ($o -isnot [System.Collections.IDictionary] -or $o['kind'] -cnotin $script:EpsSupportChangeEvidenceKinds -or $o['path'] -isnot [string] -or $o['bodyB64'] -isnot [string]) { return $null }
    if ($o['kind'] -ceq 'invardia.support-change' -and $o['signed'] -isnot [System.Collections.IDictionary]) { return $null }
    $o
}

function Get-EpsSupportChangeInstall {
    <# The install values a change request is bound to, from the install's OWN state: the environment id Invardia named in its
       support answer (eps.SupportEvent) and - for the engine - the licence pull's GUID (eps.LicensePull, X-Invardia-Install-Id).
       -EnvironmentOnly: the environment part only (the web app reads the install id itself through its column-only grant,
       Get-EpsAppSupportChangeInstall in EPS-WebAppApi.ps1). A part that cannot be read is ''. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [switch]$EnvironmentOnly)
    $envId = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT TOP (1) LOWER(CONVERT(NVARCHAR(36), EnvironmentId)) FROM eps.SupportEvent WHERE EnvironmentId IS NOT NULL ORDER BY SupportEventId DESC')" } catch { '' }
    $iid = ''
    if (-not $EnvironmentOnly) {
        $iid = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT TOP (1) LOWER(LTRIM(RTRIM(InstallId))) FROM eps.LicensePull WHERE Id = 1')" } catch { '' }
        $g = [guid]::Empty; if ($iid.Length -ne 36 -or -not [guid]::TryParse($iid, [ref]$g)) { $iid = '' }
    }
    @{ product = $script:EpsSupportChangeProduct; environmentId = $envId; installId = $iid }
}

# point 6(d): the one-use row, written INSIDE the apply's transaction (Invoke-EpsSupportChangeApply opens it, XACT_ABORT ON) - no
# BEGIN / COMMIT of its own. 2.1.121 correctness review (LOW): a plain INSERT - no range lock (the former IF EXISTS ... WITH
# (UPDLOCK, HOLDLOCK) ... OR Nonce = @n could deadlock two DIFFERENT requests). The one use is kept by the table itself: the
# PRIMARY KEY (RequestId) and UNIQUE (Nonce) - a used requestId or nonce is a duplicate-key error (2627 / 2601) = 'replay', the
# whole transaction rolled back; a concurrent apply of the same request waits on the key lock, then hits the same error.
$script:EpsSupportChangeClaimSql = @'
SET NOCOUNT ON;
INSERT INTO eps.SupportChangeUse (RequestId, Nonce, ExpiresAtUtc, JobRequestId) VALUES (@r, @n, @x, @j);
SELECT 1 AS Claimed;
'@

function Get-EpsSupportChangeSqlErrorKind {
    <# PURE. An error from the one-use claim -> 'duplicate' (2627 / 2601: the requestId or the nonce was used) | 'deadlock' (1205)
       | 'other'. The SQL error number from the exception chain (SqlException.Number / .Errors); the message as a fallback. #>
    param($ErrorRecord)
    $ex = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord }
    $nums = [System.Collections.Generic.List[int]]::new(); $msgs = [System.Collections.Generic.List[string]]::new()
    for ($e = $ex; $e; $e = $e.InnerException) {
        $msgs.Add("$($e.Message)")
        if ($e.GetType().Name -eq 'SqlException') {
            try { $nums.Add([int]$e.Number) } catch { }
            try { foreach ($er in @($e.Errors)) { $nums.Add([int]$er.Number) } } catch { }
        }
    }
    if ($nums.Contains(2627) -or $nums.Contains(2601)) { return 'duplicate' }
    if ($nums.Contains(1205)) { return 'deadlock' }
    $m = $msgs -join ' | '
    if ($m -match 'PK_SupportChangeUse|UQ_SupportChangeUse|duplicate key') { return 'duplicate' }
    if ($m -match 'chosen as the deadlock victim') { return 'deadlock' }
    'other'
}

function Test-EpsSupportChangeUsed {
    <# The cheap READ-ONLY pre-check at the engine's gate (Confirm-EpsJobRequest): was this requestId or nonce used already? A
       replay is refused early; the one use itself is recorded with the apply (Invoke-EpsSupportChangeApply, point 6 d).
       -> 'free' | 'replay' | 'unread' (the journal cannot be read: the change is not applied). -Sql { param($q, $p) } = seam. #>
    param([string]$ConnectionString, [Parameter(Mandatory)][guid]$RequestId, [Parameter(Mandatory)][string]$Nonce, [scriptblock]$Sql)
    if ($Nonce -cnotmatch '^[0-9a-f]{32}\z') { return 'unread' }
    if (-not $Sql) { if (-not $ConnectionString) { return 'unread' }; $Sql = { param($q, $p) Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query $q }.GetNewClosure() }
    try {
        $n = & $Sql 'SELECT COUNT(*) FROM eps.SupportChangeUse WHERE RequestId = @r OR Nonce = @n' @{ r = $RequestId; n = $Nonce }
        if ("$n" -match '^\d+$') { if ([int]"$n" -gt 0) { 'replay' } else { 'free' } } else { 'unread' }
    } catch { Write-Host "  [support-change] the one-use journal could not be read: $((("$($_.Exception.Message)") -split "`n")[0])"; 'unread' }
}

function Invoke-EpsSupportChangeApply {
    <#
      SUPPORT-CHANGE-SIGNED-1 point 6(d): the apply of ONE signed support change and its one-use record in ONE SQL transaction.
      Opens a transaction (XACT_ABORT ON), records requestId + nonce in eps.SupportChangeUse FIRST, then runs -Apply with every
      Invoke-EpsSql on the same database joined to that transaction ($script:EpsSqlAmbientTx, EPS-SqlStore) - the setting write
      and its journal, the work-package / job-request insert of a fix, the closed support event of a close. -Apply answers
      @{ Status; ... }: below 400 = COMMIT (the change and the one use together); anything else, an error, or a failed commit =
      ROLLBACK (no change, no one-use row: the request is not spent). The row already there, or the primary key / unique nonce
      hit by a concurrent apply = 'replay': rolled back, nothing applied.
      -SupportUse: @{ RequestId; Nonce; ExpiresAtUtc; JobRequestId } (Test-EpsSupportChangeEvidence's supportUse).
      -> @{ Use = 'applied' | 'replay' | 'unread' | 'notapplied' | 'failed'; Result (the -Apply answer, when it ran); Reason }
    #>
    # -Claim { param($tx, $parameters) } = the test seam for the one-use INSERT (default: $script:EpsSupportChangeClaimSql on $tx)
    # -CommitTx { param($tx) } (seam, tests): the commit itself (default $tx.Commit())
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][System.Collections.IDictionary]$SupportUse, [Parameter(Mandatory)][scriptblock]$Apply, [scriptblock]$Claim, [scriptblock]$CommitTx)
    $scaFirst = { param($e) (("$($e.Exception.Message)") -split "`n")[0] }
    $scaDup = { param($m) "$m" -match 'PK_SupportChangeUse|UQ_SupportChangeUse|duplicate key' }
    $scaRid = [guid]::Empty
    if (-not [guid]::TryParse("$($SupportUse['RequestId'])", [ref]$scaRid) -or "$($SupportUse['Nonce'])" -cnotmatch '^[0-9a-f]{32}\z' -or -not ($SupportUse['ExpiresAtUtc'] -is [datetime])) { return @{ Use = 'unread'; Reason = 'the one use of the request is not readable (requestId, nonce, expiresAt)' } }
    if ($script:EpsSqlAmbientTx) { return @{ Use = 'unread'; Reason = 'another support change is being applied in this run' } }
    $scaJob = $null; $scaJg = [guid]::Empty; if ("$($SupportUse['JobRequestId'])" -and [guid]::TryParse("$($SupportUse['JobRequestId'])", [ref]$scaJg)) { $scaJob = $scaJg }
    $scaP = @{ r = $scaRid; n = "$($SupportUse['Nonce'])"; x = [datetime]::SpecifyKind([datetime]$SupportUse['ExpiresAtUtc'], 'Utc'); j = $scaJob }
    $scaSql = $script:EpsSupportChangeClaimSql
    if (-not $Claim) { $Claim = { param($tx, $p) Invoke-EpsSql -Transaction $tx -Scalar -Parameters $p -Query $scaSql } }
    $scaConn = $null; $scaTx = $null
    try {
        # 2.1.121 correctness review (LOW): the claim chosen as a deadlock victim (1205; SQL Server rolled the transaction back)
        # is tried ONCE more on a new transaction, then 'unread'; a duplicate key (2627 / 2601) = 'replay'
        $scaTry = 0
        while ($true) {
            $scaTry++
            try {
                $scaConn = New-EpsSqlConnection -ConnectionString $ConnectionString; Open-EpsSqlConnection $scaConn
                $scaSet = $scaConn.CreateCommand(); $scaSet.CommandText = 'SET XACT_ABORT ON;'; [void]$scaSet.ExecuteNonQuery()
                $scaTx = $scaConn.BeginTransaction()
            } catch { return @{ Use = 'unread'; Reason = "the one-use journal could not be opened: $(& $scaFirst $_)" } }
            $scaN = $null; $scaErr = $null; $scaKind = ''
            try { $scaN = & $Claim $scaTx $scaP }
            catch { $scaErr = & $scaFirst $_; $scaKind = Get-EpsSupportChangeSqlErrorKind $_ }
            if ($null -eq $scaErr) { break }
            try { $scaTx.Rollback() } catch { }
            if ($scaKind -eq 'duplicate') { return @{ Use = 'replay'; Reason = "request $scaRid was used already" } }
            if ($scaKind -eq 'deadlock' -and $scaTry -lt 2) { try { $scaConn.Dispose() } catch { }; $scaConn = $null; $scaTx = $null; continue }
            return @{ Use = 'unread'; Reason = "the one-use journal could not be written$(if ($scaKind -eq 'deadlock') { ' (a deadlock, tried twice)' }): $scaErr" }
        }
        if ("$scaN" -ne '1') { try { $scaTx.Rollback() } catch { }; return @{ Use = 'replay'; Reason = "request $scaRid was used already" } }
        $scaRes = $null
        # 2.1.122: the handler's audit rows are written inside the transaction AND kept (Write-EpsAuditEvent, EPS-Audit.ps1) - a
        # change that is rolled back writes them again AFTER the rollback, outside the transaction, with the outcome
        $scaKept = [System.Collections.Generic.List[object]]::new()
        $script:EpsAuditDeferred = $scaKept
        $script:EpsSqlAmbientTx = @{ ConnectionString = $ConnectionString; Tx = $scaTx }
        try { $scaRes = & $Apply } catch { $scaRes = @{ Status = 500; Text = "the change failed: $(& $scaFirst $_)" } }
        finally { $script:EpsSqlAmbientTx = $null; $script:EpsAuditDeferred = $null }
        $scaAudit = { param([string]$scaWhy, [string]$scaOutcome)
            foreach ($scaA in @($scaKept)) {
                $scaP = $scaA.Clone(); $scaP['ConnectionString'] = $ConnectionString
                $scaT = "$($scaA['OutcomeText'])".Trim()
                $scaP['OutcomeText'] = "$(if ($scaT) { "$scaT " })[the support change was rolled back: $scaWhy - this row was written after the rollback]"
                if ("$($scaA['Outcome'])" -in '', 'ok') { $scaP['Outcome'] = $scaOutcome }
                try { [void](Write-EpsAuditEvent @scaP) } catch { }
            } }
        $scaSt = 0; [void][int]::TryParse("$(if ($scaRes) { $scaRes.Status })", [ref]$scaSt)
        if ($scaSt -ge 100 -and $scaSt -lt 400) {
            $scaCErr = $null
            try { if ($CommitTx) { & $CommitTx $scaTx } else { $scaTx.Commit() } } catch { $scaCErr = & $scaFirst $_ }
            if ($null -eq $scaCErr) { return @{ Use = 'applied'; Result = $scaRes; Reason = "request $scaRid applied and recorded once" } }
            try { $scaTx.Rollback() } catch { }
            if (& $scaDup $scaCErr) { & $scaAudit "request $scaRid was used already (a concurrent apply)" 'refused'; return @{ Use = 'replay'; Result = $scaRes; Reason = "request $scaRid was used already (a concurrent apply)" } }
            # 2.1.122 (correctness review LOW): a commit that THROWS may still have committed on the server (a connection broken
            # after the commit) - the one-use row is read again on a new connection: THIS apply's row there (its own job request id)
            # = applied; not there = failed. An unreadable answer stays 'failed' and says the outcome could not be confirmed.
            $scaSeen = try { [int]"0$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ r = $scaRid; j = $scaJob } -Query 'SELECT COUNT(*) FROM eps.SupportChangeUse WHERE RequestId = @r AND ((@j IS NULL AND JobRequestId IS NULL) OR JobRequestId = @j)')" } catch { -1 }
            if ($scaSeen -gt 0) { return @{ Use = 'applied'; Result = $scaRes; Reason = "request $scaRid applied and recorded once (the commit answered with an error after it committed: $scaCErr)" } }
            if ($scaSeen -lt 0) { $scaCErr = "$scaCErr; whether it committed could not be read back" }
            & $scaAudit "the commit failed ($scaCErr)" 'error'
            return @{ Use = 'failed'; Result = $scaRes; Reason = "the change and its one-use record could not be committed - nothing is changed: $scaCErr" }
        }
        try { $scaTx.Rollback() } catch { }
        & $scaAudit "HTTP $scaSt$(if ($scaRes -and "$($scaRes.Text)") { " - $((("$($scaRes.Text)") -split "`n")[0])" })" $(if ($scaSt -ge 400 -and $scaSt -lt 500) { 'refused' } else { 'error' })
        @{ Use = 'notapplied'; Result = $scaRes; Reason = "the change was not applied (HTTP $scaSt) - the request is not spent" }
    } finally { $script:EpsSqlAmbientTx = $null; if ($scaConn) { try { $scaConn.Dispose() } catch { } } }
}

function Clear-EpsSupportChangeUse {
    <# Once per engine run (beside the other sweeps): journal rows more than 48 h past their expiresAt are deleted (the rule keeps
       them at least 24 h past it). The engine's own rights. Never throws: the number deleted, or -1. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ h = $script:EpsSupportChangeKeepHours } -Query 'DELETE FROM eps.SupportChangeUse WHERE ExpiresAtUtc < DATEADD(HOUR, -@h, SYSUTCDATETIME())') } catch { -1 }
}

function Test-EpsSupportChangeEvidence {
    <#
      THE ENGINE's check of an application's request row (SUPPORT-CHANGE-SIGNED-1 point 6), called by Test-EpsSignedRequest for a
      row of 'app:<appId>' whose evidence is New-EpsSupportChangeEvidence's. From what it will run:
        (a) the requester is the registered Support app NOW; the signed request verifies again (signature, schema, this install);
        (b) the stored body bytes are re-hashed against bodySha256, the action + target and the request to run are derived
            from them again, and the queued request (-Scope) must be exactly that;
        (c) the receipt time (-ReceivedAtUtc: the DATABASE's stamp at insert, TR_JobRequest_Stamp) lies inside issuedAt ..
            expiresAt, and the engine is not more than 24 h past expiresAt;
        (d) requestId + nonce are used ONCE (eps.SupportChangeUse): HERE a read-only check refuses a seen one early (replay);
            the one-use row itself is written by Invoke-EpsSupportChangeApply IN THE SAME TRANSACTION as the change (the
            supportUse this returns) - a replay that races past this check is refused there, nothing applied.
      A close of the support session (kind support-session-close) needs no signature: (a) the Support app, (b) the body is a
      close and nothing else, and the queued request is that close.
      -> @{ valid; reason; identity; objectId; role; close; requestId; ticket; requestedBy; supportUse } (noProof = $true when
      the evidence is not this kind). supportUse = @{ RequestId; Nonce; ExpiresAtUtc; JobRequestId; RequestedBy; Ticket }.
      Seams: -ReadAppRole { param($appId) }, -ReadInstall { }, -ReadConsent { }, -Journal { param($v, $requestId) -> 'free' | 'replay' | 'unread' }.
    #>
    # -Job / -Mode (2.1.121 security review, BLOCKING): the request row's own Job and Mode. This evidence - signed or a close - is
    # good ONLY for the Config job's Apply (the one request the door queues); any other job or mode, or none given, is refused.
    param([string]$Token, $ReceivedAtUtc, [Parameter(Mandatory)][string]$RequestedBy, [string]$ConnectionString, [string]$RequestId, $Scope,
          [string]$Job, [string]$Mode,
          [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$ReadAppRole, [scriptblock]$ReadInstall, [scriptblock]$ReadConsent, [scriptblock]$Journal)
    $bad = { param($why) @{ valid = $false; reason = "support change refused: $why" } }
    $ev = ConvertFrom-EpsSupportChangeEvidence $Token
    if (-not $ev) { return @{ valid = $false; noProof = $true; reason = 'the request carries no signed support change' } }
    if ("$RequestedBy" -notlike 'app:*') { return (& $bad 'not an application''s request') }
    if ($Job -cne 'Config' -or $Mode -cne 'Apply') { return (& $bad "its evidence is only for the Config job's Apply, this row is '$Job' '$Mode'") }
    $app = "$RequestedBy".Substring(4).Trim().ToLowerInvariant()
    if (-not $ReadAppRole) { $ReadAppRole = { param($a) Get-EpsApiAppRole -ConnectionString $ConnectionString -AppId $a }.GetNewClosure() }
    if ((& $ReadAppRole $app) -ne 'Support') { return (& $bad 'the requester is not the Support app this install registered') }
    $bodyBytes = ConvertFrom-SupportQueryBase64 ([string]$ev['bodyB64'])
    $call = Get-EpsSupportChangeCall -Path ([string]$ev['path']) -BodyBytes $bodyBytes
    if (-not $call.Ok) { return (& $bad "the stored body: $($call.Reason)") }
    $inner = Get-EpsSupportChangeInner -Call $call
    if (-not $inner.Ok) { return (& $bad $inner.Reason) }
    if (-not (Test-EpsSupportChangeScope -Scope $Scope -Inner $inner)) { return (& $bad 'the queued request is not the change its stored body asks') }
    if ($ev['kind'] -ceq 'support-session-close') {
        # SUPPORT-CHANGE-SIGNED-1 point 1: a close only ENDS the session - it authorises the close request and nothing else: the
        # session route, a close body, the queued request exactly that close (POST, the session path), and no other evidence field
        if (-not $call.Close -or [string]$ev['path'] -cne $script:EpsSupportSessionPath -or "$($inner.Method)" -cne 'POST' -or "$($inner.Path)" -cne $script:EpsSupportSessionPath) { return (& $bad 'only a close of the support session runs without a signed request') }
        if ((@($ev.Keys | ForEach-Object { "$_" } | Sort-Object) -join ',') -cne 'bodyB64,kind,path') { return (& $bad 'a close carries its route and body only') }
        # the database's receipt time is there, and the row is not older than a day (a close is the Support app's own, recent call)
        if (-not ($ReceivedAtUtc -is [datetime])) { return (& $bad 'the close has no receipt time') }
        if (([datetime]::SpecifyKind($NowUtc, 'Utc') - [datetime]::SpecifyKind([datetime]$ReceivedAtUtc, 'Utc')).TotalHours -gt $script:EpsSupportChangeLateHours) { return (& $bad 'the close is more than 24 hours old') }
        return @{ valid = $true; reason = 'a close of the support session (it only ends access)'; identity = "app:$app"; objectId = ''; role = 'Admin'; close = $true }
    }
    if (-not $ReadInstall) { $ReadInstall = { Get-EpsSupportChangeInstall -ConnectionString $ConnectionString }.GetNewClosure() }
    if (-not $ReadConsent) { $ReadConsent = { Get-EpsSupportSettableState -ConnectionString $ConnectionString }.GetNewClosure() }
    $ins = & $ReadInstall; $con = & $ReadConsent
    $v = Test-EpsSupportChangeRequest -Signed $ev['signed'] -Install $ins -Call $call -BodyBytes $bodyBytes -ConsentLevel "$($con.ConsentLevel)" -ConsentAppId "$($con.ConsentAppId)" -CallerAppId $app -Stage engine -NowUtc $NowUtc -ReceivedAtUtc $ReceivedAtUtc
    if (-not $v.Ok) { return (& $bad "$($v.Refused) - $($v.Reason)") }
    if (-not $Journal) { $Journal = { param($x, $rid) Test-EpsSupportChangeUsed -ConnectionString $ConnectionString -RequestId ([guid]$x.RequestId) -Nonce $x.Nonce }.GetNewClosure() }
    $u = & $Journal $v $RequestId
    if ($u -eq 'replay') { return (& $bad "replay - request $($v.RequestId) was used already") }
    if ($u -ne 'free') { return (& $bad 'the one-use journal could not be read - nothing is changed') }
    $use = @{ RequestId = $v.RequestId; Nonce = $v.Nonce; ExpiresAtUtc = $v.ExpiresAtUtc; JobRequestId = "$RequestId"; RequestedBy = $v.RequestedBy; Ticket = $v.Ticket; Reason = $v.SignedReason; Action = $v.Action }
    @{ valid = $true; reason = "signed by Invardia for $($v.RequestedBy), ticket $($v.Ticket), request $($v.RequestId)"; identity = "app:$app"; objectId = ''; role = 'Admin'; requestId = $v.RequestId; ticket = $v.Ticket; requestedBy = $v.RequestedBy; supportUse = $use }
}

function Invoke-EpsSupportSessionClose {
    <# THE ENGINE ends the open support session for the Support app (it only reduces access): a 'closed' row in eps.SupportEvent
       (carrying the session's sessionId: that session is never opened again) when the newest row is open, audited support.session.close (with who asked); nothing open = nothing written, audited.
       A body with anything but op = close (and a reason) is refused. -> @{ Status; Text } #>
    # -SupportChange: @{ requestId; requestedBy; ticket } of a SIGNED close - named in its audit row (point 7)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Identity, $Body, $CorrelationId, [System.Collections.IDictionary]$SupportChange)
    $b = if ($Body -is [System.Collections.IDictionary]) { $Body } else { try { $Body | ConvertTo-Json -Depth 4 -Compress | ConvertFrom-Json -AsHashtable } catch { $null } }
    $cor = if ($CorrelationId) { [guid]"$CorrelationId" } else { [guid]::NewGuid() }
    if ($b -isnot [System.Collections.IDictionary] -or "$($b['op'])" -cne 'close' -or @($b.Keys | Where-Object { $_ -notin 'op', 'reason' }).Count) {
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.session.close' -Actor $Identity -ActorSource 'job' -Target 'SupportEvent' -Outcome 'refused' -OutcomeText 'a close carries op = close and a reason only' -CorrelationId $cor)
        return @{ Status = 400; Text = 'refused: a close carries op = close and a reason only' }
    }
    $last = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TOP (1) SupportEventId, State, TicketNumber, EnvironmentId, SessionId FROM eps.SupportEvent ORDER BY SupportEventId DESC')[0]
    if (-not $last -or "$($last.State)" -ne 'open') {
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.session.close' -Actor $Identity -ActorSource 'job' -Target 'SupportEvent' -Reason "$($b['reason'])" -Outcome 'ok' -OutcomeText 'no support session was open' -CorrelationId $cor)
        return @{ Status = 200; Text = 'No support session was open.' }
    }
    $why = "$($b['reason'])"; if ($why.Length -gt 300) { $why = $why.Substring(0, 300) }
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ e = $(if ($last.EnvironmentId) { [guid]"$($last.EnvironmentId)" }); r = $(if ($why) { $why }); sid = $(if ("$($last.SessionId)") { "$($last.SessionId)" }) } `
        -Query "INSERT INTO eps.SupportEvent (ReceivedAtUtc, LastSeenUtc, State, Reason, EnvironmentId, SessionId, ClosedBy) VALUES (SYSUTCDATETIME(), SYSUTCDATETIME(), N'closed', @r, @e, @sid, N'support-app')" | Out-Null
    [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.session.close' -Actor $Identity -ActorSource 'job' -Target 'SupportEvent' -Reason $why -Outcome 'ok' `
        -Before @{ state = 'open'; ticket = "$($last.TicketNumber)"; sessionId = "$($last.SessionId)" } -After $(if ($SupportChange) { @{ state = 'closed'; by = 'the Invardia Support app'; final = $true; supportChange = $SupportChange } } else { @{ state = 'closed'; by = 'the Invardia Support app'; final = $true } }) -CorrelationId $cor)
    @{ Status = 200; Text = 'The support session is closed.' }
}

# ---- 2.1.140 SUPPORT-ADD-PERSON-1 (owner decision 5fc9dae0): Invardia support ADDS a person ----------------------------------
# One narrow exception to SUPPORT-SETTABLE-1's "never who signs in": an EXISTING account of this install's own tenant gets a role
# (Reader, Admin, SuperAdmin - EPS's own names, $script:EpsSupportAccessRoleMap), or a higher one. Never removed, lowered, renamed;
# never the last SuperAdmin; never a guest or an account of another tenant; never a new account. The request is a signed
# change (action access-add, target { principal, principalType, role, scope }) on POST /api/app/support/access: verified as every
# signed change (door + engine), only at the recorded level 'setup' inside an open support session with the SAME ticket. The engine
# writes it with the Access page's own statement ($script:EpsAccessGrantSql) as its own identity, in the change's one transaction;
# the audit row names Invardia support, the ticket and the reason; every SuperAdmin is mailed (Send-EpsSupportActionMail); the
# Access page marks the row (GrantedBy starts with $script:EpsSupportAccessMark). The answer is a SUPPORT-CHANGE line.

function Test-EpsSupportAccessPrincipalText {
    # PURE. An Entra object id (a GUID) or a user principal name (at most 254 characters, one @, a dot in the domain, no space,
    # quote or slash). A guest's name (#EXT#) has this shape too - the engine refuses it by what Entra says.
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $t = "$Text"
    if (-not $t -or $t.Length -gt 254) { return $false }
    if ($t -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z') { return $true }
    [bool]($t -match '^[^@\s''"/\\]+@[^@\s''"/\\]+\.[^@\s''"/\\]+\z')
}

function Test-EpsSupportAccessAddSession {
    <# PURE. SUPPORT-ADD-PERSON-1 point 3: the customer's recorded support level is 'setup', a support session is open (not ended)
       and it is for the SAME ticket as the signed request. -Session = Get-EpsSupportSettableState's (@{ State; MaxUntilUtc;
       TicketNumber }). -> '' (allowed) or the refusal text. #>
    param([AllowNull()][AllowEmptyString()][string]$ConsentLevel, $Session, [AllowNull()][AllowEmptyString()][string]$Ticket, [datetime]$NowUtc = [datetime]::UtcNow)
    $lv = "$ConsentLevel".Trim().ToLowerInvariant()
    if ($lv -cne $script:EpsSupportAccessLevel) { return "the customer's support level is $(if ($lv) { $lv } else { 'unknown' }) - adding a person needs setup" }
    if (-not $Session -or "$($Session.State)" -ne 'open') { return 'no support session is open' }
    $mu = $Session.MaxUntilUtc
    if (-not ($mu -is [datetime]) -or [datetime]::SpecifyKind($mu, 'Utc') -le [datetime]::SpecifyKind($NowUtc, 'Utc')) { return 'the support session has ended' }
    $tk = "$($Session.TicketNumber)".Trim()
    if (-not $tk) { return 'the open support session names no ticket' }
    if ($tk -cne "$Ticket".Trim()) { return "the open support session is for ticket $tk, the request names $(if ("$Ticket".Trim()) { "$Ticket".Trim() } else { 'none' })" }
    ''
}

# the person as Entra knows them (the engine reads Entra with its own directory read right; a test sets its own):
# -> @{ Found; Id; Upn; UserType }; a person that is not there = @{ Found = $false }; any other error throws
$script:EpsResolveSupportPrincipal = { param($principal)
    try {
        $u = Invoke-EpsGraph -Path "v1.0/users/$([uri]::EscapeDataString($principal))?`$select=id,userPrincipalName,userType"
        @{ Found = $true; Id = "$($u.id)"; Upn = "$($u.userPrincipalName)"; UserType = "$($u.userType)" }
    } catch { if (Test-EpsGraphNotFound $_) { @{ Found = $false } } else { throw } } }

function Resolve-EpsSupportAccessPrincipal {
    <# SUPPORT-ADD-PERSON-1 point 1: the principal of an access-add as an account of THIS tenant. A group is refused (Entra Policy
       Suite gives a role to a person - its Access page names people); a principal Entra does not have here (another tenant's,
       a mistyped one) is refused; a guest is refused; the id / name read back must be the one asked for. Never creates anything.
       -> @{ Ok; Code (group | notfound | guest | foreign | unread); Why; Id; Upn }. -Lookup = $script:EpsResolveSupportPrincipal's shape. #>
    param([Parameter(Mandatory)][string]$Principal, [Parameter(Mandatory)][string]$PrincipalType, [scriptblock]$Lookup)
    $no = { param($code, $why) @{ Ok = $false; Code = $code; Why = $why } }
    if ($PrincipalType -cne 'User') { return (& $no 'group' 'Entra Policy Suite gives roles to people, not to groups (People & roles names people) - name the group''s people one by one') }
    if (-not $Lookup) { $Lookup = $script:EpsResolveSupportPrincipal }
    $u = $null
    try { $u = & $Lookup $Principal } catch { return (& $no 'unread' "the person could not be read in this tenant: $((("$($_.Exception.Message)") -split "`n")[0])") }
    if (-not $u -or -not $u.Found) { return (& $no 'notfound' "no user '$Principal' in this tenant - only an existing account of this tenant is added") }
    $id = "$($u.Id)".Trim().ToLowerInvariant(); $upn = "$($u.Upn)".Trim().ToLowerInvariant()
    $g = [guid]::Empty
    if (-not [guid]::TryParse($id, [ref]$g) -or -not $upn) { return (& $no 'notfound' "Entra gave no object id or user principal name for '$Principal'") }
    $askedId = $Principal -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z'
    if (($askedId -and $id -cne $Principal.ToLowerInvariant()) -or (-not $askedId -and $upn -cne $Principal.ToLowerInvariant())) { return (& $no 'foreign' "Entra answered with another account than '$Principal'") }
    $ut = "$($u.UserType)".Trim()
    if ($ut -ceq 'Guest' -or $upn -match '#ext#') { return (& $no 'guest' "$upn is a guest from another tenant - Invardia support adds only this tenant's own accounts") }
    # 2.1.140 review A3: anything but Member is refused (fail closed) - and said as it is, never called a guest
    if ($ut -cne 'Member') { return (& $no 'usertype' "$upn has $(if ($ut) { "the user type '$ut'" } else { 'no user type' }) in Entra - add them on People & roles instead") }
    if ($upn -notmatch '^[^@\s''"]+@[^@\s''"]+\.[^@\s''"]+$') { return (& $no 'notfound' "'$upn' is not a user principal name the Access page takes") }
    @{ Ok = $true; Code = ''; Why = ''; Id = $id; Upn = $upn }
}

function Get-EpsSupportAccessAddLine {
    <# PURE. SUPPORT-ADD-PERSON-1 point 6: the answer Invardia's tool reads - ONE line, in the form of Invardia's parser
       ConvertFrom-InvardiaSupportChangeLine (Invardia tools/Connect-InvardiaSupport.ps1, the reference; the EPS suite checks it):
       SUPPORT-CHANGE stage=<intake|apply> action=access-add requestId=<id> result=<word> principal=<upn or as asked> role=<role>
       changeId=<audit row id|none> row=<base64 of the row as stored, JSON|none>
       stage: intake = the door (-Stage door is taken as intake), apply = the engine. result: queued (the door took it), added /
       raised / already (success), else the refusal's code word itself (lower, conflict, guest, session, consent, replay ...; no
       code = refused) - as the parser's own tests (result=guest, result=replay). The reason is the line before it (the sentence). #>
    param([ValidateSet('intake', 'apply', 'door')][string]$Stage = 'apply', [string]$RequestId, [Parameter(Mandatory)][ValidateSet('queued', 'added', 'raised', 'already', 'refused')][string]$Result,
          [string]$Code, [string]$Principal, [string]$Role, [string]$ChangeId, $Row)
    $one = { param($s) $v = "$s".Trim(); if ($v) { $v -replace '\s', '_' } else { 'none' } }
    $rowText = if ($null -ne $Row) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Row -Compress -Depth 4))) } else { 'none' }
    $st = if ($Stage -eq 'door') { 'intake' } else { $Stage }
    $word = if ($Result -eq 'refused' -and "$Code".Trim()) { ("$Code".Trim().ToLowerInvariant() -replace '[^a-z0-9-]', '') } else { $Result }
    if (-not $word) { $word = 'refused' }
    $head = "SUPPORT-CHANGE stage=$st action=access-add requestId=$(& $one $RequestId) result=$word principal=$(& $one $Principal) role=$(& $one $Role) changeId=$(& $one $ChangeId) row="
    # 2.1.140 review A1: the line fits the request's result text (eps.JobRequest.StatusText, 1000) whole - a row too long for it is
    # left out (row=none; the row stays in the audit row's After)
    if (($head.Length + $rowText.Length) -gt $script:EpsSupportAccessTextMax) { $rowText = 'none' }
    "$head$rowText"
}

function Join-EpsSupportAccessAddText {
    <# PURE. 2.1.140 review A1 (round 2): the result text of an access-add = the person's sentence, then the SUPPORT-CHANGE line -
       never longer than -Max (eps.JobRequest.StatusText is NVARCHAR(1000)). The line always arrives whole, and so does the sentence's
       -Head (who, which role, the ticket: the SuperAdmins' mail takes its summary and ticket from this first line):
         1. both fit: as they are;
         2. else the line's row is left out (-LineNoRow, row=none - the row stays in the audit row);
         3. only then the sentence's -Tail (the reason) is shortened, ending in "...".
       -> @{ Text; Human (the sentence as sent); Line (the line as sent) } #>
    param([AllowNull()][AllowEmptyString()][string]$Head, [AllowNull()][AllowEmptyString()][string]$Tail, [Parameter(Mandatory)][string]$Line, [string]$LineNoRow,
          [int]$Max = $script:EpsSupportAccessTextMax)
    $h = "$Head" -replace '\r?\n', ' '; $t = "$Tail" -replace '\r?\n', ' '
    $ln = $Line
    if (($h.Length + $t.Length + 1 + $ln.Length) -gt $Max -and $LineNoRow) { $ln = $LineNoRow }
    $room = $Max - $ln.Length - 1 - $h.Length
    if ($t.Length -gt $room) { $t = if ($room -ge 3) { $t.Substring(0, $room - 3) + '...' } else { '' } }
    $human = "$h$t"
    # (a head too long for the text even alone - longer than any real name and ticket give - is cut too: the line still arrives whole)
    if ($human.Length -gt ($Max - $ln.Length - 1)) { $human = $(if (($Max - $ln.Length - 1) -ge 3) { $human.Substring(0, $Max - $ln.Length - 4) + '...' } else { '' }) }
    @{ Text = $(if ($human) { "$human`n$ln" } else { $ln }); Human = $human; Line = $ln }
}

function Invoke-EpsSupportAccessAddWrite {
    <# INSIDE the signed change's one transaction (Invoke-EpsSupportChangeApply): the person's rows read under lock (by name and by
       object id), the role as it is now (the highest of them), then:
         the same role = 'already', nothing written; a higher role there = refused (support never lowers);
         else the Access page's OWN statement ($script:EpsAccessGrantSql: the last-SuperAdmin guard is part of it), GrantedBy
         = "Invardia support, ticket <SUP-...>", the audit row access.grant naming Invardia support, the ticket and the reason,
         the row read back.
       Writes only through Invoke-EpsSql / Write-EpsAuditEvent (they join the transaction). -> @{ Status; Body; Text } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Upn, [Parameter(Mandatory)][string]$ObjectId, [Parameter(Mandatory)][string]$Role,
          [Parameter(Mandatory)][string]$Identity, [Parameter(Mandatory)][System.Collections.IDictionary]$SupportUse, [Parameter(Mandatory)][guid]$CorrelationId)
    $sawTk = "$($SupportUse['Ticket'])"; $sawWhy = "$($SupportUse['Reason'])"; $sawRid = "$($SupportUse['RequestId'])"
    $sawInfo = [ordered]@{ requestId = $sawRid; requestedBy = "$($SupportUse['RequestedBy'])"; ticket = $sawTk; reason = $sawWhy }
    $sawRank = @{ Reader = 1; Admin = 2; SuperAdmin = 3 }
    $sawRows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $Upn; o = [guid]$ObjectId } -Query 'SELECT Principal, ObjectId, Role FROM eps.WebAccess WITH (UPDLOCK, HOLDLOCK) WHERE Principal = @p OR ObjectId = @o' | Where-Object { $_ })
    $sawHave = @($sawRows | Sort-Object { -[int]$sawRank["$($_.Role)"] })[0]
    $sawBefore = if ($sawHave) { [ordered]@{ Principal = "$($sawHave.Principal)"; Role = "$($sawHave.Role)" } } else { $null }
    $sawSay = { param([int]$status, [string]$result, [string]$code, [string]$head, [string]$tail, $row, [string]$changeId, [string]$outcome)
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'access.grant' -Actor $Identity -ActorSource 'job' -Target "WebAccess|$Upn" -Reason $sawWhy -Outcome $outcome -OutcomeText "$head$tail" `
            -Before $sawBefore -After ([ordered]@{ Principal = $Upn; ObjectId = $ObjectId; Role = $Role; by = 'Invardia support'; result = $result; supportChange = $sawInfo }) -CorrelationId $CorrelationId)
        $cid = $changeId
        if (-not $cid -and $outcome -eq 'ok') { $cid = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ c = $CorrelationId } -Query "SELECT TOP (1) Id FROM eps.AuditEvent WHERE CorrelationId = @c AND Action = N'access.grant' ORDER BY Id DESC")" } catch { '' } }
        $j = Join-EpsSupportAccessAddText -Head $head -Tail $tail -Line (Get-EpsSupportAccessAddLine -Stage apply -RequestId $sawRid -Result $result -Code $code -Principal $Upn -Role $Role -ChangeId $cid -Row $row) `
            -LineNoRow (Get-EpsSupportAccessAddLine -Stage apply -RequestId $sawRid -Result $result -Code $code -Principal $Upn -Role $Role -ChangeId $cid)
        @{ Status = $status; Body = @{ ok = ($status -lt 400); result = $result; text = $j.Human; line = $j.Line; changeId = $cid }; Text = $j.Text } }
    # 2.1.140 review B6: the grant statement matches by name only - a row of the SAME person under another name (an older UPN), or a
    # row under this name bound to ANOTHER account, is never changed by support (no second row, no rebinding): refused, said
    $sawOther = @($sawRows | Where-Object { ("$($_.ObjectId)" -and "$($_.ObjectId)".ToLowerInvariant() -eq $ObjectId.ToLowerInvariant() -and "$($_.Principal)".ToLowerInvariant() -cne $Upn) -or
                                            ("$($_.Principal)".ToLowerInvariant() -ceq $Upn -and "$($_.ObjectId)" -and "$($_.ObjectId)".ToLowerInvariant() -ne $ObjectId.ToLowerInvariant()) })[0]
    if ($sawOther) {
        $sawWhyNot = if ("$($sawOther.Principal)".ToLowerInvariant() -cne $Upn) { "$ObjectId is already on App access as $($sawOther.Principal): change it on People & roles" } else { "$Upn is on App access for another account ($($sawOther.ObjectId)): change it on People & roles" }
        return (& $sawSay 409 'refused' 'conflict' "Invardia support asked to add $Upn as $Role, ticket $sawTk; nothing was changed: " "$sawWhyNot." $null '' 'refused')
    }
    if ($sawHave) {
        $h = [int]$sawRank["$($sawHave.Role)"]; $w = [int]$sawRank[$Role]
        if ($h -eq $w) { return (& $sawSay 200 'already' '' "Invardia support asked to add $Upn as $Role, ticket $sawTk - " "$Upn has $Role already; nothing was written." $null '' 'ok') }
        if ($h -gt $w) { return (& $sawSay 409 'refused' 'lower' "Invardia support asked to add $Upn as $Role, ticket $sawTk; nothing was changed: " "$Upn has $($sawHave.Role), and support never lowers a role." $null '' 'refused') }
    }
    $sawBy = "$($script:EpsSupportAccessMark)$sawTk"
    $sawWrote = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ p = $Upn; o = [guid]$ObjectId; r = $Role; by = $sawBy } -Query $script:EpsAccessGrantSql
    if ([int]$sawWrote -lt 1) { return (& $sawSay 409 'refused' 'lastsuperadmin' "Invardia support asked to add $Upn as $Role, ticket $sawTk; nothing was changed: " 'the last SuperAdmin keeps the role.' $null '' 'refused') }
    $sawRow = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $Upn } -Query 'SELECT Principal, ObjectId, Role, GrantedBy, GrantedAtUtc FROM eps.WebAccess WHERE Principal = @p')[0]
    $sawStored = if ($sawRow) { [ordered]@{ principal = "$($sawRow.Principal)"; objectId = "$($sawRow.ObjectId)"; role = "$($sawRow.Role)"; grantedBy = "$($sawRow.GrantedBy)"
                                            grantedAtUtc = $(if ($sawRow.GrantedAtUtc -is [datetime]) { ([datetime]::SpecifyKind($sawRow.GrantedAtUtc, 'Utc')).ToString('yyyy-MM-ddTHH:mm:ssZ') } else { "$($sawRow.GrantedAtUtc)" }) } } else { $null }
    $sawRes = if ($sawHave) { 'raised' } else { 'added' }
    & $sawSay 200 $sawRes '' "Invardia support $(if ($sawHave) { "raised $Upn from $($sawHave.Role) to $Role" } else { "added $Upn as $Role" }), ticket $sawTk, reason: " "$(if ($sawWhy) { $sawWhy } else { 'none given' })." $sawStored '' 'ok'
}

function Invoke-EpsSupportAccessAdd {
    <# THE ENGINE runs one checked access-add (Invoke-EpsEngineConfigRequest, from the Config job's gate: the signed request
       verified again from the stored body - Test-EpsSupportChangeEvidence). Checks again: the target's shape, the level 'setup'
       and the open session with the request's ticket (NOW), the person in this tenant (Entra, outside the transaction); then
       writes in the change's one transaction (Invoke-EpsSupportChangeApply -> Invoke-EpsSupportAccessAddWrite): the one use and
       the row commit together. A refusal before the write is audited access.grant refused and spends nothing.
       -> @{ Status; Body (text, line, result); Text (the person-readable sentence, then the SUPPORT-CHANGE line) }
       Seams: -Lookup (the Entra read), -ReadState (Get-EpsSupportSettableState's answer). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Identity, $Body, [System.Collections.IDictionary]$SupportUse, $CorrelationId,
          [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Lookup, [scriptblock]$ReadState)
    $saaB = if ($Body -is [System.Collections.IDictionary]) { $Body } else { try { $Body | ConvertTo-Json -Depth 4 -Compress | ConvertFrom-Json -AsHashtable } catch { $null } }
    if ($saaB -isnot [System.Collections.IDictionary]) { $saaB = @{} }
    $saaCor = if ($CorrelationId) { [guid]"$CorrelationId" } else { [guid]::NewGuid() }
    $saaP = "$($saaB['principal'])"; $saaT = "$($saaB['principalType'])"; $saaR = "$($saaB['role'])"; $saaS = "$($saaB['scope'])"
    $saaTk = if ($SupportUse) { "$($SupportUse['Ticket'])" } else { '' }
    $saaWhy = if ($SupportUse -and "$($SupportUse['Reason'])") { "$($SupportUse['Reason'])" } else { "$($saaB['reason'])" }
    $saaRid = if ($SupportUse) { "$($SupportUse['RequestId'])" } else { '' }
    $saaRefuse = { param([int]$status, [string]$code, [string]$text)
        $hh = "Invardia support asked to add $saaP as $saaR, ticket $(if ($saaTk) { $saaTk } else { 'none' }); nothing was changed: "
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'access.grant' -Actor $Identity -ActorSource 'job' -Target "WebAccess|$saaP" -Reason $saaWhy -Outcome 'refused' -OutcomeText "$hh$text" `
            -After ([ordered]@{ Principal = $saaP; Role = $saaR; by = 'Invardia support'; result = 'refused'; code = $code; supportChange = [ordered]@{ requestId = $saaRid; requestedBy = "$(if ($SupportUse) { $SupportUse['RequestedBy'] })"; ticket = $saaTk; reason = $saaWhy } }) -CorrelationId $saaCor)
        $j = Join-EpsSupportAccessAddText -Head $hh -Tail $text -Line (Get-EpsSupportAccessAddLine -Stage apply -RequestId $saaRid -Result refused -Code $code -Principal $saaP -Role $saaR)
        @{ Status = $status; Body = @{ ok = $false; result = 'refused'; code = $code; error = $text; text = $j.Human; line = $j.Line }; Text = $j.Text } }
    # signed, for THIS action, with its one use - nothing else adds a person
    if (-not $SupportUse -or "$($SupportUse['Action'])" -cne 'access-add') { return (& $saaRefuse 403 'proof' 'adding a person needs a request signed by Invardia for this action') }
    if (-not (Test-EpsSupportAccessPrincipalText $saaP) -or $script:EpsSupportAccessTypes -cnotcontains $saaT -or @($script:EpsSupportAccessRoleMap.Keys) -cnotcontains $saaR -or $script:EpsSupportAccessScopes -cnotcontains $saaS) {
        return (& $saaRefuse 400 'target' 'the request is not { principal, principalType User or Group, role Reader / Admin / SuperAdmin, scope all }') }
    $saaSt = if ($ReadState) { & $ReadState } else { Get-EpsSupportSettableState -ConnectionString $ConnectionString }
    $saaSw = Test-EpsSupportAccessAddSession -ConsentLevel "$($saaSt.ConsentLevel)" -Session $saaSt.Session -Ticket $saaTk -NowUtc $NowUtc
    if ($saaSw) { return (& $saaRefuse 403 $(if ($saaSw -match 'support level') { 'consent' } else { 'session' }) $saaSw) }
    $saaWho = Resolve-EpsSupportAccessPrincipal -Principal $saaP -PrincipalType $saaT -Lookup $Lookup
    if (-not $saaWho.Ok) { return (& $saaRefuse $(if ($saaWho.Code -eq 'unread') { 503 } else { 403 }) $saaWho.Code $saaWho.Why) }
    $saaRole = $script:EpsSupportAccessRoleMap[$saaR]
    $saaU = Invoke-EpsSupportChangeApply -ConnectionString $ConnectionString -SupportUse $SupportUse -Apply {
        # an error names where it happened (the audit row and the line carry it; nothing is changed)
        try { Invoke-EpsSupportAccessAddWrite -ConnectionString $ConnectionString -Upn $saaWho.Upn -ObjectId $saaWho.Id -Role $saaRole -Identity $Identity -SupportUse $SupportUse -CorrelationId $saaCor }
        catch { throw "$((("$($_.Exception.Message)") -split "`n")[0]) (line $($_.InvocationInfo.ScriptLineNumber): $("$($_.InvocationInfo.Line)".Trim()))" } }
    if ($saaU.Use -in 'applied', 'notapplied' -and $saaU.Result -and $saaU.Result.Body) { return $saaU.Result }
    # the write itself failed (an error): rolled back, nothing changed, not spent - said with its line
    if ($saaU.Use -eq 'notapplied' -and $saaU.Result) { return (& $saaRefuse 500 'failed' "$($saaU.Result.Text)") }
    if ($saaU.Use -eq 'replay') { return (& $saaRefuse 409 'replay' "this signed request was used already - $($saaU.Reason)") }
    & $saaRefuse $(if ($saaU.Use -eq 'unread') { 503 } else { 500 }) $(if ($saaU.Use -eq 'unread') { 'unread' } else { 'failed' }) "not applied: $($saaU.Reason)"
}
