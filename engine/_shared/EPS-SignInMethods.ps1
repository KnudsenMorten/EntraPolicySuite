#Requires -Version 7.2
<#
    THE USERS' SIGN-IN METHODS, READ PER USER IN THE BACKGROUND AND CACHED PER USER - SecurityInsight's design (SI 3.0.49,
    SI-SignInMethodsChoice.ps1 / SI-AuthMethodsRead.ps1; owner 2026-11-09: "it is related to mfa auth details with a per user
    call" / "read how we does it in si" / "Both, as SI (Recommended)" / "remember to do the cachin, otherwise the colection
    will be very slow at some customers").

    TWO SOURCES
      the tenant-wide registration report (reports/authenticationMethods/userRegistrationDetails) - read by every identity
          report run for every user (one paged call). It gives each user's CHANGE KEY: its lastUpdatedDateTime + a SHA-256 of
          its registered methods (both: the timestamp can lag).
      the per-user read (GET /users/{id}/authentication/methods, in $batch of 20; the device behind a Windows Hello for
          Business / Microsoft Authenticator method with $expand=device) - every method in detail. Slow on a big tenant (one
          read per user, Microsoft throttles), so the identity report NEVER makes it:

    THE REPORT (Update-EpsSignInMethodsKeys, inside the identity report run - no per-user Graph call)
      records each user's work row in eps.UserSignInMethods in ONE statement per page (privileged or not, today's change
      key, seen now) and takes the saved detail of the users that were read: a user not read yet is UNKNOWN, never "no MFA".

    THE FILLER (Invoke-EpsSignInMethodsFill, its OWN job SignInMethods every 15 minutes)
      reads per user, for at most SignInMethods.FillMinutes (8) per run, 200 users per round, $batch of 20 with the bodies in flight together (adaptive, as SI: from 1, one more after a wave without a 429, half after a throttled wave), then stops and carries on next
      run (the scheduler's overlap guard: one run at a time). Who is read first (one SQL pick):
        1. privileged users (an admin as the last report saw it)
        2. users whose change key differs from the key their detail was read under, or whose devices were not read whole
        3. users never read
        4. users read SignInMethods.MaxAgeDays (90) ago or longer, oldest first
      A user tried in the last 10 minutes is not picked again (a throttled user waits); a user the report has not listed for
      14 days is not read, and is let go after 60.
    THE CHOICE (SignInMethods.Scope): all (default) | privileged.  SignInMethods.Enabled (off by default): the job itself.
    A phone number is kept MASKED (the last 4 digits): enough to recognise it, not a directory of numbers.
#>

$script:EpsSignInMethodsFill = @{ BatchSize = 200; RetryAfterMinutes = 10; ListedWithinDays = 14; KeepUnlistedDays = 60; GraphBatch = 20 }

# ---- PURE --------------------------------------------------------------------------------------------------------------
function Get-EpsSignInMethodsChangeKey {
    <# PURE. A user's change key from its registration report entry: @{ Stamp; Hash }, or $null without an entry. #>
    param([AllowNull()]$Entry)
    if ($null -eq $Entry) { return $null }
    $items = @(@($Entry.methodsRegistered) | Where-Object { $null -ne $_ -and "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Sort-Object -Unique)
    $stamp = $null
    if ($Entry.lastUpdatedDateTime) { try { $stamp = ([datetime]$Entry.lastUpdatedDateTime).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } catch { $stamp = "$($Entry.lastUpdatedDateTime)" } }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($items -join ','))) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
    [pscustomobject]@{ Stamp = $stamp; Hash = $hash }
}

function ConvertTo-EpsAuthMethodItem {
    <# PURE. One method from Graph as what EPS keeps: type, id, displayName, created, and per type its useful properties
       (a phone number masked to its last 4 digits); the device behind it when read. #>
    param([Parameter(Mandatory)]$Method)
    $type = ("$($Method.'@odata.type')" -replace '^#microsoft\.graph\.', '' -replace 'AuthenticationMethod$', '')
    $o = [ordered]@{ type = $type; id = "$($Method.id)" }
    foreach ($k in 'displayName', 'createdDateTime', 'phoneType', 'smsSignInState', 'emailAddress', 'deviceTag', 'phoneAppVersion', 'model', 'aaGuid', 'attestationLevel', 'keyStrength', 'platform', 'lifetimeInMinutes', 'isUsable', 'isUsableOnce', 'startDateTime') {
        if ($Method.PSObject.Properties[$k] -and $null -ne $Method.$k -and "$($Method.$k)" -ne '') { $o[$k] = $Method.$k }
    }
    if ($Method.PSObject.Properties['phoneNumber'] -and "$($Method.phoneNumber)") { $p = "$($Method.phoneNumber)" -replace '\s', ''; $o.phoneNumber = $(if ($p.Length -gt 4) { ('*' * ($p.Length - 4)) + $p.Substring($p.Length - 4) } else { '****' }) }
    if ($Method.PSObject.Properties['device'] -and $Method.device) {
        $d = $Method.device
        $o.device = [ordered]@{ name = "$($d.displayName)"; os = "$($d.operatingSystem)"; osVersion = "$($d.operatingSystemVersion)"; compliant = $d.isCompliant; managed = $d.isManaged; trustType = "$($d.trustType)"; deviceId = "$($d.deviceId)"; lastSignIn = $d.approximateLastSignInDateTime }
    }
    [pscustomobject]$o
}

function Get-EpsSignInMethodsSummary {
    <# PURE. The saved detail (JSON text) -> @{ Types (sorted, once each, password left out); Count; Phishing (a passkey /
       FIDO2 / WHfB / platform credential); ReadAtUtc } for the report's row, or $null. #>
    param([AllowNull()][string]$Detail, $ReadAtUtc)
    if (-not "$Detail".Trim()) { return $null }
    $o = try { $Detail | ConvertFrom-Json } catch { $null }
    if (-not $o) { return $null }
    $types = @(@($o.methods) | ForEach-Object { "$($_.type)" } | Where-Object { $_ -and $_ -ne 'password' } | Sort-Object -Unique)
    @{ Types = ($types -join ','); Count = $types.Count; Phishing = [bool]@($types | Where-Object { $_ -in 'fido2', 'windowsHelloForBusiness', 'platformCredential', 'passkey' }).Count; ReadAtUtc = $ReadAtUtc }
}

# ---- SQL ---------------------------------------------------------------------------------------------------------------
function Update-EpsSignInMethodsKeys {
    <#
      The report's side, ONE statement per call: records each user's work row (@rows = [{ u; upn; p; s; h }]) and answers
      the saved detail of those that were read: UserId, ReadAtUtc, ReadStamp, ReadHash, CurrentStamp, CurrentHash, Detail.
      Never throws: a database that cannot (no table yet) answers @() and the report says so once.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][object[]]$Rows)
    if (-not $Rows.Count) { return @() }
    $json = ConvertTo-Json -InputObject @($Rows) -Depth 3 -Compress
    Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ rows = $json } -Query @'
SET NOCOUNT ON;
DECLARE @r TABLE (UserId NVARCHAR(64) NOT NULL PRIMARY KEY, Upn NVARCHAR(320) NULL, Privileged BIT NOT NULL, Stamp NVARCHAR(64) NULL, Hash NVARCHAR(64) NULL);
INSERT @r (UserId, Upn, Privileged, Stamp, Hash)
SELECT LOWER(x.u), MAX(x.upn), MAX(CASE WHEN x.p = 1 THEN 1 ELSE 0 END), MAX(x.s), MAX(x.h)
FROM OPENJSON(@rows) WITH (u NVARCHAR(64), upn NVARCHAR(320), p BIT, s NVARCHAR(64), h NVARCHAR(64)) x
WHERE x.u IS NOT NULL AND x.u <> N'' GROUP BY LOWER(x.u);
MERGE eps.UserSignInMethods AS t USING @r AS s ON t.UserId = s.UserId
WHEN MATCHED THEN UPDATE SET Upn = s.Upn, Privileged = s.Privileged, CurrentStamp = s.Stamp, CurrentHash = s.Hash, SeenAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (UserId, Upn, Privileged, CurrentStamp, CurrentHash, SeenAtUtc) VALUES (s.UserId, s.Upn, s.Privileged, s.Stamp, s.Hash, SYSUTCDATETIME());
SELECT w.UserId, w.ReadAtUtc, w.ReadStamp, w.ReadHash, w.CurrentStamp, w.CurrentHash, w.Detail
FROM @r s JOIN eps.UserSignInMethods w ON w.UserId = s.UserId WHERE w.ReadAtUtc IS NOT NULL;
'@
}

function Get-EpsSignInMethodsPick {
    <# The filler's next @n users in priority order (header), marked tried now. -All $false = privileged only. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$Take = 200, [int]$MaxAgeDays = 90, [bool]$All = $true)
    $f = $script:EpsSignInMethodsFill
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = $Take; d = $MaxAgeDays; a = [bool]$All } -Query @"
SET NOCOUNT ON;
WITH due AS (
    SELECT TOP (@n) w.*
    FROM eps.UserSignInMethods w
    WHERE w.SeenAtUtc >= DATEADD(day, -$($f.ListedWithinDays), SYSUTCDATETIME())
      AND (@a = 1 OR w.Privileged = 1)      AND (w.LastTryAtUtc IS NULL OR w.LastTryAtUtc < DATEADD(minute, -$($f.RetryAfterMinutes), SYSUTCDATETIME()))
      AND (w.ReadAtUtc IS NULL OR ISNULL(w.ReadStamp, N'') <> ISNULL(w.CurrentStamp, N'') OR ISNULL(w.ReadHash, N'') <> ISNULL(w.CurrentHash, N'')
           OR w.DevicesRead = 0 OR w.ReadAtUtc < DATEADD(day, -@d, SYSUTCDATETIME()))
    ORDER BY w.Privileged DESC,
             CASE WHEN w.ReadAtUtc IS NOT NULL AND (ISNULL(w.ReadStamp, N'') <> ISNULL(w.CurrentStamp, N'') OR ISNULL(w.ReadHash, N'') <> ISNULL(w.CurrentHash, N'') OR w.DevicesRead = 0) THEN 0
                  WHEN w.ReadAtUtc IS NULL THEN 1 ELSE 2 END,
             ISNULL(w.LastTryAtUtc, '19000101'), w.ReadAtUtc, w.UserId
)
UPDATE due SET LastTryAtUtc = SYSUTCDATETIME()
OUTPUT inserted.UserId, inserted.CurrentStamp, inserted.CurrentHash, CAST(inserted.Privileged AS INT) AS Privileged,
       CASE WHEN inserted.ReadAtUtc IS NULL THEN N'never'
            WHEN ISNULL(inserted.ReadStamp, N'') <> ISNULL(inserted.CurrentStamp, N'') OR ISNULL(inserted.ReadHash, N'') <> ISNULL(inserted.CurrentHash, N'') OR inserted.DevicesRead = 0 THEN N'changed'
            ELSE N'maxage' END AS Reason;
"@)
}

function Get-EpsAuthMethodsBacklog {
    <# AUTHMETHODS-1 P2 / P4: the users the report lists (the quota's tenant size), those never read, and those due now (the
       pick's own rule, without the 10-minute retry wait). A failed read = 0s (the setting's budget, the smallest quota). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$MaxAgeDays = 90, [bool]$All = $true)
    $f = $script:EpsSignInMethodsFill
    try {
        $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = $MaxAgeDays; a = [bool]$All } -Query @"
SELECT COUNT(*) AS Users,
       SUM(CASE WHEN w.ReadAtUtc IS NULL AND (@a = 1 OR w.Privileged = 1) THEN 1 ELSE 0 END) AS NeverRead,
       SUM(CASE WHEN (@a = 1 OR w.Privileged = 1) AND (w.ReadAtUtc IS NULL OR ISNULL(w.ReadStamp, N'') <> ISNULL(w.CurrentStamp, N'') OR ISNULL(w.ReadHash, N'') <> ISNULL(w.CurrentHash, N'')
                OR w.DevicesRead = 0 OR w.ReadAtUtc < DATEADD(day, -@d, SYSUTCDATETIME())) THEN 1 ELSE 0 END) AS Due
FROM eps.UserSignInMethods w WHERE w.SeenAtUtc >= DATEADD(day, -$($f.ListedWithinDays), SYSUTCDATETIME())
"@)[0]
        @{ Users = [int]"0$($r.Users)"; NeverRead = [int]"0$($r.NeverRead)"; Due = [int]"0$($r.Due)" }
    } catch { @{ Users = 0; NeverRead = 0; Due = 0 } }
}

function Get-EpsAuthMethodsRamp {
    <# AUTHMETHODS-1 P2: the in-flight count the last run ended on, kept per install in eps.Setting 'signinmethods.ramp'
       ({ concurrency; latencySec; atUtc }). Not kept / unreadable = @{ Concurrency = 0 } (the run starts at 1). #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        $v = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsAuthMethodsQuota.RampSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')"
        if (-not $v.Trim()) { return @{ Concurrency = 0; LatencySec = 0; AtUtc = '' } }
        $o = $v | ConvertFrom-Json
        @{ Concurrency = [int][math]::Max(0, [math]::Min(1000, [int]$o.concurrency)); LatencySec = [double]$o.latencySec; AtUtc = "$($o.atUtc)" }
    } catch { @{ Concurrency = 0; LatencySec = 0; AtUtc = '' } }
}

function Save-EpsAuthMethodsRamp {
    <# AUTHMETHODS-1 P2: keeps the in-flight count this run ended on (it already halved on a 429 wave - P3). Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][int]$Concurrency, [double]$LatencySec = 0)
    try {
        $v = [ordered]@{ concurrency = [math]::Max(1, $Concurrency); latencySec = [math]::Round($LatencySec, 3); atUtc = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } | ConvertTo-Json -Compress
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsAuthMethodsQuota.RampSetting; v = $v } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (sign-in methods)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'SignInMethods', @v, N'engine (sign-in methods)');")
        $true
    } catch { $false }
}

function Save-EpsSignInMethods {
    <# Saves what the filler read: @rows = [{ u; s; h; d (detail JSON); dr (devices read) }] - JSON (no VARBINARY column: the store rule); a user the
       report has not listed for 60 days is let go (at most 500 per call). Answers the number written. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][object[]]$Rows)
    $json = ConvertTo-Json -InputObject @($Rows) -Depth 3 -Compress
    [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ rows = $json } -Query @"
SET NOCOUNT ON;
UPDATE w SET ReadStamp = x.s, ReadHash = x.h, Detail = x.d, DevicesRead = x.dr, ReadAtUtc = SYSUTCDATETIME(), Error = NULL
FROM eps.UserSignInMethods w JOIN OPENJSON(@rows) WITH (u NVARCHAR(64), s NVARCHAR(64), h NVARCHAR(64), d NVARCHAR(MAX), dr BIT) x ON w.UserId = LOWER(x.u);
DECLARE @n INT = @@ROWCOUNT;
DELETE TOP (500) FROM eps.UserSignInMethods WHERE SeenAtUtc < DATEADD(day, -$($script:EpsSignInMethodsFill.KeepUnlistedDays), SYSUTCDATETIME())$(if (Test-EpsScaleOut -ConnectionString $ConnectionString -Job 'Registration') { ' AND PkSource IS NULL AND PkDue IS NULL' });
SELECT @n;
"@)
}

# ---- GRAPH (the per-user read) - SecurityInsight's #874: $batch of 20, several $batch calls IN FLIGHT AT ONCE, adaptive ---
# (one more after a wave Microsoft answered without a 429, half after a throttled wave; owner 2026-11-09 "if it runs in
# the background, we need to increate this" / "dont invente something, ask how si does it"): EXACTLY SI's numbers - from 1, no ceiling.
$script:EpsSignInConcurrency = @{ Concurrency = 1; Max = [int]::MaxValue; Throttled = 0; Requests = 0; MaxSeen = 0; Slept = 0; Signalled = $false; Held = 0; LatencySec = 0.0; Waves = 0 }
# AUTHMETHODS-1 P2 / P3 / P4 (2.1.104, framework AUTHMETHODS-1 points 5-7; the SI 3.0.49 constants): Microsoft's documented
# identity quota in resource units per 10 s by tenant size (< 50 / 50-500 / > 500 users), 1 unit per read (+1 with $expand),
# x-ms-throttle-limit-percentage above 0.8 holds the ramp, and the near-continuous budget during a first fill / backlog
$script:EpsAuthMethodsQuota = @{ Small = 3500; Medium = 5000; Large = 8000; HoldPercent = 0.8; BacklogUsers = 1000; BacklogMinutes = 13; RampSetting = 'signinmethods.ramp' }

function Get-EpsAuthMethodsCeiling {
    <#
      PURE. AUTHMETHODS-1 P2: the most $batch bodies (20 reads each) in flight, COMPUTED from Microsoft's identity quota for
      -Users and the measured -LatencySeconds of one wave: C bodies of 20 x -UnitsPerRead units every L seconds stay inside
      Q units per 10 s when C <= Q x L / (200 x units). No latency measured yet = 1 s. Never below 1. -> @{ Ceiling; Quota; Why }
    #>
    param([int]$Users = 0, [double]$LatencySeconds = 0, [int]$UnitsPerRead = 1)
    $q = if ($Users -lt 50) { $script:EpsAuthMethodsQuota.Small } elseif ($Users -le 500) { $script:EpsAuthMethodsQuota.Medium } else { $script:EpsAuthMethodsQuota.Large }
    $l = if ($LatencySeconds -gt 0) { $LatencySeconds } else { 1.0 }
    $u = [math]::Max(1, $UnitsPerRead)
    $c = [int][math]::Max(1, [math]::Floor($q * $l / (200.0 * $u)))
    @{ Ceiling = $c; Quota = $q; Why = "quota $q units / 10 s for $Users user(s), $u unit(s) per read, $([math]::Round($l, 2)) s per wave -> at most $c `$batch request(s) in flight" }
}

function Step-EpsAuthMethodsRamp {
    <#
      PURE. AUTHMETHODS-1 P2 / P3: the next wave's in-flight count. A throttled wave (429 / 503 / 504) halves it (P3) and marks
      the run as signalled; before the first throttle signal it doubles, after it +1 per clean wave (P2); a wave whose
      x-ms-throttle-limit-percentage was above 0.8 HOLDS it (P3). Always 1 .. -Ceiling. -> @{ Concurrency; Signalled; Held }
    #>
    param([int]$Concurrency = 1, [bool]$Throttled = $false, [double]$LimitPercent = 0, [bool]$Signalled = $false, [int]$Ceiling = [int]::MaxValue)
    $c = [math]::Max(1, $Concurrency); $max = [math]::Max(1, $Ceiling)
    if ($Throttled) { return @{ Concurrency = [int][math]::Min($max, [math]::Max(1, [math]::Floor($c / 2))); Signalled = $true; Held = $false } }
    if ($LimitPercent -gt $script:EpsAuthMethodsQuota.HoldPercent) { return @{ Concurrency = [int][math]::Min($max, $c); Signalled = $true; Held = $true } }
    $n = if ($Signalled) { $c + 1 } else { $c * 2 }
    @{ Concurrency = [int][math]::Min($max, $n); Signalled = $Signalled; Held = $false }
}

function Get-EpsAuthMethodsBudget {
    <#
      PURE. AUTHMETHODS-1 P4: the run's time budget in minutes - near-continuous (13 of the 15-minute cadence) during the
      first fill (users never read) or a backlog of more than 1,000 due users; the setting (SignInMethods.FillMinutes, 8)
      once nothing large is due. A budget the setting made larger is kept. -> @{ Minutes; Why }
    #>
    param([int]$SettingMinutes = 8, [int]$NeverRead = 0, [int]$Due = 0)
    if ($NeverRead -gt 0 -or $Due -gt $script:EpsAuthMethodsQuota.BacklogUsers) { $m = [math]::Max($SettingMinutes, $script:EpsAuthMethodsQuota.BacklogMinutes); return @{ Minutes = $m; Why = "$(if ($NeverRead -gt 0) { "first fill: $NeverRead user(s) never read" } else { "backlog: $Due user(s) due" }) - $m min (near-continuous)" } }
    @{ Minutes = $SettingMinutes; Why = "$Due user(s) due - $SettingMinutes min" }
}
# the seam: { param([string[]]$Bodies) } -> one @{ Status; RetryAfter; Body (parsed); Error } per body, in order. $null = the
# real one (Send-EpsGraphBatches: .NET HttpClient, every body in flight together)
$script:EpsBatchSend = $null

function Send-EpsGraphBatches {
    <# The $batch bodies sent to Microsoft Graph AT ONCE (.NET HttpClient, REST only): one outcome per body, in order. Never throws. #>
    param([string[]]$Bodies = @(), [int]$TimeoutSeconds = 100)
    $out = [System.Collections.Generic.List[object]]::new()
    if (-not @($Bodies).Count) { return , $out.ToArray() }
    $token = Get-EpsToken -Resource 'https://graph.microsoft.com'
    $client = [System.Net.Http.HttpClient]::new(); $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSeconds)
    try {
        $tasks = foreach ($b in $Bodies) {
            try {
                $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post, "$($script:EpsGraphBase.TrimEnd('/'))/`$batch")
                $req.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $token)
                $req.Content = [System.Net.Http.StringContent]::new([string]$b, [Text.Encoding]::UTF8, 'application/json')
                $client.SendAsync($req)
            } catch { $_.Exception }
        }
        foreach ($tk in @($tasks)) {
            if ($tk -is [System.Exception]) { $out.Add(@{ Status = 0; RetryAfter = $null; Body = $null; Error = $tk.Message }); continue }
            try {
                $resp = $tk.GetAwaiter().GetResult(); $st = [int]$resp.StatusCode; $ra = $null
                try { if ($resp.Headers.RetryAfter -and $null -ne $resp.Headers.RetryAfter.Delta) { $ra = [int][math]::Ceiling(([TimeSpan]$resp.Headers.RetryAfter.Delta).TotalSeconds) } } catch { }
                # AUTHMETHODS-1 P3: Microsoft's x-ms-throttle-limit-percentage (0..1.8) - above 0.8 the ramp holds
                $lp = 0.0; try { $hv = $null; if ($resp.Headers.TryGetValues('x-ms-throttle-limit-percentage', [ref]$hv)) { [void][double]::TryParse("$(@($hv)[0])", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$lp) } } catch { }
                $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                $out.Add(@{ Status = $st; RetryAfter = $ra; LimitPercent = $lp; Body = $(if ($st -eq 200 -and $text) { try { $text | ConvertFrom-Json -Depth 20 } catch { $null } }); Error = $(if ($st -ne 200) { "$st $($resp.ReasonPhrase)" }) })
                $resp.Dispose()
            } catch { $out.Add(@{ Status = 0; RetryAfter = $null; Body = $null; Error = $(if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }) }) }
        }
    } finally { $client.Dispose() }
    , $out.ToArray()
}

function Invoke-EpsGraphBatchWaves {
    <#
      Many GETs (@{ key = '/relative/url' }) through $batch (20 per body), several bodies in flight per wave, ADAPTIVE: the
      next wave sends one more body after a wave without a 429, half after a throttled wave (Retry-After waited once per
      wave, capped at 60 s; 2^n without it). A throttled item is asked again in a later wave, at most -MaxTries times; what
      stays throttled answers 429 (the caller keeps it UNKNOWN). Answers @{ key = @{ Status; Body } }.
    #>
    param([Parameter(Mandatory)][hashtable]$Urls, [int]$MaxTries = 5)
    $st = $script:EpsSignInConcurrency
    $send = if ($script:EpsBatchSend) { $script:EpsBatchSend } else { { param([string[]]$Bodies) Send-EpsGraphBatches -Bodies $Bodies } }
    $out = @{}; $tries = @{}; $queue = [System.Collections.Generic.Queue[string]]::new(); foreach ($k in $Urls.Keys) { $queue.Enqueue([string]$k); $tries[[string]$k] = 0 }
    $wave = 0
    while ($queue.Count) {
        $wave++
        # this wave: up to Concurrency bodies of 20 items
        $bodies = [System.Collections.Generic.List[object]]::new()
        while ($queue.Count -and $bodies.Count -lt $st.Concurrency) {
            $items = [System.Collections.Generic.List[string]]::new(); while ($queue.Count -and $items.Count -lt $script:EpsSignInMethodsFill.GraphBatch) { $items.Add($queue.Dequeue()) }
            $bodies.Add(@{ Keys = $items.ToArray(); Json = (ConvertTo-Json -Compress -Depth 4 -InputObject @{ requests = @(for ($i = 0; $i -lt $items.Count; $i++) { @{ id = "$i"; method = 'GET'; url = $Urls[$items[$i]] } }) }) })
        }
        $st.Requests += $bodies.Count; $st.MaxSeen = [math]::Max($st.MaxSeen, $bodies.Count)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $res = @(& $send @($bodies | ForEach-Object { $_.Json }))
        $sw.Stop(); $st.Waves++
        # AUTHMETHODS-1 P2: the measured latency of one wave (a running mean) feeds the computed ceiling
        $st.LatencySec = if ($st.LatencySec -gt 0) { ($st.LatencySec * 3 + $sw.Elapsed.TotalSeconds) / 4 } else { $sw.Elapsed.TotalSeconds }
        $limitPct = 0.0; foreach ($r0 in $res) { if ($r0 -and $r0.LimitPercent -gt $limitPct) { $limitPct = [double]$r0.LimitPercent } }
        $throttled = $false; $wait = 0; $retry = [System.Collections.Generic.List[string]]::new()
        for ($b = 0; $b -lt $bodies.Count; $b++) {
            $r = $res[$b]; $keys = $bodies[$b].Keys
            if (-not $r -or $r.Status -ne 200) {
                # the whole body: throttled / unavailable = ask again later; anything else = every item failed with that status
                if ($r -and $r.Status -in 429, 503, 504 -or -not $r -or $r.Status -eq 0) { $throttled = $true; if ($r -and $r.RetryAfter) { $wait = [math]::Max($wait, [int]$r.RetryAfter) }; foreach ($k in $keys) { $retry.Add($k) } }
                else { foreach ($k in $keys) { $out[$k] = @{ Status = [int]$r.Status; Body = $null } } }
                continue
            }
            foreach ($x in @($r.Body.responses)) {
                $k = $keys[[int]$x.id]; $s = [int]$x.status
                if ($s -in 429, 503, 504) {
                    $throttled = $true; $retry.Add($k)
                    $ra = 0; if ($x.headers -and [int]::TryParse("$($x.headers.'Retry-After')", [ref]$ra)) { $wait = [math]::Max($wait, $ra) }
                } else { $out[$k] = @{ Status = $s; Body = $x.body } }
                $ip = 0.0; if ($x.headers -and [double]::TryParse("$($x.headers.'x-ms-throttle-limit-percentage')", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$ip) -and $ip -gt $limitPct) { $limitPct = $ip }
            }
        }
        # a refusal stops at once: no item is asked again (the caller says which right is missing)
        if (@($out.Values | Where-Object { $_.Status -in 401, 403 }).Count) { foreach ($k in $retry) { $out[$k] = @{ Status = 403; Body = $null } }; break }
        foreach ($k in $retry) { $tries[$k]++; if ($tries[$k] -lt $MaxTries) { $queue.Enqueue($k) } else { $out[$k] = @{ Status = 429; Body = $null } } }
        # AUTHMETHODS-1 P2 / P3 (2.1.104): double until the first throttle signal, then +1 per clean wave, half on a throttled
        # wave, held above 0.8 of the limit; the ceiling computed from the quota and this run's latency (Get-EpsAuthMethodsCeiling)
        $cap = if ($st.Users) { [math]::Min($st.Max, (Get-EpsAuthMethodsCeiling -Users $st.Users -LatencySeconds $st.LatencySec -UnitsPerRead $(if ($st.UnitsPerRead) { $st.UnitsPerRead } else { 1 })).Ceiling) } else { $st.Max }
        $step = Step-EpsAuthMethodsRamp -Concurrency $st.Concurrency -Throttled $throttled -LimitPercent $limitPct -Signalled ([bool]$st.Signalled) -Ceiling $cap
        $st.Concurrency = $step.Concurrency; $st.Signalled = $step.Signalled; if ($step.Held) { $st.Held++ }
        if ($throttled) {
            $st.Throttled++
            $sec = [math]::Min(60, [math]::Max(1, $(if ($wait) { $wait } else { [math]::Pow(2, [math]::Min(5, $st.Throttled)) })))
            $st.Slept += $sec; Start-Sleep -Seconds $sec
        }
    }
    $out
}

function Read-EpsUserSignInMethods {
    <#
      Per user (ids): every method, and the device behind a WHfB / Authenticator method (a second wave only for the users who
      hold one). Answers @{ userId = @{ Ok; Methods; DevicesRead; Error } }. A user that stays throttled or fails is
      Ok = $false (UNKNOWN). 401 / 403 stop the read (no right): @{ Refused = '<why>' }.
    #>
    param([Parameter(Mandatory)][string[]]$UserIds)
    $res = @{}
    $urls = @{}; foreach ($u in $UserIds) { $urls[$u] = "/users/$u/authentication/methods" }
    $ans = Invoke-EpsGraphBatchWaves -Urls $urls
    if (@($ans.Values | Where-Object { $_.Status -in 401, 403 }).Count) { return @{ Refused = 'Graph refused /users/{id}/authentication/methods (401 / 403) - the engine needs UserAuthenticationMethod.Read.All' } }
    $dev = @{}
    foreach ($u in $UserIds) {
        $a = $ans[$u]
        if (-not $a -or $a.Status -ge 300) { $res[$u] = @{ Ok = $false; Methods = @(); DevicesRead = $false; Error = "HTTP $(if ($a) { $a.Status } else { 'no answer' })" }; continue }
        $ms = @($a.Body.value)
        $res[$u] = @{ Ok = $true; Methods = @($ms | ForEach-Object { ConvertTo-EpsAuthMethodItem -Method $_ }); DevicesRead = $true; Error = $null }
        foreach ($t in 'windowsHelloForBusiness', 'microsoftAuthenticator') { if (@($ms | Where-Object { "$($_.'@odata.type')" -like "*$($t)AuthenticationMethod" }).Count) { $dev["$u|$t"] = "/users/$u/authentication/$($t)Methods?`$expand=device" } }
    }
    if ($dev.Count) {
        $ans2 = Invoke-EpsGraphBatchWaves -Urls $dev
        foreach ($k in $dev.Keys) {
            $u = $k.Split('|')[0]; $a = $ans2[$k]
            if (-not $a -or $a.Status -ge 300) { $res[$u].DevicesRead = $false; continue }
            foreach ($m in @($a.Body.value)) { $full = ConvertTo-EpsAuthMethodItem -Method $m; $res[$u].Methods = @(@($res[$u].Methods | Where-Object { $_.id -ne $full.id }) + $full) }
        }
    }
    $res
}
# ---- THE FILLER (the SignInMethods job) --------------------------------------------------------------------------------
function Invoke-EpsSignInMethodsFill {
    <#
      One run: rounds of up to 200 users in priority order until nothing is due or SignInMethods.FillMinutes (8) passed.
      Answers @{ Read; Unknown; Rounds; Refused; Stopped }. -Read is a seam (tests): { param([string[]]$Ids) } -> as
      Read-EpsUserSignInMethods.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) }, [scriptblock]$Read, [datetime]$NowUtc = [datetime]::UtcNow, $RunId = $null)
    if (-not $Read) { $Read = { param([string[]]$Ids) Read-EpsUserSignInMethods -UserIds $Ids } }
    $scope = try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'SignInMethods.Scope' -Default 'all')" } catch { 'all' }; if ($scope -notin 'all', 'privileged') { & $Log 'Warn' "the setting of whose sign-in methods are read ('$scope') is not all or privileged - all is used"; $scope = 'all' }
    $maxAge = 90; [void][int]::TryParse($(try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'SignInMethods.MaxAgeDays' -Default '90')" } catch { '90' }), [ref]$maxAge); $maxAge = [math]::Min(365, [math]::Max(1, $maxAge))
    $mins = 8; [void][int]::TryParse($(try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'SignInMethods.FillMinutes' -Default '8')" } catch { '8' }), [ref]$mins); $mins = [math]::Min(25, [math]::Max(1, $mins))
    # AUTHMETHODS-1 P4 + P2 (2.1.104): the backlog decides the budget; the tenant size and the persisted ramp the start
    $bk = Get-EpsAuthMethodsBacklog -ConnectionString $ConnectionString -MaxAgeDays $maxAge -All ($scope -eq 'all')
    $bud = Get-EpsAuthMethodsBudget -SettingMinutes $mins -NeverRead $bk.NeverRead -Due $bk.Due
    $mins = [math]::Min(25, $bud.Minutes)
    $ramp = Get-EpsAuthMethodsRamp -ConnectionString $ConnectionString
    $c0 = $script:EpsSignInConcurrency
    $c0.Users = $bk.Users; $c0.Signalled = $false; $c0.Held = 0
    if ($ramp.Concurrency -gt 0) { $c0.Concurrency = $ramp.Concurrency }
    $ceil = Get-EpsAuthMethodsCeiling -Users $bk.Users -LatencySeconds $(if ($ramp.LatencySec -gt 0) { $ramp.LatencySec } else { 0 })
    $c0.Concurrency = [math]::Min($c0.Concurrency, $ceil.Ceiling)
    & $Log 'Info' "pace plan: starts at $($c0.Concurrency) in flight ($(if ($ramp.Concurrency -gt 0) { "where the last run ended, $($ramp.AtUtc)" } else { 'no earlier run kept' })); ceiling: $($ceil.Why); budget: $($bud.Why)"
    $until = [datetime]::UtcNow.AddMinutes($mins)
    $out = @{ Read = 0; Unknown = 0; Rounds = 0; Refused = $null; Stopped = ''; Budget = $mins; Backlog = $bk.Due }
    & $Log 'Info' "per-user sign-in methods: $scope users, re-read on change or after $maxAge days, for at most $mins minute(s) this run"
    if ($RunId -and (Get-Command Set-EpsRunPhase -ErrorAction SilentlyContinue)) { [void](Set-EpsRunPhase -ConnectionString $ConnectionString -RunId $RunId -Phase 'reading sign-in methods' -Done 0 -Total $bk.Due) }
    while ([datetime]::UtcNow -lt $until) {
        $pick = @(Get-EpsSignInMethodsPick -ConnectionString $ConnectionString -Take $script:EpsSignInMethodsFill.BatchSize -MaxAgeDays $maxAge -All ($scope -eq 'all'))
        if (-not $pick.Count) { $out.Stopped = 'nothing is due'; break }
        $out.Rounds++
        $got = & $Read @($pick | ForEach-Object { "$($_.UserId)" })
        if ($got.Refused) { $out.Refused = $got.Refused; & $Log 'Error' $got.Refused; break }
        $save = foreach ($p in $pick) {
            $g = $got["$($p.UserId)"]
            if ($g -and $g.Ok) { [ordered]@{ u = "$($p.UserId)"; s = $p.CurrentStamp; h = $p.CurrentHash; d = (ConvertTo-Json -InputObject ([ordered]@{ methods = @($g.Methods); devicesRead = [bool]$g.DevicesRead }) -Depth 8 -Compress); dr = [bool]$g.DevicesRead } }
            else { $out.Unknown++ }
        }
        if (@($save).Count) { $out.Read += Save-EpsSignInMethods -ConnectionString $ConnectionString -Rows @($save) }
        & $Log 'Info' "round $($out.Rounds): $(@($save).Count) read, $($pick.Count - @($save).Count) still unknown (throttled or failed - tried again in 10 minutes)"
        if ($RunId -and (Get-Command Set-EpsRunPhase -ErrorAction SilentlyContinue)) { [void](Set-EpsRunPhase -ConnectionString $ConnectionString -RunId $RunId -Phase 'reading sign-in methods' -Done ([math]::Min($out.Read + $out.Unknown, [math]::Max($bk.Due, $out.Read + $out.Unknown))) -Total ([math]::Max($bk.Due, $out.Read + $out.Unknown))) }
    }
    if (-not $out.Stopped -and -not $out.Refused) { $out.Stopped = "the $mins-minute budget is used - the next run carries on" }
    & $Log 'Info' "done: $($out.Read) user(s) read in $($out.Rounds) round(s), $($out.Unknown) unknown; $($out.Stopped)"
    # the pace, measured (owner 2026-11-09: "as fast as possible and self-healing"): what Microsoft let through this run
    $c = $script:EpsSignInConcurrency; & $Log 'Info' "pace: $($c.Requests) `$batch request(s) of up to 20 users, up to $($c.MaxSeen) in flight; Microsoft asked to slow down or did not answer $($c.Throttled) time(s), $($c.Slept) s waited; ended at $([int]$c.Concurrency) in flight; held $($c.Held) wave(s) above 0.8 of the limit; $([math]::Round($c.LatencySec, 2)) s per wave; budget $mins min, backlog $($bk.Due) user(s) at the start"
    # AUTHMETHODS-1 P2: the next run starts where this one ended (per install, in SQL); a run that sent nothing keeps the last value
    if ($c.Requests -gt 0) { [void](Save-EpsAuthMethodsRamp -ConnectionString $ConnectionString -Concurrency ([int]$c.Concurrency) -LatencySec ([double]$c.LatencySec)) }
    $out
}
