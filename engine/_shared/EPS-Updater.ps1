# Entra Policy Suite -- the updater, phase 1: CHECK ONLY (REQUIREMENTS UPDATER-1, owner 2026-11-04 "Yes, build it now";
# Invardia's approved plan 2026-11-03: the Community channel, the same signer as SI / PIM, stage tracking from day one,
# "build order: check-only first").
#
# Every night the update job asks Invardia which release is approved for this install's ring, VERIFIES the answer with
# the shared verifier (InvardiaUpdate.verify.ps1 = Invardia's template update-verify 1.0.2, byte for byte: embedded keys, product, kind, ring,
# version, SHA-256, sequence, size, https), asks the head call for "update now", reads the run gate, and reports what it
# would install - as an update run to Invardia (framework §8.8) and in its own run record. PHASE 2 (EPS-UpdateApply.ps1)
# then APPLIES it as the update job's own identity id-eps-updater - see that file.
# Dot-source EPS-SqlStore.ps1, EPS-Uplink.ps1 (the install key) and InvardiaUpdate.verify.ps1 first.

Set-StrictMode -Off
$script:EpsUpdateProduct = 'entrapolicysuite'
$script:EpsUpdateBase    = 'https://invardia.com'
$script:EpsUpdateKind    = 'community'
$script:EpsUpdateRunSteps = [ordered]@{ check = 'Check for a new version'; verify = 'Verify the release'; apply = 'Install the release' }
# 2.1.122: the running-version pull field and the separate 'imagePatch' answer (IMAGE-PATCH-FOR-RUNNING-CODE-1 point 4, 2.1.105/
# 2.1.106) are REMOVED - they shipped switched off ($script:EpsRunningVersionPullLive = $false: never sent, never read) and are
# superseded by IMAGE-NO-VERSION-1 v2 and the shared image-update job (Invardia 2026-12-12). The pull bodies are byte for byte
# what the switched-off code sent; the applied sequence below stays (every ring check uses it).
# 2.1.106 IMAGE-PATCH-FOR-RUNNING-CODE-1 point 4 ("its sequence is not lower than the one applied"): the install now STORES the
# sequence of the manifest it applied - eps.UplinkState 'update.applied' = { version; sequence; ring; channel; atUtc }, written
# by the update job when an update (or an image-only swap / a running-code patch) read back healthy - and passes it as
# -AppliedSequence to the existing checks. The stored value counts only while the install still RUNS that version, on the same
# channel (Pro and Community number their releases apart) and, where the caller names one, the same ring; anything else =
# 0, exactly as before 2.1.106 (a missing or unreadable row = 0).
$script:EpsAppliedUpdateName = 'update.applied'
function Get-EpsAppliedSequence {
    <# PURE. The stored 'update.applied' value (JSON text or an object) -> the sequence to pass as -AppliedSequence, or 0. #>
    param([AllowNull()]$Applied, [AllowEmptyString()][string]$RunningVersion, [ValidateSet('pro', 'community')][string]$Channel, [int]$Ring = -1)
    if ($null -eq $Applied) { return 0 }
    $a = $Applied
    if ($a -is [string]) { if (-not $a.Trim()) { return 0 }; $a = try { $a | ConvertFrom-Json -ErrorAction Stop } catch { $null }; if ($null -eq $a) { return 0 } }
    $seq = 0; if (-not [int]::TryParse("$($a.sequence)", [ref]$seq) -or $seq -lt 1) { return 0 }
    if ("$($a.version)".Trim() -cne "$RunningVersion".Trim() -or -not "$RunningVersion".Trim()) { return 0 }
    if ("$($a.channel)".Trim() -cne $Channel) { return 0 }
    if ($Ring -ge 0 -and "$($a.ring)".Trim() -ne "$Ring") { return 0 }
    $seq
}

function Read-EpsAppliedUpdate {
    # the stored 'update.applied' text; never throws - an unreadable row = $null (every check then passes 0, as before)
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { $v = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsAppliedUpdateName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')"; if ($v.Trim()) { $v } else { $null } } catch { $null }
}

function Save-EpsAppliedUpdate {
    # after an apply that read back healthy: the applied manifest's version, sequence, ring and channel. Never throws (a write
    # that fails is logged; the next checks then pass 0, as before).
    # 2.1.119 RELEASE-CONTROL pt 3: also the changed components (Invardia 2026-12-11: NOT in the signed manifest - read from the
    # verified package's changed-components.json by Read-EpsChangedComponents, EPS-UpdateApply.ps1; $null = the file is missing or
    # unreadable = every component changed, never a guess of "none") - kept on the row and handed to the component state (EPS-Guard.ps1 Save-EpsComponentRelease: Testing since this version);
    # -ImageOnly (an image-only update / running-code patch) changes no component
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Version, [int]$Sequence, [int]$Ring,
          [ValidateSet('pro', 'community')][string]$Channel, [string]$Wave = '', [AllowNull()][object]$ChangedScopes, [switch]$ImageOnly, [scriptblock]$Log = { param($l, $m) })
    if (Get-Command Save-EpsComponentRelease -ErrorAction SilentlyContinue) {
        if ("$Version" -match '^\d+\.\d+\.\d+(\.\d{1,4})?$') { [void](Save-EpsComponentRelease -ConnectionString $ConnectionString -Version "$Version" -ChangedScopes $ChangedScopes -ImageOnly:$ImageOnly -Log $Log) }
    }
    if ($Sequence -lt 1 -or "$Version" -notmatch '^\d+\.\d+\.\d+(\.\d{1,4})?$') { & $Log 'Info' "applied sequence: not stored (the manifest named no sequence)"; return $false }
    $v = [ordered]@{ version = "$Version"; sequence = $Sequence; ring = $Ring; channel = $Channel; wave = $(if ("$Wave".Trim()) { "$Wave".Trim() } else { $null }); atUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
                     changedScopes = $(if ($ImageOnly) { , @() } elseif ($null -eq $ChangedScopes) { $null } else { , @($ChangedScopes) }); imageOnly = [bool]$ImageOnly } | ConvertTo-Json -Compress
    try {
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsAppliedUpdateName; v = $v } -Query 'MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);' | Out-Null
        & $Log 'Info' "applied sequence stored: $Version, sequence $Sequence ($Channel, ring $Ring)"; $true
    } catch { & $Log 'Warning' "applied sequence: not stored ($((("$($_.Exception.Message)") -split "`n")[0])) - the next checks pass 0, as before"; $false }
}

# 2.1.122 VENDOR-ONLY-PART-1 (framework v1, owner decision 050436a7; "every CODE updater"): Invardia signs the vendor part's
# manifest with the SAME update key, its signed bytes starting with the line 'invardia-vendor-part/1'. The code updater therefore
# takes a signed manifest only when its bytes are plain JSON (an object, nothing before it), it carries NO 'schema' field and it
# names kind, ring and sequence - so a vendor manifest can never pass as a code manifest. Checked on every ring manifest and
# every image patch, after the signature (the shared verifier is Invardia's template update-verify 1.0.2, byte for byte: framework
# UPDATE-1.8, framework/templates/update-verify/; it refuses a 'schema' field and a non-object manifest itself too).
function Get-EpsCodeManifestShapeProblem {
    <# PURE. The signed bytes behind -Response's manifestB64 -> '' (a code manifest's shape) or the reason it is not one.
       No manifestB64 / bytes that are not base64 = '' (the shared verifier refuses those itself). #>
    param([AllowNull()]$Response)
    if ($null -eq $Response) { return '' }
    $b64 = if ($Response -is [System.Collections.IDictionary]) { "$($Response['manifestB64'])" } else { $pp = $Response.PSObject.Properties['manifestB64']; if ($pp) { "$($pp.Value)" } else { '' } }
    if (-not $b64.Trim()) { return '' }
    $text = try { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64.Trim())) } catch { return '' }
    $t = $text.TrimStart([char]0xFEFF).TrimStart()
    if (-not $t.StartsWith('{')) { return 'the signed manifest is not plain JSON (a vendor part manifest, or anything else, is never a code manifest)' }
    $m = try { $t | ConvertFrom-Json -ErrorAction Stop } catch { $null }
    if ($null -eq $m -or $m -isnot [System.Management.Automation.PSCustomObject]) { return 'the signed manifest is not plain JSON (a vendor part manifest, or anything else, is never a code manifest)' }
    if ($m.PSObject.Properties['schema']) { return "the signed manifest carries a 'schema' field - a vendor part manifest is never a code manifest" }
    foreach ($need in 'kind', 'ring', 'sequence') {
        $p = $m.PSObject.Properties[$need]
        if (-not $p -or $null -eq $p.Value -or -not "$($p.Value)".Trim()) { return "the signed manifest names no $need - not a code manifest" }
    }
    ''
}

function Test-EpsCodeManifestShapeVerdict {
    <# PURE. -Verdict = Test-InvardiaManifest's answer for -Response. $null = keep the verdict; else the refusal to use instead:
       the signature verified (or the verdict failed AFTER it - a later check) and the signed bytes are not a code manifest's
       shape. A refusal BEFORE the signature (no manifest, an untrusted key, a signature that does not verify) keeps its own
       reason. #>
    param([AllowNull()]$Verdict, [AllowNull()]$Response)
    $why = Get-EpsCodeManifestShapeProblem -Response $Response
    if (-not $why) { return $null }
    if ($Verdict -and -not $Verdict.ok -and "$($Verdict.reason)" -match '^(the answer carries no manifest|no trusted update-signing key|the manifest is signed by key|the manifest signature )') { return $null }
    @{ ok = $false; hold = $false; reason = $why; version = ''; sequence = 0; sha256 = ''; size = 0; downloadUrl = ''; manifest = $null }
}

function Test-EpsManifestReplaySafe {
    <# Test-InvardiaManifest with the applied sequence: a manifest whose sequence is LOWER than the applied one is refused
       (REPLAY) only when it would install something - a version newer than the one that runs. One that is not newer (the
       ring has not moved, or this install runs ahead of it) is read as before and installs nothing: the caller's version
       compare says current / ahead, never a refusal. #>
    param([AllowNull()]$Response, [object[]]$TrustedKeys, [string]$Kind, [int]$AppliedSequence = 0, [string]$RunningVersion = '', [string]$Product, [int]$Ring = -1)
    $v = Test-InvardiaManifest -Response $Response -TrustedKeys $TrustedKeys -Kind $Kind -AppliedSequence $AppliedSequence -RunningVersion $RunningVersion -Product $Product -Ring $Ring
    # 2.1.122 VENDOR-ONLY-PART-1: a manifest whose signature verified must also have a code manifest's shape (else refused)
    $shapeV = Test-EpsCodeManifestShapeVerdict -Verdict $v -Response $Response
    if ($shapeV) { return $shapeV }
    if ($v.ok -or $AppliedSequence -le 0 -or "$($v.reason)" -notlike 'REPLAY refused*') { return $v }
    $v0 = Test-InvardiaManifest -Response $Response -TrustedKeys $TrustedKeys -Kind $Kind -AppliedSequence 0 -RunningVersion $RunningVersion -Product $Product -Ring $Ring
    if ($v0.ok -and "$RunningVersion".Trim() -and (Compare-InvardiaReleaseVersion "$($v0.version)" "$RunningVersion") -le 0) {
        $v0.reason = "$($v0.reason) (lower than the sequence $AppliedSequence applied here: nothing is installed from it)"; $v0.LowerSequence = $true; return $v0
    }
    $v
}
function Get-EpsUpdateRing {
    <# PURE. The ring this install takes updates from: EPS_RING (0-3, set by the install) - none = ring 3, the general
       Community release. A value outside 0-3 is never sent (Invardia answers 422): ring 3. #>
    param([AllowEmptyString()][AllowNull()][string]$Ring = $env:EPS_RING)
    $r = "$Ring".Trim()
    if ($r -match '^[0-3]$') { return [int]$r }
    return 3
}

# ---- UPDATE-RETRY-AFTER-1 (framework, Invardia 2026-12-04, all products): invardia.com answers a call during its own deploy
# with 503 + Retry-After: 30. Every call EPS makes to Invardia (update pull / head / signal / runs + events, the licence knock,
# its pull and the install-key claim, the install package, the support link's records and reads) on a 503 or 429: waits the
# Retry-After seconds (30 s when the header is missing) and asks again, 3 attempts in all, then gives this check up as
# before. A Retry-After ABOVE 120 s ("slow down") = this check is given up at once and asked again only at the next
# scheduled check - never sooner. A run-start wake-up check (the tick's start-of-run checks: Invoke-EpsUpdateExpediteCheck)
# never retries - the next one comes soon. A heartbeat (one support link cycle) whose call met a 503 / 429 it gave up on
# does not ask the next Invardia call in the same beat. Never a hang: at most 2 waits of at most 120 s per call.
$script:EpsInvardiaRetry = @{ Attempts = 3; DefaultWaitSeconds = 30; MaxWaitSeconds = 120 }
$script:EpsInvardiaSleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds }   # the test seam
$script:EpsInvardiaCallMode = 'retry'   # 'retry' | 'wakeup' (Use-EpsInvardiaCallMode sets it for one block)
$script:EpsInvardiaBeat = $null          # inside a support link cycle: @{ Met = '' } - Met set = the rest of the beat is not asked

function Get-EpsRetryAfterSeconds {
    <# PURE. A Retry-After value (delta seconds, an HTTP date = the seconds until then, a .NET RetryConditionHeaderValue, or a
       one-item list of them) -> whole seconds (>= 0); -1 when there is NONE (the caller waits 30 s); -2 when it is there but
       UNPARSABLE (UPDATE-RETRY-AFTER-1, review G: the caller gives this check up - never a guessed default). #>
    param([AllowNull()]$Value, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Value) { return -1 }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [double]) { return $(if ($Value -ge 0) { [int][math]::Ceiling([double]$Value) } elseif ($Value -eq -1) { -1 } else { -2 }) }
    if ($Value -is [System.Net.Http.Headers.RetryConditionHeaderValue]) {
        if ($null -ne $Value.Delta) { return [int][math]::Max(0, [math]::Ceiling(([TimeSpan]$Value.Delta).TotalSeconds)) }
        if ($null -ne $Value.Date) { return [int][math]::Max(0, [math]::Ceiling(($Value.Date.Value.UtcDateTime - $NowUtc.ToUniversalTime()).TotalSeconds)) }
        return -2
    }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) { $Value = @($Value)[0]; if ($null -eq $Value) { return -1 } }
    $s = "$Value".Trim()
    if (-not $s) { return -1 }
    $n = 0
    if ([int]::TryParse($s, [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { return $n }
    if ($s -match '^-\d+$') { return -1 }   # a negative number (the transport's own "none" marker as text) = none
    # an HTTP date (RFC 7231 IMF-fixdate, e.g. 'Fri, 05 Dec 2026 10:00:00 GMT') = the seconds until then
    $d = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParseExact($s, 'r', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d) -or
        [datetimeoffset]::TryParse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return [int][math]::Max(0, [math]::Ceiling(($d.UtcDateTime - $NowUtc.ToUniversalTime()).TotalSeconds)) }
    -2
}

function Get-EpsResponseRetryAfter {
    <# UPDATE-RETRY-AFTER-1 (review I): the Retry-After of an HTTP response (an HttpResponseMessage) - the PARSED header first;
       .NET gives $null for a value it cannot parse, so then the RAW header text (TryGetValues / NonValidated) goes to
       Get-EpsRetryAfterSeconds: an unparsable value = -2 (the check is given up), never treated as missing. -1 = none. #>
    param([AllowNull()]$Response)
    if ($null -eq $Response -or $null -eq $Response.Headers) { return -1 }
    $parsed = try { $Response.Headers.RetryAfter } catch { $null }
    if ($null -ne $parsed) { return (Get-EpsRetryAfterSeconds -Value $parsed) }
    $raw = $null
    try { $vals = $null; if ($Response.Headers.TryGetValues('Retry-After', [ref]$vals)) { $raw = @($vals)[0] } } catch { }
    if ($null -eq $raw) { try { $nv = $Response.Headers.NonValidated; $hv = $null; if ($nv.TryGetValues('Retry-After', [ref]$hv)) { $raw = "$hv" } } catch { } }
    if ($null -eq $raw) { return -1 }
    Get-EpsRetryAfterSeconds -Value "$raw"
}

function Get-EpsInvardiaAnswerRetryAfter {
    <# PURE. The Retry-After seconds of one answer: the updater's own 'retryAfter' (already seconds), else the header in
       'Headers' (the support link's answers) - any case of the name. -1 = none. #>
    param([AllowNull()]$Answer)
    if ($null -eq $Answer) { return -1 }
    $ra = $null
    if ($Answer -is [System.Collections.IDictionary]) {
        if ($Answer.Contains('retryAfter') -and $null -ne $Answer['retryAfter']) { $ra = $Answer['retryAfter'] }
        elseif ($Answer.Contains('Headers') -and $Answer['Headers']) {
            $h = $Answer['Headers']
            $keys = if ($h -is [System.Collections.IDictionary]) { @($h.Keys) } else { @() }
            foreach ($k in $keys) { if ("$k" -ieq 'Retry-After') { $ra = $h[$k]; break } }
            if ($null -eq $ra -and $h.PSObject.Properties['RetryAfter']) { $ra = $h.RetryAfter }
        }
    } elseif ($Answer.PSObject.Properties['retryAfter']) { $ra = $Answer.retryAfter }
    Get-EpsRetryAfterSeconds -Value $ra
}

function Use-EpsInvardiaCallMode {
    <# Runs -Script with every Invardia call in it in -Mode ('wakeup' = one try, no retry) and puts the mode back after. #>
    param([Parameter(Mandatory)][ValidateSet('retry', 'wakeup')][string]$Mode, [Parameter(Mandatory)][scriptblock]$Script)
    $was = $script:EpsInvardiaCallMode
    $script:EpsInvardiaCallMode = $Mode
    try { & $Script } finally { $script:EpsInvardiaCallMode = $was }
}

function Invoke-EpsInvardiaRetry {
    <#
      UPDATE-RETRY-AFTER-1. Runs -Call (one request to Invardia, never throws, -> an answer with 'status' and either
      'retryAfter' seconds or the answer's 'Headers') and applies the rule above. Returns the LAST answer; when it gave up on
      a 503 / 429 the answer carries 'retryGaveUp' (one plain line) and 'attempts'. -Mode '' = the current call mode
      ($script:EpsInvardiaCallMode). Never throws (a -Call that throws is the caller's own error and goes through).
    #>
    param([Parameter(Mandatory)][scriptblock]$Call, [ValidateSet('', 'retry', 'wakeup')][string]$Mode = '')
    $m = if ($Mode) { $Mode } else { "$script:EpsInvardiaCallMode" }
    $cfg = $script:EpsInvardiaRetry
    if ($script:EpsInvardiaBeat -and "$($script:EpsInvardiaBeat.Met)") {
        $why = "not asked: Invardia answered $($script:EpsInvardiaBeat.Met) earlier in this heartbeat - asked again at the next one"
        return @{ status = 503; body = $null; error = $why; Headers = @{}; retryGaveUp = $why; attempts = 0; skipped = $true }
    }
    $n = 0
    while ($true) {
        $n++
        $r = & $Call
        $st = 0; try { $st = [int]$r.status } catch { $st = 0 }
        if ($st -notin 429, 503) { return $r }
        $ra = Get-EpsInvardiaAnswerRetryAfter $r
        $wait = if ($ra -lt 0) { [int]$cfg.DefaultWaitSeconds } else { $ra }
        $why = ''
        if ($ra -eq -2) { $why = "Invardia answered $st with a Retry-After that cannot be read: this check is given up and asked again at the next scheduled check (never a guessed wait)" }
        elseif ($m -eq 'wakeup') { $why = "Invardia answered $st - a wake-up check is not asked again (the next check comes soon)" }
        elseif ($wait -gt [int]$cfg.MaxWaitSeconds) { $why = "Invardia answered $st and asked to wait $wait s (over $($cfg.MaxWaitSeconds) s): this check is given up and asked again at the next scheduled check" }
        elseif ($n -ge [int]$cfg.Attempts) { $why = "Invardia answered $st $n times in a row: this check is given up and asked again at the next scheduled check" }
        if ($why) {
            if ($script:EpsInvardiaBeat) { $script:EpsInvardiaBeat.Met = "HTTP $st" }
            if ($r -is [System.Collections.IDictionary]) { $r['retryGaveUp'] = $why; $r['attempts'] = $n }
            return $r
        }
        & $script:EpsInvardiaSleep $wait
    }
}

function Get-EpsInvardiaRequestBody {
    <# PURE. MAIL-UTF8-1 (framework): a REST body EPS sends to Invardia goes as UTF-8 BYTES with charset=utf-8 - never a
       .NET string the transport may encode another way. -Body: an object (made JSON) or a JSON text. @{ Bytes; ContentType }. #>
    param([AllowNull()]$Body, [int]$Depth = 6)
    $json = if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Depth $Depth -Compress }
    @{ Bytes = [Text.Encoding]::UTF8.GetBytes("$json"); ContentType = 'application/json; charset=utf-8' }
}

# the test seam: { param([hashtable]$Request) } -> @{ status; body; error; retryAfter } in place of the real request
$script:EpsUpdateHttpTransport = $null

function Invoke-EpsUpdateHttpOnce {
    <# ONE request, never throws: @{ status; body; error; retryAfter (seconds, -1 = none) }. 0 = not reached. The install key
       is never in 'error'. The body goes as UTF-8 bytes (MAIL-UTF8-1). #>
    param([Parameter(Mandatory)][string]$Method, [Parameter(Mandatory)][string]$Url, $Body, [hashtable]$Headers = @{}, [int]$TimeoutSec = 30)
    $a = @{ Method = $Method; Uri = $Url; Headers = $Headers; TimeoutSec = $TimeoutSec; UseBasicParsing = $true; ContentType = 'application/json; charset=utf-8' }
    if ($null -ne $Body) { $rb = Get-EpsInvardiaRequestBody -Body $Body; $a['Body'] = $rb.Bytes; $a['ContentType'] = $rb.ContentType }
    if ($script:EpsUpdateHttpTransport) { return (& $script:EpsUpdateHttpTransport $a) }
    try {
        $r = Invoke-WebRequest @a -ErrorAction Stop
        $b = $null; if ("$($r.Content)".Trim()) { try { $b = "$($r.Content)" | ConvertFrom-Json } catch { $b = $null } }
        return @{ status = [int]$r.StatusCode; body = $b; error = ''; retryAfter = -1 }
    } catch {
        $code = 0; try { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } } catch { $code = 0 }
        $ra = -1; try { if ($_.Exception.Response) { $ra = Get-EpsResponseRetryAfter -Response $_.Exception.Response } } catch { $ra = -1 }
        $b = $null; try { $t = "$($_.ErrorDetails.Message)".Trim(); if ($t.StartsWith('{')) { $b = $t | ConvertFrom-Json } } catch { $b = $null }
        $err = ((("$($_.Exception.Message)") -split "`n")[0])
        $k = "$($Headers['X-Invardia-Install-Key'])"; if ($k -and $err.Contains($k)) { $err = 'the request failed' }
        return @{ status = $code; body = $b; error = $err; retryAfter = $ra }
    }
}

function Invoke-EpsUpdateHttp {
    <# One call to Invardia, never throws: @{ status; body; error }. 0 = not reached. The install key is never in 'error'.
       UPDATE-RETRY-AFTER-1: a 503 / 429 is asked again after Retry-After (Invoke-EpsInvardiaRetry); a give-up says why in
       'error'. #>
    param([Parameter(Mandatory)][string]$Method, [Parameter(Mandatory)][string]$Url, $Body, [hashtable]$Headers = @{}, [int]$TimeoutSec = 30)
    # (no closure: the block runs below this function on the call stack and sees $epsOnce; a closure would not see the functions)
    $epsOnce = @{ Method = $Method; Url = $Url; Body = $Body; Headers = $Headers; TimeoutSec = $TimeoutSec }
    $r = Invoke-EpsInvardiaRetry -Call { Invoke-EpsUpdateHttpOnce @epsOnce }
    if ($r -is [System.Collections.IDictionary] -and "$($r['retryGaveUp'])") { $r['error'] = (("$($r['error'])".Trim(), "$($r['retryGaveUp'])") | Where-Object { $_ }) -join ' - ' }
    $r
}

function Test-EpsUpdateMajorJump {
    <#
      PURE. Framework PUB-8 ("update clients refuse a major jump"; PIM's Test-PimUpdateMajorJump): may this install move
      from -RunningVersion to -Target? @{ ok; reason }. Refused: a target whose MAJOR is higher than the running one.
      Allowed: any move inside one major, a lower major (the ring decides 'ahead'), an unknown running version (nothing to
      compare), and -AllowMajor (EPS_UPDATE_ALLOW_MAJOR=1 on the update job: the owner's planned major, for one run).
    #>
    param([AllowEmptyString()][string]$RunningVersion = '', [AllowEmptyString()][string]$Target = '', [switch]$AllowMajor)
    if ("$RunningVersion".Trim() -notmatch '^(\d+)\.') { return @{ ok = $true; reason = 'the running version is not known - nothing to compare' } }
    $rm = [int]$Matches[1]
    if ("$Target".Trim() -notmatch '^(\d+)\.') { return @{ ok = $false; reason = "the target version '$Target' is not a release version" } }
    $tm = [int]$Matches[1]
    if ($tm -le $rm) { return @{ ok = $true; reason = '' } }
    if ($AllowMajor) { return @{ ok = $true; reason = "$RunningVersion -> ${Target}: a major jump, allowed by EPS_UPDATE_ALLOW_MAJOR=1" } }
    @{ ok = $false; reason = "HELD - $RunningVersion -> $Target is a new major version: it is never installed by the automatic update (PUB-8: only the owner plans a major). Nothing moved." }
}

function Test-EpsUpdateVersionsReadable {
    <#
      PURE. RELEASE-CONTROL (2.1.110; framework 2026-12-08 edge cases: "a version string that is not x.y.z / x.y.z.w is
      REFUSED", never compared leniently - Compare-InvardiaReleaseVersion counts a bad part as 0). The versions an update
      decision compares: the version Invardia names (-Target), the signed minFromVersion (-MinFrom, optional) and this install's
      running version (-RunningVersion; empty = not known, as before - nothing to compare). '' = all readable; else the reason
      (the caller: State 'refused', logged, no update - never a crash).
    #>
    param([AllowEmptyString()][AllowNull()][string]$RunningVersion = '', [AllowEmptyString()][AllowNull()][string]$Target = '', [AllowEmptyString()][AllowNull()][string]$MinFrom = '')
    $rx = '^\d+\.\d+\.\d+(\.\d{1,4})?$'
    if ("$Target" -cnotmatch $rx) { return "RELEASE-CONTROL: the version Invardia names ('$Target') is not a version (x.y.z or x.y.z.w) - refused, no update" }
    if ("$MinFrom".Trim() -and "$MinFrom".Trim() -cnotmatch $rx) { return "RELEASE-CONTROL: the release's minFromVersion ('$MinFrom') is not a version (x.y.z or x.y.z.w) - refused, no update" }
    if ("$RunningVersion".Trim() -and "$RunningVersion".Trim() -cnotmatch $rx) { return "RELEASE-CONTROL: this install's running version ('$RunningVersion') is not a version (x.y.z or x.y.z.w) - nothing is compared, no update" }
    ''
}

# 2.1.158 SECURITY-LANE-1 (framework UPDATE-1.6 (g) as clarified 2026-12-19): a release Invardia signed with "lane": "security" installs also
# while 'Install new versions' (Update.Enabled) is off. Every check of an update stays; all jobs off, or the Update job off, stays a full stop.
# Waits for the owner's decision (docs/DESIGN.md section 20). OFF = with 'Install new versions' off everything is as in 2.1.157: the run
# only reports, the 15-minute check and an urgent update are held back, and "lane" in a signed manifest is a field that nobody reads. Turned on
# only here, in the product's code - never by a setting, an environment value or anything Invardia sends
$script:EpsSecurityLaneLive = $false
$script:EpsLaneOffMark = "security release while 'Install new versions' is off"   # in the run's summary: the tick's roll retry and converge read it
function Test-EpsSignedSecurityLane {
    # PURE. -Manifest = the manifest object Test-InvardiaManifest returns (parsed from the VERIFIED signed bytes) - never the outer answer, the
    # notes or the package. Only the text security, exactly
    param($Manifest)
    if (-not $script:EpsSecurityLaneLive) { return $false }
    # (assigned directly: the value of an if statement is unrolled, so a list with the one text security would read as the text)
    try { $l = $null; if ($Manifest -is [System.Collections.IDictionary]) { $l = $Manifest['lane'] } elseif ($Manifest -and $Manifest.PSObject.Properties['lane']) { $l = $Manifest.lane }; [bool]($l -is [string] -and $l -ceq 'security') } catch { $false }
}
function Test-EpsLaneInstallable {
    # PURE. May this release (Get-EpsUpdateTarget / Get-EpsProUpdateTarget) install while 'Install new versions' is off? It passed every check of an
    # update (available: signed, this product, kind and ring, no replay, newer, no manual step, no newer starting version, no major jump), it
    # carries the signed lane, and it is no rollback
    param($Target)
    [bool]($Target -and "$($Target.State)" -eq 'available' -and $Target.SecurityLane -is [bool] -and $Target.SecurityLane -and -not $Target.Rollback)
}

function Get-EpsUpdateTarget {
    <#
      The check (no install key needed: the Community channel is anonymous). GET <base>/api/updates/entrapolicysuite/
      community/<ring>, then Test-InvardiaManifest (kind community, this ring, this product). Returns
      @{ State; Version; Sequence; Reason; Size; Sha256 } - State:
        current     nothing newer is approved for this ring (or nothing is released to it yet)
        available   a verified release newer than the running version
        held        verified, but it asks for a manual step or a newer starting version
        ahead       this install runs a newer version than the ring approves (a test install) - nothing to fetch
        refused     the answer did not verify - nothing moves
        unreachable Invardia could not be asked (network, 5xx, 429) - the next run asks again
    #>
    param([Parameter(Mandatory)][string]$RunningVersion, [Parameter(Mandatory)][ValidateRange(0, 3)][int]$Ring, [scriptblock]$Http,
          [string]$BaseUrl = $script:EpsUpdateBase, [int]$AppliedSequence = 0, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys)
    $res = @{ State = 'unreachable'; Version = ''; Sequence = 0; Reason = ''; Size = 0; Sha256 = ''; DownloadUrl = '' }
    $base = "$BaseUrl".Trim().TrimEnd('/')
    if ($base -notmatch '^(?i)https://') { $res.State = 'refused'; $res.Reason = 'the update address is not https'; return $res }
    $url = "$base/api/updates/$($script:EpsUpdateProduct)/$($script:EpsUpdateKind)/$Ring"
    $r = if ($Http) { & $Http 'GET' $url $null @{} } else { Invoke-EpsUpdateHttp -Method GET -Url $url }
    $st = 0; try { $st = [int]$r.status } catch { $st = 0 }
    if ($st -eq 204) { $res.State = 'current'; $res.Reason = "nothing is released to ring $Ring yet"; return $res }
    if ($st -ne 200) { $res.Reason = Get-InvardiaPullReason -Status $st -Body $r.body -ErrorText "$($r.error)"; if ($st -in 401, 403, 404, 422) { $res.State = 'refused' }; return $res }
    $v = Test-EpsManifestReplaySafe -Response $r.body -TrustedKeys $TrustedKeys -Kind $script:EpsUpdateKind -AppliedSequence $AppliedSequence -RunningVersion $RunningVersion -Product $script:EpsUpdateProduct -Ring $Ring
    if (-not $v.ok) { $res.State = 'refused'; $res.Reason = $v.reason; return $res }
    # 2.1.110 RELEASE-CONTROL: an unreadable version (named, minFromVersion, running) is refused before any compare - no update
    $vr = Test-EpsUpdateVersionsReadable -RunningVersion $RunningVersion -Target "$($v.version)" -MinFrom $(if ($v.manifest -and $v.manifest.PSObject.Properties['minFromVersion']) { "$($v.manifest.minFromVersion)" } else { '' })
    if ($vr) { $res.State = 'refused'; $res.Reason = $vr; return $res }
    $res.Version = "$($v.version)"; $res.Sequence = [int]$v.sequence; $res.Reason = $v.reason; $res.Size = [int64]$v.size; $res.Sha256 = "$($v.sha256)"; $res.DownloadUrl = "$($v.downloadUrl)"
    # 2.1.150 SEC-15MIN-1: the release notes of the SIGNED manifest (the verified bytes, never the outer answer) - they say a security release
    $res.Notes = try { if ($v.manifest -and $v.manifest.PSObject.Properties['notes']) { "$($v.manifest.notes)" } else { '' } } catch { '' }
    # 2.1.158 SECURITY-LANE-1: the lane of the SIGNED manifest (the verified bytes)
    $res.SecurityLane = [bool](Test-EpsSignedSecurityLane -Manifest $v.manifest)
    # 2.1.104 RELEASE-CONTROL pt 2: a wave's SIGNED manifest names its wave ("wave": "<name>") - kept for the heartbeat and the
    # header (Save-EpsUpdateWave); anything else in that field = no wave
    $res.Wave = $null
    # 2.1.106 review: a manifest read only because it installs nothing (a sequence LOWER than the one applied) never sets or clears
    # the wave - LowerSequence tells the caller to leave the stored wave as it is
    if ($v.LowerSequence) { $res.LowerSequence = $true }
    else { try { $wn = "$($v.manifest.wave)".Trim(); if ($wn -and $wn.Length -le 60 -and $wn -match '^[A-Za-z0-9 ._()-]+$') { $res.Wave = [ordered]@{ name = $wn; version = "$($v.version)"; ring = $Ring } } } catch { } }
    if ($v.hold) { $res.State = 'held'; return $res }
    # PUB-8 (2.1.92): a major jump is held, never installed by the automatic update
    $mj = Test-EpsUpdateMajorJump -RunningVersion $RunningVersion -Target "$($v.version)" -AllowMajor:("$env:EPS_UPDATE_ALLOW_MAJOR".Trim() -eq '1')
    if (-not $mj.ok) { $res.State = 'held'; $res.Reason = $mj.reason; return $res }
    $cmp = Compare-InvardiaReleaseVersion $v.version $RunningVersion
    # 2.1.108 ROLLBACK-MARK-1 (framework §12.11e; Invardia's signed manifest carries rollback: true for a real rollback): an
    # install moves to a LOWER version ONLY when the SIGNED manifest (read from the verified signed bytes, $v.manifest - never
    # the outer answer) says rollback: true, and its sequence is higher than a STORED applied one (UPDATE-1.2: none stored = no rollback). Without the
    # mark a lower version is 'ahead' (an INFO line, nothing fetched) - a wave member included. Every check above still runs.
    $marked = ($null -ne $v.manifest -and $v.manifest.rollback -is [bool] -and $v.manifest.rollback -eq $true)
    $signedRollback = ($cmp -lt 0 -and $marked -and $AppliedSequence -gt 0 -and [int]$v.sequence -gt $AppliedSequence)
    if ($cmp -gt 0) { $res.State = 'available'; $res.Reason = "$($v.reason) - newer than $RunningVersion" }
    elseif ($signedRollback) { $res.State = 'available'; $res.Rollback = $true; $res.Reason = "$($v.reason) - a signed rollback (rollback: true) from $RunningVersion to $($v.version) (sequence $([int]$v.sequence))" }
    elseif ($cmp -lt 0) { $res.State = 'ahead'; $res.Reason = "$($v.reason) - INFO: this install runs $RunningVersion, newer than ring $Ring approves$(if ($marked) { ' (a rollback mark under a sequence not above the applied one)' } else { ' (no signed rollback mark)' }): nothing to fetch" }
    else { $res.State = 'current'; $res.Reason = "$($v.reason) - this install runs it" }
    return $res
}

function Get-EpsUpdateHead {
    <#
      "Update now" (framework §8.18): POST <base>/api/updates/entrapolicysuite/head { ring, kind: 'community' } with the
      per-install key. Read only on Invardia's side. No key = no call. @{ Status; Version; Expedite (apply/until/reason or
      $null); Reason }. Never throws; never returns the key.
    #>
    param([AllowEmptyString()][string]$InstallKey, [Parameter(Mandatory)][ValidateRange(0, 3)][int]$Ring, [scriptblock]$Http, [string]$BaseUrl = $script:EpsUpdateBase,
          # INSTALL-PRO: a Pro install asks for its Pro channel (kind 'code') with the licence in the body (PIM / SI's head)
          [AllowEmptyString()][string]$LicenceText = '',
          # UPD-03 (2.0.97): the tick asks without the licence, for its channel ('code' / 'community') as PIM's tick does
          [ValidateSet('', 'code', 'community')][string]$Kind = '',
          # RING-AUTHORITY-1 (2.1.83): ask WITHOUT a ring - Invardia answers for the ring it has on record for this install
          # (RecordRing); -Ring is then not sent (Resolve-EpsUpdateRing decides what a failure means)
          [switch]$FollowRecord,
          # (2.1.122: -RunningVersion / -AppliedSequence are taken and not sent - the running-version pull field was removed)
          [AllowEmptyString()][string]$RunningVersion = '', [int]$AppliedSequence = 0)
    if (-not "$InstallKey".Trim()) { return @{ Status = 0; Version = ''; Expedite = $null; Reason = 'no install key: "update now" is not asked' } }
    if ("$InstallKey".Trim() -notmatch '^inv-[A-Za-z0-9_-]{20,100}$') { return @{ Status = 0; Version = ''; Expedite = $null; Reason = 'the install key is not in the expected format: "update now" is not asked' } }
    $url = "$("$BaseUrl".Trim().TrimEnd('/'))/api/updates/$($script:EpsUpdateProduct)/head"
    $h = @{ 'X-Invardia-Install-Key' = "$InstallKey".Trim() }
    $b = if ("$LicenceText".Trim()) { [ordered]@{ ring = $Ring; kind = 'code'; licence = "$LicenceText" } } else { [ordered]@{ ring = $Ring; kind = $(if ($Kind) { $Kind } else { $script:EpsUpdateKind }) } }
    if ($FollowRecord) { $b.Remove('ring') }
    $r = if ($Http) { & $Http 'POST' $url $b $h } else { Invoke-EpsUpdateHttp -Method POST -Url $url -Body $b -Headers $h }
    $st = 0; try { $st = [int]$r.status } catch { $st = 0 }
    if ($st -ne 200) {
        $err = try { "$($r.body.error)" } catch { '' }; $fields = try { @(@($r.body.fields) | ForEach-Object { "$_" }) } catch { @() }
        return @{ Status = $st; Version = ''; Expedite = $null; Error = $err; Fields = $fields; RecordRing = $null; RetryGaveUp = $(try { "$($r.retryGaveUp)" } catch { '' })
                  Reason = $(if ($st -eq 403 -and $r.body.ringOnRecord -ne $null) { "Invardia has this install on ring $($r.body.ringOnRecord), not ring $Ring" } else { Get-InvardiaPullReason -Status $st -Body $r.body -ErrorText "$($r.error)" }) }
    }
    $ex = $null
    if ($r.body.expedite -and "$($r.body.expedite.apply)" -in 'now', 'window') { $ex = @{ Apply = "$($r.body.expedite.apply)"; Until = "$($r.body.expedite.until)"; Reason = "$($r.body.expedite.reason)" } }
    # the ring Invardia answered for: only a whole 0-3 (a 2.5, a text or a null is no ring)
    $rr = $null; $rv = $r.body.ring
    if ($FollowRecord -and $null -ne $rv -and ($rv -is [int] -or $rv -is [long]) -and [int64]$rv -ge 0 -and [int64]$rv -le 3) { $rr = [int]$rv }
    $ok200 = @{ Status = 200; Version = "$($r.body.version)"; Expedite = $ex; RecordRing = $rr; Error = ''; Fields = @()
              Reason = $(if ($ex) { "update now asked ($($ex.Apply)): $($ex.Reason)" } else { 'no "update now" for this install' }) }
    return $ok200
}

function Resolve-EpsUpdateRing {
    <#
      RING-AUTHORITY-1 (framework; owner 2026-11-30 "Invardia's record (Recommended)"): the ring this install updates from is
      Invardia's RECORD of the install - /head with the install key (+ the licence for Pro) and NO ring. The install's own
      ring (EPS_RING, else 3) is used ONLY when: there is no install key (an anonymous Community install: out of scope),
      Invardia cannot be reached (no answer, a timeout, 408 or a 5xx other than 503 - a 429 / 503 'slow down / busy' gives this check up instead, state 'waiting'), it answered 409 noRingOnRecord, an older Invardia answered
      422 { fields: ['ring'] } - then the call is made again WITH the own ring (the old contract). A 200 that names no
      usable ring (missing, not 0-3, unparsable) is MALFORMED (framework 4(c), 2026-12-04): Refused + Malformed, one call
      only, no fallback, nothing changed this run. Any other answer (401 / 403 / 404 / another 4xx) is a REFUSAL, never a reason to fall back: Refused, nothing
      is installed this run. Never throws. @{ Ring; Source ('record' | 'own' | ''); Refused; Head; Reason } - Head = the
      answer the ring came from (the ring-less one, or the repeat with the own ring).
    #>
    param([AllowEmptyString()][AllowNull()][string]$InstallKey, [AllowEmptyString()][AllowNull()][string]$OwnRing = $env:EPS_RING,
          [scriptblock]$Http, [AllowEmptyString()][string]$LicenceText = '', [ValidateSet('', 'code', 'community')][string]$Kind = '',
          [AllowEmptyString()][string]$RunningVersion = '',   # 2.1.105: passed to /head (used only while the running-version switch is on)
          [int]$AppliedSequence = 0)   # 2.1.106: the stored applied sequence (Get-EpsAppliedSequence), passed to /head's imagePatch check
    $own = Get-EpsUpdateRing -Ring $OwnRing
    $ha = @{ InstallKey = "$InstallKey"; Ring = $own; LicenceText = "$LicenceText"; Kind = $Kind }; if ($Http) { $ha.Http = $Http }
    if ("$RunningVersion".Trim()) { $ha.RunningVersion = "$RunningVersion".Trim() }
    if ($AppliedSequence -gt 0) { $ha.AppliedSequence = $AppliedSequence }
    if ("$InstallKey".Trim() -notmatch '^inv-[A-Za-z0-9_-]{20,100}$') {
        return @{ Ring = $own; Source = 'own'; Refused = $false; Head = (Get-EpsUpdateHead @ha); Reason = "ring $own, this install's own setting (no install key: Invardia's record is not asked)" }
    }
    $h = Get-EpsUpdateHead @ha -FollowRecord
    $st = [int]$h.Status
    if ($st -eq 200 -and $null -ne $h.RecordRing) {
        $rg = [int]$h.RecordRing
        return @{ Ring = $rg; Source = 'record'; Refused = $false; Head = $h; Reason = "ring $rg, Invardia's record of this install$(if ($rg -ne $own) { " (the install's own setting, ring $own, is not used)" })" }
    }
    # RING-AUTHORITY-1 4(c) (Invardia 2026-12-04, made precise): a 200 WITHOUT a usable ring (missing, not 0-3, unparsable) is
    # a MALFORMED answer - nothing changes this run: no update, no fallback to the own ring, NO second call; said once in the
    # run record (the caller's refusal path: nothing installed), asked again next run
    if ($st -eq 200) {
        return @{ Ring = $own; Source = ''; Refused = $true; Malformed = $true; Head = $h; Reason = "Invardia's ring check answered without a usable ring (a malformed answer: ring missing, not 0-3 or unreadable) - nothing is changed this run and the install's own ring is not used; asked again next run" }
    }
    # RING-AUTHORITY-1 4(c) (Invardia's ruling 2026-12-05, as PIM's Resolve-PimInvardiaRingAuthority): no answer / 408 / 5xx /
    # a timeout = Invardia cannot be reached = the install's OWN ring for this run (below). A 429 is NOT unreachable - Invardia
    # answered "slow down": UPDATE-RETRY-AFTER-1 already waited (at most 120 s, 3 attempts) - then this check is given up, never
    # the own ring; asked again at the next scheduled check. 2.1.92 (framework RING-AUTHORITY-1 4(c), Invardia 2026-12-05, as PIM
    # and SI 3.1.83): a 503 is "busy" the same way - once the retry layer has given up, the check ENDS (no own ring, no pull)
    if ($st -eq 429 -or $st -eq 503) {
        return @{ Ring = $own; Source = ''; Refused = $true; GaveUp = $true; Head = $h; Reason = "Invardia answered the ring check with HTTP $st$(if ("$($h.Reason)") { " ($($h.Reason))" }) - this check is given up, nothing is installed and the own ring is not used; asked again at the next scheduled check" }
    }
    # unreachable (no answer / 408 / a 5xx other than 503 / timeout): the OWN ring for this
    # run WITHOUT a second /head call (as PIM's Resolve-PimInvardiaRingAuthority: no extra call to an Invardia that is down or
    # asked to wait); only 409 noRingOnRecord / 422 [ring] repeat the call WITH the own ring
    if ($st -eq 0 -or $st -eq 408 -or $st -ge 500) {
        $why = "Invardia was not reached ($(if ($st) { "HTTP $st" } else { $h.Reason }))$(if ("$($h.RetryGaveUp)") { " - $($h.RetryGaveUp)" })"
        return @{ Ring = $own; Source = 'own'; Refused = $false; Head = $h; Reason = "ring $own, this install's own setting: $why - no further ring call in this check" }
    }
    $why = if ($st -eq 409 -and "$($h.Error)" -eq 'noRingOnRecord') { 'Invardia has no ring on record for this install' }
           elseif ($st -eq 422 -and @($h.Fields) -contains 'ring') { 'this Invardia asks for the ring (the older contract)' } else { '' }
    if (-not $why) {
        return @{ Ring = $own; Source = ''; Refused = $true; Head = $h; Reason = "Invardia refused the ring check (HTTP $st`: $($h.Reason)) - nothing is installed this run; the install's own ring is never used on a refusal" }
    }
    $h2 = Get-EpsUpdateHead @ha
    # 2.1.90 (Invardia cross-product read 2026-12-05, as PIM :446): the REPEAT call's answer is classified too - 2xx = the
    # own ring; no answer / 408 / 5xx = the own ring (unreachable); 429 = given up; anything else (401 / 403 / 404, a second
    # 409, a 422) = a REFUSAL - nothing is installed, the own ring is never pulled with
    $st2 = [int]$h2.Status
    if ($st2 -eq 429 -or $st2 -eq 503) { return @{ Ring = $own; Source = ''; Refused = $true; GaveUp = $true; Head = $h2; Reason = "Invardia answered the repeated ring check with HTTP $st2 - this check is given up, nothing is installed; asked again at the next scheduled check" } }
    if (-not (($st2 -ge 200 -and $st2 -lt 300) -or $st2 -eq 0 -or $st2 -eq 408 -or $st2 -ge 500)) {
        return @{ Ring = $own; Source = ''; Refused = $true; Head = $h2; Reason = "Invardia refused the repeated ring check (HTTP $st2`: $($h2.Reason)) after '$why' - nothing is installed this run; the install's own ring is never used on a refusal" }
    }
    @{ Ring = $own; Source = 'own'; Refused = $false; Head = $h2; Reason = "ring $own, this install's own setting: $why" }
}

# ---- UPDATE-NOW-FORCE-1 (2.1.81; framework §8.18 UPDATE-NOW, owner 2026-11-29 "yes, add it to framework now": "A forced
# update reaches EVERY install, private ones included"): Invardia's update-now SIGNAL carries the owner's order to stop the
# run and update. Read on the tick's 15-minute check (outbound, from inside the install's network - private installs too);
# the update job (EPS_UPDATE_MODE=Force) reads it again itself before it cancels anything, so a queue message alone can
# never stop a run. forceReason (the owner's words) is only logged and reported, never parsed.
$script:EpsForce = @{ FullRunSetting = 'update.force-fullrun'; HoldMinutes = 30; CancelWaitMinutes = 10; CancelPollSeconds = 15; MarkHours = 24
    Text = 'cancelled by an urgent update from Invardia support' }
function Get-EpsUpdateSignal {
    <#
      UPDATE-NOW-FORCE-1: GET <base>/api/updates/entrapolicysuite/signal?ring=N with the per-install key (the environment
      comes from the key). Read only. @{ Status; UpdateNow; Version; RaisedAt; By; Scope; Force; ForceReason; Reason }. Force
      is $true only for a real boolean true on an ENVIRONMENT signal (a ring signal never carries force - framework). Never
      throws; never returns the key.
    #>
    param([AllowEmptyString()][string]$InstallKey, [Parameter(Mandatory)][ValidateRange(0, 3)][int]$Ring, [scriptblock]$Http, [string]$BaseUrl = $script:EpsUpdateBase)
    $none = { param($st, $why) @{ Status = $st; UpdateNow = $false; Version = ''; RaisedAt = ''; By = ''; Scope = ''; Force = $false; ForceReason = ''; Reason = "$why" } }
    if ("$InstallKey".Trim() -notmatch '^inv-[A-Za-z0-9_-]{20,100}$') { return (& $none 0 'no install key: the update signal is not read') }
    $url = "$("$BaseUrl".Trim().TrimEnd('/'))/api/updates/$($script:EpsUpdateProduct)/signal?ring=$Ring"
    $h = @{ 'X-Invardia-Install-Key' = "$InstallKey".Trim() }
    try { $r = if ($Http) { & $Http 'GET' $url $null $h } else { Invoke-EpsUpdateHttp -Method GET -Url $url -Headers $h -TimeoutSec 20 } } catch { return (& $none 0 "the update signal could not be read: $((("$($_.Exception.Message)") -split "`n")[0])") }
    $st = 0; try { $st = [int]$r.status } catch { $st = 0 }
    if ($st -in 204, 304) { return (& $none $st 'no update signal for this install') }
    if ($st -ne 200 -or -not $r.body) { return (& $none $st "the update signal was not read: $(Get-InvardiaPullReason -Status $st -Body $r.body -ErrorText "$($r.error)")") }
    $b = $r.body
    # raisedAt as ONE plain UTC text, seconds (yyyy-MM-ddTHH:mm:ssZ): ConvertFrom-Json makes an ISO time a DateTime, and the
    # same order must give the same text in the tick's record, the queue message and the update job's own read
    $ra = ''; $rv = $b.raisedAt; $ci = [Globalization.CultureInfo]::InvariantCulture; $fmt = "yyyy-MM-dd'T'HH:mm:ss'Z'"
    if ($rv -is [datetime]) { $ra = ([datetime]$rv).ToUniversalTime().ToString($fmt, $ci) }
    elseif ($rv -is [datetimeoffset]) { $ra = ([datetimeoffset]$rv).UtcDateTime.ToString($fmt, $ci) }
    elseif ("$rv".Trim()) { $dto = [datetimeoffset]::MinValue; if ([datetimeoffset]::TryParse("$rv".Trim(), $ci, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dto)) { $ra = $dto.UtcDateTime.ToString($fmt, $ci) } else { $ra = "$rv".Trim() } }
    $scope = "$($b.scope)".Trim().ToLowerInvariant()
    $force = ($b.force -is [bool]) -and [bool]$b.force -and $scope -eq 'environment'
    $why = ("$($b.forceReason)" -replace '[\r\n\t]+', ' ' -replace '\s+', ' ').Trim(); if ($why.Length -gt 300) { $why = $why.Substring(0, 297) + '...' }
    $by = ("$($b.by)" -replace '\s+', ' ').Trim(); if ($by.Length -gt 100) { $by = $by.Substring(0, 100) }
    @{ Status = 200; UpdateNow = ($b.updateNow -is [bool] -and [bool]$b.updateNow); Version = "$($b.version)".Trim(); RaisedAt = $ra; By = $by; Scope = $scope
       Force = $force; ForceReason = $(if ($force) { $why } else { '' })
       Reason = $(if ($force) { "an URGENT update to $("$($b.version)".Trim()) (from Invardia support, raised $ra)" } elseif ($b.force -is [bool] -and [bool]$b.force) { "force on a '$scope' signal - only an environment signal carries force: ignored" } else { 'no urgent update' }) }
}

function ConvertTo-EpsUpdateSignalInfo {
    <# PURE (2.1.135): Get-EpsUpdateSignal's answer -> what the tick records as its UpdateSignal decision, so a read is visible in
       Runs: @{ Status (the HTTP status; 0 = no answer); Text = "no urgent update" | "urgent update for <v>" | "not read: <why>" } #>
    param($Signal)
    if (-not $Signal) { return @{ Status = 0; Text = 'not read' } }
    $st = 0; try { $st = [int]$Signal.Status } catch { $st = 0 }
    $txt = if ($Signal.Force) { "urgent update for $("$($Signal.Version)".Trim())" } elseif ($st -eq 200 -and $Signal.UpdateNow -and "$($Signal.Scope)" -eq 'environment') { "update signal for $("$($Signal.Version)".Trim()) (no force: starts between runs)" } elseif ($st -in 200, 204, 304) { 'no urgent update' } else { "not read: $(("$($Signal.Reason)".Trim()) -replace '^the update signal (was not|could not be) read:\s*', '')" }
    if ($txt.Length -gt 300) { $txt = $txt.Substring(0, 297) + '...' }
    @{ Status = $st; Text = $txt }
}

function Get-EpsJobsWaitReport {
    <#
      PURE (2.1.99 JOBS-GRANT-REPORT-1). Invoke-EpsMissingJobsConverge's answer -> what the update run reports about the
      work jobs of this version: @{ Waiting; State; Result; Jobs; Queues; Text }. ok / converged / not run = not waiting.
      needsgrant / refused = Result 'waiting-for-grant' (a one-time grant: the queue roles, or the updater's own right to
      assign them); error = 'failed' (the jobs are missing and could not be made). Text starts with the token the uplink
      reads ('waiting-for-grant: ' / 'waiting-for-jobs: ') and names the jobs - never "nothing to do" while one is missing.
    #>
    param($Converge)
    $st = if ($Converge) { "$($Converge.State)" } else { '' }
    if (-not $st -or $st -in 'ok', 'converged') { return @{ Waiting = $false; State = $st; Result = $null; Jobs = @(); Queues = @(); Text = '' } }
    $jobs = @(@(@($Converge.Waiting) + @($Converge.NeedsGrant)) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() } | Select-Object -Unique)
    $queues = @(@($Converge.WaitingQueues) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() } | Select-Object -Unique)
    $names = if ($jobs.Count) { $jobs -join ', ' } else { 'the new work jobs of this version' }
    $grant = $st -in 'needsgrant', 'refused'
    $text = if ($grant) { "waiting-for-grant: $names wait for the one-time queue grant ($st$(if ($queues.Count) { "; queue(s) $($queues -join ', ')" })) - Grant-EpsEnginePermissions.ps1 -JobQueues, or Invardia support through the Support app" }
            else { "waiting-for-jobs: $names are missing and could not be made ($st) - the next update run tries again" }
    @{ Waiting = $true; State = $st; Result = $(if ($grant) { 'waiting-for-grant' } else { 'failed' }); Jobs = $jobs; Queues = $queues; Text = $text }
}

function Get-EpsUpdateRunStatus {
    <#
      PURE. review round 5 U2: the status the update job writes on its run. -Result: Invoke-EpsUpdateCheck's answer ($null = it
      threw); -ForceMode: this execution came with a Force-mode message. Failed = a Force-mode run that CLAIMED the order and did
      not update it, or one that threw; PartlyFailed = the run's own check / install failed; else Succeeded - a Force-mode try
      that did NOT claim (the order stays open: "NOT updated yet") ends Succeeded with that summary, never a failed update run.
    #>
    param([AllowNull()][object]$Result, [bool]$ForceMode = $false)
    if (-not $Result) { return $(if ($ForceMode) { 'Failed' } else { 'PartlyFailed' }) }
    # (round 6 X L3: a run that CLAIMED an order and did not update it fails on every path - the wait interrupt's too)
    # (2.1.82 AK2 L7: never Failed when the run's OWN install read back healthy)
    if ($Result.Force -and $Result.Force.Claimed -and -not $Result.Force.Updated -and -not ($Result.Applied -and $Result.Applied.Ok)) { return 'Failed' }
    if ("$($Result.State)" -in 'refused', 'unreachable' -or ($Result.Applied -and -not $Result.Applied.Ok)) { return 'PartlyFailed' }
    'Succeeded'
}

function Get-EpsUpdateRequestOutcome {
    <#
      PURE. 2.1.145: what a person's update request ("Update now" in the app) this run took becomes. Pending = it waits again (the
      engine check dispatches it to the next update run): a run deferred by setup's deploy mark (it installed nothing - UPDATE-1.6 h)
      or a Force-mode run that did nothing (round 10 AG L2). Else Done when the run status is Succeeded, Failed when not.
    #>
    param([AllowNull()][object]$Result, [bool]$ForceMode = $false, [bool]$Ok = $false)
    if ($Result -and ($Result.Deferred -or ($ForceMode -and $Result.ForceIdle))) { return 'Pending' }
    if ($Ok) { 'Done' } else { 'Failed' }
}

function Get-EpsForceDecision {
    <#
      PURE. UPDATE-NOW-FORCE-1, the tick's decision on one signal read: @{ Force; Start; Version; RaisedAt; ForceReason; Reason }.
      Force = the signal orders a forced update (environment scope); Start = start the update job's Force mode now. Not
      started: a version that cannot be read or is not newer than the installed one (the order is done), a start already made
      for this raisedAt (-AlreadyStarted; at most ONE per raisedAt, framework §8.18), or an update run that runs now
      (-UpdateRunning: the order waits for it and is NOT used up - the next 15-minute check decides again).
    #>
    param([AllowNull()][object]$Signal, [string]$InstalledVersion = '', [bool]$AlreadyStarted = $false, [bool]$UpdateRunning = $false)
    $res = @{ Force = $false; Start = $false; Version = ''; RaisedAt = ''; ForceReason = ''; Reason = '' }
    if (-not $Signal -or [int]$Signal.Status -ne 200 -or -not $Signal.Force) { $res.Reason = $(if ($Signal) { "$($Signal.Reason)" } else { 'no update signal' }); return $res }
    $res.Force = $true; $res.Version = "$($Signal.Version)"; $res.RaisedAt = "$($Signal.RaisedAt)"; $res.ForceReason = "$($Signal.ForceReason)"
    $a = $null; $b = $null
    if ($res.Version -notmatch '^\d+\.\d+\.\d+(\.\d+)?$' -or -not [version]::TryParse($res.Version, [ref]$a)) { $res.Reason = "the urgent update names a version that cannot be read ('$($res.Version)') - nothing started"; return $res }
    if ($res.RaisedAt -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z$') { $res.Reason = "the urgent update to $($res.Version) has no readable raisedAt ('$($res.RaisedAt)') - nothing started (one start per raisedAt cannot be kept)"; return $res }
    if ([version]::TryParse("$InstalledVersion".Trim(), [ref]$b) -and $a -le $b) { $res.Done = $true; $res.Installed = "$InstalledVersion".Trim(); $res.Reason = "the urgent update to $($res.Version) is done: this install runs $InstalledVersion"; return $res }
    if ($AlreadyStarted) { $res.Reason = "the urgent update to $($res.Version) (raised $($res.RaisedAt)) was already started - one start per raisedAt; its run reports the outcome"; return $res }
    if ($UpdateRunning) { $res.Reason = "the urgent update to $($res.Version) waits: an update run runs now (the next 15-minute check starts it)"; return $res }
    $res.Start = $true; $res.Reason = "an urgent update from Invardia support (raised $($res.RaisedAt)): $(if ($res.ForceReason) { $res.ForceReason } else { 'no reason given' })"
    $res
}

function Get-EpsPlainSignalDecision {
    <#
      PURE. 2.1.136 UPDATE-NOW-SIGNAL-1 (framework §8.18 UPDATE-NOW: "the plain signal only waits for the run to end"; live
      2026-12-14, a customer install's plain signal at 17:47Z waited for the nightly run): a PLAIN (no force) ENVIRONMENT
      update-now signal for a NEWER version starts the update job between runs - read on the 15-minute check, started as soon as
      no run is running (the tick checks that), never only at night. Never forced: nothing is cancelled. A RING signal never
      starts it (as before: the nightly run takes it). @{ Start; Version; RaisedAt; Reason }.
      -AlreadyStarted: an "update now" start was made for that version before (one start per version, as the head's).
    #>
    param([AllowNull()][object]$Signal, [string]$InstalledVersion = '', [bool]$AlreadyStarted = $false)
    $res = @{ Start = $false; Version = ''; RaisedAt = ''; Reason = '' }
    if (-not $Signal -or [int]$Signal.Status -ne 200) { $res.Reason = 'no update signal'; return $res }
    $res.Version = "$($Signal.Version)".Trim(); $res.RaisedAt = "$($Signal.RaisedAt)"
    if ($Signal.Force) { $res.Reason = 'a forced signal (the force decision acts on it)'; return $res }
    if (-not $Signal.UpdateNow) { $res.Reason = 'no update now in the signal'; return $res }
    if ("$($Signal.Scope)" -ne 'environment') { $res.Reason = "a '$($Signal.Scope)' signal: the nightly run takes it (only an environment signal starts the update between runs)"; return $res }
    $a = $null; $b = $null
    if ($res.Version -notmatch '^\d+\.\d+\.\d+(\.\d+)?$' -or -not [version]::TryParse($res.Version, [ref]$a)) { $res.Reason = "the update signal names a version that cannot be read ('$($res.Version)')"; return $res }
    if ([version]::TryParse("$InstalledVersion".Trim(), [ref]$b) -and $a -le $b) { $res.Reason = "the update signal for $($res.Version) is done: this install runs $InstalledVersion"; return $res }
    if ($AlreadyStarted) { $res.Reason = "an update was already started for $($res.Version) by update now"; return $res }
    $res.Start = $true
    $res.Reason = "the update signal from Invardia for $($res.Version) (raised $($res.RaisedAt)$(if ("$($Signal.By)") { " by $($Signal.By)" }); no force: it starts between runs)"
    $res
}

function Get-EpsPlainSignalBusySql {
    # PURE. 2.1.136 UPDATE-NOW-SIGNAL-1: the work runs a plain signal waits for (a run that is running now, of a job that is not the
    # check, the web app, the setup, a support / mail check, the Config apply, the warm engine or the update job itself)
    "SELECT COUNT(*) FROM eps.Run WHERE Status = N'Running' AND EndedAtUtc IS NULL AND StartedAtUtc > DATEADD(HOUR, -24, SYSUTCDATETIME()) AND Job NOT IN (N'Tick', N'Wake', N'Web', N'DbInit', N'Config', N'Uplink', N'SupportAccess', N'SupportRead', N'MailProbe', N'Engine', N'Update')"
}

function Test-EpsForceSignalConfirm {
    <#
      PURE. UPDATE-NOW-FORCE-1: the update job's Force mode acts only when Invardia's signal, read by the job ITSELF, still
      orders this force: force on an environment signal, the same version and the same raisedAt as the tick's message. A
      message alone never cancels a run. @{ Ok; Reason }.
    #>
    param([AllowNull()][object]$Signal, [string]$Version, [string]$RaisedAt)
    if (-not $Signal -or [int]$Signal.Status -ne 200) { return @{ Ok = $false; Reason = "Invardia's update signal could not be read ($(if ($Signal) { "$($Signal.Reason)" } else { 'no answer' }))" } }
    if (-not $Signal.Force) { return @{ Ok = $false; Reason = "Invardia's update signal no longer orders an urgent update ($($Signal.Reason))" } }
    if ("$($Signal.Version)" -ne "$Version" -or "$($Signal.RaisedAt)" -ne "$RaisedAt") { return @{ Ok = $false; Reason = "Invardia's signal now orders $($Signal.Version) (raised $($Signal.RaisedAt)), not $Version (raised $RaisedAt) - the next 15-minute check decides again" } }
    @{ Ok = $true; Reason = "confirmed with Invardia: an urgent update to $Version (raised $RaisedAt$(if ("$($Signal.By)") { " by $($Signal.By)" }))" }
}

# ---- UPDATE-NOW-FORCE-1 review round 1 (H1 + M1): the ORDER MARK. eps.Setting 'update.force-order' = { version, raisedAt,
# runId, claimedUtc, outcome?, text?, endedUtc? }. The update job claims it (compare-and-set on version + raisedAt) after the
# order is confirmed and BEFORE anything is cancelled - a second run for the same order (a returned message, a racing
# wake-up, a tick whose record was lost) finds it claimed and does nothing. The tick counts an order as used only once an
# update run claimed it (and so records its outcome), or after 3 starts no run came of - never at its own start.
$script:EpsForce.OrderSetting = 'update.force-order'; $script:EpsForce.SignalTries = 3; $script:EpsForce.MaxStarts = 3; $script:EpsForce.LostMinutes = 30
# review rounds 3 S4 / S5 + 4 T1: a forced run is ALIVE while its row reads Running and it shows PROGRESS: the run beats the
# order mark (beatUtc) whenever it writes a log line (at most every 2 min - the build, the database job and the roll all
# log), or the watchdog moved its ProgressAtUtc, within the last 45 min. A run that took the order but has not been seen for
# 45 min - or whose row no longer reads Running - died without an outcome.
$script:EpsForce.AliveMinutes = 45; $script:EpsForce.BeatMinutes = 2
# review round 8 X1 / AD L2: the words on a dead Update row a FORCED run closes (only after ARM showed no other active update
# execution) - the roll retry, the uplink's update LastRun and the stop alert leave rows with them out
$script:EpsForce.DeadRunText = 'stalled: died with no progress - closed for an urgent update from Invardia support'
# round 10 AG L3: the first words of a Force-mode run that did nothing (the order not confirmed, or not taken) - the roll retry,
# the uplink's update LastRun / Waited / updater read and the stop alert leave rows with them out, as the dead-row words
$script:EpsForce.IdleText = 'urgent update: NOT acted on by this run'
# (a test seam: { -> @{ Read; Active; Reason } } in place of the ARM read of the update job's executions)
$script:EpsForce.OtherUpdateRuns = $null
function Set-EpsForceOrderBeat {
    # The claiming run is alive: beatUtc on THIS order's mark. $true when written. Never throws.
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version, [string]$RaisedAt)
    try {
        $n = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsForce.OrderSetting; ver = "$Version"; ra = "$RaisedAt"; b = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } -Query 'UPDATE eps.Setting SET Value = JSON_MODIFY(Value, ''$.beatUtc'', @b), UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @n AND CASE WHEN ISJSON(Value) = 1 THEN JSON_VALUE(Value, ''$.version'') END = @ver AND CASE WHEN ISJSON(Value) = 1 THEN JSON_VALUE(Value, ''$.raisedAt'') END = @ra AND CASE WHEN ISJSON(Value) = 1 THEN JSON_VALUE(Value, ''$.outcome'') END IS NULL'

        return ("$n" -eq '1')
    } catch { return $false }
}
# review round 4 T3 - ONE FINAL OUTCOME PER raisedAt: only a FINAL answer is reported to Invardia. Final = the order a run CLAIMED
# (updated, or NOT updated for a reason no later try can clear), the tick's give-up after 3 starts no run took (it names the
# last run's cause), a claiming run that died, updates switched off, or the tick's "done". A try this run could not carry and
# did NOT claim (the ring behind the order, an unreadable signal, a short swap holding the claim) reports NOTHING - the order
# stays open, the next engine check tries again, and its final outcome comes later (round 3's once-per-raisedAt notice, which
# could give one raisedAt both "NOT updated" and a later "updated", is gone).
function Request-EpsForceOrderClaim {
    <# Claims the order for this run. Round 6 V1: THE CLAIM IS A COMPARE-AND-SET ON THE ORDER'S STATE ROW (eps.JobSchedule
       'UpdateNowForce', Get-EpsForceState) - 'force-open' (or another order's value whose claim is not alive) -> 'force-claimed:<v>|<raisedAt>|<runId>|..'.
       An order already claimed by another run, or with its final, is NOT claimed. After winning, the row is read again and
       this run stands down if a final is there. The engine's order mark (eps.Setting update.force-order) then gets this run's
       claim time (its beat and outcome live there). Never throws (a failed statement = NOT claimed - nothing cancelled on a
       doubt). @{ Claimed; Final; Reason } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$RaisedAt, $RunId)
    $now = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
    try {
        $st = Get-EpsForceState -ConnectionString $ConnectionString
        if (-not $st.Read) { return @{ Claimed = $false; Final = $false; Reason = 'the order''s state could not be read - nothing is cancelled on a doubt' } }
        $mine = $st.Version -eq "$Version" -and $st.RaisedAt -eq "$RaisedAt"
        if ($mine -and $st.Kind -eq 'final') { return @{ Claimed = $false; Final = $true; Reason = "the order $Version (raised $RaisedAt) has its final already ($($st.FinalKind): $($st.Text))" } }
        if ($mine -and $st.Kind -eq 'claimed') { return @{ Claimed = $false; Final = $false; Reason = "the order $Version (raised $RaisedAt) was already claimed by another update run - a second run for it does nothing" } }
        # round 7 AA L4: ANOTHER order's claim whose run is alive is never taken over - that run reports its order; this one waits
        if (-not $mine -and $st.Kind -eq 'claimed' -and (Test-EpsForceClaimAlive -ConnectionString $ConnectionString -Mark (Get-EpsForceClaimMark -ConnectionString $ConnectionString -State $st))) {
            return @{ Claimed = $false; Final = $false; Reason = "the urgent update to $($st.Version) (raised $($st.RaisedAt)) is being installed by update run $($st.ClaimRunId) - the order $Version (raised $RaisedAt) waits for it" }
        }
        $first = if ($mine -and $st.FirstSeenUtc) { ConvertTo-EpsForceUtcText $st.FirstSeenUtc } else { $now }
        if (-not (Set-EpsForceState -ConnectionString $ConnectionString -Old $st.Raw -New "force-claimed:$Version|$RaisedAt|$RunId|$first" -Exists $st.Exists)) {
            return @{ Claimed = $false; Final = $false; Reason = "the order $Version (raised $RaisedAt) was taken by another engine check or update run at the same moment - this run does nothing" }
        }
        $st2 = Get-EpsForceState -ConnectionString $ConnectionString
        if ($st2.Read -and $st2.Kind -eq 'final' -and $st2.Version -eq "$Version" -and $st2.RaisedAt -eq "$RaisedAt") { return @{ Claimed = $false; Final = $true; Reason = "the order $Version (raised $RaisedAt) got its final meanwhile - this run stands down" } }
        $v = [ordered]@{ version = $Version; raisedAt = $RaisedAt; runId = "$RunId"; claimedUtc = $now } | ConvertTo-Json -Compress
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsForce.OrderSetting; v = $v; ver = $Version; ra = $RaisedAt } -Query "MERGE eps.Setting WITH (HOLDLOCK) AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');")
        @{ Claimed = $true; Final = $false; Reason = "the order $Version (raised $RaisedAt) is claimed by this run (the order's state row)" }
    } catch { @{ Claimed = $false; Final = $false; Reason = "the order could not be claimed ($((("$($_.Exception.Message)") -split "`n")[0])) - nothing is cancelled on a doubt" } }
}
function Set-EpsForceRowFinal {
    <# Round 6 V1: the RUN's own final on the order's state row - from its own claim ('force-claimed:..|<runId>|..') or from
       'open' (a normal run that fulfilled the order), never over another final. -Sent: the run reported it itself. $true when
       written. Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version, [string]$RaisedAt, [string]$Kind, [string]$Words, $RunId, [string]$Sent = 'sent')
    try {
        $st = Get-EpsForceState -ConnectionString $ConnectionString
        if (-not $st.Read) { return $false }
        $mine = $st.Version -eq "$Version" -and $st.RaisedAt -eq "$RaisedAt"
        # round 7 AA L4: only over THIS order's own value - open, or claimed by this run; never another order's row, never a final
        if (-not $mine -or $st.Kind -notin 'open', 'claimed') { return $false }
        if ($st.Kind -eq 'claimed' -and "$($st.ClaimRunId)" -ne "$RunId") { return $false }
        $w = ("$Words" -replace '[\r\n|]+', ' '); if ($w.Length -gt 300) { $w = $w.Substring(0, 297) + '...' }
        Set-EpsForceState -ConnectionString $ConnectionString -Old $st.Raw -New "force-final:$Version|$RaisedAt|$Kind|$Sent|$w" -Exists $st.Exists
    } catch { $false }
}
function Set-EpsForceOrderCancelled {
    # Round 6 X L5: the claiming run's cancel stopped work - the tick starts the full run when this run dies without an outcome
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version, [string]$RaisedAt)
    try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsForce.OrderSetting; ver = "$Version"; ra = "$RaisedAt" } -Query "UPDATE eps.Setting SET Value = JSON_MODIFY(Value, '`$.cancelled', CAST(1 AS BIT)), UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @n AND CASE WHEN ISJSON(Value) = 1 THEN JSON_VALUE(Value, '`$.version') END = @ver AND CASE WHEN ISJSON(Value) = 1 THEN JSON_VALUE(Value, '`$.raisedAt') END = @ra") } catch { }
}
function Send-EpsForceFinalReport {
    <# Round 6 V2: the TICK's final of a forced order goes to Invardia as an update run (POST /api/install/runs kind update + its
       done / failed step) - the path the update job reports on, so every final kind is sendable. The ring and the vault from
       update-head-check (else the install's own ring and vault). Never throws: @{ Ok; Reason }. -Http / -GetKey seams. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version, [string]$RaisedAt, [string]$Kind, [string]$Words, [string]$InstalledVersion, [scriptblock]$Http, [scriptblock]$GetKey)
    try {
        $hc = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsUpdateHeadSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')" | ConvertFrom-Json } catch { $null }
        $ring = if ($hc -and "$($hc.ring)" -match '^[0-3]$') { [int]"$($hc.ring)" } else { Get-EpsUpdateRing }
        $vault = if ($hc -and "$($hc.vault)" -match '^[A-Za-z0-9-]{3,24}$') { "$($hc.vault)" } else { '' }
        $k = if ($GetKey) { & $GetKey $vault } else { Get-EpsUplinkKey -VaultName $(if ($vault) { $vault } else { Get-EpsUplinkVaultName }) }
        if (-not "$($k.Key)") { return @{ Ok = $false; Reason = "no install key ($($k.Reason))" } }
        $from = if ("$InstalledVersion".Trim()) { "$InstalledVersion".Trim() } else { "$Version" }
        if ("$InstalledVersion".Trim()) { [void]@(Send-EpsRunEnds -ConnectionString $ConnectionString -InstallKey "$($k.Key)" -RunningVersion $from -Http $Http) }   # 2.1.160: before a new run is opened
        $tr = Open-EpsUpdateRunTrack -InstallKey "$($k.Key)" -Ring $ring -FromVersion $from -ToVersion "$Version" -Http $Http -WaitSeconds 12 -TryWaitMs 500, 1500   # (the engine's check: short - a final that was not taken is sent again by a later check)
        if (-not $tr.Ok) { return @{ Ok = $false; Reason = "$($tr.Reason)" } }
        $text = "urgent update (raised $RaisedAt): $Words"
        if ("$Kind" -in 'done', 'updated') { & $tr.Emit 'done' 'ok' $text } else { & $tr.Emit 'failed' 'failed' $text }
        # round 7 AA L2: reported only when Invardia TOOK the final step (2xx)
        if (-not ($tr.Sent -and (& $tr.Sent))) { return @{ Ok = $false; Reason = "Invardia did not take the final step (update run $($tr.RunId))" } }
        @{ Ok = $true; Reason = "reported (update run $($tr.RunId))" }
    } catch { @{ Ok = $false; Reason = "$((("$($_.Exception.Message)") -split "`n")[0])" } }
}

function Get-EpsForceOrderMark {
    <# The order mark as stored: @{ Version; RaisedAt; RunId; Outcome; Read } ($null fields when absent). Read = $false when
       it could not be read (the caller then never takes a doubt for "free"). Values from the TEXT (no DateTime turning). #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { $m = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsForce.OrderSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')" }
    catch { return @{ Read = $false } }
    $f = { param($k) $x = [regex]::Match($m, '"' + $k + '"\s*:\s*"([^"]*)"'); if ($x.Success) { $x.Groups[1].Value } else { $null } }
    @{ Read = $true; Version = (& $f 'version'); RaisedAt = (& $f 'raisedAt'); RunId = (& $f 'runId'); Outcome = (& $f 'outcome'); ClaimedUtc = (& $f 'claimedUtc'); BeatUtc = (& $f 'beatUtc'); Cancelled = ($m -match '"cancelled"\s*:\s*true') }
}
function Test-EpsForceOrderClaimed {
    # Has an update run claimed this order (version + raisedAt)? A failed read = $true (never two acting runs on a doubt).
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version, [string]$RaisedAt)
    $k = Get-EpsForceOrderMark -ConnectionString $ConnectionString
    if (-not $k.Read) { return $true }
    return ("$($k.Version)" -ne '' -and "$($k.Version)" -eq "$Version" -and "$($k.RaisedAt)" -eq "$RaisedAt")
}
function Remove-EpsForceOrderClaim {
    # Gives the order back (review round 2 R7: this run could not act on it - the next engine check starts it again). Only THIS
    # order's mark, only while it has no outcome. $true when given back. Never throws.
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version, [string]$RaisedAt)
    try {
        $n = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsForce.OrderSetting; ver = "$Version"; ra = "$RaisedAt" } -Query @'
UPDATE eps.Setting SET Value = N'', UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)'
WHERE Name = @n AND CASE WHEN ISJSON(Value) = 1 THEN JSON_VALUE(Value, '$.version') END = @ver AND CASE WHEN ISJSON(Value) = 1 THEN JSON_VALUE(Value, '$.raisedAt') END = @ra
  AND CASE WHEN ISJSON(Value) = 1 THEN JSON_VALUE(Value, '$.outcome') END IS NULL
'@
        return ("$n" -eq '1')
    } catch { return $false }
}
function Set-EpsForceOrderOutcome {
    # The claimed order's outcome (updated | not-updated) + its words. $true when stored. Never throws.
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version, [string]$RaisedAt, [string]$Outcome, [string]$Text)
    $tx = "$Text"; if ($tx.Length -gt 600) { $tx = $tx.Substring(0, 597) + '...' }
    # round 5 U1: an outcome is NEVER overwritten (the first final stands); S L2: a failed write is tried once more
    foreach ($try in 1, 2) {
        try {
            $n = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsForce.OrderSetting; ver = "$Version"; ra = "$RaisedAt"; o = "$Outcome"; t = $tx; e = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } -Query @'
UPDATE eps.Setting SET Value = JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(Value, '$.outcome', @o), '$.text', @t), '$.endedUtc', @e), UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)'
WHERE Name = @n AND CASE WHEN ISJSON(Value) = 1 THEN JSON_VALUE(Value, '$.version') END = @ver AND CASE WHEN ISJSON(Value) = 1 THEN JSON_VALUE(Value, '$.raisedAt') END = @ra
  AND CASE WHEN ISJSON(Value) = 1 THEN JSON_VALUE(Value, '$.outcome') END IS NULL
'@
            return ("$n" -eq '1')
        } catch { if ($try -eq 2) { return $false } }
    }
    $false
}
function Get-EpsForceAlreadyDecision {
    <#
      PURE. The tick: is this order used (no new start)? -Claimed: an update run claimed it (the order mark names it);
      -ClaimOutcome: the outcome that run stored ('' = none yet); -ClaimRunAlive: the claiming run's eps.Run row still reads
      Running and started less than 120 min ago (the update hold's own expiry); -Starts: the tick's starts of it; -LastStartUtc;
      -RunsSince: update runs that started since that start (Status, HeldReason); -UpdateRunning.
      Used = claimed (its run reports the outcome), or 3 starts. Review round 2 R1: a claim with NO outcome whose run is no
      longer alive = given up ("the update run that took the order ended without an outcome"), reported once by the tick.
      Not used = never started, or the last start's run ended without claiming it (the signal could not be read, its message
      was refused), or no run came of it within 30 min (a lost message) - started again. @{ Already; GaveUp; Reason }
    #>
    param([bool]$Claimed = $false, [string]$ClaimOutcome = '', [bool]$ClaimRunAlive = $true, [int]$Starts = 0, $LastStartUtc, [object[]]$RunsSince = @(), [bool]$UpdateRunning = $false, [datetime]$NowUtc = [datetime]::UtcNow,
          # round 5 S L2: the claiming run ended with its own final (its run record says "updated" / "NOT updated: ...")
          [bool]$ClaimRunFinal = $false,
          # round 7 AB L2: the runs whose words the give-up may quote (the tick passes only the runs the order names); not given = -RunsSince
          [object[]]$WordRuns)
    $wr = if ($PSBoundParameters.ContainsKey('WordRuns')) { @($WordRuns | Where-Object { $_ }) } else { @($RunsSince | Where-Object { $_ }) }
    if ($Claimed) {
        if ("$ClaimOutcome".Trim() -or $ClaimRunAlive -or $ClaimRunFinal) { return @{ Already = $true; GaveUp = $false; Reason = 'an update run has taken this order (its run reports the outcome)' } }
        return @{ Already = $true; GaveUp = $true; Reason = 'the update run that took the order ended without an outcome' }
    }
    if ($Starts -lt 1) { return @{ Already = $false; GaveUp = $false; Reason = 'not started yet' } }
    $rs = @($RunsSince | Where-Object { $_ })
    # round 6 W M1: a run of the last start that still runs (alive) is waited for, and a start younger than 30 min with no run yet
    # too - the 3-start give-up comes only after those checks
    $alive0 = @($rs | Where-Object { "$($_.Status)" -eq 'Running' -and (-not $_.StartedAtUtc -or $_.StartedAtUtc -is [DBNull] -or [datetime]$_.StartedAtUtc -gt $NowUtc.AddMinutes(-[int]$script:EpsForce.AliveMinutes)) })
    if ($alive0.Count -or $UpdateRunning) { return @{ Already = $true; GaveUp = $false; Reason = 'started - an update run runs now' } }
    $last0 = if ($LastStartUtc -and $LastStartUtc -isnot [DBNull]) { [datetime]$LastStartUtc } else { $NowUtc }
    if (-not $rs.Count -and ($NowUtc - $last0).TotalMinutes -lt [int]$script:EpsForce.LostMinutes) { return @{ Already = $true; GaveUp = $false; Reason = 'started - its run has not begun yet' } }
    if ($Starts -ge [int]$script:EpsForce.MaxStarts) {
        # review round 2 D L3: the cause in the words - an order Invardia could not confirm is not a lost message
        # review round 4 T3: the LAST try's own words when a run made one (the ring behind the order, a short swap holding the claim)
        $lastWhy = "$(@($wr | Where-Object { "$($_.HeldReason)" -match 'NOT updated' } | Select-Object -First 1).HeldReason)"
        $lw = [regex]::Match($lastWhy, 'NOT updated(?: yet)?: (.+?)( - the order stays open|\. |$)')
        $why = if (@($wr | Where-Object { "$($_.HeldReason)" -match 'could not be confirmed with Invardia' }).Count) { "started $Starts times and the order could not be confirmed with Invardia (its signal was not readable)" }
               elseif ($lw.Success) { "started $Starts times; the last try: $($lw.Groups[1].Value.Trim())" }
               else { "started $Starts times and no update run took it (its message was refused or lost)" }
        return @{ Already = $true; GaveUp = $true; Reason = $why }
    }
    # review round 3 S5: a run that still reads Running but started more than 60 min ago died before it took the order - it is a
    # lost start (started again under the 3-start limit), never "runs now" forever
    $alive = @($rs | Where-Object { "$($_.Status)" -eq 'Running' -and (-not $_.StartedAtUtc -or $_.StartedAtUtc -is [DBNull] -or [datetime]$_.StartedAtUtc -gt $NowUtc.AddMinutes(-[int]$script:EpsForce.AliveMinutes)) })
    if ($alive.Count -or $UpdateRunning) { return @{ Already = $true; GaveUp = $false; Reason = 'started - an update run runs now' } }
    if ($rs.Count) { return @{ Already = $false; GaveUp = $false; Reason = "the last start's run ended without taking the order - started again" } }
    $last = if ($LastStartUtc -and $LastStartUtc -isnot [DBNull]) { [datetime]$LastStartUtc } else { $NowUtc }
    if (($NowUtc - $last).TotalMinutes -ge [int]$script:EpsForce.LostMinutes) { return @{ Already = $false; GaveUp = $false; Reason = "no update run came of the start at $($last.ToString('HH:mm'))Z (its message was refused or lost) - started again" } }
    @{ Already = $true; GaveUp = $false; Reason = 'started - its run has not begun yet' }
}

$script:EpsUpdateHeadSetting = 'update-head-check'   # written by the update job, read by the tick (UPD-03)

$script:EpsUpdateRereadSeconds = 15   # 2.1.25: the one resend of the release read after the hold (tests set 0)
$script:EpsRollRetry = @{ EveryMinutes = 60; MaxHours = 24; GiveUp = 'waited \d{1,4} min for running jobs'
    StaleRead = 'not installed: the release read again after the hold was not the one planned'   # 2.1.25: retried hourly, as a give-up
    # 2.1.17 (Invardia 2026-11-13): an update that STOPPED in the roll ('apply' / 'health') may leave the install mixed -
    # the tick re-runs it within minutes (the first 3 tries 10 min apart, then hourly), never waiting for a release / the nightly
    # 2.1.158: a SECURITY release while 'Install new versions' is off (its run carries $script:EpsLaneOffMark) whose download, check or build failed,
    # that could not be read, or whose run ended with an error: hourly, in the same limits. LaneNight = those and a stopped database step: the nightly run asks again
    LaneFailed = "stopped at '(download|verify|build)'|the signed release could not be read|the update ended with an error"; LaneNight = "stopped at 'migrate'"
    Stopped = "stopped at '(apply|health|wait)'"; StoppedEveryMinutes = 10; StoppedFastTries = 3 }   # 2.1.75 re-review L-a: + 'wait' (a normal update that waited out an image-only swap)
# 2.1.127 (build (1) review A HIGH): a Converge run's summary always carries this mark (Invoke-EpsUpdateCheck's 'converge' line) - it
# installs nothing and decides nothing about a held roll, so ROLL-RETRY-1 reads past it (the query and Get-EpsRollRetryDecision)
$script:EpsConvergeRunMark = 'converge run on ring '
function Add-EpsConvergeRunMark {
    # PURE. 2.1.127: a Converge run's summary with the mark ('converge run on ring <n> (<version>): ') - at the start, or right after the
    # JOBS-GRANT-REPORT-1 token ("waiting-for-...: ... | ") the uplink reads first; already marked / not a Converge run = as it is
    param([AllowEmptyString()][string]$Summary, [switch]$Converge, $Ring, [string]$Version = '')
    if (-not $Converge -or "$Summary".Contains($script:EpsConvergeRunMark)) { return "$Summary" }
    $mk = "$($script:EpsConvergeRunMark)$Ring ($Version): "
    $m = [regex]::Match("$Summary", '^waiting-for-[a-z-]+: [^|]*\| ')
    if ($m.Success) { return $Summary.Substring(0, $m.Length) + $mk + $Summary.Substring($m.Length) }
    "$mk$Summary"
}
function Test-EpsLaneRetryReason {
    # PURE. 2.1.158: does this run record say that a security release is to be tried again while 'Install new versions' is off? -Night: also what
    # only the nightly run repeats
    param([AllowEmptyString()][AllowNull()][string]$HeldReason, [switch]$Night)
    if (-not $script:EpsSecurityLaneLive -or -not "$HeldReason".Contains($script:EpsLaneOffMark)) { return $false }
    [bool]("$HeldReason" -match "$($script:EpsRollRetry.GiveUp)|$($script:EpsRollRetry.Stopped)|$($script:EpsRollRetry.StaleRead)|$($script:EpsRollRetry.LaneFailed)$(if ($Night) { "|$($script:EpsRollRetry.LaneNight)" })")
}
function Get-EpsRollRetryDecision {
    <#
      PURE. ROLL-RETRY-1 (framework §3.6, Invardia 2026-11-11: "PIM lost a day at 5 installs"): an update that gave up
      because jobs were running is retried by the TICK, at most once an hour, until an update run installs or says up to
      date - never "the nightly covers it". -Runs: the update job's eps.Run rows, NEWEST FIRST (Status, HeldReason,
      StartedAtUtc, EndedAtUtc). @{ Start; Reason }:
        start  the newest finished update run gave up waiting for running jobs, the give-ups in a row began < 24 h ago,
               no update runs now and the last one started >= 60 min ago
        no     anything else (said why)
    #>
    param([object[]]$Runs = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $no = { param($w) @{ Start = $false; Reason = $w } }
    $rs = @($Runs | Where-Object { $_ })
    if (@($rs | Where-Object { "$($_.Status)" -eq 'Running' -and $_.StartedAtUtc -and [datetime]$_.StartedAtUtc -gt $NowUtc.AddHours(-3) }).Count) { return (& $no 'an update runs now') }
    # 2.1.127 (review A HIGH): a FINISHED Converge run never breaks a give-up streak ("never left to the next night")
    $rs = @($rs | Where-Object { "$($_.Status)" -eq 'Running' -or -not "$($_.HeldReason)".Contains($script:EpsConvergeRunMark) })
    $fin = @($rs | Where-Object { "$($_.Status)" -ne 'Running' -and $_.EndedAtUtc -and $_.EndedAtUtc -isnot [DBNull] })
    if (-not $fin.Count) { return (& $no 'no update run yet') }
    $rx = "$($script:EpsRollRetry.GiveUp)|$($script:EpsRollRetry.Stopped)|$($script:EpsRollRetry.StaleRead)"
    $isHeld = { param($r) "$($r.HeldReason)" -match $rx -or (Test-EpsLaneRetryReason -HeldReason "$($r.HeldReason)") }
    if (-not (& $isHeld $fin[0])) { return (& $no 'the last update run did not give up waiting for running jobs, nor stop in the roll') }
    $stopped = "$($fin[0].HeldReason)" -match $script:EpsRollRetry.Stopped
    $streak = @(); foreach ($r in $fin) { if (& $isHeld $r) { $streak += $r } else { break } }
    $first = [datetime]$streak[-1].EndedAtUtc
    if ($first -lt $NowUtc.AddHours(-$script:EpsRollRetry.MaxHours)) { return (& $no "it has given up $($streak.Count) time(s) in a row since $($first.ToString('yyyy-MM-dd HH:mm'))Z - more than $($script:EpsRollRetry.MaxHours) h; Invardia has the repeat failure (run record + alert eps.job.repeat-failure from the 3rd give-up in a row), the nightly run tries again") }
    $lastStart = [datetime]$(if ($fin[0].StartedAtUtc) { $fin[0].StartedAtUtc } else { $fin[0].EndedAtUtc })
    $every = if ($stopped -and $streak.Count -le [int]$script:EpsRollRetry.StoppedFastTries) { [int]$script:EpsRollRetry.StoppedEveryMinutes } else { [int]$script:EpsRollRetry.EveryMinutes }
    if ($lastStart -gt $NowUtc.AddMinutes(-$every)) { return (& $no "the last try started at $($lastStart.ToString('HH:mm'))Z - the next one from $($lastStart.AddMinutes($every).ToString('HH:mm'))Z") }
    if ($stopped) { return @{ Start = $true; Reason = "the update stopped in the roll ($(("$($fin[0].HeldReason)" -split ': ')[0] -replace '^update to ', ''); $($streak.Count) time(s) in a row, first $($first.ToString('HH:mm'))Z) - the roll is run again" } }
    if ("$($fin[0].HeldReason)" -match $script:EpsRollRetry.StaleRead) { return @{ Start = $true; Reason = "the release read after the hold differed from the one planned ($($streak.Count) time(s) in a row, first $($first.ToString('HH:mm'))Z) - tried again" } }
    if ("$($fin[0].HeldReason)" -notmatch $rx) { return @{ Start = $true; Reason = "the security release was not installed ($($streak.Count) time(s) in a row, first $($first.ToString('HH:mm'))Z) - tried again" } }
    @{ Start = $true; Reason = "the update gave up waiting for running jobs $($streak.Count) time(s) in a row (first $($first.ToString('HH:mm'))Z) - tried again" }
}

$script:EpsPrunePendingName = 'update.prune-pending'   # SEC-LANE-1: an image-only swap waiting for its proof run

# ---- 2.1.123 VENDOR-PART PENDING (EPS-UpdateApply.ps1 Invoke-EpsVendorPendingStep): the record in eps.Setting 'update.vendor-pending'
function Read-EpsVendorPending {
    # the kept record (JSON) or $null; an empty / unreadable value = nothing pending
    param([Parameter(Mandatory)][string]$ConnectionString)
    $v = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsVendorPendingName } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')"
    if (-not $v.Trim()) { return $null }
    try { $v | ConvertFrom-Json -ErrorAction Stop } catch { $null }
}
function Save-EpsVendorPending {
    # -Record $null = cleared (the row is emptied, as update.prune-pending)
    param([Parameter(Mandatory)][string]$ConnectionString, [AllowNull()]$Record)
    $val = if ($null -eq $Record) { '' } else { $Record | ConvertTo-Json -Compress -Depth 4 }
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsVendorPendingName; v = $val } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');" | Out-Null
}
function Get-EpsVendorPullOnResult {
    # the apply's -VendorPull OnResult: a part still to come for the version built is remembered, anything else clears the record
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    $cs = $ConnectionString; $lg = $Log; $maxH = $script:EpsVendorPendingMaxHours
    { param($vp, $ver)
        $old = try { Read-EpsVendorPending -ConnectionString $cs } catch { $null }
        $rec = ConvertTo-EpsVendorPending -Version "$ver" -Result $vp -Existing $old
        Save-EpsVendorPending -ConnectionString $cs -Record $rec
        if ($rec) { & $lg 'Warning' "vendor part pending (VENDOR-ONLY-PART-1): $ver - $($vp.State); asked again at the next update runs on $ver (at most $maxH h)" }
    }.GetNewClosure()
}
function Get-EpsPruneProofDecision {
    <#
      PURE. SEC-LANE-1 (owner via Invardia 2026-11-14: "when swap works we remove old" = a job has SUCCEEDED on the new image;
      the config read-back is not enough): -Pending = the stored 'update.prune-pending' ({ version; fromVersion; swappedUtc })
      or empty; -ProofRuns = how many runs of any job SUCCEEDED, started after the swap; -UpdateRunning. @{ Start; Reason }:
      start when a swap waits, at least one run proved the new image and no update runs now. 2.1.141 (owner 2026-12-16: no hour
      limits for security updates): the 24 h below only clears a stale CLEAN-UP mark - it never limits, holds or ends an update.
    #>
    param([AllowEmptyString()][string]$Pending, [int]$ProofRuns = 0, [bool]$UpdateRunning = $false,
          # review: the version this install RUNS (a newer update since the swap = the mark is stale: cleared, nothing deleted),
          # runs that started BEFORE the swap and still run (their image must stay), and now (the mark ends after 24 h)
          [string]$RunningVersion = '', [int]$OldRunning = 0, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not "$Pending".Trim()) { return @{ Start = $false; Reason = 'no image-only swap waits for its proof' } }
    $p = try { "$Pending" | ConvertFrom-Json } catch { $null }
    $sw = Get-EpsPruneSwappedUtc -Pending $Pending
    if (-not $p -or -not "$($p.version)" -or -not $sw) { return @{ Start = $false; Stale = $true; Reason = 'the waiting swap cannot be read - cleared' } }
    if ($RunningVersion -and "$($p.version)" -ne $RunningVersion) { return @{ Start = $false; Stale = $true; Reason = "the waiting swap is to $($p.version), this install runs $RunningVersion - cleared, nothing deleted (its update keeps its own previous images)" } }
    if (($NowUtc.ToUniversalTime() - $sw).TotalHours -ge 24) { return @{ Start = $false; Stale = $true; Reason = "clean-up only: the mark that keeps the previous images of $($p.version) until a job succeeds on it is older than 24 h - cleared; the previous images stay until a later update's clean-up (no time limit on any update)" } }
    if ($UpdateRunning) { return @{ Start = $false; Reason = 'an update runs now' } }
    if ($OldRunning -gt 0) { return @{ Start = $false; Reason = "$OldRunning run(s) that started before the swap still run on the previous image - it stays until they end" } }
    if ($ProofRuns -lt 1) { return @{ Start = $false; Reason = "the swap to $($p.version) waits for a job to succeed on the new image" } }
    @{ Start = $true; Reason = "$ProofRuns run(s) succeeded on $($p.version) since the swap - the previous images ($($p.fromVersion)) can go" }
}

function Get-EpsPruneSwappedUtc {
    # PURE. The mark's swappedUtc as UTC, read from the JSON TEXT (ConvertFrom-Json would turn it into a local DateTime); $null
    param([AllowEmptyString()][string]$Pending)
    $m = [regex]::Match("$Pending", '"swappedUtc"\s*:\s*"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)"')
    if (-not $m.Success) { return $null }
    [datetime]::ParseExact($m.Groups[1].Value, "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')
}
# the runs that PROVE an image (real work - not the tick or the support jobs, which succeed on almost anything) and the runs
# from before the swap that still run (both read by the tick and by the update job)
$script:EpsPruneProofSql = "SELECT COUNT(*) FROM eps.Run WHERE Job NOT IN (N'Update', N'Tick', N'Support', N'SupportRead', N'DbInit') AND Status = N'Succeeded' AND StartedAtUtc > @s"
$script:EpsPruneOldRunningSql = "SELECT COUNT(*) FROM eps.Run WHERE Job NOT IN (N'Update', N'Tick') AND Status = N'Running' AND StartedAtUtc <= @s AND StartedAtUtc > DATEADD(HOUR, -24, SYSUTCDATETIME())"

function Save-EpsReleaseRecord {
    <#
      IMAGE-PRUNE CONTRACT point 2 + 5 (2.1.12): the durable release record - what the current release runs and what the
      previous one ran - in eps.Setting 'update.release-record', written BEFORE the first image is deleted and READ BACK.
      Throws when it is not stored (the clean-up then deletes nothing).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Record)
    $v = $Record | ConvertTo-Json -Depth 6 -Compress
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsReleaseRecordSetting; v = $v } -Query @'
MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)'
WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');
'@ | Out-Null
    $back = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsReleaseRecordSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n'
    if ("$back" -ne $v) { throw 'the release record did not read back' }
}

function Sync-EpsUpdateHeadVersion {
    <#
      WORKER-UPD-2 (2.1.1): the version in update-head-check = the version that RUNS. The update job writes the version it
      started on, i.e. from BEFORE its apply, so after every night with an update the hybrid worker saw "the signed release
      of ring 0 is <new>, the install runs <old>" and waited another day - internal's worker stayed on 2.0.105 from
      2026-11-08 and never answered the AD delegation check (alignment gap, 2026-11-10). The TICK runs on the install's
      image every 5 minutes, so it corrects the version field when it differs (one UPDATE that matches nothing otherwise).
      Never fails the tick. Returns $true when it ran.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version)
    if ("$Version".Trim() -notmatch '^\d+\.\d+\.\d+(\.\d+)?$') { return $false }
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsUpdateHeadSetting; v = "$Version".Trim() } -Query @'
UPDATE eps.Setting SET Value = JSON_MODIFY(Value, '$.version', @v), UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (tick)'
WHERE Name = @n AND ISJSON(Value) = 1 AND ISNULL(JSON_VALUE(Value, '$.version'), N'') <> @v
'@ | Out-Null
    $true
}

# ~~the image-only version test (IMAGE-30MIN-1: a 4-part version on the same code = the short image-only path)~~
# DROPPED 2.1.141 (SHARED-METHOD-1 v2, re-walk 2026-12-14 point 1: every product retires its own image path): the security
# image swap is the shared image-update job's alone (EPS-ImageUpdate.ps1); a four-part version is never treated apart here

# ---- ~~SEC-PATCH-PIPELINE-1 G3/G5: the SHORT image-only mode of the update job (EPS_UPDATE_MODE=ImageOnly), its claim
# (the claim SQL and its request) and its running-count SQL~~ DROPPED 2.1.141
# (SHARED-METHOD-1 v2): the shared image-update job swaps images; the update job installs released versions only.
# Kept: the run-row guard below (a short-mode row from an older version still reads as such until it ends).
$script:EpsUpdateGuardHours = 6      # a crashed normal run never blocks the job-side guard longer than this (the tick's overlap guard is unchanged)

$script:EpsShortRunScope = '{"imageOnly":true}'   # 2.1.75 review L1: a short-mode run row is marked AT INSERT (eps.Run Scope)
function Get-EpsUpdateRunInsertSql {
    <#
      PURE. The update job's own run row, written only when it may run (2.1.74, the update job runs up to 2 executions so
      an image-only swap never waits for a normal update): @img = 1 (the short mode) always gets its row - its claim
      decides; a normal run gets its row only while no other NORMAL update run runs; a direct start without a queue
      message (@direct = 1, e.g. a duplicate start) only while NO update run runs at all. 0 rows = this execution ends.
      2.1.75 (review L1): "normal" is the ROW's kind, set AT INSERT - a short-mode row carries Scope '{"imageOnly":true}'
      from its first moment; every other update row is normal for its whole life, also when it later takes the image-only
      claim (Mode ImageOnly) or the update hold (Scope '{"updateHold":true}'). Mode is never used for this guard.
      Round 8 X1 (b): -Force = a FORCED run's row (from the tick's Force-mode message) - always written, as a normal row: the run
      itself then asks ARM whether another update execution is active before it takes the order (Get-EpsForceOtherUpdateRuns),
      so a dead Running row never keeps the order out.
    #>
    param([switch]$Force)
    $sc = $script:EpsShortRunScope; $h = [int]$script:EpsUpdateGuardHours
    if ($Force) { return "INSERT INTO eps.Run (RunId, Job, Mode, Scope) VALUES (@id, N'Update', N'Preview', NULL)" }
    @"
INSERT INTO eps.Run (RunId, Job, Mode, Scope) SELECT @id, N'Update', N'Preview', CASE WHEN @img = 1 THEN N'$sc' ELSE NULL END
WHERE @img = 1 OR NOT EXISTS (SELECT 1 FROM eps.Run o WITH (UPDLOCK, HOLDLOCK) WHERE o.Job = N'Update' AND o.Status = N'Running' AND o.EndedAtUtc IS NULL AND o.StartedAtUtc > DATEADD(HOUR, -$h, SYSUTCDATETIME()) AND (@direct = 1 OR ISNULL(o.Scope, N'') <> N'$sc'))
"@
}

# ---- 2.1.75 review M1: the short swap never undoes a concurrent normal update, provably. Two marks in eps.Setting (the
# engine identity, as the other update marks): 'update.rolling' = a NORMAL update is changing components (from before its
# database step to its last read-back), 'update.swapping' = a short swap is PATCHing (refreshed before each PATCH). Each
# side WRITES its own mark first and THEN reads the other's (one committed statement each): so the two can never both see
# "free" - a normal update that finds the swap mark WAITS until it is gone (the short roll takes minutes), and a short
# swap that finds the rolling mark (before its first PATCH or before ANY later one) STOPS, said "a normal update is
# rolling" - the next 15-minute check starts it again. A mark older than its bound is a crashed run's and ignored.
# 2.1.141 (SHARED-METHOD-1): the short swap side is gone - EPS writes no 'update.swapping' mark any more; the normal side still
# waits while one an older version left is fresh, so a version change never moves components next to a running old swap.
$script:EpsRollMarks = @{ normal = 'update.rolling'; short = 'update.swapping'; StaleMinutes = @{ normal = 120; short = 10 }; WaitSeconds = 900; PollSeconds = 5 }
$script:EpsNormalRollingText = 'a normal update is rolling'   # the stop's words - the tick's retry matches them (EPS-Scheduler)

function Test-EpsRollMarkFresh {
    <# PURE. A roll mark's value { runId; atUtc } is fresh = set and its atUtc within -StaleMinutes of -NowUtc. #>
    param([AllowEmptyString()][AllowNull()][string]$Value, [int]$StaleMinutes = 10, [datetime]$NowUtc = [datetime]::UtcNow)
    $m = [regex]::Match("$Value", '"atUtc"\s*:\s*"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)"')
    if (-not $m.Success) { return $false }
    $at = [datetime]::ParseExact($m.Groups[1].Value, "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')
    $age = ($NowUtc.ToUniversalTime() - $at).TotalMinutes
    $age -lt $StaleMinutes -and $age -gt -5
}

function New-EpsRollGuard {
    <#
      The roll guard Invoke-EpsUpdateApply -RollGuard takes: @{ Role; SetMine { param([bool]$on) }; OtherActive { } -> bool }.
      -Role normal (a normal update - since 2.1.141 the ONLY role the update job uses). ~~the short role (an image-only swap)~~:
      its swap mark is no longer written by EPS (the short mode is gone, SHARED-METHOD-1, 2.1.141); 'short' stays a valid
      value only so the normal side still reads a fresh swap mark an older version left (and the offline suites can play
      that side). A failed read: the short side counts the other as active, the NORMAL side as not (it goes on; its final
      read-back re-rolls anything not on its version). SetMine throws on a failure (the caller decides).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('normal', 'short')][string]$Role, $RunId)
    $cs = $ConnectionString; $mine = $script:EpsRollMarks[$Role]; $otherRole = if ($Role -eq 'normal') { 'short' } else { 'normal' }
    $other = $script:EpsRollMarks[$otherRole]; $stale = [int]$script:EpsRollMarks.StaleMinutes[$otherRole]; $rid = "$RunId"; $isShort = ($Role -eq 'short')
    @{ Role = $Role
       SetMine = { param([bool]$on)
            $v = if ($on) { [ordered]@{ runId = $rid; atUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } | ConvertTo-Json -Compress } else { '' }
            [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ n = $mine; v = $v } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');") }.GetNewClosure()
       # 2.1.138: hours since an image-update run without a start time was first seen by an update here (kept as eps.Setting
       # 'update.image-run-seen', as the marks); another name starts again at 0
       RunSeenHours = { param([string]$name)
            $old = try { "$(Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ n = 'update.image-run-seen' } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')" | ConvertFrom-Json } catch { $null }
            if ($old -and "$($old.run)" -ceq $name -and $old.atUtc) { return ([datetime]::UtcNow - ([datetime]$old.atUtc).ToUniversalTime()).TotalHours }
            $v = [ordered]@{ run = $name; atUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } | ConvertTo-Json -Compress
            [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ n = 'update.image-run-seen'; v = $v } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');")
            0 }.GetNewClosure()
       OtherActive = {
            try { Test-EpsRollMarkFresh -Value "$(Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ n = $other } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')" -StaleMinutes $stale }
            catch { $isShort } }.GetNewClosure() }
}

# ~~the short mode licence read (the short mode's stored-licence read)~~ DROPPED 2.1.141 (SHARED-METHOD-1 v2)

# ---- 2.1.108 WEBAPP-HEALTH-SIGNAL-1 (framework HEARTBEAT-FIELDS WebApp): the web app's restarts in the last hour / 24 h, its
# failed health probes in the last hour and the last restart's time and reason, from the web app's own system log in the
# install's Log Analytics - read by the update job as the updater identity (the Contributor on the resource group it already
# holds; the never-started check reads the same log). No new right. Stored as eps.UplinkState 'webapp.health'; the heartbeat
# sends it. A read that fails stores nothing (the block ages out after 6 h, never a guess).
$script:EpsWebAppHealthName = 'webapp.health'
# 2.1.138 (internal 2026-12-15: 4 failed probes and no restart in an hour with two starts - the web app's health was shown red, wrongly): the
# platform probes the web app about 5 s after its container started, and the app listens 10 to 20 s after it. Such a failure is the start, not
# a fault. Red is from 3 in an hour, so with an app that starts on demand two visits were enough.
$script:EpsWebStartGraceSeconds = 60
function Get-EpsWebProbeFailureCount {
    <# PURE. The failed probes of the last hour that say something is wrong. -Events: @{ At (UTC); Kind start | probe | end; Key (the
       replica, else the revision); ByReplica; N; Answered (the app answered the probe, with an error) }. NOT counted: a failure at most
       EpsWebStartGraceSeconds after the FIRST container start of its replica - unless that replica still fails right after it (the platform asks every 10 s), or its
       container ended inside that time: then it never got going, and everything counts. A failure the app itself answered always counts:
       it listens already. A failure with no start in the log counts. #>
    param([object[]]$Events = @(), [datetime]$NowUtc = [datetime]::UtcNow, [int]$GraceSeconds = $script:EpsWebStartGraceSeconds)
    $sum = 0
    foreach ($g in @($Events | Where-Object { $_ } | Group-Object { "$($_.Key)" })) {
        $ev = @($g.Group | Sort-Object { $_.At }); $starts = @($ev | Where-Object Kind -eq 'start')
        # one replica starts once (a later start of its container is a restart: no grace); without the replica's name the revision's starts are
        # the replicas', each with its own grace
        if ($starts.Count -and $starts[0].ByReplica) { $starts = @($starts[0]) }
        foreach ($p in @($ev | Where-Object Kind -eq 'probe')) {
            if (($NowUtc - $p.At).TotalHours -gt 1) { continue }
            $s = @($starts | Where-Object { $_.At -le $p.At } | Select-Object -Last 1)[0]; $free = $false
            if ($s -and -not $p.Answered -and ($p.At - $s.At).TotalSeconds -le $GraceSeconds) {
                $till = $s.At.AddSeconds($GraceSeconds); $next = @($starts | Where-Object { $_.At -gt $s.At } | Select-Object -First 1)[0]
                $late = @($ev | Where-Object { $_.Kind -eq 'probe' -and $_.At -gt $till -and $_.At -le $till.AddSeconds(25) -and (-not $next -or $_.At -lt $next.At) })
                $ended = @($ev | Where-Object { $_.Kind -eq 'end' -and $_.At -ge $s.At -and $_.At -le $till })
                $free = -not $late.Count -and -not $ended.Count
            }
            if (-not $free) { $sum += [int]$p.N }
        }
    }
    $sum
}

function ConvertTo-EpsWebAppHealth {    <# PURE. -Rows: the system log rows of the web app (TimeGenerated, Reason_s, RevisionName_s, Log_s, Count_d) of the last
       24 h; -LatestRevision: the app's latest revision. A restart = a container of the app terminated: its reason from the
       log text (ProbeFailure = probe-failed, OOMKilled = oom), an older revision's container = deploy (the update rolled a new
       revision), another non-zero exit code = crash, no exit code = unknown. A stop with exit code 0 or 143 in the latest
       revision is the app scaling in (on demand) - not a restart. probeFailures1h = the ProbeFailed rows of the last hour
       (their Count_d), without those of a normal start (Get-EpsWebProbeFailureCount). Returns the block in Invardia's shape. #>
    param([object[]]$Rows = @(), [string]$LatestRevision = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $now = $NowUtc.ToUniversalTime()
    $r1 = 0; $r24 = 0; $last = $null; $lastWhy = $null; $pe = [System.Collections.Generic.List[object]]::new()
    foreach ($x in @($Rows)) {
        if (-not $x) { continue }
        $at = [datetime]::MinValue
        if ($x.TimeGenerated -is [datetime]) { $at = $x.TimeGenerated.ToUniversalTime() }
        elseif (-not [datetime]::TryParse("$($x.TimeGenerated)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$at)) { continue }
        $age = ($now - $at).TotalHours
        if ($age -lt 0 -or $age -gt 24) { continue }
        $why = "$($x.Reason_s)"; $txt = "$($x.Log_s)"
        $key = "$($x.ReplicaName_s)".Trim(); $byRep = [bool]$key; if (-not $key) { $key = "$($x.RevisionName_s)" }
        if ($why -match '^(?i)ContainerStarted$') { $pe.Add([pscustomobject]@{ At = $at; Kind = 'start'; Key = $key; ByReplica = $byRep; N = 0; Answered = $false }); continue }
        if ($why -match '^(?i)Probe(Failed|Failure)$') {
            if ($age -le 1.1) { $n = 1; $cd = 0.0; if ([double]::TryParse("$($x.Count_d)", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$cd) -and $cd -ge 1) { $n = [int][math]::Min($cd, 10000) }; $pe.Add([pscustomobject]@{ At = $at; Kind = 'probe'; Key = $key; ByReplica = $byRep; N = $n; Answered = [bool]($txt -match '(?i)status ?code') }) }
            continue
        }
        if ($why -notmatch '^(?i)ContainerTerminated$') { continue }
        $pe.Add([pscustomobject]@{ At = $at; Kind = 'end'; Key = $key; ByReplica = $byRep; N = 0; Answered = $false })
        $code = if ($txt -match "(?i)exit code '?(-?\d+)'?") { [int]$Matches[1] } else { $null }
        $rev = "$($x.RevisionName_s)"
        $kind = if ($txt -match '(?i)ProbeFailure|probe') { 'probe-failed' }
                elseif ($txt -match '(?i)OOMKilled|out of memory') { 'oom' }
                elseif ($null -ne $code -and $code -notin 0, 143) { 'crash' }   # 2.1.108 review: a non-zero exit is a crash, also on an older revision
                elseif ($null -ne $code -and $LatestRevision -and $rev -and $rev -ne $LatestRevision) { 'deploy' }   # an older revision stopped cleanly (0 / 143) = the update's roll
                elseif ($null -ne $code) { $null }   # 0 / 143 on the latest revision: scaled in, not a restart
                else { 'unknown' }
        if (-not $kind) { continue }
        $r24++; if ($age -le 1) { $r1++ }
        if (-not $last -or $at -gt $last) { $last = $at; $lastWhy = $kind }
    }
    $p1 = Get-EpsWebProbeFailureCount -Events @($pe) -NowUtc $now
    [ordered]@{ restarts1h = [math]::Min($r1, 10000); restarts24h = [math]::Min($r24, 10000); probeFailures1h = [math]::Min($p1, 10000)
                lastRestartUtc = $(if ($last) { $last.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } else { $null })
                lastRestartReason = $lastWhy; readUtc = $now.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
}

function Get-EpsWebAppHealthFact {
    <# The web app's system log read as the updater (the caller set its token): ARM the app -> its environment -> the
       environment's Log Analytics workspace -> ONE query of the last 24 h. NEVER throws: @{ Fact (the block or $null); Reason }. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$WebApp = 'ca-eps-web', [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        if ($WebApp -notmatch '^[a-z0-9-]{1,32}$') { return @{ Fact = $null; Reason = 'no web app name' } }
        $api = if ($script:EpsApi -and "$($script:EpsApi.aca)") { "$($script:EpsApi.aca)" } else { '2025-01-01' }
        $app = Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps/$WebApp" -ApiVersion $api
        $envId = "$($app.properties.managedEnvironmentId)"; if (-not $envId) { $envId = "$($app.properties.environmentId)" }
        if (-not $envId) { return @{ Fact = $null; Reason = 'the web app names no environment' } }
        $en = Invoke-EpsArm -Path $envId -ApiVersion $api
        $cid = "$($en.properties.appLogsConfiguration.logAnalyticsConfiguration.customerId)".Trim()
        if (-not $cid) { return @{ Fact = $null; Reason = 'the web app sends its logs to no Log Analytics workspace' } }
        $q = "ContainerAppSystemLogs_CL | where TimeGenerated > ago(24h) and ContainerAppName_s == '$WebApp' and Reason_s in~ ('ContainerTerminated', 'ProbeFailed', 'ProbeFailure', 'ContainerStarted') | project TimeGenerated, Reason_s, RevisionName_s, ReplicaName_s = column_ifexists('ReplicaName_s', ''), Log_s, Count_d | take 5000"
        $r = Invoke-EpsLaQuery -WorkspaceId $cid -Query $q -Timespan 'P1D'
        if (-not $r.Ok) { return @{ Fact = $null; Reason = "the web app's log could not be read: $((("$($r.Error)") -split "`n")[0])" } }
        $f = ConvertTo-EpsWebAppHealth -Rows @($r.Rows) -LatestRevision "$($app.properties.latestRevisionName)" -NowUtc $NowUtc
        @{ Fact = $f; Reason = "restarts $($f.restarts1h) in the last hour, $($f.restarts24h) in 24 h, failed health probes $($f.probeFailures1h) in the last hour$(if ($f.lastRestartReason) { ", last restart $($f.lastRestartUtc) ($($f.lastRestartReason))" })" }
    } catch { @{ Fact = $null; Reason = "not read ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
}

function Save-EpsRunningImagesState {
    <# SEC-LANE-1 point 9: one read of what every job and the web app RUN now -> eps.UplinkState 'update.runningImages' (the
       uplink's closed shape is built from it, unchanged). As the updater identity (-TokenProvider). Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$TokenProvider, [scriptblock]$Log = { param($l, $m) },
          # SHARED-IMAGE-JOB-MERGE-1 (d) (2.1.123): the install key, so the shared image-update job's fields are read with the same
          # key (Save-EpsImageUpdateState - they are merged over these entries, never replacing them)
          [AllowEmptyString()][AllowNull()][string]$InstallKey = '')
    if (-not (Get-Command Get-EpsRunningImagesFact -ErrorAction SilentlyContinue)) { return }
    $s = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $TokenProvider
    try { $ri = Get-EpsRunningImagesFact -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $s }
    & $Log $(if ($ri.Ok) { 'Info' } else { 'Warning' }) "running images (SEC-LANE-1): $($ri.Reason)"
    # 2.1.118 (review D Low, JOB-RUN-LIMIT): the timer jobs' run limits from the SAME job list -> eps.UplinkState
    # 'update.runLimits' { "<job>": seconds, readUtc } - the setup record's run-limits control is measured from it
    if ($ri.RunLimits -and @($ri.RunLimits.Keys).Count) {
        try {
            $rlj = [ordered]@{}; foreach ($k in @($ri.RunLimits.Keys)) { $rlj["$k"] = [int]$ri.RunLimits[$k] }
            $rlj.readUtc = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = (ConvertTo-Json -InputObject $rlj -Compress) } -Query "MERGE eps.UplinkState AS d USING (SELECT N'update.runLimits' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'update.runLimits', @v);" | Out-Null
        } catch { & $Log 'Warning' "run limits: not stored: $($_.Exception.Message)" }
    }
    if (-not $ri.Ok) { return }
    try {
        # eps.UplinkState.Value holds 4000 characters: the items that fit (in order) - never a cut-off JSON
        $its = @($ri.Items); $js = ConvertTo-Json -InputObject $its -Depth 4 -Compress
        while ($its.Count -gt 1 -and $js.Length -gt 4000) { $its = @($its[0..($its.Count - 2)]); $js = ConvertTo-Json -InputObject $its -Depth 4 -Compress }
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $js } -Query "MERGE eps.UplinkState AS d USING (SELECT N'update.runningImages' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'update.runningImages', @v);" | Out-Null
    } catch { & $Log 'Warning' "running images: not stored: $($_.Exception.Message)" }
    # 2.1.131 HEARTBEAT-FIELDS v10: digest -> source commit (the OCI revision label of the same read) -> eps.UplinkState
    # 'update.runningCommits'; written on every good read ({} = no image names its commit), so a stale commit never outlives its image
    try {
        $cmj = ConvertTo-Json -InputObject $(if ($ri.Commits) { $ri.Commits } else { [ordered]@{} }) -Depth 2 -Compress
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $cmj } -Query "MERGE eps.UplinkState AS d USING (SELECT N'update.runningCommits' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'update.runningCommits', @v);" | Out-Null
    } catch { & $Log 'Warning' "running image commits: not stored: $($_.Exception.Message)" }
    # SHARED-IMAGE-JOB-MERGE-1 (d) (2.1.123): the shared image-update job's heartbeat fields over THESE entries (baseRepo /
    # baseDigest added by digest, imageUpdate*) -> eps.UplinkState 'update.imageUpdate'; only inside the Azure job; never throws
    if (Get-Command Save-EpsImageUpdateState -ErrorAction SilentlyContinue) { Save-EpsImageUpdateState -ConnectionString $ConnectionString -TokenProvider $TokenProvider -Existing @($ri.Items) -InstallKey "$InstallKey" -Log $Log }
}

function Get-EpsEnrollmentSecretRemoval {
    <#
      PURE. UPLINK-ENROL (2.1.92): the update job as ARM read it -> the PATCH body that removes the enrollment job secret
      (configuration.secrets without it) and every env entry that references it (template), or $null when the job holds
      neither. -OtherSecrets: the values of the job's OTHER secrets (an ARM read carries no values - a PATCH of the list must
      send them; listSecrets). -> @{ Body; Removed (names) } | $null.
    #>
    param([Parameter(Mandatory)]$Job, [string]$SecretName = 'eps-enrollment-key', [object[]]$OtherSecrets = @())
    $c = $Job.properties.configuration | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30 -AsHashtable
    $t = $Job.properties.template | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30 -AsHashtable
    if (-not $c -or -not $t) { return $null }
    $names = @(@($c.secrets) | Where-Object { $_ } | ForEach-Object { "$($_.name)" })
    $refs = 0
    foreach ($ct in @($t.containers)) { $refs += @(@($ct.env) | Where-Object { $_ -and "$($_.secretRef)" -eq $SecretName }).Count }
    if ($names -notcontains $SecretName -and -not $refs) { return $null }
    foreach ($ct in @($t.containers)) { if ($ct.env) { $ct.env = @(@($ct.env) | Where-Object { $_ -and "$($_.secretRef)" -ne $SecretName }) } }
    $keep = @($names | Where-Object { $_ -ne $SecretName })
    $c.secrets = @(foreach ($k in $keep) { $v = @($OtherSecrets | Where-Object { "$($_.name)" -eq $k })[0]; if ($v) { [ordered]@{ name = $k; value = "$($v.value)" } } })
    if (@($c.secrets).Count -ne $keep.Count) { return $null }   # another secret's value is not known: never PATCH it away
    @{ Body = @{ properties = @{ configuration = $c; template = $t } }; Removed = @($SecretName) }
}

function Invoke-EpsEnrollmentFromJobSecret {
    <#
      UPLINK-ENROL (framework §8.6; Invardia's ruling 2026-12-05 "the UPDATER claims"): the update job's run with an enrollment
      key (EPS_ENROLLMENT_KEY from the job SECRET the install put there): claim (Invoke-EpsEnrollmentClaim), the new install
      key written to the install's Key Vault (-WriteSecret 'uplink-key') before anything uses it, then - in finally, also
      after a failed claim - the job secret removed (-Remove, default Remove-EpsEnrollmentJobSecret as -TokenProvider) and the
      key dropped from this process. No key = nothing ($null Key). A check-only run, or one without the updater identity,
      leaves the secret for a run that can write. Never throws; never logs a key. @{ Ran; Action; Key }.
    #>
    param([scriptblock]$Http, [scriptblock]$WriteSecret, [scriptblock]$TokenProvider, [switch]$CheckOnly, [scriptblock]$Log = { param($l, $m) },
          [string]$EnrollmentKey = $env:EPS_ENROLLMENT_KEY, [string]$TenantId = $env:EPS_TENANT_ID, [string]$SubscriptionId = $env:EPS_SUBSCRIPTION_ID, [scriptblock]$Remove)
    if (-not "$EnrollmentKey".Trim()) { return @{ Ran = $false; Action = 'none'; Key = '' } }
    if ($CheckOnly -or -not $TokenProvider) { & $Log 'Warning' 'enrollment: this run cannot write the install''s Key Vault (check only, or no updater identity) - the enrollment key waits for the next update run'; return @{ Ran = $false; Action = 'none'; Key = '' } }
    if (-not $Remove) { $Remove = { $s0 = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $TokenProvider; try { Remove-EpsEnrollmentJobSecret } finally { $global:EPS_TokenProvider = $s0 } }.GetNewClosure() }
    $res = @{ Ran = $true; Action = 'retry'; Key = '' }
    try {
        $cl = Invoke-EpsEnrollmentClaim -Http $Http -EnrollmentKey "$EnrollmentKey" -TenantId $TenantId -SubscriptionId $SubscriptionId -SetKey { param($k) & $WriteSecret 'uplink-key' $k }
        $res.Action = "$($cl.action)"; $res.Key = "$($cl.key)"
        & $Log $(if ($cl.action -eq 'claimed') { 'Info' } else { 'Warning' }) "enrollment: $($cl.action) - $($cl.message)"
    } catch { & $Log 'Warning' "enrollment: the claim failed ($((("$($_.Exception.Message)") -split "`n")[0] -replace [regex]::Escape("$EnrollmentKey"), 'ek-***'))" }
    finally {
        $rr = try { & $Remove } catch { @{ Ok = $false; Reason = 'the enrollment secret could not be removed - the next run tries again' } }
        & $Log $(if ($rr.Ok) { 'Info' } else { 'Warning' }) "enrollment: $($rr.Reason)"
        $env:EPS_ENROLLMENT_KEY = $null
    }
    $res
}

function ConvertTo-EpsImagePruneFact {
    <# PURE. TELEMETRY-SAME-1 (2.1.92): an image clean-up's result (Invoke-EpsImagePruneAfterUpdate: Ok, Off, Deleted, Table) ->
       the stored record the heartbeat sends as Update.imagePrune { done; deleted; atUtc; version; repos[] }. The switch off
       (nothing tried) or no result = $null (nothing stored - the last real clean-up stays the one reported). #>
    param($Prune, [string]$Version, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $Prune -or $Prune.Off) { return $null }
    $repos = @(foreach ($r in @($Prune.Table)) { if ($r -and "$($r.repo)") { [ordered]@{ repo = "$($r.repo)"; before = [int]$r.before; kept = [int]$r.kept; children = [int]$r.children; deleted = [int]$r.deleted; left = [int]$r.left; failed = [int]$r.failed } } })
    [ordered]@{ done = [bool]$Prune.Ok; deleted = [int]$Prune.Deleted; atUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); version = "$Version"; repos = @($repos | Select-Object -First 20) }
}

function Save-EpsImagePruneState {
    <# TELEMETRY-SAME-1 (2.1.92): the last clean-up -> eps.UplinkState 'update.imagePrune' (the heartbeat's Update.imagePrune).
       Never throws; nothing to store = nothing written. #>
    param([Parameter(Mandatory)][string]$ConnectionString, $Prune, [string]$Version, [scriptblock]$Log = { param($l, $m) })
    $f = ConvertTo-EpsImagePruneFact -Prune $Prune -Version $Version
    if (-not $f) { return }
    try {
        $js = ConvertTo-Json -InputObject $f -Depth 4 -Compress
        # eps.UplinkState.Value holds 4000 characters: drop repos from the end until it fits - never a cut-off JSON
        while ($js.Length -gt 4000 -and @($f.repos).Count) { $f.repos = @(@($f.repos) | Select-Object -First (@($f.repos).Count - 1)); $js = ConvertTo-Json -InputObject $f -Depth 4 -Compress }
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $js } -Query "MERGE eps.UplinkState AS d USING (SELECT N'update.imagePrune' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'update.imagePrune', @v);" | Out-Null
    } catch { & $Log 'Warning' "image clean-up: its totals were not stored for the heartbeat: $($_.Exception.Message)" }
}

function Complete-EpsSwapRevisions {
    <#
      SEC-PATCH-PIPELINE-1 point 6 (owner: "will an attacker see the new or old image if they try to attack?"): the LAST step
      of BOTH paths after a swap was tried (the roll began: -Applied.Step apply / health / wait / done): Invoke-EpsRevisionConverge
      as the updater identity (-TokenProvider), its read-back stored as eps.UplinkState 'update.revisions' (the heartbeat's
      soft Update.revisions; a failed read stores nothing). Not proven = the update is FAILED at 'health' with the reason
      (never an old image answering silently; ROLL-RETRY-1 runs the roll again). Returns the (possibly changed) result.
      2.1.75 re-review N1 + B M2: a step 'wait' (a short swap stopped because a normal update is rolling, or a normal
      update that waited one out) and a stop before the roll read and change nothing. Every other result converges - also a
      re-run that PATCHed nothing (its components already on the image, but the first run's revision may never have become
      ready). The marks keep another roll out meanwhile. The latest revision must run the
      swap's image (-Applied.Image). -Converge { param($image) } is the test seam.
      2.1.76 (2.1.75 re-review A L1): -RollGuard = the guard the apply ran with (Hold = $true): the step runs INSIDE this
      run's roll mark (the apply leaves it set, Held), the mark's time is refreshed at every wait for a new revision, and it
      is cleared here at the end - whatever the result. So no other roll PATCHes an app while this run checks its revisions
      (before, both marks were cleared in the apply's finally and the check ran outside them: a normal update could move
      the web app meanwhile and the short run reported a false failure at 'health'). What keeps ANOTHER run's new revision
      safe is still the verdict rule (Get-EpsRevisionVerdict: nothing while the latest revision is not ready; only
      revisions older than a ready latest one are deactivated, never the latest).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$TokenProvider, $Applied, [scriptblock]$Log = { param($l, $m) }, [scriptblock]$Converge,
          [hashtable]$RollGuard = $null, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    try { Complete-EpsSwapRevisionsCore -ConnectionString $ConnectionString -TokenProvider $TokenProvider -Applied $Applied -Log $Log -Converge $Converge -RollGuard $RollGuard -Sleep $Sleep }
    finally { Clear-EpsHeldRollMark -RollGuard $RollGuard -Log $Log }
}

function Clear-EpsHeldRollMark {
    <# 2.1.76 (re-review A L1): clears a roll mark the apply left set for the revision step (-RollGuard Held) - once: Held
       goes off first. A guard not held = nothing. Never throws (a mark not cleared runs out on its own). #>
    param([hashtable]$RollGuard, [scriptblock]$Log = { param($l, $m) })
    if (-not ($RollGuard -and $RollGuard.Held)) { return }
    $RollGuard.Held = $false
    try { & $RollGuard.SetMine $false } catch { & $Log 'Warning' "roll guard: the mark could not be cleared ($((("$($_.Exception.Message)") -split "`n")[0])) - it runs out on its own" }
}

function Complete-EpsSwapRevisionsCore {
    <# The body of Complete-EpsSwapRevisions (above); the caller clears the roll mark after it. -Sleep = the wait (test seam). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$TokenProvider, $Applied, [scriptblock]$Log = { param($l, $m) }, [scriptblock]$Converge,
          [hashtable]$RollGuard = $null, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    # 2.1.75 re-review B M2: EVERY result that reached the roll converges - also a ROLL-RETRY re-run that PATCHed nothing
    # because every component already reads back on the new image (the first run's new revision may never have become
    # ready, so the OLD one still answers). Only 'wait' (stopped by the other kind's mark) and a stop before the roll skip
    # it; the two marks keep a second roll from running meanwhile. No image to check against = the result is not proven
    if (-not $Applied -or "$($Applied.Step)" -notin 'apply', 'health', 'done') { return $Applied }
    if (-not "$($Applied.Image)") {
        $r0 = @{}; foreach ($k in @($Applied.Keys)) { $r0[$k] = $Applied[$k] }
        if ($r0.Ok) { $r0.Ok = $false; $r0.Step = 'health'; $r0.Reason = 'the swap is in, but the image it swapped to is not known - the revisions could not be checked' }
        return $r0
    }
    if (-not $Converge -and -not (Get-Command Invoke-EpsRevisionConverge -ErrorAction SilentlyContinue)) { return $Applied }
    # reviewer T L1: before the check starts, the mark's time is refreshed once (the update job's own PATCH may have waited
    # minutes since its last refresh), then after every wait below
    if ($RollGuard -and $RollGuard.Held) { try { & $RollGuard.SetMine $true } catch { } }
    $s = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $TokenProvider
    # A L1: while a new revision is waited for (at most 10 min), this run's mark is kept fresh (the short mark's bound is 10 min)
    $g = $RollGuard; $sl = $Sleep
    $markedWait = { param($sec) & $sl $sec; if ($g -and $g.Held) { try { & $g.SetMine $true } catch { } } }.GetNewClosure()
    try { $rv = if ($Converge) { & $Converge "$($Applied.Image)" } else { Invoke-EpsRevisionConverge -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -Log $Log -Image "$($Applied.Image)" -Sleep $markedWait } } finally { $global:EPS_TokenProvider = $s }
    & $Log $(if ($rv.Ok) { 'Info' } else { 'Warning' }) "revisions (nothing old answers): $($rv.Reason)"
    if ($rv.Fact) {
        try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = ($rv.Fact | ConvertTo-Json -Compress) } -Query "MERGE eps.UplinkState AS d USING (SELECT N'update.revisions' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'update.revisions', @v);" | Out-Null }
        catch { & $Log 'Warning' "revisions: the read-back was not stored: $($_.Exception.Message)" }
    }
    if ($rv.Ok) { return $Applied }
    $r = @{}; foreach ($k in @($Applied.Keys)) { $r[$k] = $Applied[$k] }
    if ($r.Ok) { $r.Ok = $false; $r.Step = 'health'; $r.Reason = "the swap is in, but $($rv.Reason)" }
    else { $r.Reason = "$($r.Reason); and $($rv.Reason)" }
    $r
}

# ~~the short mode secimg mark (the short mode's SECIMG-1 mark)~~ DROPPED 2.1.141 (SHARED-METHOD-1 v2)

# ~~the short image-only update (SEC-PATCH-PIPELINE-1 G3/G5: the update job's SHORT image-only mode)~~
# DROPPED 2.1.141 (SHARED-METHOD-1 v2, re-walk 2026-12-14 point 1: "every product adopts the shared image-update job ... and
# retires its own image path"): the shared image-update job (vendor/image-update, EPS-ImageUpdate.ps1) is the one image path

$script:EpsImageRetry = @{ MaxStarts = 3; LostMinutes = 30 }
function Get-EpsUpdateNowAlreadyDecision {
    <#
      PURE. 2.1.75 review L3 + M1: "already started" for an IMAGE PATCH (a 4-part version) by its OUTCOME, not by the start
      alone - so a short swap that failed, was stopped by a normal update, or whose message was refused / lost (an older
      update job that does not take EPS_UPDATE_MODE) is started again by the next 15-minute check, at most
      $script:EpsImageRetry.MaxStarts times per version. -Starts: the tick's starts of "update now for <v>"; -LastStartUtc:
      the newest one; -Runs: the update runs that started since it, NEWEST FIRST (Status, HeldReason); -UpdateRunning: an
      update runs now (a queued message waits behind it). A 3-part (code) version keeps the old rule: started once = done.
      @{ Already; Reason }.
    #>
    param([string]$Version, [int]$Starts = 0, $LastStartUtc, [object[]]$Runs = @(), [bool]$UpdateRunning = $false, [datetime]$NowUtc = [datetime]::UtcNow,
          # 2.1.158: 'Install new versions' is off - the nightly run takes no release then, so a start that was lost, or whose run died without an
          # outcome, is made again here (the same limits); a run that wrote its outcome is ROLL-RETRY-1's (Test-EpsLaneRetryReason)
          [switch]$LaneOff)
    $yes = { param($w) @{ Already = $true; Reason = $w } }; $no = { param($w) @{ Already = $false; Reason = $w } }
    if ($Starts -lt 1) { return (& $no 'not started yet') }
    $pv = $null
    if (-not ([version]::TryParse("$Version", [ref]$pv)) -or ($pv.Revision -lt 1 -and -not $LaneOff)) { return (& $yes 'started (a code release: once)') }
    if ($Starts -ge [int]$script:EpsImageRetry.MaxStarts) { return (& $yes "started $Starts times - the nightly run takes it now") }
    $rs = @($Runs | Where-Object { $_ })
    if (@($rs | Where-Object { "$($_.Status)" -eq 'Running' }).Count -or ($UpdateRunning -and -not $rs.Count)) { return (& $yes 'started - an update runs now') }
    if ($rs.Count) {
        $h = "$($rs[0].HeldReason)"; $st = "$($rs[0].Status)"
        if ($LaneOff -and $h.Contains($script:EpsLaneOffMark)) { return (& $yes 'started - its run wrote its outcome (the hourly retry looks at it)') }
        $rolling = if ($script:EpsNormalRollingText) { $script:EpsNormalRollingText } else { 'a normal update is rolling' }
        if ($h -like "*$rolling*") { return (& $no "the last try stopped because $rolling - started again") }
        if ($st -in 'Failed', 'PartlyFailed') { return (& $no "the last try did not install it ($st) - started again") }
        return (& $yes 'started - its run ended')
    }
    $last = if ($LastStartUtc -and $LastStartUtc -isnot [DBNull]) { [datetime]$LastStartUtc } else { $NowUtc }
    if (($NowUtc - $last).TotalMinutes -ge [int]$script:EpsImageRetry.LostMinutes) { return (& $no "no update run came of the start at $($last.ToString('HH:mm'))Z (its message was refused or lost) - started again") }
    & $yes 'started - its run has not begun yet'
}

# 2.1.150 SEC-15MIN-1 (owner 2026-12-17: "security updates runs every 15 min - it does not follow normal update flow"): a SECURITY
# release is taken at the next 15-minute check, never waiting for the nightly window; a feature release keeps the window.
function Test-EpsSecurityReleaseNotes {
    <# PURE. Do the release notes of a SIGNED manifest mark a security release? EVERY entry (a line that is not empty and not a
       heading) starts "Security:" - the security lane's notes ("- Security: ..."; owner 2026-12-14: a security update is never
       combined with a feature release, so a release that also names a feature or a fix waits for the window). Invardia's
       image-patch line ("Security update: Microsoft base image patch") is no code release of this product - the shared
       image-update job takes images - so it does not count here. #>
    param([AllowNull()][AllowEmptyString()][string]$Notes = '')
    $entries = @("$Notes" -split "`r?`n" | Where-Object { "$_".Trim() -and "$_".TrimStart() -notmatch '^#' })
    if (-not $entries.Count) { return $false }
    -not @($entries | Where-Object { "$_" -cnotmatch '^\s*(?:[-*]\s+)?Security:\s*\S' }).Count
}

function Get-EpsSecurityLaneDecision {
    <# PURE. 2.1.150 SEC-15MIN-1: the manifest of this install's ring (Get-EpsUpdateTarget / Get-EpsProUpdateTarget, verified) ->
       @{ Start; Feature; Version; Reason }. Start = it is 'available' (newer, not held, not a rollback), names the version the head
       names, is a three-part code version, its notes mark a security release, and no start was made for it yet. Feature = the
       manifest was read and it is not a security release: the nightly run takes it (the tick records that and reads it once).
       2.1.158 SECURITY-LANE-1: the signed lane counts as the notes do; -LaneOnly ('Install new versions' is off) = ONLY the signed lane counts. #>
    param($Target, [AllowEmptyString()][string]$HeadVersion = '', [bool]$AlreadyStarted = $false, [switch]$LaneOnly)
    $v = if ($Target) { "$($Target.Version)".Trim() } else { '' }
    $no = { param($why, [bool]$feat = $false) @{ Start = $false; Feature = $feat; Version = $v; Reason = "$why" } }
    if (-not $Target) { return (& $no 'the release could not be read - asked again at the next check') }
    if ("$($Target.State)" -ne 'available') { return (& $no "the release of this ring is not to be taken ($($Target.State)$(if ($Target.Reason) { ": $($Target.Reason)" }))") }
    if ($Target.Rollback) { return (& $no 'a rollback is never taken early') }
    if ("$HeadVersion".Trim() -and $v -cne "$HeadVersion".Trim()) { return (& $no "the signed release ($v) is not the version the head names ($HeadVersion)") }
    $signedLane = [bool]($Target.SecurityLane -is [bool] -and $Target.SecurityLane)
    if ($LaneOnly -and -not $signedLane) { return (& $no "$v is no signed security release: not installed while 'Install new versions' is off" $true) }
    $pv = $null
    if (-not [version]::TryParse($v, [ref]$pv) -or $pv.Revision -ge 0) { return (& $no "$v is no three-part code version: the nightly run takes it" $true) }
    if (-not $signedLane -and -not (Test-EpsSecurityReleaseNotes -Notes "$($Target.Notes)")) { return (& $no "$v is not a security release: the nightly run takes it" $true) }
    if ($AlreadyStarted) { return (& $no "an update was already started for $v") }
    @{ Start = $true; Feature = $false; Version = $v; Reason = "$v is a security release: taken at this 15-minute check, not in the nightly window" }
}

function Get-EpsUpdateExpediteDecision {
    <#
      PURE (UPD-03, 2.0.97; PIM's 15-minute expedite check). Invardia's head answer (Get-EpsUpdateHead) -> @{ Start;
      Version; Reason }. Start only when: HTTP 200, expedite.apply = 'now', the head's version is NEWER than the installed
      one, 'until' has not passed, and no "update now" start was made for that version before (-AlreadyStarted).
      'window' = the nightly run takes it. (~~IMAGE-30MIN-1: an image-only head started without a mark~~ - dropped 2.1.141,
      SHARED-METHOD-1 v2: the shared image-update job takes images.)
    #>
    param([AllowNull()][object]$Head, [string]$InstalledVersion = '', [bool]$AlreadyStarted = $false, [datetime]$NowUtc = [datetime]::UtcNow)
    $no = { param($why, $v) @{ Start = $false; Version = "$v"; Reason = "$why" } }
    if (-not $Head -or [int]$Head.Status -ne 200) { return (& $no "no answer to read$(if ($Head -and $Head.Reason) { ": $($Head.Reason)" })" '') }
    $v = "$($Head.Version)".Trim()
    # ~~IMAGE-30MIN-1: an IMAGE-ONLY release (a 4-part version on the same code) started the short image-only path at once,
    # without an "update now" mark~~ DROPPED 2.1.141 (SHARED-METHOD-1 v2): the shared image-update job takes Microsoft's image
    # itself (every 15 minutes); a four-part head is read like any other version here
    $a = $null; $b = $null
    $readable = [version]::TryParse($v, [ref]$a) -and [version]::TryParse("$InstalledVersion".Trim(), [ref]$b)
    if (-not $Head.Expedite) { return (& $no 'no "update now" for this install' $v) }
    if ("$($Head.Expedite.Apply)" -eq 'window') { return (& $no '"update now" within the agreed hours: the nightly run takes it' $v) }
    if ("$($Head.Expedite.Apply)" -ne 'now') { return (& $no 'an "update now" mark that cannot be read' $v) }
    if (-not $readable) { return (& $no 'a version that cannot be read' $v) }
    if ($a -le $b) { return (& $no "this install runs $InstalledVersion (the head is $v)" $v) }
    $u = "$($Head.Expedite.Until)".Trim()
    if ($u) {
        $until = [datetimeoffset]::MinValue
        if (-not [datetimeoffset]::TryParse($u, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$until)) { return (& $no "the mark's end ('$u') cannot be read" $v) }
        if ($NowUtc.ToUniversalTime() -gt $until.UtcDateTime) { return (& $no 'the "update now" mark has run out' $v) }
    }
    if ($AlreadyStarted) { return (& $no "an update was already started for $v by update now" $v) }
    $why = ("$($Head.Expedite.Reason)" -replace '\s+', ' ').Trim(); if ($why.Length -gt 200) { $why = $why.Substring(0, 197) + '...' }
    @{ Start = $true; Version = $v; Reason = $(if ($why) { $why } else { 'no reason given' }) }
}

function Invoke-EpsUpdateExpediteCheck {
    <#
      UPD-03 (Invardia review 2026-11-07, framework §8.18 "update now"): the TICK asks Invardia's head call once every 15
      minutes (the tick that runs in minutes 0-4, 15-19, 30-34, 45-49) and says whether the update job should start now.
      The ring, the channel and the Key Vault come from the setting the update job writes on every run (update-head-check);
      the install key from the Key Vault as the uplink reads it. Read only - never writes; the caller starts the job and
      records it in its run. Off (Checked = $false) when not due, without the setting, the key or a readable version.
      Never throws. -Http / -GetKey / -AlreadyStarted { param($v) } are seams. @{ Checked; Start; Version; Reason }
      (~~ImageOnly: the tick starts the short image-only mode~~ - dropped 2.1.141, SHARED-METHOD-1 v2).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$InstalledVersion, [datetime]$NowUtc = [datetime]::UtcNow,
          [scriptblock]$Http, [scriptblock]$GetKey, [scriptblock]$AlreadyStarted,
          # { } -> the stored licence text (the tick passes its own reader - its role reads only that column)
          [scriptblock]$GetLicence,
          # UPDATE-NOW-FORCE-1: { param($version, $raisedAt) } -> was a forced start already made for that raisedAt; { } -> does
          # an update run run now. The answer's Force (Get-EpsForceDecision) comes back beside the head's decision.
          [scriptblock]$AlreadyForced, [scriptblock]$UpdateRunning,
          # 2.1.150 SEC-15MIN-1: { param($ring, $kind, $key, $licence, $appliedSequence) } -> the verified manifest of this ring (a test's
          # own); { param($version) } -> did an earlier check already find that version is no security release (read once per version)
          [scriptblock]$GetTarget, [scriptblock]$FeatureSeen,
          # 2.1.158 SECURITY-LANE-1: 'Install new versions' is off - only a release with the signed lane starts (SecurityLane in the answer)
          [switch]$UpdatesOff)
    if (-not $script:EpsSecurityLaneLive) { $UpdatesOff = [switch]$false }   # the lane is not live: the check is the one of 2.1.157, the tick holds a start back
    $off = { param($why) @{ Checked = $false; Start = $false; Version = ''; Reason = "$why" } }
    # UPDATE-RETRY-AFTER-1: these are the tick's start-of-run wake-up checks - a 503 / 429 is never asked again here (the next
    # check comes in 15 minutes); the mode is put back when the check ends
    $epsWasMode = $script:EpsInvardiaCallMode; $script:EpsInvardiaCallMode = 'wakeup'
    $sigInfo = $null   # 2.1.135: the signal read of a due check (ConvertTo-EpsUpdateSignalInfo) - the tick records it as its UpdateSignal decision
    try {
        if (($NowUtc.ToUniversalTime().Minute % 15) -ge 5) { return (& $off 'not due (every 15 minutes)') }
        $raw = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsUpdateHeadSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n'
        if (-not "$raw".Trim()) {
            # review round 4 M L1: a forced order is never silent because the update job has not run yet - the signal is read with
            # the ring the install was set to (EPS_RING, else 3) and the install's own vault; "update now" waits for the update job
            $fz = $null
            try {
                $k0 = if ($GetKey) { & $GetKey '' } else { Get-EpsUplinkKey -VaultName (Get-EpsUplinkVaultName) }
                if ("$($k0.Key)") {
                    $sg0 = Get-EpsUpdateSignal -InstallKey "$($k0.Key)" -Ring (Get-EpsUpdateRing) -Http $Http
                    $sigInfo = ConvertTo-EpsUpdateSignalInfo $sg0
                    $fa0 = $false; $fr0 = $false
                    if ($sg0.Force -and $AlreadyForced) { $fa0 = [bool](& $AlreadyForced "$($sg0.Version)" "$($sg0.RaisedAt)") }
                    if ($sg0.Force -and $UpdateRunning) { $fr0 = [bool](& $UpdateRunning) }
                    $fz = Get-EpsForceDecision -Signal $sg0 -InstalledVersion $InstalledVersion -AlreadyStarted $fa0 -UpdateRunning $fr0
                }
            } catch { $fz = $null; $sigInfo = @{ Status = 0; Text = "not read: $((("$($_.Exception.Message)") -split "`n")[0])" } }
            return @{ Checked = $false; Start = $false; Version = ''; Reason = 'the update job has not run on this release yet (no update-head-check)'; Force = $fz; Signal = $sigInfo }
        }
        $hc = "$raw" | ConvertFrom-Json
        $ring = "$($hc.ring)"; $kind = "$($hc.kind)"
        if ($ring -notmatch '^[0-3]$' -or $kind -notin 'code', 'community') { return (& $off 'update-head-check cannot be read') }
        $k = if ($GetKey) { & $GetKey "$($hc.vault)" } else { Get-EpsUplinkKey -VaultName $(if ("$($hc.vault)" -match '^[A-Za-z0-9-]{3,24}$') { "$($hc.vault)" } else { Get-EpsUplinkVaultName }) }
        if (-not "$($k.Key)") { return (& $off "no install key ($($k.Reason))") }
        # UPDATE-NOW-FORCE-1: the environment signal FIRST - a forced update never depends on the head call or the licence
        $force = $null; $sg = $null
        try {
            $sg = Get-EpsUpdateSignal -InstallKey "$($k.Key)" -Ring ([int]$ring) -Http $Http
            $sigInfo = ConvertTo-EpsUpdateSignalInfo $sg
            $fa = $false; $fr = $false
            if ($sg.Force -and $AlreadyForced) { $fa = [bool](& $AlreadyForced "$($sg.Version)" "$($sg.RaisedAt)") }
            if ($sg.Force -and $UpdateRunning) { $fr = [bool](& $UpdateRunning) }
            $force = Get-EpsForceDecision -Signal $sg -InstalledVersion $InstalledVersion -AlreadyStarted $fa -UpdateRunning $fr
        } catch { $force = @{ Force = $false; Start = $false; Reason = "the update signal check failed: $((("$($_.Exception.Message)") -split "`n")[0])" }; $sigInfo = @{ Status = 0; Text = "not read: $((("$($_.Exception.Message)") -split "`n")[0])" } }
        # (Checked stays as before for the head's part; the tick acts on Force on its own)
        $off = { param($why) @{ Checked = $false; Start = $false; Version = ''; Reason = "$why"; Force = $force; Signal = $sigInfo } }.GetNewClosure()
        # a Pro install's head needs its licence (found live 2026-11-07 22:15Z: kind 'code' without it = "Invardia refused the
        # licence (unreadable)"); the tick reads only the licence TEXT (2.0.98 grant: SELECT(Id, LicenceText) on eps.License)
        $lic = ''
        if ($kind -eq 'code') {
            $lic = if ($GetLicence) { "$(& $GetLicence)".Trim() } else { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT LicenceText FROM eps.License WHERE Id = 1')".Trim() }
            if (-not $lic) { return (& $off 'a Pro install without a stored licence (the update job asks for it)') }
        }
        # RING-AUTHORITY-1 (2.1.83): the same ring rule as the update job - Invardia's record first (a record moved since the
        # night's run is followed at once), the install's own ring (ownRing; older rows: ring) only on the named fallbacks;
        # a refusal starts nothing
        $own = if ("$($hc.ownRing)" -match '^[0-3]$') { "$($hc.ownRing)" } else { $ring }
        # 2.1.108 (Invardia): the replay check here too - the applied sequence from the update job's record (update-head-check applied)
        $apSeq = Get-EpsAppliedSequence -Applied $hc.applied -RunningVersion $InstalledVersion -Channel $(if ($kind -eq 'code') { 'pro' } else { 'community' }) -Ring ([int]$ring)
        $rr = if ($lic) { Resolve-EpsUpdateRing -InstallKey "$($k.Key)" -OwnRing $own -LicenceText $lic -Http $Http -RunningVersion $InstalledVersion -AppliedSequence $apSeq } else { Resolve-EpsUpdateRing -InstallKey "$($k.Key)" -OwnRing $own -Kind $kind -Http $Http -RunningVersion $InstalledVersion -AppliedSequence $apSeq }
        # 2.1.158: LaneUnread = the signed release could not be read now; with updates off an urgent update is then judged at the next check
        if ($rr.Refused) { $offR = & $off "$($rr.Reason)"; if ($UpdatesOff -and ($rr.GaveUp -or $rr.Malformed)) { $offR.LaneUnread = $true }; return $offR }
        $h = $rr.Head
        $done = $false
        if ($h.Status -eq 200 -and "$($h.Version)" -and $AlreadyStarted) { $done = [bool](& $AlreadyStarted "$($h.Version)") }
        $d = Get-EpsUpdateExpediteDecision -Head $h -InstalledVersion $InstalledVersion -AlreadyStarted $done -NowUtc $NowUtc
        # 2.1.150 SEC-15MIN-1 / 2.1.158: the signed release of this ring, verified
        $readTarget = {
            try {
                if ($GetTarget) { & $GetTarget ([int]$rr.Ring) $kind "$($k.Key)" $lic $apSeq }
                elseif ($kind -eq 'code' -and (Get-Command Get-EpsProUpdateTarget -ErrorAction SilentlyContinue)) {
                    $hx = if ($Http) { $Http } else { { param($m, $u, $b, $hd) Invoke-EpsUpdateHttp -Method $m -Url $u -Body $b -Headers $hd } }
                    Get-EpsProUpdateTarget -RunningVersion $InstalledVersion -Ring ([int]$rr.Ring) -Http $hx -InstallKey "$($k.Key)" -LicenceText $lic -Edition 'pro' -FeatureUpdatesOff:$UpdatesOff -AppliedSequence (Get-EpsAppliedSequence -Applied $hc.applied -RunningVersion $InstalledVersion -Channel 'pro' -Ring ([int]$rr.Ring))
                }
                elseif ($kind -eq 'community') { Get-EpsUpdateTarget -RunningVersion $InstalledVersion -Ring ([int]$rr.Ring) -Http $Http -AppliedSequence (Get-EpsAppliedSequence -Applied $hc.applied -RunningVersion $InstalledVersion -Channel 'community' -Ring ([int]$rr.Ring)) }
                else { $null }
            } catch { $null }
        }
        # 2.1.158 SECURITY-LANE-1: 'Install new versions' is off = only the SIGNED lane starts anything, so it is read before every other start
        # (update now, an urgent update, a plain signal - the tick holds each of them back without it). Read when the head names a newer version
        # an earlier check did not judge yet, or an urgent update waits; with Invardia's answer for this switch live, at every due check
        if ($UpdatesOff) {
            $laneLive = [bool]($kind -eq 'code' -and $script:EpsFeatureUpdatesOffLive)
            $hv0 = if ($h.Status -eq 200) { "$($h.Version)".Trim() } else { '' }; $newer0 = $false
            try { $newer0 = [bool]($hv0 -and "$InstalledVersion".Trim() -and (Compare-InvardiaReleaseVersion $hv0 "$InstalledVersion".Trim()) -gt 0) } catch { $newer0 = $false }
            $seen0 = $false; if ($newer0 -and $FeatureSeen) { $seen0 = try { [bool](& $FeatureSeen $hv0) } catch { $false } }
            $laneOk = $false; $laneWhy = ''; $laneV = ''; $fStart = [bool]($force -and $force.Start); $unread = $fStart; $laneForce = $false
            if ($h.Status -eq 200 -and ($laneLive -or ($newer0 -and -not $seen0) -or ($force -and $force.Start))) {
                $tgL = & $readTarget; $laneV = "$($tgL.Version)".Trim()
                $doneL = $done; if ($laneV -and $laneV -cne $hv0 -and $AlreadyStarted) { $doneL = [bool](& $AlreadyStarted $laneV) }
                # (with Invardia's answer for this switch live the release may be another than the head names: the head is not compared then)
                $ldn = Get-EpsSecurityLaneDecision -Target $tgL -HeadVersion $(if ($laneLive) { '' } else { $hv0 }) -AlreadyStarted $doneL -LaneOnly
                $laneOk = Test-EpsLaneInstallable -Target $tgL; $laneWhy = " - $($ldn.Reason)"
                $unread = $fStart -and (-not $tgL -or "$($tgL.State)" -in 'unreachable', 'waiting', '')
                # an urgent update may run only when the signed release itself carries the lane and is at least the version it names. An order for a
                # NEWER version never holds the signed security release back: that one starts now, the order is judged on its own
                if ($laneOk -and $fStart) { try { $laneForce = [bool]((Compare-InvardiaReleaseVersion $laneV "$($force.Version)") -ge 0) } catch { $laneForce = $false } }
                if ($ldn.Start -and -not $laneForce) { return @{ Checked = $true; Start = $true; Version = "$($ldn.Version)"; Reason = "$($ldn.Reason)"; Security = $true; SecurityLane = $true; ForceLane = $false; Force = $force; Signal = $sigInfo } }
            }
            if (-not $d.Start) { $d = @{ Start = $false; Version = "$($d.Version)"; Reason = "$($d.Reason)$laneWhy" } }
            return @{ Checked = $true; Start = [bool]$d.Start; Version = "$($d.Version)"; Reason = "$($d.Reason)"; SecurityLane = $false; ForceLane = $laneForce; LaneUnread = $unread; Force = $force; Signal = $sigInfo }
        }
        # 2.1.136 UPDATE-NOW-SIGNAL-1: the head starts nothing and no force acts - a PLAIN environment signal for a newer version
        # starts the update between runs (the tick waits while a run is running); a ring signal never does
        if (-not $d.Start -and $sg -and -not ($force -and $force.Start)) {
            $psd = Get-EpsPlainSignalDecision -Signal $sg -InstalledVersion $InstalledVersion -AlreadyStarted $(if ($AlreadyStarted -and "$($sg.Version)".Trim()) { [bool](& $AlreadyStarted "$("$($sg.Version)".Trim())") } else { $false })
            if ($psd.Start) { return @{ Checked = $true; Start = $true; Version = "$($psd.Version)"; Reason = "$($psd.Reason)"; PlainSignal = $true; Force = $force; Signal = $sigInfo } }
        }
        # 2.1.150 SEC-15MIN-1 (owner 2026-12-17: "security updates runs every 15 min - it does not follow normal update flow"): nothing
        # above starts it and the head names a newer version - a SECURITY release (the signed manifest's notes) is started NOW, a
        # feature release keeps the nightly window. Running work as with every update (UPD-HOLD in the update job: between runs).
        if (-not $d.Start -and -not ($force -and $force.Start) -and $h.Status -eq 200) {
            $hv = "$($h.Version)".Trim(); $newer = $false
            try { $newer = [bool]($hv -and "$InstalledVersion".Trim() -and (Compare-InvardiaReleaseVersion $hv "$InstalledVersion".Trim()) -gt 0) } catch { $newer = $false }
            $seen = $false; if ($newer -and $FeatureSeen) { $seen = try { [bool](& $FeatureSeen $hv) } catch { $false } }
            if ($newer -and -not $seen) {
                $tg = & $readTarget
                $sd = Get-EpsSecurityLaneDecision -Target $tg -HeadVersion $hv -AlreadyStarted $done
                if ($sd.Start) { return @{ Checked = $true; Start = $true; Version = "$($sd.Version)"; Reason = "$($sd.Reason)"; Security = $true; Force = $force; Signal = $sigInfo } }
                $d = @{ Start = $false; Version = "$($d.Version)"; Reason = "$($d.Reason) - $($sd.Reason)" }
            }
        }
        @{ Checked = $true; Start = [bool]$d.Start; Version = "$($d.Version)"; Reason = "$($d.Reason)"; Force = $force; Signal = $sigInfo }
    } catch { $offR = & $off "the check failed: $((("$($_.Exception.Message)") -split "`n")[0])"; if ($UpdatesOff) { $offR.LaneUnread = $true }; return $offR }
    finally { $script:EpsInvardiaCallMode = $epsWasMode }
}

function Get-EpsUpdateRunGate {
    <# Read only in phase 1: would an update have to wait? Go when no work job is running (the tick and the update job
       itself do not count). @{ Go; Running (job names); Reason }. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT DISTINCT Job FROM eps.Run WHERE Status = 'Running' AND Job NOT IN ('Tick', 'Update')")
    $jobs = @($rows | ForEach-Object { "$($_.Job)" } | Where-Object { $_ })
    if ($jobs.Count) { return @{ Go = $false; Running = $jobs; Reason = "an update would wait for: $($jobs -join ', ')" } }
    return @{ Go = $true; Running = @(); Reason = 'no job is running: an update could start' }
}

# ---- UPD-HOLD (framework §8.18, owner 2026-11-05 "it can destroy schema"): an update never changes the database under a
# running run. It is installed BETWEEN runs and a waiting update goes FIRST: the update run marks itself as the hold
# (eps.Run Scope '{"updateHold":true}' on its own Running row - JSON, as the column is) -> the scheduler dispatches nothing new; the update then waits until
# no work job runs (eps.Run AND the Container Apps executions), at most 30 minutes (STALE-RUN-1, 2.1.89; was 45), else it
# gives up for this run, names the blocking run(s) in its record and tries again within the hour (ROLL-RETRY-1).
# The hold ends with the run (Status leaves Running), is lifted in a finally, and expires on its own after 120 minutes (a
# crashed update never blocks the product). Nothing is ever cancelled.
# STALE-RUN-1 (2.1.89): the wait is at most 30 minutes (was 45), then the give-up names the blocking run(s) in this run's
# record (Get-EpsUpdateBlockingRuns) - the hourly retry (ROLL-RETRY-1) and, after 3 such runs, eps.job.repeat-failure follow
$script:EpsUpdateHold = @{ Scope = '{"updateHold":true}'; ExpireMinutes = 120; WaitMinutes = 30; PollSeconds = 30; StuckMinutes = 120
    # always running or part of the update itself - never waited for: the scheduler (dispatches nothing while held), the
    # support-access job (no schema use beyond its own row), the setup job (the update's own migrate) and the update job
    # UPLINK-SLOT-1 (2.1.48): nor the Invardia support link (it reads, sends and writes only its own state)
    NotWaitedFor = @('caj-eps-tick', 'caj-eps-engine', 'caj-eps-support', 'caj-eps-dbinit', 'caj-eps-update', 'caj-eps-updater', 'caj-eps-uplink') }

function Get-EpsUpdateHoldSql {
    <# PURE. The scheduler's read: is an update holding? (its own Running row, marked, not past the expiry). #>
    "SELECT COUNT(*) FROM eps.Run WHERE Job = N'Update' AND Status = N'Running' AND EndedAtUtc IS NULL AND Scope = N'$($script:EpsUpdateHold.Scope)' AND StartedAtUtc > DATEADD(MINUTE, -$([int]$script:EpsUpdateHold.ExpireMinutes), SYSUTCDATETIME())"
}

function Test-EpsUpdateHold {
    <# Is an update holding the dispatch? Never throws: a failed read = no hold (the product never stops on it). #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { return ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query (Get-EpsUpdateHoldSql)) -gt 0) } catch { return $false }
}

function Set-EpsUpdateHold {
    <# Marks (-On) or unmarks this update run as the hold. Never throws; returns $true when the row changed. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [switch]$On)
    try {
        $n = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $RunId; s = $(if ($On) { $script:EpsUpdateHold.Scope } else { [DBNull]::Value }) } `
            -Query "UPDATE eps.Run SET Scope = @s WHERE RunId = @id AND Job = N'Update'"
        return ([int]$n -eq 1)
    } catch { return $false }
}

# ---- ROLL-HUNG-1 (framework/REQUIREMENTS.md, Invardia 2026-11-20, all products; PIM found a publish execution "Running"
# 333 min with ZERO log lines that held the roll twice): an execution that blocks the roll is HUNG only when ALL hold - it
# runs more than 10x its usual length (the median of the job's last finished runs, at least 3), at least 120 min, and its
# run has written NO log line since it started (none in eps.RunLog; an execution with no run row at all wrote none). Then
# the updater stops that one execution, reads back Stopped, records it (the run "stalled: hung ...", code eps-run-0103 -
# the run report is Invardia's ONE fix request; the heartbeat's Pipeline says stuck) and rolls. A run that writes log
# lines is NEVER stopped, however long it takes (the owner's long-run rule). EPS also keeps a run whose engine watchdog
# moved its progress in the last 60 min (alive, only silent at log level Off).
$script:EpsRollHung = @{ Factor = 10; MinMinutes = 120; MinRuns = 3; AliveProgressMinutes = 60; ReadBackTries = 12; ReadBackSeconds = 5 }

function Get-EpsHungExecutionVerdict {
    <# PURE. One Running execution that blocks the roll -> @{ Hung; Reason; AgeMin; UsualMin }. -Durations: the job's last
       finished runs in minutes; -LogLines: its run's log lines since it started (0 when it has no run row); -ProgressAtUtc:
       its run's last watchdog progress ($null = none). #>
    param([Parameter(Mandatory)][datetime]$StartedUtc, [double[]]$Durations = @(), [int]$LogLines = 0, $ProgressAtUtc, [datetime]$NowUtc = [datetime]::UtcNow)
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    $age = [Math]::Round(($now - [datetime]::SpecifyKind($StartedUtc, 'Utc')).TotalMinutes, 1)
    $d = @($Durations | Where-Object { $null -ne $_ } | Sort-Object)
    $usual = if ($d.Count -ge $script:EpsRollHung.MinRuns) { [Math]::Max(1.0, [double]$d[[int][Math]::Floor(($d.Count - 1) / 2)]) } else { $null }
    $v = @{ Hung = $false; Reason = ''; AgeMin = $age; UsualMin = $usual }
    if ($LogLines -gt 0) { $v.Reason = "it has written $LogLines log line(s) - a run that logs is never stopped"; return $v }
    if (-not $usual) { $v.Reason = "no usual length (fewer than $($script:EpsRollHung.MinRuns) finished runs) - not judged"; return $v }
    if ($age -lt $script:EpsRollHung.MinMinutes -or $age -le $script:EpsRollHung.Factor * $usual) { $v.Reason = "running $([int]$age) min, usual $([Math]::Round($usual, 1)) min - inside the bound"; return $v }
    if ($ProgressAtUtc -and $ProgressAtUtc -isnot [DBNull]) {
        $quiet = ($now - [datetime]::SpecifyKind([datetime]$ProgressAtUtc, 'Utc')).TotalMinutes
        if ($quiet -lt $script:EpsRollHung.AliveProgressMinutes) { $v.Reason = "its progress moved $([int]$quiet) min ago - alive, not hung"; return $v }
    }
    $v.Hung = $true
    $v.Reason = "running $([int]$age) min, more than $($script:EpsRollHung.Factor)x its usual $([Math]::Round($usual, 1)) min, with no log line since it started"
    $v
}

# Stop-EpsHungExecution (the stop, its read-back and the record) lives in EPS-UpdateApply.ps1 with the other ARM writes

function Get-EpsUpdateRunningWork {
    <#
      Which work jobs run now? eps.Run (Running, not Tick / Update) AND - with -Arm - the Container Apps executions in state
      Running of every job not in NotWaitedFor (an execution that started but has not written its run row yet). A job read
      that fails counts as RUNNING (never migrate on doubt). -Arm { param($path) } returns the ARM JSON; -Jobs the job names.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Arm, [string[]]$Jobs = @(),
          # UPD-STUCK-RUN (found live 2026-11-06 at internal: caj-eps-tamper 4w76v "Running" for 4.5 h with no run row held the
          # 2.0.90 update; framework UPD-06): an execution Running longer than -StuckMinutes while NO run row is Running at
          # all is STUCK - handed to -OnStuck { param($job, $execution, $startUtc) } (the updater stops it) and not waited for.
          # A long but real run always has its Running row, so it is still waited for.
          [int]$StuckMinutes = $script:EpsUpdateHold.StuckMinutes, [scriptblock]$OnStuck, [datetime]$NowUtc = [datetime]::UtcNow,
          # ROLL-HUNG-1: -OnHung { param($job, $execution, $startUtc, $verdict, $epsJob, $runId) -> $true when it was stopped
          # and read back Stopped } - a HUNG execution (Get-EpsHungExecutionVerdict) is then not waited for, nor its run row
          [scriptblock]$OnHung)
    $out = [System.Collections.Generic.List[string]]::new()
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT RunId, Job, StartedAtUtc FROM eps.Run WHERE Status = 'Running' AND Job NOT IN ('Tick', 'Update')")
    $resolved = [System.Collections.Generic.HashSet[string]]::new()
    # ROLL-HUNG-1: the eps.Run job name of each Container Apps job (the schedule's AcaJobName)
    $epsJobOf = @{}
    if ($OnHung -and (Get-Command Get-EpsDefaultJobSchedule -ErrorAction SilentlyContinue)) { foreach ($s in @(Get-EpsDefaultJobSchedule)) { if ($s.AcaJobName) { $epsJobOf["$($s.AcaJobName)"] = "$($s.Job)" } } }
    if ($Arm) {
        foreach ($j in @($Jobs | Where-Object { $_ -and $_ -notin $script:EpsUpdateHold.NotWaitedFor })) {
            try {
                $ex = & $Arm $j
                $running = @(@($ex.value) | Where-Object { "$($_.properties.status)" -eq 'Running' })
                $live = 0
                foreach ($e in $running) {
                    $st = [datetime]::MinValue
                    $hasStart = [datetime]::TryParse("$($e.properties.startTime)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$st)
                    if ($StuckMinutes -gt 0 -and $hasStart -and -not $rows.Count -and ($NowUtc - $st).TotalMinutes -ge $StuckMinutes) {
                        if ($OnStuck) { try { & $OnStuck $j "$($e.name)" $st } catch { } }
                        continue
                    }
                    # ROLL-HUNG-1: judged only past the 120-min floor (no SQL read for a young run); any doubt = waited for
                    if ($OnHung -and $hasStart -and $epsJobOf.Contains($j) -and ($NowUtc - $st).TotalMinutes -ge $script:EpsRollHung.MinMinutes) {
                        try {
                            $ej = $epsJobOf[$j]
                            # its run row = the job's run that started with it (the watchdog's own match: from 2 min before)
                            $rr = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $ej; s = $st.AddMinutes(-2) } -Query "SELECT TOP (1) RunId, ProgressAtUtc FROM eps.Run WHERE Job = @j AND StartedAtUtc >= @s ORDER BY StartedAtUtc")[0]
                            $lines = if ($rr) { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ r = $rr.RunId } -Query 'SELECT COUNT(*) FROM eps.RunLog WHERE RunId = @r AND Seq < 1000000000') } else { 0 }   # (review C: the watchdog's own lines, Seq 1,000,000,000+, are not the job's log - they never count as alive)
                            $dur = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $ej } -Query "SELECT TOP 10 DATEDIFF(second, StartedAtUtc, EndedAtUtc) / 60.0 AS M FROM eps.Run WHERE Job = @j AND EndedAtUtc IS NOT NULL AND Status IN ('Succeeded', 'PartlyFailed') ORDER BY StartedAtUtc DESC" | ForEach-Object { [double]$_.M })
                            $hv = Get-EpsHungExecutionVerdict -StartedUtc $st -Durations $dur -LogLines $lines -ProgressAtUtc $(if ($rr) { $rr.ProgressAtUtc }) -NowUtc $NowUtc
                            if ($hv.Hung -and (& $OnHung $j "$($e.name)" $st $hv $ej $(if ($rr) { $rr.RunId }))) {
                                if ($rr) { [void]$resolved.Add("$($rr.RunId)") }
                                continue
                            }
                        } catch { }
                    }
                    $live++
                }
                if ($live) { $out.Add($j) }
            } catch { $out.Add("$j (its executions could not be read: $((("$($_.Exception.Message)") -split "`n")[0].Substring(0, [Math]::Min(120, (("$($_.Exception.Message)") -split "`n")[0].Length))))") }
        }
    }
    # the running run rows - but not one whose hung execution was just stopped and recorded (ROLL-HUNG-1)
    foreach ($r in $rows) { if ("$($r.Job)" -and -not $resolved.Contains("$($r.RunId)") -and -not $out.Contains("$($r.Job)")) { $out.Add("$($r.Job)") } }
    return @($out | Select-Object -Unique)
}

function Get-EpsUpdateBlockingRuns {
    <# STALE-RUN-1 (2.1.89): the runs that hold the update - every eps.Run row still Running (not the tick, not an update),
       oldest first, at most 5: RunId, Job, StartedAtUtc, ProgressAtUtc. Reads only; a failed read = none (the names stay). #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (5) RunId, Job, StartedAtUtc, ProgressAtUtc FROM eps.Run WHERE Status = N'Running' AND EndedAtUtc IS NULL AND Job NOT IN (N'Tick', N'Update') ORDER BY StartedAtUtc") } catch { @() }
}

function Format-EpsUpdateBlockingRuns {
    <# PURE. STALE-RUN-1: the blocking runs in plain words for the update run's record - per run: the job, its run id (first 8),
       since when and how long, its last progress (or "no progress line"); a job the wait named with no Running row = "an
       execution without a run row". At most 400 characters; '' when there is nothing to name. #>
    param([object[]]$Rows = @(), [string[]]$Names = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $ci = [Globalization.CultureInfo]::InvariantCulture
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    $parts = [System.Collections.Generic.List[string]]::new(); $seen = @{}
    foreach ($r in @($Rows | Where-Object { $_ -and $_.StartedAtUtc -and $_.StartedAtUtc -isnot [DBNull] })) {
        $st = [datetime]::SpecifyKind([datetime]$r.StartedAtUtc, 'Utc')
        $mins = [int][math]::Max(0, [math]::Floor(($now - $st).TotalMinutes))
        $pg = if ($r.ProgressAtUtc -and $r.ProgressAtUtc -isnot [DBNull]) { $pu = [datetime]::SpecifyKind([datetime]$r.ProgressAtUtc, 'Utc'); "last progress $([int][math]::Max(0, [math]::Floor(($now - $pu).TotalMinutes))) min ago" } else { 'no progress line' }
        $id = "$($r.RunId)"; if ($id.Length -gt 8) { $id = $id.Substring(0, 8) }
        $parts.Add("$($r.Job) (run $id, running since $($st.ToString("yyyy-MM-dd HH:mm'Z'", $ci)) = $mins min, $pg)")
        $seen["$($r.Job)"] = $true
    }
    # a Container Apps job name (caj-eps-...) counts as its eps job (the schedule's AcaJobName) - never named twice
    $aca = @{}; if (Get-Command Get-EpsDefaultJobSchedule -ErrorAction SilentlyContinue) { foreach ($s in @(Get-EpsDefaultJobSchedule)) { if ($s.AcaJobName) { $aca["$($s.AcaJobName)"] = "$($s.Job)" } } }
    foreach ($n in @($Names | Where-Object { $_ })) {
        $j = ("$n" -replace '\s*\(.*$', '').Trim(); $k = if ($aca.ContainsKey($j)) { $aca[$j] } else { $j }
        if ($j -and -not $seen.ContainsKey($k)) { $parts.Add("$j (an execution without a run row)"); $seen[$k] = $true }
    }
    $txt = $parts -join ', '
    if ($txt.Length -gt 400) { $txt = $txt.Substring(0, 397) + '...' }
    $txt
}

function New-EpsUpdateQuietProbe {
    <#
      The migrate step's running-work probe (UPD-HOLD), ONE copy for the update apply and the dbinit-definition converge's full
      setup (2.1.125 fix round 2): -> a scriptblock that returns the running work job names - eps.Run AND the Container Apps
      executions of EPS's own jobs (an execution that started without a run row counts), a stuck one stopped (UPD-06), a hung one
      stopped and recorded (ROLL-HUNG-1). For Wait-EpsUpdateQuiet -Probe.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
        $cs = $ConnectionString; $rgp = "/subscriptions/$env:EPS_SUBSCRIPTION_ID/resourceGroups/$env:EPS_RESOURCE_GROUP/providers/Microsoft.App/jobs"
        # the API version as a LOCAL value: a GetNewClosure() scriptblock does not see $script: variables (found live
        # 2026-11-05 at internal: "ApiVersion ... is an empty string" - the update stopped, nothing changed)
        $acaApi = if ($script:EpsApi -and "$($script:EpsApi.acajob)") { "$($script:EpsApi.acajob)" } else { '2025-01-01' }
        $holdLog = $Log; $stuckTold = @{}; $stuck = $null
        {
            $names = @(); $arm = $null
            if (Get-Command Invoke-EpsArm -ErrorAction SilentlyContinue) {
                # EPS's own jobs only (another product's job in the same resource group never holds an EPS update)
                $names = @(@(Get-EpsArmAll -Path $rgp -ApiVersion $acaApi) | ForEach-Object { "$($_.name)" } | Where-Object { $_ -like 'caj-eps-*' })   # every page (2.1.123)
                # copied to LOCALS first: a closure made inside this closure captures only local variables
                $p0 = "$rgp"; $v0 = "$acaApi"
                $arm = { param($j) [pscustomobject]@{ value = @(Get-EpsArmAll -Path "$p0/$j/executions" -ApiVersion $v0) } }.GetNewClosure()   # every page (2.1.123); a failed page throws = counted as running
                # UPD-STUCK-RUN: a stuck execution is stopped (the updater holds Contributor on the resource group),
                # said once in the run log (which reaches Invardia), and not waited for
                $lg = $holdLog; $told = $stuckTold
                $stuck = { param($j, $en, $st)
                    if ($told.ContainsKey("$j/$en")) { return }; $told["$j/$en"] = $true
                    try { Stop-EpsStuckJobExecution -JobsPath $p0 -Job $j -Execution $en -ApiVersion $v0; & $lg 'Warning' "update hold: $j execution $en has run since $($st.ToString('yyyy-MM-dd HH:mm'))Z with no run row - STUCK: stopped, not waited for (framework UPD-06)" }
                    catch { & $lg 'Warning' "update hold: $j execution $en has run since $($st.ToString('yyyy-MM-dd HH:mm'))Z with no run row - STUCK, not waited for; stopping it failed: $((("$($_.Exception.Message)") -split "`n")[0])" } }.GetNewClosure()
                # ROLL-HUNG-1: a hung execution (10x its usual, >= 120 min, no log line since it started) is stopped,
                # read back Stopped and recorded (its run "stalled: hung", the run report Invardia's one fix request);
                # the roll goes on. Tried once per execution; a failed stop or read-back is still waited for.
                $c1 = "$cs"
                $hung = { param($j, $en, $st, $hv, $ej, $rid)
                    if ($told.ContainsKey("hung/$j/$en")) { return $false }; $told["hung/$j/$en"] = $true
                    $r = Stop-EpsHungExecution -ConnectionString $c1 -JobsPath $p0 -Job $j -Execution $en -ApiVersion $v0 -EpsJob $ej -RunId $rid -StartedUtc $st -Why $hv.Reason
                    & $lg 'Warning' "update hold: $j execution $en (since $($st.ToString('yyyy-MM-dd HH:mm'))Z) is HUNG - $($hv.Reason). $(if ($r.Stopped) { 'Stopped, read back Stopped, recorded; not waited for (framework ROLL-HUNG-1)' } else { $r.Reason })"
                    [bool]$r.Stopped }.GetNewClosure()
            }
            Get-EpsUpdateRunningWork -ConnectionString $cs -Arm $arm -Jobs $names -OnStuck $stuck -OnHung $hung
        }.GetNewClosure()
}
function Wait-EpsUpdateQuiet {
    <#
      Waits until no work job runs: -Probe { } -> the running job names (Get-EpsUpdateRunningWork). Checks at once, then every
      -PollSeconds, at most -WaitMinutes. @{ Go; Waited (minutes); Running (the last names) }. -Sleep / -Now are seams.
    #>
    param([Parameter(Mandatory)][scriptblock]$Probe, [int]$WaitMinutes = $script:EpsUpdateHold.WaitMinutes, [int]$PollSeconds = $script:EpsUpdateHold.PollSeconds,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [scriptblock]$Now = { [datetime]::UtcNow }, [scriptblock]$Log = { param($l, $m) },
          # UPDATE-NOW-FORCE-1 (M3): { } -> $true ends the wait at once (a live forced order this run carries out): Interrupted
          [scriptblock]$Interrupt)
    $start = & $Now; $last = @(); $said = ''
    while ($true) {
        $last = @(& $Probe)
        $mins = [math]::Round(((& $Now) - $start).TotalMinutes, 1)
        if (-not $last.Count) { return @{ Go = $true; Waited = $mins; Running = @() } }
        $txt = $last -join ', '
        if ($txt -ne $said) { & $Log 'Info' "update hold: waiting for $txt (the database is changed only between runs)"; $said = $txt }
        if ($Interrupt) { $ir = $false; try { $ir = [bool](& $Interrupt) } catch { $ir = $false }; if ($ir) { return @{ Go = $false; Waited = $mins; Running = $last; Interrupted = $true } } }
        if (((& $Now) - $start).TotalMinutes -ge $WaitMinutes) { return @{ Go = $false; Waited = $mins; Running = $last } }
        & $Sleep $PollSeconds
    }
}

function Send-EpsUpdateRunTrack {
    <#
      Framework §8.8: an update run to Invardia (POST /api/install/runs kind 'update', then its events). Phase 1 reports the
      check and the verification as done and the install step as WAITING - this release only checks. Best effort, 10 s,
      never throws. @{ Ok; RunId; Reason }.
    #>
    param([AllowEmptyString()][string]$InstallKey, [Parameter(Mandatory)][int]$Ring, [Parameter(Mandatory)][string]$FromVersion,
          [Parameter(Mandatory)][string]$ToVersion, [string]$WaitReason = 'this release of the updater only checks: the install step comes with the next updater release',
          [scriptblock]$Http, [string]$BaseUrl = $script:EpsUpdateBase)
    if ("$InstallKey".Trim() -notmatch '^inv-[A-Za-z0-9_-]{20,100}$') { return @{ Ok = $false; RunId = ''; Reason = 'no install key: the update run is not reported' } }
    $base = "$BaseUrl".Trim().TrimEnd('/')
    $send = { param($m, $u, $b, $h) if ($Http) { & $Http $m $u $b $h } else { Invoke-EpsUpdateHttp -Method $m -Url $u -Body $b -Headers $h -TimeoutSec 10 } }
    $o = & $send 'POST' "$base/api/install/runs" ([ordered]@{ productId = $script:EpsUpdateProduct; kind = 'update'; ring = $Ring; fromVersion = $FromVersion; toVersion = $ToVersion }) @{ 'X-Invardia-Install-Key' = "$InstallKey".Trim() }
    if ([int]$o.status -ne 201 -or -not "$($o.body.token)") { return @{ Ok = $false; RunId = ''; Reason = "Invardia did not open the update run (HTTP $([int]$o.status))" } }
    $hdr = if ("$($o.body.tokenHeader)" -match '^X-Invardia-[A-Za-z-]+$') { "$($o.body.tokenHeader)" } else { 'X-Invardia-Install-Token' }
    $ev = if ("$($o.body.eventsUrl)" -match '^https://') { "$($o.body.eventsUrl)" } else { "$base/api/install/events" }
    $now = [datetime]::UtcNow.ToString('o'); $seq = 0; $bad = 0
    foreach ($e in @(@{ id = 'check'; state = 'ok'; message = "$ToVersion is approved for ring $Ring" }, @{ id = 'verify'; state = 'ok'; message = 'the release information is genuine and complete' }, @{ id = 'apply'; state = 'waiting'; message = $WaitReason })) {
        $seq++
        $r = & $send 'POST' $ev ([ordered]@{ seq = $seq; step = @{ id = $e.id; title = $script:EpsUpdateRunSteps[$e.id] }; state = $e.state; at = $now; message = $e.message }) @{ $hdr = "$($o.body.token)" }
        if ([int]$r.status -notin 200, 201, 202, 204) { $bad++ }
    }
    return @{ Ok = ($bad -eq 0); RunId = "$($o.body.runId)"; Reason = $(if ($bad) { "$bad event(s) not taken" } else { 'reported' }) }
}

function Send-EpsSetupRunReport {
    <#
      2.1.146 UPLINK-FIX (framework 8.5, clarified 2026-12-16): a setup run a person started again, reported by the support link job it
      started at its end (EPS-Install.ps1 Send-EpsSetupReport: -Json = { result; steps: [{ i id, t title, s state, a time, d seconds,
      c code }] }). POST /api/install/runs { productId, kind "setup", toVersion = the version that runs } with the install key, then
      each step to /api/install/events with the run's token, as a guided install, and the end as step "install". Only the fields above
      are read and each is checked; the text is ours. Best effort, 10 s a call, the first refused event stops it; never throws.
      @{ Ok; RunId; Events; Reason }.
    #>
    param([AllowEmptyString()][string]$InstallKey, [AllowEmptyString()][string]$Json, [Parameter(Mandatory)][string]$Version, [scriptblock]$Http, [string]$BaseUrl = $script:EpsUpdateBase)
    $no = { param($why) @{ Ok = $false; RunId = ''; Events = 0; Reason = $why } }
    try {
        if ("$InstallKey".Trim() -notmatch '^inv-[A-Za-z0-9_-]{20,100}$') { return (& $no 'no install key: the setup run is not reported') }
        $r = try { "$Json" | ConvertFrom-Json } catch { $null }
        if (-not $r -or "$($r.result)" -cnotin 'completed', 'failed', 'waiting') { return (& $no 'the setup report is not readable') }
        $words = @{ ok = 'done'; warning = 'done, with a warning'; failed = 'failed'; waiting = 'waits for something outside setup'; skipped = 'there already' }
        $ev = [System.Collections.Generic.List[object]]::new()
        foreach ($s in @(@($r.steps) | Where-Object { $_ } | Select-Object -First 60)) {
            if ("$($s.i)" -cnotmatch '^[a-z0-9][a-z0-9-]{0,59}$' -or -not $words.ContainsKey("$($s.s)")) { continue }
            $code = if ("$($s.c)" -match '^[A-Za-z][A-Za-z0-9._-]{0,39}$') { "$($s.c)" } else { '' }
            $at = if ($s.a -is [datetime]) { $s.a.ToUniversalTime().ToString('o') } else { [datetime]::UtcNow.ToString('o') }
            $e = [ordered]@{ seq = 0; step = @{ id = "$($s.i)"; title = "$($s.t)".Substring(0, [Math]::Min(120, "$($s.t)".Length)) }; state = "$($s.s)"; at = $at; message = "$($words["$($s.s)"])$(if ($code) { " ($code)" })" }
            if ("$($s.d)" -match '^\d{1,6}$') { $e.durationMs = 1000 * [int]"$($s.d)" }
            if ($code) { $e.errorClass = $code }
            $ev.Add($e)
        }
        $ev.Add([ordered]@{ seq = 0; step = @{ id = 'install'; title = 'Entra Policy Suite setup, run again' }; state = "$($r.result)"; at = [datetime]::UtcNow.ToString('o'); message = @{ completed = 'setup is complete'; failed = 'setup stopped'; waiting = 'setup waits for something outside it' }["$($r.result)"] })
        $base = "$BaseUrl".Trim().TrimEnd('/')
        $send = { param($m, $u, $b, $h) if ($Http) { & $Http $m $u $b $h } else { Invoke-EpsUpdateHttp -Method $m -Url $u -Body $b -Headers $h -TimeoutSec 10 } }
        $o = & $send 'POST' "$base/api/install/runs" ([ordered]@{ productId = $script:EpsUpdateProduct; kind = 'setup'; toVersion = $Version }) @{ 'X-Invardia-Install-Key' = "$InstallKey".Trim() }
        if ([int]$o.status -ne 201 -or -not "$($o.body.token)") { return (& $no "Invardia did not open the setup run (HTTP $([int]$o.status))") }
        $hdr = if ("$($o.body.tokenHeader)" -match '^X-Invardia-[A-Za-z-]+$') { "$($o.body.tokenHeader)" } else { 'X-Invardia-Install-Token' }
        $url = if ("$($o.body.eventsUrl)" -match '^https://') { "$($o.body.eventsUrl)" } else { "$base/api/install/events" }
        $n = 0
        foreach ($e in $ev) {
            $e.seq = $n + 1
            $a = & $send 'POST' $url $e @{ $hdr = "$($o.body.token)" }
            if ([int]$a.status -notin 200, 201, 202, 204) { return @{ Ok = $false; RunId = "$($o.body.runId)"; Events = $n; Reason = "step $($e.step.id) was not taken (HTTP $([int]$a.status)) - $n of $($ev.Count) sent" } }
            $n++
        }
        @{ Ok = $true; RunId = "$($o.body.runId)"; Events = $n; Reason = "$n step(s) reported" }
    } catch { & $no "the setup run could not be reported ($((("$($_.Exception.Message)") -split "`n")[0]))" }
}

# ---- 2.1.160 UPDATE-STAGES-RETRY (Invardia's rule for all products, 2026-12-19): a stage report that gets no answer is tried again, one lost or refused stage never
# stops the rest, and the END of an update is sent until it was taken - without holding the update:
#   - a thread of its own opens the update run and sends the stages, one after another, WHILE the update works. The update only puts a stage in the queue.
#   - no answer (nothing, 429, 5xx): up to 3 tries, a random 15-25 s between them. Invardia away after that: the next stage gets one try, until something answers.
#     An answer that refuses the stage (another 4xx) is final for that stage; the next one is sent.
#   - the update waits for this in two places only, together at most $script:EpsStageWaitSeconds (60 s), whatever the number of stages: up to 5 s at the start, so the
#     log can name the update run, and the rest after the work is done and the jobs run again. Then it goes on, whatever is left.
#   - the update run (its id) and its END (the outcome, the words, the time) are kept in eps.UplinkState 'update.run-ends' until the end was taken. NO TOKEN is kept
#     (Invardia's decision, 2026-12-19): the next start of the update job sends the same end with the install key - their server takes it from the installation's own
#     identity, for a run of it that is still open, once. A run whose process died before its end gets one there, from what this install runs then
$script:EpsStageWaitSeconds = 60
$script:EpsStageOpenWaitSeconds = 5
$script:EpsRunEndsName = 'update.run-ends'
$script:EpsRunEndKeepDays = 7
# the late end is sent only when this is $true. LIVE at Invardia since 2026-12-19 18:36Z (1.0.2004), with the route and the fields New-EpsLateEndRequest builds.
# $false: the ends are kept (the newest 3, a week) and nothing is sent
$script:EpsLateEndLive = $true
$script:EpsStageSpentMs = 0   # what the late ends of this start have cost: taken off the one minute of the update run that is opened after them
if (-not ('EpsStageSender' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;

public sealed class EpsStageSender {
    class Item { public string Step, Json; public bool End; }
    readonly LinkedList<Item> _q = new LinkedList<Item>();
    readonly object _lock = new object();
    readonly AutoResetEvent _signal = new AutoResetEvent(false);
    readonly ManualResetEventSlim _openDone = new ManualResetEventSlim(false), _done = new ManualResetEventSlim(false);
    readonly HttpClient _http; readonly Random _rnd = new Random();
    readonly string _runsUrl, _key, _openJson; readonly int _min, _max;
    volatile bool _closing, _away;
    string _url, _hdr = "X-Invardia-Install-Token", _token = "", _runId = "";
    volatile bool _opened, _refused; volatile int _openStatus;
    public readonly List<string> Log = new List<string>();      // "<step>: taken | refused <n> | no answer"
    volatile bool _endTaken, _endRefused;
    public string RunId { get { return _runId; } } 
    // (the run's token never leaves this object: it is in no table, log or answer)
    public bool Opened { get { return _opened; } } public bool Refused { get { return _refused; } } public int OpenStatus { get { return _openStatus; } }
    public bool EndTaken { get { return _endTaken; } } public bool EndRefused { get { return _endRefused; } }
    public string[] LogLines() { lock (_lock) return Log.ToArray(); }

    public EpsStageSender(string runsUrl, string eventsUrl, string key, string openJson, int minWaitMs, int maxWaitMs, int timeoutMs) {
        _runsUrl = runsUrl; _url = eventsUrl; _key = key; _openJson = openJson; _min = Math.Max(1, minWaitMs); _max = Math.Max(_min + 1, maxWaitMs);
        _http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromMilliseconds(timeoutMs) };
        var t = new Thread(Run) { IsBackground = true, Name = "eps-update-stages" }; t.Start();   // background: it never keeps a finished job alive
    }
    public void Add(string step, string json, bool end) { lock (_lock) { _q.AddLast(new Item { Step = step, Json = json, End = end }); } _signal.Set(); }
    public bool WaitOpen(int ms) { return _openDone.Wait(Math.Max(0, ms)); }
    // no more stages: what is left gets one try, the end its three; true = the thread is through
    public bool Close(int ms) { _closing = true; _signal.Set(); return _done.Wait(Math.Max(0, ms)); }

    int Post(string url, string header, string value, string json, out string body) {
        body = "";
        try {
            using (var m = new HttpRequestMessage(HttpMethod.Post, url)) {
                m.Headers.TryAddWithoutValidation(header, value);
                m.Content = new ByteArrayContent(Encoding.UTF8.GetBytes(json)); m.Content.Headers.TryAddWithoutValidation("Content-Type", "application/json; charset=utf-8");
                using (var r = _http.SendAsync(m).GetAwaiter().GetResult()) { body = r.Content.ReadAsStringAsync().GetAwaiter().GetResult(); return (int)r.StatusCode; }
            }
        } catch { return 0; }
    }
    static bool NoAnswer(int s) { return s < 200 || s == 429 || s >= 500; }
    void Pause(bool forEnd) {   // the random wait between two tries; the close of the queue ends it, except for the end's own tries
        int ms; lock (_rnd) ms = _rnd.Next(_min, _max);
        if (forEnd) Thread.Sleep(ms); else { var until = DateTime.UtcNow.AddMilliseconds(ms); while (!_closing && DateTime.UtcNow < until) Thread.Sleep(Math.Min(100, ms)); }
    }
    void Note(string s) { lock (_lock) Log.Add(s); }

    bool TryOpen(int tries, bool forEnd) {
        for (int i = 1; i <= tries && !_opened && !_refused; i++) {
            string b; int s = Post(_runsUrl, "X-Invardia-Install-Key", _key, _openJson, out b); _openStatus = s;
            if (s == 201) {
                try {
                    using (var d = JsonDocument.Parse(b)) {
                        JsonElement v; var e = d.RootElement;
                        if (e.TryGetProperty("runId", out v)) _runId = v.ToString();
                        if (e.TryGetProperty("tokenHeader", out v) && Regex.IsMatch(v.ToString(), "^X-Invardia-[A-Za-z-]+$")) _hdr = v.ToString();
                        if (e.TryGetProperty("eventsUrl", out v) && v.ToString().StartsWith("https://")) _url = v.ToString();
                        if (e.TryGetProperty("token", out v)) _token = v.ToString();
                    }
                } catch { _token = ""; }
                if (_token != "") { _opened = true; _away = false; } else _refused = true;
            }
            else if (!NoAnswer(s)) _refused = true;
            else { _away = true; _openDone.Set(); if (i < tries) Pause(forEnd); }
        }
        _openDone.Set();
        return _opened;
    }
    void Run() {
        try {
            TryOpen(3, false);
            while (true) {
                Item it = null; bool endWaits; lock (_lock) { if (_q.Count > 0) it = _q.First.Value; endWaits = _q.Count > 0 && _q.Last.Value.End; }
                if (it == null) { if (_closing) break; _signal.WaitOne(1000); continue; }
                if (_refused) break;                                                          // Invardia does not take this update run: nothing can be sent for it
                if (!_opened) {
                    bool last = _closing && endWaits;
                    if (!TryOpen(last ? 3 : 1, last)) { if (_refused || _closing) break; _signal.WaitOne(); continue; }   // tried again with the next stage, and at the end
                }
                int tries = it.End ? 3 : (_closing || _away) ? 1 : 3; int s = 0; string body;
                for (int i = 1; i <= tries; i++) { s = Post(_url, _hdr, _token, it.Json, out body); if (!NoAnswer(s)) break; _away = true; if (i < tries && !(_closing && !it.End)) Pause(it.End); else if (_closing && !it.End) break; }
                if (!NoAnswer(s)) _away = false;
                bool taken = s >= 200 && s < 300;
                Note(it.Step + ": " + (taken ? "taken" : NoAnswer(s) ? "no answer" : "refused " + s));
                if (it.End) { _endTaken = taken; _endRefused = !taken && !NoAnswer(s); }
                lock (_lock) {
                    _q.Remove(it);
                    // away while the update is over: only the end is worth the rest of the time
                    if (_closing && _away && !it.End) { var n = _q.First; while (n != null) { var x = n.Next; if (!n.Value.End) { Log.Add(n.Value.Step + ": no answer"); _q.Remove(n); } n = x; } }
                }
                if (it.End) break;
            }
        } catch (Exception e) { Note("stopped: " + e.GetType().Name); }
        finally { _openDone.Set(); _done.Set(); }
    }
}
'@
}

function Get-EpsRunEnds {
    # SQL READ. The update runs whose end Invardia has not taken yet, oldest first: @{ notBefore (after a 503 with Retry-After); id (Invardia's run id); run (the job run here);
    # from; to; at (opened); outcome (done | failed | rolledback; '' = not known yet); words; endUtc }. Nothing in it is a secret
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { @("$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsRunEndsName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')" | ConvertFrom-Json -AsHashtable | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] -and "$($_.id)" }) } catch { @() }
}
function Save-EpsRunEnd {
    # ENGINE. Keeps (or with -Remove takes away) one update run's row: at most the newest 3, inside the column's 4,000 characters. Never throws: an update is never stopped by it
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][System.Collections.IDictionary]$Entry, [switch]$Remove)
    try {
        $l = @(Get-EpsRunEnds -ConnectionString $ConnectionString | Where-Object { "$($_.id)" -cne "$($Entry.id)" }); if (-not $Remove) { $l += $Entry }
        $l = @($l | Select-Object -Last 3); $j = '[]'
        while ($l.Count) { $j = ConvertTo-Json -InputObject @($l) -Compress -Depth 4; if ($j.Length -le 3900) { break }; $l = @($l | Select-Object -Skip 1); $j = '[]' }
        Set-EpsUplinkState -ConnectionString $ConnectionString -Name $script:EpsRunEndsName -Value $j
    } catch { }
}
function New-EpsStageBody {
    # PURE. One stage of an update run as Invardia takes it
    param([int]$Seq, [string]$Step, [string]$State, [AllowEmptyString()][string]$Message, [datetime]$NowUtc = [datetime]::UtcNow)
    $t = if ($script:EpsUpdateApplySteps -and $script:EpsUpdateApplySteps.Contains($Step)) { $script:EpsUpdateApplySteps[$Step] } else { $Step }
    [ordered]@{ seq = $Seq; step = @{ id = $Step; title = $t }; state = $State; at = $NowUtc.ToString('o'); message = "$Message" }
}

function New-EpsLateEndRequest {
    # PURE. The late end of ONE update run as Invardia takes it from the installation's own identity (the install key, as when a run is opened). The route and the
    # fields are agreed with Invardia (2026-12-19); if a name changes it comes with their "live" ($script:EpsLateEndLive), and this is the one place to set it
    param([Parameter(Mandatory)]$Entry, [Parameter(Mandatory)][string]$InstallKey, [string]$BaseUrl = $script:EpsUpdateBase)
    $b = [ordered]@{ product = $script:EpsUpdateProduct; outcome = "$($Entry.outcome)"; message = "$($Entry.words)"; time = "$($Entry.endUtc)" }
    foreach ($k in 'step', 'errorClass') { if ("$($Entry.$k)") { $b[$k] = "$($Entry.$k)" } }   # a failed end: the stage that failed and its class, when they were at hand
    $RunPart = [uri]::EscapeDataString("$($Entry.id)"); $base = "$BaseUrl".Trim().TrimEnd('/')
    @{ Method = 'POST'; Url = "$base/api/install/runs/$RunPart/end"; Headers = @{ 'X-Invardia-Install-Key' = "$InstallKey".Trim() }
       Body = $b }
}

function Send-EpsRunEnds {
    <#
      ENGINE (the start of the update job). The ends Invardia has not taken yet. A run without an end, whose process is gone (its own run row does not say Running any
      more), gets one now - from what this install runs: the version the run was going to = done, else failed - and keeps it, so a later try never says something else.
      With $script:EpsLateEndLive each is sent with the install key: ONE try (10 s), until it is taken. Taken, refused for good (also: the run is closed already) or
      older than $script:EpsRunEndKeepDays days = the row goes; no answer, or the key not taken now (401 / 403) = it stays. A 503
      with Retry-After = it stays and is not asked before that time. A 503 or no answer: this start asks nothing more and goes on at once, so an Invardia that is away
      costs one try, not one per end. A 422 (the body is wrong) is never sent again unchanged: it goes, and the field Invardia names is in the line.
      It runs BEFORE a new update run is opened: opening one closes the older open one at Invardia with words of their own. Never throws. -> lines for the log.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [AllowEmptyString()][string]$InstallKey = '', [Parameter(Mandatory)][string]$RunningVersion, [string]$OwnRunId = '', [scriptblock]$Http, [string]$BaseUrl = $script:EpsUpdateBase, [datetime]$NowUtc = [datetime]::UtcNow)
    $iso = { param($d) ([datetime]$d).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    foreach ($e in @(Get-EpsRunEnds -ConnectionString $ConnectionString)) {
        try {
            $what = "the end of the update run $($e.from) -> $($e.to)"; $at = [datetime]::Parse("$($e.at)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')
            if (($NowUtc.ToUniversalTime() - $at).TotalDays -ge $script:EpsRunEndKeepDays) { Save-EpsRunEnd -ConnectionString $ConnectionString -Entry $e -Remove; if ($script:EpsLateEndLive) { "$what was not taken within $($script:EpsRunEndKeepDays) days - not sent any more" }; continue }
            if ("$($e.run)" -and "$($e.run)" -ne $OwnRunId) { $rs = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ r = [guid]"$($e.run)" } -Query 'SELECT Status FROM eps.Run WHERE RunId = @r')"; if ($rs -eq 'Running') { continue } }   # it may still work, and it sends its own end
            if (-not "$($e.outcome)") {
                $there = "$($e.to)" -eq $RunningVersion; $e.outcome = $(if ($there) { 'done' } else { 'failed' }); $e.endUtc = (& $iso $NowUtc); if (-not $there) { $e.errorClass = 'ended-unknown' }
                $e.words = $(if ($there) { "this installation runs $($e.to). The update job ended before it could say so" } else { "the update job ended in the middle, before it could say why. This installation runs $RunningVersion" })
                Save-EpsRunEnd -ConnectionString $ConnectionString -Entry $e
            }
            if (-not $script:EpsLateEndLive -or "$InstallKey".Trim() -notmatch '^inv-[A-Za-z0-9_-]{20,100}$') { continue }   # kept, not sent
            if ("$($e.notBefore)" -and [datetime]::Parse("$($e.notBefore)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal') -gt $NowUtc.ToUniversalTime()) { continue }
            $e.endUtc = & $iso $(if ($e.endUtc -is [datetime]) { $e.endUtc } else { [datetime]::Parse("$($e.endUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal') })
            $q = New-EpsLateEndRequest -Entry $e -InstallKey $InstallKey -BaseUrl $BaseUrl
            $tw = [Diagnostics.Stopwatch]::StartNew()
            $r = if ($Http) { & $Http $q.Method $q.Url $q.Body $q.Headers } else { Invoke-EpsUpdateHttpOnce -Method $q.Method -Url $q.Url -Body $q.Body -Headers $q.Headers -TimeoutSec 10 }
            $script:EpsStageSpentMs += [int]$tw.ElapsedMilliseconds
            $s = [int]$r.status
            if ($s -eq 503) {
                $ra = 0; [void][int]::TryParse("$($r.retryAfter)", [ref]$ra)
                if ($ra -gt 0) { $e.notBefore = & $iso $NowUtc.AddSeconds([math]::Min($ra, 86400)); Save-EpsRunEnd -ConnectionString $ConnectionString -Entry $e }
                "$what was not taken yet (HTTP 503$(if ($ra -gt 0) { ", not before $($e.notBefore)" })) - a later start sends it again"; break
            }
            if ($s -lt 200 -or $s -eq 429 -or $s -ge 500) { "$what was not taken yet ($(if ($s) { "HTTP $s" } else { 'no answer' })) - the next start sends it again"; break }
            if ($s -in 401, 403) { "$what was not taken yet (HTTP $s) - the next start sends it again"; continue }
            Save-EpsRunEnd -ConnectionString $ConnectionString -Entry $e -Remove
            if ($s -lt 300) { "$what was taken by Invardia now" } elseif ($s -eq 422) { "WARNING $what was refused: the field(s) $(@($r.body.fields | Where-Object { $_ } | ForEach-Object { "$_" -replace '[^A-Za-z0-9_.-]', '' }) -join ', ') (HTTP 422) - not sent again" } elseif ($s -notin 404, 409) { "WARNING $what was refused (HTTP $s) - not sent again" } else { "$what is not open at Invardia any more (HTTP $s)" }
        } catch { "an earlier update run's end: $((("$($_.Exception.Message)") -split "`n")[0])" }
    }
}

function Open-EpsUpdateRunTrack {
    <#
      Framework §8.8 for an APPLY: opens the update run (POST /api/install/runs kind 'update') and returns an emitter
      { param($step, $state, $message) } for each stage as it happens (SI's step ids: check, download, verify, build, migrate, apply, health, done, failed). 2.1.160
      UPDATE-STAGES-RETRY (above): the sending is beside the update (EpsStageSender); ~~the first refused event stops the tracking~~ a lost or refused stage never stops the
      rest. One end per run: a second one is not sent. @{ Ok; RunId; Emit; Finish; Sent; Reason }:
        Finish  waits for the rest, inside what is left of the one minute; -> 'taken' | 'kept' (the next start of the update job sends the end again) | 'refused' | 'none'
        Sent    Finish, and was the END taken (a forced order's final counts as reported only then)
      -ConnectionString + -JobRunId: the run's id and its end are kept until the end was taken (never its token). -WaitSeconds: the whole time this may cost. -TryWaitMs: the
      random wait between two tries. -Http = a test's own transport: the same order, tries and end, no thread and no waits.
    #>
    param([AllowEmptyString()][string]$InstallKey, [Parameter(Mandatory)][int]$Ring, [Parameter(Mandatory)][string]$FromVersion, [Parameter(Mandatory)][string]$ToVersion,
          [scriptblock]$Http, [string]$BaseUrl = $script:EpsUpdateBase, [string]$ConnectionString = '', [string]$JobRunId = '', [int]$WaitSeconds = $script:EpsStageWaitSeconds, [int[]]$TryWaitMs = @(15000, 25000), [int]$TimeoutMs = 10000)
    $none = { param($s, $st, $m) }
    # round 7 AA L2 / L3: Sent = the END was taken by Invardia (2xx) - a final counts as reported only then. (Emit itself
    # returns nothing: it is called as a statement inside the apply, where a returned status would join the apply's result.)
    if ("$InstallKey".Trim() -notmatch '^inv-[A-Za-z0-9_-]{20,100}$') { return @{ Ok = $false; RunId = ''; Emit = $none; Finish = { 'none' }; Sent = { $false }; Reason = 'no install key: the update run is not reported' } }
    $base = "$BaseUrl".Trim().TrimEnd('/'); $key = "$InstallKey".Trim()
    $openBody = [ordered]@{ productId = $script:EpsUpdateProduct; kind = 'update'; ring = $Ring; fromVersion = $FromVersion; toVersion = $ToVersion }
    $clock = [Diagnostics.Stopwatch]::new()   # the time the update itself waited for this, in all
    $st = @{ Seq = 0; End = ''; Outcome = ''; Words = ''; EndUtc = ''; EndState = ''; Saved = ''; Http = $Http; Sender = $null; Url = "$base/api/install/events"; Hdr = 'X-Invardia-Install-Token'; Token = ''; RunId = ''; Clock = $clock
             Cs = $ConnectionString; Job = $JobRunId; From = $FromVersion; To = $ToVersion; At = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); Budget = [math]::Max(0, 1000 * $WaitSeconds - $script:EpsStageSpentMs) }; $script:EpsStageSpentMs = 0
    $reason = 'opened'
    if ($Http -or $script:EpsUpdateHttpTransport) {
        $o = if ($Http) { & $Http 'POST' "$base/api/install/runs" $openBody @{ 'X-Invardia-Install-Key' = $key } } else { Invoke-EpsUpdateHttpOnce -Method 'POST' -Url "$base/api/install/runs" -Body $openBody -Headers @{ 'X-Invardia-Install-Key' = $key } -TimeoutSec 10 }
        if ([int]$o.status -ne 201 -or -not "$($o.body.token)") { return @{ Ok = $false; RunId = ''; Emit = $none; Finish = { 'none' }; Sent = { $false }; Reason = "Invardia did not open the update run (HTTP $([int]$o.status))" } }
        $st.RunId = "$($o.body.runId)"; $st.Token = "$($o.body.token)"
        if ("$($o.body.tokenHeader)" -match '^X-Invardia-[A-Za-z-]+$') { $st.Hdr = "$($o.body.tokenHeader)" }; if ("$($o.body.eventsUrl)" -match '^https://') { $st.Url = "$($o.body.eventsUrl)" }
    } else {
        $st.Sender = [EpsStageSender]::new("$base/api/install/runs", $st.Url, $key, (ConvertTo-Json -Compress -InputObject $openBody), $TryWaitMs[0], $TryWaitMs[1], $TimeoutMs)
        $clock.Start(); [void]$st.Sender.WaitOpen([math]::Min(1000 * $script:EpsStageOpenWaitSeconds, $st.Budget)); $clock.Stop()
        if ($st.Sender.Refused) { return @{ Ok = $false; RunId = ''; Emit = $none; Finish = { 'none' }; Sent = { $false }; Reason = "Invardia did not open the update run (HTTP $($st.Sender.OpenStatus))" } }
        if (-not $st.Sender.Opened) { $reason = 'Invardia does not answer now: tried again beside the update, which goes on' }
    }
    # the row that outlives this process: written when the run is open, again with its end (before the end is sent), gone when the end was taken
    $keep = { param([switch]$Gone)
        if ($st.Sender) { $st.RunId = $st.Sender.RunId }
        if (-not $st.Cs -or -not $st.RunId) { return }
        $want = if ($Gone) { 'gone' } elseif ($st.End) { 'end' } else { 'open' }; if ($st.Saved -eq $want) { return }
        if ($Gone -and -not $st.Saved) { return }
        $row = [ordered]@{ id = $st.RunId; run = $st.Job; from = $st.From; to = $st.To; at = $st.At; outcome = $st.Outcome; words = $st.Words; endUtc = $st.EndUtc }
        if ($st.Outcome -eq 'failed') {
            $row.step = $st.End
            try { $fb = Get-EpsRunFallbackCode -Job 'Update' -Text "stopped at '$($st.End)': $($st.Words)" -ErrorClass "$((Get-EpsUplinkErrorClass -Status 'Failed' -Text $st.Words -Job 'Update').ErrorClass)"; if ("$($fb.CauseClass)") { $row.errorClass = "$($fb.CauseClass)" } } catch { }
        }
        Save-EpsRunEnd -ConnectionString $st.Cs -Entry $row -Remove:$Gone
        $st.Saved = $want
    }.GetNewClosure()
    $noAnswer = { param($s) [int]$s -lt 200 -or [int]$s -eq 429 -or [int]$s -ge 500 }
    $emit = {
        param($step, $state, $message)
        if ($st.End) { return }   # one end per run: nothing after it, and never a second one that says something else
        $st.Seq++
        $isEnd = "$step" -in 'done', 'rollback', 'failed' -or "$state" -in 'failed', 'completed'
        $msg = "$message"; if ($isEnd -and $msg.Length -gt 600) { $msg = $msg.Substring(0, 597) + '...' }
        $b = New-EpsStageBody -Seq $st.Seq -Step $step -State $state -Message $msg
        if ($isEnd) { $st.End = "$step"; $st.Words = $msg; $st.EndUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); $st.Outcome = if ("$step" -eq 'rollback') { 'rolledback' } elseif ("$state" -eq 'failed' -or "$step" -eq 'failed') { 'failed' } else { 'done' } }
        [void](& $keep)
        if ($st.Sender) { $st.Sender.Add("$step", (ConvertTo-Json -Compress -Depth 4 -InputObject $b), [bool]$isEnd); return }
        foreach ($i in 1..3) {
            $r = if ($st.Http) { & $st.Http 'POST' $st.Url $b @{ $st.Hdr = $st.Token } } else { Invoke-EpsUpdateHttpOnce -Method 'POST' -Url $st.Url -Body $b -Headers @{ $st.Hdr = $st.Token } -TimeoutSec 10 }
            if (-not (& $noAnswer $r.status)) { break } }
        if ($isEnd) { $st.EndState = if (& $noAnswer $r.status) { 'kept' } elseif ([int]$r.status -lt 300) { 'taken' } else { 'refused' } }
    }.GetNewClosure()
    $finish = {
        if ($st.Sender) {
            $st.Clock.Start(); [void]$st.Sender.Close([int][math]::Max(0, $st.Budget - $st.Clock.ElapsedMilliseconds)); $st.Clock.Stop()
            $st.EndState = if (-not $st.End) { '' } elseif ($st.Sender.EndTaken) { 'taken' } elseif ($st.Sender.EndRefused -or $st.Sender.Refused) { 'refused' } else { 'kept' }
        }
        if (-not $st.End) { [void](& $keep -Gone); return 'none' }   # the update came to its end without one to send (the engine's check gave it): nothing is kept
        if ($st.EndState -eq 'kept') { [void](& $keep); return 'kept' }
        [void](& $keep -Gone); $st.EndState
    }.GetNewClosure()
    @{ Ok = $true; RunId = $(if ($st.Sender) { $st.Sender.RunId } else { $st.RunId }); Emit = $emit; Finish = $finish; Sent = { (& $finish) -eq 'taken' }.GetNewClosure(); Sender = $st.Sender; Clock = $clock; Reason = $reason }
}

# 2.1.89 (the heartbeat hourly): an existing install's support link row still on the OLD default 'every 4h' moves to the new
# default 'every 1h' (Get-EpsDefaultJobSchedule) - only while no person ever set that row (no eps.ConfigChange
# JobSchedule|Uplink journal row: a schedule saved on the Jobs page is the customer's and is never changed)
$script:EpsUplinkScheduleMoveSql = "UPDATE eps.JobSchedule SET Schedule = N'every 1h', UpdatedAtUtc = SYSUTCDATETIME() WHERE Job = N'Uplink' AND Schedule = N'every 4h' AND NOT EXISTS (SELECT 1 FROM eps.ConfigChange WHERE Entity = N'JobSchedule' AND EntityKey = N'Uplink')"
function Sync-EpsUplinkHourly {
    # The update job (the engine's SQL role), every run. Never throws: @{ Moved (rows); Reason }.
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        $x = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query $script:EpsUplinkScheduleMoveSql
        $n = 0; if ("$(@($x)[0])" -match '^\d+$') { $n = [int]"$(@($x)[0])" }
        @{ Moved = $n; Reason = $(if ($n -gt 0) { "the support link's schedule moved from every 4h to every 1h (the heartbeat is hourly since 2.1.89)" } else { '' }) }
    } catch { @{ Moved = 0; Reason = "the support link's schedule could not be checked: $((("$($_.Exception.Message)") -split "`n")[0])" } }
}

# 2.1.103 DEFAULTS-ON-1 at existing installs (Invardia 2026-12-07: a default that WRITES in the customer's tenant never
# switches on at an existing install by itself). TamperMonitor.AutoRestore is the one DEFAULTS-ON-1 default that writes.
# "Existed before 2.1.103" = an eps.Run row started before the cutoff (eps.Run rows are never deleted: the engine has no
# DELETE on eps.Run). The cutoff is the day after the 2.1.103 build, so an install made on the build day counts as
# existing (fail closed: off, Get Started recommends it).
$script:EpsAutoRestoreKey = 'TamperMonitor.AutoRestore'
$script:EpsAutoRestoreCutoffUtc = [datetime]::new(2026, 12, 8, 0, 0, 0, [DateTimeKind]::Utc)   # the same cutoff as $script:EpsInstallAwareCutoffUtc (EPS-Scheduler.ps1), which decides it at READ time
function Sync-EpsAutoRestoreExisting {
    <# The update job, every run (never throws): an install that existed before 2.1.103 and has no TamperMonitor.AutoRestore
       row gets 'false' written ONCE (journaled, by the engine), so its tamper monitor keeps only reporting. A row that
       exists (a person's choice, or this write) is never touched; a new install gets no row (the catalog default 'true').
       Returns @{ Moved; Reason }. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        $actor = 'engine (2.1.103 update)'
        # journaled as the update's own write (Source 'updater', as the other update-time fixes in EPS-TgtSync), never a person's
        $p = @{ n = $script:EpsAutoRestoreKey; a = $actor; cut = $script:EpsAutoRestoreCutoffUtc
                j = ([ordered]@{ value = 'false'; reason = 'the install existed before 2.1.103: a default that writes in the tenant stays off until a person switches it on (DEFAULTS-ON-1)' } | ConvertTo-Json -Compress) }
        $x = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DECLARE @moved INT = 0;
IF NOT EXISTS (SELECT 1 FROM eps.Setting WITH (UPDLOCK, HOLDLOCK) WHERE Name = @n) AND EXISTS (SELECT 1 FROM eps.Run WHERE StartedAtUtc < @cut)
BEGIN
    INSERT INTO eps.Setting (Name, Feature, Value, UpdatedBy) VALUES (@n, N'TamperMonitor', N'false', @a);
    INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, BeforeJson, AfterJson, Source, CommitId) VALUES (@a, N'Setting', @n, N'Update', NULL, @j, N'updater', CONVERT(NVARCHAR(64), NEWID()));
    SET @moved = 1;
END
COMMIT;
SELECT @moved;
"@
        $n = 0; if ("$(@($x)[0])" -match '^\d+$') { $n = [int]"$(@($x)[0])" }
        @{ Moved = $n; Reason = $(if ($n -gt 0) { 'Restore foreign changes automatically stays off at this install (it existed before 2.1.103); Get Started recommends it' } else { '' }) }
    } catch { @{ Moved = 0; Reason = "the automatic restore default could not be checked: $((("$($_.Exception.Message)") -split "`n")[0])" } }
}

function Invoke-EpsUpdateReportOnly {
    <#
      UPDATE-1 point 1.6(g) (2.1.104, framework UPDATE-1.6; owner 2026-10-05 "like pim"): with updates switched OFF
      (Update.Enabled) the update job STILL RUNS on its schedule and REPORTS what it would do - it SENDS NOTHING and CHANGES
      NOTHING: no install key read, no licence knock, no update-run report, no download, no build, no database step, no roll,
      no Key Vault or job write. It reads the anonymous, signed Community channel of the ring this install was last told
      (the stored 'update-head-check' record, else its own ring setting) and verifies it. Returns the Invoke-EpsUpdateCheck
      shape: @{ State; Version; Ring; Gate; Head; Track; Applied; Summary; ReportOnly = $true }. Never throws.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Version, [scriptblock]$Log = { param($l, $m) },
          [scriptblock]$Http, [AllowEmptyString()][AllowNull()][string]$Ring = $env:EPS_RING, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys)
    $ringN = Get-EpsUpdateRing -Ring $Ring; $src = 'own ring setting'
    try {
        $hv = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsUpdateHeadSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')"
        if ($hv.Trim()) { $ho = $hv | ConvertFrom-Json; if ("$($ho.ring)" -match '^[0-3]$') { $ringN = [int]$ho.ring; $src = "the ring Invardia's record gave the last update run ($($ho.ringSource))" } }
    } catch { }
    & $Log 'Notice' "updates are switched OFF at this install (Update.Enabled): this run only REPORTS what it would do - nothing is sent to Invardia, nothing is downloaded or changed"
    $t = try { Get-EpsUpdateTarget -RunningVersion $Version -Ring $ringN -Http $Http -TrustedKeys $TrustedKeys -AppliedSequence (Get-EpsAppliedSequence -Applied (Read-EpsAppliedUpdate -ConnectionString $ConnectionString) -RunningVersion $Version -Channel 'community' -Ring $ringN) } catch { @{ State = 'unreachable'; Version = ''; Reason = "$((("$($_.Exception.Message)") -split "`n")[0])" } }
    $would = switch ("$($t.State)") {
        'available' { "would install $($t.Version) (approved for ring $ringN, verified) - switch 'Install new versions' on to install it" }
        'current'   { "would do nothing: $($t.Reason)" }
        'ahead'     { "would do nothing: $($t.Reason)" }
        'held'      { "would hold: $($t.Reason)" }
        default     { "could not tell ($($t.State)): $($t.Reason)" }
    }
    & $Log 'Info' "report only - ring $ringN ($src): $would"
    @{ State = "$($t.State)"; Version = "$($t.Version)"; Ring = $ringN; Gate = $null; Head = $null; Track = $null; Applied = $null; ReportOnly = $true; SecurityLane = (Test-EpsLaneInstallable -Target $t)
       Summary = "updates are off (Update.Enabled) - report only: $would; nothing sent, nothing changed" }
}

function Invoke-EpsUpdaterImageStep {
    # 2.1.158: the updater's step for the shared image-update job (moved out of Invoke-EpsUpdateCheck, unchanged): every run that installs nothing,
    # and a run with 'Install new versions' off on a version the signed lane brought in (Invoke-EpsUpdateOffRun). As the updater; never throws
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version = '', [Parameter(Mandatory)][string]$Updater, [AllowEmptyString()][string]$Stage = '', [AllowEmptyString()][string]$InstallKey = '', [scriptblock]$ApplyTokenProvider, [scriptblock]$Log = { param($l, $m) })
    if (-not (Get-Command Invoke-EpsImageUpdateConverge -ErrorAction SilentlyContinue)) { return }
    $saved15 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
    try { $iuc = Invoke-EpsImageUpdateConverge -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -Stage "$Stage" } finally { $global:EPS_TokenProvider = $saved15 }
    foreach ($l in @($iuc.Lines)) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } elseif ($iuc.State -eq 'converged') { 'Notice' } else { 'Info' }) $l }
    # 2.1.158: the tool at the same step for more than 24 hours = one warning line, nothing else
    if (Get-Command Invoke-EpsIuStuckPhaseCheck -ErrorAction SilentlyContinue) { $iuStuck = Invoke-EpsIuStuckPhaseCheck -ConnectionString $ConnectionString -Converge $iuc; if ($iuStuck) { & $Log 'Warning' $iuStuck } }
    # 2.1.155 review A (2): the fallback stopped after 2 tries for the same image - ONE alert with the plain reason
    if ($iuc -and "$($iuc.FallbackStopped)" -and (Get-Command Send-EpsImageFallbackStopAlertNow -ErrorAction SilentlyContinue)) {
        $fsA = Send-EpsImageFallbackStopAlertNow -ConnectionString $ConnectionString -Version "$Version" -Reason "$($iuc.FallbackStopped)" -Image "$($iuc.FallbackImage)" -Key "$InstallKey"
        & $Log $(if ($fsA.Sent) { 'Notice' } else { 'Info' }) "image update fallback alert: $($fsA.Reason)"
    }
}
function Invoke-EpsUpdateOffRun {
    <#
      2.1.158 SECURITY-LANE-1 (framework UPDATE-1.6 (g) as clarified 2026-12-19): the update job while 'Install new versions' (Update.Enabled)
      is off. It reports what it would do, as before (Invoke-EpsUpdateReportOnly) - and installs ONE kind of release: one that Invardia signed
      with the security lane, by the normal cycle with every check of it (Invoke-EpsUpdateCheck -UpdatesOff, which judges the lane again).
        all jobs off, or the Update job switched off (or not readable) = the customer's full stop: report only
        -Asked (the 15-minute check started it for a release) or a security release that waited = the cycle asks for this ring's release
        a Pro install, only while $script:EpsFeatureUpdatesOffLive: the nightly run asks too (install key + licence + featureUpdatesOff)
        else the anonymous read of the signed Community channel, as before; a release in it with the signed lane installs
        -Converge / the rest of a security release that came in this way: its one Converge run, and the image-update job it had to leave
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Version, [scriptblock]$Log = { param($l, $m) }, [AllowNull()][object]$RunId = $null,
          [AllowEmptyString()][AllowNull()][string]$Asked = '', [switch]$Converge, [scriptblock]$Http, [AllowEmptyString()][AllowNull()][string]$Ring = $env:EPS_RING, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys)
    if (-not $script:EpsSecurityLaneLive) { $r0 = @{ ConnectionString = $ConnectionString; Version = $Version; Log = $Log; Ring = $Ring; TrustedKeys = $TrustedKeys }; if ($Http) { $r0.Http = $Http }; return (Invoke-EpsUpdateReportOnly @r0) }   # as 2.1.157
    $ro = @{ ConnectionString = $ConnectionString; Version = $Version; Log = $Log; Ring = $Ring; TrustedKeys = $TrustedKeys }; $ck = @{ ConnectionString = $ConnectionString; Version = $Version; Log = $Log; Ring = $Ring; TrustedKeys = $TrustedKeys; RunId = $RunId; UpdatesOff = $true }
    if ($Http) { $ro.Http = $Http; $ck.Http = $Http }
    $stop = try {
        if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Platform.JobsEnabled' -Default 'true')".Trim() -ne 'true') { 'all jobs are switched off' }
        elseif ("$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT CAST(Enabled AS INT) FROM eps.JobSchedule WHERE Job = N'Update'")" -ne '1') { 'the Update job is switched off' }
        else { '' }
    } catch { 'the switches could not be read' }
    if ($stop) { & $Log 'Info' "security updates are not installed either: $stop"; return (Invoke-EpsUpdateReportOnly @ro) }
    # what the last normal update run was, and whether the running version came in by the lane while the switch was off
    $rows = @(); try { $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (30) Status, HeldReason FROM eps.Run WHERE Job = N'Update' AND Status <> N'Running' ORDER BY StartedAtUtc DESC" | Where-Object { $_ -and -not "$($_.HeldReason)".Contains($script:EpsConvergeRunMark) }) } catch { $rows = @() }
    $last = "$(if ($rows.Count) { $rows[0].HeldReason })"
    # to be tried again: it waited, it failed, or the run died without an outcome (with the switch off only a run for a security release can fail so)
    $waited = (Test-EpsLaneRetryReason -HeldReason $last -Night) -or ($rows.Count -and "$($rows[0].Status)" -eq 'Failed')
    $here = "$(@($rows | Where-Object { "$($_.Status)" -eq 'Succeeded' -and "$($_.HeldReason)" -match "updated \S+ -> $([regex]::Escape($Version)) on ring " })[0].HeldReason)".Contains($script:EpsLaneOffMark)
    if ($Converge) { if ($here) { return (Invoke-EpsUpdateCheck @ck -Converge) }; return (Invoke-EpsUpdateReportOnly @ro) }
    $pro = $false; try { $pro = "$(("$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsUpdateHeadSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')" | ConvertFrom-Json).kind)" -eq 'code' } catch { $pro = $false }
    # the whole cycle; an error in it is written as this run's outcome with the mark, so that it is tried again (never only once)
    $take = {
        try { Invoke-EpsUpdateCheck @ck }
        catch {
            $em = "$((("$($_.Exception.Message)") -split "`n")[0])"; if ($em.Length -gt 600) { $em = $em.Substring(0, 597) + '...' }; & $Log 'Error' $em
            @{ State = 'error'; Version = ''; Ring = $null; Gate = $null; Head = $null; Track = $null; Applied = @{ Ok = $false; Step = 'error'; Reason = $em }; Summary = "the update ended with an error: $em ($($script:EpsLaneOffMark))" }
        }
    }
    $u = $null
    if ("$Asked".Trim() -or $waited -or ($pro -and $script:EpsFeatureUpdatesOffLive)) { $u = & $take }
    else {
        $u = Invoke-EpsUpdateReportOnly @ro
        if ($u.SecurityLane -is [bool] -and $u.SecurityLane) { & $Log 'Notice' "$($u.Version) is signed by Invardia as a security release: it is installed although 'Install new versions' is off"; $u = & $take }
    }
    # asked for a release and it could not be read: said so, and tried again as a security release that waited
    if ($u -and $u.ReportOnly -and ("$Asked".Trim() -or $waited) -and "$($u.State)" -in 'unreachable', 'waiting') { $u.Summary = "$(if ("$($u.Summary)".Length -gt 800) { "$($u.Summary)".Substring(0, 797) + '...' } else { "$($u.Summary)" }); the signed release could not be read ($($script:EpsLaneOffMark))" }
    # the security release left the image-update job behind (DEPLOY-3: "the next run moves it") - this run installs nothing, so it does that
    if ($u -and $u.ReportOnly -and $here -and "$env:EPS_UPDATER_CLIENT_ID") { Invoke-EpsUpdaterImageStep -ConnectionString $ConnectionString -Version $Version -Updater "$env:EPS_UPDATER_CLIENT_ID" -Stage $(if (Get-Command ConvertTo-EpsIuStage -ErrorAction SilentlyContinue) { ConvertTo-EpsIuStage "$($u.Ring)" } else { '' }) -Log $Log }
    $u
}
function Invoke-EpsUpdaterCustomerTrust {
    <#
      The update job's customer trust step (CUSTOMER-TRUST-LAYER-1; called by Invoke-EpsUpdateCheck on every run). ARM as the
      UPDATER identity (-ApplyTokenProvider, else id-eps-updater); the vault bundle read as the ENGINE identity (-EngineTokenProvider,
      else this job's EPS_ManagedIdentityClientId = id-eps-engine) - only engine / dbinit / support hold the item right on
      customer-trust-ca, the updater never does (reviewer B BLOCKER 1, 2.1.115). Never throws.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Updater, [scriptblock]$ApplyTokenProvider, [scriptblock]$EngineTokenProvider,
          [scriptblock]$Log = { param($l, $m) })
    $updater = $Updater
    if (-not $EngineTokenProvider) { $EngineTokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r } }
    $saved16 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
    # (reviewer B M3: the last stored block - when the apps / jobs cannot be read, its not-mounted list is kept, never dropped)
    $ctStored = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsCustomerTrustStateName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')" } catch { '' }
    $ctMerge = 'MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);'
    # (reviewer B re-check: the marker 'trust.layer.ever' - set the first time this job runs with the switch on, never cleared
    # (not by -Remove either) - is the ONLY reason an OFF run reads the apps / jobs for leftovers; never on = no ARM read)
    $ctOn = Test-EpsCustomerTrustOnHere
    $ctEver = $ctOn -or $(try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsCustomerTrustEverName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')" -eq '1' } catch { $true })
    if ($ctOn) { try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsCustomerTrustEverName; v = '1' } -Query $ctMerge | Out-Null } catch { & $Log 'Warning' "customer trust layer: the marker not stored: $((("$($_.Exception.Message)") -split "`n")[0])" } }
    # 2.1.115 (CUSTOMER-TRUST-LAYER-1 v4 point 13): the bundle is read from the vault at run time with the ENGINE identity's
    # token (it holds the item right; the updater identity gets no new right) - this job carries no Key Vault reference
    $ctVaultTok = { & $EngineTokenProvider 'https://vault.azure.net' }.GetNewClosure()
    try { $ctc = Invoke-EpsCustomerTrustCheck -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -On $ctOn -StoredText $ctStored -EverOn $ctEver -VaultToken $ctVaultTok } finally { $global:EPS_TokenProvider = $saved16 }
    foreach ($l in @($ctc.Lines)) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } else { 'Info' }) "customer trust layer: $l" }
    if ($ctc.Fact) {
        try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsCustomerTrustStateName; v = (ConvertTo-Json -InputObject $ctc.Fact -Depth 6 -Compress) } -Query $ctMerge | Out-Null
              # (reviewer A re-check (a): when THIS run read the apps / jobs - the hourly refresh renews the time only within 26 h of it)
              if ($ctc.Read) { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsCustomerTrustConvergeName; v = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } -Query $ctMerge | Out-Null } }
        catch { & $Log 'Warning' "customer trust layer: not stored: $((("$($_.Exception.Message)") -split "`n")[0])" }
    }
    # 2.1.143 (CUSTOMER-TRUST-LAYER-1 v7 point 4): a certificate accepted with a warning (a self-signed root, RSA 1024..2047 bits) is
    # kept for the card and recorded in the audit trail as accepted-weak, once per certificate - from the bundle THIS run read
    # 2.1.145: the list follows what is mounted - switched off AND proven off this run (the block says enabled false) = cleared;
    # an unread bundle or one that fails the check keeps it (CT-GUI-WEAK never drops while a weak root is still mounted)
    if ($ctOn -and "$($ctc.Bundle)".Trim()) { [void](Write-EpsCustomerTrustAcceptedWeak -ConnectionString $ConnectionString -Pem "$($ctc.Bundle)" -Log $Log) }
    elseif (-not $ctOn -and $ctc.Fact -and "$($ctc.Fact.enabled)" -eq 'False') { [void](Write-EpsCustomerTrustAcceptedWeak -ConnectionString $ConnectionString -Pem '' -Off -Log $Log) }
}

function Get-EpsConvergeTarget {
    <#
      PURE. 2.1.127 (agreed with Invardia 2026-12-13): the update job's Converge mode (EPS_UPDATE_MODE=Converge) installs
      NOTHING. -Target: the release check's answer. An 'available' target comes back as State 'converge' (the same Version,
      Sequence etc., no download fields) - every install step of the cycle is gated on 'available', so none runs; any other
      state is kept as it is (that run installs nothing already). Reason says what this run does.
    #>
    param([AllowNull()][object]$Target, [string]$RunningVersion = '')
    if (-not $Target) { return @{ State = 'refused'; Version = ''; Sequence = 0; Reason = 'converge only: no release answer'; Size = 0; Sha256 = '' } }
    $c = @{}
    if ($Target -is [System.Collections.IDictionary]) { foreach ($k in @($Target.Keys)) { $c["$k"] = $Target[$k] } }
    else { foreach ($p in $Target.PSObject.Properties) { $c[$p.Name] = $p.Value } }
    if ("$($c.State)" -ne 'available') { $c.ConvergeReason = "converge only - nothing to install ($($c.State))"; return $c }
    foreach ($k in 'DownloadUrl', 'Sha256', 'Size') { [void]$c.Remove($k) }
    $c.State = 'converge'; $c.Sha256 = ''; $c.Size = 0
    $c.AvailableVersion = "$($Target.Version)"
    $c.Reason = "$($Target.Version) is available, not installed by this run (converge only, running $RunningVersion) - the next update run installs it"
    $c
}

function Invoke-EpsUpdateCheck {
    <#
      The update job's whole cycle: check, verify, "update now", the run gate - and (phase 2) the APPLY of an available
      release when the job has its updater identity and no work job runs (else it waits for the next night: owner "Give
      up, retry next night"). -Log { param($level, $msg) }. Seams: -Http, -InstallKey (else read from the Key Vault as the
      uplink does), -TrustedKeys, -UpdaterClientId (else EPS_UPDATER_CLIENT_ID), -ApplyTokenProvider, -Fetch, -CheckOnly.
      Returns @{ State; Version; Ring; Gate; Head; Track; Applied; Summary }. A version that is only reported (no apply)
      is reported to Invardia ONCE per version (the previous run's summary says it was).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Version, [scriptblock]$Log = { param($l, $m) },
          [scriptblock]$Http, [AllowNull()][object]$InstallKey = $null, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys,
          [AllowEmptyString()][AllowNull()][string]$Ring = $env:EPS_RING, [AllowNull()][object]$UpdaterClientId = $null, [switch]$CheckOnly,
          [scriptblock]$ApplyTokenProvider, [scriptblock]$Fetch, [int]$PollSeconds = 15,
          # 2.1.115 (reviewer B BLOCKER 1): the ENGINE identity's token provider - the customer trust step reads the vault item
          # customer-trust-ca with it (the updater identity holds no right on it); default = this job's EPS_ManagedIdentityClientId
          [scriptblock]$EngineTokenProvider,
          # UPD-HOLD: this update run's eps.Run row (the hold is marked on it; none = no hold, the apply waits as before),
          # -QuietProbe { } -> running work job names (default: eps.Run + the ARM executions), -WaitSleep { param($s) }
          [AllowNull()][object]$RunId = $null, [scriptblock]$QuietProbe, [scriptblock]$WaitSleep, [scriptblock]$WaitNow,
          # 2.1.75 review M1: the roll guard for the apply (default New-EpsRollGuard, normal or short by the release); a test passes its own
          [hashtable]$RollGuard,
          # UPDATE-NOW-FORCE-1: the tick's Force-mode message @{ Version; RaisedAt } - acted on only when the signal this run
          # reads itself still orders it; -ForceCancel { param($why) } -> Invoke-EpsForceCancel's answer (a test passes its own)
          [hashtable]$Force, [scriptblock]$ForceCancel,
          # 2.1.127 (agreed with Invardia 2026-12-13): EPS_UPDATE_MODE=Converge - this run installs NOTHING, even when a newer
          # version is available (Get-EpsConvergeTarget), and runs the steps of a run that installs nothing
          [switch]$Converge,
          # 2.1.158 SECURITY-LANE-1: 'Install new versions' is off (job-entry / Invoke-EpsUpdateOffRun) - ONLY a release that carries the signed
          # lane installs; anything else ends as the report-only run does, before anything is written in Azure. Nothing is sent for the licence
          [switch]$UpdatesOff)
    # the lane is not live: an urgent update goes as in 2.1.157 (refused below when updates are off - $knownOff, also when the switch cannot be read);
    # any other run with updates off only reports and never gets here (Invoke-EpsUpdateOffRun)
    $knownOff = [bool]$UpdatesOff
    if ($UpdatesOff -and -not $script:EpsSecurityLaneLive) {
        if (-not $Force) { return (Invoke-EpsUpdateReportOnly -ConnectionString $ConnectionString -Version $Version -Log $Log -Http $Http -Ring $Ring -TrustedKeys $TrustedKeys) }
        $UpdatesOff = [switch]$false
    }
    $ownRing = Get-EpsUpdateRing -Ring $Ring; $ringN = $ownRing
    & $Log 'Info' "update cycle: running $Version, own ring setting $ownRing"
    if (-not $UpdatesOff -or $Converge) {   # 2.1.158: with the switch off these own steps run only once a security release is in (its Converge run)
    # 2.1.89: the heartbeat hourly also on an install made before it (its untouched 'every 4h' row); said only when it moved
    $uh = Sync-EpsUplinkHourly -ConnectionString $ConnectionString
    if ($uh.Reason) { & $Log $(if ($uh.Moved) { 'Notice' } else { 'Info' }) "support link: $($uh.Reason)" }
    # 2.1.103 GUARDS-NOT-SWITCHES-1: the old membership + live switches -> 'EPS fills groups' (once; a value a person set is kept)
    if (Get-Command Sync-EpsTgtFillsGroupsMigration -ErrorAction SilentlyContinue) { $fg = Sync-EpsTgtFillsGroupsMigration -ConnectionString $ConnectionString; if ($fg.Reason) { & $Log $(if ($fg.Moved) { 'Notice' } else { 'Warning' }) "targeting: $($fg.Reason)" } }
    if (Get-Command Sync-EpsIntuneGroupType -ErrorAction SilentlyContinue) { $ig = Sync-EpsIntuneGroupType -ConnectionString $ConnectionString; if ($ig.Reason) { & $Log $(if ($ig.Moved) { 'Notice' } else { 'Warning' }) "targeting: $($ig.Reason)" } }
    # 2.1.148 LIMITS-GONE-1: the open stops of the guards that are gone are closed (a stored limit is not read any more)
    if (Get-Command Close-EpsTgtRetiredStops -ErrorAction SilentlyContinue) { [void](Close-EpsTgtRetiredStops -ConnectionString $ConnectionString -Log $Log) }
    # 2.1.103 DEFAULTS-ON-1 at existing installs: TamperMonitor.AutoRestore (writes in the tenant) stays off where it was off
    $ar = Sync-EpsAutoRestoreExisting -ConnectionString $ConnectionString
    if ($ar.Reason) { & $Log $(if ($ar.Moved) { 'Notice' } else { 'Warning' }) "tamper monitor: $($ar.Reason)" }
    }
    # [object], not [string]: a [string] parameter turns $null into '' and the vault was never read (found live 2026-11-04)
    if ($null -eq $InstallKey) { $k = Get-EpsUplinkKey; $InstallKey = "$($k.Key)"; if (-not $InstallKey) { & $Log 'Info' "no install key ($($k.Reason)): update now and the update run report are skipped" } }
    $updater = if ($null -ne $UpdaterClientId) { "$UpdaterClientId" } else { "$env:EPS_UPDATER_CLIENT_ID" }
    if (-not $ApplyTokenProvider -and $updater) { $ApplyTokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
    # 2.1.142 UPDATE-1.6 (h) (review 2.1.142, BLOCKING): setup's mark on the update job is read ONCE here, before anything - while
    # a setup run by a person holds it, this cycle writes NOTHING in Azure (no licence store or claim, no ring, pool, jobs, image
    # update, web app or size converge, no install): it only says so and ends; the next run (15 min) goes on. A mark that cannot
    # be read = none (the install step reads it again before anything moves); a left-behind one (older than 6 h) is said
    if ($updater -and -not $CheckOnly -and "$env:EPS_SUBSCRIPTION_ID" -and "$env:EPS_RESOURCE_GROUP" -and (Get-Command Get-EpsUpdateJobDeployMark -ErrorAction SilentlyContinue)) {
        $savedDm = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $ApplyTokenProvider
        try { $dmk = Get-EpsUpdateJobDeployMark -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $savedDm }
        if ($dmk.Active) {
            $dmWhy = "deferred: a setup run by a person is changing this install now (marked $($dmk.Since.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)) UTC) - this update run changed nothing in Azure (no licence step, no converge, no install); the next run goes on when setup has ended (UPDATE-1.6 h)"
            & $Log 'Notice' $dmWhy
            return @{ State = 'deferred'; Version = ''; Ring = $ownRing; Gate = $null; Head = $null; Track = $null; Applied = $null; Summary = $dmWhy; Force = $null; ForceIdle = $true; Deferred = $true }
        }
        if ($dmk.Stale) { & $Log 'Warning' "a setup mark on the update job is left behind ('$($dmk.Value)') - this run goes on (UPDATE-1.6 h)" }
    }
    # INSTALL-PRO (2.0.86; SI / PIM's licence path): knock -> pull -> verify -> store (the install's Key Vault, as the
    # updater identity, framework §12.25) -> claim the install key (LIC-01) -> the SIGNED Pro channel (kind 'code', the
    # same verifier, the same sequence guard) instead of the Community channel. No licence = Community, exactly as before;
    # a Community install never knocks.
    $proLicence = ''; $proEdition = 'community'; $fromPro = $false; $licHttp = $Http
    if (Get-Command Invoke-EpsLicenceCycle -ErrorAction SilentlyContinue) {
        $licHttp = if ($Http) { $Http } else { { param($m, $u, $b, $hd) Invoke-EpsUpdateHttp -Method $m -Url $u -Body $b -Headers $hd } }
        $write = if ($CheckOnly -or -not $ApplyTokenProvider) { { param($n, $v) @{ Ok = $false; Reason = 'this run has no updater identity (id-eps-updater) to write the Key Vault' } } }
                 else { { param($n, $v, $x) $s0 = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $ApplyTokenProvider; try { Set-EpsInstallSecret -Name $n -Value $v -ExpiresUtc $x } finally { $global:EPS_TokenProvider = $s0 } } }
        # 2.1.159 SECRET-EXPIRY-1: the stored licence's expiry date, put right as the same identity
        $fixExp = if ($CheckOnly -or -not $ApplyTokenProvider) { $null } else { { param($t, $x) $s0 = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $ApplyTokenProvider; try { Repair-EpsLicenceSecretExpiry -Text $t -ExpiresUtc $x } finally { $global:EPS_TokenProvider = $s0 } } }        # UPLINK-ENROL (2.1.92): an enrollment key the install handed this job as a job secret is claimed FIRST - the new
        # install key stored before anything uses it - and the job secret is removed (also when the claim failed)
        # 2.1.142 UPDATE-1.6 (g): "Request the licence from Invardia automatically" (on by default; a stored override only), read
        # FIRST (review 2.1.142): off = no contact with Invardia for the licence at all - also the enrollment key claim is only said
        $licAuto = try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Update.LicenseAutoRequest' -Default 'true')".Trim() -ne 'false' } catch { $true }   # a failed read = the default (on)
        if ($UpdatesOff) { $licAuto = $false }   # 2.1.158: the switch off - the stored licence is read, nothing is sent for it
        $en = if ($licAuto) { Invoke-EpsEnrollmentFromJobSecret -Http $licHttp -WriteSecret $write -TokenProvider $ApplyTokenProvider -CheckOnly:$CheckOnly -Log $Log }
              else { & $Log 'Info' 'install key claim (enrollment): would claim an enrollment key this job was handed, if any; switched off (Request the license from Invardia automatically) - nothing sent, nothing changed'; @{ Key = '' } }
        if ($en.Key) { $InstallKey = "$($en.Key)" }
        $lc = Invoke-EpsLicenceCycle -ConnectionString $ConnectionString -Version $Version -Http $licHttp -InstallKey "$InstallKey" -WriteSecret $write -RepairExpiry $fixExp -Log $Log -AutoRequest $licAuto
        if ($lc.InstallKey) { $InstallKey = "$($lc.InstallKey)" }
        $proLicence = "$($lc.LicenceText)"; $proEdition = "$($lc.Edition)"
        # LICENCE-REFUSED-ALERT-1 (2.1.104): a licence refused here is said in the run and raised to Invardia at once (eps.licence.refused,
        # proposed - sent only once Invardia's catalogue has the id); never fails the cycle
        if ($lc.Refused -and (Get-Command Send-EpsLicenceRefusedAlertNow -ErrorAction SilentlyContinue) -and -not $UpdatesOff) {
            $lra = Send-EpsLicenceRefusedAlertNow -ConnectionString $ConnectionString -Refused $lc.Refused -Version $Version -Key "$InstallKey"
            & $Log 'Warning' "licence refused: $($lc.Refused.Text) - alert to Invardia: $($lra.Reason)"
        }
    }
    # 2.1.160 UPDATE-STAGES-RETRY: the end of an earlier update that Invardia has not taken yet (or that its process never gave) - one short try each
    if (-not $CheckOnly -and "$InstallKey") { foreach ($l in @(Send-EpsRunEnds -ConnectionString $ConnectionString -InstallKey "$InstallKey" -RunningVersion $Version -OwnRunId "$RunId" -Http $Http)) { & $Log $(if ("$l" -like 'WARNING*') { 'Warning' } else { 'Info' }) "update run to Invardia: $l" } }
    # RING-AUTHORITY-1 (2.1.83): the ring comes from Invardia's record (/head without a ring); the own ring only on the
    # fallbacks Resolve-EpsUpdateRing names; a refusal installs nothing. The head answer is the one "update now" reads.
    # 2.1.106 IMAGE-PATCH-FOR-RUNNING-CODE-1 pt 4: the applied sequence this install stored (0 = none, as before)
    $appliedRow = Read-EpsAppliedUpdate -ConnectionString $ConnectionString
    $rr = Resolve-EpsUpdateRing -InstallKey "$InstallKey" -OwnRing "$ownRing" -Http $Http -RunningVersion $Version -LicenceText $proLicence -AppliedSequence (Get-EpsAppliedSequence -Applied $appliedRow -RunningVersion $Version -Channel $(if ("$proLicence".Trim()) { 'pro' } else { 'community' }))
    $h = $rr.Head; $ringN = [int]$rr.Ring; $ringSource = "$($rr.Source)"
    & $Log $(if ($rr.Refused) { 'Warning' } else { 'Info' }) "update ring: $($rr.Reason)"
    # a check given up on 429 / 503 reports 'waiting' (RING-AUTHORITY-1 4(c), 2.1.92), any other refusal 'refused'
    if ($rr.Refused) { $t = @{ State = $(if ($rr.GaveUp) { 'waiting' } else { 'refused' }); Version = ''; Sequence = 0; Reason = "$($rr.Reason)"; Size = 0; Sha256 = '' } }
    else {
        $t = Get-EpsUpdateTarget -RunningVersion $Version -Ring $ringN -Http $Http -TrustedKeys $TrustedKeys -AppliedSequence (Get-EpsAppliedSequence -Applied $appliedRow -RunningVersion $Version -Channel 'community' -Ring $ringN)
        & $Log $(if ($t.State -in 'refused', 'unreachable') { 'Warning' } else { 'Info' }) "release for ring $ringN`: $($t.State) - $($t.Reason)"
        if ($proEdition -ne 'community' -and (Get-Command Get-EpsProUpdateTarget -ErrorAction SilentlyContinue)) {
            $pt = Get-EpsProUpdateTarget -RunningVersion $Version -Ring $ringN -FeatureUpdatesOff:$UpdatesOff -Http $licHttp -InstallKey $InstallKey -LicenceText $proLicence -Edition $proEdition -TrustedKeys $TrustedKeys -AppliedSequence (Get-EpsAppliedSequence -Applied $appliedRow -RunningVersion $Version -Channel 'pro' -Ring $ringN)
            & $Log $(if ($pt.State -in 'refused', 'unreachable') { 'Warning' } else { 'Info' }) "Pro channel for ring $ringN`: $($pt.State) - $($pt.Reason)"
            if ($pt.State -ne 'community') { $t = $pt; $fromPro = $true }
        }
    }
    # 2.1.160: a download link lives 2 hours at Invardia - an expired one (410 linkExpired) is no failure: Save-EpsReleaseArchive asks for a new link of the SAME
    # release here (the same version and SHA-256) and downloads again, once
    $relRing = $ringN; $relVer = $Version; $relHttp = $Http; $relKeys = $TrustedKeys; $relRow = $appliedRow; $relPro = $fromPro; $relOff = [bool]$UpdatesOff; $relLic = $licHttp; $relKey = "$InstallKey"; $relText = $proLicence; $relEd = $proEdition
    $script:EpsReleaseRelink = {
        param($ver, $sha)
        $n = if ($relPro) { Get-EpsProUpdateTarget -RunningVersion $relVer -Ring $relRing -FeatureUpdatesOff:$relOff -Http $relLic -InstallKey $relKey -LicenceText $relText -Edition $relEd -TrustedKeys $relKeys -AppliedSequence (Get-EpsAppliedSequence -Applied $relRow -RunningVersion $relVer -Channel 'pro' -Ring $relRing) }
             else { Get-EpsUpdateTarget -RunningVersion $relVer -Ring $relRing -Http $relHttp -TrustedKeys $relKeys -AppliedSequence (Get-EpsAppliedSequence -Applied $relRow -RunningVersion $relVer -Channel 'community' -Ring $relRing) }
        if ("$($n.Version)" -eq "$ver" -and "$($n.Sha256)" -eq "$sha" -and "$($n.DownloadUrl)" -match '^https://') { "$($n.DownloadUrl)" } else { '' }
    }.GetNewClosure()
    # 2.1.158 SECURITY-LANE-1: the switch is off and this is no release the signed lane lets through = the report-only end, before anything is
    # written (a Converge run installs nothing and goes on; an urgent update is judged by $enterForce, which refuses it the same way)
    if ($UpdatesOff -and -not $Converge -and -not $Force -and -not (Test-EpsLaneInstallable -Target $t)) {
        $wouldL = switch ("$($t.State)") { 'available' { "would install $($t.Version) (approved for ring $ringN, verified; no signed security release) - switch 'Install new versions' on to install it" } 'held' { "would hold: $($t.Reason)" } { $_ -in 'current', 'ahead' } { "would do nothing: $($t.Reason)" } default { "could not tell ($($t.State)): $($t.Reason)" } }
        & $Log 'Info' "report only - ring $ringN`: $wouldL"
        return @{ State = "$($t.State)"; Version = "$($t.Version)"; Ring = $ringN; Gate = $null; Head = $h; Track = $null; Applied = $null; ReportOnly = $true; SecurityLane = $false; Summary = "updates are off (Update.Enabled) - report only: $wouldL; nothing changed" }
    }
    if ($UpdatesOff -and (Test-EpsLaneInstallable -Target $t) -and -not $Converge) { & $Log 'Notice' "'Install new versions' is off; $($t.Version) is signed by Invardia as a security release - it is installed" }
    if (-not $rr.Refused) {
        # 2.1.104 RELEASE-CONTROL pt 2/4: the wave this ring's signed answer named (none = cleared) - an answer that did not verify
        # or did not come keeps the last one (EPS-Guard.ps1)
        if ($t.State -notin 'refused', 'unreachable', 'waiting' -and -not $t.LowerSequence -and (Get-Command Save-EpsUpdateWave -ErrorAction SilentlyContinue)) { Save-EpsUpdateWave -ConnectionString $ConnectionString -Wave $t.Wave }
    }
    # 2.1.127 Converge mode: an available version is NOT installed by this run - the target becomes 'converge' (never
    # 'available'), so the apply, the rights gate and the update-run report are all left out and every step of a run that
    # installs nothing runs. Said once; the next normal update run installs it.
    if ($Converge) { $t = Get-EpsConvergeTarget -Target $t -RunningVersion $Version; & $Log 'Info' "update cycle (EPS_UPDATE_MODE=Converge): $(if ($t.ConvergeReason) { $t.ConvergeReason } else { $t.Reason })" }
    # UPD-03 (2.0.97): what the tick needs to ask "update now" every 15 minutes - the ring, the channel, the vault (no key,
    # no licence: the tick reads the key from the vault itself). Never fails the update.
    # WORKER-UPD (2.0.102, framework §5.5): + the version this install RUNS - the hybrid worker's daily update follows it
    # RING-AUTHORITY-1: + ringSource ('record' | 'own': the heartbeat reports it as Update.ringSource) and ownRing (the
    # tick's fallback); a refused ring check keeps the last stored values (nothing was decided by this run)
    if (-not $rr.Refused) { try {
        $hcv = [ordered]@{ ring = $ringN; ringSource = $ringSource; ownRing = $ownRing; kind = $(if ($proEdition -ne 'community') { 'code' } else { 'community' }); vault = "$(Get-EpsUplinkVaultName)"; version = "$Version"
                  # 2.1.108 (Invardia): the applied manifest (update.applied) so the tick's head check passes the applied sequence
                  # too (the tick reads eps.Setting only); it counts only while that version runs (Get-EpsAppliedSequence)
                  applied = $(if ("$appliedRow".Trim()) { try { "$appliedRow" | ConvertFrom-Json } catch { $null } }) } | ConvertTo-Json -Compress -Depth 4
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsUpdateHeadSetting; v = $hcv } -Query @'
MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)'
WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');
'@ | Out-Null
    } catch { & $Log 'Warning' "update now: the tick's check could not be prepared ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
    # RING-ENV-ALIGN-1 (2.1.104): Invardia's RECORD answered the ring - the jobs that carry EPS_RING (support link: the heartbeat's
    # Ring; update job: the own ring of a fallback) are set to it, written and read back as the updater identity (it already
    # PATCHes its jobs). Before any roll, so a roll copies the record's ring. Never fails the cycle; own-ring / refused = untouched.
    if (-not $rr.Refused -and $ringSource -eq 'record' -and $updater -and -not $CheckOnly -and (Get-Command Invoke-EpsRingEnvConverge -ErrorAction SilentlyContinue)) {
        $savedRing = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try { $ringEnv = Invoke-EpsRingEnvConverge -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -Ring $ringN -PollSeconds $PollSeconds } finally { $global:EPS_TokenProvider = $savedRing }
        foreach ($l in @($ringEnv.Lines)) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } elseif ($ringEnv.State -eq 'converged') { 'Notice' } else { 'Info' }) $l }
    }
    # always said (found live 2026-11-04: a silent skip hid why no head call was made)
    & $Log $(if ($InstallKey -and $h.Status -ne 200) { 'Warning' } else { 'Info' }) "update now: $($h.Reason)$(if ($h.Status) { " (HTTP $($h.Status))" })"
    $g = Get-EpsUpdateRunGate -ConnectionString $ConnectionString
    & $Log 'Info' "run gate: $($g.Reason)"
    $track = $null; $applied = $null
    # UPDATE-NOW-FORCE-1: confirm the order with Invardia ITSELF (the message only asks), then decide what this run may do.
    # Any answer other than "updated" is a failure reported at once (framework §8.18), never "waiting". Review round 1
    # (2.1.81): the signal is read up to 3 times; an order that cannot be read ends the run FAILED and is reported, and is
    # NOT used up (the tick starts it again); a confirmed order is claimed in eps.Setting 'update.force-order' (version +
    # raisedAt, compare-and-set) BEFORE anything is cancelled - a second run for the same order does nothing.
    $forceOn = $false; $forceRes = $null; $forceNot = ''; $forceDup = $false; $forceClaimed = $false; $fsg = $null; $forcePermanent = $false; $forceFromMessage = $false
    # (dot-sourced: it sets the variables above in THIS scope; $fsg = the confirmed signal, $Force = the order)
    $enterForce = {
        $forceOn = $true
        $forceRes = @{ Updated = $false; Version = "$($Force.Version)"; RaisedAt = "$($Force.RaisedAt)"; Outcome = '' }
        $fwords = if ("$($fsg.ForceReason)") { " - '$($fsg.ForceReason)'" } else { '' }
        & $Log 'Notice' "URGENT update from Invardia support: confirmed with Invardia - $($Force.Version) (raised $($Force.RaisedAt))$fwords"
        $fv = $null; $rv = $null; $tv = $null
        [void][version]::TryParse("$($Force.Version)", [ref]$fv); [void][version]::TryParse("$Version", [ref]$rv); [void][version]::TryParse("$($t.Version)", [ref]$tv)
        if ($fv -and $rv -and $rv -ge $fv) { $forceRes.Updated = $true; $forceRes.Outcome = "updated: this install already runs $Version (the order named $($Force.Version)) - nothing cancelled" }
        elseif (-not $updater -or $CheckOnly) { $forceNot = 'this install has no updater identity (id-eps-updater): one install run with this release adds it'; $forcePermanent = $true }
        elseif ($t.State -ne 'available') { $forceNot = "the signed release of ring $ringN is not installable ($($t.State): $($t.Reason)) - a force never widens what may be installed" }
        elseif (-not $tv -or -not $fv -or $tv -lt $fv) { $forceNot = "the signed release of ring $ringN is $($t.Version), older than the ordered $($Force.Version) - a force never installs what the ring has not approved" }
        # review round 2 D L2: a reason a later check may clear (the ring behind the order) is reported, NOT claimed (at most 3
        # starts); round 3 E L5: a PERMANENT one (no updater identity) is claimed with its outcome - reported once, never retried
        if ($forceNot) { $forceRes.Outcome = "NOT updated: $forceNot"; if (-not $forcePermanent) { return } }
        # round 5 U1: an order the TICK already gave its final (given up, or done) is final here too - nothing claimed, cancelled or
        # reported; its outcome is written into the order mark once, so every reader finds it in one place
        $tf = if (Get-Command Test-EpsForceFinal -ErrorAction SilentlyContinue) { Test-EpsForceFinal -ConnectionString $ConnectionString -Version "$($Force.Version)" -RaisedAt "$($Force.RaisedAt)" } else { @{ Final = $false } }
        if ($tf.Final) {
            & $Log 'Warning' "urgent update: NOT acted on by this run - the engine check already gave this order its final outcome ($($tf.Kind): $($tf.Text))"
            # (round 6: the claim refuses an order with a final, so the mark is written directly - only when it holds no outcome yet)
            $mk0 = Get-EpsForceOrderMark -ConnectionString $ConnectionString
            if (-not ($mk0.Read -and "$($mk0.Version)" -eq "$($Force.Version)" -and "$($mk0.RaisedAt)" -eq "$($Force.RaisedAt)" -and "$($mk0.Outcome)".Trim())) {
                $mv0 = [ordered]@{ version = "$($Force.Version)"; raisedAt = "$($Force.RaisedAt)"; runId = "$RunId"; claimedUtc = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } | ConvertTo-Json -Compress
                try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsForce.OrderSetting; v = $mv0 } -Query "MERGE eps.Setting WITH (HOLDLOCK) AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');") } catch { }
                [void](Set-EpsForceOrderOutcome -ConnectionString $ConnectionString -Version "$($Force.Version)" -RaisedAt "$($Force.RaisedAt)" -Outcome $(if ("$($tf.Kind)" -eq 'done') { 'updated' } else { 'not-updated' }) -Text "the engine check's final: $($tf.Text)")
            }
            $forceOn = $false; $forceRes = $null; $forceNot = ''; $forceDup = $true
            return
        }
        # round 8 X1 (b): a run that would ACT on the order (cancel, install) first asks ARM, as the updater identity, whether
        # ANOTHER update execution is active. Yes, or a list it cannot read in full = it does not take the order (a temporary
        # block: the tick's start is given back, the 2-h bound decides) - never two updates at once. No = the dead Running
        # Update rows are closed (by RunId, compare-and-set) and the order is claimed.
        if (-not $forceRes.Updated -and -not $forcePermanent) {
            $ox = if ($script:EpsForce.OtherUpdateRuns) { & $script:EpsForce.OtherUpdateRuns } else {
                $savedX = $global:EPS_TokenProvider
                $global:EPS_TokenProvider = if ($ApplyTokenProvider) { $ApplyTokenProvider } else { { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
                try {
                    # (round 9 AF H1: the update job's AZURE name per install - Names.UpdateJob - never the queue key)
                    Get-EpsForceUpdateExecutions -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP"
                } catch { @{ Read = $false; Active = @(); Reason = "$((("$($_.Exception.Message)") -split "`n")[0])" } }
                finally { $global:EPS_TokenProvider = $savedX }
            }
            if (-not $ox.Read -or @($ox.Active).Count) {
                $forceNot = if (-not $ox.Read) { "the update job's executions could not be read in full ($($ox.Reason)) - nothing closed or taken on a doubt" } else { "$($ox.Reason) - this run does not take the order (never two updates at once)" }
                $forceRes.Outcome = "NOT updated: $forceNot"
                & $Log 'Warning' "urgent update: NOT acted on by this run - $forceNot"
                # (a start from the tick's message is given back on the state row - a temporary block never uses up its 3 starts)
                if ($forceFromMessage) {
                    $stB = Get-EpsForceState -ConnectionString $ConnectionString
                    if ($stB.Read -and $stB.Kind -eq 'open' -and $stB.Version -eq "$($Force.Version)" -and $stB.RaisedAt -eq "$($Force.RaisedAt)" -and [int]$stB.Starts -gt 0 -and $stB.FirstSeenUtc) {
                        [void](Set-EpsForceState -ConnectionString $ConnectionString -Old $stB.Raw -New "force-open:$($Force.Version)|$($Force.RaisedAt)|$([int]$stB.Starts - 1)|$(ConvertTo-EpsForceUtcText $stB.FirstSeenUtc)" -Exists $true)
                    }
                }
                return
            }
            & $Log 'Info' "urgent update: $($ox.Reason)"
            $dc = Close-EpsForceDeadUpdateRuns -ConnectionString $ConnectionString -Self $RunId
            foreach ($l in @($dc.Lines)) { & $Log $(if ("$l" -like 'WARNING*') { 'Warning' } else { 'Notice' }) "urgent update: $l" }
        }
        $cl = Request-EpsForceOrderClaim -ConnectionString $ConnectionString -Version "$($Force.Version)" -RaisedAt "$($Force.RaisedAt)" -RunId $RunId
        if ($cl.Final) { & $Log 'Warning' "urgent update: NOT acted on by this run - $($cl.Reason)"; $forceOn = $false; $forceRes = $null; $forceNot = ''; $forceDup = $true; return }
        if ($cl.Claimed) {
            $forceClaimed = $true; & $Log 'Info' "urgent update: $($cl.Reason)"
            # review round 4 T1: alive = progress - every log line of this run beats the order mark (at most every 2 min)
            $bLog = $Log; $bBox = @{ At = [datetime]::UtcNow }; $bCs = $ConnectionString; $bV = "$($Force.Version)"; $bR = "$($Force.RaisedAt)"; $bEvery = [int]$script:EpsForce.BeatMinutes
            $Log = { param($l, $m) & $bLog $l $m; if (([datetime]::UtcNow - $bBox.At).TotalMinutes -ge $bEvery) { $bBox.At = [datetime]::UtcNow; [void](Set-EpsForceOrderBeat -ConnectionString $bCs -Version $bV -RaisedAt $bR) } }.GetNewClosure()
            # round 5 S L3: the long waits that write no log line (an ARM operation, the build, the database job, the roll) beat too
            $script:EpsWaitBeat = { if (([datetime]::UtcNow - $bBox.At).TotalMinutes -ge $bEvery) { $bBox.At = [datetime]::UtcNow; [void](Set-EpsForceOrderBeat -ConnectionString $bCs -Version $bV -RaisedAt $bR) } }.GetNewClosure()
            # round 5 T L2: updates switched off since the tick started it - the order is given up (final, once), nothing cancelled
            $offWhy = ''; $offUnread = $false
            # 2.1.158: this run knows already that 'Install new versions' is off (-UpdatesOff) - no read decides that again
            if ($knownOff -and -not (Test-EpsLaneInstallable -Target $t)) { $offWhy = 'the feature is switched off (Update.Enabled)' }
            else { try {
                # (round 6 W L3: the tick's own rule - anything but 'true' is off; an unset setting takes the catalog default, on)
                $ue = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = 'Update.Enabled' } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')".Trim()
                $pe = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = 'Platform.JobsEnabled' } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')".Trim()
                # 2.1.158 SECURITY-LANE-1: the signed lane passes THIS switch only; all jobs off and the job off stay a full stop
                if ($ue -and $ue -ne 'true' -and -not (Test-EpsLaneInstallable -Target $t)) { $offWhy = 'the feature is switched off (Update.Enabled)' }
                elseif ($pe -and $pe -ne 'true') { $offWhy = 'all jobs are switched off (Platform.JobsEnabled)' }
                elseif ("$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT CAST(Enabled AS INT) FROM eps.JobSchedule WHERE Job = N'Update'")" -eq '0') { $offWhy = 'the job is switched off' }
            } catch { $offUnread = $true } }
            # 2.1.158: a switch that cannot be read never counts as on. The order is handed back (no outcome): the state row open again, the claim
            # taken off - the next engine check starts it again (bounded by the 2 hours an order may wait)
            if ($offUnread -and -not $forceRes.Updated) {
                $stU = Get-EpsForceState -ConnectionString $ConnectionString
                if ($stU.Read -and $stU.Kind -eq 'claimed' -and "$($stU.ClaimRunId)" -eq "$RunId") { [void](Set-EpsForceState -ConnectionString $ConnectionString -Old $stU.Raw -New "force-open:$($Force.Version)|$($Force.RaisedAt)|0|$(ConvertTo-EpsForceUtcText $stU.FirstSeenUtc)" -Exists $true) }
                if (Remove-EpsForceOrderClaim -ConnectionString $ConnectionString -Version "$($Force.Version)" -RaisedAt "$($Force.RaisedAt)") { $forceClaimed = $false }
                if (-not $forceNot) { $forceNot = 'whether updates are switched on at this install could not be read'; $forceRes.Outcome = "NOT updated: $forceNot" }
            }
            if ($offWhy -and -not $forceNot) { $forceNot = "updates are switched off at this install ($offWhy)"; $forceRes.Outcome = "NOT updated: $forceNot" }
        }
        else {
            # another run has this order (a returned message, a racing wake-up): the state row's compare-and-set refused it - this
            # run does NOTHING
            & $Log 'Warning' "urgent update: NOT acted on by this run - $($cl.Reason)"
            $forceOn = $false; $forceRes = $null; $forceNot = ''; $forceDup = $true
        }
    }
    if ($Force) {
        # round 10 AH L2 / AG L4: this run writes its own RunId on the order's OPEN state row - the tick then leaves out exactly
        # this row (a forced run that crashes before its claim), never any other running update row
        if ($RunId -and (Get-Command Get-EpsForceState -ErrorAction SilentlyContinue)) {
            $stO = Get-EpsForceState -ConnectionString $ConnectionString
            if ($stO.Read -and $stO.Kind -eq 'open' -and $stO.Version -eq "$($Force.Version)" -and $stO.RaisedAt -eq "$($Force.RaisedAt)" -and $stO.FirstSeenUtc) {
                [void](Set-EpsForceState -ConnectionString $ConnectionString -Old $stO.Raw -New "force-open:$($Force.Version)|$($Force.RaisedAt)|$([int]$stO.Starts)|$(ConvertTo-EpsForceUtcText $stO.FirstSeenUtc)|$RunId" -Exists $true)
            }
        }
        $fsg = Get-EpsUpdateSignal -InstallKey "$InstallKey" -Ring $ringN -Http $Http
        for ($fi = 1; [int]$fsg.Status -ne 200 -and $fi -lt [int]$script:EpsForce.SignalTries; $fi++) {
            & $Log 'Info' "urgent update: Invardia's signal was not read ($($fsg.Reason)) - read again ($($fi + 1) of $($script:EpsForce.SignalTries))"
            Start-Sleep -Seconds $script:EpsUpdateRereadSeconds
            $fsg = Get-EpsUpdateSignal -InstallKey "$InstallKey" -Ring $ringN -Http $Http
        }
        $fcf = Test-EpsForceSignalConfirm -Signal $fsg -Version "$($Force.Version)" -RaisedAt "$($Force.RaisedAt)"
        if ([int]$fsg.Status -ne 200) {
            # unreadable: a FAILED run, reported now; the order is not used up (no claim) - the next 15-minute check starts it again
            $forceOn = $true
            $forceRes = @{ Updated = $false; Version = "$($Force.Version)"; RaisedAt = "$($Force.RaisedAt)"; Outcome = '' }
            $forceNot = "the order could not be confirmed with Invardia: $($fsg.Reason)"
            $forceRes.Outcome = "NOT updated: $forceNot"
        }
        elseif (-not $fcf.Ok) {
            # review round 9 AE M1: a Force-mode start whose order is NOT confirmed (withdrawn, or a newer raisedAt) does NOTHING - no
            # normal cycle, no apply, no roll (it got its row past the normal run's guard, so it must never install beside a live
            # normal run). It ends Succeeded with this text; the engine check decides again.
            $sumU = "$($script:EpsForce.IdleText) - $($fcf.Reason); nothing to do in this run (the engine check decides again)"
            & $Log 'Warning' $sumU
            return @{ State = $t.State; Version = $t.Version; Ring = $ringN; Gate = $g; Head = $h; Track = $null; Applied = $null; Summary = $sumU; Force = $null; ForceIdle = $true }
        }
        else { $forceFromMessage = $true; . $enterForce }
        # round 10 AH L1: a Force-mode run that did NOT take the order returns HERE - no vault PATCH, no SQL-group converge, no
        # registration sync, no image prune beside a live run; it ends Succeeded with its "NOT updated yet" words (not final, not
        # reported) - AH L4: and no update.force audit (only a run that took the order, or a final, is audited)
        if (-not $forceClaimed) {
            $why = if ($forceRes -and "$($forceRes.Outcome)") { ("$($forceRes.Outcome)" -replace '^NOT updated: ', 'NOT updated yet: ') + ' - the order stays open: the next engine check tries again (its final outcome is reported then)' } else { 'another update run or the engine check has this order (claimed, or its final is in)' }
            if ($forceRes) { $forceRes.Outcome = $why; $forceRes.Claimed = $false }
            $sumI = "$($script:EpsForce.IdleText) - urgent update to $($Force.Version) (raised $($Force.RaisedAt)): $why"
            & $Log 'Warning' $sumI
            return @{ State = $t.State; Version = $t.Version; Ring = $ringN; Gate = $g; Head = $h; Track = $null; Applied = $null; Summary = $sumI; Force = $forceRes; ForceIdle = $true }
        }
    }
    # PHASE 2 (UPDATER-1 apply): the update job has its own identity id-eps-updater (EPS_UPDATER_CLIENT_ID); without it
    # (an install made before it) the job only checks and reports, as phase 1 did
    # framework installer rule 11: EVERY run with the updater identity re-enforces + reads back a private install's vault shape
    $vault = $null
    if ($updater -and -not $CheckOnly -and (Get-Command Invoke-EpsVaultShapeCheck -ErrorAction SilentlyContinue)) {
        $saved0 = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $ApplyTokenProvider
        try { $vault = Invoke-EpsVaultShapeCheck -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $saved0 }
        & $Log $(if ($vault.State -in 'failed', 'unproven' -or "$($vault.Note)") { 'Warning' } else { 'Info' }) "key vault shape (rule 11): $($vault.State) - $($vault.Reason)"
    }
    # framework §4.5 SQL-ADMIN-GROUP G2/G4/G5 (the owner: "both setup and upd"): EVERY run with the updater identity
    # converges the database setup identity's membership of the SQL admin group and renews a time-limited one ending
    # within 30 days; reports its own Graph roles and a non-role-assignable group (a finding). Never fails the run here:
    # a refusal is a warning (an update's apply converges again and does not start the database job without it).
    if ($updater -and -not $CheckOnly -and (Get-Command Invoke-EpsSqlAdminGroupConverge -ErrorAction SilentlyContinue)) {
        $saved2 = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $ApplyTokenProvider
        try {
            $cv = Invoke-EpsSqlAdminGroupConverge -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP"
            foreach ($l in $cv.Lines) { & $Log $(if ($l -match '^(WARNING|FINDING)|WARNING:') { 'Warning' } else { 'Info' }) "SQL admin group: $l" }
        } catch { & $Log 'Warning' "SQL admin group: $((("$($_.Exception.Message)") -split "`n")[0])" }
        finally { $global:EPS_TokenProvider = $saved2 }
    }
    # SEC-10 (2.1.2): the Key Vault setup steps as read now -> eps.UplinkState 'setup.keyvault' (the heartbeat's setupSteps
    # keyvault-purge-protection / keyvault-secrets-only, how updater); a failed read leaves the last stored value
    if ($updater -and -not $CheckOnly -and (Get-Command Get-EpsKeyVaultSetupFact -ErrorAction SilentlyContinue)) {
        $saved3 = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $ApplyTokenProvider
        try { $kvf = Get-EpsKeyVaultSetupFact -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $saved3 }
        & $Log 'Info' "Key Vault (SEC-10): $($kvf.Reason)"
        if ($kvf.Fact) {
            # OWN-RESOURCE-1 (2.1.139): the vault check's one line rides in the detail of the existing step keyvault-purge-protection
            if ($vault -and "$($vault.Note)") { $kvf.Fact.note = "$($vault.Note)" }
            try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = ($kvf.Fact | ConvertTo-Json -Compress) } -Query "MERGE eps.UplinkState AS d USING (SELECT N'setup.keyvault' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'setup.keyvault', @v);" | Out-Null }
            catch { & $Log 'Warning' "Key Vault (SEC-10): not stored: $($_.Exception.Message)" }
        }
    }
    # 2.1.120 (owner decision d9d532f5 "A) Queue start - the existing wake pattern", RIGHTS-1 point 7b; reviewer D M): the update
    # job's queue is read and counted as id-eps-updater once it holds its two rights there, else as the engine (the per-install
    # swap is Invardia's, task 23ce95c6). On EVERY run with the updater identity - also when a version is available, BEFORE the
    # apply and before the rights read (which reports the engine's two on eps-update as kept until the updater reads) - stored
    # as eps.UplinkState 'update.queueRead' (the heartbeat's setup step update-queue-reader, Invardia's signal before it removes
    # the engine's two). As the updater identity, never fails the cycle.
    $uqc = $null
    if ($updater -and -not $CheckOnly -and (Get-Command Invoke-EpsUpdateQueueReadConverge -ErrorAction SilentlyContinue)) {
        $saved15 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try { $uqc = Invoke-EpsUpdateQueueReadConverge -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $saved15 }
        foreach ($l in @($uqc.Lines)) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } elseif ($uqc.State -eq 'converged') { 'Notice' } else { 'Info' }) $l }
        try {
            $uqv = ConvertTo-Json -Compress -InputObject (ConvertTo-EpsUpdateQueueReadFact -Converge $uqc)
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $uqv } -Query "MERGE eps.UplinkState AS d USING (SELECT N'update.queueRead' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'update.queueRead', @v);" | Out-Null
        } catch { & $Log 'Warning' "update queue: the state could not be recorded: $((("$($_.Exception.Message)") -split "`n")[0])" }
    }
    # 2.1.76 RIGHTS-1.8 (framework, Invardia 2026-11-10): every identity's LIVE Azure + Graph rights against eps-rights.json,
    # read only, as the updater -> eps.UplinkState 'setup.rights' (the heartbeat's setup steps live-rights-<role>); a missing right
    # names Invardia's Support-app step (EPS grants nothing, RIGHTS-1); an extra one is reported only. A failed read leaves
    # the last stored value; the feature rows are judged from the optional components' state (RIGHTS-1.7)
    # 2.1.106 (Invardia ruling 2026-12-08): ... from their rights NEED - a component that is on but writes nothing (tagging in
    # Preview, the tamper monitor without automatic restore) is judged 'off' here: its write right is "not needed", never missing
    $rlf = $null   # CHANGE-PREREQ-1 point 6 (2.1.121): this run's live rights read, judged before any install below
    if ($updater -and -not $CheckOnly -and (Get-Command Get-EpsRightsLiveFact -ErrorAction SilentlyContinue)) {
        $feat = @{}
        if (Get-Command Get-EpsOptionalComponents -ErrorAction SilentlyContinue) { try { foreach ($oc in @((Get-EpsOptionalComponents -ConnectionString $ConnectionString).components)) { if ($oc) { $feat["$($oc.key)"] = $(if ("$($oc.rightsNeed)" -like 'not needed*') { 'off' } else { "$($oc.state)" }) } } } catch { $feat = @{} } }
        $saved9 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try { $rlf = Get-EpsRightsLiveFact -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -Features $feat -PerChangeKept @(if (Get-Command Get-EpsTgtPerChangeKept -ErrorAction SilentlyContinue) { Get-EpsTgtPerChangeKept -ConnectionString $ConnectionString }) -UpdateQueueReader "$(if ($uqc) { $uqc.Reader })" -ConnectionString $ConnectionString } finally { $global:EPS_TokenProvider = $saved9 }
        & $Log $(if ($rlf.Fact -and @($rlf.Fact.identities | Where-Object { $_.state -eq 'missing' }).Count) { 'Warning' } else { 'Info' }) "rights (RIGHTS-1.8): $($rlf.Reason)"
        if ($rlf.Fact) {
            try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = (ConvertTo-Json -InputObject $rlf.Fact -Depth 6 -Compress) } -Query "MERGE eps.UplinkState AS d USING (SELECT N'setup.rights' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'setup.rights', @v);" | Out-Null }
            catch { & $Log 'Warning' "rights (RIGHTS-1.8): not stored: $($_.Exception.Message)" }
        }
    }
    # framework rule 11g (5): the build pool as read now -> eps.UplinkState 'buildpool' (the uplink sends it); no pool = ''
    # (the heartbeat field is then left out); a failed read leaves the last stored value as it was
    if ($updater -and -not $CheckOnly -and (Get-Command Get-EpsBuildPoolFact -ErrorAction SilentlyContinue)) {
        $saved1 = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $ApplyTokenProvider
        # 2.1.142 (rule 11g.3 + 11d, DELIVERY-CONTRACT-1): -Converge - an S1 pool made again at S2, a recreate finished, a missing
        # return route REPORTED (a Warning in this run) - never made
        try { $bp = Get-EpsBuildPoolFact -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -LowerEpsRaise -Converge } finally { $global:EPS_TokenProvider = $saved1 }
        & $Log $(if ("$($bp.Reason)" -match 'WARNING') { 'Warning' } else { 'Info' }) "build pool (rule 11g): $($bp.Reason)"
        if ($null -ne $bp.None) {
            $bv = if ($bp.None) { '' } else { ($bp.Fact | ConvertTo-Json -Compress) }
            try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $bv } -Query "MERGE eps.UplinkState AS d USING (SELECT N'buildpool' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'buildpool', @v);" | Out-Null }
            catch { & $Log 'Warning' "build pool: not stored: $($_.Exception.Message)" }
        }
    }
    # 2.1.108 WEBAPP-HEALTH-SIGNAL-1: the web app's restarts and failed health probes -> eps.UplinkState 'webapp.health' (the
    # heartbeat's WebApp block); as the updater identity, every run; a failed read stores nothing; never fails the cycle
    if ($updater -and -not $CheckOnly -and (Get-Command Get-EpsWebAppHealthFact -ErrorAction SilentlyContinue) -and (Get-Command Invoke-EpsLaQuery -ErrorAction SilentlyContinue)) {
        $saved15 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try { $wah = Get-EpsWebAppHealthFact -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $saved15 }
        & $Log 'Info' "web app health (WEBAPP-HEALTH-SIGNAL-1): $($wah.Reason)"
        if ($wah.Fact) {
            try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsWebAppHealthName; v = ($wah.Fact | ConvertTo-Json -Compress) } -Query 'MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);' | Out-Null }
            catch { & $Log 'Warning' "web app health: not stored: $((("$($_.Exception.Message)") -split "`n")[0])" }
        }
    }
    # 2.1.111 CUSTOMER-TRUST-LAYER-1: while the customer trust setting is on (this job's own EPS_CustomerTrust; read again from ARM
    # before each write), every job and the web app carry the layer (written only where it is missing, each read back) as the
    # updater identity; then the TrustLayer block (never the PEM) -> eps.UplinkState 'trust.layer' (the heartbeat's TrustLayer,
    # the app's read-only card, the expiry alerts). OFF = only a leftover is taken off; the block says enabled false. Never fails
    # the cycle.
    if ($updater -and -not $CheckOnly -and (Get-Command Invoke-EpsCustomerTrustCheck -ErrorAction SilentlyContinue)) {
        # 2.1.115 (reviewer B BLOCKER 1): ARM as the updater identity, the vault read as the ENGINE identity (-EngineTokenProvider)
        Invoke-EpsUpdaterCustomerTrust -ConnectionString $ConnectionString -Updater $updater -ApplyTokenProvider $ApplyTokenProvider -EngineTokenProvider $EngineTokenProvider -Log $Log
    }
    # SECAUDIT-1a (Invardia ruling 2026-11-07): the web app registration's own settings, as its OWNER (the updater identity) -
    # every run, never fails the cycle; the install run hands the ownership over
    if ($updater -and -not $CheckOnly -and (Get-Command Sync-EpsWebRegistrationAsOwner -ErrorAction SilentlyContinue)) {
        $saved2 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try {
            $wr = Sync-EpsWebRegistrationAsOwner -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP"
            # §12.30: the Invardia Support app found by its tag, enrolled in EPS's own list, its Entra assignment read back
            if (Get-Command Sync-EpsSupportAppEnrolment -ErrorAction SilentlyContinue) { $wr.Lines = @($wr.Lines) + @((Sync-EpsSupportAppEnrolment -ConnectionString $ConnectionString -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP").Lines) }
        } finally { $global:EPS_TokenProvider = $saved2 }
        foreach ($l in $wr.Lines) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } else { 'Info' }) $l }
    }
    # 2.1.156 RETIRED-RIGHT (RIGHTS-WARN-1, owner 2026-12-18: "never remove a right before its replacement is proven working at that
    # install"): every run reads whether the engine still holds a right this version no longer lists, and says that it is kept.
    # Removed nowhere. As the updater identity (Graph and ARM READ); never fails the cycle.
    if ($updater -and -not $CheckOnly -and "$env:EPS_SUBSCRIPTION_ID" -and "$env:EPS_RESOURCE_GROUP" -and "$env:EPS_TENANT_ID" -and (Get-Command Invoke-EpsRetiredRightsCheck -ErrorAction SilentlyContinue)) {
        $saved14 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        $rrc = $null
        try { $rrc = Invoke-EpsRetiredRightsCheck -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" }
        catch { & $Log 'Warning' "retired rights: not read this run ($((("$($_.Exception.Message)") -split "`n")[0])) - nothing removed; the next run reads it again" }
        finally { $global:EPS_TokenProvider = $saved14 }
        if ($rrc) { foreach ($l in @($rrc.Lines)) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } else { 'Info' }) $l } }
        # 2.1.158: the same read tells whether a right given for one change is still there (EPS-TgtSwitch.ps1); not read = nothing stored
        if ($rrc -and $rrc.Held -and (Get-Command Save-EpsTgtPerChangeState -ErrorAction SilentlyContinue)) {
            try { $pcs = Save-EpsTgtPerChangeState -ConnectionString $ConnectionString -Held $rrc.Held; & $Log $(if (@($pcs.Left).Count) { 'Warning' } else { 'Info' }) $pcs.Text }
            catch { & $Log 'Warning' "the rights given for one change: not stored ($((("$($_.Exception.Message)") -split "`n")[0]))" }
        }
    }
    # 2.1.35 (owner 2026-11-14, Microsoft's built-in sign-in): a CURRENT install still behind the sign-in front is switched -
    # only when every precondition reads true (else it says what is missing and changes nothing); as the updater identity,
    # never fails the cycle. The front converge below then finds no front and has nothing to do.
    $bia = $null
    if ($t.State -eq 'current' -and $updater -and -not $CheckOnly -and (Get-Command Invoke-EpsBuiltInAuthConverge -ErrorAction SilentlyContinue)) {
        $saved6 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try { $bia = Invoke-EpsBuiltInAuthConverge -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -PollSeconds $PollSeconds } finally { $global:EPS_TokenProvider = $saved6 }
        foreach ($l in $bia.Lines) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } elseif ($bia.State -eq 'switched') { 'Notice' } else { 'Info' }) $l }
    }
    # 2.1.123 VENDOR-PART PENDING (Invardia ruling A 2026-12-12): a vendor part not served when this version was built is asked for
    # again on every run that installs nothing (Invoke-EpsVendorPendingStep: until served, the install leaves the version, or 48 h);
    # a late serve is verified and recorded (one update-log line, the record cleared) - NO image is built and no tag, job or app
    # changes (a version tag is never built again); the next image build carries it. Only Invardia's own installs ever have one
    # pending (every other install gets 404 = never remembered). Never fails the cycle.
    if ($t.State -ne 'available' -and $updater -and -not $CheckOnly -and (Get-Command Invoke-EpsVendorPendingStep -ErrorAction SilentlyContinue)) {
        $vpCs = $ConnectionString
        try {
            $vpsArgs = @{ RunningVersion = $Version; InstallKey = "$InstallKey"; TrustedKeys = $TrustedKeys; Log = $Log
                          Read = { Read-EpsVendorPending -ConnectionString $vpCs }.GetNewClosure(); Save = { param($rec) Save-EpsVendorPending -ConnectionString $vpCs -Record $rec }.GetNewClosure()
                          Clear = { Save-EpsVendorPending -ConnectionString $vpCs -Record $null }.GetNewClosure() }
            if ($Http) { $vpsArgs.Http = $Http }; if ($Fetch) { $vpsArgs.Fetch = $Fetch }
            [void](Invoke-EpsVendorPendingStep @vpsArgs)
        } catch { & $Log 'Warning' "vendor part pending (VENDOR-ONLY-PART-1): skipped this run, asked again next run ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    }
    # 2.1.76 (2.1.75 review LOW): the update job keeps 2 executions at once on EVERY normal run whose release check finds
    # nothing to install (up to date, ahead, held, unreachable, refused - reviewers S L2 / T; a run that finds a version
    # and then installs nothing - the hold wait gave up, the claim was busy - leaves it to the next run; a roll sets it in
    # its own PATCH,
    # Get-EpsUpdateJobScalePatch); settings only, never an image; as the updater identity, never fails the cycle
    if ($t.State -ne 'available' -and $updater -and -not $CheckOnly -and (Get-Command Invoke-EpsUpdateJobScaleConverge -ErrorAction SilentlyContinue)) {
        $saved8 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try { $usc = Invoke-EpsUpdateJobScaleConverge -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $saved8 }
        foreach ($l in $usc.Lines) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } else { 'Info' }) $l }
    }
    # JOBS-CONVERGE-1 (2.1.95, Invardia): the work jobs this version has and the install lacks are MADE here - queue, the queue's
    # role assignments, the job - on every run that installs nothing (the first run after a roll runs the new version, so
    # what it added is made then); only with the rights the updater identity holds, a missing one named; never fails the cycle
    if ($t.State -ne 'available' -and $updater -and -not $CheckOnly -and (Get-Command Invoke-EpsMissingJobsConverge -ErrorAction SilentlyContinue)) {
        $saved13 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try { $mjc = Invoke-EpsMissingJobsConverge -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $saved13 }
        foreach ($l in @($mjc.Lines)) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } elseif ($mjc.State -eq 'converged') { 'Notice' } else { 'Info' }) $l }
        # 2.1.96 (review C H2): the install never looks "done" while a job of this version is missing or cannot start - the state
        # goes on the heartbeat (eps.UplinkState 'health.jobs-converge', sent by the support link) and on Get started
        try {
            # 2.1.99 JOBS-GRANT-REPORT-1: + the jobs that wait and their queues (the heartbeat's jobs-grant step names them)
            $hj = [ordered]@{ state = "$($mjc.State)"; created = @($mjc.Created); needsGrant = @($mjc.NeedsGrant); waiting = @($mjc.Waiting | Where-Object { $_ }); queues = @($mjc.WaitingQueues | Where-Object { $_ }); atUtc = [datetime]::UtcNow.ToString('o'); line = "$(@($mjc.Lines | Where-Object { $_ -like 'WARNING*' })[0])" } | ConvertTo-Json -Compress
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $hj } -Query "MERGE eps.UplinkState AS d USING (SELECT N'health.jobs-converge' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'health.jobs-converge', @v);" | Out-Null
        } catch { & $Log 'Warning' "the work jobs' state could not be recorded: $((("$($_.Exception.Message)") -split "`n")[0])" }
    }
    # SHARED-IMAGE-JOB-MERGE-1 (2.1.123, SEC-LANE-1 / SHARED-METHOD-1 pick 1): Invardia's shared image-update job caj-eps-image-patch -
    # made when missing, IU_STAGE kept on THIS run's effective ring (RING-AUTHORITY-1: the ring /head resolved; a refused check
    # leaves the job's own), the tags it groups by on every job and the web app, the roll marker idle. As the updater identity
    # (the rights it holds), on every run that installs nothing; never fails the cycle
    if ($t.State -ne 'available' -and $updater -and -not $CheckOnly) {
        Invoke-EpsUpdaterImageStep -ConnectionString $ConnectionString -Version "$Version" -Updater $updater -Stage $(if (-not $rr.Refused) { ConvertTo-EpsIuStage "$ringN" } else { '' }) -InstallKey "$InstallKey" -ApplyTokenProvider $ApplyTokenProvider -Log $Log
    }
    # PRIVATE-SUPPORT-READ-1 v2 (2.1.118, owner decision 15f4b90b; RIGHTS-1: every install the same): the support query job, its
    # identity, queue, rights and database side, and SUP-02's job removed - as the updater identity, never fails the cycle
    $sqc = $null
    if ($t.State -ne 'available' -and $updater -and -not $CheckOnly -and (Get-Command Invoke-EpsSupportQueryConverge -ErrorAction SilentlyContinue)) {
        $saved14 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try { $sqc = Invoke-EpsSupportQueryConverge -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -ConnectionString $ConnectionString -InstallKey "$InstallKey" -RunId $RunId -Log $Log } finally { $global:EPS_TokenProvider = $saved14 }
        foreach ($l in @($sqc.Lines)) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } elseif ($sqc.State -eq 'converged') { 'Notice' } else { 'Info' }) $l }
        # 2.1.123: the job's state (present | waiting-grant, since when) for the heartbeat's Update.supportQuery - where the
        # "waits for a one-time permission grant" warning is produced; an error writes nothing
        if (Get-Command Save-EpsSupportQueryJobState -ErrorAction SilentlyContinue) { [void](Save-EpsSupportQueryJobState -ConnectionString $ConnectionString -Converge $sqc -Version "$Version") }
    }
    # 2.1.125 DBINIT-DEFINITION-CONVERGE (Invardia fleet check 2026-12-13): the database setup job's DEFINITION (env inputs, principal
    # list) follows the RUNNING code on every run that installs nothing - the roll re-puts it with the outgoing code's body; a
    # difference is written (tags and other layers kept), read back, and the job run (grants only, or the full setup between
    # pipeline runs; retried until it succeeds, bounded - see EPS-UpdateApply.ps1); never beside a running execution. As the updater
    # identity (the job write the update already makes); never fails the cycle. After the support query step (which may run it).
    if ($t.State -ne 'available' -and $updater -and -not $CheckOnly -and (Get-Command Invoke-EpsDbInitDefinitionConverge -ErrorAction SilentlyContinue)) {
        $saved17 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try { $dic = Invoke-EpsDbInitDefinitionConverge -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -ConnectionString $ConnectionString -RunId $RunId -Log $Log }
        catch { $dic = @{ State = 'error'; Lines = @("WARNING database setup job: its definition could not be converged ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again") } }
        finally { $global:EPS_TokenProvider = $saved17 }
        foreach ($l in @($dic.Lines)) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } elseif ($dic.State -eq 'converged') { 'Notice' } else { 'Info' }) $l }
    }
    # PRIVATE-SUPPORT-READ-1 v3 point 13 (2.1.122): EVERY run with the updater identity registers id-eps-support-read's object
    # id with Invardia (PUT /api/support/entrapolicysuite/query-identity, the install key + install id) - idempotent; the first
    # run after setup (the one that claims the install key) is the setup's registration, a re-made identity is registered in
    # the run that re-made it. The object id: the converge's, else read from ARM as the updater. Never fails the cycle.
    if ($updater -and -not $CheckOnly -and -not $UpdatesOff -and (Get-Command Invoke-EpsSupportQueryIdentityRegistration -ErrorAction SilentlyContinue)) {
        $sqOid = if ($sqc -and "$($sqc.ObjectId)" -match '^[0-9a-fA-F-]{36}$') { "$($sqc.ObjectId)" } else { '' }
        if (-not $sqOid -and (Get-Command Invoke-EpsArm -ErrorAction SilentlyContinue)) {
            $saved16 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
            try { $sqMi = Invoke-EpsArm -Path "/subscriptions/$env:EPS_SUBSCRIPTION_ID/resourceGroups/$env:EPS_RESOURCE_GROUP/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($script:EpsSupportQueryReader)" -ApiVersion $script:EpsApi.mi -AllowNotFound -TimeoutRetry 1; $sqOid = "$($sqMi.properties.principalId)" }
            catch { $sqOid = '' } finally { $global:EPS_TokenProvider = $saved16 }
        }
        $sqReg = @{ ConnectionString = $ConnectionString; InstallKey = "$InstallKey"; ObjectId = $sqOid; Log = $Log; Remade = [bool]($sqc -and $sqc.Remade) }
        if ($Http) { $sqReg.Http = $Http }
        [void](Invoke-EpsSupportQueryIdentityRegistration @sqReg)
    }
    # ENGINE-ONDEMAND-1 (2.1.103, owner 2026-12-07 "why do we still run things with a scheduler - we redeisnged everything to
    # delta"): the engine job's timer follows what needs it - every 5 minutes while the directory check is on (or a schedule
    # needs a 5-minute step), else every 15 minutes; the settings only READ (a failed read changes nothing); on every run that
    # installs nothing, as the updater identity (a right it holds); never fails the cycle
    if ($t.State -ne 'available' -and $updater -and -not $CheckOnly -and (Get-Command Invoke-EpsEngineTimerConverge -ErrorAction SilentlyContinue)) {
        # the settings are read FIRST, as the job's own identity (the store's reader) - the updater identity only writes the job
        $etIn = $null; $etErr = ''
        try { $etIn = Get-EpsEngineTimerInputs -ConnectionString $ConnectionString } catch { $etErr = (("$($_.Exception.Message)") -split "`n")[0] }
        if (-not $etIn) { & $Log 'Warning' "engine timer: the settings could not be read ($etErr) - the timer is left as it is" }
        else {
            $saved14 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
            try { $etc = Invoke-EpsEngineTimerConverge -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -Inputs $etIn } finally { $global:EPS_TokenProvider = $saved14 }
            foreach ($l in @($etc.Lines)) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } elseif ($etc.State -eq 'converged') { 'Notice' } else { 'Info' }) $l }
        }
    }
    # 2.1.89 WEBAPP-ONDEMAND-1 + WEBAPP-ALWAYSON-APPLY-1: the customer's Platform.WebAppAlwaysOn (default false = on demand)
    # applied to the web app on EVERY run - min replicas 1 / 0 + the tag invardia-webapp-alwayson, read back - as the
    # updater identity (a right it holds); the setting is only READ here, never written. Never fails the cycle; a setting
    # that cannot be read applies nothing (never a guess).
    if ($updater -and -not $CheckOnly -and (Get-Command Invoke-EpsWebAppAlwaysOnConverge -ErrorAction SilentlyContinue)) {
        # review H B7: a MISSING setting falls back to the web app's own tag (never to false over a recorded 24x7 choice)
        $waoRaw = try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Platform.WebAppAlwaysOn' -Default $null)".Trim().ToLowerInvariant() } catch { $null }
        $waoMissing = $waoRaw -eq ''
        if ($waoMissing) { $waoRaw = 'false' }
        if ($waoRaw -in 'true', 'false') {
            # 2.1.107 review: the probe write that did not read back (eps.UplinkState 'web.probes.mismatch') - read here, kept by
            # the converge's ProbeMark ($null = leave, '' = clear, JSON = store); an unreadable row = none (the probes are written)
            $pmName = if ($script:EpsWebProbeMarkName) { $script:EpsWebProbeMarkName } else { 'web.probes.mismatch' }
            $pmNow = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $pmName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')" } catch { '' }
            if ("$pmNow".TrimStart() -notlike '{*') { $pmNow = '' }   # only a stored marker (JSON) counts
            $saved10 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
            try { $wao = Invoke-EpsWebAppAlwaysOnConverge -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -AlwaysOn ($waoRaw -eq 'true') -SettingMissing:$waoMissing -ProbeMismatch $pmNow } finally { $global:EPS_TokenProvider = $saved10 }
            foreach ($l in $wao.Lines) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } elseif ($wao.State -eq 'converged') { 'Notice' } else { 'Info' }) $l }
            if ($null -ne $wao.ProbeMark -and "$($wao.ProbeMark)" -ne "$pmNow") {
                try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $pmName; v = "$($wao.ProbeMark)" } -Query 'MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);' | Out-Null }
                catch { & $Log 'Warning' "web app health probes: the mismatch marker was not stored ($((("$($_.Exception.Message)") -split "`n")[0]))" }
            }
        } else { & $Log 'Warning' "web app 24x7 / on demand: the setting Platform.WebAppAlwaysOn could not be read$(if ($waoRaw) { " ('$waoRaw')" }) - nothing applied this run" }
    }
    # ACA-STUCK-RUN-1 (2.1.90, as PIM): every updater run stops a run the platform never started (and a database setup left
    # not-ended past its hang bound, so the busy check never blocks the updates) - said in the run log, never silently
    if ($updater -and -not $CheckOnly -and (Get-Command Invoke-EpsUpdaterNeverStartedScan -ErrorAction SilentlyContinue)) {
        $saved12 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try { $nsr = Invoke-EpsUpdaterNeverStartedScan -ConnectionString $ConnectionString -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $saved12 }
        foreach ($l in @($nsr.Lines)) { & $Log $(if ($l -match 'stopped|could NOT|not run') { 'Warning' } else { 'Info' }) $l }
    }
    # SIZING-1 / LEARNED-SIZES-1 / CONVERGE-DEFAULTS (2.1.104): measure every job and the database (Contributor's reads - no new
    # right), decide per job (raise to the starting size / the auto-raise guard, a pin wins) and raise ONLY with
    # Platform.AutoRaiseSizes = true (default false: a raise is Azure cost = the owner's yes); the facts go to the heartbeat's
    # Sizing block through eps.UplinkState 'sizing.facts'. On every run that installs nothing; never fails the cycle
    if ($t.State -ne 'available' -and $updater -and -not $CheckOnly -and (Get-Command Invoke-EpsJobSizeConverge -ErrorAction SilentlyContinue)) {
        $arOn = $false; $priorR = @{}
        try {
            $arOn = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Platform.AutoRaiseSizes' -Default 'false')".Trim() -eq 'true'
            $pf = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsSizing.FactsName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')"
            if ($pf.Trim()) { foreach ($pi in @(($pf | ConvertFrom-Json).items)) { if ($pi.autoRaises) { $priorR["$($pi.name)"] = @($pi.autoRaises) } } }
        } catch { $arOn = $false }
        $saved14 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try { $jsc = Invoke-EpsJobSizeConverge -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -Apply $arOn -PriorRaises $priorR } finally { $global:EPS_TokenProvider = $saved14 }
        foreach ($l in @($jsc.Lines)) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } else { 'Info' }) $l }
        if (@($jsc.Items).Count) {
            try {
                $sf = [ordered]@{ countedUtc = [datetime]::UtcNow.ToString('o'); items = @($jsc.Items) } | ConvertTo-Json -Depth 6 -Compress
                Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsSizing.FactsName; v = $sf } -Query "MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);" | Out-Null
            } catch { & $Log 'Warning' "sizing: the measured sizes could not be recorded: $((("$($_.Exception.Message)") -split "`n")[0])" }
        }
    }
    # 2.1.130 WEBAPP-ONDEMAND-1 v3 point 9 (HEARTBEAT-FIELDS v9): once a day the web app's idle hours (metric Replicas, PT1H
    # minimum 0, the 24 h before the read) as the updater identity - the same Contributor metric read as the sizing step, no new
    # right -> eps.UplinkState 'sizing.webAppIdle' (the heartbeat's Sizing.webAppIdleHours24h). Not in the 24 h after the
    # install or a change of Platform.WebAppAlwaysOn; a failed read is stored as failed (never a 0). Never fails the cycle
    if ($t.State -ne 'available' -and $updater -and -not $CheckOnly -and (Get-Command Get-EpsWebAppIdlePlan -ErrorAction SilentlyContinue)) {
        try {
            $idN = $script:EpsWebAppIdle.StateName
            $idStored = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $idN } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')"
            $idChg = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT UpdatedAtUtc FROM eps.Setting WHERE Name = N'Platform.WebAppAlwaysOn'"
            $idIns = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT MIN(TsUtc) FROM eps.AuditEvent'
            $idPlan = Get-EpsWebAppIdlePlan -Stored $idStored -SettingChangedUtc $(if ($idChg -is [datetime]) { $idChg }) -InstallUtc $(if ($idIns -is [datetime]) { $idIns })
            $idVal = ''
            if ($idPlan.Skip) { & $Log 'Info' $idPlan.Text; $idVal = ConvertTo-EpsWebAppIdleState -State 'skipped' -ReadUtc ([datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)) -Reason $idPlan.Skip }
            elseif ($idPlan.Read) {
                $saved18 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
                try { $idR = Get-EpsWebAppIdleReading -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $saved18 }
                & $Log $(if ($idR.State -eq 'ok') { 'Info' } else { 'Warning' }) "web app idle hours: $(if ($idR.State -eq 'ok') { $idR.Reason } else { "$($idR.Reason) - not sent until a read succeeds" })"
                $idVal = ConvertTo-EpsWebAppIdleState -State $idR.State -IdleHours $idR.IdleHours -ReadUtc $idR.ReadUtc -Reason $idR.Reason
            }
            if ($idVal) { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $idN; v = $idVal } -Query "MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);" | Out-Null }
        } catch { & $Log 'Warning' "web app idle hours: not read or not stored ($((("$($_.Exception.Message)") -split "`n")[0])) - the heartbeat leaves the field out" }
    }
    # SECURITY-BASELINE-1 (2.1.89, Invardia: "the support sweep belongs in the updater"): every run starts the support job
    # once more - one more sweeper beside the engine's tick, the heartbeat and the web app (all through the ONE audited procedure eps.SupportJitSweep).
    # As the updater identity (it starts jobs in its resource group already); never fails the cycle
    if ($updater -and -not $CheckOnly -and (Get-Command Start-EpsSupportSweepJob -ErrorAction SilentlyContinue)) {
        $saved11 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try { $ssw = Start-EpsSupportSweepJob -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $saved11 }
        foreach ($l in $ssw.Lines) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } else { 'Info' }) $l }
    }
    # 2.1.36 framework SECURE-WEB-1 ONE STANDARD + NO LEFTOVERS: every run READS the web app against the standard and
    # reports DIFF / LEFTOVERS (nothing changed); as the updater identity, never fails the cycle
    if ($updater -and -not $CheckOnly -and (Get-Command Invoke-EpsBuiltInAuthCheck -ErrorAction SilentlyContinue)) {
        $saved7 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try {
            $bic = Invoke-EpsBuiltInAuthCheck -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP"
            # 2.1.41: the retired sign-in front's stored images, cleared by the product itself once no front runs (SECURE-WEB-1
            # "who deletes what"); only while the check read the web app on Microsoft's built-in sign-in
            if ("$($bic.State)" -in 'ok', 'diff' -and (Get-Command Remove-EpsRetiredFrontImages -ErrorAction SilentlyContinue)) {
                $nm = Resolve-EpsInstallNames -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP"
                $rf = Remove-EpsRetiredFrontImages -LoginServer "$($nm.Registry).azurecr.io" -TenantId "$env:EPS_TENANT_ID" -FrontRuns $false
                $bic.Lines = @($bic.Lines) + @($rf.Lines)
            }
        } finally { $global:EPS_TokenProvider = $saved7 }
        foreach ($l in $bic.Lines) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } else { 'Info' }) $l }
        # 2.1.115 (Invardia, heartbeat SignIn.accessTokenVersion): the registration's access token version as this run READ it ->
        # eps.UplinkState 'signin.accessTokenVersion'; not read this run = ''. 2.1.122: no longer sent - Invardia's SignIn takes only
        # { layer, version } (SIGNIN_STATE_CONTRACT) and dropped the block with it; the row stays as the update job's own read
        $atv = if ($bic -and "$($bic.AccessTokenVersion)" -in '1', '2') { "$($bic.AccessTokenVersion)" } else { '' }
        try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $atv } -Query "MERGE eps.UplinkState AS d USING (SELECT N'signin.accessTokenVersion' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'signin.accessTokenVersion', @v);" | Out-Null }
        catch { & $Log 'Warning' "sign-in access token version: not stored: $($_.Exception.Message)" }
    }
    # SEC-LANE-1: the previous images of an image-only swap go once a job SUCCEEDED on the new image (the tick starts this
    # job when that run is there) - here, as the updater, before anything else moves; the waiting mark is cleared after
    if ($updater -and -not $CheckOnly -and (Get-Command Invoke-EpsImagePruneAfterUpdate -ErrorAction SilentlyContinue)) {
        try {
            $pend = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsPrunePendingName } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')"
            if ($pend.Trim()) {
                $pj = try { $pend | ConvertFrom-Json } catch { $null }   # an unreadable mark = Stale below (cleared), never a loop
                $swp = Get-EpsPruneSwappedUtc -Pending $pend
                $proof = if ($swp) { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ s = $swp } -Query $script:EpsPruneProofSql) } else { 0 }
                $oldRun = if ($swp) { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ s = $swp } -Query $script:EpsPruneOldRunningSql) } else { 0 }
                $pd = Get-EpsPruneProofDecision -Pending $pend -ProofRuns $proof -RunningVersion $Version -OldRunning $oldRun
                & $Log 'Info' "image clean-up after the swap: $($pd.Reason)"
                if ($pd.Stale) { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsPrunePendingName } -Query "UPDATE eps.Setting SET Value = N'', UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHERE Name = @n" | Out-Null }
                if ($pd.Start) {
                    $saved5 = $global:EPS_TokenProvider; $global:EPS_TokenProvider = if ($ApplyTokenProvider) { $ApplyTokenProvider } else { { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
                    try {
                        $now0 = Get-EpsInstallRunningImages -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP"
                        $pcs = $ConnectionString
                        $pp = Invoke-EpsImagePruneAfterUpdate -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -Version "$($pj.version)" -FromVersion "$($pj.fromVersion)" `
                            -RanBefore @(if ($now0.Ok) { $now0.Images }) -RanBeforeReason "$($now0.Reason)" -Switch "$([Environment]::GetEnvironmentVariable('EPS_Updater_ImagePrune'))" `
                            -SaveRecord { param($record) Save-EpsReleaseRecord -ConnectionString $pcs -Record $record } -ReadRecord { $null } -Log $Log -OnlyCurrent
                        & $Log $(if ($pp.Ok) { 'Notice' } else { 'Warning' }) "image clean-up after the proven swap: $($pp.Summary)"
                        Save-EpsImagePruneState -ConnectionString $ConnectionString -Prune $pp -Version "$($pj.version)" -Log $Log   # TELEMETRY-SAME-1
                        if ($pp.Ok) { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsPrunePendingName } -Query "UPDATE eps.Setting SET Value = N'', UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHERE Name = @n" | Out-Null }
                    } finally { $global:EPS_TokenProvider = $saved5 }
                }
            }
        } catch { & $Log 'Warning' "image clean-up after the swap: $((("$($_.Exception.Message)") -split "`n")[0]) - tried again next run" }
    }
    $forceFinished = $false
    # UPDATE-NOW-FORCE-1 (d): the outcome, reported AT ONCE - on every path, a throw out of the apply included (review B L3).
    # Updated = the apply read back healthy (or the install already runs the ordered version); then the full run is MARKED (the
    # engine check starts every scheduled work job once on the new version and reports it). Handed = an image-only swap that
    # runs now installs the ring's release (review B L5) - not a failure. Anything else = "NOT updated: <why>" as a FAILED
    # step of an update run to Invardia now. The claimed order gets its outcome (the tick counts it used only then).
    $markFullRun = {
        param($ver)
        if ($forceMarked) { return }
        $mk = [ordered]@{ version = "$ver"; raisedAt = "$($Force.RaisedAt)"; atUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } | ConvertTo-Json -Compress
        try {
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsForce.FullRunSetting; v = $mk } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');" | Out-Null
            $forceMarked = $true
        } catch { & $Log 'Warning' "urgent update: the full run could not be marked: $($_.Exception.Message)" }
    }
    $forceMarked = $false; $forceEarly = $false; $fStop = @{ Any = $false }
    $finishForce = {
        if ($forceFinished) { return }
        $forceFinished = $true
        if (-not $forceRes.Updated -and -not $forceNot) {
            if ($applied -and $applied.Ok) {
                $forceRes.Updated = $true
                $forceRes.Outcome = if ("$($t.Version)" -ne "$($Force.Version)") { "updated $Version -> $($t.Version) (the order named $($Force.Version); the ring has moved on to $($t.Version))" } else { "updated $Version -> $($t.Version)" }
            }
            elseif ($applied) { $forceNot = "the update stopped at '$($applied.Step)': $($applied.Reason)" }

            else { $forceNot = "nothing was installed ($("$($g.Reason)"))" }
        }
        if ($forceNot) { $forceRes.Outcome = "NOT updated: $forceNot" }
        # round 7: whether this run's own final went out to Invardia - 'pending' = a later engine check sends it once more (AA L3)
        $fSent = 'sent'
        # round 7 AA L6 / AB L1: this run's own final step, as an update run - only after the state row is read again (an order the
        # engine check already gave its final gets no second one). Dot-sourced: it sets $track here.
        $sendOwn = {
            param($osStep, $osState)
            $osTf = Test-EpsForceFinal -ConnectionString $ConnectionString -Version "$($Force.Version)" -RaisedAt "$($Force.RaisedAt)"
            if ($osTf.Final) { & $Log 'Warning' "urgent update: the engine check already gave this order its final ($($osTf.Kind)) - this run's outcome is not sent (one final per raisedAt)"; 'sent' }
            else {
                try {
                    foreach ($l in @(Send-EpsRunEnds -ConnectionString $ConnectionString -InstallKey "$InstallKey" -RunningVersion $Version -OwnRunId "$RunId" -Http $Http)) { & $Log 'Info' "update run to Invardia: $l" }   # before a new run is opened
                    $ftr = Open-EpsUpdateRunTrack -InstallKey $InstallKey -Ring $ringN -FromVersion $Version -ToVersion "$($Force.Version)" -Http $Http -WaitSeconds 12 -TryWaitMs 500, 1500   # (short: 'pending' = a later engine check sends it once more)
                    & $ftr.Emit $osStep $osState "urgent update (raised $($Force.RaisedAt)): $($forceRes.Outcome)"
                    $track = @{ Ok = $ftr.Ok; Reason = "urgent update outcome reported: $($ftr.Reason)" }
                    if ($ftr.Ok -and $ftr.Sent -and (& $ftr.Sent)) { 'sent' } else { 'pending' }
                } catch { & $Log 'Warning' "urgent update: the outcome could not be reported: $($_.Exception.Message)"; 'pending' }
            }
        }
        if ($forceRes.Updated) {
            # (2.1.81 AJ L2: the full run only when this run installed something or its cancel stopped work - an install already on
            # the ordered version with nothing stopped needs none)
            if (($applied -and $applied.Ok) -or $fStop.Any) {
                . $markFullRun $(if ($applied -and $applied.Ok) { "$($t.Version)" } else { "$Version" })
                $forceRes.Outcome += $(if ($forceMarked) { ' + full run marked (the engine check starts every scheduled work job once on the new version and reports it)' } else { ' - the full run could not be marked: the schedules start the jobs' })
            } else { $forceRes.Outcome += ' - nothing was installed or stopped, so no full run is needed' }
            & $Log 'Notice' "urgent update: $($forceRes.Outcome)"
            # round 7 AB L1: "already runs the ordered version" (nothing installed by this run) reports its DONE step too
            if ($forceClaimed -and -not $forceEarly) {
                if ($applied -and $applied.Ok) { $fSent = if ($tr -and $tr.Sent -and (& $tr.Sent)) { 'sent' } else { 'pending' } }
                else { $fSent = . $sendOwn 'done' 'ok' }
            }
        } else {
            # review round 4 N L4: the cancel stopped work - the full run is marked even though nothing was installed
            if ($fStop.Any) { . $markFullRun "$Version"; if ($forceMarked) { $forceRes.Outcome += ' (the work it stopped is started again: full run marked)' } }
            # review round 4 T3: an order this run did NOT claim is not final - nothing is reported; the order stays open
            if (-not $forceClaimed) { $forceRes.Outcome = $forceRes.Outcome -replace '^NOT updated: ', 'NOT updated yet: '; $forceRes.Outcome += ' - the order stays open: the next engine check tries again (its final outcome is reported then)' }
            & $Log $(if ($forceClaimed) { 'Error' } else { 'Warning' }) "urgent update to $($Force.Version): $($forceRes.Outcome)"
            # (a stopped apply already sent its failed step through its own update run)
            if (-not ($applied -and -not $applied.Ok) -and $forceClaimed) { $fSent = . $sendOwn 'failed' 'failed' }
            elseif ($applied -and -not $applied.Ok -and $forceClaimed) { $fSent = if ($tr -and $tr.Sent -and (& $tr.Sent)) { 'sent' } else { 'pending' } }
        }
        if ($forceClaimed -and -not $forceEarly) {
            $st = if ($forceRes.Updated) { 'updated' } else { 'not-updated' }
            $sv = Set-EpsForceOrderOutcome -ConnectionString $ConnectionString -Version "$($Force.Version)" -RaisedAt "$($Force.RaisedAt)" -Outcome $st -Text "$($forceRes.Outcome)"
            [void](Set-EpsForceRowFinal -ConnectionString $ConnectionString -Version "$($Force.Version)" -RaisedAt "$($Force.RaisedAt)" -Kind $st -Words "$($forceRes.Outcome)" -RunId $RunId -Sent $fSent)
            if (-not $sv) { & $Log 'Warning' 'urgent update: the outcome could not be stored on the order (the next engine check reads the run instead)' }
        }
        # (round 10 AH L4: audited only for a run that took the order - its outcome is the order's final)
        if ($forceClaimed) { try {
            [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'update.force' -Actor 'caj-eps-updater (urgent update)' -ActorSource 'job' `
                -Target "Release|$Version -> $($Force.Version)" -Reason "an urgent update from Invardia support (raised $($Force.RaisedAt))" -Outcome $(if ($forceRes.Updated) { 'ok' } else { 'error' }) `
                -OutcomeText "$($forceRes.Outcome)" -Before @{ version = $Version } -After @{ version = $(if ($applied -and $applied.Ok) { "$($t.Version)" } else { "$Version" }); raisedAt = "$($Force.RaisedAt)" })
        } catch { & $Log 'Warning' "audit: update.force could not be written: $($_.Exception.Message)" } }
    }
    # CHANGE-PREREQ-1 point 6 (framework, owner 2026-11-09 "so dont do any chg where we have not controlled these delegations are
    # in place"; 2.1.121): a right that reads back MISSING in this run's live read stops the install of a new version - before
    # the hold, nothing changes; said in the run, to Invardia (the update run waits) and on the heartbeat; tried again every run
    # NARROWED (Invardia rulings 2026-12-11): (a) only the rights the TARGET version's own list needs count - read from its signed
    # package, only when the gate would hold; (b) an identity not set up here is n/a; (c) a right reading 'unknown' (or the whole
    # read failing) 3 runs in a row holds - its per-right run counter in eps.UplinkState 'update.rightsHold', counted on EVERY run
    # with the updater identity; (d) ONE alert after 24 h of the same hold (Step-EpsRightsHoldAlert), never per run
    # ~~"stops the install" / "holds"~~ - SUPERSEDED by RIGHTS-WARN-1 (owner 2026-12-18, relayed by Invardia: "it is blocking
    # rollouts more than it protects"): every "hold" above is now a WARNING; the install of the new version always goes on
    $rightsWarn = $null   # RIGHTS-WARN-1: the warning of this run (never a hold)
    if ($updater -and -not $CheckOnly -and $rlf -and (Get-Command Test-EpsChangeRightsGate -ErrorAction SilentlyContinue) -and (Get-Command Step-EpsRightsUnknownCount -ErrorAction SilentlyContinue)) {
        # 2.1.122 CHANGE-PREREQ-1 v2: the counters' own store failing is never a reset - a store that cannot be read or written
        # counts as a FAILED READ (readFails + 1, in memory for this run; advanced in place on the server when it can be), so 3
        # runs in a row without a readable store hold the update; the stored counters are never overwritten from an unread state
        # (a) the target's own rights list AND its security marker, from the package the signed manifest names (size + SHA-256 +
        # VERSION checked by Save-EpsReleaseArchive; only its verified Root is read). 2.1.121 review (LOW): both cached per package
        # SHA-256 (eps.UplinkState 'update.rightsNeed') - downloaded once per target version; a download / read that fails = every
        # right counts and NOT a security release (fail-safe, logged); the temp dir (an explicit one, made here) always goes.
        # 2.1.122 (correctness review MEDIUM): read for every feature update (not only one that would hold), and the rights ONLY
        # the target adds (not in this version's list) are read live against the TARGET's own list (its verified package) - a new
        # right that reads missing holds; one that cannot be read counts as unknown (3 runs in a row hold). Never for an image-only patch.
        $tgtNeed = $null; $tgtSec = $null; $rlFact = $rlf.Fact
        $tgtCatalog = $null
        $readTgtPkg = {
            $tp = $null; $tpDir = Join-Path ([IO.Path]::GetTempPath()) "eps-rights-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
            try {
                $tp = Save-EpsReleaseArchive -Url $t.DownloadUrl -Sha256 $t.Sha256 -Size $t.Size -Version $t.Version -Fetch $Fetch -WorkDir $tpDir
                if (-not $tp.Ok) { return @{ Map = $null; Reason = "the package could not be read ($($tp.Reason))" } }
                $rn = Read-EpsReleaseRightsNeed -Root $tp.Root
                $script:EpsTgtSecurity = if (Get-Command Test-EpsSecurityReleaseMarker -ErrorAction SilentlyContinue) { Test-EpsSecurityReleaseMarker -Root $tp.Root -Version "$($t.Version)" } else { $null }

                $cp = Join-Path (Join-Path (Join-Path $tp.Root 'engine') 'rights') 'eps-rights.json'
                $script:EpsTgtCatalogText = if ($rn.Map -and (Test-Path -LiteralPath $cp)) { Get-Content -LiteralPath $cp -Raw } else { $null }
                $rn
            } catch { @{ Map = $null; Reason = "the package could not be downloaded or read: $((("$($_.Exception.Message)") -split "`n")[0])" } }
            finally { if (Test-Path -LiteralPath $tpDir) { Remove-Item -LiteralPath $tpDir -Recurse -Force -ErrorAction SilentlyContinue } } }
        $tgtRead = $false
        if ($t.State -eq 'available') {   # 2.1.141 (SHARED-METHOD-1): every version is read - no image-only path is told apart
            $tgtRead = $true
            $script:EpsTgtCatalogText = $null; $script:EpsTgtSecurity = $null
            $rnText = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = 'update.rightsNeed' } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')" } catch { '' }
            $rnEntry = ConvertFrom-EpsRightsNeedCacheEntry -Text $rnText -Sha256 "$($t.Sha256)"
            $rnStore = $false; $tgtCatalog = $null
            if ($rnEntry) {
                $tgtNeed = @{ Map = $rnEntry.Map; Reason = $(if ($rnEntry.Map) { 'cached for this package' } else { 'the package carries no rights list it could read (cached for this package)' }) }
                $tgtSec = @{ Security = [bool]$rnEntry.Security; Reason = 'cached for this package' }
            } else {
                $tgtNeed = & $readTgtPkg
                $tgtCatalog = $script:EpsTgtCatalogText; $tgtSec = $script:EpsTgtSecurity
                $rnStore = [bool]$tgtSec
            }
            # 2.1.122 review Q3: the cut-down list of the rights only the target adds is cached with the entry (same SHA-256, and
            # the same extra: PartKey) - a held update with added rights reads it without downloading the package every run
            $tgtPart = ''; $tgtPartKey = ''
            if ($tgtNeed.Map -and $rlf.Fact) {
                $runList = try { Get-Content -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'rights\eps-rights.json') -Raw | ConvertFrom-Json -Depth 30 } catch { $null }
                $tgtExtra = Get-EpsRightsNeedExtra -Target $tgtNeed.Map -Running $(if ($runList) { ConvertTo-EpsRightsNeedMap -List $runList } else { @{} })
                if ($tgtExtra.Count) {
                    $tgtPartKey = Get-EpsRightsExtraKey -Extra $tgtExtra
                    if ($rnEntry -and $rnEntry.Part -and $rnEntry.PartKey -ceq $tgtPartKey) { $tgtPart = $rnEntry.Part }
                    else {
                        if (-not $tgtCatalog) { [void](& $readTgtPkg); $tgtCatalog = $script:EpsTgtCatalogText }
                        if ($tgtCatalog) { $tgtPart = try { Get-EpsRightsCatalogPartText -Catalog ($tgtCatalog | ConvertFrom-Json -Depth 30) -Extra $tgtExtra } catch { '' } }
                        if ($tgtPart -and $rnEntry) { $rnStore = $true; $tgtSec = @{ Security = [bool]$rnEntry.Security; Reason = 'cached for this package' } }
                    }
                    $xFact = $null; $xWhy = 'the new version''s rights list could not be read'
                    if ($tgtPart) {
                        $xPath = Join-Path ([IO.Path]::GetTempPath()) "eps-rights-extra-$([guid]::NewGuid().ToString('N')).json"
                        try {
                            Set-Content -LiteralPath $xPath -Value $tgtPart -Encoding utf8
                            $saved12 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
                            try { $xr = Get-EpsRightsLiveFact -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -Features $feat -CatalogPath $xPath -PerChangeKept @(if (Get-Command Get-EpsTgtPerChangeKept -ErrorAction SilentlyContinue) { Get-EpsTgtPerChangeKept -ConnectionString $ConnectionString }) -UpdateQueueReader "$(if ($uqc) { $uqc.Reader })" -ConnectionString $ConnectionString } finally { $global:EPS_TokenProvider = $saved12 }
                            $xFact = $xr.Fact; $xWhy = "$($xr.Reason)"
                        } catch { $xWhy = "$((("$($_.Exception.Message)") -split "`n")[0])" }
                        finally { Remove-Item -LiteralPath $xPath -Force -ErrorAction SilentlyContinue }
                    }
                    $rlFact = Join-EpsRightsExtraFact -Fact $rlf.Fact -ExtraFact $xFact -Extra $tgtExtra
                    & $Log $(if ($xFact) { 'Info' } else { 'Warning' }) "CHANGE-PREREQ-1: $($t.Version) adds rights this version does not list ($(@(foreach ($k in $tgtExtra.Keys) { "$($k): $(@(@($tgtExtra[$k].azure) + @($tgtExtra[$k].graph)) -join ', ')" }) -join ' | ')) - $(if ($xFact) { 'read live against its own list' } else { "not read ($xWhy): counted as unknown" })"
                }
            }
            if ($rnStore -and $tgtSec) {
                $rnNew = ConvertTo-EpsRightsNeedCacheText -Sha256 "$($t.Sha256)" -Map $tgtNeed.Map -Security ([bool]$tgtSec.Security) -Part $tgtPart -PartKey $tgtPartKey
                if ($rnNew) { try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = 'update.rightsNeed'; v = $rnNew } -Query 'MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);' | Out-Null } catch { & $Log 'Warning' "CHANGE-PREREQ-1: $($t.Version)'s rights list could not be cached ($((("$($_.Exception.Message)") -split "`n")[0])) - read again next run" } }
            }
        }
        $rhRead = Read-EpsRightsHoldStore -ConnectionString $ConnectionString
        $rhStoreFailed = $false
        if ($rhRead.Ok) {
            $rhState = Step-EpsRightsUnknownCount -Fact $rlFact -State $rhRead.State
            # 2.1.122 review Q4: read but not written - readFails is advanced IN PLACE on the server too (Save-EpsRightsHoldRunState; a
            # good live read resets the in-memory count to 0, so without it the stored count never reached 3 while the store stayed unwritable)
            $rhSave = Save-EpsRightsHoldRunState -ConnectionString $ConnectionString -State $rhState
            if (-not $rhSave.Ok) {
                $rhStoreFailed = $true; $rhState = $rhSave.State
                & $Log 'Warning' "CHANGE-PREREQ-1: the rights hold counters could not be stored - this run counts as a failed read ($([int]$rhState.readFails) in a row$(if ($null -eq $rhSave.Stored) { '; the count could not be stored either' }))"
            }
        } else {
            $rhStoreFailed = $true
            $rhFail = Step-EpsRightsHoldStoreFail -State $null
            $rhSrv = Add-EpsRightsHoldStoreFail -ConnectionString $ConnectionString -State $rhFail
            $rhState = Step-EpsRightsHoldStoreFail -State $null -StoredReadFails $rhSrv
            & $Log 'Warning' "CHANGE-PREREQ-1: the rights hold counters could not be read ($($rhRead.Reason)) - this run counts as a failed read ($([int]$rhState.readFails) in a row$(if ($null -eq $rhSrv) { '; the count could not be stored either' }))"
        }
        # 2.1.121 review (MEDIUM): only a run that JUDGED the gate may end the hold or count its 24 h. 2.1.121 correctness review
        # (LOW): "judged" = it HELD, or it passed because every right the new version needs is in place (RightsInPlace) - an
        # image-only / security exemption, or a pass that did not judge, leaves heldSince / alertSentUtc as they are
        # RIGHTS-WARN-1 (owner 2026-12-18, relayed by Invardia: "it is blocking rollouts more than it protects"): a rights check
        # WARNS and NEVER blocks an update, an image update or a release. The read, the counters and the ONE alert after 24 h
        # stay (they feed the warning); a missing or unknown right is said in the run, in the update run's text (the check step)
        # and on the heartbeat (setup steps live-rights-<role>) - and the install of the new version GOES ON. A step that cannot
        # create something without the right waits for that grant by itself (Invoke-EpsUpdateApply's converge steps), never the
        # version. Judged on EVERY run with the live read - also when no new version is offered - so the warning and its 24 h
        # alert stay while a right is missing after the version went in (the running version is then the one named).
        $rgJudged = $false; $rightsWarn = $null
        $rgNew = $t.State -eq 'available'
        $rgVer = if ($rgNew) { "$($t.Version)" } else { "$Version" }
        $rg0 = Test-EpsChangeRightsGate -Fact $rlFact -Version $rgVer -InstalledVersion "$Version" -TargetRights $(if ($rgNew -and $tgtNeed -and $tgtNeed.Map) { $tgtNeed.Map } else { $null }) -Counts $rhState.counts -ReadFails ([int]$rhState.readFails) -StoreFailed:$rhStoreFailed
        # ~~2.1.122: the image-only exemption (the package's image-only marker)~~ - dropped 2.1.141 (SHARED-METHOD-1 v2): EPS has
        # no image-only path; the shared image-update job swaps images outside this check. ~~The security-release exemption~~ -
        # not needed since RIGHTS-WARN-1: nothing is held, so a security release is warned about like any version and installs
        if ($rgNew -and -not $rg0.Ok -and $rlf.Fact -and $tgtNeed -and -not $tgtNeed.Map) { & $Log 'Warning' "CHANGE-PREREQ-1: $($t.Version)'s own rights list was not read ($($tgtNeed.Reason)) - every listed right counts in this run's warning" }
        if (-not $rg0.Ok) { $rightsWarn = $rg0; & $Log 'Warning' "$(if ($rg0.LogText) { $rg0.LogText } else { $rg0.Reason })" }   # 2.1.155: the rule ids only in the internal log line
        $rgJudged = [bool]$rightsWarn -or [bool]$rg0.RightsInPlace
        $rhAl = Step-EpsRightsHoldAlert -State $rhState -Held ([bool]$rightsWarn) -Judged $rgJudged -TargetVersion $rgVer -NowUtc ([datetime]::UtcNow)
        $rhState = $rhAl.State
        if ($rhAl.Due -and (Get-Command Send-EpsRightsHoldAlertNow -ErrorAction SilentlyContinue)) {
            # 2.1.122 (correctness review LOW): mark-then-send - alertSentUtc is stored BEFORE the alert goes (never sent twice);
            # a failed send clears the mark again; a store that is not read this run sends nothing (the mark could not be kept)
            $rhOnce = Invoke-EpsRightsHoldAlertOnce -State $rhState -Store { param($st) $rhRead.Ok -and (Write-EpsRightsHoldStore -ConnectionString $ConnectionString -State $st) } `
                -Send { Send-EpsRightsHoldAlertNow -ConnectionString $ConnectionString -Version $Version -ToVersion $rgVer -HeldSinceUtc $rhState.heldSince -Roles @(@($rightsWarn.Missing) + @($rightsWarn.Unknown)) -Key "$InstallKey" }
            $rhState = $rhOnce.State
            & $Log $(if ($rhOnce.Sent) { 'Warning' } else { 'Info' }) "CHANGE-PREREQ-1 alert (a right missing since $($rhState.heldSince); the update was not stopped): $($rhOnce.Reason)"
        }
        # the run's final state (the alert's fields) - written only when the store was READ this run: a state built without the
        # stored counters never overwrites them. readFails was advanced in place above whenever the store could not be read OR
        # could not be written (review Q4); this state carries the higher of the two counts, so a later write keeps it
        if ($rhRead.Ok -and -not (Write-EpsRightsHoldStore -ConnectionString $ConnectionString -State $rhState)) { & $Log 'Warning' 'CHANGE-PREREQ-1: the rights hold counters could not be stored (the next run counts it as a failed read when the store stays unwritable)' }
    }
    $quiet = $null
    if ($t.State -eq 'available' -and $updater -and -not $CheckOnly -and -not $forceDup -and -not ($forceOn -and ($forceNot -or $forceRes.Updated))) {
        $saved = $global:EPS_TokenProvider
        # Azure as the UPDATER identity for the apply only (the engine identity holds no Azure right)
        if (-not $ApplyTokenProvider) { $ApplyTokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        $global:EPS_TokenProvider = $ApplyTokenProvider
        $held = $false
        try {
            # UPD-HOLD: hold the dispatch FIRST (a waiting update goes first), then wait until no work job runs
            if ($RunId) { $held = Set-EpsUpdateHold -ConnectionString $ConnectionString -RunId ([guid]"$RunId") -On; & $Log 'Info' "update hold: $(if ($held) { 'on - no new job starts until the update is done' } else { 'could not be set - the apply waits for running jobs only' })" }
            # 2.1.125 fix round 2: the probe is ONE helper (New-EpsUpdateQuietProbe) - the dbinit-definition converge uses the same
            if (-not $QuietProbe) { $QuietProbe = New-EpsUpdateQuietProbe -ConnectionString $ConnectionString -Log $Log }
            # SEC-LANE-1 (owner 2026-11-14: "no wait for ms approved security patches or updates. just do it"): the signed
            # package is read FIRST - its security marker (SECURE-WEB-1 point 6c: a security release goes at once).
            # ~~Its image-only marker = the short path~~ - dropped 2.1.141 (SHARED-METHOD-1 v2): the shared image-update job
            # swaps images; this run is always the full update of the released version.
            # 2.1.121 correctness review (LOW): an explicit temp dir, removed on every path (Save-EpsReleaseArchive names its
            # WorkDir only on success)
            $preDir = Join-Path ([IO.Path]::GetTempPath()) "eps-update-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
            $pre = $null
            try {
                $pre = Save-EpsReleaseArchive -Url $t.DownloadUrl -Sha256 $t.Sha256 -Size $t.Size -Version $t.Version -Fetch $Fetch -WorkDir $preDir
                # review: one brief download failure must not send a security fix down the slow path - read it once more
                if (-not $pre.Ok) { if (Test-Path -LiteralPath $preDir) { Remove-Item -LiteralPath $preDir -Recurse -Force -ErrorAction SilentlyContinue }; Start-Sleep -Seconds $script:EpsUpdateRereadSeconds; $pre = Save-EpsReleaseArchive -Url $t.DownloadUrl -Sha256 $t.Sha256 -Size $t.Size -Version $t.Version -Fetch $Fetch -WorkDir $preDir }
                $sm = if ($pre.Ok -and (Get-Command Test-EpsSecurityReleaseMarker -ErrorAction SilentlyContinue)) { Test-EpsSecurityReleaseMarker -Root $pre.Root -Version $t.Version } else { @{ Security = $false; Reason = 'not read' } }
                # 2.1.150 RUN-ON-1 (owner: "running jobs will continue to run, as we rip and replace the image"): a security release goes at
                # once WITHOUT stopping anything - when its database step only adds (the code that runs now lives with it; Test-EpsMigrationAddOnly,
                # the schema and the grants). Else it waits between runs like every update - never a stop.
                $secAo = $null
                if ($sm.Security) {
                    $ownSol = Split-Path -Parent (Split-Path -Parent $PSScriptRoot); $rdT = { param($p) try { Get-Content -LiteralPath $p -Raw } catch { '' } }
                    $secAo = if (Get-Command Test-EpsMigrationAddOnly -ErrorAction SilentlyContinue) { Test-EpsMigrationAddOnly -OldSchema (& $rdT (Join-Path $ownSol 'sql/eps-schema.sql')) -NewSchema (& $rdT (Join-Path $pre.Root 'sql/eps-schema.sql')) -OldGrants (& $rdT (Join-Path $ownSol 'sql/eps-grants.json')) -NewGrants (& $rdT (Join-Path $pre.Root 'sql/eps-grants.json')) } else { @{ AddOnly = $false; Reason = 'the database step could not be judged' } }
                }
            }
            finally { if (Test-Path -LiteralPath $preDir) { Remove-Item -LiteralPath $preDir -Recurse -Force -ErrorAction SilentlyContinue } }
            & $Log 'Info' "update: the full update$(if (-not $pre.Ok) { " (the package could not be read first: $($pre.Reason) - not treated as a security release)" })"
            $wq = @{ Probe = $QuietProbe; Log = $Log }; if ($WaitSleep) { $wq.Sleep = $WaitSleep }; if ($WaitNow) { $wq.Now = $WaitNow }
            # 2.1.38 SECURE-WEB-1 point 6c: a SECURITY release goes at once (no wait, no owner click). 2.1.150 RUN-ON-1 SUPERSEDES its
            # "stops the running work": nothing running is stopped - running executions finish on their image, the next start takes
            # the new one, the web app moves with its normal revision switch
            $isSecurity = [bool]$sm.Security; $secNow = [bool]($isSecurity -and $secAo -and $secAo.AddOnly)
            # UPDATE-NOW-FORCE-1: the owner's order cancels the running work AND the queue, read back - no wait; the hold set
            # above keeps the engine from starting anything new until the update is in. After the cancel the release is read
            # again (Reread: its signed download link may have expired meanwhile - UPD-STALE-LINK)
            $runCancel = {
                $fwhy = "update to $($t.Version) (raised $($Force.RaisedAt))"
                $fcr = if ($ForceCancel) { & $ForceCancel $fwhy } else {
                    $acaApiF = if ($script:EpsApi -and "$($script:EpsApi.acajob)") { "$($script:EpsApi.acajob)" } else { '2025-01-01' }
                    Invoke-EpsForceCancel -ConnectionString $ConnectionString -JobsPath "/subscriptions/$env:EPS_SUBSCRIPTION_ID/resourceGroups/$env:EPS_RESOURCE_GROUP/providers/Microsoft.App/jobs" -ApiVersion $acaApiF -Why $fwhy -Log $Log -RaisedAt "$($Force.RaisedAt)" }
                foreach ($l in @($fcr.Lines)) { & $Log $(if ("$l" -like 'WARNING*') { 'Warning' } else { 'Notice' }) "urgent update: $l" }
                if ([int]$fcr.Stopped -gt 0 -or [int]$fcr.Rows -gt 0) { $fStop.Any = $true; Set-EpsForceOrderCancelled -ConnectionString $ConnectionString -Version "$($Force.Version)" -RaisedAt "$($Force.RaisedAt)" }
                if ($fcr.Ok) { @{ Go = $true; Waited = 0; Running = @(); Reread = $true } } else { @{ Go = $false; Waited = 0; Running = @($fcr.Running); Force = $true } }
            }
            $fq = $null
            if ($forceOn) { $fq = & $runCancel }
            if ($isSecurity -and -not $forceOn) {
                & $Log 'Notice' "update: $($sm.Reason)"
                & $Log 'Info' "update: $(if ($secNow) { "it goes now without waiting and stops nothing: running work finishes on its image, the next start takes the new one ($($secAo.Reason))" } else { "its database step is not add-only ($(if ($secAo) { $secAo.Reason } else { 'not judged' })) - it waits between runs like every update; nothing is stopped" })"
            }
            # UPDATE-NOW-FORCE-1 review round 1 (M3): a NORMAL run waiting for running jobs re-reads Invardia's signal at each
            # check - a live forced order for a newer version that no run has claimed yet ends the wait, and THIS run carries
            # it out (the tick leaves the order to the update run that runs - the force starts within one check, not 45 min)
            $iBox = @{ Sig = $null }
            if (-not $Force -and -not $forceDup -and "$InstallKey" -and -not $secNow) {
                $iKey = "$InstallKey"; $iRing = $ringN; $iHttp = $Http; $iVer = "$Version"; $iCs = $ConnectionString
                $wq.Interrupt = {
                    # review round 2 C L7: the signal every 4th check (2 min), the first one at once
                    $iBox.N = [int]$iBox.N + 1; if (([int]$iBox.N - 1) % 4 -ne 0) { return $false }
                    # UPDATE-RETRY-AFTER-1: a check inside the wait (every 2 min) is a wake-up check - one try, never a retry
                    $sg = Use-EpsInvardiaCallMode -Mode wakeup -Script { Get-EpsUpdateSignal -InstallKey $iKey -Ring $iRing -Http $iHttp }
                    if (-not $sg.Force) { return $false }
                    $fin = if (Get-Command Test-EpsForceFinal -ErrorAction SilentlyContinue) { [bool](Test-EpsForceFinal -ConnectionString $iCs -Version "$($sg.Version)" -RaisedAt "$($sg.RaisedAt)").Final } else { $false }
                    $rowC = if (Get-Command Get-EpsForceState -ErrorAction SilentlyContinue) { $x = Get-EpsForceState -ConnectionString $iCs; $x.Read -and $x.Kind -eq 'claimed' -and $x.Version -eq "$($sg.Version)" -and $x.RaisedAt -eq "$($sg.RaisedAt)" } else { $false }
                    $d = Get-EpsForceDecision -Signal $sg -InstalledVersion $iVer -AlreadyStarted ($fin -or $rowC -or (Test-EpsForceOrderClaimed -ConnectionString $iCs -Version "$($sg.Version)" -RaisedAt "$($sg.RaisedAt)"))
                    if ($d.Start) { $iBox.Sig = $sg; return $true }
                    $false
                }.GetNewClosure()
            }
            $quiet = if ($fq) { $fq } elseif ($secNow) { @{ Go = $true; Waited = 0; Running = @() } } else { Wait-EpsUpdateQuiet @wq }
            if ($quiet -and $quiet.Interrupted -and $iBox.Sig) {
                $fsg = $iBox.Sig; $Force = @{ Version = "$($fsg.Version)"; RaisedAt = "$($fsg.RaisedAt)" }
                & $Log 'Notice' "update hold: an urgent update to $($Force.Version) (raised $($Force.RaisedAt)) arrived while this run waited $($quiet.Waited) min - this run carries it out"
                $forceFromMessage = $false; . $enterForce
                if ($forceOn -and -not $forceNot -and -not $forceRes.Updated) { $quiet = & $runCancel }
                else {
                    # 2.1.82 AK2 L7: an order this NORMAL run took in its wait but cannot carry (updates switched off since) is handed
                    # back - the state row open again, the mark given back - so the engine check gives it its one final; this run goes
                    # on as the normal run it is (never marked Failed for an order it did not carry)
                    if ($forceClaimed -and $forceNot -and -not $forcePermanent) {
                        $stK = Get-EpsForceState -ConnectionString $ConnectionString
                        if ($stK.Read -and $stK.Kind -eq 'claimed' -and "$($stK.ClaimRunId)" -eq "$RunId") { [void](Set-EpsForceState -ConnectionString $ConnectionString -Old $stK.Raw -New "force-open:$($Force.Version)|$($Force.RaisedAt)|0|$(ConvertTo-EpsForceUtcText $stK.FirstSeenUtc)" -Exists $true) }
                        if (Remove-EpsForceOrderClaim -ConnectionString $ConnectionString -Version "$($Force.Version)" -RaisedAt "$($Force.RaisedAt)") { $forceClaimed = $false }
                        & $Log 'Info' "update hold: the urgent update is handed back ($forceNot) - the engine check decides it"
                    }
                    # round 5 S L1: an order this run did not CLAIM leaves it a normal run (its own waiting / installed report as before)
                    if (-not $forceClaimed) { $forceOn = $false; $forceRes = $null; $forceNot = '' }
                    # review round 3 F L4: this run cannot carry the order (the ring is behind it, or another run took it) - it goes
                    # on with its own install of the ring's release: the wait goes on for the rest of its time, without the signal
                    & $Log 'Info' "update hold: the urgent update is not carried by this run - the wait for the ring's release $($t.Version) goes on"
                    $wq.Remove('Interrupt'); $wq.WaitMinutes = [Math]::Max(1, [int]$script:EpsUpdateHold.WaitMinutes - [int][Math]::Ceiling([double]$quiet.Waited))
                    $quiet = Wait-EpsUpdateQuiet @wq
                }
            }
            if ($quiet.Go -and ($quiet.Waited -gt 0 -or $quiet.Reread)) {
                # UPD-STALE-LINK (found live 2026-11-06 at internal, 2.0.89 -> 2.0.90): the signed download link is short-lived -
                # after a 21-min wait the Pro package answered 401. After ANY wait the release is read again for a fresh link;
                # the same version + SHA-256 = go on, anything else = nothing installed, the next run decides again
                $reRead = { if ($fromPro) { Get-EpsProUpdateTarget -RunningVersion $Version -Ring $ringN -FeatureUpdatesOff:$UpdatesOff -Http $licHttp -InstallKey $InstallKey -LicenceText $proLicence -Edition $proEdition -TrustedKeys $TrustedKeys -AppliedSequence (Get-EpsAppliedSequence -Applied $appliedRow -RunningVersion $Version -Channel 'pro' -Ring $ringN) }
                            else { Get-EpsUpdateTarget -RunningVersion $Version -Ring $ringN -Http $Http -TrustedKeys $TrustedKeys -AppliedSequence (Get-EpsAppliedSequence -Applied $appliedRow -RunningVersion $Version -Channel 'community' -Ring $ringN) } }
                $t2 = & $reRead
                # 2.1.25 (internal 2026-11-13 10:02Z: the re-read landed in Invardia's slot swap and timed out): a read that got NO
                # answer is asked once more after a short wait - a read only, nothing is installed on a guess
                if ("$($t2.State)" -eq 'unreachable') {
                    & $Log 'Info' "update: Invardia did not answer the read after the wait ($($t2.Reason)) - asked once more"
                    Start-Sleep -Seconds $script:EpsUpdateRereadSeconds
                    $t2 = & $reRead
                }
                if ($t2.State -eq 'available' -and "$($t2.Version)" -eq "$($t.Version)" -and "$($t2.Sha256)" -eq "$($t.Sha256)" -and "$($t2.DownloadUrl)" -and (-not $UpdatesOff -or (Test-EpsLaneInstallable -Target $t2))) {
                    $t = $t2; & $Log 'Info' "update: the release read again after the wait (a fresh download link) - $($t2.Reason)"
                } else {
                    $staleWhy = "$($t2.State) - $($t2.Reason)"; if ($staleWhy.Length -gt 300) { $staleWhy = $staleWhy.Substring(0, 297) + '...' }
                    & $Log 'Warning' "update: the release read again after the wait is not the one this run planned ($staleWhy) - nothing installed, the next run decides again"
                    $quiet = @{ Go = $false; Waited = $quiet.Waited; Running = @(); Stale = $true; StaleWhy = $staleWhy }
                }
            }
            if ($quiet.Go) {
                & $Log 'Info' "update hold: no work job runs$(if ($quiet.Waited -gt 0) { " (waited $($quiet.Waited) min)" }) - installing"
                $tr = Open-EpsUpdateRunTrack -InstallKey $InstallKey -Ring $ringN -FromVersion $Version -ToVersion $t.Version -Http $Http -ConnectionString $ConnectionString -JobRunId "$RunId"
                & $Log 'Info' "update run to Invardia: $($tr.Reason)"
                # RIGHTS-WARN-1 (owner 2026-12-18): a missing / unread right is named in the update run's text - a warning, the install goes on
                & $tr.Emit 'check' 'ok' "$($t.Version) is approved for ring $ringN$(if ($rightsWarn) { $rwT = ". $($rightsWarn.Reason)"; if ($rwT.Length -gt 900) { $rwT.Substring(0, 897) + '...' } else { $rwT } })"
                # round 7 AA L6: a forced run that holds the order reads the state row again before it sends its final step (done, or a
                # failed step) - an order the engine check already gave its final (it read this run as dead) gets no second one
                $applyEmit = $tr.Emit
                if ($forceOn -and $forceClaimed) {
                    $eIn = $tr.Emit; $eCs = $ConnectionString; $eV = "$($Force.Version)"; $eR = "$($Force.RaisedAt)"; $eLog = $Log
                    $applyEmit = { param($s, $st, $m)
                        if ($s -eq 'done' -or $st -eq 'failed') {
                            $tf = Test-EpsForceFinal -ConnectionString $eCs -Version $eV -RaisedAt $eR
                            if ($tf.Final) { & $eLog 'Warning' "urgent update: the engine check already gave this order its final ($($tf.Kind)) - this run's '$s' step is not sent (one final per raisedAt)"; return }
                        }
                        & $eIn $s $st $m }.GetNewClosure()
                }
                # IMAGE-PRUNE CONTRACT (framework, 2.1.12): the clean-up runs INSIDE the apply, only after the update read back
                # healthy and while the hold is on; the switch is the update job's EPS_Updater_ImagePrune (default on); the release
                # record goes to eps.Setting before the first delete (as the engine identity); each line is logged at once
                $pruneCs = $ConnectionString
                # SHARED-IMAGE-JOB-MERGE-1 (e) (2.1.123): where Invardia's shared image-update job runs it is the ONE pruner of the
                # registry - the updater's own clean-up runs only at an install without it (Test-EpsUpdaterPrunes; a failed read = none)
                $updPrunes = $true
                if (Get-Command Test-EpsUpdaterPrunes -ErrorAction SilentlyContinue) {
                    $savedP = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } elseif ($updater) { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
                    try { $updPrunes = Test-EpsUpdaterPrunes -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $savedP }
                    if (-not $updPrunes) { & $Log 'Info' 'image clean-up: done by the shared image-update job at this install (IMAGE-PRUNE) - the update itself deletes no image' }
                }
                $prune = @{ Switch = "$([Environment]::GetEnvironmentVariable('EPS_Updater_ImagePrune'))"
                            SaveRecord = { param($record) Save-EpsReleaseRecord -ConnectionString $pruneCs -Record $record }
                            ReadRecord = { Invoke-EpsSql -ConnectionString $pruneCs -Scalar -Parameters @{ n = 'update.release-record' } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n' } }
                if (-not $updPrunes) { $prune = $null }   # 2.1.123 SHARED-IMAGE-JOB-MERGE-1 (e): the shared job prunes here
                # 2.1.76 (re-review A L1): Hold = the mark stays set through the revision step, which clears it
                $guard = if ($RollGuard) { $RollGuard } else { New-EpsRollGuard -ConnectionString $ConnectionString -Role normal -RunId $RunId }
                $guard.Hold = $true
                $rollProofMin = if ($null -ne $script:EpsRollProofMinutes) { [int]$script:EpsRollProofMinutes } else { 10 }   # 2.1.96 (review C M4): the start proof
                try {
                $applied = Invoke-EpsUpdateApply -Target @{ Version = $t.Version; Sha256 = $t.Sha256; Size = $t.Size; DownloadUrl = $t.DownloadUrl } -RunningVersion $Version `
                    -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -Emit $applyEmit -Log $Log -Fetch $Fetch -PollSeconds $PollSeconds `
                    -Prune $(if (Get-Command Invoke-EpsImagePruneAfterUpdate -ErrorAction SilentlyContinue) { $prune } else { $null }) `
                    -VendorPull @{ InstallKey = "$InstallKey"; Http = $Http; OnResult = (Get-EpsVendorPullOnResult -ConnectionString $ConnectionString -Log $Log) } `
                    -RollGuard $guard -ProofMinutes $rollProofMin
                } catch { Clear-EpsHeldRollMark -RollGuard $guard -Log $Log; throw }   # reviewer S L3: a throw out of the apply never leaves the mark held
                # SEC-PATCH-PIPELINE-1 point 6: the LAST step of the swap - nothing old answers from the internet (read back, put right)
                $applied = Complete-EpsSwapRevisions -ConnectionString $ConnectionString -TokenProvider $ApplyTokenProvider -Applied $applied -Log $Log -RollGuard $guard
                # 2.1.155 review A (4): a new work job that waits for its one-time grant (RIGHTS-WARN-1: the update went on) is named on the
                # heartbeat at once (health.jobs-converge -> the jobs-grant step), not only at the next run that installs nothing
                if (@($script:EpsApplyJobsWaitingGrant).Count) {
                    try {
                        $hjW = [ordered]@{ state = 'needsgrant'; created = @(); needsGrant = @($script:EpsApplyJobsWaitingGrant); waiting = @($script:EpsApplyJobsWaitingGrant); queues = @(); atUtc = [datetime]::UtcNow.ToString('o'); line = "WARNING work jobs: $(@($script:EpsApplyJobsWaitingGrant) -join ', ') wait(s) for a one-time permission grant" } | ConvertTo-Json -Compress
                        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $hjW } -Query "MERGE eps.UplinkState AS d USING (SELECT N'health.jobs-converge' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'health.jobs-converge', @v);" | Out-Null
                    } catch { & $Log 'Warning' "the work jobs that wait for their grant could not be recorded: $((("$($_.Exception.Message)") -split "`n")[0])" }
                }
                # review round 4 T2: the order's outcome and the full-run mark are written the moment the apply reads back healthy -
                # a crash in the steps after it never turns a done update into "NOT updated" or leaves it without its full run
                if ($forceOn -and $forceClaimed -and $applied -and $applied.Ok -and -not $forceNot) {
                    $forceRes.Updated = $true
                    $forceRes.Outcome = if ("$($t.Version)" -ne "$($Force.Version)") { "updated $Version -> $($t.Version) (the order named $($Force.Version); the ring has moved on to $($t.Version))" } else { "updated $Version -> $($t.Version)" }
                    $forceEarly = [bool](Set-EpsForceOrderOutcome -ConnectionString $ConnectionString -Version "$($Force.Version)" -RaisedAt "$($Force.RaisedAt)" -Outcome 'updated' -Text "$($forceRes.Outcome)")
                    # (round 7 AA L3: 'pending' when the apply's done step did not go out - a later engine check sends it once more)
                    [void](Set-EpsForceRowFinal -ConnectionString $ConnectionString -Version "$($Force.Version)" -RaisedAt "$($Force.RaisedAt)" -Kind 'updated' -Words "$($forceRes.Outcome)" -RunId $RunId -Sent $(if ($tr.Sent -and (& $tr.Sent)) { 'sent' } else { 'pending' }))
                    . $markFullRun "$($t.Version)"
                }
            }
        } catch {
            # UPDATE-NOW-FORCE-1 (review B L3): a throw out of the apply still reports the forced outcome and audits it
            if ($forceOn) { $forceNot = "the update stopped with an error: $((("$($_.Exception.Message)") -split "`n")[0])"; . $finishForce }
            throw
        } finally {
            $global:EPS_TokenProvider = $saved
            if ($held) { [void](Set-EpsUpdateHold -ConnectionString $ConnectionString -RunId ([guid]"$RunId")); & $Log 'Info' 'update hold: lifted' }
        }
    }
    # RIGHTS-WARN-1 (owner 2026-12-18): ~~a missing right gave up the install here (RightsMissing)~~ - a rights check only warns
    if ($quiet -and -not $quiet.Go -and $quiet.Force) {
        # UPDATE-NOW-FORCE-1: the running work did not stop - NOT updated, a failure (never "waiting"); reported below at once
        if (-not $forceNot) { $forceNot = "the running work did not stop within $([int]$script:EpsForce.CancelWaitMinutes) min ($(@($quiet.Running) -join ', ')) - nothing installed" }
        $g = @{ Go = $false; Running = @($quiet.Running); Reason = "urgent update: $forceNot" }
    } elseif ($quiet -and -not $quiet.Go) {
        # gave up: nothing changed; said in the run, to Invardia (the update run waits) and on the heartbeat (Update.waited)
        # 2.1.25: the stale re-read is its OWN reason (it said "waited 45 min for running jobs ()" before, with no job running)
        # STALE-RUN-1 (2.1.89, found at a customer 2026-12-04: a hung analyzer run whose execution was stopped stayed Running
        # and held the update): the give-up NAMES the blocking run(s) - run id, since when, how long, its last progress - in
        # this run's own record and to Invardia, never only a job name (NO-SILENT-ACTION-1)
        $blk = if (-not $quiet.Stale) { try { Format-EpsUpdateBlockingRuns -Rows @(Get-EpsUpdateBlockingRuns -ConnectionString $ConnectionString) -Names @($quiet.Running) } catch { '' } } else { '' }
        $why = if ($quiet.Stale) { "update to $($t.Version) not installed: the release read again after the hold was not the one planned ($($quiet.StaleWhy)); tries again within the hour until it installs (ROLL-RETRY-1, at most 24 h)" }
               else { "update to $($t.Version) waited $([int]$script:EpsUpdateHold.WaitMinutes) min for running jobs ($(@($quiet.Running) -join ', ')); $(if ($blk) { "blocked by $blk; " })tries again within the hour until it installs (ROLL-RETRY-1, at most 24 h)" }
        if ($why.Length -gt 1000) { $why = $why.Substring(0, 997) + '...' }   # the run record's HeldReason holds 1000
        & $Log 'Warning' $why
        # (a forced run reports its own NOT-updated outcome below - never a 'waiting' update run)
        if ($forceOn) { if (-not $forceNot) { $forceNot = $why -replace '; tries again within the hour until it installs \(ROLL-RETRY-1, at most 24 h\)', '' } }
        else { $track = Send-EpsUpdateRunTrack -InstallKey $InstallKey -Ring $ringN -FromVersion $Version -ToVersion $t.Version -Http $Http -WaitReason $why }
        # STALE-RUN-1 (2.1.89, Invardia: eps.update.blocked in its closed alert catalogue): the hold's give-up is ALSO an uplink
        # alert, sent by this job at once (the BUILD-STOP-ALERT pattern) - measured minutesWaited, the blocking run(s) named in
        # its action text; the uplink cycle keeps the episode. Never fails the cycle.
        if (-not $forceOn -and -not $quiet.Stale -and (Get-Command Send-EpsUpdateBlockedAlertNow -ErrorAction SilentlyContinue)) {
            $gaveRow = [pscustomobject]@{ Status = 'Succeeded'; HeldReason = $why; EndedAtUtc = [datetime]::UtcNow }
            $ba = Send-EpsUpdateBlockedAlertNow -ConnectionString $ConnectionString -GaveUp $gaveRow -Version $Version -Key "$InstallKey"
            & $Log $(if ($ba.Sent) { 'Info' } else { 'Warning' }) "alert: $($ba.Reason)"
        }
        $g = @{ Go = $false; Running = @($quiet.Running); Reason = $why }
    } elseif ($applied) {
        $track = @{ Ok = $tr.Ok; Reason = $tr.Reason }
        # 2.1.160 UPDATE-STAGES-RETRY: the work is done and the jobs run again - the rest of the stages goes out, inside what is left of the one minute
        $fin = try { & $tr.Finish } catch { 'kept' }
        if ($fin -eq 'kept') { & $Log 'Warning' 'update run to Invardia: the end of this update was not taken yet - it is kept for a later start of this job' }
        $miss = @(if ($tr.Sender) { $tr.Sender.LogLines() | Where-Object { $_ -notlike '*: taken' } }); if ($miss.Count) { & $Log 'Info' "update run to Invardia: stages not taken: $($miss -join ', ') - the update itself is not touched by that" }
        # SEC-LANE-1: an image-only swap that read back healthy waits for its PROOF (a job succeeding on the new image) before
        # its previous images go - marked here; the tick starts this job when the proof run is there
        # review: a NORMAL update since a waiting swap makes that mark stale - [2.1.76: REPLACED - it now writes its OWN mark]
        # 2.1.76 (owner FINAL 2026-11-16 "current only, no previous, ever"; 2.1.76 review B M1): a NORMAL update waits for the
        # same proof - its own clean-up keeps current + previous, and the previous release's images go only once a job
        # SUCCEEDED on the new image and no run from before the roll still runs (the proven clean-up, -OnlyCurrent). Its mark
        # replaces a waiting swap's (that swap's version no longer runs - the proof decision would clear it anyway).
        if ($applied.Ok) {
            try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsPrunePendingName; v = ([ordered]@{ version = "$($t.Version)"; fromVersion = "$Version"; swappedUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } | ConvertTo-Json -Compress) } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');" | Out-Null; & $Log 'Info' 'image clean-up: the previous images stay until a job succeeds on the new image' }
            catch { & $Log 'Warning' "image clean-up: the wait for the proof could not be marked ($($_.Exception.Message)) - the old images stay until a later update" }
            # 2.1.106 IMAGE-PATCH-FOR-RUNNING-CODE-1 pt 4: the applied manifest's sequence, for the next checks (Pro / Community apart)
            [void](Save-EpsAppliedUpdate -ConnectionString $ConnectionString -Version "$($t.Version)" -Sequence ([int]$t.Sequence) -Ring $ringN -Channel $(if ($fromPro) { 'pro' } else { 'community' }) -Wave "$($t.Wave.name)" -ChangedScopes $applied.ChangedScopes -ImageOnly:([bool]$t.ImagePatch) -Log $Log)   # 2.1.119 RELEASE-CONTROL pt 3: the package's changed-components.json ($null = every part)
        }
        # ~~SECIMG-1 (2.1.74): after an image-only update the update job marked eps.Setting 'update.secimg-refresh', so the support
        # link read the Security image release overview once at once~~ - dropped 2026-12-16 (SHARED-METHOD-1, 2.1.141): the update
        # job swaps no image any more (the branch here could never run), and the shared image-update job writes no mark. The
        # overview is read with the next heartbeat (hourly since 2.1.89) - after a shared image swap too. The support link still
        # takes a mark an older version left (Read-EpsSecImgRefreshMark).
        # BUILD-STOP-ALERT "at once" (Invardia 2026-11-14): a stop BEFORE the roll is sent to Invardia by this job now, not
        # at the next 4-hourly uplink run; never fails the cycle
        # Invardia ruling 2026-12-18: a code update that WAITS for the database setup identity (missing, or not in the SQL admin
        # group) sends eps.update.blocked AT ONCE with its plain reason - not eps.update.stopped
        $dbWait = (-not $applied.Ok) -and "$($applied.Step)" -eq 'migrate' -and "$($applied.Reason)" -match '^update waits for the database setup identity: '
        if ($dbWait -and (Get-Command Send-EpsUpdateDbWaitAlertNow -ErrorAction SilentlyContinue)) {
            $dw = Send-EpsUpdateDbWaitAlertNow -ConnectionString $ConnectionString -Version $Version -ToVersion "$($t.Version)" -Reason "$($applied.Reason)" -Key "$InstallKey"
            & $Log $(if ($dw.Sent) { 'Info' } else { 'Warning' }) "alert: $($dw.Reason)"
        }
        if (-not $dbWait -and -not $applied.Ok -and "$($applied.Step)" -in 'download', 'verify', 'build', 'migrate' -and (Get-Command Send-EpsUpdateStopAlertNow -ErrorAction SilentlyContinue)) {
            $stopRow = [pscustomobject]@{ Status = 'PartlyFailed'; HeldReason = "update to $($t.Version) on ring $ringN stopped at '$($applied.Step)': $($applied.Reason)"; EndedAtUtc = [datetime]::UtcNow }
            $sa = Send-EpsUpdateStopAlertNow -ConnectionString $ConnectionString -Stop $stopRow -Version $Version -Key "$InstallKey"
            & $Log $(if ($sa.Sent) { 'Info' } else { 'Warning' }) "alert: $($sa.Reason)"
        }
        # AUD-01: the install changed (or stopped part way) - in the audit trail, not only in the run's log. A change no
        # person asked for: the job is the actor (AUDIT-1.1). Never fails the cycle.
        try {
            [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'update.apply' -Actor 'caj-eps-updater (ring approval)' -ActorSource 'job' `
                -Target "Release|$Version -> $($t.Version)" -Reason "approved for ring $ringN" -Outcome $(if ($applied.Ok) { 'ok' } else { 'error' }) `
                -OutcomeText $(if ($applied.Ok) { "$(@($applied.Rolled).Count) component(s) rolled" } else { "stopped at '$($applied.Step)': $($applied.Reason)" }) `
                -Before @{ version = $Version } -After @{ version = $t.Version; ring = $ringN; rolled = @($applied.Rolled); step = "$($applied.Step)"; mixed = [bool]$applied.Mixed })
        } catch { & $Log 'Warning' "audit: update.apply could not be written: $($_.Exception.Message)" }
        if ($applied.Prune) {
            Save-EpsImagePruneState -ConnectionString $ConnectionString -Prune $applied.Prune -Version "$($t.Version)" -Log $Log   # TELEMETRY-SAME-1
            try {
                [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'update.image-prune' -Actor 'caj-eps-updater (IMAGE-PRUNE)' -ActorSource 'job' `
                    -Target "Registry|$($t.Version)" -Reason 'keep what the install runs and ran before the update' -Outcome $(if ($applied.Prune.Ok) { 'ok' } else { 'error' }) `
                    -OutcomeText "images: $($applied.Prune.Summary)" -Before @{ version = $Version } `
                    -After @{ off = [bool]$applied.Prune.Off; deleted = [int]$applied.Prune.Deleted; left = [int]$applied.Prune.Left; repositories = @($applied.Prune.Table) })
            } catch { & $Log 'Warning' "audit: update.image-prune could not be written: $($_.Exception.Message)" }
        }
    } elseif ($t.State -eq 'available' -and -not $forceOn -and -not $forceDup) {
        $prev =@(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) HeldReason FROM eps.Run WHERE Job = 'Update' AND Status = 'Succeeded' AND HeldReason IS NOT NULL ORDER BY StartedAtUtc DESC")[0]
        if ("$($prev.HeldReason)" -like "*reported $($t.Version) *") { & $Log 'Info' "update run for $($t.Version) already reported to Invardia" ; $track = @{ Ok = $true; Reason = 'already reported' } }
        else {
            $why = if (-not $updater) { 'this install has no updater identity yet (id-eps-updater): one install run with this release adds it' } elseif (-not $g.Go) { "$($g.Reason) - the next night tries again" } else { 'check only' }
            $track = Send-EpsUpdateRunTrack -InstallKey $InstallKey -Ring $ringN -FromVersion $Version -ToVersion $t.Version -Http $Http -WaitReason $why
            & $Log $(if ($track.Ok) { 'Info' } else { 'Warning' }) "update run to Invardia: $($track.Reason)"
        }
    }
    if ($forceOn) { . $finishForce }
    # review round 3 S3: a NORMAL update run that installed a release a live forced order asked for (no run took the order) gives
    # that order its ONE outcome - "updated (by update run <id>)", the full run marked, reported now. Never fails the cycle.
    elseif ($applied -and $applied.Ok -and "$InstallKey" -and -not $forceDup) {
        try {
            $osg = Get-EpsUpdateSignal -InstallKey "$InstallKey" -Ring $ringN -Http $Http
            $ov = $null; $tv2 = $null
            $ofin = if ($osg.Force -and (Get-Command Test-EpsForceFinal -ErrorAction SilentlyContinue)) { [bool](Test-EpsForceFinal -ConnectionString $ConnectionString -Version "$($osg.Version)" -RaisedAt "$($osg.RaisedAt)").Final } else { $false }
            if ($osg.Force -and -not $ofin -and [version]::TryParse("$($osg.Version)", [ref]$ov) -and [version]::TryParse("$($t.Version)", [ref]$tv2) -and $tv2 -ge $ov -and -not (Test-EpsForceOrderClaimed -ConnectionString $ConnectionString -Version "$($osg.Version)" -RaisedAt "$($osg.RaisedAt)")) {
                $oc = Request-EpsForceOrderClaim -ConnectionString $ConnectionString -Version "$($osg.Version)" -RaisedAt "$($osg.RaisedAt)" -RunId $RunId
                if ($oc.Claimed) {
                    $otext = "updated (by update run $RunId): $Version -> $($t.Version)"
                    [void](Set-EpsForceOrderOutcome -ConnectionString $ConnectionString -Version "$($osg.Version)" -RaisedAt "$($osg.RaisedAt)" -Outcome 'updated' -Text $otext)
                    $omk =[ordered]@{ version = "$($t.Version)"; raisedAt = "$($osg.RaisedAt)"; atUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } | ConvertTo-Json -Compress
                    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsForce.FullRunSetting; v = $omk } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');" | Out-Null
                    foreach ($l in @(Send-EpsRunEnds -ConnectionString $ConnectionString -InstallKey "$InstallKey" -RunningVersion "$($t.Version)" -OwnRunId "$RunId" -Http $Http)) { & $Log 'Info' "update run to Invardia: $l" }   # before a new run is opened
                    $otr = Open-EpsUpdateRunTrack -InstallKey $InstallKey -Ring $ringN -FromVersion $Version -ToVersion "$($t.Version)" -Http $Http -WaitSeconds 12 -TryWaitMs 500, 1500
                    & $otr.Emit 'done' 'ok' "urgent update (raised $($osg.RaisedAt)): $otext + full run marked"
                    # (round 7 AA L3: the row's final after the send - 'pending' when it did not go out, so a later check sends it once more)
                    [void](Set-EpsForceRowFinal -ConnectionString $ConnectionString -Version "$($osg.Version)" -RaisedAt "$($osg.RaisedAt)" -Kind 'updated' -Words $otext -RunId $RunId -Sent $(if ($otr.Ok -and $otr.Sent -and (& $otr.Sent)) { 'sent' } else { 'pending' }))
                    & $Log 'Notice' "urgent update to $($osg.Version) (raised $($osg.RaisedAt)): $otext - the order's outcome stored and reported, the full run marked"
                }
            }
        } catch { & $Log 'Warning' "urgent update: the outcome of an order this run fulfilled could not be recorded: $((("$($_.Exception.Message)") -split "`n")[0])" }
    }
    # 2.1.91 SQL-AUDIT-EVERY-RUN (framework SECURITY-BASELINE-1): a run that installed nothing still converges the SQL audit
    # (the apply converges it itself) - so a fixed converge is live from the first run on the new version, not the next release
    if ($updater -and -not $CheckOnly -and -not $applied -and "$env:EPS_SUBSCRIPTION_ID" -and "$env:EPS_RESOURCE_GROUP" -and "$env:EPS_TENANT_ID" -and (Get-Command Sync-EpsSqlAuditOnCheck -ErrorAction SilentlyContinue)) {
        # (review Z2: AS THE UPDATER identity - the engine identity holds no Azure right; the same swap as every other per-run step)
        $saved13 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try { [void](Sync-EpsSqlAuditOnCheck -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -Log $Log -PollSeconds $PollSeconds) } finally { $global:EPS_TokenProvider = $saved13 }
    }
    # SEC-LANE-1 point 9 (owner 2026-11-14: "patched" = what RUNS): every run with the updater identity reads the image digest
    # (and .NET) each job and the web app run NOW, AFTER any apply -> eps.UplinkState 'update.runningImages'; the uplink sends
    # it as heartbeat Update.runningImages. A failed read leaves the last stored value; never fails the cycle.
    if ($updater -and -not $CheckOnly -and (Get-Command Get-EpsRunningImagesFact -ErrorAction SilentlyContinue)) {
        # (Save-EpsRunningImagesState: the same read + store as the short image-only mode)
        Save-EpsRunningImagesState -ConnectionString $ConnectionString -Log $Log -InstallKey "$InstallKey" -TokenProvider $(if ($ApplyTokenProvider) { $ApplyTokenProvider } else { { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() })
    }
    $sum = switch ($t.State) {
        'available' {
            if ($applied -and $applied.Ok) { "updated $Version -> $($t.Version) on ring $ringN ($(@($applied.Rolled).Count) components rolled$(if ($applied.Resumed) { '; the roll of a stopped update finished - nothing built or migrated again' }))$(if (@($applied.Resent).Count) { "; $(@($applied.Resent).Count) call(s) did not answer and were sent once more" })$(if ($applied.ImageUpdateLeft) { "; caj-eps-image-patch was not moved, the update job's next run moves it" })$(if ($applied.Prune) { "; images: $($applied.Prune.Summary)" })" }
            elseif ($applied) { "update to $($t.Version) on ring $ringN stopped at '$($applied.Step)': $($applied.Reason)$(if (@($applied.Resent).Count -and "$($applied.Reason)" -notmatch 'sent once more') { " ($(@($applied.Resent).Count) call(s) did not answer and were sent once more)" })" }
            else { "$($t.Version) is available on ring $ringN (running $Version); not installed$(if ($track.Ok) { " - reported $($t.Version) to Invardia" })" + $(if ($h.Expedite) { "; update now asked" }) + "; $($g.Reason)" }
        }
        'held'      { "$($t.Version) on ring $ringN is held: $($t.Reason)" }
        'converge'  { "$($script:EpsConvergeRunMark)$ringN ($Version): $($t.Reason)" }
        'current'   { "up to date on ring $ringN ($Version)" }
        'ahead'     { "running $Version, newer than ring $ringN approves ($($t.Version))" }
        'waiting'   { "the check did not complete and waits for the next scheduled check: $($t.Reason)" }
        default     { "the check did not complete: $($t.Reason)" }
    }

    # 2.1.96 (review C H2): a version whose new job waits for its one-time queue grant is NEVER "up to date" / done - the summary
    # (the heartbeat's updater step) and the returned state say it waits, naming the queue and the grant script
    $retState = $t.State
    # 2.1.96 review N3: ANY job state other than ok / converged (needsgrant, refused, error, ...) keeps "current" from being
    # reported - the jobs of this version are not all there
    if ($mjc -and "$($mjc.State)" -notin 'ok', 'converged' -and $t.State -eq 'current') {
        $retState = 'waiting'
        $why = @($mjc.Lines | Where-Object { $_ -like 'WARNING*' }) -join ' '
        $sum = if ("$($mjc.State)" -eq 'needsgrant') { "waiting for a one-time permission grant on ring $ringN ($Version): $why" } else { "waiting: the work jobs of this version are not all there ($($mjc.State)) on ring $ringN ($Version): $why" }
    }
    # 2.1.99 JOBS-GRANT-REPORT-1 (found 2026-12-07: three customer installs said needsgrant on health.jobs-converge while the
    # update result Invardia saw was "nothing-to-do"): the waiting state WINS in every state the converge ran in (current,
    # held, ahead, a check that did not complete) - the summary STARTS with a fixed token and the job names (the run record
    # keeps 1,000 characters, so it is never cut off); the uplink reads the token into lastUpdaterResult (Get-EpsUplinkUpdaterRun)
    $jw = Get-EpsJobsWaitReport -Converge $mjc
    if ($jw.Waiting) {
        if ($t.State -ne 'current') { $sum = "$sum; $(@($mjc.Lines | Where-Object { $_ -like 'WARNING*' })[0])" }
        $sum = "$($jw.Text) | $sum"
    }
    # 2.1.127 (review A HIGH; build (2) review A LOW): EVERY Converge run's summary carries the mark ROLL-RETRY-1 reads past - added
    # AFTER the waiting / JOBS-GRANT replacement (which would drop it); behind the uplink's fixed token when there is one
    $sum = Add-EpsConvergeRunMark -Summary "$sum" -Converge:$Converge -Ring $ringN -Version $Version
    # TEL-03: the heartbeat's setup step 'updater' reads this from the run's summary
    if (-not $updater) { $sum += ' - no updater identity (id-eps-updater): one install run with 2.0.60 or later adds it' }
    if ($forceOn) { $sum = "urgent update to $($Force.Version) (raised $($Force.RaisedAt)): $($forceRes.Outcome). $sum" }
    # 2.1.158 SECURITY-LANE-1: said on the run, and read by the tick (roll retry, converge). Kept inside the run record's 1,000 characters
    if ($UpdatesOff -and -not $Converge) { if ($sum.Length -gt 900) { $sum = $sum.Substring(0, 897) + '...' }; $sum = "$sum ($($script:EpsLaneOffMark))" }
    & $Log $(if (($applied -and -not $applied.Ok) -or $retState -eq 'waiting') { 'Warning' } else { 'Info' }) $sum
    if ($forceRes) { $forceRes.Claimed = [bool]$forceClaimed }
    $script:EpsWaitBeat = $null
    return @{ State = $retState; Version = $t.Version; Ring = $ringN; Gate = $g; Head = $h; Track = $track; Applied = $applied; Summary = $sum; Force = $forceRes }
}
