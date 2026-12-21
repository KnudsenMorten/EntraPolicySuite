<#
.SYNOPSIS
    The Entra Policy Suite web app (DESIGN §2): a loopback-only HttpListener behind the shared sign-in front.
.DESCRIPTION
    Runs in the web app's container (EPS_JOB = Web). The sign-in front is the other container of the same revision and
    the only thing the ingress reaches; this listens on http://127.0.0.1:<EPS_WEB_PORT> only, so nothing else can reach
    it. Every request goes through Invoke-EpsWebRequest (engine/_shared/EPS-WebApi.ps1), which verifies the front's
    access token itself. Settings: EPS_SQL_CONNECTION, EPS_TENANT_ID, EPS_WEB_CLIENT_ID, EPS_WEB_PORT (default 8081).
    It refuses to start without the tenant and the client id (no pins = no trust).
#>
[CmdletBinding()]
param([string]$ConnectionString = $env:EPS_SQL_CONNECTION, [int]$Port = $(if ($env:EPS_WEB_PORT) { [int]$env:EPS_WEB_PORT } else { 8081 }))
#Requires -Version 7.2
$ErrorActionPreference = 'Stop'
$sol = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
foreach ($f in 'EPS-SqlStore', 'EPS-Scheduler', 'EPS-Conditions', 'EPS-WebAuth', 'EPS-Audit', 'EPS-Guard', 'EPS-Settings', 'EPS-Rules', 'EPS-V1Import', 'EPS-Mail', 'EPS-CaAnalyzer', 'EPS-SignInWatch', 'EPS-DeployReady', 'EPS-CaManage', 'EPS-CaOptions', 'EPS-Backup', 'EPS-Onboarding', 'EPS-GroupManage', 'EPS-OnboardManage', 'EPS-IdentityReport', 'EPS-WorkerPage', 'EPS-BreakGlassPage', 'EPS-Wizard', 'EPS-WebApi', 'EPS-WebAppApi', 'EPS-Licence', 'EPS-TgtModel', 'EPS-TgtDelegation', 'EPS-TgtMembership', 'EPS-TgtSwitch', 'EPS-TgtReports', 'EPS-TgtWebBridge', 'EPS-CaMove', 'EPS-IntuneMove', 'EPS-GroupPairs', 'EPS-IntuneBaseline', 'EPS-AuthRegistration', 'EPS-AuthRegWaves', 'EPS-PasskeyView') { . (Join-Path $sol "engine\_shared\$f.ps1") }   # + 2.1.104 SECRETS-WRITE (seal only, no Key Vault right)
# 2.1.94 Targeting Packages (the last six above): the routes READ through CORE / WRITE's functions (SQL only; every change is
# the engine's, from a signed request) and the bridge mapping the routes' names onto them - never EPS-TgtSync (it reads Graph).
# The WRITE files (EPS-TgtMembership / EPS-TgtSwitch / EPS-TgtDelegation / EPS-TgtReports / the bridge's change half) are loaded
# here but INERT in the web app (review M): their change functions run only from Apply = 'Engine' handlers inside the engine's
# Config job, after the requester's signature is verified (each refuses without that proof); the web calls only their SQL reads.
# The list stays ONE line: tools/docs/capture/Start-EpsCaptureServer.ps1 reads it from here.
# EPS PRO: the Pro package's modules (pro/engine) - never a *Write.ps1 (a write the engine alone makes, e.g. an account
# disabled); without the Pro package the folder is not there and nothing is loaded
$proEngine = Join-Path $sol 'pro\engine'
if (Test-Path -LiteralPath $proEngine) { foreach ($pf in @(Get-ChildItem -LiteralPath $proEngine -Filter '*.ps1' -File | Where-Object { $_.Name -notlike '*Write.ps1' } | Sort-Object Name)) { . $pf.FullName } }
$version = (Get-Content -LiteralPath (Join-Path $sol 'VERSION') -Raw).Trim()
$cfg = Get-EpsWebAuthConfig
if (-not $cfg.Issuers.Count -or -not $cfg.Audiences.Count) { Write-Host '[eps web] EPS_TENANT_ID and EPS_WEB_CLIENT_ID must be set - not starting (fail closed)'; exit 2 }
if (-not $ConnectionString) { Write-Host '[eps web] EPS_SQL_CONNECTION is not set - not starting'; exit 2 }
$ctx = @{ ConnectionString = $ConnectionString; AuthConfig = $cfg; Version = $version; StaticRoot = (Join-Path $PSScriptRoot 'www') }
# 2.1.43 (Invardia 2026-11-15): the sign-in check proves itself at START, with no person - Microsoft's library loaded and
# the request path run on made-up input; not ok = not starting (fail closed: an unhealthy revision at ring 0, never a
# web app that refuses every person later)
$self = Test-EpsIdentityModelSelfCheck
if (-not $self.ok) { Write-Host "[eps web] identity-model self-check FAILED: $($self.detail) - not starting (fail closed)"; exit 3 }
Write-Host "[eps web] identity-model self-check OK: $($self.detail)"

# ---- 2.1.111 PERF-PARALLEL-WEB-1 (owner 2026-12-09: "eps is so SLOW everywhere, the design is bad" / "go") ---------------------
# Until 2.1.110 the web app answered ONE request at a time: internal's Runs page waited 42 s on 12 requests. Now this loop only
# ACCEPTS requests: each one goes to a bounded pool of workers (EPS_WEB_WORKERS, default 4, at most 8), each its own runspace
# with the web app's libraries loaded once, answering requests side by side. What a worker keeps between requests (its caches:
# the signing keys, the SQL token, the Targeting content, the role and switch reads - each with its time limit) is its own; what
# must hold across them (the MCP calls a minute, the sign-in and read marks, the refused-token audit throttle, the engine
# wake-up's 20 s) is ONE synchronized table the workers share ($global:EpsWebShared, EPS-WebApi.ps1). Every request opens its
# own SQL connection (Invoke-EpsSql). /healthz is answered HERE, at once - never queued behind busy workers (the 2.1.107
# restart loop: Azure's probe waited behind the page's calls). A full queue answers 503 at once, never waits.
# 2.1.95 (the Targeting content read once before requests) and 2.1.96 (the idle warm-up, step by step, stopping as soon as a
# request waits) are kept - per worker, in $workerScript below.
# 2.1.150: the memory OUTSIDE .NET (measured 2.1.148: about 170 MiB). glibc gives every busy thread its own malloc arena (up to 8 per
# processor) and keeps freed memory in them; the web app limits the arenas to 2 before its workers start (mallopt, measured: 873 ->
# 752 MiB after 300 requests, no slower) and the tidy-up gives the freed memory back (malloc_trim). Linux only; any failure = said, the
# web app starts as before. The two calls are made through the runtime's own P/Invoke (Reflection.Emit) - no compiler, no module.
$script:EpsWebTrim = $null
if ($IsLinux -and "$env:EPS_WEB_NATIVE_TUNE" -ne '0') {
    try {
        $nb = [System.Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly([System.Reflection.AssemblyName]::new('EpsWebNative'), [System.Reflection.Emit.AssemblyBuilderAccess]::Run)
        $nt = $nb.DefineDynamicModule('EpsWebNative').DefineType('EpsWebLibc', 'Public, Abstract, Sealed')
        foreach ($d in @(@('mallopt', @([int], [int])), @('malloc_trim', @([UIntPtr])))) {
            $pm = $nt.DefinePInvokeMethod($d[0], 'libc.so.6', 'Public, Static, PinvokeImpl', 'Standard', [int], [Type[]]$d[1], [System.Runtime.InteropServices.CallingConvention]::Cdecl, [System.Runtime.InteropServices.CharSet]::Ansi)
            $pm.SetImplementationFlags($pm.GetMethodImplementationFlags() -bor [System.Reflection.MethodImplAttributes]::PreserveSig)
        }
        $lt = $nt.CreateType()
        $ok = $lt.GetMethod('mallopt').Invoke($null, @([int]-8, [int]2))   # M_ARENA_MAX = -8
        $script:EpsWebTrim = $lt.GetMethod('malloc_trim')
        Write-Host "[eps web] native memory: at most 2 malloc arenas ($(if ($ok -eq 1) { 'set' } else { "not set ($ok)" })), freed memory given back on tidy-up"
    } catch { Write-Host "[eps web] native memory tuning not set: $((("$($_.Exception.Message)") -split "`n")[0])" }
}
$script:EpsWebWorkerCount = [int]"0$env:EPS_WEB_WORKERS"
if ($script:EpsWebWorkerCount -lt 1) { $script:EpsWebWorkerCount = 4 }
$script:EpsWebWorkerCount = [Math]::Min(8, $script:EpsWebWorkerCount)
$script:EpsWebQueueMax = 64
$webQueue = [System.Collections.Concurrent.BlockingCollection[object]]::new($script:EpsWebQueueMax)
$webShared = [hashtable]::Synchronized(@{ McpRate = @{}; AppApiRate = @{}; Marks = @{}; AuditThrottle = @{}; Wake = @{ Last = [datetime]::MinValue }; Sweep = @{ At = [datetime]::UtcNow }; Memory = @{ At = [datetime]::MinValue; After = 0; Trim = $script:EpsWebTrim }; ReadOnly = [hashtable]::Synchronized(@{}); Busy = [hashtable]::Synchronized(@{}) })   # ReadOnly: 2.1.150, the content held once (EPS-SqlStore.ps1 Get-EpsSharedRead)
$global:EpsWebShared = $webShared
$webLibs = @(Get-Content -LiteralPath $PSCommandPath | Where-Object { $_ -match "^foreach \(\`$f in ('EPS-[^)]+)\) \{ \. \(Join-Path \`$sol `"engine\\_shared\\\`$f\.ps1`"\) \}" } | Select-Object -First 1 | ForEach-Object { [regex]::Matches($_.Substring(0, $_.IndexOf(')')), "'(EPS-[A-Za-z]+)'") | ForEach-Object { $_.Groups[1].Value } })
if (-not $webLibs.Count) { Write-Host '[eps web] the library list was not found in this file - not starting'; exit 2 }
# 2.1.152 (the web app's memory, Test-EpsWebMemory): the two page modules of 2.1.152 that only their own pages use are read by a
# worker on the first request to such a page, never at start - four workers do not each keep their code for pages nobody opens.
# The list above still names them (the loaders' tests and this process load them as before); $webLazyRoutes = every path that
# calls into them (the pages, their Check / Deploy, and the Intune write grant of a prepared baseline change on Pending changes)
$webLazyLibs = @($webLibs | Where-Object { $_ -in 'EPS-IntuneBaseline', 'EPS-AuthRegistration' })
$webLibs = @($webLibs | Where-Object { $webLazyLibs -notcontains $_ })
$webLazyRoutes = '^/api/(intune/baseline|authreg)(/|$)|^/api/targeting/intune/grant$'
$proFiles = @(if (Test-Path -LiteralPath $proEngine) { Get-ChildItem -LiteralPath $proEngine -Filter '*.ps1' -File | Where-Object { $_.Name -notlike '*Write.ps1' } | Sort-Object Name | ForEach-Object FullName })
$workerScript = {
    param($Sol, $Libs, $ProFiles, $ConnectionString, $Version, $StaticRoot, $Queue, $Index, $LazyLibs = @(), $LazyRoutes = '')
    $ErrorActionPreference = 'Stop'
    $tl = [Diagnostics.Stopwatch]::StartNew()
    foreach ($f in $Libs) { . (Join-Path $Sol "engine\_shared\$f.ps1") }
    foreach ($pf in $ProFiles) { . $pf }
    $Ctx = @{ ConnectionString = $ConnectionString; AuthConfig = (Get-EpsWebAuthConfig); Version = $Version; StaticRoot = $StaticRoot }
    $script:EpsWebDeferWake = $true   # B-M8: a request only marks the engine wake-up; it is sent after the answer went out
    $script:EpsWebBodyDeadlineMs = 2000; $script:EpsWebBodyMax = 1MB; $script:EpsWebWriteBaseMs = 2000
    # 2.1.95: the Targeting content (the shipped packages and definitions) is read ONCE, before this worker takes a request
    if (Get-Command Get-EpsTgtShippedContent -ErrorAction SilentlyContinue) {
        try { $tw = [Diagnostics.Stopwatch]::StartNew(); [void](Get-EpsTgtShippedContent); Write-Host "[eps web] worker $Index`: targeting content read in $([int]$tw.Elapsed.TotalMilliseconds) ms" }
        catch { Write-Host "[eps web] worker $Index`: targeting content not read at start: $((("$($_.Exception.Message)") -split "`n")[0])" }
    }
    Write-Host "[eps web] worker $Index ready in $([int]$tl.Elapsed.TotalMilliseconds) ms"
    $script:EpsWebWarmAt = [datetime]::MinValue; $script:EpsWebWarmDone = $false
    # 2.1.96 (B low "warm-up bounded"): the warm-up is a list of small steps; it stops as soon as a request waits ($Busy answers
    # true) and never runs more than ~1.5 s in one go - the next idle second goes on from where it stopped
    $script:EpsWebWarmStep = 0
    $warmSteps = @(
        { $script:EpsWebWarmContent = Get-EpsTgtContent -ConnectionString $ConnectionString }
        { if ($script:EpsWebWarmContent) { [void](Get-EpsTgtNameIndex -Content $script:EpsWebWarmContent) } }
        { if (-not $script:EpsWebWarmDone) { [void](Get-EpsTgtPackages -ConnectionString $ConnectionString) } }
        { if (-not $script:EpsWebWarmDone) { [void](Get-EpsTgtPackageSettings -ConnectionString $ConnectionString -PackageId 'CA') } }
        { if (-not $script:EpsWebWarmDone) { [void](Get-EpsTgtPackageSettings -ConnectionString $ConnectionString -PackageId 'Intune') } }
        { if (-not $script:EpsWebWarmDone) { [void](Get-EpsWebTgtSync -ConnectionString $ConnectionString); $script:EpsWebWarmDone = $true; Write-Host "[eps web] worker $Index`: targeting warm-up done (idle)" } }
    )
    # SECAUDIT-1a 4c (the sweep below): while the web app serves, ONE worker sweeps at most every 5 minutes - the claim under the
    # shared table's lock, the SQL outside it; never in the accepting loop (a slow statement there would hold /healthz)
    $sweepWorker = {
        $sw0 = $global:EpsWebShared['Sweep']; if ($sw0 -isnot [System.Collections.IDictionary]) { return }
        $go = Invoke-EpsWebLocked -Store $sw0 -Do { if (([datetime]::UtcNow - [datetime]$sw0['At']).TotalMinutes -lt 5) { $false } else { $sw0['At'] = [datetime]::UtcNow; $true } }
        if (-not $go) { return }
        try {
            $sw = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ s = 'web' } -Query 'EXEC eps.SupportJitSweep @Source = @s')[0]
            if ($sw -and ([int]"0$($sw.Found)" -or [int]"0$($sw.Failed)")) { Write-Host "[eps web] support access sweep: $([int]"0$($sw.Revoked)") expired just-in-time grant(s) closed, $([int]"0$($sw.SessionsEnded)") session(s) ended$(if ([int]"0$($sw.Failed)") { ", $([int]$sw.Failed) NOT closed: $($sw.LastError)" })" }
        } catch { Write-Host "[eps web] support access sweep not run: $((("$($_.Exception.Message)") -split "`n")[0])" }
    }
    # 2.1.148 (2026-12-17, a customer's web app stood at its 1 GiB and answered too late; measured: of 900 MiB only about 300 were in use):
    # .NET lets the heap grow towards 768 MiB in a 1 GiB container before it cleans up. Here the garbage goes back to the container in a
    # second without a request once the heap has grown by 40 MiB since the last time, or after an answer when it grew by 130 (a long
    # row of requests without a pause). One worker at a time, the claim in the shared table; it stops every worker for about half a second
    $tidyMemory = { param([long]$GrownMb)
        # 2.1.150: measured by the process' own memory (what the container counts), and the memory outside .NET is given back too
        # (malloc_trim - the SQL driver's and the runtime's native buffers; measured 2.1.148: a full collection alone left 530 MiB
        # committed for a 318 MiB heap, and about 170 MiB outside .NET)
        $mm = $global:EpsWebShared['Memory']; if ($mm -isnot [System.Collections.IDictionary]) { return }
        $mb = [Environment]::WorkingSet / 1MB
        if ($mb - [double]$mm['After'] -lt $GrownMb) { return }
        $go = Invoke-EpsWebLocked -Store $mm -Do { if (([datetime]::UtcNow - [datetime]$mm['At']).TotalSeconds -lt 15) { $false } else { $mm['At'] = [datetime]::UtcNow; $true } }
        if (-not $go) { return }
        try {
            $tm = [Diagnostics.Stopwatch]::StartNew()
            [GC]::Collect(2, [GCCollectionMode]::Aggressive, $true, $true)
            if ($mm['Trim'] -is [System.Reflection.MethodInfo]) { [void]$mm['Trim'].Invoke($null, @([UIntPtr]::Zero)) }
            $now = [Environment]::WorkingSet / 1MB
            Write-Host "[eps web] memory tidied: $([int]$mb) -> $([int]$now) MiB in $([int]$tm.ElapsedMilliseconds) ms"
            $mm['After'] = $now
        } catch { Write-Host "[eps web] memory not tidied: $((("$($_.Exception.Message)") -split "`n")[0])" }
    }
    $warmTgt = { param([scriptblock]$Busy)
        if (-not (Get-Command Get-EpsTgtContent -ErrorAction SilentlyContinue)) { return }
        if ($script:EpsWebWarmStep -eq 0 -and ([datetime]::UtcNow - $script:EpsWebWarmAt).TotalSeconds -lt 60) { return }
        if ($script:EpsWebWarmStep -eq 0) { $script:EpsWebWarmAt = [datetime]::UtcNow }
        $w0 = [Diagnostics.Stopwatch]::StartNew()
        while ($script:EpsWebWarmStep -lt $warmSteps.Count) {
            if (($Busy -and (& $Busy)) -or $w0.ElapsedMilliseconds -gt 1500) { return }
            try { & $warmSteps[$script:EpsWebWarmStep] } catch { Write-Host "[eps web] worker $Index`: targeting warm-up step $($script:EpsWebWarmStep) not done: $((("$($_.Exception.Message)") -split "`n")[0])" }
            $script:EpsWebWarmStep++
        }
        $script:EpsWebWarmStep = 0
    }
    # 2.1.96 (B-H2, the owner's replica was restarted 2026-12-06 when one request blocked): no request may hold a worker - the
    # token is checked from the HEADERS before any body byte is read, the body is read against a deadline and a size cap
    # (chunked bodies too), and the answer is written against a deadline; a request over a deadline is cut (its connection
    # aborted) and the worker goes on
    $readBody = { param($Req)
        # the body against the deadline and the cap: $null = cut (too slow), or throws InvalidDataException (too large)
        if ($Req.ContentLength64 -gt $script:EpsWebBodyMax) { throw [System.IO.InvalidDataException]::new('body too large') }
        $buf = [IO.MemoryStream]::new(); $chunk = [byte[]]::new(65536); $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            while ($true) {
                $left = $script:EpsWebBodyDeadlineMs - [int]$sw.ElapsedMilliseconds
                if ($left -le 0) { return $null }
                $task = $Req.InputStream.ReadAsync($chunk, 0, $chunk.Length)
                if (-not $task.Wait($left)) { return $null }
                $got = $task.Result
                if ($got -le 0) { break }
                # SEC-AUDIT-1 S9: the bytes READ are counted too, so a chunked body (no Content-Length) is held to the same cap
                $buf.Write($chunk, 0, $got); if ($buf.Length -gt $script:EpsWebBodyMax) { throw [System.IO.InvalidDataException]::new('body too large') }
            }
            [Text.Encoding]::UTF8.GetString($buf.ToArray())
        } finally { $buf.Dispose() }
    }
    $writeAnswer = { param($Rs, $R, [bool]$Head)
        # the answer against a deadline (2 s + 1 s per MB): a reader that does not take it is cut, never waited for. $true = sent
        $Rs.StatusCode = $R.Status
        $Rs.ContentType = $R.ContentType
        foreach ($k in $R.Headers.Keys) { $Rs.Headers[$k] = "$($R.Headers[$k])" }
        # 2.1.150: assigned INSIDE each branch - "$bytes = if (...) { <byte[]> }" sends the array through the pipeline, which takes it
        # apart into one object per byte and builds an object[] again (app.js, 1.4 MB: 1.4 million objects for each answer; every
        # JSON answer the same - the garbage that filled the heap between collections)
        if ($R.Body -is [byte[]]) { $bytes = $R.Body } elseif ($R.Body -is [string]) { $bytes = [Text.Encoding]::UTF8.GetBytes($R.Body) } else { $bytes = [Text.Encoding]::UTF8.GetBytes(($R.Body | ConvertTo-Json -Depth 10 -Compress)) }
        $Rs.ContentLength64 = $bytes.Length
        if ($Head) { return $true }
        $task = $Rs.OutputStream.WriteAsync($bytes, 0, $bytes.Length)
        [bool]$task.Wait($script:EpsWebWriteBaseMs + [int]($bytes.Length / 1MB) * 1000)
    }
    while (-not $Queue.IsCompleted) {
        $item = $null
        $got = $false
        try { $got = $Queue.TryTake([ref]$item, 1000) } catch { break }   # the queue closed (the web app stops)
        if (-not $got) { & $sweepWorker; & $warmTgt { $Queue.Count -gt 0 }; if ($script:EpsWebWarmDone -and $Queue.Count -eq 0 -and -not $global:EpsWebShared['Busy'].ContainsValue($true)) { & $tidyMemory 40 }; continue }
        $global:EpsWebShared['Busy'][$Index] = $true   # 2.1.150: the idle tidy-up waits until no worker answers a request
        $item.QueuedMs = [int]$item.Accepted.Elapsed.TotalMilliseconds
        $hc = $item.Context; $rq = $hc.Request; $rs = $hc.Response
        $cut = $false; $r = $null; $path = "$($rq.Url.AbsolutePath)"
        try {
            $headers = [System.Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($k in $rq.Headers.AllKeys) { $headers[$k] = $rq.Headers[$k] }
            $query = @{}; foreach ($k in $rq.QueryString.AllKeys) { if ($k) { $query[$k] = $rq.QueryString[$k] } }
            $body = ''; $pre = $null
            if ($rq.HasEntityBody) {
                if ($rq.ContentLength64 -gt $script:EpsWebBodyMax) { throw [System.IO.InvalidDataException]::new('body too large') }
                # B-H2: the person's token is checked from the headers FIRST - nobody unverified gets to hold a worker with a
                # slow body (the API for applications checks its own token: its body is held to the same deadline and cap)
                # (an MCP client's first call carries no token BY DESIGN - it must get its sign-in pointer: the MCP paths are
                # held to the deadline and the cap only, and verified in the request as before)
                if ($path -ne '/api/app' -and $path -notlike '/api/app/*' -and $path -ne '/mcp' -and $path -notlike '/mcp/*') {
                    $pre = Resolve-EpsWebRequestCaller -Headers $headers -Config $Ctx.AuthConfig
                    if (-not $pre.trusted) { $cut = $true; $r = New-EpsWebResponse -Status 401 -Body @{ error = 'not signed in'; version = $Version }; Write-Host "  [auth] REFUSED $($rq.HttpMethod) $path before its body - $($pre.reason)" }
                }
                if (-not $cut) {
                    $body = & $readBody $rq
                    if ($null -eq $body) { $cut = $true; $r = New-EpsWebError 408 'the request body came too slowly'; Write-Host "[eps web] CUT $($rq.HttpMethod) $path - the body did not arrive within $($script:EpsWebBodyDeadlineMs) ms" }
                }
            }
            if (-not $cut -and -not $script:EpsWebLazyIn -and $LazyRoutes -and $path -match $LazyRoutes) {
                # 2.1.152: the page modules read on first use (above, $webLazyLibs) - dot-sourced HERE, in the worker's own scope as at start
                foreach ($f in $LazyLibs) { . (Join-Path $Sol "engine\_shared\$f.ps1") }
                $script:EpsWebLazyIn = $true; Write-Host "[eps web] worker $Index`: $($LazyLibs -join ', ') read on first use"
            }
            if (-not $cut) {
                # 2.1.95: a stray 'break' / 'continue' anywhere below would otherwise end THIS worker's loop without an error
                # line; the one-pass loop catches it here, and a request that answered nothing gets a JSON 500
                foreach ($once in 1) { $r = Invoke-EpsWebRequest -Ctx $Ctx -Request @{ Method = $rq.HttpMethod; Path = $path; Query = $query; Headers = $headers; Body = $body; PreVerifiedCaller = $pre } }
                if ($r -isnot [System.Collections.IDictionary]) { $r = @(@($r) | Where-Object { $_ -is [System.Collections.IDictionary] -and $_.Contains('Status') })[-1] }
                if ($null -eq $r) { Write-Host "[eps web] ERROR $($rq.HttpMethod) $($path): the request answered nothing"; $r = New-EpsWebError 500 'internal error'; $r.Headers = @{} }
            }
        } catch [System.IO.InvalidDataException] { $cut = $true; $r = New-EpsWebError 413 'the request is too large'; $r.Headers = @{} }
        catch { Write-Host "[eps web] ERROR $($_.Exception.Message)"; $r = New-EpsWebError 500 'internal error'; $r.Headers = @{} }
        if ($null -eq $r.Headers) { $r.Headers = @{} }
        $sent = $false
        try {
            # a request whose body was not (fully) read is answered and then CUT - closing it normally would drain the rest
            # of a slow body on this worker
            if ($cut) { try { $rs.KeepAlive = $false } catch { } }
            $sent = & $writeAnswer $rs $r ($rq.HttpMethod -eq 'HEAD')
            if (-not $sent) { Write-Host "[eps web] CUT $($rq.HttpMethod) $path - the answer was not taken within its deadline" }
        } catch { Write-Host "[eps web] could not answer: $($_.Exception.Message)" }
        finally { if ($sent -and -not $cut) { try { $rs.Close() } catch { } } else { try { $rs.Abort() } catch { } } }
        # PERF-GATE-1 (2.1.111): ONE timing line per request - the route (ids replaced), the status, the time from the moment the
        # request was accepted (queue wait included) - never a query string or a body (Invoke-EpsRelease reads the slowest)
        try { Write-Host (Format-EpsWebTimingLine -Method $rq.HttpMethod -Path $path -Status ([int]$r.Status) -TotalMs ([int]$item.Accepted.Elapsed.TotalMilliseconds) -QueuedMs ([int]$item.QueuedMs) -Worker $Index) } catch { }
        # B-M8: the engine wake-up a request asked for, sent now that the answer is out (2 s timeout, at most one per 20 s -
        # across the workers: the shared table)
        if ($script:EpsWakePending) { try { [void](Send-EpsWake -Now) } catch { } }
        $global:EpsWebShared['Busy'][$Index] = $false
        & $tidyMemory 130
        & $sweepWorker   # at most every 5 minutes across the workers (its own lock), after the answer went out
    }
}
# the test hooks a test sets for the web process ($global:EPS_* - e.g. EPS-WebAuth's signing keys override) reach every worker;
# a script block is rebuilt from its text there (a script block runs in the runspace it was made in)
$hooks = @{}
foreach ($gv in @(Get-Variable -Scope Global -Name 'EPS_*' -ErrorAction SilentlyContinue)) { $hooks[$gv.Name] = $gv.Value }
$iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault2()
$script:EpsWebWorkers = [System.Collections.Generic.List[object]]::new()
$startWorker = { param([int]$Index)
    $rsp = [runspacefactory]::CreateRunspace($Host, $iss)
    $rsp.Open()
    $rsp.SessionStateProxy.SetVariable('EpsWebShared', $webShared)
    foreach ($k in $hooks.Keys) { $v = $hooks[$k]; $rsp.SessionStateProxy.SetVariable($k, $(if ($v -is [scriptblock]) { [scriptblock]::Create($v.ToString()) } else { $v })) }
    $ps = [powershell]::Create(); $ps.Runspace = $rsp
    [void]$ps.AddScript($workerScript.ToString()).AddParameters(@{ Sol = $sol; Libs = $webLibs; ProFiles = $proFiles; ConnectionString = $ConnectionString; Version = $version; StaticRoot = $ctx.StaticRoot; Queue = $webQueue; Index = $Index; LazyLibs = $webLazyLibs; LazyRoutes = $webLazyRoutes })
    $w = [pscustomobject]@{ Index = $Index; PowerShell = $ps; Runspace = $rsp; Handle = $ps.BeginInvoke(); StartedUtc = [datetime]::UtcNow }
    if ($script:EpsWebWorkers.Count -ge $Index) { $script:EpsWebWorkers[$Index - 1] = $w } else { $script:EpsWebWorkers.Add($w) }
}
# a worker that ended (it never should) is said and started again, so the pool keeps its size - at most once in 30 s each
$keepWorkers = {
    foreach ($w in @($script:EpsWebWorkers)) {
        if (-not $w.Handle.IsCompleted -or $webQueue.IsAddingCompleted -or ([datetime]::UtcNow - $w.StartedUtc).TotalSeconds -lt 30) { continue }
        $why = try { $w.PowerShell.EndInvoke($w.Handle) | Out-Null; "$($w.PowerShell.InvocationStateInfo.State)" } catch { "$((("$($_.Exception.Message)") -split "`n")[0])" }
        Write-Host "[eps web] worker $($w.Index) ended ($why) - started again"
        try { $w.PowerShell.Dispose(); $w.Runspace.Dispose() } catch { }
        & $startWorker $w.Index
    }
}
# SECAUDIT-1a 4c (2.1.89, framework "the sweep"): the web app is one of the independent sweepers of the Support app's
# just-in-time database admin - at start and then at most every 5 minutes while it serves requests (its health probes too),
# eps.SupportJitSweep revokes an EXPIRED grant marker's role (only what the grant added) and ends the Support app's sessions.
# EXECUTE on that one procedure is the web identity's only right here; a failure never stops the web app (it is said).
$script:EpsWebSweepAt = [datetime]::MinValue
$sweepJit = {
    if (([datetime]::UtcNow - $script:EpsWebSweepAt).TotalMinutes -lt 5) { return }
    $script:EpsWebSweepAt = [datetime]::UtcNow
    try {
        $sw = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ s = 'web' } -Query 'EXEC eps.SupportJitSweep @Source = @s')[0]
        if ($sw -and ([int]"0$($sw.Found)" -or [int]"0$($sw.Failed)")) { Write-Host "[eps web] support access sweep: $([int]"0$($sw.Revoked)") expired just-in-time grant(s) closed, $([int]"0$($sw.SessionsEnded)") session(s) ended$(if ([int]"0$($sw.Failed)") { ", $([int]$sw.Failed) NOT closed: $($sw.LastError)" })" }
    } catch { Write-Host "[eps web] support access sweep not run: $((("$($_.Exception.Message)") -split "`n")[0])" }
}
& $sweepJit

$listener = [System.Net.HttpListener]::new()
# 2.1.35 (owner 2026-11-14, Microsoft's built-in Container Apps sign-in): EPS_WEB_LISTEN = 'all' when the app itself is
# the ingress target - the platform's sign-in stands in front of it, and every request is still verified HERE (the
# token check above, fail closed); otherwise loopback ONLY (the older sign-in front is the only way in)
$bind = if ("$env:EPS_WEB_LISTEN" -eq 'all') { '+' } else { '127.0.0.1' }
$listener.Prefixes.Add("http://$($bind):$Port/")
$listener.Start()
Write-Host "[eps web] $version listening on $(if ($bind -eq '+') { 'all addresses (behind Microsoft''s built-in sign-in)' } else { '127.0.0.1' }):$Port (tenant $($cfg.TenantId), audience $($cfg.Audiences[0]), scope $($cfg.Scope))"
# 2.1.96 (B-H2): the listener's own timeouts where the platform has them (Windows: all; Linux' managed listener: some - each one
# that is not supported is said once); the workers' own deadlines (body, answer) hold everywhere
$tmSet = [System.Collections.Generic.List[string]]::new()
foreach ($t in @(@('EntityBody', [timespan]::FromSeconds(5)), @('HeaderWait', [timespan]::FromSeconds(5)), @('DrainEntityBody', [timespan]::FromSeconds(2)), @('IdleConnection', [timespan]::FromSeconds(30)), @('MinSendBytesPerSecond', [long]65536))) {
    try { $listener.TimeoutManager.($t[0]) = $t[1]; $tmSet.Add("$($t[0])") } catch { Write-Host "[eps web] listener timeout $($t[0]) not supported on this platform - the workers' own deadline holds" }
}
if ($tmSet.Count) { Write-Host "[eps web] listener timeouts set: $($tmSet -join ', ')" }
# PERF-PARALLEL-WEB-1: the workers start AFTER the listener, each loading the libraries in its own runspace; requests that come
# before a worker is ready wait in the queue, /healthz is answered from the start
foreach ($i in 1..$script:EpsWebWorkerCount) { & $startWorker $i }
Write-Host "[eps web] $($script:EpsWebWorkerCount) request workers starting (queue at most $($script:EpsWebQueueMax))"
# the answer of THIS loop (/healthz, a full queue): small, against a deadline of 2 s, never waited for longer
$answerHere = { param($Rs, $R, [bool]$Head)
    $Rs.StatusCode = $R.Status; $Rs.ContentType = $R.ContentType
    foreach ($k in $R.Headers.Keys) { $Rs.Headers[$k] = "$($R.Headers[$k])" }
    if ($R.Body -is [string]) { $bytes = [Text.Encoding]::UTF8.GetBytes($R.Body) } else { $bytes = [Text.Encoding]::UTF8.GetBytes(($R.Body | ConvertTo-Json -Depth 5 -Compress)) }   # 2.1.150: never through the pipeline (one object per byte)
    $Rs.ContentLength64 = $bytes.Length
    $ok = $Head -or [bool]$Rs.OutputStream.WriteAsync($bytes, 0, $bytes.Length).Wait(2000)
    if ($ok) { try { $Rs.Close() } catch { } } else { try { $Rs.Abort() } catch { } }
}
$keptAt = [datetime]::UtcNow
try {
    while ($listener.IsListening) {
        $ar = $listener.BeginGetContext($null, $null)
        while (-not $ar.AsyncWaitHandle.WaitOne(1000)) { & $keepWorkers; $keptAt = [datetime]::UtcNow }
        $hc = $listener.EndGetContext($ar)
        $rq = $hc.Request; $rs = $hc.Response
        # 2.1.111: no SQL in this loop - the SECAUDIT-1a 4c sweep runs in a request worker (at most every 5 minutes); a
        # worker that ended is started again under steady traffic too (at most every 5 s)
        if (([datetime]::UtcNow - $keptAt).TotalSeconds -ge 5) { & $keepWorkers; $keptAt = [datetime]::UtcNow }
        try {
            $path = "$($rq.Url.AbsolutePath)"
            # /healthz: answered HERE, at once, whatever the workers are doing (the same answer as Invoke-EpsWebRequest's)
            if ($path -eq '/healthz' -and $rq.HttpMethod -in 'GET', 'HEAD') {
                & $answerHere $rs (Invoke-EpsWebRequest -Ctx $ctx -Request @{ Method = $rq.HttpMethod; Path = $path; Query = @{}; Headers = @{}; Body = '' }) ($rq.HttpMethod -eq 'HEAD')
                continue
            }
            $item = [pscustomobject]@{ Context = $hc; Accepted = [Diagnostics.Stopwatch]::StartNew(); QueuedMs = 0 }
            if (-not $webQueue.TryAdd($item, 0)) {
                # every worker busy AND the queue full: said at once (the page tries again), never a request that waits forever
                $busy = New-EpsWebResponse -Status 503 -Body @{ error = 'The app is busy - try again in a moment.'; version = $version }
                $busy.Headers['Retry-After'] = '2'; $busy.Headers['Cache-Control'] = 'no-store'
                Write-Host "[eps web] BUSY $($rq.HttpMethod) $(ConvertTo-EpsWebRouteLabel -Path $path) - the queue holds $($script:EpsWebQueueMax) requests"
                & $answerHere $rs $busy ($rq.HttpMethod -eq 'HEAD')
            }
        } catch { Write-Host "[eps web] ERROR accepting a request: $($_.Exception.Message)"; try { $rs.Abort() } catch { } }
    }
} finally {
    $webQueue.CompleteAdding()
    foreach ($w in @($script:EpsWebWorkers)) { try { [void]$w.Handle.AsyncWaitHandle.WaitOne(5000); $w.PowerShell.Dispose(); $w.Runspace.Dispose() } catch { } }
    $listener.Stop()
}
