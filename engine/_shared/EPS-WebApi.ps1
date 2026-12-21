# EntraPolicySuite -- the web app's request handling (DESIGN §2): every request in, one response out. PURE of the
# listener: Start-EpsWeb.ps1 turns an HttpListener request into @{ Method; Path; Query; Headers; Body } and writes back
# what Invoke-EpsWebRequest returns - so the whole of it is tested offline with a fake request.
#
# The rules, in the order they apply:
#   1. /healthz is the only path without a caller (it says "ok", nothing else).
#   2. Every other request needs the sign-in front's access token, VERIFIED here (EPS-WebAuth) - pages and files too.
#      A refused token = 401 (with the running version, BRAND-2.11) and an audit row (throttled per reason).
#   3. A changing call (anything but GET) must carry the header X-EPS-Request: 1 with a JSON body and must not come from
#      another site (Sec-Fetch-Site) - a cross-site form or script cannot send that header without a CORS preflight this
#      app never answers (the anti-forgery check; stateless, so any number of replicas).
#   4. Roles: every route names the least role it needs (Reader < Admin < SuperAdmin; unnamed = Reader).
#   5. Routes are DATA: a route with an audit Action is audited by the dispatcher on success AND on failure - a changing
#      route without an Action fails the suite (AUDIT-1.5 item 2: coverage by construction).
#   6. One way (framework §12.11f): nothing here writes Entra, Exchange or AD, or starts a job. A change outside is a
#      JobRequest row carrying the caller's verified token; the engine verifies it again and acts.
#   7. An error answers 500 with a correlation id - never the exception text (it is logged, not shown).

Set-StrictMode -Off
# 2.1.104 WRITE-RIGHT-BEFORE-SAVE-1: the settings routes check the write right (Get-EpsSettingWriteRightCheck, EPS-Onboarding.ps1)
if (-not (Get-Command Get-EpsSettingWriteRightCheck -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'EPS-Onboarding.ps1') }
# 2.1.138 V1-PARITY-1: ... and whether tagging may be switched on over open v1 differences (Test-EpsV1ParityGate, EPS-V1Import.ps1)
if (-not (Get-Command Test-EpsV1ParityGate -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'EPS-V1Import.ps1') }
if (-not (Get-Command Get-EpsBreakGlassPageWebRoutes -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'EPS-BreakGlassPage.ps1') }   # 2.1.152 BREAKGLASS-PAGE-1: Security > Break-glass
if (-not (Get-Command Get-EpsAuthRegTapWebRoutes -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'EPS-AuthRegTap.ps1') }   # 2.1.156 AUTHREG-TAP-1: Temporary Access Pass in bulk and for one break-glass account (the sealed path)
if (-not (Get-Command Get-EpsExposureWebRoutes -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'EPS-Exposure.ps1') }   # 2.1.160 EXPOSURE-CLEANUP-1: Exposure Clean-up's facts (free; read only)

$script:EpsWebAuditThrottle = @{}
$script:EpsWebMarks = @{}

$script:EpsMcpRate = @{}
# 2.1.111 PERF-PARALLEL-WEB-1: the web app answers requests in parallel, each worker in a runspace of its own
# (tools/eps-web/Start-EpsWeb.ps1). What must hold ACROSS the workers - the MCP calls a minute, the sign-in / read marks, the
# refused-token audit throttle, the engine wake-up's 20 s - lives in ONE synchronized table the web host hands every worker
# ($global:EpsWebShared); each check-and-set on it runs under its lock. Without that table (the engine, a test, one process)
# each one is this script's own table, as before.
function Get-EpsWebSharedStore {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][System.Collections.IDictionary]$Fallback)
    $sh = $global:EpsWebShared
    if ($sh -is [System.Collections.IDictionary] -and $sh[$Name] -is [System.Collections.IDictionary]) { return $sh[$Name] }
    $Fallback
}
function Invoke-EpsWebLocked {
    # runs -Do while holding -Store's lock (Monitor; re-entrant), and returns what -Do returns
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Store, [Parameter(Mandatory)][scriptblock]$Do)
    [System.Threading.Monitor]::Enter($Store)
    try { & $Do } finally { [System.Threading.Monitor]::Exit($Store) }
}
function Test-EpsMcpRate {
    # §12.35 L7: a person's calls on /mcp* in a sliding minute (in memory: one web replica per install - its workers share it); $false = over it
    param([Parameter(Mandatory)][string]$Identity, [datetime]$NowUtc = [datetime]::UtcNow)
    $max = if ($script:EpsMcpPerMinute -gt 0) { [int]$script:EpsMcpPerMinute } else { 60 }
    $store = Get-EpsWebSharedStore -Name 'McpRate' -Fallback $script:EpsMcpRate
    $k = $Identity.ToLowerInvariant()
    Invoke-EpsWebLocked -Store $store -Do {
        $q = $store[$k]
        if (-not $q) { $q = [System.Collections.Generic.Queue[datetime]]::new(); $store[$k] = $q }
        while ($q.Count -and ($NowUtc - $q.Peek()).TotalSeconds -ge 60) { [void]$q.Dequeue() }
        if ($q.Count -ge $max) { return $false }
        $q.Enqueue($NowUtc); $true
    }
}

# PERF-GATE-1 (2.1.111): the web app's one timing line per request. The route is the path with every id replaced (a GUID, a
# number, anything with an @ or over 40 characters) - never a query string, a body or a name; Invoke-EpsRelease reads the lines.
function ConvertTo-EpsWebRouteLabel {
    # PURE
    param([string]$Path)
    $p = "$Path".Split('?')[0]
    if ($p.Length -gt 300) { $p = $p.Substring(0, 300) }
    $segs = @($p.Split('/') | ForEach-Object {
        if ($_ -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { '{id}' }
        elseif ($_ -match '^\d+$') { '{n}' }
        elseif ($_ -match '@|%40|%' -or $_.Length -gt 40 -or $_ -notmatch '^[A-Za-z0-9._-]*$') { '{x}' }
        else { $_ } })
    $l = $segs -join '/'
    if (-not $l) { '/' } else { $l }
}
function Format-EpsWebTimingLine {
    # PURE: "[eps web] req GET /api/runs 200 123 ms (queued 4 ms, worker 2)"
    param([string]$Method, [string]$Path, [int]$Status, [int]$TotalMs, [int]$QueuedMs = 0, [int]$Worker = 0)
    $m = if ("$Method" -match '^[A-Z]{3,7}$') { $Method } else { 'OTHER' }
    "[eps web] req $m $(ConvertTo-EpsWebRouteLabel -Path $Path) $Status $TotalMs ms (queued $QueuedMs ms, worker $Worker)"
}

function Write-EpsWebMark {
    <#
      AUD-01 (framework AUDIT-1, "read / change / sign-in marks"): a mark that is NOT one row per request.
        -Action auth.signin: the sign-in is the shared front's (Entra); the app records a person's FIRST verified request
          of a sign-in period - at most one per person per -Hours (8), also across restarts and replicas (the trail's own
          last mark is read once per process and person, on the TsUtc index).
        a read mark (route Mark = identity.view / ca.analysis.view): one per person per target per -Hours (1).
      Returns $true when a row was written. Never fails the request (the writer reports its own failures).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Action, [Parameter(Mandatory)][string]$Actor,
          [string]$Target = 'WebApp', [double]$Hours = 1, $After, [datetime]$NowUtc = [datetime]::UtcNow)
    $k = "$Action|$Actor|$Target".ToLowerInvariant()
    # 2.1.111: the marks are shared by the web app's workers - the check and the claim under one lock, so two requests of the
    # same person at the same moment write ONE mark (the SQL read stays outside the lock)
    $store = Get-EpsWebSharedStore -Name 'Marks' -Fallback $script:EpsWebMarks
    $last = Invoke-EpsWebLocked -Store $store -Do {
        # 2.1.150 (caches have a limit): a mark per person, action and page - at 2,000 the ones older than a day go (all, if that is not
        # enough); a mark that is gone is read from SQL again, never written twice
        if ($store.Count -ge 2000) { foreach ($ok in @($store.Keys)) { $ov = $store[$ok]; if ($ov -isnot [datetime] -or ($NowUtc - $ov).TotalHours -ge 24) { $store.Remove($ok) } }; if ($store.Count -ge 2000) { $store.Clear() } }
        $l0 = $store[$k]
        if ($l0 -and ($NowUtc - $l0).TotalHours -lt $Hours) { return 'recent' }
        $store[$k] = $NowUtc   # claimed: another worker now sees it as written
        if ($l0) { $l0 } else { 'none' }
    }
    if ("$last" -eq 'recent') { return $false }
    if ("$last" -eq 'none') {
        $t = try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ s = $NowUtc.AddHours(-$Hours); a = $Action; u = $Actor; t = $Target } `
                 -Query 'SELECT TOP (1) TsUtc FROM eps.AuditEvent WHERE TsUtc > @s AND Action = @a AND Actor = @u AND Target = @t ORDER BY TsUtc DESC' } catch { $null }
        if ($t -is [datetime]) { $tu = [datetime]::SpecifyKind($t, 'Utc'); Invoke-EpsWebLocked -Store $store -Do { $store[$k] = $tu }; return $false }
    }
    [bool](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action $Action -Actor $Actor -Target $Target -After $After)
}

function ConvertTo-EpsWebValue {
    # SQL rows -> JSON-ready: a datetime2 comes back Kind=Unspecified and IS UTC - say so ('Z'), the page shows local time
    param($Rows)
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $o = [ordered]@{}
        # 2.1.99 TGT-DIMENSIONS-LOAD-1: a plain assignment, never "= if (...) { } else { $p.Value }" - an if statement's output is
        # a pipeline, which unrolled a ONE-item list into the item (Targeting > Dimensions: a dimension with one value reached the
        # page as an object, "(r.values || []).map is not a function"). An empty list stays $null as before.
        foreach ($p in $r.PSObject.Properties) {
            $v = $p.Value
            if ($v -is [datetime]) { $v = [datetime]::SpecifyKind($v, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'") }
            elseif ($v -is [System.Collections.IList] -and $v -isnot [string] -and $v.Count -eq 0) { $v = $null }
            $o[$p.Name] = $v
        }
        [pscustomobject]$o
    }
}

# 2.1.123 review fix round 2 / 3: the vendored helper's export timeout (ExportJobTimeoutSec, 900 s = 15 min; tests/Test-EpsWeb.ps1
# reads the vendored file and checks the two agree). The platform stops a run of caj-eps-support-query at the job's own run limit
# (Get-EpsJobRunLimitSeconds, EPS-Scheduler.ps1: 120 s), and that is shorter - so an export's claim with no final row is "did not
# finish" once it is older than the SMALLER of the two (Get-EpsSupportReadExportLimitSeconds), the time no run of it can outlive.
$script:EpsSupportReadVendorExportTimeoutSeconds = 900
function Get-EpsSupportReadExportLimitSeconds {
    # PURE: the smaller of the support query job's run limit and the vendored export timeout (the job limit when the scheduler is
    # not loaded is unknown -> the vendored timeout alone)
    $v = [int]$script:EpsSupportReadVendorExportTimeoutSeconds
    $j = if (Get-Command Get-EpsJobRunLimitSeconds -ErrorAction SilentlyContinue) { [int](Get-EpsJobRunLimitSeconds -Key 'caj-eps-support-query') } else { $v }
    [math]::Min($j, $v)
}

function Get-EpsSupportReadsBody {
    <# PURE apart from -Read. 2.1.123 PRIVATE-SUPPORT-READ-1 v4 point 6: the support-query journal rows (eps.GetSupportQueryJournal:
       the helper's view SupportQueryAuditVisible - only the rows the read identity committed) -> GET /api/support-reads:
       { readable; count; capped; cappedText; rows = @({ atUtc, requestId, phase, query, ticket, reason, consentLevel, consentText,
       rows, bytes, resultHash, outcome, outcomeText, sizeText, isExport, exportStartedUtc }) }. Metadata only - the result's hash,
       never a row of the result. A read that fails = readable false with one plain line (the page says it), never an empty list
       that looks like "no reads". -Read { } -> the rows; -Top = the most rows shown (the route asks @Top = -Top + 1): more than
       -Top back = capped, only -Top shown, and the page says only the newest are shown. 2.1.123 fix rounds: the codes in words
       (outcomeText, consentText), the size as B / KB / MB, the query by its name, and an export's claim + final rows (the same requestId) as ONE row - the final's data,
       exportStartedUtc = the claim's time (the page adds "(export, started <time>)" to the outcome); a claim with no final older
       than Get-EpsSupportReadExportLimitSeconds (the job's run limit or the export timeout, the smaller) = "Export did not finish". No "Started by" (every read is started by Invardia's Support app)
       and no step column (the step is in the outcome). #>
    param([Parameter(Mandatory)][scriptblock]$Read, [int]$Top = 200, [datetime]$NowUtc = [datetime]::UtcNow)
    $rows = $null
    try { $rows = @(& $Read) } catch { return [ordered]@{ readable = $false; count = 0; capped = $false; cappedText = $null; rows = @(); text = 'The support reads could not be read now - reload the page. If this stays, the update has not finished; see Get Started or contact Invardia.' } }
    $v = { param($r, $n) $x = if ($r -is [System.Collections.IDictionary]) { $r[$n] } else { $r.$n }; if ($x -is [DBNull]) { $null } else { $x } }
    # fix round 3: every refusal code of the vendored helper (SupportQueryConst.RefusalCodes) in words
    $outW = @{ 'result' = 'Answered'; 'export-done' = 'Answered'; 'export-started' = 'Export running'; 'refused-consent' = 'Refused: consent level too low'
        'refused-query' = 'Refused: unknown query'; 'refused-signature' = 'Refused: signature not valid'; 'refused-error' = 'Refused: error'
        'refused-expired' = 'Refused: request expired'; 'refused-keyId' = 'Refused: unknown signing key'; 'refused-params' = 'Refused: parameters not valid'
        'refused-schema' = 'Refused: request format not valid'; 'refused-scope' = 'Refused: not for this installation'; 'refused-timeout' = 'Refused: timed out'
        'refused-nonce' = 'Refused: request already used'; 'refused-busy' = 'Refused: busy'; 'refused-isolation' = 'Refused: database read isolation not set' }
    $conW = @{ metadata = 'Metadata only'; troubleshoot = 'Troubleshoot' }
    $now = [datetime]::SpecifyKind($NowUtc.ToUniversalTime(), 'Utc')
    $lim = Get-EpsSupportReadExportLimitSeconds
    $src = @($rows | Where-Object { $null -ne $_ })
    # fix round 3: the route asks for -Top + 1 rows; more than -Top back = capped, and only -Top are shown
    $capped = ($Top -gt 0 -and $src.Count -gt $Top)
    if ($capped) { $src = @($src | Select-Object -First $Top) }
    $all = @(foreach ($r in $src) {
        $at = & $v $r 'AtUtc'; $h = "$(& $v $r 'ResultHash')".Trim()
        $ph = "$(& $v $r 'Phase')"; $q = "$(& $v $r 'QueryName')"; $oc = "$(& $v $r 'Outcome')"; $cl = "$(& $v $r 'ConsentLevel')".Trim()
        $by = $(if ($null -ne (& $v $r 'Bytes')) { [int64](& $v $r 'Bytes') } else { $null })
        $ot = if ($outW.ContainsKey($oc)) { $outW[$oc] } elseif ($oc -match '^refused-(.+)$') { 'Refused: ' + $Matches[1] } else { $oc }
        if ($oc -eq 'export-started' -and $at -is [datetime] -and ($now - [datetime]::SpecifyKind($at, 'Utc')).TotalSeconds -gt $lim) { $ot = 'Export did not finish' }
        $ct = if ($conW.ContainsKey($cl.ToLowerInvariant())) { $conW[$cl.ToLowerInvariant()] } elseif ($cl) { $cl.Substring(0, 1).ToUpperInvariant() + $cl.Substring(1).ToLowerInvariant() } else { '' }
        # fix round 3: below 1024 bytes in bytes ("N B"), then KB / MB
        $st = if ($null -eq $by) { $null } elseif ($by -ge 1048576) { ([math]::Round($by / 1048576, 1)).ToString('0.0', [cultureinfo]::InvariantCulture) + ' MB' } elseif ($by -ge 1024) { ([math]::Round($by / 1024, 1)).ToString('0.0', [cultureinfo]::InvariantCulture) + ' KB' } else { "$by B" }
        [ordered]@{ atUtc = $(if ($at -is [datetime]) { [datetime]::SpecifyKind($at, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'") } else { $null })
            requestId = "$(& $v $r 'RequestId')"; phase = $ph; query = $q; ticket = "$(& $v $r 'Ticket')"; reason = "$(& $v $r 'Reason')"
            consentLevel = $cl; consentText = $ct; rows = $(if ($null -ne (& $v $r 'RowsRead')) { [int64](& $v $r 'RowsRead') } else { $null }); bytes = $by
            resultHash = $(if ($h -match '^[0-9a-fA-F]{64}$') { $h.ToLowerInvariant() } else { $null }); outcome = $oc
            outcomeText = $ot; sizeText = $st; isExport = ($ph -in @('claim', 'final')); exportStartedUtc = $null }
    })
    # an export = a claim row + a final row with the same requestId: ONE row (the final's), the claim's time kept
    $finals = @{}; foreach ($o in $all) { if ($o.phase -eq 'final' -and $o.requestId) { $finals[$o.requestId] = $o } }
    $out = @(foreach ($o in $all) {
        if ($o.phase -eq 'claim' -and $o.requestId -and $finals.ContainsKey($o.requestId)) { $finals[$o.requestId].exportStartedUtc = $o.atUtc; continue }
        $o
    })
    [ordered]@{ readable = $true; count = $out.Count; capped = $capped; cappedText = $(if ($capped) { "Only the newest $Top support reads are shown." } else { $null }); rows = $out }
}

function ConvertTo-EpsCsv {
    # the WHOLE result, invariant (BRAND-2.6), and safe in Excel: a cell that starts with = + - @ (or a tab / CR) is
    # prefixed with ' - directory values (a tag someone else wrote, an object name) are attacker-controlled text
    # 2.1.96 (B-H1): ONE StringBuilder and plain loops - no script block per cell (20,000 rows x 16 columns used to be
    # 320,000 script block calls on the web app's one request thread). -Header: the header line's names when the row
    # properties are positional (the identity export reads c0..cN from SQL).
    param($Rows, [string[]]$Columns, [string[]]$Header)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $sb = [System.Text.StringBuilder]::new(65536)
    $names = if ($Header -and $Header.Count -eq $Columns.Count) { $Header } else { $Columns }
    for ($i = 0; $i -lt $names.Count; $i++) {
        if ($i) { [void]$sb.Append(',') }
        $s = "$($names[$i])"; if ($s -match '^[=+\-@\t\r]') { $s = "'" + $s }
        [void]$sb.Append('"').Append($s.Replace('"', '""')).Append('"')
    }
    [void]$sb.Append("`r`n")
    $nc = $Columns.Count
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $isDict = $r -is [System.Collections.IDictionary]
        for ($i = 0; $i -lt $nc; $i++) {
            if ($i) { [void]$sb.Append(',') }
            $v = if ($isDict) { $r[$Columns[$i]] } else { $p = $r.PSObject.Properties[$Columns[$i]]; if ($p) { $p.Value } else { $null } }
            if ($v -is [System.DBNull]) { $v = $null }
            $s = if ($null -eq $v) { '' } elseif ($v -is [datetime]) { [datetime]::SpecifyKind($v, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") } elseif ($v -is [string]) { $v } elseif ($v -is [IFormattable]) { $v.ToString($null, $inv) } else { "$v" }
            if ($s.Length) { $c0 = $s[0]; if ($c0 -eq '=' -or $c0 -eq '+' -or $c0 -eq '-' -or $c0 -eq '@' -or $c0 -eq "`t" -or $c0 -eq "`r") { $s = "'" + $s } }
            [void]$sb.Append('"').Append($s.Replace('"', '""')).Append('"')
        }
        [void]$sb.Append("`r`n")
    }
    $sb.ToString()
}
function Get-EpsWebFileFormat {
    # PURE. EXPORT-XLSX-1 (2.1.99): the file a grid export answers - format=xlsx = Excel, anything else = CSV
    param($Query)
    if ($Query -and "$($Query.format)".Trim().ToLowerInvariant() -eq 'xlsx') { 'xlsx' } else { 'csv' }
}
function New-EpsWebTableFile {
    <#
      EXPORT-XLSX-1 (2.1.99, owner: "Export Excel" everywhere the GUI offers "Export CSV"): ONE answer for every grid export -
      the same rows and columns as a CSV file (text/csv, ConvertTo-EpsCsv) or, with ?format=xlsx, as an Excel workbook
      (ConvertTo-EpsXlsx: a header row, the filter on, column widths, numbers and dates as real cells, a formula-looking
      value stored as text). -FileName without extension. The audit's After gets format = xlsx for an Excel file.
      The large-export job (POST /api/exports) runs the same route with the same format and keeps either file.
    #>
    # -TypeText: the values are JSON text (the identity export's JSON_VALUE) - in Excel true / false, plain numbers and ISO
    # times become real cells (New-EpsXlsxSheet -TypeText); the CSV keeps the text as it is
    param([Parameter(Mandatory)]$Context, $Rows, [Parameter(Mandatory)][string[]]$Columns, [string[]]$Header, [Parameter(Mandatory)][string]$FileName, [string]$Sheet, $Audit, [switch]$TypeText)
    $base = $FileName -replace '\.(csv|xlsx)$', ''
    # 2.1.147: who did it, as the page shows it ("Invardia support", no internal note) - the stored text stays
    $whoCols = @($Columns | Where-Object { $_ -cmatch '(By|Actor|Who)$' })
    if ($whoCols.Count) { foreach ($r in @($Rows)) { if ($null -eq $r) { continue }; foreach ($wc in $whoCols) { $v = $r.$wc; if ($v -is [string] -and $v) { $w = ConvertTo-EpsPlainWho $v; if ($w -cne $v) { try { $r.$wc = $w } catch { } } } } } }
    if ((Get-EpsWebFileFormat $Context.Query) -eq 'xlsx') {
        if ($Audit -is [System.Collections.IDictionary] -and $Audit.After -is [System.Collections.IDictionary]) { $Audit.After['format'] = 'xlsx' }
        $name = if ($Sheet) { $Sheet } else { 'Export' }
        $bytes = ConvertTo-EpsXlsx -Sheets ([ordered]@{ $name = (New-EpsXlsxSheet -Rows $Rows -Columns $Columns -Header $Header -TypeText:$TypeText) })
        return New-EpsWebResponse -Body $bytes -ContentType $script:EpsXlsxContentType -Headers @{ 'Content-Disposition' = "attachment; filename=`"$base.xlsx`"" } -Audit $Audit
    }
    New-EpsWebResponse -Body (ConvertTo-EpsCsv -Rows $Rows -Columns $Columns -Header $Header) -ContentType 'text/csv; charset=utf-8' -Headers @{ 'Content-Disposition' = "attachment; filename=`"$base.csv`"" } -Audit $Audit
}
# EXPORT-XLSX-1: a grid export's handler answers a file through New-EpsWebTableFile (CSV or Excel) or names text/csv itself
$script:EpsWebFileHandler = 'text/csv|New-EpsWebTableFile'
if (-not $script:EpsXlsxContentType) { $script:EpsXlsxContentType = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' }
$script:EpsWebExportInRequestMax = 20000   # 2.1.96 B-H1: an export answered inside the request holds at most this many rows
$script:EpsWebExportJobMax = 200000        # the engine's export job (POST /api/exports) holds at most this many
$script:EpsWebExportFileMax = 25MB         # 2.1.96 review: and its file at most this many characters (downloaded gzip-compressed)
function ConvertTo-EpsWebGzip {
    # PURE. UTF-8 text -> gzip bytes (the fastest level: a 25 MB CSV takes well under a second and shrinks about tenfold)
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $ms = [System.IO.MemoryStream]::new()
    $gz = [System.IO.Compression.GZipStream]::new($ms, [System.IO.Compression.CompressionLevel]::Fastest, $true)
    $b = [Text.Encoding]::UTF8.GetBytes($Text); $gz.Write($b, 0, $b.Length); $gz.Dispose()
    , $ms.ToArray()
}
function Get-EpsWebExportCap {
    # the row cap for one export: inside the web request 20,000; in the engine's export job ($c.ExportJob) 200,000
    param($Context)
    if ($Context -and $Context.ExportJob) { $script:EpsWebExportJobMax } else { $script:EpsWebExportInRequestMax }
}
function New-EpsWebExportTooBig {
    # an export over the in-request cap: 413 + job = $true - the page then asks the engine for it (POST /api/exports)
    param([Parameter(Mandatory)]$Context, [int]$Rows = -1, [string]$Target = 'Export')
    $cap = Get-EpsWebExportCap $Context
    $n = if ($Rows -ge 0) { "$Rows rows" } else { "more than $($cap.ToString('N0', [Globalization.CultureInfo]::InvariantCulture)) rows" }
    if ($Context.ExportJob) {
        return New-EpsWebResponse -Status 413 -Body @{ error = "$n - narrow the filter (an export holds at most $($cap.ToString('N0', [Globalization.CultureInfo]::InvariantCulture)))" } -Audit @{ Target = $Target; Outcome = 'refused'; OutcomeText = $n }
    }
    New-EpsWebResponse -Status 413 -Body @{ error = "$n - too many to download at once; the engine builds this file (it shows on this page when it is ready)"; job = $true; rows = $Rows } -Audit @{ Target = $Target; Outcome = 'refused'; OutcomeText = "$($n): built by the engine instead" }
}

function Get-EpsWebPaging {
    param($Query)
    $page = [Math]::Max(1, [int]("$($Query.page)" -replace '\D', '' -replace '^$', '1'))
    $size = [Math]::Min(500, [Math]::Max(1, [int]("$($Query.pageSize)" -replace '\D', '' -replace '^$', '100')))
    @{ Page = $page; Size = $size; Skip = ($page - 1) * $size }
}

$script:EpsWebSecurityHeaders = [ordered]@{
    'Content-Security-Policy'   = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    'Strict-Transport-Security' = 'max-age=31536000'
    'X-Frame-Options'           = 'DENY'
    'X-Content-Type-Options'    = 'nosniff'
    'Referrer-Policy'           = 'same-origin'
}
function New-EpsWebResponse { param([int]$Status = 200, $Body, [string]$ContentType = 'application/json; charset=utf-8', [hashtable]$Headers = @{}, $Audit) @{ Status = $Status; Body = $Body; ContentType = $ContentType; Headers = $Headers; Audit = $Audit } }
function New-EpsWebError { param([int]$Status, [string]$Message) New-EpsWebResponse -Status $Status -Body @{ error = $Message } }

function Invoke-EpsGroupRoute {
    # CA-GROUPS: the five group routes (Apply = Engine) - the engine makes the plan again from the tenant and writes
    # (EPS-GroupWrite.ps1, loaded by the engine only); the web app never reaches here with the write loaded
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][string]$Action)
    $b = $Context.Body; $list = { param($v) @(@($v) | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    $names = if ($Action -in 'members', 'editrule') { & $list $b.name } else { & $list $b.names }
    $t = "Groups|$Action$(if ($names.Count -eq 1) { "|$($names[0])" } elseif ($b.template) { "|$($b.template)" })"
    if (-not (Get-Command Invoke-EpsGroupChange -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes a group' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
    # 2.1.146: the deploy dialog creates the groups of templates that are not deployed yet
    $tpl = @(if ($Action -eq 'create') { & $list $b.templates | Where-Object { $_ -match '^CA\d{3}$' } | Select-Object -First 200 })
    $s = Invoke-EpsGroupChange -ConnectionString $Context.Ctx.ConnectionString -Action $Action -GroupType $(if ($Action -eq 'create') { "$($b.groupType)" }) -Templates $tpl -NoUnits @(& $list $b.noUnits) -Names $names -Add (& $list $b.add) -Remove (& $list $b.remove) -Template "$($b.template)" -Rule "$($b.rule)" -Back:($b.back -eq $true) -Actor $Context.Caller.identity -Reason "$($b.reason)"
    # EPS-assigned groups are filled from the moment they are there, whatever mode the package is on (prepared long before a switch)
    if ($Action -eq 'create' -and "$($b.groupType)" -eq 'EpsAssigned' -and $s.Result -in 'ok', 'partial') { [void](Set-EpsWebGroupTypeFills -ConnectionString $Context.Ctx.ConnectionString -Key 'CA.GroupType' -Value 'EpsAssigned' -Actor $Context.Caller.identity -Reason 'groups prepared') }
    if ($Action -eq 'create' -and $s.Result -in 'ok', 'partial' -and (Get-Command Start-EpsTgtFillNow -ErrorAction SilentlyContinue)) { [void](Start-EpsTgtFillNow -ConnectionString $Context.Ctx.ConnectionString -Actor $Context.Caller.identity) }   # the new groups get their people in the same run
    if ($s.Result -eq 'refused') { return New-EpsWebResponse -Status 409 -Body @{ error = "Not changed: $($s.Reason). Nothing in the tenant was changed." } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "$($s.Reason)" } }
    $after = @{ items = @($s.Items | ForEach-Object { "$($_.do) $($_.name): $($_.result)$(if ($_.error) { " ($($_.error))" })" }) }
    # (journaled = Microsoft took the change and then showed something else)
    if ($s.Result -eq 'failed') { return New-EpsWebResponse -Status 502 -Body @{ error = "$(if (@($s.Items | Where-Object { $_.journaled }).Count) { 'Microsoft accepted the change, but shows something else' } else { 'Not changed' }): $($s.Text)" } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = "$($s.Reason)"; After = $after } }
    New-EpsWebResponse -Body @{ ok = $true; partial = ($s.Result -eq 'partial'); notShown = [bool]@($s.Items | Where-Object { $_.result -eq 'done' -and $_.notShown }).Count; why = "$($s.Reason)"; text = "Groups ($Action): $($s.Text)" } -Audit @{ Target = $t; After = $after; Outcome = $(if ($s.Result -eq 'partial') { 'error' } else { 'ok' }); OutcomeText = $(if ($s.Result -eq 'partial') { "$($s.Reason)" }) }
}

function Set-EpsWebGroupTypeFills {
    # ENGINE (PUT /api/settings/CA.GroupType, applied by the engine). 2.1.135 D9: CA.GroupType = EpsAssigned also switches "EPS fills
    # groups" on (Targeting.Membership.EpsFillsGroups, through the Targeting settings' journaled writer when it is loaded) -> the text
    # said in the answer ('' = nothing more changed: another key, Entra dynamic, or it was on already)
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Key, [string]$Value, [string]$Actor, [string]$Reason)
    if ($Key -notin 'CA.GroupType', 'Intune.GroupType' -or $Value -ne 'EpsAssigned') { return '' }
    $fk = 'Targeting.Membership.EpsFillsGroups'
    if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name $fk -Default 'false')".Trim().ToLowerInvariant() -eq 'true') { return '' }
    $why = "Groups = EPS-assigned$(if ($Reason) { ": $Reason" })"
    if (Get-Command Set-EpsTgtSettingValue -ErrorAction SilentlyContinue) { Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name $fk -Value 'true' -Actor $Actor -Reason $why }
    else { [void](Save-EpsSetting -ConnectionString $ConnectionString -Entry @{ key = $fk; group = 'Targeting' } -Value 'true' -Actor $Actor) }   # 2.1.150: the choice stores it (nothing stored = off)
    'EPS fills groups is switched on with it.'
}

function Invoke-EpsWebFillsStart {
    <# ENGINE (POST /api/targeting/fills/start, a SuperAdmin's signed request). 2.1.150 review B3: filling STORED off stays off after an update, also
       under EPS-assigned (Get-EpsTgtFillsGroups); this is the one way back on: 'true' journaled, then the member run goes on at once. Already on = 409. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Actor)
    $fk = 'Targeting.Membership.EpsFillsGroups'
    if (Get-EpsTgtFillsGroups -ConnectionString $ConnectionString) {
        return New-EpsWebResponse -Status 409 -Body @{ error = 'Not changed: Entra Policy Suite fills these groups already.' } -Audit @{ Target = 'Targeting|fills'; Outcome = 'refused'; OutcomeText = 'filling is on already' } }
    Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name $fk -Value 'true' -Actor $Actor -Reason 'Start filling (Groups page)'
    if (Get-Command Start-EpsTgtFillNow -ErrorAction SilentlyContinue) { [void](Start-EpsTgtFillNow -ConnectionString $ConnectionString -Actor $Actor) }
    New-EpsWebResponse -Body @{ ok = $true; text = 'Entra Policy Suite fills the EPS-assigned groups now. The page counts along.' } -Audit @{ Target = 'Targeting|fills'; Before = @{ value = 'false' }; After = @{ value = 'true' } }
}

function Get-EpsNonManagedClosed {
    # the answer of both routes while the feature is off (Test-EpsNonManagedOpen; not loaded = off); $null = open
    if ((Get-Command Test-EpsNonManagedOpen -ErrorAction SilentlyContinue) -and (Test-EpsNonManagedOpen)) { return $null }
    New-EpsWebResponse -Status 404 -Body @{ error = 'Not available in this version. Nothing changed.' } -Audit @{ Target = 'Groups|nonmanaged'; Outcome = 'refused'; OutcomeText = 'not available in this version' }
}

function Invoke-EpsNonManagedApproveRoute {
    <# ENGINE (POST /api/groups/nonmanaged/approve, a SuperAdmin's signed request). Owner decision e8f81315 A: ONE approval per install,
       made after the person saw who would be added and which policies use the groups (GET /api/groups/nonmanaged). The preview is made
       again here and must still be what the person saw (-expected); then the approval is stored (eps.UplinkState 'nonmanaged.approval',
       the approver, the time and the counts) and the managed Entra dynamic groups in the tenant get the corrected rule NOW (the groups'
       own write, read back, journaled - Invoke-EpsGroupChange 'rule'). EPS-filled groups take the additions from the next membership
       run, within the guard set. #>
    param([Parameter(Mandatory)]$Context)
    $cs = $Context.Ctx.ConnectionString; $t = 'Groups|nonmanaged'
    $closed = Get-EpsNonManagedClosed; if ($closed) { return $closed }
    if (-not (Get-Command Invoke-EpsGroupChange -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes a group' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
    $p = Get-EpsNonManagedPreview -ConnectionString $cs -Top 0
    if ($p.Approved) { return New-EpsWebResponse -Body @{ ok = $true; changed = $false; text = "Approved already by $($p.Approval.By) ($($p.Approval.AtUtc)). Nothing changed." } -Audit @{ Target = $t; OutcomeText = 'approved already' } }
    if (-not @($p.Groups | Where-Object { $_.inTenant }).Count) { return New-EpsWebResponse -Status 409 -Body @{ error = 'Not changed: no group of this installation names the old value - nothing to approve.' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'nothing to approve' } }
    if ("$($Context.Body.expected)" -ne "$($p.Expected)") { return New-EpsWebResponse -Status 409 -Body @{ error = 'Not changed: the groups or the users changed since you opened the list - open it again (Conditional Access > Groups) and look again.' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'the preview changed' } }
    # NONMANAGED-EXCLUDES-1: never while a policy that is on and asks for MFA leaves these groups out with nothing that takes over
    if ($p.Stop) { return New-EpsWebResponse -Status 409 -Body @{ error = "$($p.Stop)" } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'an MFA policy that is on leaves these groups out' } }
    $val = [ordered]@{ approved = $true; excludesShown = $true; by = "$($Context.Caller.identity)"; atUtc = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"); users = $p.UserCount; policies = @($p.Policies).Count; excluding = @($p.Excluding).Count; groups = @($p.Groups | Where-Object { $_.inTenant }).Count } | ConvertTo-Json -Compress
    [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ v = $val } -Query "MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT N'nonmanaged.approval' AS Name) AS s ON t.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'nonmanaged.approval', @v);")
    $jp = New-EpsJournalParameters -Actor "$($Context.Caller.identity)" -Entity 'NonManagedApproval' -Key 'install' -Action 'Update' -Before $null -After $val
    [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters $jp -Query (Get-EpsJournalSql))
    # the Entra dynamic groups in the tenant: the corrected rule now (the groups' own write; read back, journaled)
    $names = @($p.Groups | Where-Object { $_.kind -eq 'Entra dynamic' -and $_.inTenant } | ForEach-Object { "$($_.name)" })
    $mg = Get-EpsManagedGroups -ConnectionString $cs
    $mine = @($names | Where-Object { $mg.Groups.Contains($_) })
    $gs = if ($mine.Count) { Invoke-EpsGroupChange -ConnectionString $cs -Action 'rule' -Names $mine -Actor "$($Context.Caller.identity)" -Reason "non-managed users approved: $($Context.Body.reason)" } else { @{ Result = 'ok'; Text = 'no Entra dynamic group to change'; Items = @() } }
    $other = @($names | Where-Object { -not $mg.Groups.Contains($_) })
    $txt = "Approved. $(if ($mine.Count) { "Entra dynamic groups: $($gs.Text)" } else { 'No Entra dynamic group needed a new rule.' })$(if ($other.Count) { " The targeting groups $($other -join ', ') get the new rule with their rule preview (EPS-assigned groups)." }) $(if ("$(Get-EpsSetting -ConnectionString $cs -Name 'Targeting.Membership.EpsFillsGroups' -Default 'false')" -eq 'true') { 'EPS-assigned groups add the non-managed users at their next run.' } else { 'EPS-assigned groups do not change now: EPS fills groups is off.' })"
    $after = @{ approval = ($val | ConvertFrom-Json); groups = @($gs.Items | ForEach-Object { "$($_.do) $($_.name): $($_.result)$(if ($_.error) { " ($($_.error))" })" }) }
    New-EpsWebResponse -Body @{ ok = $true; changed = $true; partial = ("$($gs.Result)" -in 'partial', 'failed', 'refused'); notShown = [bool]@($gs.Items | Where-Object { $_.result -eq 'done' -and $_.notShown }).Count; why = "$($gs.Reason)"; text = $txt } -Audit @{ Target = $t; After = $after; Outcome = $(if ("$($gs.Result)" -in 'partial', 'failed', 'refused') { 'error' } else { 'ok' }); OutcomeText = $(if ("$($gs.Result)" -ne 'ok') { "$($gs.Reason)" }) }
}

function Invoke-EpsOnboardRoute {
    # GET-STARTED phase 2 (V1-PARITY P7 / P8 / P9): the four create routes (Apply = Engine) - the engine reads the tenant,
    # plans again and writes (EPS-OnboardWrite.ps1, loaded by the engine only); the web app never reaches here with the
    # write loaded. A break-glass account's password is never in an answer, a log or the audit.
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][string]$Action)
    $b = $Context.Body; $list = { param($v) @(@($v) | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    $loc = if ($Action -eq 'trusted') { @{ name = "$($b.name)"; ranges = @(& $list $b.ranges); trusted = $(if ($null -eq $b.trusted) { $true } else { [bool]$b.trusted }) } }
    $t = "Onboarding|$Action$(if ($loc) { "|$($loc.name)" })"
    if (-not (Get-Command Invoke-EpsOnboardChange -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine creates it in the tenant' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
    # 2.1.152: the passkey strengths (Get started's "Create the passkey strengths") are made under a write right granted for this ONE
    # change, as Authentication registration's changes (EPS-AuthRegistration.ps1 New-EpsArStrengthRequest -> Pending changes); FIDO and
    # WHfB keep the create below as it is. Both kinds in one request = refused (they are two different ways in)
    $sn = @(& $list $b.names)
    if ($Action -eq 'strengths' -and @($sn | Where-Object { $_ -notin 'FIDO', 'WHfB' }).Count) {
        if (@($sn | Where-Object { $_ -in 'FIDO', 'WHfB' }).Count) { return New-EpsWebResponse -Status 409 -Body @{ error = 'Not changed: create the passkey strengths and FIDO / WHfB in two steps. Nothing in the tenant was changed.' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'passkey and FIDO / WHfB strengths in one request' } }
        $conf = if ($Context.Ctx.Engine -and $Context.Caller.verifiedAtUtc) { @{ Allow = $true; Verified = $true; Identity = "$($Context.Caller.identity)"; ObjectId = "$($Context.Caller.objectId)"; RequestId = "$($Context.Caller.requestId)"; Text = 'signed request verified by the engine' } } else { @{ Allow = $false; Verified = $false; Text = 'the passkey strengths are prepared only in the engine, from a signed request' } }
        if (-not (Get-Command New-EpsArStrengthRequest -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine prepares it' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
        $q = New-EpsArStrengthRequest -Ctx $Context -Names $sn -Confirmation $conf
        if ("$($q.Result)" -ne 'needsdelegation') { return New-EpsWebResponse -Status 409 -Body @{ error = "Not changed: $($q.Reason). Nothing in the tenant was changed." } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "$($q.Reason)" } }
        return New-EpsWebResponse -Body @{ ok = $true; pending = $true; switchId = "$($q.SwitchId)"; text = "Get started (strengths): $($q.Text)" } -Audit @{ Target = $t; After = $q.After }
    }
    $s = Invoke-EpsOnboardChange -ConnectionString $Context.Ctx.ConnectionString -Action $Action -Names (& $list $b.names) -Location $loc -Actor $Context.Caller.identity -Reason "$($b.reason)"
    if ($s.Result -eq 'refused') { return New-EpsWebResponse -Status 409 -Body @{ error = "Not changed: $($s.Reason). Nothing in the tenant was changed." } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "$($s.Reason)" } }
    $after = @{ items = @($s.Items | ForEach-Object { "$($_.do) $($_.name): $($_.result)$(if ($_.error) { " ($($_.error))" })" }) }
    # (after = it was made, but it is not as it should be: a break-glass account that is disabled, a strength with other methods)
    if ($s.Result -eq 'failed') { return New-EpsWebResponse -Status 502 -Body @{ error = "$(if (@($s.Items | Where-Object { $_.after }).Count) { 'It was made, but it is not as it should be' } else { 'Not changed' }): $($s.Text)" } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = "$($s.Reason)"; After = $after } }
    New-EpsWebResponse -Body @{ ok = $true; partial = ($s.Result -eq 'partial'); notShown = [bool]@($s.Items | Where-Object { $_.result -eq 'done' -and $_.unconfirmed }).Count; why = "$($s.Reason)"; text = "Get started ($Action): $($s.Text)" } -Audit @{ Target = $t; After = $after; Outcome = $(if ($s.Result -eq 'partial') { 'error' } else { 'ok' }); OutcomeText = $(if ($s.Result -eq 'partial') { "$($s.Reason)" }) }
}

function Invoke-EpsNamedLocationRoute {
    # 2.1.110 NL-ID-1: "Remove duplicate ..." (Apply = Engine) - the engine plans again from SQL, reads the tenant live and deletes
    # (EPS-OnboardWrite.ps1, loaded by the engine only); the web app never reaches here with the write loaded
    param([Parameter(Mandatory)]$Context)
    $b = $Context.Body; $id = "$($b.locationId)"; $t = "NamedLocation|$id"
    if ($id -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { return New-EpsWebResponse -Status 400 -Body @{ error = 'locationId: the duplicate named location' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'bad id' } }
    if (-not "$($b.expected)") { return New-EpsWebResponse -Status 400 -Body @{ error = 'expected: open the plan first (it is checked again before anything changes)' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'no plan' } }
    if (-not (Get-Command Remove-EpsNamedLocationDuplicate -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine removes a named location' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
    $s = Remove-EpsNamedLocationDuplicate -ConnectionString $Context.Ctx.ConnectionString -LocationId $id -Expected "$($b.expected)" -Actor $Context.Caller.identity -Reason "$($b.reason)"
    if ($s.Result -in 'refused', 'changed') { return New-EpsWebResponse -Status 409 -Body @{ error = "Not changed: $($s.Reason). Nothing in the tenant was changed." } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "$($s.Reason)" } }
    if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status 502 -Body @{ error = "$($s.Text)" } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = "$($s.Reason)" } }
    New-EpsWebResponse -Body @{ ok = $true; text = "$($s.Text)" } -Audit @{ Target = $t; Before = $s.Before; After = $s.After }
}

function Invoke-EpsCaVersionRoute {
    # CA-TEMPLATES: the promote and the roll back of a version pair (Apply = Engine) - the engine reads both policies again
    # and writes (EPS-CaWrite.ps1, loaded by the engine only); the web app never reaches here with the write loaded
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][string]$PolicyId, [Parameter(Mandatory)][ValidateSet('Promote', 'Rollback')][string]$Action)
    $t = "CaPolicy|$PolicyId"; $b = $Context.Body
    if (-not (Get-Command Invoke-EpsCaVersionPair -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes a Conditional Access policy' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
    $s = Invoke-EpsCaVersionPair -ConnectionString $Context.Ctx.ConnectionString -PolicyId ([guid]$PolicyId) -Action $Action -ExpectedOld "$($b.expectedOld)" -ExpectedNew "$($b.expectedNew)" -Actor $Context.Caller.identity -Reason "$($b.reason)"
    $word = if ($Action -eq 'Promote') { 'promoted' } else { 'rolled back' }
    $code = switch ($s.Result) { 'ok' { 200 } 'partial' { 200 } 'missing' { 404 } 'changed' { 409 } 'refused' { 409 } default { 502 } }
    if ($s.Result -notin 'ok', 'partial') { return New-EpsWebResponse -Status $code -Body @{ error = "Not $($word): $($s.Reason)" } -Audit @{ Target = $t; Outcome = $(if ($code -eq 502) { 'error' } else { 'refused' }); OutcomeText = "$($s.Reason)" } }
    if ($s.Result -eq 'partial') { return New-EpsWebResponse -Body @{ ok = $true; partial = $true; why = "$($s.Reason)"; text = "Half $($word): $($s.Reason)" } -Audit @{ Target = $t; Before = $s.Before; After = $s.After; Outcome = 'error'; OutcomeText = "$($s.Reason)" } }
    New-EpsWebResponse -Body @{ ok = $true; verified = [bool]$s.Verified; text = "$(if ($Action -eq 'Promote') { 'Promoted' } else { 'Rolled back' }): $($s.After.on.displayName) is on ($($s.After.on.stage)); $($s.After.off.displayName) is off and kept.$(if (-not $s.Verified) { " Read back, it differs from the plan: $($s.Differs -join '; ')." })" } `
        -Audit @{ Target = "$t ($($s.After.on.displayName))"; Before = $s.Before; After = $s.After }
}

# SECIMG-1: the Security image release overview's answer (PURE). The plain words of a read that did not give a list - the
# page shows them WITH the last good list and its "as of" time; the install key is never in them.
$script:EpsSecImgStatusText = [ordered]@{ key = "This install's key was not accepted by Invardia"; unreachable = 'Invardia could not be reached' }
function Get-EpsSecImgDays {
    # PURE. The days picker: 7, 30, 90 or 365 - anything else (nothing, text, another number) is 90
    param([AllowEmptyString()][AllowNull()][string]$Value)
    $n = 0
    if ([int]::TryParse("$Value".Trim(), [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$n) -and $n -in 7, 30, 90, 365) { return $n }
    90
}
function Get-EpsSecImgStatusText {
    # PURE. key -> "This install's key was not accepted by Invardia"; unreachable -> "Invardia could not be reached"; else ''
    param([AllowEmptyString()][AllowNull()][string]$Status)
    $s = "$Status".Trim().ToLowerInvariant()
    if ($script:EpsSecImgStatusText.Contains($s)) { return $script:EpsSecImgStatusText[$s] }
    ''
}
function ConvertTo-EpsSecImgIso {
    # PURE. A stored or JSON time -> ISO UTC 'yyyy-MM-ddTHH:mm:ssZ', or $null (not recorded) - never a guess
    param($Value)
    if ($null -eq $Value -or $Value -is [bool]) { return $null }
    $d = if ($Value -is [datetime]) { $Value } elseif ("$Value".Trim()) { try { [datetime]::Parse("$Value".Trim(), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $null } } else { $null }
    if ($null -eq $d) { return $null }
    if ($d.Kind -eq 'Local') { $d = $d.ToUniversalTime() }
    [datetime]::SpecifyKind($d, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
}
function ConvertTo-EpsSecImgAnswer {
    <# PURE. The stored rows (eps.SecurityImageRelease) + the stored status (eps.UplinkState 'secimg.status', JSON) -> the
       route's answer { status (ok | key | unreachable | none = never read); message (the plain words, '' for ok / none);
       days; asOf (the last good read, $null = never); checkedAt; generatedAt; rows: [ { product, version, detectedAt,
       startedAt, rings: [{ ring, at }], hoursToNewestRing, newestRing, inProgress, replaced, what } ] } - each row as
       stored (TELEMETRY-SAME-1: nothing computed), every time ISO UTC or $null. #>
    # -RunningJson (2.1.121 reviewer D LOW): eps.UplinkState 'update.runningImages' as the update job stored it (the heartbeat's
    # Update.runningImages) -> answer.running = [{ component; dotnet; digest }]: the Microsoft .NET base version and the image
    # digest each part RUNS now (only values in the heartbeat's closed shape; anything else left out, nothing guessed)
    param($Rows, [AllowEmptyString()][AllowNull()][string]$StatusJson, [int]$Days = 90, [AllowEmptyString()][AllowNull()][string]$RunningJson = '')
    $st = try { if ("$StatusJson".Trim()) { "$StatusJson" | ConvertFrom-Json } } catch { $null }
    $status = if ($st -and "$($st.status)" -in 'ok', 'key', 'unreachable') { "$($st.status)" } else { 'none' }
    $num = { param($v) if ($null -eq $v -or $v -is [bool]) { $null } else { [double]$v } }
    $int = { param($v) if ($null -eq $v -or $v -is [bool]) { $null } else { [int]$v } }
    $flag = { param($v) if ($v -is [bool]) { $v } else { $null } }
    $out = @(foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $rings = try { @("$($r.RingsJson)" | ConvertFrom-Json) } catch { @() }
        # 2.1.119 SEC-LANGUAGE-1 (framework, owner 2026-12-08): an image-only row (the internal four-part <base>.N) is never named
        # by that number in anything a person reads - version null, imageOnly true, image = Invardia's label for Microsoft's image
        # when the row carries one (imageLabel), else null (the page says "Microsoft base image update" with its detected time)
        $ver = "$($r.Version)".Trim()
        $img = $ver -match '^\d+\.\d+\.\d+\.\d+$'
        # 2.1.121 (reviewer D LOW: the "Base image" column showed the EPS version): Invardia's label for Microsoft's image is given
        # for EVERY row that carries one - a code release's row too; the page's Base image column shows only it
        $lbl = if ($r.PSObject.Properties.Name -contains 'ImageLabel' -and "$($r.ImageLabel)".Trim()) { "$($r.ImageLabel)".Trim() } else { $null }
        [ordered]@{
            product = "$($r.Product)"; version = $(if ($ver -and -not $img) { $ver } else { $null }); imageOnly = [bool]$img; image = $lbl
            detectedAt = (ConvertTo-EpsSecImgIso $r.DetectedAtUtc); startedAt = (ConvertTo-EpsSecImgIso $r.StartedAtUtc)
            rings = @(foreach ($g in $rings) { if ($null -ne $g -and $null -ne $g.ring) { [ordered]@{ ring = [int]$g.ring; at = (ConvertTo-EpsSecImgIso $g.at) } } })
            hoursToNewestRing = (& $num $r.HoursToNewestRing); newestRing = (& $int $r.NewestRing)
            inProgress = (& $flag $r.InProgress); replaced = (& $flag $r.Replaced); what = $(if ("$($r.What)".Trim()) { "$($r.What)" } else { $null }) }
    })
    $ri = try { if ("$RunningJson".Trim()) { @("$RunningJson" | ConvertFrom-Json) } else { @() } } catch { @() }
    $running = @(foreach ($x in @($ri | Select-Object -First 40)) {
        if ($null -eq $x -or $x -is [string] -or $x -is [ValueType]) { continue }
        $cmp = "$($x.component)"; if ($cmp -cnotmatch '^[a-z0-9][a-z0-9._-]{0,79}$') { continue }
        $dn = "$($x.dotnet)"; $dg = "$($x.digest)"
        if ($dn -notmatch '^\d+\.\d+\.\d+$' -and $dg -cnotmatch '^sha256:[0-9a-f]{64}$') { continue }
        [ordered]@{ component = $cmp; dotnet = $(if ($dn -match '^\d+\.\d+\.\d+$') { $dn } else { $null }); digest = $(if ($dg -cmatch '^sha256:[0-9a-f]{64}$') { $dg } else { $null }) }
    })
    [ordered]@{ status = $status; message = (Get-EpsSecImgStatusText $status); days = $Days
        asOf = $(if ($st) { ConvertTo-EpsSecImgIso $st.fetchedAt }); checkedAt = $(if ($st) { ConvertTo-EpsSecImgIso $st.checkedAt }); generatedAt = $(if ($st) { ConvertTo-EpsSecImgIso $st.generatedAt })
        rows = $out; running = $running }
}

# ---- 2.1.119 fix round (IT-admin walk-through, GUI rules 3-5): the Guards view's words ----------------------------------
# A guard is named by what it protects, never by its id; a hold's limits are read from the settings the engine itself uses
# (Get-EpsTgtMembershipSettings), never written here. "Held" is the one word for a hold on the page.
$script:EpsGuardLabels = [ordered]@{
    # 2.1.121 walk-through: ONE name per guard - a held tagging run is the tag overwrite hold; the same words in Held now and in
    # the hold limits table (Get-EpsGuardHoldLimits takes its names from this catalogue)
    'eps.usertagging.mass-change'   = 'Mass tag overwrite - user tagging'
    'eps.devicetagging.mass-change' = 'Mass tag overwrite - device tagging'
    'eps.targeting.group'           = 'People waiting to be taken out of a group a policy uses'
    'eps.targeting.threshold'       = 'People waiting to be taken out of a group a policy uses'
    'eps.targeting.emptyinclude'    = 'Emptying a group a policy uses'
    'eps.targeting.rolling'         = 'People waiting to be taken out of groups'
    'eps.targeting.masswipe'        = 'People waiting to be taken out of groups'
    'eps.targeting.breakglass'      = 'A change to the break-glass group'
    'eps.targeting.firstfill'       = 'First fill of a group (review switched on)'
    'eps.targeting.excluderemoval'  = 'Removal from an exclude group'
    'eps.targeting.excludeadd'      = 'Large addition to an exclude group'
    'eps.targeting.unavailable'     = 'A group could not be read'
    'eps.targeting.linkappeared'    = 'A group newly used by a policy'
}
$script:EpsGuardKindText = @{ 'BLOCK + APPROVE' = 'Waits for a SuperAdmin'; 'BLOCK (never released)' = 'Never let through'; 'WARNING' = 'Warns only'; 'NOT A GUARD' = 'Not a guard' }
function Get-EpsGuardLabel {
    # PURE. A guard id -> its plain name; an unknown id -> a plain fallback by its area, never the id itself
    param([string]$Id)
    $k = "$Id".Trim().ToLowerInvariant()
    if ($script:EpsGuardLabels.Contains($k)) { return $script:EpsGuardLabels[$k] }
    if ($k -like 'eps.targeting.*') { return 'Targeting safety stop' }
    if ($k -like 'eps.*tagging.*') { return 'Tagging safety limit' }
    'Safety limit'
}
function Get-EpsGuardKindText {
    # PURE. The guard list's class -> the page's word: Waits for a SuperAdmin / Warns only / Never let through / Not a guard
    param([string]$Class)
    if ($script:EpsGuardKindText.ContainsKey("$Class")) { return $script:EpsGuardKindText["$Class"] }
    "$Class"
}
function Update-EpsWebHeldRuns {
    <# SQL READ. 2.1.148 HELD-LIVE-1: a membership run keeps the text of what it held; once no stop is open any more the page says so instead
       (Released), and the run needs nobody. -Rows: run or job rows (changed in place); -Status / -Text / -Job: their column names. The open stops
       are read only when a row says held; a read that fails changes nothing. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Rows = @(), [string]$Status = 'Status', [string]$Text = 'HeldReason', [string]$Job = 'Job')
    $hit = @($Rows | Where-Object { $_ -and "$($_.$Job)" -eq 'TargetingMembership' -and "$($_.$Text)" -match '^(Partly held: |stopped by a safety limit)' })
    if (-not $hit.Count) { return }
    try { if ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.TgtStop WHERE Status = N'Open' AND ReleasedAtUtc IS NULL AND (Kind = N'BreakGlass' OR (Scope = N'Group' AND Kind = N'group' AND Reason LIKE N'%leave it empty%'))") -gt 0) { return } } catch { return }
    foreach ($r in $hit) { $r.$Text = 'Released: this run held some changes back then. Nothing waits now.'; if ("$($r.$Status)" -eq 'Held') { $r.$Status = 'Released' } }
}
function Get-EpsWebTagFillsGroups {
    <# 2.1.120 (reviewer C Low): 'EPS fills groups' read the way the tagging guard reads it - Test-EpsTagGroupsFilledByEps when it is
       loaded, else Get-EpsTgtFillsGroups (the function it calls first), else the setting Targeting.Membership.EpsFillsGroups.
       Unreadable = $false (as the engine: fail closed - the tagging guard then holds). Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        if (Get-Command Test-EpsTagGroupsFilledByEps -ErrorAction SilentlyContinue) { return [bool](Test-EpsTagGroupsFilledByEps -ConnectionString $ConnectionString) }
        if (Get-Command Get-EpsTgtFillsGroups -ErrorAction SilentlyContinue) { return [bool](Get-EpsTgtFillsGroups -ConnectionString $ConnectionString) }
        "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = 'Targeting.Membership.EpsFillsGroups' } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')".Trim().ToLowerInvariant() -eq 'true'
    } catch { $false }
}
function Get-EpsGuardHoldLimits {
    <# PURE. The limits at which a change is HELD (waits for a SuperAdmin), from the settings the engine uses
       - never a number of its own. 2.1.148 LIMITS-GONE-1: the group removal limits are gone; what is left has no number. -> rows @{ guard; limit; keys; held }
       2.1.119 review D re-pass L: + the tagging mass tag overwrite hold (only while Entra fills the groups from tags) per job from
       -TagLimits @{ UserTagging = @{ MaxOverwrites; MaxOverwritesPercent }; DeviceTagging = ... } - the values the engine's guard
       uses (<Job>.Guard.MaxOverwrites / MaxOverwritesPercent, else its defaults); $null or a job missing = could not be read. #>
    # 2.1.120 (reviewer C Low): -FillsGroups = 'EPS fills groups' as the ENGINE reads it (Get-EpsWebTagFillsGroups: the tagging guard's
    # Test-EpsTagGroupsFilledByEps / Targeting.Membership.EpsFillsGroups), so the 'a warning only' suffix never depends on a key of
    # -Settings; not given = -Settings' FillsGroups (as before)
    param([System.Collections.IDictionary]$Settings, [System.Collections.IDictionary]$TagLimits, $FillsGroups = $null)
    $n = { param($v) ([double]$v).ToString('0.##', [Globalization.CultureInfo]::InvariantCulture) }
    $unread = 'could not be read just now'
    @(
        [ordered]@{ id = 'eps.targeting.group'; guard = (Get-EpsGuardLabel -Id 'eps.targeting.group')
            limit = 'A run would leave a group a policy uses empty'; keys = @(); held = 'Only the removals are held; additions are written.' }
        [ordered]@{ id = 'eps.targeting.breakglass'; guard = (Get-EpsGuardLabel -Id 'eps.targeting.breakglass'); limit = 'Every change'; keys = @(); held = 'The change is held.' }
        foreach ($tj in 'UserTagging', 'DeviceTagging') {
            $tl = if ($TagLimits) { $TagLimits[$tj] }
            $tok = $tl -and $null -ne $tl['MaxOverwrites'] -and $null -ne $tl['MaxOverwritesPercent']
            $who = if ($tj -eq 'UserTagging') { 'users' } else { 'devices' }
            # (EPS fills groups on: the group removal stops above hold the removals - this one only warns then)
            $fillsNow = if ($FillsGroups -is [bool]) { $FillsGroups } else { [bool]($Settings -and $Settings['FillsGroups'] -eq $true) }
            [ordered]@{ id = "eps.$($tj.ToLowerInvariant()).mass-change"; guard = (Get-EpsGuardLabel -Id "eps.$($tj.ToLowerInvariant()).mass-change")
                limit = $(if ($tok -and [double]$tl['MaxOverwritesPercent'] -ge 100) { 'Off' } elseif ($tok) { "More tags changed or cleared than the larger of $(& $n $tl['MaxOverwrites']) and $(& $n $tl['MaxOverwritesPercent']) % of the $who, over the last run - only while Entra fills the groups from tags$(if ($fillsNow) { ' (EPS fills groups is on now: a warning only)' })" } else { $unread })
                keys = @("$tj.Guard.MaxOverwrites", "$tj.Guard.MaxOverwritesPercent"); held = 'Only the changed and cleared tags are held; tags set where there was none are written.' }
        }
    )
}

# ---- 2.1.94 Targeting Packages: the GUI's routes (internal/specs/targeting-release-a-contract.md, FULL scope) ---------
# The web app READS the snapshot through CORE's functions (EPS-TgtModel / EPS-TgtSync, over SQL) and never calls Graph; every
# change is a signed request the ENGINE runs (Apply = Engine: the same handler, run by the engine as the requester), which
# calls WRITE's functions (EPS-TgtMembership / EPS-TgtSwitch / EPS-TgtDelegation). The functions are called BY THE CONTRACT'S
# NAME with only the parameters they declare, so a page works before every part is merged: a function that is not there
# answers an empty "not synced yet" state (reads) or "not available in this version yet" (changes) - never an error.
# Package roles (TARGETING-ADJUSTMENTS item 35): checked at the click (Precheck) AND again by the engine before it acts.
$script:EpsWebTgtRank = @{ None = 0; Viewer = 1; Operator = 2; Manager = 3 }
$script:EpsWebTgtReports = [ordered]@{
    CaPilot = 'Conditional Access policies in pilot'; CaGuidanceGaps = 'Conditional Access guidance gaps'; CaWrongTargeting = 'Conditional Access wrong targeting'
    CaBreakGlass = 'Conditional Access break-glass exclusions'; IntunePilot = 'Intune objects in pilot'; IntuneUnassigned = 'Intune objects without assignments'; CoverageGap = 'Coverage gaps' }
function Invoke-EpsWebTgt {
    # PURE wrapper: @{ Ready = the function is loaded; Value = its answer } - only the parameters the function declares are passed
    param([Parameter(Mandatory)][string]$Name, [hashtable]$Params = @{})
    $cmd = Get-Command $Name -CommandType Function -ErrorAction SilentlyContinue
    if (-not $cmd) { return @{ Ready = $false; Value = $null } }
    $p = @{}; foreach ($k in $Params.Keys) { if ($null -ne $Params[$k] -and $cmd.Parameters.ContainsKey($k)) { $p[$k] = $Params[$k] } }
    @{ Ready = $true; Value = (& $cmd @p) }
}
function ConvertTo-EpsWebTgtList {
    # a function's list (an array, or an object with Rows) -> JSON-ready rows (hashtables become objects, times get 'Z')
    param($Value, [string]$Prop = 'Rows')
    if ($null -eq $Value) { return @() }
    $list = if ($Value -is [System.Collections.IDictionary]) { if ($Value.Contains($Prop)) { $Value[$Prop] } else { $Value } } elseif ($Value -isnot [array] -and $Value.PSObject.Properties[$Prop]) { $Value.$Prop } else { $Value }
    @(foreach ($r in @($list)) { if ($null -eq $r) { continue }; if ($r -is [System.Collections.IDictionary]) { $r = [pscustomobject]$r }; ConvertTo-EpsWebValue $r })
}
function ConvertTo-EpsWebTgtFilter {
    # PURE. Member rows narrowed by the page's view (expected / unmanaged / missing: a row's state, when CORE gives one) and
    # its search (name or id)
    param([object[]]$Rows = @(), [string]$View, [string]$Search)
    $q = "$Search".Trim().ToLowerInvariant()
    if (-not @($Rows | Where-Object { $_ -and "$($_.state)" }).Count) { $View = '' }   # no member state in the snapshot yet: every member
    @($Rows | Where-Object { $_ -and ($View -notin 'expected', 'unmanaged', 'missing' -or "$($_.state)" -eq $View) -and (-not $q -or "$($_.displayName) $($_.id)".ToLowerInvariant().Contains($q)) })
}
function Test-EpsWebTgtProtectedSetting {
    # PURE (review M item 3). The Targeting safety settings the generic PUT /api/settings/<key> never changes: the kill switches,
    # the membership switches, live / dry run, the stops, the second approvers and the name prefixes
    # 2.1.96 B-M5 (agreed form): also the allowed group types (Targeting.AllowedTypes.<package> - a package's setting, with its
    # package role and checks) and every Targeting key the settings catalog marks not editable; the report schedules stay Admin's
    param([string]$Key)
    # 2.1.99: + who may create a package's groups (Targeting.GroupCreate.Managers.<package>) - Package settings only, a SuperAdmin
    # 2.1.103: + a group's fill pause (Targeting.Fill.Paused.<group>) and the move's verify / accept records (Targeting.Move.*) -
    # each written only by its own route (GROUPS-MENU-1 pause, MOVE-OFF-DYNAMIC-1 verify / accept)
    # 2.1.148: the ONE brake, Stop all writes (Targeting.Membership.Freeze), IS set on Settings > Guards: a SuperAdmin's signed request,
    # checked against the catalog, applied by the engine, journaled
    if ("$Key" -eq 'Targeting.Membership.Freeze') { return $false }
    if ("$Key" -match '^(?i)Targeting\.(Membership\.|SecondApprover\.|Prefixes\.|TargetPrefix\.|AllowedTypes\.|GroupCreate\.|Fill\.|Move\.)') { return $true }
    if ("$Key" -match '^(?i)Targeting' -and (Get-Command Get-EpsSettingEntry -ErrorAction SilentlyContinue)) { $e = Get-EpsSettingEntry $Key; if ($e -and $e.editable -eq $false) { return $true } }
    $false
}
function Get-EpsWebTgtField { param($Obj, [string]$Name) if ($null -eq $Obj) { return $null }; if ($Obj -is [System.Collections.IDictionary]) { return $Obj[$Name] }; $p = $Obj.PSObject.Properties[$Name]; if ($p) { $p.Value } }
function Test-EpsWebTgtAllowed {
    # WRITE's check answers a bool or @{ Allowed; Reason }
    param($Value)
    if ($Value -is [bool]) { return $Value }
    $a = Get-EpsWebTgtField $Value 'Allowed'; if ($null -ne $a) { return [bool]$a }
    [bool]$Value
}
function Get-EpsWebTgtPackageRole {
    # the caller's role in a package (35): the SMALLER of the app role and the package role, decided by WRITE's
    # Test-EpsTgtPackageRole; until it is loaded, the default of 35(a): a SuperAdmin is Manager, everyone else Viewer.
    # -GroupObjectId: a group linked from several packages needs the role in EVERY one (35d) - the function knows them.
    # ONE call: WRITE's check for the action 'view' answers the effective role (the strictest over every package) in Role;
    # nothing to check against (no package, or a group of no package) = the default
    # -Known: the grants and the caller's groups of THIS request (Get-EpsTgtRoleFacts) - a list of packages reads them once
    param([Parameter(Mandatory)]$Context, [string]$PackageId, [string]$GroupObjectId, $Known)
    $def = if ($Context.Role -eq 'SuperAdmin') { 'Manager' } elseif ($Context.Role) { 'Viewer' } else { 'None' }
    if (-not $PackageId -and -not $GroupObjectId) { return $def }
    $x = Invoke-EpsWebTgt 'Test-EpsTgtPackageRole' @{ ConnectionString = $Context.Ctx.ConnectionString; PackageIds = $(if ($PackageId) { @($PackageId) }); GroupObjectId = $(if ($GroupObjectId) { $GroupObjectId })
        Identity = "$($Context.Caller.identity)"; ObjectId = "$($Context.Caller.objectId)"; AppRole = "$($Context.Role)"; Action = 'view'; Known = $Known }
    if (-not $x.Ready) { return $def }
    # a group that belongs to no package (unmanaged) = the default; a store that could not be read stays refused (fail closed)
    $pk = Get-EpsWebTgtField $x.Value 'Packages'
    if (-not $PackageId -and $null -ne $pk -and -not @($pk | Where-Object { $_ }).Count -and "$(Get-EpsWebTgtField $x.Value 'Reason')" -notmatch 'could not be read') { return $def }
    $role = "$(Get-EpsWebTgtField $x.Value 'Role')"
    if ($role -and $script:EpsWebTgtRank.ContainsKey($role)) { return $role }
    if (Test-EpsWebTgtAllowed $x.Value) { 'Viewer' } else { 'None' }
}
function Select-EpsWebTgtVisibleRows {
    # 2.1.96 (B low): rows of a package the caller is not named in (package role None) are left out (item 35k) - a row that
    # names no package (a global stop, a group of no package) stays; the role is read once per package
    param([Parameter(Mandatory)]$Context, [object[]]$Rows = @())
    $seen = @{}
    @(foreach ($r in $Rows) {
        if ($null -eq $r) { continue }
        $pk = "$(foreach ($n in 'PackageId', 'packageId', 'package', 'Package') { $v = Get-EpsWebTgtField $r $n; if ("$v") { $v; break } })"
        if (-not $pk -or $pk -match '^(?i)all$') { $r; continue }
        if (-not $seen.ContainsKey($pk)) { $seen[$pk] = Get-EpsWebTgtPackageRole -Context $Context -PackageId $pk }
        if ($seen[$pk] -ne 'None') { $r }
    })
}
function Hide-EpsWebTgtStopPeople {
    # 2.1.147 HELD-CONTEXT-1: a held change names people - only for a person who may open the members of that package's groups (Viewer or
    # more there; a whole-tenant stop: in at least one package). For anyone else the numbers stay and the names are left out
    param([Parameter(Mandatory)]$Context, [object[]]$Rows = @())
    $seen = @{}; $can = { param($pk) if (-not $seen.ContainsKey($pk)) { $seen[$pk] = (Get-EpsWebTgtPackageRole -Context $Context -PackageId $pk) -ne 'None' }; $seen[$pk] }
    $any = $null
    @(foreach ($r in $Rows) {
        if ($null -eq $r) { continue }
        if (-not $r.PSObject.Properties['people']) { $r; continue }
        $ok = if ("$($r.packageId)") { & $can "$($r.packageId)" } else { if ($null -eq $any) { $any = [bool]@(Get-EpsWebTgtPackageIds -Context $Context | Where-Object { & $can "$_" }).Count }; $any }
        $hid = @($r.waits | Where-Object { $_ -and -not $(if ("$($_.packageId)") { & $can "$($_.packageId)" } else { $ok }) }).Count
        if (-not $ok -or $hid) {
            if (-not $ok) { $r.people = @(); $r.happened = "$($r.peopleTotal) people or devices changed. Your role does not show who." }
            $r.waits = @($r.waits | Where-Object { $_ -and $ok -and $(if ("$($_.packageId)") { & $can "$($_.packageId)" } else { $true }) })
            $r.waitsText = "$(if ($hid) { "$hid group(s) wait in packages you have no role in." } else { 'Your role does not show which groups wait.' })$(if ($r.waits.Count) { " You can see: $(@($r.waits | ForEach-Object { "$($_.group) ($($_.leave + $_.join))" }) -join ', ')." })"
        }
        $r })
}
function Get-EpsWebTgtPlanPackages {
    # SQL READ. The packages a plan is about by its own target, whatever package= says: the policy or Intune object, the stored change, the definition. $null = it
    # could not be read (refused: fail closed). A change or a definition that is not there = none (the plan says so itself)
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][string]$Action, $Query)
    $cs = $Context.Ctx.ConnectionString; $out = [System.Collections.Generic.List[string]]::new(); $v = { param($n) "$($Query[$n])".Trim() }
    try {
        if ($Action -in 'migrate', 'moveback') { $out.Add($(if ((& $v 'targetKind') -eq 'Intune') { 'Intune' } else { 'CA' })) }
        elseif ($Action -eq 'switch') { $out.Add($(if ((& $v 'kind') -match '^(?i)intune$') { 'Intune' } else { 'CA' })) }
        elseif ($Action -in 'assign', 'intunestage', 'intuneunassign') { $out.Add('Intune') }
        foreach ($i in @((& $v 'changeId'), (& $v 'proposalId') | Where-Object { $_ -match '^\d{1,18}$' })) {
            foreach ($r in @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [long]$i } -Query 'SELECT TargetKind AS PlanKind, PackageId AS PlanPackage FROM eps.TgtSwitch WHERE SwitchId = @i')) { foreach ($x in "$($r.PlanKind)", "$($r.PlanPackage)") { if ($x) { $out.Add($x) } } } }
        # a safety stop counts with the package it is in (its own, its group's; the whole tenant, or a group that is not known = both), a deleted group with the one it was in
        if ($Action -in 'release', 'releasemany') {
            $si = @("$(& $v 'stopId'),$(& $v 'stopIds')" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^\d{1,18}$' } | Select-Object -Unique)
            if ($si.Count) { foreach ($r in @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ j = (ConvertTo-Json -InputObject $si -Compress) } -Query "SELECT DISTINCT CASE s.Scope WHEN N'Package' THEN s.ScopeKey WHEN N'Group' THEN g.PackageId END AS PlanPackage FROM eps.TgtStop s LEFT JOIN eps.TgtGroupSnap g ON s.Scope = N'Group' AND g.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, s.ScopeKey) WHERE s.StopId IN (SELECT TRY_CONVERT(BIGINT, value) FROM OPENJSON(@j))")) { foreach ($x in $(if ("$($r.PlanPackage)") { "$($r.PlanPackage)" } else { 'CA', 'Intune' })) { $out.Add($x) } } }
        }
        if ($Action -eq 'restore' -and (& $v 'deletedId') -match '^\d{1,9}$') {
            foreach ($r in @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [int](& $v 'deletedId') } -Query 'SELECT PackageId AS PlanPackage FROM eps.TgtDeletedGroup WHERE DeletedId = @i')) { foreach ($x in $(if ("$($r.PlanPackage)") { "$($r.PlanPackage)" } else { 'CA', 'Intune' })) { $out.Add($x) } }
        }
        $ids = @((& $v 'definitionId'), (& $v 'from'), $(if ((& $v 'definition')) { try { "$((ConvertFrom-Json (& $v 'definition')).id)" } catch { '' } }) | Where-Object { $_ })
        if ($ids.Count -and (Get-Command Get-EpsTgtContent -ErrorAction SilentlyContinue)) { $ct = Get-EpsTgtContent -ConnectionString $cs; foreach ($i in $ids) { $d = $ct.Definitions[$i]; if ($d -and "$($d.package)") { $out.Add("$($d.package)") } } }
    } catch { return $null }
    , @($out | Select-Object -Unique)
}
function Test-EpsWebTgtNeed {
    # $null = allowed; else the refusal (403) - used by the reads (Viewer, 35k) and by every change, at the click and in the engine
    param([Parameter(Mandatory)]$Context, [string]$PackageId, [Parameter(Mandatory)][ValidateSet('Viewer', 'Operator', 'Manager')][string]$Need, [string]$GroupObjectId, [string]$Target = 'Targeting')
    $have = Get-EpsWebTgtPackageRole -Context $Context -PackageId $PackageId -GroupObjectId $GroupObjectId
    if ($script:EpsWebTgtRank[$have] -ge $script:EpsWebTgtRank[$Need]) { return $null }
    $pk = switch ("$PackageId") { '' { 'these groups' } 'CA' { 'Conditional Access' } default { "$PackageId" } }
    New-EpsWebResponse -Status 403 -Body @{ error = "$(if ($have -eq 'None') { "You have no access to $pk." } else { "This needs the $Need role for $pk. You have the $have role." }) A SuperAdmin can give it to you (Administration > People & roles > Package access)." } `
        -Audit @{ Target = $Target; Outcome = 'refused'; OutcomeText = "package role $have, needs $Need" }
}
function Get-EpsWebTgtPackageIds {
    # the ids of the targeting packages (CORE's content), else the two built-in ones
    param([Parameter(Mandatory)]$Context)
    $x = Invoke-EpsWebTgt 'Get-EpsTgtContent' @{ ConnectionString = $Context.Ctx.ConnectionString }
    $ids = if ($x.Ready -and $x.Value -and $x.Value.Packages) { @($x.Value.Packages.Values | ForEach-Object { "$($_.Id)" } | Where-Object { $_ }) } else { @() }
    if (-not $ids.Count) { $ids = @('CA', 'Intune') }
    $ids
}
# ---- D-1 (2.1.96, owner 2026-12-06 "Yes, scope them"): the Conditional Access and Intune AREAS follow their package role ----
# Every CA route (/api/ca, /api/capolicies, /api/catemplates, policy as code) is scoped to the CA package role and every
# Intune route to the Intune role: the caller's app role there = min(app role, the package role's cap: Manager -> Admin,
# Operator / Viewer -> Reader, None -> no access). A package nobody is named in = unrestricted (the app role as today), so
# the default roles keep today's access; a SuperAdmin is always Manager. No new Graph or Azure right.
function Get-EpsWebRouteArea {
    # PURE. The area a route path belongs to: 'CA', 'Intune' or '' (none). /api/targeting/* is checked by its own routes.
    # -Body: a run of a Conditional Access job (NamedLocations, CaOptions) that writes (mode Apply) is in the CA area too
    param([string]$Path, $Body)
    if ("$Path" -match '^/api/(ca|capolicies|caexceptions|catemplates|groups|backups/ca|pro/policy-code)(/|$)') { return 'CA' }
    # 2.1.97 (Invardia API-SECURITY-REVIEW-1 follow-up c; narrowed by the release review B1): only the Conditional Access
    # WRITES of Get started (authentication strengths, denied countries, trusted locations, break-glass accounts) and a
    # tenant search for a CA kind (named locations, authentication strengths) are the CA area. Get started's page, its plan
    # and check, the directory list (find, lookup) and a search for users / groups / roles / applications serve every area
    # (Settings, Tagging, Targeting) and stay in none; a tamper restore is tagging (no package area)
    if ("$Path" -match '^/api/onboarding/(strengths|deniedcountries|trusted|breakglass)$') { return 'CA' }
    if ("$Path" -eq '/api/directory/search' -and "$(if ($Body) { $Body.kind })" -in 'location', 'authStrength') { return 'CA' }
    if ("$Path" -match '^/api/jobs/(NamedLocations|CaOptions)/run$' -and "$(if ($Body) { $Body.mode })" -eq 'Apply') { return 'CA' }
    if ("$Path" -match '^/api/intune(/|$)') { return 'Intune' }
    ''
}
function Test-EpsWebTenantWrite {
    # PURE. D-8 (2.1.96, owner "Approve all"): a request that changes the TENANT (Conditional Access, groups, Intune, tags
    # written back, a tagging run that writes) - a reason is REQUIRED for it (the page asks for it with the red "Changes
    # your tenant" banner). Plans, previews, settings and the commit queue are not tenant writes.
    param([string]$Method, [string]$Path, $Body)
    if ("$Method" -eq 'GET') { return $false }
    $g = '[0-9a-fA-F-]{36}'
    # 2.1.110 review round 1 (MEDIUM 4 web assert): the Backup job only READS the tenant (it stores CA policies, named locations,
    # strengths, the tagging configuration) - its Apply is no tenant write; "Back up now" sends it without a reason box
    if ("$Path" -match "^/api/jobs/(?<j>[A-Za-z]{2,40})/run$") { return "$(if ($Body) { $Body.mode })" -eq 'Apply' -and $Matches.j -ne 'Backup' }
    # a tagging test run writes only with how = Apply (its own scope); Test writes nothing (2.1.96 review)
    if ("$Path" -match "^/api/tagging/(User|Device)/testrun$") { return "$(if ($Body) { $Body.how })" -eq 'Apply' }
    # 2.1.96 review: + a new template version next to a policy, the dynamic rule of named groups, the Get started creations
    # (strengths, named locations, break-glass accounts), the Pro stale-account disable / enable and an AD change retried
    "$Path" -match ("^/api/(tamper/\d+/restore|capolicies/policies/$g/(stage|edit|clone|promote|rollback|removeold|undo|newversion)|catemplates/[A-Za-z0-9]{1,20}/deploy|capolicies/remove|" +
        "backups/ca/\d{1,18}/(restore|restore-other)|runs/$g/undo|groups/(editrule|create|members|forceupdate|au|rule)|groups/nonmanaged/approve|tagging/testruns/$g/golive|" +
        "onboarding/(strengths|deniedcountries|trusted|breakglass)|pro/stale/(approve|reenable)|worker/retry|breakglass/tap|" +   # 2.1.152: a TAP for a break-glass account
        "targeting/(ca/switch|ca/undo-switch|intune/assign|intune/switch|intune/undo-switch|members|pilot)|targeting/proposals/\d{1,9}/approve|targeting/stops/\d{1,9}/release|targeting/stops/release|targeting/groups/prepare|targeting/oldholds/release|targeting/fills/start|targeting/names/order|" +
        # 2.1.99 TGT-GROUP-CREATE-1: creating a targeting group (Dynamic, Assigned or both) writes the tenant
        "targeting/groups/create|" +
        # 2.1.103 GROUPS-MENU-1 / TARGETING-PREFIX-MIGRATE / MOVE-OFF-DYNAMIC-1: delete, pause / resume, rename, the move's
        # twins, migrate and rollback write the tenant (verify and accept read it / write EPS's own record only)
        "targeting/groups/(delete|pause)|targeting/packages/[A-Za-z0-9_-]{1,40}/rename|targeting/move/(twins|migrate|back)|" +
        # 2.1.162 CA-MOVE-1: Conditional Access > Move to EPS-assigned groups, and its Roll back
        "ca/move|ca/rollback|" +
        # 2.1.162 INTUNE-MOVE-1: Intune > Move to EPS-assigned groups, its Roll back, and a bulk assign / unassign through the same job
        "intune/move|intune/rollback|intune/assign-batch|" +
        # 2.1.110 TGT-UNUSED-DELETE-1 / TGT-USED-IS-MANAGED-1 / NL-ID-1: a not-linked delete, a restore, the standard name, a duplicate named location removed
        "targeting/groups/(delete-unlinked|standard-name)|targeting/deleted/\d{1,9}/restore|namedlocations/remove-duplicate|" +
        # 2.1.152 AUTHREG-1: applying the EPS authentication settings writes the tenant (Read the tenant only reads - not here)
        "authreg/deploy|" +
        # 2.1.156 AUTHREG-TAP-1: making Temporary Access Passes writes the tenant (preparing one only reads it - not here)
        "authreg/tap/issue|" +
        # 2.1.153 AUTHREG-WAVES-1: a wave start / end (group members, the nudge group made, a prepared campaign change) and the registration-based groups made write the tenant (a wave saved is EPS's own row - not here)
        # 2.1.160: Back to MFA takes one person out of the registration-based groups
        "authreg/waves/(start|end)|authreg/reggroups/create|authreg/help|" +
        # 2.1.103 GUARDS-NOT-SWITCHES-1 (e): the undo of a targeting run puts group members back - a tenant write
        "targeting/runs/$g/undo|" +
        # 2.1.135 CA-PUTBACK-1 / CA-EXCEPTION-1: Put back writes a Conditional Access policy; an exception adds a user to the exclude
        # groups, End now takes it out (Keep is EPS's own record - not here)
        "capolicies/policies/$g/putback|caexceptions|caexceptions/\d{1,18}/end|" +
        # 2.1.152 INTUNE-BASELINE-1: the [INV] baseline deploy creates Intune policies (Check the tenant only reads - not here)
        "intune/baseline/deploy)$")
}
function Get-EpsWebAreaAppRole {
    # PURE. The app role inside an area: min(app role, the package role's cap); -Named:$false (nobody named in the package)
    # = the app role unchanged. '' = no access.
    param([string]$AppRole, [string]$PackageRole, [bool]$Named)
    if (-not $AppRole) { return '' }
    if ($AppRole -eq 'SuperAdmin' -or -not $Named) { return $AppRole }
    $cap = switch ("$PackageRole") { 'Manager' { 'Admin' } 'Operator' { 'Reader' } 'Viewer' { 'Reader' } default { '' } }
    if (-not $cap) { return '' }
    $rank = @{ Reader = 1; Admin = 2; SuperAdmin = 3 }
    if ([int]$rank[$AppRole] -le [int]$rank[$cap]) { $AppRole } else { $cap }
}
$script:EpsWebNamedCache = @{ At = [datetime]::MinValue; Named = @{} }
$script:EpsWebNamedReadFailed = $false
function Get-EpsWebNamedPackages {
    # which packages have at least one named person or group (eps.TgtPackageRole) - a GOOD read is kept 30 s.
    # 2.1.96 review (fail closed): a read that FAILS is never taken as "nobody named" and never cached: the last good answer is
    # used if there is one; otherwise $null (and $script:EpsWebNamedReadFailed) - the area role is then none (refused)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $script:EpsWebNamedReadFailed = $false
    if ($script:EpsWebNamedCache.Good -ne $false -and ([datetime]::UtcNow - $script:EpsWebNamedCache.At).TotalSeconds -lt 30) { return $script:EpsWebNamedCache.Named }
    $n = @{}
    try {
        $x = Invoke-EpsWebTgt 'Get-EpsTgtPackageGrants' @{ ConnectionString = $ConnectionString }
        # 2.1.97 (Invardia API-SECURITY-REVIEW-1 follow-up b): a read that did not happen (Ready = $false: the package store's
        # reader is not loaded) is NEVER "nobody named" - the store is read directly; when that read fails too it is a failed
        # read (the catch below: the last good answer, else fail closed - 503), and nothing is cached
        $list = if ($x.Ready) { @($x.Value) } else { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT DISTINCT PackageId FROM eps.TgtPackageRole') }
        foreach ($g in $list) { if ($g -and "$(Get-EpsWebTgtField $g 'PackageId')") { $n["$(Get-EpsWebTgtField $g 'PackageId')"] = $true } }
    } catch {
        if ($null -ne $script:EpsWebNamedCache.LastGood) { return $script:EpsWebNamedCache.LastGood }
        $script:EpsWebNamedReadFailed = $true   # unknown, and no good answer to fall back on
        return $null
    }
    $script:EpsWebNamedCache = @{ At = [datetime]::UtcNow; Named = $n; LastGood = $n; Good = $true }
    $n
}
function Get-EpsWebAreaRole {
    # the caller's app role in one area ('CA' / 'Intune'), as Invoke-EpsWebRequest and the menu (myroles) use it.
    # '' = no access - also when who is named in the packages cannot be read (fail closed, 2.1.96 review)
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][string]$Area)
    if ("$($Context.Role)" -eq 'SuperAdmin') { return 'SuperAdmin' }
    $np = Get-EpsWebNamedPackages -ConnectionString $Context.Ctx.ConnectionString
    if ($null -eq $np) { return '' }
    $named = [bool]$np[$Area]
    if (-not $named) { return "$($Context.Role)" }
    Get-EpsWebAreaAppRole -AppRole "$($Context.Role)" -PackageRole (Get-EpsWebTgtPackageRole -Context $Context -PackageId $Area) -Named $true
}
function Get-EpsWebTgtParity {
    # PURE. green / yellow / red (2.1.111 review B M2, owner "green if 0": green only at an exact gap of 0, yellow up to 2 members or 5 %, red above);
    # $null while the first sync has not finished (item 39: no red parity before it ends) or nothing to compare; a Paused or
    # errored dynamic group is never green (item 12)
    param($Expected, $Actual, [string]$ProcessingState, [switch]$Syncing)
    if ($Syncing -or $null -eq $Expected -or $null -eq $Actual -or "$Expected" -eq '' -or "$Actual" -eq '') { return $null }
    $e = [double]$Expected; $a = [double]$Actual; $d = [Math]::Abs($e - $a)
    # 2.1.111 review B M2 (owner: "green if 0"): green ONLY at an exact gap of 0; up to 2 members or 5 % = yellow ("Small difference"), above = red
    $col = if ($d -eq 0) { 'green' } elseif ($d -le 2 -or ($e -gt 0 -and $d / $e -le 0.05)) { 'yellow' } else { 'red' }
    if ($col -eq 'green' -and $ProcessingState -and $ProcessingState -notin 'On', 'Evaluated', 'Succeeded') { $col = 'yellow' }
    $col
}
function Get-EpsWebTgtSync {
    # the TargetingSync state: CORE's Get-EpsTgtSyncStatus, else the stored parts (eps.TgtSyncState) - read only
    param([Parameter(Mandatory)][string]$ConnectionString)
    $x = Invoke-EpsWebTgt 'Get-EpsTgtSyncStatus' @{ ConnectionString = $ConnectionString }
    $parts = @(); $prog = $null; $syncing = $false; $delta = $null
    if ($x.Ready -and $x.Value) {
        $parts = ConvertTo-EpsWebTgtList (Get-EpsWebTgtField $x.Value 'Parts') 'Parts'
        $prog = Get-EpsWebTgtField $x.Value 'Progress'; $syncing = [bool](Get-EpsWebTgtField $x.Value 'Syncing')
        $delta = Get-EpsWebTgtField $x.Value 'Delta'
    } else {
        $parts = ConvertTo-EpsWebTgtList @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query "IF OBJECT_ID(N'eps.TgtSyncState') IS NOT NULL SELECT Part, LastRunUtc, Result, Reason FROM eps.TgtSyncState ORDER BY Part" } catch { @() })
        $delta = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query "IF OBJECT_ID(N'eps.TgtDeltaLink') IS NOT NULL SELECT Resource, LastFullUtc FROM eps.TgtDeltaLink" } catch { @() })
    }
    $done = @($parts | Where-Object { $_.LastRunUtc -and "$($_.Result)" -notmatch '^(?i)running|syncing$' })
    if (-not $syncing) { $syncing = [bool]@($parts | Where-Object { "$($_.Result)" -match '^(?i)running|syncing$' }).Count }
    # item 39: the first sync has ended only when users AND devices have had a completed FULL read (the expected counts are
    # evaluated over them) - until then no parity colour. A state without delta information (an older bridge) = the parts.
    $full = $true
    if ($null -ne $delta) {
        $fr = @(@($delta) | Where-Object { $_ -and "$(Get-EpsWebTgtField $_ 'LastFullUtc')" } | ForEach-Object { "$(Get-EpsWebTgtField $_ 'Resource')".ToLowerInvariant() })
        $full = ($fr -contains 'users') -and ($fr -contains 'devices')
    }
    [ordered]@{ parts = @($parts); syncing = $syncing; firstSyncDone = [bool]$done.Count -and $full; progress = $prog
        lastRunUtc = $(@($done | ForEach-Object { "$($_.LastRunUtc)" } | Sort-Object -Descending)[0]) }
}
# ---- 2.1.116 PERF-TGT-LISTS-1 (2.1.111 PERF-GATE-1's named exception: the Targeting lists built their 400 rows in PowerShell on
# EVERY request, 250-634 ms, 0.6-1.7 s on a busy host): the built rows are kept per worker by a VERSION STAMP of everything they are
# made from - the content's own stamp (Get-EpsTgtContentStamp) and ONE query over the snapshot tables, the switches and the
# Targeting settings. An unchanged stamp answers from the kept rows; any change (a sync, a switch, a setting, a verify) builds them
# again. A stamp that cannot be read (an older schema, a lost connection) keeps nothing - the rows are built as before.
$script:EpsWebTgtRowCache = @{}
$script:EpsWebTgtRowCacheMaxAge = 300   # seconds - a kept list is built again at least this often, whatever its stamp says
function Get-EpsWebTgtDataStamp {
    # '' = no stamp (nothing is kept). The snapshot tables by their row count + CHECKSUM_AGG(BINARY_CHECKSUM(*)), the Targeting
    # settings (fill pauses, verify / accept records, CA guidance, prefixes ...) by a hash of name and value
    param([Parameter(Mandatory)][string]$ConnectionString)
    $c0 = if (Get-Command Get-EpsTgtContentStamp -ErrorAction SilentlyContinue) { "$(Get-EpsTgtContentStamp -ConnectionString $ConnectionString)" } else { '' }
    if ($c0 -notmatch '^\d+:-?\d*\|') { return '' }
    $d0 = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query @'
SELECT CONCAT(
  (SELECT CONCAT(COUNT_BIG(*), ':', CHECKSUM_AGG(BINARY_CHECKSUM(*))) FROM eps.TgtGroupSnap), '|',
  (SELECT CONCAT(COUNT_BIG(*), ':', CHECKSUM_AGG(BINARY_CHECKSUM(*))) FROM eps.TgtLinkSnap), '|',
  (SELECT CONCAT(COUNT_BIG(*), ':', CHECKSUM_AGG(BINARY_CHECKSUM(*))) FROM eps.TgtCaSnap), '|',
  (SELECT CONCAT(COUNT_BIG(*), ':', CHECKSUM_AGG(BINARY_CHECKSUM(*))) FROM eps.TgtIntuneSnap), '|',
  (SELECT CONCAT(COUNT_BIG(*), ':', CHECKSUM_AGG(BINARY_CHECKSUM(*))) FROM eps.TgtFilterSnap), '|',
  (SELECT CONCAT(COUNT_BIG(*), ':', CHECKSUM_AGG(BINARY_CHECKSUM(*))) FROM eps.TgtSyncState), '|',
  (SELECT CONCAT(COUNT_BIG(*), ':', CHECKSUM_AGG(BINARY_CHECKSUM(*))) FROM eps.TgtDeltaLink), '|',
  (SELECT CONCAT(COUNT_BIG(*), ':', CHECKSUM_AGG(BINARY_CHECKSUM(*))) FROM eps.TgtSwitch), '|',
  (SELECT CONCAT(COUNT_BIG(*), ':', CHECKSUM_AGG(CAST(HASHBYTES('SHA2_256', CONCAT(Name, N'|', CONVERT(NVARCHAR(MAX), Value))) AS INT))) FROM eps.Setting WHERE Name LIKE N'Targeting.%'), '|',
  @@SERVERNAME, N'/', DB_NAME())
'@)".Trim() } catch { '' }
    if ($d0 -notmatch '^\d+:-?\d*\|') { return '' }
    "$c0#$d0"
}
function Get-EpsWebTgtCached {
    # the value -Build makes (a hashtable), kept under -Key while -Stamp is the same (and not older than the max age); no stamp =
    # built every time, nothing kept
    param([Parameter(Mandatory)][string]$Key, [string]$Stamp, [Parameter(Mandatory)][scriptblock]$Build)
    # 2.1.150: in the web app the built rows are kept ONCE for all its workers (EPS-SqlStore.ps1 Get-EpsSharedRead) - a worker keeps
    # no copy of its own; the rows are never changed after they are built (the quick filter and the search pick from them)
    if ($Stamp -and $global:EpsWebShared -is [System.Collections.IDictionary]) {
        $sh = Get-EpsSharedRead -SharedKey "tgt.rows|$Key" -SharedStamp $Stamp
        if ($sh -and ([datetime]::UtcNow - $sh.At).TotalSeconds -lt $script:EpsWebTgtRowCacheMaxAge) { return $sh.Value }
        $cacheValue = & $Build
        Set-EpsSharedRead -SharedKey "tgt.rows|$Key" -SharedStamp $Stamp -Value @{ At = [datetime]::UtcNow; Value = $cacheValue }
        return $cacheValue
    }
    if ($Stamp) {
        $cacheHit = $script:EpsWebTgtRowCache[$Key]
        if ($cacheHit -and $cacheHit.Stamp -ceq $Stamp -and ([datetime]::UtcNow - $cacheHit.At).TotalSeconds -lt $script:EpsWebTgtRowCacheMaxAge) { return $cacheHit.Value }
    }
    $cacheValue = & $Build
    if ($Stamp) { $script:EpsWebTgtRowCache[$Key] = @{ Stamp = $Stamp; At = [datetime]::UtcNow; Value = $cacheValue } }
    $cacheValue
}
function Get-EpsWebTgtGroupRows {
    # the groups of a package for the grid and its export, with parity worked out, the quick filters and the search applied
    param([Parameter(Mandatory)]$Context, [string]$PackageId, [string]$Quick, [string]$Search, $Sync)
    $cs = $Context.Ctx.ConnectionString
    $first = -not $Sync.firstSyncDone
    # 2.1.116 PERF-TGT-LISTS-1: the built rows (before the quick filter and the search) kept by the data stamp, per package and per
    # "first sync ended" (the parity colours)
    $built = Get-EpsWebTgtCached -Key "groups|$PackageId|$([int]$first)" -Stamp (Get-EpsWebTgtDataStamp -ConnectionString $cs) -Build {
    $x = Invoke-EpsWebTgt 'Get-EpsTgtGroups' @{ ConnectionString = $cs; Package = $PackageId }
    $rows = ConvertTo-EpsWebTgtList $x.Value
    foreach ($r in $rows) {
        if (-not $r.PSObject.Properties['parity']) { $r | Add-Member -NotePropertyName parity -NotePropertyValue (Get-EpsWebTgtParity -Expected $r.expected -Actual $r.actual -ProcessingState "$($r.processingState)" -Syncing:$first) }
        elseif ($first) { $r.parity = $null }
    }
    # 2.1.111 TGT-THREE-CONTROLS-1: the exact Gap of the member verify (only in Entra Policy Suite's list + only in the Dynamic group), on
    # the Dynamic group's row - $null = no member check yet (never 0); one read of the verify records
    $vr = if (Get-Command Get-EpsTgtMoveRecord -ErrorAction SilentlyContinue) { try { Get-EpsTgtMoveRecord -ConnectionString $cs } catch { @{} } } else { @{} }
    foreach ($r in $rows) {
        $v = $vr["$($r.objectId)".ToLowerInvariant()]; $v = if ($v) { $v.Verify }
        $gap = if ($v -and $v.computed -and $null -ne $v.missing -and $null -ne $v.extra) { [int]$v.missing + [int]$v.extra } else { $null }
        $vat = if ($v) { "$($v.atUtc)" } else { $null }; $pr = $r.PSObject.Properties
        if ($pr['verifyGap']) { $r.verifyGap = $gap } else { $pr.Add([psnoteproperty]::new('verifyGap', $gap)) }
        if ($pr['verifiedAtUtc']) { $r.verifiedAtUtc = $vat } else { $pr.Add([psnoteproperty]::new('verifiedAtUtc', $vat)) }
    }
    if (Get-Command Add-EpsTgtGroupUse -ErrorAction SilentlyContinue) { Add-EpsTgtGroupUse -ConnectionString $cs -Rows $rows }   # 2.1.148: who fills it, what uses it
    @{ Rows = @($rows) }
    }
    $rows = @($built.Rows)
    if (-not "$Quick" -and -not "$Search".Trim()) { return $rows }
    $q = "$Search".Trim().ToLowerInvariant()
    @($rows | Where-Object {
        $r = $_
        $keep = switch ("$Quick") {
            'unused' { ([int]$r.usedByCa + [int]$r.usedByIntune) -eq 0 }
            'unmanaged' { [bool]$r.unmanaged }
            'unmanagedMembers' { [int]$r.unmanagedMembers -gt 0 }
            'red' { $null -ne $r.expected -and $null -ne $r.actual -and "$($r.expected)" -ne '' -and "$($r.actual)" -ne '' -and [int]$r.expected -ne [int]$r.actual }   # 2.1.111 review B M2: Differs = an exact gap above 0
            'offTarget' { "$($r.prefix)" -and "$($r.targetPrefix)" -and "$($r.prefix)" -ne "$($r.targetPrefix)" }   # not on the target name prefix (owner 2026-12-06)
            default { $true } }
        $keep -and (-not $q -or "$($r.name) $($r.purpose) $($r.lifecycle) $($r.target) $($r.role)".ToLowerInvariant().Contains($q)) })
}
function Get-EpsWebTgtGroupsBody {
    # SQL READ. The answer of GET /api/targeting/groups - the web app makes it for a person, the engine makes the same one to store it (Save-EpsPageCache).
    # Nothing in it depends on who asks
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][string]$PackageId, [string]$Quick, [string]$Search, [switch]$TypeView, [string]$GroupType)
    $cs = $Context.Ctx.ConnectionString; $sync = Get-EpsWebTgtSync -ConnectionString $cs
    $rows = Get-EpsWebTgtGroupRows -Context $Context -PackageId $PackageId -Quick $Quick -Search $Search -Sync $sync
    $body = [ordered]@{ package = $PackageId; ready = [bool](Get-Command Get-EpsTgtGroups -ErrorAction SilentlyContinue); sync = $sync; total = $rows.Count; rows = @($rows); note = (Get-EpsScaleOutNote -ConnectionString $cs -Job 'Membership') }
    # 2.1.146 (owner 2026-12-17: "if i selected eps assigned then it should show the groups, their state with create options")
    if ($TypeView -and $PackageId -in 'CA', 'Intune' -and (Get-Command Get-EpsTgtTypeView -ErrorAction SilentlyContinue)) {
        $tv = Get-EpsTgtTypeView -ConnectionString $cs -Package $PackageId -Rows @($rows) -GroupType $(if ($GroupType -in 'EntraDynamic', 'EpsAssigned') { $GroupType } else { '' })
        $tv.checkedAtUtc = @(ConvertTo-EpsWebValue ([pscustomobject]@{ At = $tv.checkedAtUtc }))[0].At
        if ($PackageId -eq 'CA') { $tv.nonManaged = Get-EpsNonManagedNotice -ConnectionString $cs }
        $body.type = $tv
    }
    $body
}
# ---- GROUPS-FAST-1 (2.1.160): the Groups page stored by the engine (eps.PageCache) -------------------------------------------------------------------
function Get-EpsSwitchWindowBody {
    <# SQL READ, ENGINE only (Save-EpsPageCache). The list of the window "Prepare the switch" of one package, the way it would go (-To), made as the window makes
       it: the groups of that way, the policies (Intune objects) that use a group of the other kind, and each one's plan - whether it can move, its groups now
       and after, who it reaches. For showing only: the hash a move must send back (expected) is left out, so nothing can be moved with a stored plan #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('CA', 'Intune')][string]$Package, [Parameter(Mandatory)][ValidateSet('EntraDynamic', 'EpsAssigned')][string]$To, $View)   # -View: the page's groups of that way, when the caller has them
    $eps = $To -eq 'EpsAssigned'; $tv = if ($View) { $View } else { (Get-EpsWebTgtGroupsBody -Context @{ Ctx = @{ ConnectionString = $ConnectionString } } -PackageId $Package -TypeView -GroupType $To).type }
    $gr = @($tv.rows | ForEach-Object { [ordered]@{ definitionId = "$($_.definitionId)"; objectId = "$($_.objectId)"; name = "$($_.name)"; state = "$($_.state)"; part = "$($_.part)"; groupType = "$($_.groupType)" } })
    $fn = if ($Package -eq 'CA') { 'Get-EpsTgtCaView' } else { 'Get-EpsTgtIntuneView' }
    $vr = @(Add-EpsWebTgtLinkInfo -ConnectionString $ConnectionString -Rows @(ConvertTo-EpsWebTgtList (Invoke-EpsWebTgt $fn @{ ConnectionString = $ConnectionString }).Value) -LinkProp $(if ($Package -eq 'CA') { 'linked' } else { 'assignments' }))
    $there = @{}; $gone = @{}; foreach ($g in $gr) { if ($g.state -eq 'missing') { $gone[$g.definitionId] = 1 } elseif ($g.objectId) { $there[$g.definitionId] = $g.objectId.ToLowerInvariant() } }
    $plans = [System.Collections.Generic.List[object]]::new(); $first = $false
    $items = @(foreach ($r in $vr) {
        $links = @($(if ($r.linked) { $r.linked } else { $r.links }) | Where-Object { $_ }); $id = "$(if ($r.policyId) { $r.policyId } elseif ($r.objectId) { $r.objectId } else { $r.id })"
        # the same choice as the page's tgtUseDyn / tgtUseAsg
        $use = @($links | Where-Object { $o9 = "$($_.objectId)$($_.groupObjectId)"; $o9 -and $(if ($eps) { "$($_.groupType)" -eq 'Dynamic' -and -not $_.unmanaged } else { "$($_.groupType)" -eq 'Assigned' -and $_.twinObjectId }) })
        if (-not $use.Count) { continue }
        if (@($tv.usedOtherApart) -notcontains $id.ToLowerInvariant()) {
            if (@($use | Where-Object { $gone["$($_.definitionId)"] }).Count) { $first = $true }
            $ids = @($use | ForEach-Object { if ($eps) { "$(if ($_.objectId) { $_.objectId } else { $_.groupObjectId })".ToLowerInvariant() } elseif ($there["$($_.definitionId)"]) { $there["$($_.definitionId)"] } else { "$($_.twinObjectId)".ToLowerInvariant() } } | Where-Object { $_ })
            if ($ids.Count) { $plans.Add(@{ PolicyId = $id; Groups = $ids }) }
        }
        [ordered]@{ id = $id; name = "$($r.name)"; state = "$($r.state)"; links = @($use | ForEach-Object { [ordered]@{ groupType = "$($_.groupType)"; definitionId = "$($_.definitionId)"; objectId = "$(if ($_.objectId) { $_.objectId } else { $_.groupObjectId })"; twinObjectId = "$($_.twinObjectId)" } }) }
    })
    $out = [ordered]@{}
    # (a group that is not there yet comes first: then there is nothing to look at, in the window too)
    if ($plans.Count -and -not $first) {
        $pv = Get-EpsTgtPlanPreviews -ConnectionString $ConnectionString -Action $(if ($eps) { 'migrate' } else { 'moveback' }) -Plans $plans.ToArray() -Query @{ targetKind = $Package; packageSwitch = '1' } -Identity 'Entra Policy Suite' -AppRole 'SuperAdmin'
        foreach ($k in @($pv.Keys)) { $p = $pv[$k]; $out[$k] = [ordered]@{ ok = [bool]$p.Ok; moved = [bool]$p.Moved; reason = "$($p.Reason)"; checks = @($p.Checks | Where-Object { $_ }); objects = @($p.Objects | Where-Object { $_ }); scope = $p.Scope } }
    }
    [ordered]@{ to = $To; type = [ordered]@{ rows = $gr; usedOtherApart = @($tv.usedOtherApart) }; rows = $items; plans = $out }
}
function Get-EpsPageCacheBody {
    <# SQL READ, the web app's GET /api/targeting/groups/stored: the JSON text { asOfUtc; packages; sync; run; page } - page = the stored answer as it is.
       Only of this version, of the content as it is now and of the choice that is made; else asOfUtc null. What runs now (sync, run) is read now #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Package, [string]$Version, [string[]]$Packages = @(), [string]$SwitchTo = '')   # -SwitchTo: the list of the switch's window instead, the way it goes
    $r = $null
    try {
        $mode = Get-EpsPackageGroupType -ConnectionString $ConnectionString -Package $Package; $page = if ($SwitchTo) { "switch|$Package|$SwitchTo" } else { "groups|$Package|$mode" }; $stamp = if ($mode) { Get-EpsTgtContentStamp -ConnectionString $ConnectionString }
        if ($stamp) { $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $page; v = $Version; s = $stamp } -Query 'SELECT ValueJson, ReadAtUtc FROM eps.PageCache WHERE Page = @p AND ProductVersion = @v AND ContentStamp = @s')[0] }
    } catch { $r = $null }
    if (-not $r -or "$($r.ValueJson)" -notmatch '^\s*\{[\s\S]*\}\s*$') { return '{"asOfUtc":null}' }
    $asOf = [datetime]::SpecifyKind([datetime]$r.ReadAtUtc, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'")
    if ($SwitchTo) { return '{"asOfUtc":"' + $asOf + '","page":' + $r.ValueJson + '}' }
    $now = [ordered]@{ asOfUtc = $asOf; packages = @($Packages); sync = (Get-EpsWebTgtSync -ConnectionString $ConnectionString); run = (Get-EpsTgtGroupsRun -ConnectionString $ConnectionString -Package $Package) } | ConvertTo-Json -Depth 10 -Compress
    $now.Substring(0, $now.Length - 1) + ',"page":' + $r.ValueJson + '}'
}
function Get-EpsStoredReadyCount {
    <# SQL READ. 2.1.160 (the engine's check was stopped at 512 MiB: Home's Get Started worked the Groups page's ready count out again, once per package,
       14-27 s and up to 110 MiB more): the five numbers of Get-EpsTgtReadyCount { ready; total; missing; unitsReady; unitsTotal }, taken from the Groups
       page the engine STORED (eps.PageCache, GROUPS-FAST-1). Only an answer the Groups page itself shows: this version, the content as it is now, the
       choice that is made (Get-EpsPageCacheBody's rule) - so Get Started says what the Groups page says. The numbers are read in SQL (JSON_VALUE /
       OPENJSON): the stored page is never loaded here. The units count for Conditional Access once the names are chosen, as in Get-EpsTgtReadyCount.
       $null = no such answer stored: the caller works the count out, as before #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('CA', 'Intune')][string]$Package, [string]$Version)
    if (-not "$Version".Trim()) { return $null }
    $mode = Get-EpsPackageGroupType -ConnectionString $ConnectionString -Package $Package; if (-not $mode) { return $null }
    $stamp = Get-EpsTgtContentStamp -ConnectionString $ConnectionString; if (-not $stamp) { return $null }
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = "groups|$Package|$mode"; v = "$Version"; s = $stamp } -Query @'
SELECT TRY_CONVERT(INT, JSON_VALUE(c.ValueJson, '$.type.ready')) AS Ready, TRY_CONVERT(INT, JSON_VALUE(c.ValueJson, '$.type.total')) AS Total,
       TRY_CONVERT(INT, JSON_VALUE(c.ValueJson, '$.type.missing')) AS Missing, JSON_VALUE(c.ValueJson, '$.type.namesChosen') AS NamesChosen,
       (SELECT COUNT(*) FROM OPENJSON(c.ValueJson, '$.type.units') WITH (inTenant NVARCHAR(40) '$.inTenant') u WHERE u.inTenant = N'yes') AS UnitsReady,
       (SELECT COUNT(*) FROM OPENJSON(c.ValueJson, '$.type.units')) AS UnitsTotal
FROM (SELECT ValueJson FROM eps.PageCache WHERE Page = @p AND ProductVersion = @v AND ContentStamp = @s AND ISJSON(ValueJson) = 1) c
'@)[0]
    if (-not $r) { return $null }
    $nz = { param($v) if ($null -eq $v -or $v -is [DBNull]) { $null } else { [int]$v } }
    $ready = & $nz $r.Ready; $total = & $nz $r.Total; $missing = & $nz $r.Missing
    if ($null -eq $ready -or $null -eq $total -or $null -eq $missing) { return $null }
    $units = $Package -eq 'CA' -and "$($r.NamesChosen)" -eq 'true'
    @{ ready = $ready; total = $total; missing = $missing; unitsReady = $(if ($units) { [int](& $nz $r.UnitsReady) } else { 0 }); unitsTotal = $(if ($units) { [int](& $nz $r.UnitsTotal) } else { 0 }) }
}

function Add-EpsWebTgtLinkInfo {
    # the CA / Intune view rows get what the page's Switch and Roll back buttons need: each linked group's twinObjectId (CORE's
    # grid rows know the twins) and the object's lastSwitch { changeId } (WRITE's switch history: the newest applied switch)
    # 2.1.96 B-M7: no longer the WHOLE group grid (every group's parity, filters and links) for one column - the twins come from
    # ONE narrow SQL read (two columns of eps.TgtGroupSnap), only when a link lacks its twin, and the newest applied switch per
    # object from ONE narrow read of eps.TgtSwitch; both are kept by a version stamp (the snapshot's / the switches' row count
    # and newest time) - an unchanged snapshot is not read again
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Rows = @(), [Parameter(Mandatory)][string]$LinkProp)
    if (-not $Rows.Count) { return @() }
    $needTwin = [bool]@($Rows | ForEach-Object { @($_.$LinkProp) } | Where-Object { $_ -and -not "$($_.twinObjectId)" }).Count
    $stamp = "$(try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT CONCAT((SELECT COUNT_BIG(*) FROM eps.TgtGroupSnap), N':', (SELECT CONVERT(NVARCHAR(30), MAX(SeenAtUtc), 126) FROM eps.TgtGroupSnap), N'|', (SELECT COUNT_BIG(*) FROM eps.TgtSwitch), N':', (SELECT MAX(SwitchId) FROM eps.TgtSwitch), N':', (SELECT CONVERT(NVARCHAR(30), MAX(AppliedAtUtc), 126) FROM eps.TgtSwitch), N':', (SELECT COUNT_BIG(*) FROM eps.TgtSwitch WHERE Status = N'SentUnconfirmed'))" } catch { '' })"
    $cache = $script:EpsWebTgtLinkCache
    if (-not $stamp -or -not $cache -or $cache.Stamp -ne $stamp) { $cache = @{ Stamp = $stamp; Twin = $null; Last = $null }; $script:EpsWebTgtLinkCache = $cache }
    if ($needTwin -and $null -eq $cache.Twin) {
        $twin = @{}
        $g = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, DefinitionId, GroupType FROM eps.TgtGroupSnap WHERE DefinitionId IS NOT NULL AND Unmanaged = 0 AND GroupType IN (N'Dynamic', N'Assigned')" } catch { @() })
        foreach ($x in @($g | Group-Object DefinitionId)) {
            $d = @($x.Group | Where-Object GroupType -eq 'Dynamic')[0]; $a = @($x.Group | Where-Object GroupType -eq 'Assigned')[0]
            if ($d -and $a) { $twin["$($d.Id)".ToLowerInvariant()] = "$($a.Id)"; $twin["$($a.Id)".ToLowerInvariant()] = "$($d.Id)" }
        }
        $cache.Twin = $twin
    }
    $twin = if ($cache.Twin) { $cache.Twin } else { @{} }
    if ($null -eq $cache.Last) {
        $last = @{}
        foreach ($h in (ConvertTo-EpsWebTgtList (Invoke-EpsWebTgt 'Get-EpsTgtSwitchHistory' @{ ConnectionString = $ConnectionString; Top = 1000 }).Value)) {
            $k = "$($h.TargetId)".ToLowerInvariant()
            # 2.1.147: a switch that was sent but not confirmed has its way back too (the engine rolls it back when it landed) - kept with
            # the applied one before it, and picked per row below only while the policy holds the group it wrote
            if ("$($h.Status)" -notin 'Applied', 'SentUnconfirmed' -or "$($h.Action)" -notin 'switch', 'assign') { continue }
            if (-not $last.ContainsKey($k)) { $last[$k] = [System.Collections.Generic.List[object]]::new() }
            if (@($last[$k] | Where-Object { -not $_.Open }).Count) { continue }   # the newest applied one ends the list
            $last[$k].Add(@{ Open = ("$($h.Status)" -ne 'Applied'); To = "$($h.ToGroupId)".ToLowerInvariant(); Row = [ordered]@{ changeId = "$($h.SwitchId)"; atUtc = $(if ($h.AppliedAtUtc) { $h.AppliedAtUtc } else { $h.CreatedAtUtc }); by = "$($h.RequestedBy)"; unconfirmed = ("$($h.Status)" -ne 'Applied') } })
        }
        $cache.Last = $last
    }
    $last = $cache.Last
    foreach ($r in $Rows) {
        foreach ($l in @($r.$LinkProp)) { if ($l -and -not "$($l.twinObjectId)") { $t = $twin["$(if ($l.objectId) { $l.objectId } else { $l.groupObjectId })".ToLowerInvariant()]; if ($t) { $l | Add-Member -Force -NotePropertyName twinObjectId -NotePropertyValue $t } } }
        $id = "$(if ($r.policyId) { $r.policyId } else { $r.objectId })".ToLowerInvariant()
        if (-not $r.lastSwitch -and $last[$id]) {
            $inNow = @(@($r.$LinkProp) | Where-Object { $_ } | ForEach-Object { "$(if ($_.objectId) { $_.objectId } else { $_.groupObjectId })".ToLowerInvariant() })
            $pick = @($last[$id] | Where-Object { -not $_.Open -or -not $_.To -or $inNow -contains $_.To })[0]
            if ($pick) { $r | Add-Member -Force -NotePropertyName lastSwitch -NotePropertyValue $pick.Row }
        }
    }
    $Rows
}
# 2.1.161 review (NO-BIG-BANG-1, owner: "never a big bang"): the switch of a whole package moves at most this many policies / Intune objects per click (app.js PICK_MAX)
$script:EpsTgtPickMax = 10
function Get-EpsWebTgtSwitchPick {
    # PURE. The click of a package switch: every policy it moves is its own request carrying pick = { id: the click's id; n: how many it moves } - at most
    # $script:EpsTgtPickMax. -> @{ Id; N } | the refusal text
    param($Pick)
    $id = "$($Pick.id)"; $n = 0
    if ($id -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -or -not [int]::TryParse("$($Pick.n)", [ref]$n) -or $n -lt 1) { return "pick: the click's id and how many it moves (1 to $script:EpsTgtPickMax) - open the switch again" }
    if ($n -gt $script:EpsTgtPickMax) { return "At most $script:EpsTgtPickMax policies or Intune objects are moved per click - pick $script:EpsTgtPickMax or fewer." }
    @{ Id = $id.ToLowerInvariant(); N = $n }
}
function Get-EpsWebTgtInput {
    # PURE. A change's body checked for its kind -> @{ Error } or @{ Package; GroupObjectId; Params; Target; Need }
    param([Parameter(Mandatory)][string]$Kind, $Body, [string]$PathPackage, [string]$PathId)
    $b = if ($Body) { $Body } else { [pscustomobject]@{} }
    $guid = { param($v) "$v" -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' }
    $list = { param($v) @(@($v) | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    $pkgOk = { param($v) "$v" -match '^[A-Za-z0-9_-]{1,40}$' }
    switch ($Kind) {
        { $_ -in 'caswitch', 'intuneswitch' } {
            $tk = if ($Kind -eq 'caswitch') { 'CA' } else { 'Intune' }; $tid = if ($tk -eq 'CA') { $b.policyId } else { $b.objectId }
            if (-not (& $guid $tid)) { return @{ Error = "$(if ($tk -eq 'CA') { 'policyId' } else { 'objectId' }): the id of the $(if ($tk -eq 'CA') { 'policy' } else { 'Intune object' })" } }
            if (-not (& $guid $b.groupObjectId) -or -not (& $guid $b.twinObjectId)) { return @{ Error = 'groupObjectId and twinObjectId: the group in the slot now and its other group of the other type' } }
            if (-not "$($b.expected)") { return @{ Error = 'expected: open the preview first (it is checked again before anything changes)' } }
            return @{ Package = $(if ($tk -eq 'CA') { 'CA' } else { 'Intune' }); GroupObjectId = "$($b.groupObjectId)"; Need = 'Manager'; Target = "Targeting|switch|$tk|$tid"
                Fn = 'Invoke-EpsTgtWebSwitch'; Params = @{ TargetKind = $tk; TargetId = "$tid"; GroupObjectId = "$($b.groupObjectId)"; TwinObjectId = "$($b.twinObjectId)"; Expected = "$($b.expected)" } } }
        { $_ -in 'carollback', 'intunerollback' } {
            $tk = if ($Kind -eq 'carollback') { 'CA' } else { 'Intune' }; $tid = if ($tk -eq 'CA') { $b.policyId } else { $b.objectId }
            if (-not (& $guid $tid)) { return @{ Error = 'the id of the policy or Intune object' } }
            if ("$($b.changeId)" -notmatch '^\d{1,18}$') { return @{ Error = 'changeId: the switch to roll back (from its history)' } }
            return @{ Package = $tk; Need = 'Manager'; Target = "Targeting|rollback|$tk|$tid"; Fn = 'Invoke-EpsTgtWebRollback'
                Params = @{ TargetKind = $tk; TargetId = "$tid"; ChangeId = "$($b.changeId)"; Expected = "$($b.expected)" } } }
        'intuneassign' {
            $ids = @(& $list $b.objectIds)
            if (-not $ids.Count -or @($ids | Where-Object { -not (& $guid $_) }).Count -or $ids.Count -gt 50) { return @{ Error = 'objectIds: 1 to 50 Intune objects' } }
            # 2.1.111 INTUNE-STAGES-1: removeGroupObjectIds (optional) = groups unassigned in the same change (a stage move); with it the
            # group to link may be left out (an unassign)
            $rmv = @(& $list $b.removeGroupObjectIds | Select-Object -Unique)
            if ($rmv.Count -gt 50 -or @($rmv | Where-Object { -not (& $guid $_) }).Count) { return @{ Error = 'removeGroupObjectIds: up to 50 groups to unassign (their object ids)' } }
            if ($rmv.Count -and $ids.Count -ne 1) { return @{ Error = 'removeGroupObjectIds: one Intune object at a time' } }
            # review A (HIGH): a stage move (stage) or an unassign (removeGroupObjectIds, no group to link) is the STAGE PLAN's change -
            # the engine makes the plan again and takes its groups, intent and filter (Invoke-EpsTgtWebIntuneStage); a group to link next to
            # removeGroupObjectIds is refused (a link is the wizard's)
            if ("$($b.stage)" -or $rmv.Count) {
                if ("$($b.stage)" -and "$($b.stage)" -notin 'Pilot1', 'Pilot2', 'Pilot3', 'Prod') { return @{ Error = 'stage: Pilot1, Pilot2, Pilot3 or Prod' } }
                if ("$($b.stage)" -and $rmv.Count) { return @{ Error = 'stage or removeGroupObjectIds, not both' } }
                if ($ids.Count -ne 1) { return @{ Error = 'one Intune object at a time' } }
                if ("$($b.groupObjectId)") { return @{ Error = 'groupObjectId: not with a stage move or an unassign (the plan names the groups)' } }
                if ("$($b.stage)" -eq 'Prod' -and -not (& $guid $b.toGroupObjectId)) { return @{ Error = 'toGroupObjectId: the Production group' } }
                if (-not "$($b.expected)") { return @{ Error = 'expected: open the plan first (it is checked again before anything changes)' } }
                if ($b.intent -and "$($b.intent)" -notin 'required', 'available') { return @{ Error = 'intent: required or available (the plan''s)' } }
                if ($b.filterId -and -not (& $guid $b.filterId)) { return @{ Error = 'filterId: an assignment filter' } }
                if ($b.filterMode -and "$($b.filterMode)" -notin 'include', 'exclude') { return @{ Error = 'filterMode: include or exclude' } }
                $gr0 = if ($rmv.Count) { "$($rmv[0])" } elseif (& $guid $b.toGroupObjectId) { "$($b.toGroupObjectId)" } else { '' }
                return @{ Package = 'Intune'; GroupObjectId = $gr0; Need = 'Manager'; Target = "Targeting|intune.$(if ("$($b.stage)") { "stage $($b.stage)" } else { 'unassign' })|$($ids[0])"; Fn = 'Invoke-EpsTgtWebIntuneStage'; StageChange = $true
                    Params = @{ ObjectId = "$($ids[0])"; Stage = "$($b.stage)"; ToGroupObjectId = $(if (& $guid $b.toGroupObjectId) { "$($b.toGroupObjectId)" } else { '' }); RemoveGroupIds = $rmv; RemoveAll = ($b.removeAll -eq $true)
                        Expected = "$($b.expected)"; Intent = $(if ($b.intent) { "$($b.intent)" } else { '' }); FilterId = $(if ($b.filterId) { "$($b.filterId)" } else { '' }); FilterMode = $(if ($b.filterMode) { "$($b.filterMode)" } else { '' }) } }
            }
            if (-not (& $guid $b.groupObjectId)) { return @{ Error = 'groupObjectId: the target group' } }
            if ("$($b.slot)" -notin 'Include', 'Exclude') { return @{ Error = 'slot: Include or Exclude' } }
            if ("$($b.slot)" -eq 'Exclude' -and ($b.filterId -or $b.newFilter)) { return @{ Error = 'Intune takes no assignment filter on an exclusion' } }
            if ($b.filterId -and -not (& $guid $b.filterId)) { return @{ Error = 'filterId: an assignment filter' } }
            if (($b.filterId -or $b.newFilter) -and "$($b.filterMode)" -notin 'include', 'exclude') { return @{ Error = 'filterMode: include or exclude' } }
            if ($b.intent -and "$($b.intent)" -notin 'required', 'available', 'uninstall') { return @{ Error = 'intent: required, available or uninstall' } }
            return @{ Package = 'Intune'; GroupObjectId = "$($b.groupObjectId)"; Need = 'Manager'; Target = "Targeting|intune.assign|$($b.groupObjectId)"; Fn = 'Invoke-EpsTgtWebIntuneAssign'
                Params = @{ ObjectIds = $ids; GroupObjectId = "$($b.groupObjectId)"; Slot = "$($b.slot)"; FilterId = $(if ($b.filterId) { "$($b.filterId)" }); FilterMode = $(if ($b.filterMode) { "$($b.filterMode)" })
                    NewFilter = $b.newFilter; Intent = $(if ($b.intent) { "$($b.intent)" }); Expected = "$($b.expected)" } } }
        'ibcheck' {
            # 2.1.152 INTUNE-BASELINE-1: Check the tenant for the [INV] baseline - a READ in the engine (the [INV] objects, the switches, the resolved values)
            return @{ Package = 'Intune'; Need = 'Viewer'; Target = 'IntuneBaseline|check'; Fn = 'Invoke-EpsIbCheck'; Params = @{} } }
        'ibdeploy' {
            # 2.1.152 INTUNE-BASELINE-1: the operator's picks -> ONE prepared baseline change that waits for its Intune write grants
            $pk = @(@($b.policies) | Where-Object { $_ })
            if (-not $pk.Count -or $pk.Count -gt 60) { return @{ Error = 'policies: 1 to 60 picks, each { key; groups }' } }
            $out = [System.Collections.Generic.List[object]]::new()
            foreach ($x in $pk) {
                if ("$($x.key)" -notmatch '^[a-z0-9-]{1,40}$') { return @{ Error = 'policies[].key: a policy key of the baseline' } }
                $gs = @(& $list $x.groups | Select-Object -Unique)
                if ($gs.Count -gt 20 -or @($gs | Where-Object { -not (& $guid $_) }).Count) { return @{ Error = 'policies[].groups: up to 20 group object ids (none = unassigned)' } }
                $out.Add(@{ key = "$($x.key)"; groups = $gs })
            }
            if (@($out | ForEach-Object { $_.key } | Select-Object -Unique).Count -ne $out.Count) { return @{ Error = 'policies: each policy once' } }
            if ($b.featureUpdateVersion -and "$($b.featureUpdateVersion)" -notmatch '^Windows 11, version \d{2}H\d$') { return @{ Error = 'featureUpdateVersion: "Windows 11, version <YYHn>"' } }
            return @{ Package = 'Intune'; Need = 'Manager'; Target = "IntuneBaseline|deploy|$(@($out | ForEach-Object { $_.key }) -join ',')"; Fn = 'New-EpsIbRequest'
                Params = @{ Picks = $out.ToArray(); FeatureUpdateVersion = "$($b.featureUpdateVersion)" } } }
        'intunegrant' {
            # review M: the per-change Intune write grant of ONE prepared change (a SuperAdmin; WRITE's Add-EpsTgtWriteGrant)
            if ("$($b.switchId)" -notmatch '^\d{1,18}$') { return @{ Error = 'switchId: the prepared change (from the waiting changes)' } }
            if ($b.right -and "$($b.right)" -notmatch '^[A-Za-z]+(\.[A-Za-z]+){1,4}$') { return @{ Error = 'right: the Intune write right of this change' } }
            $mn = 60; if ($null -ne $b.minutes -and "$($b.minutes)" -ne '') { if (-not [int]::TryParse("$($b.minutes)", [ref]$mn) -or $mn -lt 5 -or $mn -gt 240) { return @{ Error = 'minutes: 5 to 240' } } }
            return @{ Package = 'Intune'; Need = 'Manager'; Target = "Targeting|intune.grant|$($b.switchId)"; Fn = 'Invoke-EpsTgtWebIntuneGrant'
                Params = @{ SwitchId = "$($b.switchId)"; Right = $(if ($b.right) { "$($b.right)" }); Minutes = $mn } } }
        'archeck' {
            # 2.1.152 AUTHREG-1: Read the tenant for Authentication registration - a READ in the engine (passkey settings, campaign, strengths, passkeys)
            return @{ Package = 'CA'; Need = 'Viewer'; Target = 'AuthRegistration|check'; Fn = 'Invoke-EpsArCheck'; Params = @{} } }
        'ardeploy' {
            # 2.1.152 AUTHREG-1: the operator's picked EPS settings -> ONE prepared change that waits for its per-change write grant
            $it = @(& $list $b.items | Select-Object -Unique)
            if (-not $it.Count -or $it.Count -gt 10 -or @($it | Where-Object { "$_" -notmatch '^[a-z0-9-]{1,40}$' }).Count) { return @{ Error = 'items: 1 to 10 item keys of the EPS settings' } }
            $aa = @(& $list $b.aaGuids | Select-Object -Unique)
            if ($aa.Count -gt 50 -or @($aa | Where-Object { -not (& $guid $_) }).Count) { return @{ Error = 'aaGuids: up to 50 AAGUIDs (each a GUID)' } }
            if ($b.expected -and "$($b.expected)" -notmatch '^([a-z0-9-]{1,40}:[0-9a-f]{64})(,[a-z0-9-]{1,40}:[0-9a-f]{64}){0,9}$') { return @{ Error = 'expected: each one-per-tenant object as the preview read it (key:hash, comma separated)' } }
            if ($b.confirm -and "$($b.confirm)" -notmatch '^remove synced for -?\d{1,6} people$') { return @{ Error = 'confirm: the named confirm the preview shows' } }
            if ($b.undoOf -and "$($b.undoOf)" -notmatch '^\d{1,18}$') { return @{ Error = 'undoOf: the change the way back puts back' } }
            return @{ Package = 'CA'; Need = 'Manager'; Target = "AuthRegistration|deploy|$($it -join ',')"; Fn = 'New-EpsArRequest'
                Params = @{ Items = @($it); AaGuids = @($aa); Expected = "$($b.expected)"; Confirm = "$($b.confirm)"; UndoOf = "$($b.undoOf)" } } }
        'arwsave' {
            # 2.1.153 AUTHREG-WAVES-1: a registration wave saved (EPS's own row; the engine checks it again with Test-EpsArwWaveInput)
            if ($b.waveId -and "$($b.waveId)" -notmatch '^\d{1,9}$') { return @{ Error = 'waveId: the wave to change' } }
            if ("$($b.mode)" -notin 'Automatic', 'Manual', 'Pilot') { return @{ Error = 'mode: Automatic, Manual or Pilot' } }
            $wv = [ordered]@{ waveId = "$($b.waveId)"; name = "$($b.name)"; mode = "$($b.mode)"; selectBy = "$($b.selectBy)"; selectValue = @(& $list $b.selectValue | Select-Object -First 5000); groupIds = @(& $list $b.groupIds | Select-Object -First 20); pilotRing = "$($b.pilotRing)"; startAt = "$($b.startAt)"; deadline = "$($b.deadline)" }
            return @{ Package = 'CA'; Need = 'Manager'; Target = "AuthRegistration|wave|$($b.waveId)"; Fn = 'Save-EpsArwWave'; Params = @{ Wave = [pscustomobject]$wv } } }
        'arwstart' {
            # 2.1.153 AUTHREG-WAVES-1: a wave started - the campaign's include list changes only by a prepared change (its write grant)
            if ("$($b.waveId)" -notmatch '^\d{1,9}$') { return @{ Error = 'waveId: the wave' } }
            return @{ Package = 'CA'; Need = 'Manager'; Target = "AuthRegistration|wave|start|$($b.waveId)"; Fn = 'Start-EpsArwWave'; Params = @{ WaveId = "$($b.waveId)"; TurnOn = ($b.turnOn -eq $true) } } }
        'arwhelp' {
            # 2.1.160: ONE person back to MFA (a lost phone)
            $pn = "$($b.person)".Trim(); if ($pn -notmatch '^[^\x00-\x20<>"\\/?]{3,256}$') { return @{ Error = 'person: the sign-in name of one person' } }
            return @{ Package = 'CA'; Need = 'Manager'; Target = "AuthRegistration|help|$pn"; Fn = 'Invoke-EpsArwHelp'; Params = @{ Person = $pn } } }
        'arwend' {
            # 2.1.153 AUTHREG-WAVES-1: a wave ended - its groups leave the campaign by a prepared change (its write grant)
            if ("$($b.waveId)" -notmatch '^\d{1,9}$') { return @{ Error = 'waveId: the wave' } }
            return @{ Package = 'CA'; Need = 'Manager'; Target = "AuthRegistration|wave|end|$($b.waveId)"; Fn = 'Stop-EpsArwWave'; Params = @{ WaveId = "$($b.waveId)" } } }
        'arwgroups' {
            # 2.1.153 AUTHREG-WAVES-1: the registration-based group(s) of a persona made (new groups only; no policy changes)
            $ks = @(& $list $b.kinds | Select-Object -Unique)
            if (-not $ks.Count -or @($ks | Where-Object { $_ -notin 'PasskeyDeviceBound', 'PasskeySynced' }).Count) { return @{ Error = 'kinds: PasskeyDeviceBound and / or PasskeySynced' } }
            if ("$($b.persona)" -notmatch '^[A-Za-z0-9][A-Za-z0-9_]{0,79}$') { return @{ Error = 'persona: letters, digits and _ (for example Users_Internal)' } }
            if ("$($b.scopeKind)" -notin 'wave', 'group' -or ("$($b.scopeKind)" -eq 'wave' -and "$($b.scopeId)" -notmatch '^\d{1,9}$') -or ("$($b.scopeKind)" -eq 'group' -and -not (& $guid $b.scopeId))) { return @{ Error = 'scopeKind + scopeId: a wave number id, or a group object id' } }
            return @{ Package = 'CA'; Need = 'Manager'; Target = "AuthRegistration|reggroups|$($b.persona)"; Fn = 'New-EpsArwRegGroups'; Params = @{ Persona = "$($b.persona)"; Kinds = @($ks); ScopeKind = "$($b.scopeKind)"; ScopeId = "$($b.scopeId)" } } }
        'members' {
            if (-not (& $pkgOk $b.package)) { return @{ Error = 'package: the package of the group' } }
            if (-not (& $guid $b.groupObjectId)) { return @{ Error = 'groupObjectId: the group' } }
            $add = @(& $list $b.add); $rem = @(& $list $b.remove)
            if (-not ($add.Count + $rem.Count) -or ($add.Count + $rem.Count) -gt 500) { return @{ Error = 'add / remove: 1 to 500 people or devices' } }
            # 2.1.116 item 32: an optional end date for the members added (the engine checks it again and takes them out after it)
            $until = "$($b.until)".Trim()
            if ($until) {
                if (-not $add.Count) { return @{ Error = 'until: an end date is for the members you add' } }
                if (Get-Command ConvertTo-EpsTgtPickUntil -ErrorAction SilentlyContinue) { $uu = ConvertTo-EpsTgtPickUntil -Value $until; if (-not $uu.Ok) { return @{ Error = "until: $($uu.Reason)" } } }
                elseif ($until -notmatch '^\d{4}-\d{2}-\d{2}') { return @{ Error = 'until: a date (yyyy-MM-dd)' } }
            }
            $pp = @{ GroupObjectId = "$($b.groupObjectId)"; Add = $add; Remove = $rem; Manual = $true }; if ($until) { $pp.Until = $until }
            return @{ Package = "$($b.package)"; GroupObjectId = "$($b.groupObjectId)"; Need = 'Operator'; Target = "Targeting|members|$($b.groupObjectId)"; Fn = 'Invoke-EpsTgtMembership'
                Params = $pp; Add = $add; Remove = $rem } }
        # 2.1.138 PILOT-MEMBERS-1: the previewed change of ONE EPS pilot group (the people, each with an optional end date, and the mode)
        'pilotmembers' {
            if (-not (& $guid $b.groupObjectId)) { return @{ Error = 'groupObjectId: the EPS pilot group' } }
            if ("$($b.expected)" -notmatch '^[0-9a-f]{16,64}$') { return @{ Error = 'expected: open the preview first (it is checked again before anything is written)' } }
            $pad = @(@($b.add) | Where-Object { $null -ne $_ } | ForEach-Object { @{ User = "$($_.user)".Trim(); Until = "$($_.until)".Trim() } }); $prm = @(& $list $b.remove)
            if ($pad.Count + $prm.Count -gt 500) { return @{ Error = 'add / remove: at most 500 people' } }
            if (@($pad | Where-Object { $_.User -notmatch '^[^@\s/]+@[^@\s/]+$' }).Count) { return @{ Error = 'add: people by their user principal name' } }
            if (@($prm | Where-Object { -not (& $guid $_) }).Count) { return @{ Error = 'remove: people by their object id' } }
            foreach ($x in @($pad | Where-Object { $_.Until })) { $uu = ConvertTo-EpsTgtPickUntil -Value $x.Until; if (-not $uu.Ok) { return @{ Error = "until: $($uu.Reason)" } } }
            if (-not ($pad.Count + $prm.Count) -and $b.fromTag -ne $true) { return @{ Error = 'add, remove or fromTag: nothing to change' } }
            return @{ GroupObjectId = "$($b.groupObjectId)"; Need = 'Operator'; Target = "Targeting|pilot.members|$($b.groupObjectId)"; Fn = 'Invoke-EpsTgtPilotSave'
                Params = @{ GroupObjectId = "$($b.groupObjectId)".ToLowerInvariant(); Add = $pad; Remove = $prm; FromTag = ($b.fromTag -eq $true); Expected = "$($b.expected)" }; Add = @($pad | ForEach-Object { $_.User }); Remove = $prm } }
        'killswitch' {
            if ($PathPackage -ne 'all') { return @{ Error = 'there is one switch for every package: use package all (Stop all writes, Settings > Guards)' } }   # 2.1.148
            if ($b.on -isnot [bool]) { return @{ Error = 'on: true (stop every membership write) or false (allow them again)' } }
            return @{ Package = $(if ($PathPackage -eq 'all') { '' } else { $PathPackage }); Need = 'Operator'; Target = "Targeting|killswitch|$PathPackage"; Fn = 'Set-EpsTgtKillSwitch'
                Params = @{ Scope = $(if ($PathPackage -eq 'all') { 'global' } else { $PathPackage }); On = [bool]$b.on }; On = [bool]$b.on } }
        'settings' {
            if (-not (& $pkgOk $PathPackage)) { return @{ Error = 'the package' } }
            $s = [ordered]@{}
            # 2.1.103 GUARDS-NOT-SWITCHES-1: ONE switch, epsFillsGroups (every package) - the retired switches are refused by name
            foreach ($n in 'mode', 'membershipEnabled', 'linkedGroups', 'secondApprover') { if ($null -ne $b.$n) { return @{ Error = "$($n): retired in 2.1.103 - who fills the groups is chosen in Get Started (true: Entra Policy Suite fills the assigned groups of every package under the guard set; false: Entra dynamic groups fill them)" } } }
            # 2.1.148 LIMITS-GONE-1: the limits, the first-fill review, the group types and the tuning numbers are gone - refused by name, never silently dropped
            foreach ($n in 'stopPercent', 'stopCount', 'massWipePercent', 'stopFloor', 'excludeAddPercent', 'excludeAddAbsolute', 'firstFillReview', 'allowedTypes', 'greenSyncs', 'resumeMaxMinutes', 'partitionAbove', 'epsFillsGroups') { if ($null -ne $b.$n) { return @{ Error = "$($n): gone in 2.1.148 - nothing depends on it any more" } } }
            # review M item 3: every Targeting safety setting is changed here (the generic settings route refuses them); the engine
            # checks each value against the catalog again (Set-EpsTgtPackageSetting)
            if ($null -ne $b.acceptedPrefixes) { $ap0 = @(& $list $b.acceptedPrefixes); if (-not $ap0.Count -or $ap0.Count -gt 10 -or @($ap0 | Where-Object { "$_" -cnotmatch '^[A-Za-z0-9_-]{1,39}[-_]$' }).Count) { return @{ Error = 'acceptedPrefixes: 1 to 10 prefixes, each letters, digits, - or _ ending with - or _ (at most 40)' } }; $s.AcceptedPrefixes = $ap0 }
            if ($null -ne $b.targetPrefix) { if ("$($b.targetPrefix)" -cnotmatch '^[A-Za-z0-9_]{1,39}_$') { return @{ Error = 'targetPrefix: letters, digits and _ ending with _ (at most 40). Use _ instead of - : Intune refuses - in Autopilot profile names, which device groups match on' } }; $s.TargetPrefix = "$($b.targetPrefix)" }
            if ($null -ne $b.managersCreateGroups) { if ($b.managersCreateGroups -isnot [bool]) { return @{ Error = 'managersCreateGroups: true or false' } }; $s.ManagersCreateGroups = [bool]$b.managersCreateGroups }   # 2.1.99
            # 2.1.116 item 33: this tenant's own name tokens ("dimension/value=token; ..." - the engine checks them against the package's values)
            if ($null -ne $b.nameTokens) { $nt0 = "$(@($b.nameTokens) -join '; ')"; if ($nt0.Length -gt 4000 -or $nt0 -match '[\x00-\x09\x0b\x0c\x0e-\x1f"<>]') { return @{ Error = 'nameTokens: dimension/value=token entries, at most 4000 characters' } }; $s.NameTokens = $nt0 }
            if (-not $s.Count) { return @{ Error = 'nothing to change' } }
            return @{ Package = $PathPackage; Need = 'Manager'; Target = "Targeting|settings|$PathPackage"; Fn = 'Set-EpsTgtPackageSetting'; Params = @{ PackageId = $PathPackage; Settings = $s }; Settings = $s } }
        'access' {
            if (-not (& $pkgOk $PathPackage)) { return @{ Error = 'the package' } }
            $raw = @(@($b.managers) | Where-Object { $null -ne $_ })
            if ($raw.Count -gt 200 -or @($raw | Where-Object { "$($_.principal)" -notmatch $(if (& $guid $_.objectId) { '^[^\r\n\t]{1,256}$' } else { '^[^\s]{3,256}$' }) -or "$($_.kind)" -notin 'user', 'group' -or "$($_.role)" -notin 'Viewer', 'Operator', 'Manager' }).Count) { return @{ Error = 'managers: each { principal, kind: user or group, role: Viewer, Operator or Manager }' } }
            $mg = @(foreach ($x in $raw) { [ordered]@{ principal = "$($x.principal)"; objectId = $(if (& $guid $x.objectId) { "$($x.objectId)" }); kind = "$($x.kind)"; role = "$($x.role)" } })
            $ap = @(& $list $b.approvers)
            return @{ Package = $PathPackage; Need = 'Manager'; Target = "Targeting|access|$PathPackage"; Fn = 'Set-EpsTgtPackageAccess'; Params = @{ PackageId = $PathPackage; Managers = $mg; Approvers = $ap }; Managers = $mg } }
        'proposal' {
            if (-not (& $pkgOk $b.package)) { return @{ Error = 'package: the package of the dimension' } }
            if ("$($b.kind)" -notin 'dimension', 'value', 'template') { return @{ Error = 'kind: dimension, value or template' } }
            if ($null -eq $b.change) { return @{ Error = 'change: what to change' } }
            # no '-' in what shapes a name (owner 2026-12-06, Test-EpsTgtNamePart): the separator, the template, a name token, each value's token
            $ch = $b.change; $parts = [System.Collections.Generic.List[object]]::new()
            foreach ($n in 'separator', 'template', 'token', 'nameToken') { $pv = if ($ch -is [System.Collections.IDictionary]) { $ch[$n] } else { $ch.$n }; if ($null -ne $pv -and "$pv" -ne '') { $parts.Add(@("$n", "$pv")) } }
            $vl = if ($ch -is [System.Collections.IDictionary]) { $ch['values'] } else { $ch.values }
            foreach ($v in @($vl | Where-Object { $null -ne $_ })) { foreach ($n in 'token', 'nameToken') { $pv = if ($v -is [System.Collections.IDictionary]) { $v[$n] } else { $v.$n }; if ($null -ne $pv -and "$pv" -ne '') { $parts.Add(@("value $n", "$pv")) } } }
            foreach ($pp in $parts) {
                $np = if (Get-Command Test-EpsTgtNamePart -ErrorAction SilentlyContinue) { Test-EpsTgtNamePart -Text $pp[1] } elseif ($pp[1].Contains('-')) { @{ Ok = $false; Reason = 'Use _ instead of - : Intune refuses - in Autopilot profile names, which device groups match on' } } else { @{ Ok = $true } }
                if (-not $np.Ok) { return @{ Error = "$($pp[0]) '$($pp[1])': $($np.Reason)" } }
            }
            return @{ Package = "$($b.package)"; Need = 'Manager'; Target = "Targeting|proposal|$($b.package)"; Fn = 'New-EpsTgtProposal'; Params = @{ PackageId = "$($b.package)"; Kind = "$($b.kind)"; Change = $b.change } } }
        # ---- 2.1.99: the definitions editor (TGT-DEFINITIONS-EDIT-1 / TGT-RULE-BUILDER-1), group create (TGT-GROUP-CREATE-1),
        # custom packages (TGT-CUSTOM-PACKAGE-1) - each a signed request the engine applies (Principle 0)
        'defsave' {
            if (-not (& $pkgOk $b.package)) { return @{ Error = 'package: the package of the definition' } }
            if ("$($b.mode)" -notin 'new', 'edit', 'duplicate') { return @{ Error = 'mode: new, edit or duplicate' } }
            if ($null -eq $b.definition) { return @{ Error = 'definition: its fields (id, target, role, stage, dims, conditions, groupTypes)' } }
            $dj = ConvertTo-Json -InputObject $b.definition -Depth 20 -Compress
            if ($dj.Length -gt 32000) { return @{ Error = 'definition: at most 32 KB' } }
            if ("$($b.definition.id)" -notmatch '^[A-Za-z0-9][A-Za-z0-9_.\-]{0,199}$') { return @{ Error = 'definition.id: letters, digits, _ . - (at most 200)' } }
            if ("$($b.mode)" -eq 'duplicate' -and "$($b.from)" -notmatch '^[A-Za-z0-9][A-Za-z0-9_.\-]{0,199}$') { return @{ Error = 'from: the definition to copy' } }
            if ("$($b.mode)" -eq 'edit' -and "$($b.version)" -notmatch '^\d{1,9}$') { return @{ Error = 'version: the version you loaded (open the definition again)' } }
            return @{ Package = "$($b.package)"; Need = 'Manager'; Target = "Targeting|definition|$($b.definition.id)"; Fn = 'Save-EpsTgtDefinition'
                Params = @{ PackageId = "$($b.package)"; DefinitionJson = $dj; Mode = "$($b.mode)"; From = "$($b.from)"; Version = "$($b.version)" }; DefinitionJson = $dj } }
        'defremove' {
            if ("$PathId" -notmatch '^[A-Za-z0-9][A-Za-z0-9_.\-]{0,199}$') { return @{ Error = 'the definition' } }
            if (-not (& $pkgOk $b.package)) { return @{ Error = 'package: the package of the definition' } }
            return @{ Package = "$($b.package)"; Need = 'Manager'; Target = "Targeting|definition|$PathId"; Fn = 'Remove-EpsTgtDefinition'; Params = @{ DefinitionId = "$PathId"; Version = "$($b.version)" } } }
        'groupcreate' {
            if (-not (& $pkgOk $b.package)) { return @{ Error = 'package: the package of the definition' } }
            if ("$($b.definitionId)" -notmatch '^[A-Za-z0-9][A-Za-z0-9_.\-]{0,199}$') { return @{ Error = 'definitionId: the definition' } }
            $ty = @(& $list $b.types | Select-Object -Unique)
            if (-not $ty.Count -or @($ty | Where-Object { $_ -notin 'Dynamic', 'Assigned' }).Count) { return @{ Error = 'types: Dynamic and / or Assigned' } }
            if (-not "$($b.expected)") { return @{ Error = 'expected: open the preview first (it is checked again before anything is created)' } }
            return @{ Package = "$($b.package)"; Need = 'Manager'; Target = "Targeting|group.create|$($b.definitionId)"; Fn = 'Invoke-EpsTgtGroupCreate'
                Params = @{ DefinitionId = "$($b.definitionId)"; GroupTypes = $ty; Expected = "$($b.expected)" } } }
        'linksread' {
            # 2.1.161 SWITCH-TRUTH-1 (owner 2026-12-20: "people must have 100% updated view in such a critical move"): the policies of one package and their groups read
            # again now (reads only); force = also when a read ended a moment ago (the end of a switch)
            if ("$($b.package)" -notin 'CA', 'Intune') { return @{ Error = 'package: CA or Intune' } }
            return @{ Package = "$($b.package)"; Need = 'Viewer'; Target = "Targeting|links.read|$($b.package)"; Fn = 'Invoke-EpsTgtLinksRead'; Params = @{ Package = "$($b.package)"; Force = [bool]($b.force -eq $true) } } }
        # 2.1.162 CA-MOVE-1 (DESIGN 24.4): Conditional Access > Move to EPS-assigned groups - 1 to 10 policies, each as the grid showed it (its hash), moved one at
        # a time by the engine; Roll back per policy or the last batch. The CA admin's (the CA package Manager), no longer the SuperAdmin's
        'camove' {
            $pl = @(@($b.policies) | Where-Object { $null -ne $_ })
            if (-not $pl.Count -or $pl.Count -gt 10) { return @{ Error = 'policies: 1 to 10 policies, each { id, expected }' } }
            if (@($pl | Where-Object { -not (& $guid $_.id) -or "$($_.expected)" -notmatch '^[0-9a-f]{64}$' }).Count) { return @{ Error = 'policies: each with its id and expected (the policy as the grid showed it)' } }
            if (@($pl | ForEach-Object { "$($_.id)".ToLowerInvariant() } | Select-Object -Unique).Count -ne $pl.Count) { return @{ Error = 'policies: each policy once' } }
            return @{ Package = 'CA'; Need = 'Manager'; Target = "Targeting|ca.move|$(@($pl | ForEach-Object { "$($_.id)".ToLowerInvariant() }) -join ',')"; Fn = 'Invoke-EpsCaMoveBatch'
                Params = @{ Policies = @($pl | ForEach-Object { [pscustomobject]@{ id = "$($_.id)".ToLowerInvariant(); expected = "$($_.expected)" } }) } } }
        'camoverollback' {
            $ids = @(& $list $b.policyIds | Select-Object -Unique)
            if ($b.last -eq $true) { if ($ids.Count) { return @{ Error = 'policyIds or last, not both' } }; return @{ Package = 'CA'; Need = 'Manager'; Target = 'Targeting|ca.rollback|the last batch'; Fn = 'Invoke-EpsCaMoveRollback'; Params = @{ Last = [switch]$true } } }
            if (-not $ids.Count -or $ids.Count -gt 10 -or @($ids | Where-Object { -not (& $guid $_) }).Count) { return @{ Error = 'policyIds: 1 to 10 policies (their ids), or last: true' } }
            return @{ Package = 'CA'; Need = 'Manager'; Target = "Targeting|ca.rollback|$($ids -join ',')"; Fn = 'Invoke-EpsCaMoveRollback'; Params = @{ PolicyIds = @($ids | ForEach-Object { "$_".ToLowerInvariant() }) } } }
        # 2.1.162 INTUNE-MOVE-1 (DESIGN 24.4 / 24.8 step 5, owner 2026-12-20 "intune person act under intune"): Intune > Move to EPS-assigned groups - 1 to 10 Intune
        # objects, each as the grid showed it (its hash), moved one at a time by the engine; Roll back per object or the last batch; a bulk assign / unassign of more
        # than 10 objects through the same server job. The Intune admin's (the Intune package Manager), never the SuperAdmin's
        'intunemove' {
            $ol = @(@($b.objects) | Where-Object { $null -ne $_ })
            if (-not $ol.Count -or $ol.Count -gt 10) { return @{ Error = 'objects: 1 to 10 Intune objects, each { id, expected }' } }
            if (@($ol | Where-Object { "$($_.id)" -notmatch '^[A-Za-z0-9_.\-]{1,100}$' -or "$($_.expected)" -notmatch '^[0-9a-f]{64}$' }).Count) { return @{ Error = 'objects: each with its id and expected (the object as the grid showed it)' } }
            if (@($ol | ForEach-Object { "$($_.id)".ToLowerInvariant() } | Select-Object -Unique).Count -ne $ol.Count) { return @{ Error = 'objects: each Intune object once' } }
            return @{ Package = 'Intune'; Need = 'Manager'; Target = "Targeting|intune.move|$(@($ol | ForEach-Object { "$($_.id)" }) -join ',')"; Fn = 'Invoke-EpsIntuneMoveBatch'
                Params = @{ Objects = @($ol | ForEach-Object { [pscustomobject]@{ id = "$($_.id)"; expected = "$($_.expected)" } }) } } }
        'intunemoverollback' {
            $ids = @(& $list $b.objectIds | Select-Object -Unique)
            if ($b.last -eq $true) { if ($ids.Count) { return @{ Error = 'objectIds or last, not both' } }; return @{ Package = 'Intune'; Need = 'Manager'; Target = 'Targeting|intune.rollback|the last batch'; Fn = 'Invoke-EpsIntuneMoveRollback'; Params = @{ Last = [switch]$true } } }
            if (-not $ids.Count -or $ids.Count -gt 10 -or @($ids | Where-Object { "$_" -notmatch '^[A-Za-z0-9_.\-]{1,100}$' }).Count) { return @{ Error = 'objectIds: 1 to 10 Intune objects (their ids), or last: true' } }
            return @{ Package = 'Intune'; Need = 'Manager'; Target = "Targeting|intune.rollback|$($ids -join ',')"; Fn = 'Invoke-EpsIntuneMoveRollback'; Params = @{ ObjectIds = @($ids) } } }
        'intuneassignbatch' {
            $ol = @(@($b.objects) | Where-Object { $null -ne $_ })
            if ($ol.Count -lt 1 -or $ol.Count -gt 100) { return @{ Error = 'objects: 1 to 100 Intune objects, each { id, expected }' } }
            if (@($ol | Where-Object { "$($_.id)" -notmatch '^[A-Za-z0-9_.\-]{1,100}$' -or "$($_.expected)" -notmatch '^[0-9a-f]{64}$' }).Count) { return @{ Error = 'objects: each with its id and expected (from the preview)' } }
            if (@($ol | ForEach-Object { "$($_.id)".ToLowerInvariant() } | Select-Object -Unique).Count -ne $ol.Count) { return @{ Error = 'objects: each Intune object once' } }
            $rmg = @(& $list $b.removeGroupObjectIds | Select-Object -Unique)
            if (@($rmg | Where-Object { -not (& $guid $_) }).Count) { return @{ Error = 'removeGroupObjectIds: group object ids' } }
            if ("$($b.groupObjectId)" -and -not (& $guid $b.groupObjectId)) { return @{ Error = 'groupObjectId: the group to assign' } }
            if (-not "$($b.groupObjectId)" -and -not $rmg.Count) { return @{ Error = 'groupObjectId or removeGroupObjectIds: something to assign or unassign' } }
            $sl = "$($b.slot)".ToLowerInvariant(); if (-not $sl) { $sl = 'include' }; if ($sl -notin 'include', 'exclude') { return @{ Error = 'slot: Include or Exclude' } }
            if ("$($b.filterMode)" -and "$($b.filterMode)".ToLowerInvariant() -notin 'include', 'exclude') { return @{ Error = 'filterMode: include or exclude' } }
            if ("$($b.intent)" -and "$($b.intent)" -notin 'required', 'available', 'uninstall', 'availableWithoutEnrollment') { return @{ Error = 'intent: required, available or uninstall' } }
            if ($b.newFilter) { return @{ Error = 'a new assignment filter is made with fewer objects - pick an existing filter' } }
            $ap = @{ Objects = @($ol | ForEach-Object { [pscustomobject]@{ id = "$($_.id)"; expected = "$($_.expected)" } }); GroupObjectId = "$($b.groupObjectId)".ToLowerInvariant(); Slot = $sl; FilterId = "$($b.filterId)"; FilterMode = "$($b.filterMode)".ToLowerInvariant(); Intent = "$($b.intent)"; RemoveGroupIds = @($rmg) }
            if ($b.removeAll -eq $true) { $ap.AllowNone = [switch]$true }
            return @{ Package = 'Intune'; Need = 'Manager'; GroupObjectIds = @(@(if ("$($b.groupObjectId)") { "$($b.groupObjectId)" }) + $rmg); Target = "Targeting|intune.assign|$($ol.Count) objects"; Fn = 'Invoke-EpsIntuneAssignBatch'; Params = $ap } }
        'groupprepare' {
            # 2.1.148: the missing groups of a package in ONE request; each is checked by the create itself and made under the name the person saw
            if ("$($b.package)" -notin 'CA', 'Intune') { return @{ Error = 'package: CA or Intune' } }
            $gl = @($b.groups | Where-Object { $_ }); if (-not $gl.Count -or $gl.Count -gt 200) { return @{ Error = 'groups: 1 to 200 groups, each with definitionId, type and name' } }
            foreach ($x in $gl) { if ("$($x.definitionId)" -notmatch '^[A-Za-z0-9][A-Za-z0-9_.\-]{0,199}$' -or "$($x.type)" -notin 'Dynamic', 'Assigned' -or "$($x.name)" -notmatch '^[A-Za-z0-9_.\- ]{1,256}$') { return @{ Error = 'groups: each with its definitionId, type (Dynamic or Assigned) and name' } } }
            return @{ Package = "$($b.package)"; Need = 'Manager'; Target = "Targeting|group.create|$($gl.Count) groups of $($b.package)"; Fn = 'Invoke-EpsTgtGroupPrepare'; Params = @{ PackageId = "$($b.package)"; Groups = @($gl | ForEach-Object { @{ DefinitionId = "$($_.definitionId)"; Type = "$($_.type)"; Name = "$($_.name)" } }) } } }
        'pkgsave' {
            if ($null -eq $b.spec) { return @{ Error = 'spec: the package (id, name, purpose, prefix, separator, template, dimensions, allowedGroupTypes)' } }
            if ("$($b.spec.id)" -notmatch '^[A-Za-z][A-Za-z0-9]{1,39}$') { return @{ Error = 'spec.id: a letter, then letters and digits (2 to 40)' } }
            if ("$($b.mode)" -notin 'new', 'edit') { return @{ Error = 'mode: new or edit' } }
            foreach ($n0 in 'prefix', 'separator', 'template') { $pv0 = "$($b.spec.$n0)"; if ($pv0.Contains('-')) { return @{ Error = "spec.$($n0) '$pv0': Use _ instead of - : Intune refuses - in Autopilot profile names, which device groups match on" } } }
            $sj = ConvertTo-Json -InputObject $b.spec -Depth 20 -Compress
            if ($sj.Length -gt 32000) { return @{ Error = 'spec: at most 32 KB' } }
            return @{ Package = "$($b.spec.id)"; Need = 'Manager'; Target = "Targeting|package|$($b.spec.id)"; Fn = 'Save-EpsTgtCustomPackage'; Params = @{ SpecJson = $sj; Mode = "$($b.mode)"; ContentVersion = "$($b.contentVersion)" } } }
        'pkgremove' {
            if (-not (& $pkgOk $PathPackage) -or $PathPackage -in 'CA', 'Intune') { return @{ Error = 'the custom package' } }
            return @{ Package = $PathPackage; Need = 'Manager'; Target = "Targeting|package|$PathPackage"; Fn = 'Remove-EpsTgtCustomPackage'; Params = @{ PackageId = $PathPackage } } }
        # ---- 2.1.103 GROUPS-MENU-1 (owner 2026-12-05: "i need gui to deploy, manage, delete, pau, etc" / "multi select"),
        # TARGETING-PREFIX-MIGRATE (owner 2026-12-06: "i want to mirate from entra-ca- to eps-entra-ca-") and MOVE-OFF-DYNAMIC-1
        # (owner 2026-12-07): each a signed request the engine applies after its plan (-Expected), many groups at once
        { $_ -in 'groupdelete', 'grouppause', 'movetwins', 'movemigrate', 'moveverify', 'moveback' } {
            $ids = @(& $list $b.groupObjectIds | Select-Object -Unique)
            if (-not $ids.Count -or $ids.Count -gt 50 -or @($ids | Where-Object { -not (& $guid $_) }).Count) { return @{ Error = 'groupObjectIds: 1 to 50 groups (their object ids)' } }
            if ($Kind -ne 'moveverify' -and -not "$($b.expected)") { return @{ Error = 'expected: open the plan first (it is checked again before anything changes)' } }
            switch ($Kind) {
                'groupdelete' {
                    if (-not "$($b.confirm)".Trim()) { return @{ Error = 'confirm: type what the plan asks for (one group: its name; several: the words the plan shows)' } }
                    # review round 1 (LOW 7): confirmTotal = the whole selection of a plan sent in parts (the person typed "delete <it> groups")
                    $gp = @{ GroupObjectIds = $ids; Confirm = "$($b.confirm)".Trim(); Expected = "$($b.expected)" }; if ("$($b.confirmTotal)" -match '^\d{1,6}$' -and [int]"$($b.confirmTotal)" -gt $ids.Count) { $gp.ConfirmTotal = [int]"$($b.confirmTotal)" }
                    return @{ Need = 'Manager'; GroupObjectIds = $ids; Target = "Targeting|group.delete|$($ids -join ',')"; Fn = 'Invoke-EpsTgtGroupDelete'; Params = $gp } }
                'grouppause' {
                    if ("$($b.state)" -notin 'Paused', 'On') { return @{ Error = 'state: Paused (stop filling / pause the rule) or On (resume)' } }
                    return @{ Need = 'Manager'; GroupObjectIds = $ids; Target = "Targeting|group.pause|$($ids -join ',')"; Fn = 'Invoke-EpsTgtGroupPause'
                        Params = @{ GroupObjectIds = $ids; State = "$($b.state)"; Expected = "$($b.expected)"; RequireUnused = [bool]($b.move -eq $true) } } }
                # 2.1.111: the audit target in words (the names of the groups made are in the row's change: "Twin groups created: <names>")
                'movetwins' { return @{ Need = 'Manager'; GroupObjectIds = $ids; Target = "Targeting|twin groups|$($ids.Count) Entra dynamic group(s)"; Fn = 'Invoke-EpsTgtMoveTwins'; Params = @{ GroupObjectIds = $ids; Expected = "$($b.expected)" } } }
                'movemigrate' {
                    # CA-MOVE-ACTION-1 (2.1.110): policyId = only that Conditional Access policy's slots of the groups move ("Use EPS groups ...")
                    # MIGRATE-PER-POLICY-ONLY-1 (2.1.116, owner 2026-12-09: "it will alwats be per policy"): policyId is required - no bulk migrate
                    if (-not (& $guid $b.policyId)) { return @{ Error = 'policyId: the Conditional Access policy or Intune object (its id) - a move to the EPS-assigned groups is per policy' } }
                    $mp = @{ GroupObjectIds = $ids; Expected = "$($b.expected)"; PolicyId = "$($b.policyId)".ToLowerInvariant() }
                    # 2.1.111 CA-USE-EPS-GROUPS-1: targetKind Intune = policyId is an Intune object (only its slots)
                    if ($null -ne $b.targetKind -and "$($b.targetKind)" -ne '' -and "$($b.targetKind)" -notin 'CA', 'Intune') { return @{ Error = 'targetKind: CA or Intune' } }
                    if ($b.packageSwitch -eq $true) { $mp.PackageSwitch = $true }   # 2.1.150 review A1: only the Groups page's switch of the package
                    # 2.1.162 CA-MOVE-1 (DESIGN 24.7): the Groups page's package-wide switch is gone for Conditional Access - policies are moved under Conditional Access
                    if ($b.packageSwitch -eq $true -and "$($b.targetKind)" -ne 'Intune') { return @{ Error = 'Policies are moved under Conditional Access > Move to EPS-assigned groups' } }
                    # 2.1.162 INTUNE-MOVE-1 (DESIGN 24.7 / 24.8 step 5): and for Intune - Intune objects are moved under Intune > Move to EPS-assigned groups
                    if ($b.packageSwitch -eq $true) { return @{ Error = 'Intune objects are moved under Intune > Move to EPS-assigned groups' } }
                    $pk0 = if ($b.packageSwitch -eq $true) { Get-EpsWebTgtSwitchPick $b.pick }; if ($pk0 -is [string]) { return @{ Error = $pk0 } }   # 2.1.161 review: at most 10 per click
                    if ("$($b.targetKind)" -eq 'Intune') { if (-not $mp.PolicyId) { return @{ Error = 'policyId: the Intune object (its id)' } }; $mp.TargetKind = 'Intune'; if ($b.grant -eq $true) { $mp.Grant = $true } }
                    return @{ Need = 'Manager'; GroupObjectIds = $ids; Pick = $pk0; Target = "Targeting|move.migrate|$($ids -join ',')$(if ($mp.PolicyId) { "|$(if ($mp.TargetKind) { 'intune' } else { 'policy' }) $($mp.PolicyId)" })"; Fn = 'Invoke-EpsTgtMoveMigrate'; Params = $mp } }
                'moveback' {
                    # 2.1.111 CA-USE-EPS-GROUPS-1: "Use Entra dynamic groups ..." - ONE Conditional Access policy or Intune object back on its Dynamic groups
                    if (-not (& $guid $b.policyId)) { return @{ Error = 'policyId: the Conditional Access policy or Intune object (its id)' } }
                    if ("$($b.targetKind)" -notin '', 'CA', 'Intune') { return @{ Error = 'targetKind: CA or Intune' } }
                    $tk0 = if ("$($b.targetKind)" -eq 'Intune') { 'Intune' } else { 'CA' }
                    if ($b.packageSwitch -eq $true -and $tk0 -eq 'CA') { return @{ Error = 'Policies are moved under Conditional Access > Move to EPS-assigned groups' } }   # 2.1.162 CA-MOVE-1
                    if ($b.packageSwitch -eq $true) { return @{ Error = 'Intune objects are moved under Intune > Move to EPS-assigned groups' } }   # 2.1.162 INTUNE-MOVE-1
                    $bp = @{ GroupObjectIds = $ids; Expected = "$($b.expected)"; PolicyId = "$($b.policyId)".ToLowerInvariant(); TargetKind = $tk0 }; if ($tk0 -eq 'Intune' -and $b.grant -eq $true) { $bp.Grant = $true }; if ($b.packageSwitch -eq $true) { $bp.PackageSwitch = $true }
                    $pk0 = if ($b.packageSwitch -eq $true) { Get-EpsWebTgtSwitchPick $b.pick }; if ($pk0 -is [string]) { return @{ Error = $pk0 } }   # 2.1.161 review: at most 10 per click
                    return @{ Need = 'Manager'; GroupObjectIds = $ids; Pick = $pk0; Target = "Targeting|move.back|$($ids -join ',')|$($tk0.ToLowerInvariant()) $("$($b.policyId)".ToLowerInvariant())"; Fn = 'Invoke-EpsTgtMoveBack'; Params = $bp } }
                'moveverify' { return @{ Need = 'Operator'; GroupObjectIds = $ids; Target = "Targeting|move.verify|$($ids -join ',')"; Fn = 'Invoke-EpsTgtMoveVerify'; Params = @{ GroupObjectIds = $ids } } }
            }
        }
        'moveaccept' {
            if (-not (& $guid $b.groupObjectId)) { return @{ Error = 'groupObjectId: the Entra dynamic group whose differences you accept' } }
            if ("$($b.expected)" -notmatch '^[0-9a-f]{16,64}$') { return @{ Error = 'expected: the differences you looked at (from the verify)' } }
            return @{ Need = 'Manager'; GroupObjectIds = @("$($b.groupObjectId)"); Target = "Targeting|move.accept|$($b.groupObjectId)"; Fn = 'Set-EpsTgtMoveAccept'; Params = @{ GroupObjectId = "$($b.groupObjectId)"; Expected = "$($b.expected)" } } }
        'movepicks' {
            if (-not (& $guid $b.groupObjectId)) { return @{ Error = 'groupObjectId: the EPS-assigned group whose people added by hand you accept' } }
            if ("$($b.expected)" -notmatch '^[0-9a-f]{16,64}$') { return @{ Error = 'expected: the people you looked at (from the plan)' } }
            # 2.1.162 GROUP-PAIRS-1 (DESIGN 24.2 / 24.10): "Accept as added by hand" on Group pairs, with an optional end date - the same record, the one model
            $pp = @{ GroupObjectId = "$($b.groupObjectId)"; Expected = "$($b.expected)" }
            $until = "$($b.until)".Trim()
            if ($until) {
                if (Get-Command ConvertTo-EpsTgtPickUntil -ErrorAction SilentlyContinue) { $uu = ConvertTo-EpsTgtPickUntil -Value $until; if (-not $uu.Ok) { return @{ Error = "until: $($uu.Reason)" } } }
                elseif ($until -notmatch '^\d{4}-\d{2}-\d{2}') { return @{ Error = 'until: a date (yyyy-MM-dd)' } }
                $pp.Until = $until
            }
            return @{ Need = 'Manager'; GroupObjectIds = @("$($b.groupObjectId)"); Target = "Targeting|move.acceptpicks|$($b.groupObjectId)"; Fn = 'Set-EpsTgtMovePicksAccept'; Params = $pp } }
        'shadowend' {
            # 2.1.162 GROUP-PAIRS-1 (DESIGN 24.4 "or until the admin ends it"): the watch of ONE moved pair ends now; the Manager of the package the pair's group
            # belongs to (owner 2026-12-20 "intune person act under intune": an Intune pair is ended by the Intune package Manager, a CA pair by the CA one)
            if (-not (& $guid $b.oldGroupId) -or -not (& $guid $b.newGroupId)) { return @{ Error = 'oldGroupId and newGroupId: the two groups of the pair' } }
            return @{ Need = 'Manager'; GroupObjectIds = @("$($b.newGroupId)".ToLowerInvariant()); Target = "Targeting|pairs.shadow|$("$($b.oldGroupId)".ToLowerInvariant())"; Fn = 'Stop-EpsGroupPairShadow'
                Params = @{ OldGroupId = "$($b.oldGroupId)".ToLowerInvariant(); NewGroupId = "$($b.newGroupId)".ToLowerInvariant() } } }
        'grouprename' {
            if (-not (& $pkgOk $PathPackage)) { return @{ Error = 'the package' } }
            $ids = @(& $list $b.groupObjectIds | Select-Object -Unique)
            if ($ids.Count -gt 200 -or @($ids | Where-Object { -not (& $guid $_) }).Count) { return @{ Error = 'groupObjectIds: up to 200 groups (their object ids), none = every group the plan can rename' } }
            if (-not "$($b.expected)") { return @{ Error = 'expected: open the rename plan first (it is checked again before anything is renamed)' } }
            return @{ Package = $PathPackage; Need = 'Manager'; Target = "Targeting|group.rename|$PathPackage"; Fn = 'Invoke-EpsTgtGroupRename'; Params = @{ PackageId = $PathPackage; GroupObjectIds = $ids; Expected = "$($b.expected)" } } }
        'nameorder' {
            $ids = @(& $list $b.groupObjectIds | Select-Object -Unique)
            if (-not $ids.Count -or $ids.Count -gt 25 -or @($ids | Where-Object { -not (& $guid $_) }).Count) { return @{ Error = 'groupObjectIds: 1 to 25 groups (their object ids), as the list gives them' } }
            if ("$($b.expected)" -notmatch '^[0-9a-f]{16,64}$') { return @{ Error = 'expected: from the list of the new names' } }
            $np = @{ GroupObjectIds = $ids; Expected = "$($b.expected)" }; if ($b.back -eq $true) { $np.Back = [switch]$true }
            return @{ Package = 'CA'; Need = 'Manager'; Target = "Targeting|group.rename|CA ($($ids.Count) groups)"; Fn = 'Invoke-EpsTgtOrderRename'; Params = $np } }
        # ---- 2.1.110 TGT-UNUSED-DELETE-1 (not linked: delete, restore) and TGT-USED-IS-MANAGED-1 (rename to the standard name)
        'unlinkeddelete' {
            $ids = @(& $list $b.groupObjectIds | Select-Object -Unique)
            if (-not $ids.Count -or $ids.Count -gt 50 -or @($ids | Where-Object { -not (& $guid $_) }).Count) { return @{ Error = 'groupObjectIds: 1 to 50 groups (their object ids)' } }
            if (-not "$($b.expected)") { return @{ Error = 'expected: open the plan first (it is checked again before anything changes)' } }
            if (-not "$($b.confirm)".Trim()) { return @{ Error = 'confirm: type what the plan asks for (one group: its name; several: the words the plan shows)' } }
            $up = @{ GroupObjectIds = $ids; Confirm = "$($b.confirm)".Trim(); Expected = "$($b.expected)" }; if ("$($b.confirmTotal)" -match '^\d{1,6}$' -and [int]"$($b.confirmTotal)" -gt $ids.Count) { $up.ConfirmTotal = [int]"$($b.confirmTotal)" }   # review round 1 (LOW 7)
            return @{ Need = 'Manager'; GroupObjectIds = $ids; Target = "Targeting|group.deleteunlinked|$($ids -join ',')"; Fn = 'Invoke-EpsTgtUnlinkedDelete'; Params = $up } }
        'grouprestore' {
            if ("$PathId" -notmatch '^\d{1,9}$') { return @{ Error = 'the deleted group' } }
            if (-not "$($b.expected)") { return @{ Error = 'expected: open the plan first (it is checked again before anything changes)' } }
            return @{ Package = ''; Need = 'Manager'; Target = "Targeting|group.restore|$PathId"; Fn = 'Invoke-EpsTgtGroupRestore'; Params = @{ DeletedId = "$PathId"; Expected = "$($b.expected)" } } }
        'groupstdname' {
            if (-not (& $guid $b.groupObjectId)) { return @{ Error = 'groupObjectId: the group' } }
            if ($b.newName -and "$($b.newName)" -notmatch '^[^\r\n\t]{1,256}$') { return @{ Error = 'newName: at most 256 characters on one line' } }
            if (-not "$($b.expected)") { return @{ Error = 'expected: open the plan first (it is checked again before anything changes)' } }
            return @{ Need = 'Manager'; GroupObjectIds = @("$($b.groupObjectId)"); Target = "Targeting|group.standardname|$($b.groupObjectId)"; Fn = 'Invoke-EpsTgtGroupStandardRename'
                Params = @{ GroupObjectId = "$($b.groupObjectId)"; NewName = "$($b.newName)".Trim(); Expected = "$($b.expected)" } } }
        { $_ -in 'approve', 'reject' } {
            if ("$PathId" -notmatch '^\d{1,9}$') { return @{ Error = 'the proposal' } }
            return @{ Package = ''; Need = 'Viewer'; Target = "Targeting|proposal|$PathId"; Fn = 'Invoke-EpsTgtProposal'; Params = @{ ProposalId = "$PathId"; Decision = $(if ($Kind -eq 'approve') { 'Approve' } else { 'Reject' }) } } }
        'membersundo' {
            # 2.1.103 GUARDS-NOT-SWITCHES-1 (e): undo ONE run's applied membership writes (a SuperAdmin; the engine applies it)
            if (-not (& $guid $PathId)) { return @{ Error = 'the run' } }
            return @{ Package = ''; Need = 'Viewer'; Target = "Targeting|members.undo|$PathId"; Fn = 'Undo-EpsTgtMemberRun'; Params = @{ RunId = "$PathId" } } }
        'release' {
            if ("$PathId" -notmatch '^\d{1,18}$') { return @{ Error = 'the stop' } }
            # WRITE releases only after the impact preview: the preview's value (stop:<id>) is the proof it was seen
            return @{ Package = ''; Need = 'Viewer'; Target = "Targeting|stop|$PathId"; Fn = 'Clear-EpsTgtStop'; Params = @{ StopId = "$PathId"; PreviewSeen = ("$($b.expected)" -eq "stop:$PathId") } } }
        'releasemany' {
            # 2.1.111 GUARD-RELEASE-MANY-1 (owner 2026-12-09: "how can i release all guards in one go"): at most 50 stops in ONE signed
            # request; each is released exactly as the single path does (Clear-EpsTgtStop, audited per stop). The preview's value
            # ("stops:<the ids, comma separated>") is the proof it was seen, as "stop:<id>" is for one stop
            $ids = @(@($b.stopIds) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
            if (-not $ids.Count -or $ids.Count -gt 50 -or @($ids | Where-Object { $_ -notmatch '^\d{1,18}$' }).Count -or @($ids | Select-Object -Unique).Count -ne $ids.Count) { return @{ Error = 'stopIds: 1 to 50 different stops' } }
            return @{ Package = ''; Need = 'Viewer'; Target = "Targeting|stops|$($ids -join ',')"; Fn = 'Clear-EpsTgtStops'; StopIds = $ids; Params = @{ StopIds = $ids; PreviewSeen = ("$($b.expected)" -eq "stops:$($ids -join ',')") } } }
        default { return @{ Error = "unknown change '$Kind'" } }
    }
}
function Test-EpsWebTgtChange {
    # the click AND the engine (35c): the input, the package role, and the self rules of 35(e)/(h) - $null = it may be sent
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][string]$Kind, $Match)
    $in = Get-EpsWebTgtInput -Kind $Kind -Body $Context.Body -PathPackage "$($Match['pkg'])" -PathId "$($Match['id'])"
    if ($in.Error) { return New-EpsWebResponse -Status 400 -Body @{ error = "$($in.Error)" } -Audit @{ Target = "Targeting|$Kind"; Outcome = 'refused'; OutcomeText = "$($in.Error)" } }
    $no = { param($s, $t) New-EpsWebResponse -Status $s -Body @{ error = $t } -Audit @{ Target = $in.Target; Outcome = 'refused'; OutcomeText = $t } }
    # 2.1.157 (API review): the grant of a sign-in methods change belongs to the Conditional Access package, not to Intune's
    if ($Kind -eq 'intunegrant') {
        $tt0 = try { "$(Invoke-EpsSql -ConnectionString $Context.Ctx.ConnectionString -Scalar -Parameters @{ i = [long]"$($in.Params.SwitchId)" } -Query 'SELECT TargetType FROM eps.TgtSwitch WHERE SwitchId = @i')" } catch { return & $no 409 'the change could not be read just now - try again' }
        if ($tt0 -in 'authRegTap', 'authRegTapBreakGlass', 'authRegistration') { $in.Package = 'CA' }
        # 2.1.158: the right to run scripts is recorded for at most 60 minutes (the engine refuses more again, Add-EpsTgtWriteGrant)
        if ([int]$in.Params.Minutes -gt 60 -and $script:EpsTgtIntuneCollections -and "$($script:EpsTgtIntuneCollections[$tt0].Right)" -eq 'DeviceManagementScripts.ReadWrite.All') { return & $no 400 'minutes: at most 60 for the right to run scripts (DeviceManagementScripts.ReadWrite.All)' }
    }
    # 2.1.111 review A L1: a stage move / an unassign of an Intune object is a SuperAdmin's (the same as Use EPS groups)
    if ($Kind -eq 'intuneassign' -and $in.StageChange -and $Context.Role -ne 'SuperAdmin') { return & $no 403 'moving an Intune object between stages or unassigning a group needs the Entra Policy Suite SuperAdmin role' }
    # 2.1.111 review A re-check: rolling an Intune change back is a SuperAdmin's too (the route is SuperAdmin; at the click and in the engine)
    # 2.1.162 review A H1 / B M1: a bulk assign / unassign of Intune objects is not a move - its per-change grant is a SuperAdmin's, as for one object, so the click is too
    if ($Kind -eq 'intuneassignbatch' -and $Context.Role -ne 'SuperAdmin') { return & $no 403 'assigning or unassigning a group on many Intune objects at once needs the Entra Policy Suite SuperAdmin role' }
    if ($Kind -eq 'intunerollback' -and $Context.Role -ne 'SuperAdmin') { return & $no 403 'rolling back a change of an Intune object needs the Entra Policy Suite SuperAdmin role' }
    if ($Kind -eq 'ardeploy' -and $Context.Role -ne 'SuperAdmin') { return & $no 403 'applying the EPS authentication settings needs the Entra Policy Suite SuperAdmin role' }   # 2.1.152 AUTHREG-1
    if ($Kind -in 'arwstart', 'arwend', 'arwgroups', 'arwhelp' -and $Context.Role -ne 'SuperAdmin') { return & $no 403 'starting or ending a registration wave, creating registration-based groups and taking a person back to MFA need the Entra Policy Suite SuperAdmin role' }   # 2.1.153 AUTHREG-WAVES-1
    if ($Kind -eq 'arwsave' -and "$($Context.Body.startAt)".Trim() -and $Context.Role -ne 'SuperAdmin') { return & $no 403 'setting a start date needs the Entra Policy Suite SuperAdmin role (the wave then starts by itself at that date)' }   # 2.1.154 review A D3
    if ($Kind -eq 'killswitch' -and -not $in.On -and $Context.Role -ne 'SuperAdmin') { return & $no 403 'switching the stop off again needs a SuperAdmin' }
    # D-8 (2.1.96): "Stop writes in every package" = an Admin who is at least Operator in EVERY package
    if ($Kind -eq 'killswitch' -and $in.On -and "$($Match['pkg'])" -eq 'all' -and $Context.Role -ne 'SuperAdmin') {
        foreach ($pk0 in @(Get-EpsWebTgtPackageIds -Context $Context)) { $r0 = Test-EpsWebTgtNeed -Context $Context -PackageId $pk0 -Need 'Operator' -Target $in.Target; if ($r0) { return $r0 } }
    }
    if ($Kind -eq 'intunegrant' -and $Context.Role -ne 'SuperAdmin') { return & $no 403 'only a SuperAdmin records an Intune write grant' }
    if ($Kind -eq 'ibdeploy' -and $Context.Role -ne 'SuperAdmin') { return & $no 403 'deploying the Intune baseline needs the Entra Policy Suite SuperAdmin role' }   # 2.1.152 INTUNE-BASELINE-1
    # 2.1.99: a group create writes the tenant - behind no setting (2.1.148, owner 2026-12-17), only who may create it (a SuperAdmin,
    # or a package Manager when the package allows it); a custom package is Pro and a SuperAdmin's - at the click and in the engine
    if ($Kind -in 'groupcreate', 'groupprepare') {
        if ($Context.Role -ne 'SuperAdmin' -and "$(Get-EpsSetting -ConnectionString $Context.Ctx.ConnectionString -Name 'Targeting.GroupCreate.Managers.CA' -Default 'false')" -ne 'true') { return & $no 403 'creating groups needs the Entra Policy Suite SuperAdmin role (a package Manager may when the package allows it: Package settings > Managers may create groups)' }
    }
    if ($Kind -in 'pkgsave', 'pkgremove' -and $Context.Role -ne 'SuperAdmin') { return & $no 403 'a SuperAdmin makes, changes and removes a custom package' }
    if ($Kind -eq 'pkgsave') {
        # 2.1.142 PUB-6 point 4: the licence check is the Pro package's (Test-EpsTgtCustomPackageAllowed); without it: refused
        $pg0 = Invoke-EpsWebTgt 'Test-EpsTgtCustomPackageAllowed' @{ ConnectionString = $Context.Ctx.ConnectionString }
        if (-not $pg0.Ready) { return & $no 403 'custom packages are a Pro feature' }
        if ($pg0.Value) { return & $no 403 "$($pg0.Value)" }
    }
    if ($Kind -eq 'defsave') {
        # the definition's own checks at the click (the engine checks them again): a refused save writes no request
        $pl0 = (Invoke-EpsWebTgt 'Get-EpsTgtDefinitionSavePlan' @{ ConnectionString = $Context.Ctx.ConnectionString; PackageId = $in.Package; DefinitionJson = $in.DefinitionJson; Mode = "$($Context.Body.mode)"; From = "$($Context.Body.from)"; NoPreview = [switch]$true }).Value
        if ($pl0 -and -not $pl0.Ok) { return & $no 409 "$(@($pl0.Reasons) -join '; ')" }
    }
    if ($Kind -eq 'access') {
        # 2.1.96 B-M3: the dialog sends its FULL list (the caller's own row too, unchanged) - refused only when the caller's OWN
        # role (or second-approver mark) in the package would differ from what is stored: added, changed or removed
        $meId = "$($Context.Caller.identity)".ToLowerInvariant(); $meOid = "$($Context.Caller.objectId)".ToLowerInvariant()
        $isMe = { param($p, $o) ("$p".ToLowerInvariant() -eq $meId -and $meId) -or ($o -and "$o".ToLowerInvariant() -eq $meOid -and $meOid) }
        $mine = @($in.Managers | Where-Object { "$($_.kind)" -ne 'group' -and (& $isMe $_.principal $_.objectId) })
        $stored = @(ConvertTo-EpsWebTgtList (Invoke-EpsWebTgt 'Get-EpsTgtPackageGrants' @{ ConnectionString = $Context.Ctx.ConnectionString; PackageIds = @($in.Package) }).Value | Where-Object { "$($_.PrincipalKind)" -ne 'group' -and (& $isMe $_.DisplayName $_.PrincipalId) })
        $roleNow = if ($stored.Count) { "$($stored[0].Role)" } else { 'None' }; $roleNew = if ($mine.Count) { "$($mine[0].role)" } else { 'None' }
        $apList = @(@($in.Params.Approvers) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
        $apNow = [bool]($stored.Count -and [bool]$stored[0].CanApprove); $apNew = [bool]($mine.Count -and $roleNew -eq 'Manager' -and ($apList -contains $meId -or ($meOid -and $apList -contains $meOid)))
        if ($mine.Count -gt 1 -or $roleNow -ne $roleNew -or $apNow -ne $apNew) { return & $no 409 "nobody grants or changes their own role in a package - another SuperAdmin does (yours: $roleNow$(if ($apNow) { ', approves' }))" }
    }
    if ($Kind -in 'members', 'pilotmembers') {
        $g = (Invoke-EpsWebTgt 'Get-EpsTgtGroup' @{ ConnectionString = $Context.Ctx.ConnectionString; ObjectId = $in.GroupObjectId }).Value
        $gr = "$(Get-EpsWebTgtField (Get-EpsWebTgtField $g 'Group') 'role')$(Get-EpsWebTgtField $g 'role')"
        # review M item 4: an Exclude LINK (CA or Intune) makes it an exclude group whatever its name; the break-glass group is a SuperAdmin's
        $pt = (Invoke-EpsWebTgt 'Get-EpsTgtGroupProtection' @{ ConnectionString = $Context.Ctx.ConnectionString; GroupObjectId = $in.GroupObjectId }).Value
        if ($pt -and (Get-EpsWebTgtField $pt 'Exclude')) { $gr = "$gr Exclude" }
        if ($pt -and (Get-EpsWebTgtField $pt 'BreakGlass') -and $Context.Role -ne 'SuperAdmin') { return & $no 403 'changing the members of the break-glass group needs a SuperAdmin' }
        $me = "$($Context.Caller.identity)".ToLowerInvariant()
        if ($gr -match 'Exclu' -and $Context.Role -ne 'SuperAdmin') { return & $no 403 'changing the members of an exclude group needs a SuperAdmin' }
        if ($gr -match 'Exclu' -and @($in.Add | Where-Object { "$_".ToLowerInvariant() -eq $me }).Count) { return & $no 409 'nobody adds themselves to an exclude group' }
        if ($gr -notmatch 'Exclu' -and @($in.Remove | Where-Object { "$_".ToLowerInvariant() -in @($me, "$($Context.Caller.objectId)".ToLowerInvariant() | Where-Object { $_ }) }).Count) { return & $no 409 'nobody removes themselves from an include group' }
    }
    # 2.1.103 GROUPS-MENU-1 / MOVE-OFF-DYNAMIC-1: a change of many groups needs the role in EVERY group's package(s); delete,
    # rename, migrate and its way back are a SuperAdmin's (the CA rule: a person's click as SuperAdmin) - at the click and in the engine
    if ($Kind -in 'groupdelete', 'grouprename', 'nameorder', 'movemigrate', 'moveback' -and $Context.Role -ne 'SuperAdmin') { return & $no 403 "$(switch ($Kind) { 'groupdelete' { 'deleting a group' } 'grouprename' { 'renaming groups to the target prefix' } 'nameorder' { 'renaming groups' } 'movemigrate' { 'moving Conditional Access policies and Intune assignments to the EPS-assigned groups' } default { 'switching a policy back to the Entra dynamic groups' } }) needs the Entra Policy Suite SuperAdmin role" }
    # 2.1.161 review (NO-BIG-BANG-1, the page's PICK_MAX): a switch of the whole package moves at most $script:EpsTgtPickMax policies / Intune objects per click -
    # each one is its own request carrying the click's id; at the click, an 11th request of the same click is refused (the engine checks the count it carries).
    # (review N2: every status is named, so IX_JobRequest_Status (Status, Job, RequestedAtUtc) seeks instead of scanning the table)
    if ($Kind -in 'movemigrate', 'moveback' -and $in.Pick -and -not $Context.Ctx.Engine) {
        $sent = [int]"$(Invoke-EpsSql -ConnectionString $Context.Ctx.ConnectionString -Scalar -Parameters @{ p = "$($in.Pick.Id)" } -Query 'SELECT COUNT(*) FROM eps.JobRequest WHERE Status IN (N''Pending'', N''Dispatched'', N''Running'', N''Done'', N''Failed'', N''Refused'', N''Cancelled'', N''Held'') AND Job = N''Config'' AND RequestedAtUtc > DATEADD(HOUR, -12, SYSUTCDATETIME()) AND ISJSON(Scope) = 1 AND LOWER(JSON_VALUE(Scope, ''$.body.pick.id'')) = @p')"
        if ($sent -ge [math]::Min([int]$in.Pick.N, $script:EpsTgtPickMax)) { return & $no 409 "At most $($script:EpsTgtPickMax) policies or Intune objects are moved per click, and this click has sent its $([math]::Min([int]$in.Pick.N, $script:EpsTgtPickMax)) already. Look at the list again, then pick the next ones." }
    }
    # 2.1.110: the not-linked delete, a restore and the standard name are a SuperAdmin's (at the click and in the engine)
    if ($Kind -in 'unlinkeddelete', 'grouprestore', 'groupstdname' -and $Context.Role -ne 'SuperAdmin') { return & $no 403 "$(switch ($Kind) { 'unlinkeddelete' { 'deleting a group' } 'grouprestore' { 'restoring a deleted group' } default { 'renaming a group to the standard name' } }) needs the Entra Policy Suite SuperAdmin role" }
    if ($Kind -in 'groupdelete', 'unlinkeddelete') {
        $ids0 = @($in.GroupObjectIds); $nm0 = (Invoke-EpsWebTgt 'Get-EpsTgtWebGroupNames' @{ ConnectionString = $Context.Ctx.ConnectionString; GroupIds = $ids0 }).Value; if (-not $nm0) { $nm0 = @{} }
        $want0 = (Invoke-EpsWebTgt 'Get-EpsTgtDeleteConfirmText' @{ Names = @($ids0 | ForEach-Object { "$($nm0["$_".ToLowerInvariant()].Name)" }) }).Value
        # review round 1 (LOW 7): the PERSON's typing, checked for this part (a plan in parts: "delete <whole count> groups")
        $tot0 = [int]$(if ($in.Params.ConfirmTotal) { $in.Params.ConfirmTotal } else { 0 })
        $ok0 = (Invoke-EpsWebTgt 'Test-EpsTgtDeleteConfirm' @{ Typed = "$($in.Params.Confirm)"; Want = "$want0"; Count = $ids0.Count; Total = $tot0 }).Value
        if (-not "$want0" -or $ok0 -ne $true) { return & $no 409 "the confirmation does not match - type: $(if ($tot0 -gt $ids0.Count) { "delete $tot0 groups" } else { $want0 })" }
    }
    foreach ($g0 in @($in.GroupObjectIds | Where-Object { $_ })) { $r = Test-EpsWebTgtNeed -Context $Context -PackageId '' -Need $in.Need -GroupObjectId "$g0" -Target $in.Target; if ($r) { return $r } }
    if ($in.Package -or $in.GroupObjectId) { $r = Test-EpsWebTgtNeed -Context $Context -PackageId $in.Package -Need $in.Need -GroupObjectId $in.GroupObjectId -Target $in.Target; if ($r) { return $r } }
    # 2.1.96 (B low): the changes that name no package in their path are checked against the package they touch, at the click
    # (the engine checks again): the GLOBAL kill switch = Operator in every package; approve / reject = Operator in the
    # proposal's package; a stop release = Manager in the stop's package (a tenant-wide stop: the route's SuperAdmin)
    if (-not $in.Package -and -not $in.GroupObjectId) {
        $pks = @()
        if ($Kind -eq 'killswitch') { $pks = @(ConvertTo-EpsWebTgtList (Invoke-EpsWebTgt 'Get-EpsTgtPackages' @{ ConnectionString = $Context.Ctx.ConnectionString }).Value | ForEach-Object { "$(if ($_.id) { $_.id } else { $_.PackageId })" } | Where-Object { $_ }); $need = 'Operator' }
        elseif ($Kind -in 'approve', 'reject') { $pks = @(ConvertTo-EpsWebTgtList (Invoke-EpsWebTgt 'Get-EpsTgtProposals' @{ ConnectionString = $Context.Ctx.ConnectionString }).Value | Where-Object { "$($_.id)" -eq "$($Match['id'])" } | ForEach-Object { "$(if ($_.packageId) { $_.packageId } else { $_.package })" } | Where-Object { $_ }); $need = 'Operator' }
        elseif ($Kind -eq 'release') { $pks = @(ConvertTo-EpsWebTgtList (Invoke-EpsWebTgt 'Get-EpsTgtStopRows' @{ ConnectionString = $Context.Ctx.ConnectionString }).Value | Where-Object { "$($_.id)" -eq "$($Match['id'])" } | ForEach-Object { "$($_.packageId)" } | Where-Object { $_ }); $need = 'Manager' }
        # 2.1.111 GUARD-RELEASE-MANY-1: several stops at once = Manager in EVERY stop's package (the route: SuperAdmin)
        elseif ($Kind -eq 'releasemany') { $want = @($in.StopIds); $pks = @(ConvertTo-EpsWebTgtList (Invoke-EpsWebTgt 'Get-EpsTgtStopRows' @{ ConnectionString = $Context.Ctx.ConnectionString }).Value | Where-Object { $want -contains "$($_.id)" } | ForEach-Object { "$($_.packageId)" } | Where-Object { $_ }); $need = 'Manager' }
        foreach ($p in @($pks | Select-Object -Unique)) { $r = Test-EpsWebTgtNeed -Context $Context -PackageId $p -Need $need -Target $in.Target; if ($r) { return $r } }
    }
    $null
}
function Add-EpsWebEnd {
    # PURE. 2.1.160: what WRITE says about how it ended goes into the answer's body as data (Get-EpsRequestEndJson keeps it) - only what is there
    param([Parameter(Mandatory)][hashtable]$Body, $Value, [switch]$Partial)
    if ($Partial -or (Get-EpsWebTgtField $Value 'Partial') -eq $true) { $Body.partial = $true }
    if ((Get-EpsWebTgtField $Value 'NotShown') -eq $true) { $Body.notShown = $true }
    $st = "$(Get-EpsWebTgtField $Value 'State')"; if ($st) { $Body.state = $st }
    $e = Get-EpsWebTgtField $Value 'End'; if ($e -isnot [System.Collections.IDictionary]) { $e = $null }; if ($e) { $Body.end = $e }
    $why = if ($e -and "$($e['why'])") { "$($e['why'])" } else { "$(Get-EpsWebTgtField $Value 'Reason')" }
    if ($why -and ($Body.partial -or $st -or $e)) { $Body.why = $why }
    $Body
}
function Invoke-EpsWebTgtChange {
    # the ENGINE runs this (Apply = Engine): the checks again, then WRITE's function; its answer @{ Result: ok | partial |
    # dryrun | held | refused | changed | failed; Text; Reason; Before; After } becomes the route's answer
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][string]$Kind, $Match)
    $pre = Test-EpsWebTgtChange -Context $Context -Kind $Kind -Match $Match; if ($pre) { return $pre }
    $in = Get-EpsWebTgtInput -Kind $Kind -Body $Context.Body -PathPackage "$($Match['pkg'])" -PathId "$($Match['id'])"
    # -Confirmation (WRITE's signed-request proof, Confirm-EpsJobRequest's shape): only the engine's Config run sets Ctx.Engine,
    # and it runs a handler only after the requester's signature verified (job-entry / Invoke-EpsEngineConfigRequest)
    $conf = if ($Context.Ctx.Engine -and $Context.Caller.verifiedAtUtc) { @{ Allow = $true; Verified = $true; Identity = "$($Context.Caller.identity)"; ObjectId = "$($Context.Caller.objectId)"; RequestId = "$($Context.Caller.requestId)"; Text = 'signed request verified by the engine' } }
            else { @{ Allow = $false; Verified = $false; Text = 'a targeting change runs only in the engine, from a signed request' } }
    $p = @{ ConnectionString = $Context.Ctx.ConnectionString; Actor = "$($Context.Caller.identity)"; ActorObjectId = "$($Context.Caller.objectId)"; AppRole = "$($Context.Role)"; Reason = "$($Context.Body.reason)"; Ctx = $Context; Confirmation = $conf }
    foreach ($k in $in.Params.Keys) { $p[$k] = $in.Params[$k] }
    # review 2.1.142 (PUB-6): removing a custom package needs no licence - without the Pro package (a former Pro install now on
    # Community) the shared remove runs (Remove-EpsTgtFormerCustomPackage, the same rules); making and changing one stay Pro
    if ($Kind -eq 'pkgremove' -and -not (Get-Command "$($in.Fn)" -CommandType Function -ErrorAction SilentlyContinue)) { $in.Fn = 'Remove-EpsTgtFormerCustomPackage' }
    $x = Invoke-EpsWebTgt $in.Fn $p
    if (-not $x.Ready) { return New-EpsWebResponse -Status 409 -Body @{ error = 'Not changed: this action is not available in this version yet. Nothing in the tenant was changed.' } -Audit @{ Target = $in.Target; Outcome = 'refused'; OutcomeText = "$($in.Fn) not loaded" } }
    $s = $x.Value; $res = "$(Get-EpsWebTgtField $s 'Result')"; if (-not $res) { $res = if ($s -eq $false) { 'refused' } else { 'ok' } }
    $text = "$(Get-EpsWebTgtField $s 'Text')"; $why = "$(Get-EpsWebTgtField $s 'Reason')"
    $aud = @{ Target = $(if ("$(Get-EpsWebTgtField $s 'AuditTarget')") { "$(Get-EpsWebTgtField $s 'AuditTarget')" } else { $in.Target }); Before = (Get-EpsWebTgtField $s 'Before'); After = (Get-EpsWebTgtField $s 'After') }   # 2.1.111 review A L4: the engine may name the groups in the target
    switch ($res) {
        { $_ -in 'refused', 'held', 'missing' } { $aud.Outcome = 'refused'; $aud.OutcomeText = $why; $t1 = "$(if ($why) { $why } else { $text })"; return New-EpsWebResponse -Status 409 -Body @{ error = $(if ($t1 -match '^Not created: ') { $t1 } else { "Not changed: $t1" }) } -Audit $aud }
        'changed' { $aud.Outcome = 'refused'; $aud.OutcomeText = $why; return New-EpsWebResponse -Status 409 -Body @{ error = "Not changed: it changed since the preview$(if ($why) { " ($why)" }). Open the preview again." } -Audit $aud }
        # 2.1.159: sent, and it ended different or not certain (State): the answer begins with that, never with "Not changed"
        { $_ -eq 'failed' -and "$(Get-EpsWebTgtField $s 'State')" } { $aud.Outcome = 'error'; $aud.OutcomeText = $why; return New-EpsWebResponse -Status 502 -Body (Add-EpsWebEnd @{ error = $(if ($text) { $text } else { $why }) } $s) -Audit $aud }
        'failed' { $aud.Outcome = 'error'; $aud.OutcomeText = $why; $t0 = "$(if ($text) { $text } else { $why })"; return New-EpsWebResponse -Status 502 -Body (Add-EpsWebEnd @{ error = $(if ($t0 -match '^Not (created|changed): ') { $t0 } else { "Not changed: $t0" }) } $s) -Audit $aud }   # 2.1.161: a plain "Not created: ..." keeps its own words
        'partial' { $aud.Outcome = 'error'; $aud.OutcomeText = $why; return New-EpsWebResponse -Body (Add-EpsWebEnd @{ ok = $true; text = "Partly done: $text" } $s -Partial) -Audit $aud }
        { $_ -in 'pending', 'awaitingapproval', 'needsdelegation' } { $aud.After = @{ waitsFor = $(if ($_ -eq 'needsdelegation') { 'Intune write grant' } else { 'second approver' }) }; return New-EpsWebResponse -Body @{ ok = $true; pending = $true; text = $(if ($text) { $text } else { 'Waiting for a second approver of this package (Administration > People & roles > Package access).' }) } -Audit $aud }
        'dryrun' { $aud.WhatIf = $true; return New-EpsWebResponse -Body @{ ok = $true; dryRun = $true; text = $(if ($text) { $text } else { 'Dry run: nothing in the tenant was changed - the package is set to dry run.' }) } -Audit $aud }
        default { return New-EpsWebResponse -Body (Add-EpsWebEnd @{ ok = $true; text = $(if ($text) { $text } else { 'Done.' }) } $s) -Audit $aud }
    }
}

function Get-EpsOnboardingWebBody {
    # GET /api/onboarding AND GET /api/getstarted?full=1 (GETSTARTED-WIZARD-1): every tenant-check step with what the last
    # check found, the break-glass accounts, the targeting method and the "Fix it" commands. SQL only (reads).
    param([Parameter(Mandatory)]$Ctx)
    $cs = $Ctx.ConnectionString
    $o = Get-EpsOnboardingOverview -ConnectionString $cs
    # 2.1.133 (owner on step 7: "i clicked create the missing groups and this shows and nothing i can do"): the group rows whose
    # name is NOT in Entra Policy Suite's group list - their Create is greyed with why (the plan leaves them out); SQL only.
    # A read that fails = $null (unknown: the buttons stay as before, the plan still decides)
    $unmanaged = try {
        $mg = Get-EpsManagedGroups -ConnectionString $cs
        , @(@(foreach ($s in @($o.Steps)) { foreach ($i in @($s.items)) { if ("$($i.item)" -like 'group:*' -and -not $mg.Groups.Contains("$($i.item)".Substring(6))) { "$($i.item)".Substring(6) } } }) | Select-Object -Unique)
    } catch { $null }
    @{ steps = @($o.Steps); unmanagedGroups = $(if ($null -ne $unmanaged) { , @($unmanaged) } else { $null }); checkedAtUtc = @(ConvertTo-EpsWebValue ([pscustomobject]@{ At = $o.CheckedAtUtc }))[0].At; checkedBy = $o.CheckedBy
        breakGlass = @(ConvertTo-EpsWebValue (Get-EpsBreakGlassAccounts -ConnectionString $cs))
        method = "$(Get-EpsSetting -ConnectionString $cs -Name 'CA.GroupTargetingMethod' -Default '')"; methods = @((Get-EpsCaTemplateCatalog).groupTargetingMethods)
        # ADMIN-WALK-2 N6: the "Fix it" commands, runnable, with this install's values (never "-?")
        # 2.1.90 UX-B (owner 2026-12-05 "... or cmdlets on how t fix"): with the sender when set and the hybrid worker's commands
        # 2.1.135 D14a: with the install's subscription id and resource group (Get-EpsInstallPlace), never a <placeholder> when known
        fixCommands = (Get-EpsOnboardFixCommands -TenantId "$($Ctx.AuthConfig.TenantId)" -InstallPlace (Get-EpsInstallPlace -ConnectionString $cs) -Recipients "$(Get-EpsSetting -ConnectionString $cs -Name 'Mail.Recipients' -Default '')" -Sender "$(Get-EpsSetting -ConnectionString $cs -Name 'Mail.Sender' -Default '')" -ConnectionString $cs)
        # 2.1.158: the rights held from before 2.1.156 (the engine's last read; $null = not read) - the write grant window asks for no command then
        rightsBefore = $(try { if (Get-Command Get-EpsTgtPerChangeView -ErrorAction SilentlyContinue) { $rbv = Get-EpsTgtPerChangeView -ConnectionString $cs; if ($rbv) { [ordered]@{ readUtc = $rbv.readUtc; rights = @($rbv.before) } } } } catch { $null })
        # 2.1.90 UX-B: the policies the break-glass exclusion check names, with their id - each a link to its policy page
        # (the same rows as the check's, from the last read; reads only)
        # BREAKGLASS-FIX-1 (owner 2026-12-07: "ca096-099 should not have bga exclusions - othe must"; 0e38f108: production only):
        # the 'missing' list judges EVERY policy by its own review (2.1.102 delta review A: no name filter - a CA095-CA099 policy
        # that locks the accounts out, e.g. at a pilot stage, is listed too, never a false green); only the CA095-CA099 policies
        # IN PRODUCTION that DO leave the accounts out are listed apart (breakGlassShouldNot, Get-EpsCaBreakGlassTargetSql)
        breakGlassPolicies = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $cs -Query "SELECT TOP (50) PolicyId, DisplayName, CASE WHEN $(Get-EpsCaBreakGlassTargetSql) THEN 0 ELSE 1 END AS ForBreakGlass FROM eps.CaPolicy WHERE JSON_VALUE(ReviewJson, '$.breakGlass.ok') = 'false' AND ISNULL(JSON_VALUE(ReviewJson, '$.breakGlass.enforced'), 'true') <> 'false' ORDER BY DisplayName"))
        breakGlassShouldNot = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $cs -Query "SELECT TOP (50) PolicyId, DisplayName FROM eps.CaPolicy WHERE JSON_VALUE(ReviewJson, '$.breakGlass.shouldNot') = 'true' AND NOT $(Get-EpsCaBreakGlassTargetSql) ORDER BY DisplayName")) }
}

function Get-EpsWebMembersView {
    # MEMBERS-PANEL-1 (DESIGN 24.11): GET /api/groups/members-view(/export). The caller sees the members of a group only with the Viewer role in its package(s)
    # (each group); the rows come from Get-EpsMembersView (SQL, paged there). -Export: the same filter as a file, audited (personal data)
    param([Parameter(Mandatory)]$Context, [switch]$Export)
    $ids = @("$($Context.Query.ids)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
    if (-not $ids.Count -or $ids.Count -gt 2 -or @($ids | Where-Object { $_ -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' }).Count) { return New-EpsWebResponse -Status 400 -Body @{ error = 'ids: one or two group object ids' } }
    foreach ($g in $ids) { if ($no = Test-EpsWebTgtNeed -Context $Context -PackageId '' -Need Viewer -GroupObjectId $g -Target "Targeting|members|$g") { return $no } }
    $view = if ("$($Context.Query.view)" -in 'missing', 'extra', 'both') { "$($Context.Query.view)" } else { 'all' }
    $pg = Get-EpsWebPaging $Context.Query
    if ($Export) {
        $cnt = [int](Invoke-EpsSql -ConnectionString $Context.Ctx.ConnectionString -Scalar -Parameters @{ j = (ConvertTo-Json -InputObject @($ids) -Compress) } -Query 'SELECT COUNT(*) FROM eps.TgtMemberSnap WHERE GroupObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))')
        if ($cnt -gt (Get-EpsWebExportCap $Context)) { return New-EpsWebExportTooBig -Context $Context -Rows $cnt -Target "Targeting|members|$($ids -join ',')" }
    }
    $x = Invoke-EpsWebTgt 'Get-EpsMembersView' @{ ConnectionString = $Context.Ctx.ConnectionString; GroupIds = $ids; View = $view; Search = "$($Context.Query.q)"; Page = $pg.Page; PageSize = $pg.Size; All = [switch][bool]$Export }
    if (-not $x.Ready) { return New-EpsWebResponse -Body @{ ready = $false; rows = @() } }
    $v = $x.Value
    if (-not $Export) { $v.ready = $true; return New-EpsWebResponse -Body $v }
    $why = @{ field = 'by field (its rule)'; tag = 'by tag'; hand = 'by hand'; outside = 'outside change' }
    $g0 = @($v.groups); $two = $g0.Count -eq 2
    $rows = @($v.rows | ForEach-Object { [pscustomobject]@{ Name = $_.name; Type = $_.type; In = $(if (-not $two) { $g0[0].name } elseif ($_.inFirst -and $_.inSecond) { 'both' } elseif ($_.inFirst) { "only $($g0[0].name)" } else { "only $($g0[1].name)" }); Why = "$(@(@($_.whyFirst, $_.whySecond) | Where-Object { $_ } | ForEach-Object { $why["$_"] } | Select-Object -Unique) -join ', ')$(if ($_.until) { " until $($_.until)" })"; Id = $_.id } })
    New-EpsWebTableFile -Context $Context -Rows $rows -Columns @('Name', 'Type', 'In', 'Why', 'Id') -FileName "eps-members-$($ids[0].Substring(0, 8))" -Sheet 'Members' -Audit @{ Target = "Targeting|members|$($ids -join ',')"; After = @{ rows = $rows.Count; view = $view } }
}

function Get-EpsWebGroupPairs {
    # 2.1.162 GROUP-PAIRS-1 (DESIGN 24.2 / 24.8 step 4): GET /api/groups/pairs(/export). The pairs of the packages the caller holds a role in (Viewer and up), from the
    # engine's last compare (Get-EpsGroupPairsGrid: filtered, sorted and paged in SQL). -Export: the same filter as a file, audited
    param([Parameter(Mandatory)]$Context, [switch]$Export)
    $vis = @(foreach ($pk0 in @(Get-EpsWebTgtPackageIds -Context $Context)) { if ((Get-EpsWebTgtPackageRole -Context $Context -PackageId $pk0) -ne 'None') { "$pk0" } })
    $f = @{}; foreach ($k in 'q', 'old', 'new', 'lamp', 'diff', 'used', 'shadow', 'read') { $v = "$($Context.Query.$k)".Trim(); if ($v.Length -gt 200) { $v = $v.Substring(0, 200) }; $f[$k] = $v }
    if ($f.diff -and $f.diff -notin 'yes', 'no') { return New-EpsWebResponse -Status 400 -Body @{ error = 'diff: yes or no' } }
    if ($f.used -and $f.used -notin 'ca', 'intune', 'any', 'none') { return New-EpsWebResponse -Status 400 -Body @{ error = 'used: ca, intune, any or none' } }
    if ($f.shadow -and $f.shadow -ne 'yes') { return New-EpsWebResponse -Status 400 -Body @{ error = 'shadow: yes' } }
    if ($f.read -and $f.read -ne 'stale') { return New-EpsWebResponse -Status 400 -Body @{ error = 'read: stale' } }
    $pg = Get-EpsWebPaging $Context.Query
    $x = Invoke-EpsWebTgt 'Get-EpsGroupPairsGrid' @{ ConnectionString = $Context.Ctx.ConnectionString; Packages = @($vis); Filter = $f; Page = $pg.Page; PageSize = $pg.Size; All = [switch][bool]$Export }
    if (-not $x.Ready) { return New-EpsWebResponse -Body @{ ready = $false; rows = @() } }
    $v = $x.Value
    if (-not $Export) {
        $v.ready = $true
        $v.canAccept = [bool]("$($Context.Role)" -in 'Admin', 'SuperAdmin')
        # 2.1.162 review B L3: the packages whose pairs this person may end the watch of (the Manager of the pair's own package, as the route checks) - per row on the page
        $v.canEndWatchPackages = @(if ("$($Context.Role)" -in 'Admin', 'SuperAdmin') { foreach ($pk0 in @($vis)) { if (-not (Test-EpsWebTgtNeed -Context $Context -PackageId "$pk0" -Need Manager)) { "$pk0" } } })
        return New-EpsWebResponse -Body $v
    }
    $rows0 = @($v.rows)
    if ($rows0.Count -gt (Get-EpsWebExportCap $Context)) { return New-EpsWebExportTooBig -Context $Context -Rows $rows0.Count -Target 'Targeting|pairs' }
    $word = @{ green = 'the same'; amber = 'amber'; red = 'differs'; grey = 'not known' }
    $rows = @($rows0 | ForEach-Object { [pscustomobject]@{ Lamp = "$($word[$_.lamp])"; 'Old group' = $_.oldName; 'Old members' = $_.oldMembers; 'EPS-assigned group' = $_.newName; 'EPS members' = $_.newMembers
        Missing = $_.missing; Extra = $_.extra; 'Added by hand' = $_.handOpen; Accepted = $_.accepted; 'Used by CA' = $_.usedCa; 'Used by Intune' = $_.usedIntune; 'Read at' = $_.readUtc
        'Watched until' = $(if ($_.shadow -and $_.shadow.active) { $_.shadow.untilUtc }); Why = $_.why; 'Old group id' = $_.oldId; 'EPS group id' = $_.newId } })
    New-EpsWebTableFile -Context $Context -Rows $rows -Columns @('Lamp', 'Old group', 'Old members', 'EPS-assigned group', 'EPS members', 'Missing', 'Extra', 'Added by hand', 'Accepted', 'Used by CA', 'Used by Intune', 'Read at', 'Watched until', 'Why', 'Old group id', 'EPS group id') -FileName 'eps-group-pairs' -Sheet 'Group pairs' -Audit @{ Target = 'Targeting|pairs'; After = @{ rows = $rows.Count; filter = $f } }
}

function Get-EpsWebTgtChosen {
    # SQL READ. 2.1.146: the two choices a switch or an assignment needs, so the page greys its buttons before the click. $null = not read
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Package = 'CA')
    try { [ordered]@{ names = [bool](Get-EpsNameRoot -ConnectionString $ConnectionString).Chosen; groupType = (Get-EpsPackageGroupType -ConnectionString $ConnectionString -Package $Package) } } catch { $null }
}

function Get-EpsWebRoutes {
    # Method, Pattern (anchored; named groups become $m), Role, Action (audited when set), Handler { param($c, $m) }
    # $c = @{ Ctx; Caller; Role; Query; Body (parsed JSON); Correlation }. A handler returns New-EpsWebResponse.
    $cs = { $c.Ctx.ConnectionString }
    @(
        @{ Method = 'GET'; Pattern = '^/api/me$'; Summary = 'Who you are in this app: your name, your role, the version and the environment.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $lic = if (Get-Command Get-EpsLicence -ErrorAction SilentlyContinue) { try { (Get-EpsLicence -ConnectionString $c.Ctx.ConnectionString).Edition } catch { 'community' } } else { 'community' }
            New-EpsWebResponse -Body ([ordered]@{ identity = $c.Caller.identity; name = $c.Caller.name; role = $c.Role; version = $c.Ctx.Version; edition = $(if (Get-Command Get-EpsLicenceEditionText -ErrorAction SilentlyContinue) { Get-EpsLicenceEditionText $lic } else { 'Community' })
                environment = (Get-EpsEnvironmentName -ConnectionString $c.Ctx.ConnectionString)
                tenantName = "$(Get-EpsSetting -ConnectionString $c.Ctx.ConnectionString -Name 'Platform.TenantName' -Default '')"; tenantId = $c.Ctx.AuthConfig.TenantId
                # 2.1.136 BRAND-2.6: the admin-wide default number format (Platform.NumberFormat) - the page uses it when the person has
                # not picked one in the header; anything but a catalog value reads as 'auto'
                numberFormat = $(try { $nf = "$(Get-EpsSetting -ConnectionString $c.Ctx.ConnectionString -Name 'Platform.NumberFormat' -Default 'auto')".Trim(); if ($nf -cin 'auto', 'da-DK', 'en-US', 'en-GB', 'de-DE') { $nf } else { 'auto' } } catch { 'auto' })
                # owner 2026-11-05 "i hate this, turn if off by default and make a setting to allow to turn on" (the note dialog)
                # 2.1.111 NO-REASON-1 (owner 2026-12-09): the note / reason field is gone - Platform.AskForNote is removed from the catalog
                askForNote = $false
                # INSTALL-PRO: the edition from the VERIFIED licence, and the Pro features it switches on (the page loads
                # pro/*.js only for these)
                licenceEdition = $lic
                proFeatures = @(if ($lic -ne 'community') { $script:EpsProFeatures | Where-Object { (Test-EpsProFeatureForEdition -Feature $_ -Edition $lic).Enabled } })
                noSuperAdmin = -not [int](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.WebAccess WHERE Role = 'SuperAdmin'")
                # 2.1.104 RELEASE-CONTROL pt 2: "Ring <N> - Pre-release (<wave name>)" while this install runs a wave's version ('' = none);
                # GUARD-STRICT pt 4: the guard mode, shown in the header to SuperAdmins (who ended it early: a role)
                ringHeader = $(if (Get-Command Get-EpsWebRingHeader -ErrorAction SilentlyContinue) { try {
                    $hc = "$(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Query "SELECT Value FROM eps.Setting WHERE Name = N'update-head-check'")"; $rg = if ($hc.Trim()) { ($hc | ConvertFrom-Json).ring }
                    Get-EpsWebRingHeader -Ring $rg -Wave (ConvertTo-EpsUplinkWave -Stored (Get-EpsStoredWave -ConnectionString $c.Ctx.ConnectionString) -RunningVersion "$($c.Ctx.Version)") } catch { '' } } else { '' })
                guardMode = $(if ($c.Role -eq 'SuperAdmin' -and (Get-Command Get-EpsGuardStrictNow -ErrorAction SilentlyContinue)) { try { $gs = Get-EpsGuardStrictNow -ConnectionString $c.Ctx.ConnectionString
                    [ordered]@{ mode = $gs.Mode; until = (ConvertTo-EpsWebTime $gs.Until); startedBy = $gs.StartedBy; endedEarlyAt = (ConvertTo-EpsWebTime $gs.EndedEarlyAt); endedBy = $gs.EndedBy } } catch { $null } }) }) } }
        # the API reference (framework APIDOC-1): generated from THIS table, for the version that runs, filtered to the
        # caller's role; no SQL beyond the role lookup the dispatcher already did
        @{ Method = 'GET'; Pattern = '^/api/reference$'; Summary = 'This API reference for the version that runs, with the routes your role may call.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m) New-EpsWebResponse -Body (Get-EpsApiReference -Audience Full -Role $c.Role -Version $c.Ctx.Version) } }
        # 2.1.125 UPDATE-NOTICE-1 v3: + baseDigest, the Microsoft base image digest the running image was built on (read from the
        # image's own Dockerfile, Get-EpsRunningBaseDigest) - the page tells a base image patch (same version, new digest) from a
        # feature update (a new version)
        @{ Method = 'GET'; Pattern = '^/api/version$'; Summary = 'The version that runs and the digest of the running image (IU_IMAGE_DIGEST, when the image is named by its digest), else the Microsoft base image digest it was built on.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m) New-EpsWebResponse -Body ([ordered]@{ version = $c.Ctx.Version; baseDigest = (Get-EpsVersionDigest -StaticRoot "$($c.Ctx.StaticRoot)") }) } }
        @{ Method = 'GET'; Pattern = '^/api/overview$'; Summary = 'The overview page: enabled rules, open tamper events, open requests, queued work, the last run of each job, the hybrid workers and the Invardia telemetry state.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m) New-EpsWebResponse -Body (Get-EpsOverviewBody -ConnectionString $c.Ctx.ConnectionString) } }
        # 2.1.111 CUSTOMER-TRUST-LAYER-1 (owner: "no gui option, but info and alerts should be shown in gui"): READ ONLY - on / off,
        # each certificate's subject, SHA-256 thumbprint and expiry, and its warnings; there is no route that changes it
        @{ Method = 'GET'; Pattern = '^/api/trustlayer$'; Summary = 'Your own root certificates (read only): on or off, each certificate''s subject, thumbprint and expiry, and its warnings.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m) New-EpsWebResponse -Body (Get-EpsTrustLayerView -ConnectionString $c.Ctx.ConnectionString) } }
        # HOME-CACHE-1 (owner 2026-12-09 "yes build the cache"): the Home page in ONE read of eps.HomeCache - the numbers the engine
        # stored after its runs, each part with its "as of" time; never computed here (no Graph, no slow query)
        @{ Method = 'GET'; Pattern = '^/api/home$'; Summary = 'The Home page in one read: the numbers the engine stored after its runs, each with the time it was computed.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $hb = try { Get-EpsHomeCacheBody -ConnectionString $c.Ctx.ConnectionString } catch { '{"parts":null,"error":"the stored Home numbers could not be read"}' }
            # 2.1.135 (simplify TOP 7 / task walk T10 fix 3): the Support reads line only when Invardia read anything - the count
            # through the same read-only procedure the Support reads page uses, kept 10 min per web process; unknown = the line shows
            $sr = try { Get-EpsHomeSupportReadCount -ConnectionString $c.Ctx.ConnectionString } catch { @{ Count = $null; Capped = $false } }
            # 2.1.161 (Invardia's ruling B, 2026-12-20): the state of Pro Move to passkeys for the Home line is the stored part 'passkeyMove' of the same ONE read
            # (the engine stores it with Home's other numbers, HOME-CACHE-1) - no call of its own per load
            New-EpsWebResponse -Body (Add-EpsHomeSupportReads -Body $hb -Count $sr.Count -Capped ([bool]$sr.Capped)) } }
        # HOME-DASHBOARD-1 (owner decision 834c9c9b, 2026-12-08 "A) Both - Hide button + facts dashboard"): the Home tiles in ONE
        # call (the page sends at most 4 at a time); SQL reads only, a part that cannot be read is null (shown as unknown)
        @{ Method = 'GET'; Pattern = '^/api/overview/facts$'; Summary = 'The Home page fact tiles: tagging, identity gaps, Conditional Access, guard holds, job health, version and ring.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            New-EpsWebResponse -Body (Get-EpsHomeFacts -ConnectionString $c.Ctx.ConnectionString -Version "$($c.Ctx.Version)") } }
        # framework §12.5 PENDING-1 (owner 2026-10-08, extended 2026-11-09: "where is the red marker when things are in the
        # queue o not completed"): what waits for a person or did not complete - a red count on the menu item and its group,
        # computed on every page load. A run in progress within its normal time is not counted; informational counts never.
        @{ Method = 'GET'; Pattern = '^/api/attention$'; Summary = 'What waits for a person or did not complete: the red counts of the menu.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            New-EpsWebResponse -Body (Get-EpsAttentionCounts -ConnectionString $c.Ctx.ConnectionString -RunsFromCache) } }   # HOME-CACHE-1: the runs count the engine stored
        # 2.1.99 SETTING-OFF-VISIBLE-1 (owner 2026-12-07: "it is important that all pages show if a setting is off, so we
        # understand why something isnt working"): what is switched off, for the bar under every page title (2.1.101: the list the engine stored - one SELECT, never computed here)
        @{ Method = 'GET'; Pattern = '^/api/offswitches$'; Summary = 'What is switched off and why something may not work: each switch, mode, license or prerequisite that is off, its area, where to turn it on and the role needed.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            # 2.1.101 OFFSWITCH-STORED-1 (internal 2026-12-07: the web app missed its 3-second health probes and was restarted again
            # and again while every page asked for this list): the web never computes the whole list.
            # 2.1.131 SETTING-OFF-BAR-1 pt 2 (Invardia code audit 115): ONE SELECT at every page load - the stored list plus the setting
            # values, the setting lines made from the values read now (no cache): a setting turned on leaves the bar at the next page load
            New-EpsWebResponse -Body (Get-EpsOffSwitchesLive -ConnectionString $c.Ctx.ConnectionString) } }
        @{ Method = 'GET'; Pattern = '^/api/runs$'; Summary = 'The job runs, newest first, one page at a time.'; Body = 'job, status: filters; background: 0 = leave out the background checks (the jobs that run every few minutes by themselves) unless a job is picked; page, pageSize (at most 500)'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $pg = Get-EpsWebPaging $c.Query
            # 2.1.90 UX-A: background=0 leaves out the background checks (the Runs page's default) - a job picked is shown
            $bgOff = "$($c.Query.background)" -eq '0'
            # 2.1.111 PERF-PREPARED-PAGES-1: only the filters that are set go into the statement (a filter written as
            # "@j = '' OR Job = @j" cannot use an index), the values stay parameters; IX_Run_Started (v55) gives newest first
            # (review B L3: a blank value is no filter, as before - the values are trimmed first)
            $jq = "$($c.Query.job)".Trim(); $sq = "$($c.Query.status)".Trim()
            $wp = [System.Collections.Generic.List[string]]::new()
            if ($jq) { $wp.Add('Job = @j') } elseif ($bgOff) { $wp.Add("Job NOT IN ($((@($script:EpsBackgroundJobs) | ForEach-Object { "N'$_'" }) -join ', '))") }
            if ($sq) { $wp.Add('Status = @s') }
            $w = if ($wp.Count) { "WHERE $($wp -join ' AND ')" } else { '' }
            $p = @{ j = $jq; s = $sq; k = $pg.Skip; n = $pg.Size }
            # 2.1.135 (owner 2026-12-14 on a customer install: "it newer shows as started or succeedd"): a requested run shows at once - the
            # requests still Pending / Dispatched are listed first on page 1 (Status Waiting / Starting, the reason the engine gave);
            # and a tagging run the v1 order restore forced into Preview says so (Downgraded: v1dry | v1half, from its run log)
            $reqRows = @()
            if ($pg.Skip -eq 0 -and (-not $sq -or $sq -in 'Waiting', 'Starting')) {
                $rw = [System.Collections.Generic.List[string]]::new(); $rw.Add("Status IN (N'Pending', N'Dispatched')")
                if ($jq) { $rw.Add('Job = @j') } elseif ($bgOff) { $rw.Add("Job NOT IN ($((@($script:EpsBackgroundJobs) | ForEach-Object { "N'$_'" }) -join ', '))") }
                if ($sq) { $rw.Add($(if ($sq -eq 'Waiting') { "Status = N'Pending'" } else { "Status = N'Dispatched'" })) }
                $reqRows = @(foreach ($q in @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $p -Query "SELECT TOP (50) RequestId, Job, Mode, Status, StatusText, RequestedAtUtc FROM eps.JobRequest WHERE $($rw -join ' AND ') ORDER BY RequestedAtUtc DESC")) {
                    [ordered]@{ RunId = $null; RequestId = "$($q.RequestId)"; Job = "$($q.Job)"; Mode = "$($q.Mode)"; Status = $(if ("$($q.Status)" -eq 'Dispatched') { 'Starting' } else { 'Waiting' }); StartedAtUtc = (ConvertTo-EpsWebTime $q.RequestedAtUtc)
                        HeldReason = $(if ($q.StatusText -is [string] -and "$($q.StatusText)".Trim()) { "$($q.StatusText)" } elseif ("$($q.Status)" -eq 'Dispatched') { 'the engine is starting it' } else { 'waits for the engine to take it' }); Request = $true } })
            }
            $runRows = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $p -Query @"
SELECT RunId, Job, Mode, Status, StartedAtUtc, EndedAtUtc, Objects, Planned, Overwrites, Applied, Failed, Skipped, HeldReason, ApprovedBy, AckedBy, AckedAtUtc,
       CASE WHEN Mode = N'Preview' AND Job IN (N'UserTagging', N'DeviceTagging') THEN
           (SELECT TOP (1) CASE WHEN l.Message LIKE N'this run is a DRY RUN (asked as%' THEN N'v1dry' ELSE N'v1half' END FROM eps.RunLog l
            WHERE l.RunId = eps.Run.RunId AND (l.Message LIKE N'this run is a DRY RUN (asked as%' OR l.Message LIKE N'this run is a Preview (asked as%') ORDER BY l.Seq) END AS Downgraded
FROM eps.Run $w ORDER BY StartedAtUtc DESC OFFSET @k ROWS FETCH NEXT @n ROWS ONLY
"@))
            Update-EpsWebHeldRuns -ConnectionString $c.Ctx.ConnectionString -Rows $runRows   # 2.1.148
            # 2.1.142 JOB-PROGRESS (Invardia's ruling 2026-12-16): the SERVICE jobs running now (Config, DbInit, SupportAccess -
            # eps.ServiceRun, never a Running eps.Run row) come apart too (serviceRuns), marked as service jobs above the runs, with
            # their step; the same filters (a row not ended within 6 hours is an execution that died: left out). A database before
            # schema v57 = none
            $svcRows = @()
            if ($pg.Skip -eq 0 -and (-not $sq -or $sq -eq 'Running')) {
                $sw2 = [System.Collections.Generic.List[string]]::new(); $sw2.Add('EndedAtUtc IS NULL'); $sw2.Add('StartedAtUtc > DATEADD(HOUR, -6, SYSUTCDATETIME())'); $sw2.Add("Job IN (N'Config', N'DbInit', N'SupportAccess')")
                if ($jq) { $sw2.Add('Job = @j') } elseif ($bgOff) { $sw2.Add("Job NOT IN ($((@($script:EpsBackgroundJobs) | ForEach-Object { "N'$_'" }) -join ', '))") }
                $svcUsual = @{}   # 2.1.146 JOB-PROGRESS point 2: the same progress view as every other running job (its usual length, expected end, done of total)
                $svcRows = @(foreach ($s in @(try { Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $p -Query "SELECT TOP (10) RunId, Job, StartedAtUtc, Phase, PhaseDone, PhaseTotal, PhaseSinceUtc, PhaseAtUtc FROM eps.ServiceRun WHERE $($sw2 -join ' AND ') ORDER BY StartedAtUtc DESC" } catch { @() })) {
                    if (-not $s -or -not $s.PSObject.Properties['Job'] -or "$($s.Job)" -notin 'Config', 'DbInit', 'SupportAccess') { continue }
                    $sg = if (Get-Command Get-EpsJobStage -ErrorAction SilentlyContinue) { Get-EpsJobStage -Job "$($s.Job)" -Phase "$($s.Phase)" }
                    if (-not $svcUsual.ContainsKey("$($s.Job)")) { $svcUsual["$($s.Job)"] = @(Get-EpsJobUsualMinutes -ConnectionString $c.Ctx.ConnectionString -Job "$($s.Job)") }
                    $pv = try { $v0 = Get-EpsRunProgressView -StartedUtc ([datetime]$s.StartedAtUtc) -NowUtc ([datetime]::UtcNow) -Phase "$($s.Phase)" -Done $s.PhaseDone -Total $s.PhaseTotal -PhaseSinceUtc $s.PhaseSinceUtc -UsualMinutes $svcUsual["$($s.Job)"] -Job "$($s.Job)"; $v0.startedUtc = ConvertTo-EpsWebTime ([datetime]$s.StartedAtUtc); $v0 } catch { $null }
                    [ordered]@{ RunId = "$($s.RunId)"; Job = "$($s.Job)"; Status = 'Running'; Service = $true; StartedAtUtc = (ConvertTo-EpsWebTime $s.StartedAtUtc)
                        Phase = "$($s.Phase)"; Done = $(if ($s.PhaseDone -is [DBNull]) { $null } else { $s.PhaseDone }); Total = $(if ($s.PhaseTotal -is [DBNull]) { $null } else { $s.PhaseTotal }); Stage = $(if ($sg) { $sg.stage }); Stages = $(if ($sg) { $sg.stages }); Progress = $pv } })
            }
            # the requests come apart (requests), the page shows them above the runs; total and rows stay the runs only
            New-EpsWebResponse -Body @{ total = Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters $p -Query "SELECT COUNT(*) FROM eps.Run $w"
                rows = @($runRows); requests = @($reqRows); serviceRuns = @($svcRows) } } }
        # 2.1.90 UX-A (owner 2026-12-05 "here it is red, but what is the problem" / "i as admin need ... info about what is
        # missing"): the runs behind the red Runs count, each with its first error line - the SAME rule as the count
        @{ Method = 'GET'; Pattern = '^/api/runs/attention$'; Summary = 'The runs that need attention (the red Runs count): each job''s last real run that failed, was held or could not read a source, and runs stuck over 3 hours - with the first error line.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $rows = @(Get-EpsAttentionRuns -ConnectionString $c.Ctx.ConnectionString)
            New-EpsWebResponse -Body @{ total = $rows.Count; rows = $rows } } }
        # 2.1.90 UX-A "Mark as seen": the red of ONE run goes away (the job's next run that fails is red again). eps.Run is
        # the engine's (the web identity only reads it): applied by the engine from the admin's signed request, audited
        @{ Method = 'POST'; Pattern = '^/api/runs/(?<id>[0-9a-fA-F-]{36})/ack$'; Summary = 'Mark a failed, held or stuck run as seen: it no longer counts as needing attention (a later run that fails counts again).'; Body = 'reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'run.ack'; NeedsReason = $true; Handler = { param($c, $m)
            $p = @{ id = [guid]$m.id }
            $run = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $p -Query 'SELECT RunId, Job, Status, AckedBy, AckedAtUtc, EndedAtUtc FROM eps.Run WHERE RunId = @id')[0]
            $t = "Run|$($m.id)"
            if (-not $run) { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such run' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'no such run' } }
            $t = "Run|$($m.id) ($($run.Job))"
            # a Succeeded run counts only when it could not read a source (Get-EpsSourceGapFilter); otherwise nothing to see
            if ("$($run.Status)" -eq 'Succeeded' -and -not [int](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters $p -Query "SELECT COUNT(*) FROM eps.Run r WHERE r.RunId = @id AND $(Get-EpsSourceGapFilter -Alias 'r')")) {
                return New-EpsWebResponse -Status 409 -Body @{ error = 'this run completed - there is nothing to mark as seen' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'run Succeeded' } }
            # 2.1.90 review V N1: a run still RUNNING is marked only when it is stuck (over 3 hours, the attention rule) - else
            # the mark would silence the failure it ends with later; any other status (Cancelled, ...) has nothing to see
            if ("$($run.Status)" -eq 'Running' -and -not [int](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters $p -Query "SELECT COUNT(*) FROM eps.Run WHERE RunId = @id AND Status = N'Running' AND StartedAtUtc < DATEADD(HOUR, -3, SYSUTCDATETIME())")) {
                return New-EpsWebResponse -Status 409 -Body @{ error = 'this run is still running - it can be marked as seen once it has failed, or when it runs for more than 3 hours' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'run still running' } }
            if ("$($run.Status)" -notin 'Failed', 'PartlyFailed', 'Held', 'Running', 'Succeeded') {
                return New-EpsWebResponse -Status 409 -Body @{ error = "this run ended $("$($run.Status)".ToLowerInvariant()) - there is nothing to mark as seen" } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "run $($run.Status)" } }
            # 2.1.91 review Z1: a mark given BEFORE the run ended (it was stuck) does not count once it has ended - it can be marked again
            if ($run.AckedAtUtc -is [datetime] -and -not ($run.EndedAtUtc -is [datetime] -and $run.AckedAtUtc -lt $run.EndedAtUtc)) { return New-EpsWebResponse -Body @{ ok = $true; text = "Already marked as seen by $($run.AckedBy)." } -Audit @{ Target = $t; Outcome = 'ok'; OutcomeText = 'already seen' } }
            [void](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -NonQuery -Parameters @{ id = [guid]$m.id; by = "$($c.Caller.identity)" } -Query 'UPDATE eps.Run SET AckedBy = @by, AckedAtUtc = SYSUTCDATETIME() WHERE RunId = @id AND (AckedAtUtc IS NULL OR (EndedAtUtc IS NOT NULL AND AckedAtUtc < EndedAtUtc))')
            New-EpsWebResponse -Body @{ ok = $true; text = 'Marked as seen - it no longer counts as needing attention. The next run that fails counts again.' } -Audit @{ Target = $t; Before = @{ status = "$($run.Status)" }; After = @{ ackedBy = "$($c.Caller.identity)" } } } }
        # 2.1.104 GUARD-1.6 / GUARD-STRICT pt 4 / BLOCKERS-VS-ANOMALIES: the Guards view - every guard holding something now, the
        # guard mode with configured -> effective limits, the anomalies of the newest runs and the guard list (EPS-Guard.ps1)
        @{ Method = 'GET'; Pattern = '^/api/guards$'; Summary = 'The Guards view: the guards holding something now, the guard mode with the configured and effective limits, the data quality checks and the guard list.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString
            $st = Get-EpsGuardStrictNow -ConnectionString $cs
            $limits = foreach ($j in 'UserTagging', 'DeviceTagging') {
                $cfg = @{}; foreach ($k in (Get-EpsGuardDefaults).Keys) { $v = Get-EpsSetting -ConnectionString $cs -Name "$j.Guard.$k" -Default $null; if ($null -ne $v -and "$v" -ne '') { $cfg[$k] = [double]$v } }
                foreach ($r in (Get-EpsStrictGuardSettings -Configured $cfg).Rows) {
                    # 2.1.119 fix round: the setting's catalog label next to its key (the page names the setting, not the key)
                    $lab = try { "$((Get-EpsSettingEntry -Key "$j.Guard.$($r.key)").label)" } catch { '' }
                    [ordered]@{ guard = (Get-EpsGuardLabel -Id "eps.$($j.ToLowerInvariant()).mass-change"); job = $j; key = "$j.Guard.$($r.key)"; label = $lab; configured = $r.configured; effective = $r.configured; strictWarnAt = $(if ($st.Strict) { $r.effective }) } }   # 2.1.111 GUARD-STRICT-WARN-1: the limits stay as set
            }
            $an = Get-EpsAnomalyReport -ConnectionString $cs
            # 2.1.119 fix round: the hold limits from the settings the engine uses (Get-EpsTgtMembershipSettings), never hard-coded
            $tgs = try { $x = Invoke-EpsWebTgt -Name 'Get-EpsTgtMembershipSettings' -Params @{ ConnectionString = $cs }; if ($x.Ready) { $x.Value } } catch { $null }
            # 2.1.119 review D re-pass L: the tag overwrite limits the engine's guard uses (<Job>.Guard.*, else Get-EpsGuardDefaults)
            $tagL = try { $gd = Get-EpsGuardDefaults; $o = [ordered]@{}; foreach ($j in 'UserTagging', 'DeviceTagging') { $h = @{}; foreach ($k in 'MaxOverwrites', 'MaxOverwritesPercent') { $v = Get-EpsSetting -ConnectionString $cs -Name "$j.Guard.$k" -Default $null; $h[$k] = if ($null -ne $v -and "$v" -ne '') { [double]$v } else { [double]$gd[$k] } }; $o[$j] = $h }; $o } catch { $null }
            New-EpsWebResponse -Body ([ordered]@{
                mode = [ordered]@{ mode = $st.Mode; until = (ConvertTo-EpsWebTime $st.Until); since = (ConvertTo-EpsWebTime $st.Since); startedBy = $st.StartedBy; endedEarlyAt = (ConvertTo-EpsWebTime $st.EndedEarlyAt); endedBy = $st.EndedBy; endedReason = $st.EndedReason }
                # 2.1.121 walk-through: a hold's severity on the page is "held" (a mass wipe stays "critical") - never "warning", the
                # word Data quality uses for what only warns; the heartbeat keeps Invardia's warning / critical (ConvertTo-EpsUplinkActiveGuards)
                active = @(foreach ($g in @(Get-EpsActiveGuards -ConnectionString $cs)) { [ordered]@{ id = $g.Id; label = (Get-EpsGuardLabel -Id "$($g.Id)"); kind = $g.Kind; job = $g.Job; outcome = $g.Outcome; severity = $(if ("$($g.Severity)" -eq 'critical') { 'critical' } else { 'held' }); sinceUtc = (ConvertTo-EpsWebTime $g.SinceUtc); text = $g.Text; count = $g.Count; runId = $g.RunId; planHash = $g.PlanHash; releasable = [bool]$g.Releasable; scoped = [bool]$g.Scoped } })
                limits = @($limits); holdLimits = @(foreach ($h in @(Get-EpsGuardHoldLimits -Settings $tgs -TagLimits $tagL -FillsGroups (Get-EpsWebTagFillsGroups -ConnectionString $cs))) { $h['settings'] = @(foreach ($hk in @($h.keys)) { [ordered]@{ key = "$hk"; label = $(try { "$((Get-EpsSettingEntry -Key "$hk").label)" } catch { '' }) } }); $h })
                # GUARD-STRICT v2 pt 2 (was 2.1.111 GUARD-STRICT-WARN-1): the strict-mode anomalies of the last 2 days - the plain line
                # and what to check per run (Get-EpsAnomalyReport; shown in the Data quality part, the runs went on)
                strictNotes = @(foreach ($x in @($an.StrictAnomalies | Where-Object { $_ })) { [ordered]@{ RunId = "$($x.RunId)"; Job = "$($x.Job)"; StartedAtUtc = (ConvertTo-EpsWebTime $x.StartedAtUtc); Line = "$($x.Line)"; Check = "$($x.Check)" } })
                anomalies = @($an.Anomalies); causes = $an.Causes; anomalyPercent = $an.Percent; anomalyMinimum = $an.Minimum
                # 2.1.119 BLOCKERS-VS-ANOMALIES v2: the tagging runs that went on over a mass-change limit (a warning line each)
                guardWarnings = @(foreach ($x in @($an.GuardWarnings | Where-Object { $_ })) { [ordered]@{ RunId = "$($x.RunId)"; Job = "$($x.Job)"; StartedAtUtc = (ConvertTo-EpsWebTime $x.StartedAtUtc); Line = "$($x.Line)"; Check = "$($x.Check)" } })
                # 2.1.119 RELEASE-CONTROL pt 3: Testing / Stable per component (install side only; Get-EpsComponentStates)
                components = @(foreach ($x in @(try { Get-EpsComponentStates -ConnectionString $cs } catch { @() }) | Where-Object { $_ }) { [ordered]@{ id = "$($x.Id)"; name = "$($x.Name)"; state = "$($x.State)"; since = "$($x.Since)"; sinceUtc = (ConvertTo-EpsWebTime $x.SinceUtc); goodDays = [int]$x.GoodDays; need = [int]$x.Need; jobs = @($x.Jobs) } })
                classes = @(foreach ($x in @($script:EpsGuardClasses)) { $o = [ordered]@{}; foreach ($k in $x.Keys) { $o[$k] = $x[$k] }; $o['kind'] = (Get-EpsGuardKindText -Class "$($x.class)"); $o }); neverReleasable = @($script:EpsNeverReleasable) }) } }
        # 2.1.104 GUARD-1.6: a SuperAdmin releases ONE held tagging run - its exact plan (the plan hash), one run on everyone, a
        # reason, audited (guard.release.approve; before 2.1.145 guard.release). The engine checks the signed request, the role and the plan.
        @{ Method = 'POST'; Pattern = '^/api/guards/(?<job>UserTagging|DeviceTagging)/release$'; Summary = 'Release a guard: ONE run with exactly the held plan (its plan hash) is let through; a changed plan is held again.'; Body = 'runId, planHash, reason'; Public = $false
           Role = 'SuperAdmin'; Action = 'guard.release.approve'; NeedsReason = $true; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString; $job = if ("$($m.job)" -match '^(?i)user') { 'UserTagging' } else { 'DeviceTagging' }; $gid = "eps.$($job.ToLowerInvariant()).mass-change"; $t = "Guard|$gid"
            $no = { param($s, $e) New-EpsWebResponse -Status $s -Body @{ error = $e } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $e } }
            # 2.1.111 NO-REASON-1: no reason required (the audit stores "no reason given")
            $g = @(Get-EpsActiveGuards -ConnectionString $cs | Where-Object { $_.Id -eq $gid })[0]
            if (-not $g) { return & $no 409 'this guard holds nothing now' }
            if ("$($c.Body.runId)" -ne "$($g.RunId)" -or "$($c.Body.planHash)" -ne "$($g.PlanHash)" -or "$($g.PlanHash)" -notmatch '^[0-9a-f]{64}$') { return & $no 409 'the held run or its plan changed since the page was read - reload the Guards view' }
            # 2.1.148: a run on some people is let through on the same people (its own stored scope)
            $sc = [ordered]@{}; if ("$($g.Scope)") { try { $so = "$($g.Scope)" | ConvertFrom-Json -AsHashtable; foreach ($k in $so.Keys) { if ($k -ne 'GuardRelease') { $sc[$k] = $so[$k] } } } catch { return & $no 409 'the people of the held run could not be read - run it again' } }
            $sc.GuardRelease = [ordered]@{ RunId = "$($g.RunId)"; PlanHash = "$($g.PlanHash)" }
            $rq = New-EpsSignedJobRequest -Ctx $c -Job $job -Mode 'Apply' -Scope $sc
            New-EpsWebResponse -Status 202 -Body @{ requestId = $rq; queued = $true; text = "Release requested: ONE Apply run on $(if ($g.Scoped) { 'the same people' } else { 'everyone' }), let through only when its plan is exactly the held one. A changed plan is held again." } `
                -Audit @{ Target = $t; After = @{ requestId = $rq; job = $job; runId = "$($g.RunId)"; planHash = "$($g.PlanHash)" } } } }
        # 2.1.104 GUARD-STRICT pt 3: a SuperAdmin ends the stricter period early, with a reason - applied by the engine (eps.Setting is
        # the engine's), audited guard.strict.end; the header then shows who (the role) ended it and when
        @{ Method = 'POST'; Pattern = '^/api/guards/strict/end$'; Summary = 'End the strict-mode warnings early: for 24 hours after a release that changed engine code, a run that reaches half of a limit is marked as an anomaly (it still runs; the limits never change).'; Body = 'reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'guard.strict.end'; NeedsReason = $true; Handler = { param($c, $m)
            # 2.1.111 NO-REASON-1: no reason required
            $r = Stop-EpsGuardStrict -ConnectionString $c.Ctx.ConnectionString -Reason $(if ("$($c.Body.reason)".Trim()) { "$($c.Body.reason)".Trim() } else { 'no reason given' }) -Role 'SuperAdmin'
            if ($r.Status -ne 200) { return New-EpsWebResponse -Status $r.Status -Body @{ error = $r.Text } -Audit @{ Target = 'GuardMode'; Outcome = 'refused'; OutcomeText = $r.Text } }
            New-EpsWebResponse -Body @{ ok = $true; text = $r.Text } -Audit @{ Target = 'GuardMode'; Before = @{ mode = 'Strict' }; After = @{ mode = 'Normal'; endedBy = 'SuperAdmin' } } } }
        @{ Method = 'GET'; Pattern = '^/api/runs/(?<id>[0-9a-fA-F-]{36})$'; Summary = 'One run: its counts, its log and its tag changes by status.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $p = @{ id = [guid]$m.id }
            $run = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $p -Query 'SELECT * FROM eps.Run WHERE RunId = @id'))[0]
            if (-not $run) { return New-EpsWebError 404 'no such run' }
            Update-EpsWebHeldRuns -ConnectionString $c.Ctx.ConnectionString -Rows @($run)   # 2.1.148
            # JOB-PROGRESS point 3 (2.1.104): the run report shows the same progress record as the Jobs page while it runs
            $prog = if ("$($run.Status)" -eq 'Running' -and $run.StartedAtUtc) { try { Get-EpsRunProgressView -StartedUtc ([datetime]$run.StartedAtUtc) -NowUtc ([datetime]::UtcNow) -Phase "$($run.Phase)" -Done $run.PhaseDone -Total $run.PhaseTotal -PhaseSinceUtc $run.PhaseSinceUtc -UsualMinutes @(Get-EpsJobUsualMinutes -ConnectionString $c.Ctx.ConnectionString -Job "$($run.Job)") -Job "$($run.Job)" } catch { $null } }
            $chg = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $p -Query 'SELECT Status, COUNT(*) AS Count, COUNT(DISTINCT ObjectId) AS People FROM eps.TagChange WHERE RunId = @id GROUP BY Status')
            # 2.1.147 (owner 2026-12-17: "i dont understand this logs"): the run in words, above its raw log
            $words = @(try { Get-EpsTagRunWordsView -ConnectionString $c.Ctx.ConnectionString -Run $run -Counts $chg } catch { })
            New-EpsWebResponse -Body @{ run = $run; progress = $prog; words = $words; changes = $chg
                log = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $p -Query 'SELECT TOP (5000) Seq, AtUtc, Level, Message FROM eps.RunLog WHERE RunId = @id ORDER BY AtUtc, Seq')) } } }   # (the watchdog's lines have a Seq range of their own: time first)
        @{ Method = 'GET'; Pattern = '^/api/changes$'; Summary = 'The tag changes the jobs made or planned, newest first, one page at a time.'; Body = 'runId, status, q (search in name, values and persona); page, pageSize'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $pg = Get-EpsWebPaging $c.Query; $f = Get-EpsWebChangeFilter $c.Query; $f.P.k = $pg.Skip; $f.P.n = $pg.Size
            New-EpsWebResponse -Body @{ total = Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters $f.P -Query "SELECT COUNT(*) FROM eps.TagChange $($f.Where)"
                rows = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $f.P -Query "SELECT ChangeId, RunId, AtUtc, ObjectType, ObjectName, ObjectId, Directory, TagType, Attribute, OldValue, NewValue, Reason, Persona, Status, Via, Error FROM eps.TagChange $($f.Where) ORDER BY ChangeId DESC OFFSET @k ROWS FETCH NEXT @n ROWS ONLY")) } } }
        @{ Method = 'GET'; Pattern = '^/api/changes/export$'; Summary = 'The tag changes that match the filter as a CSV file (at most 200,000 rows).'; Body = 'runId, status, q'; Public = $true
           Role = 'Reader'; Action = 'changes.export'; Handler = { param($c, $m)
            $f = Get-EpsWebChangeFilter $c.Query; $cols = 'ChangeId', 'RunId', 'AtUtc', 'ObjectType', 'ObjectName', 'ObjectId', 'Directory', 'TagType', 'Attribute', 'OldValue', 'NewValue', 'Reason', 'Persona', 'Status', 'Via', 'Error'
            # 2.1.96 B-H1: at most 20,000 rows inside the request (over it = 413 job, the page asks the engine); 200,000 in the job
            $cap = Get-EpsWebExportCap $c; $f.P.cap1 = $cap + 1
            # 2.1.102: COUNT first (as the audit export) - a too-big export is refused without reading its rows
            $n = [int](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters $f.P -Query "SELECT COUNT(*) FROM (SELECT TOP (@cap1) ChangeId FROM eps.TagChange $($f.Where)) t")
            if ($n -gt $cap) { return New-EpsWebExportTooBig -Context $c -Target 'TagChange' }   # SEC-AUDIT-1 S9
            $rows = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $f.P -Query "SELECT TOP (@cap1) $($cols -join ', ') FROM eps.TagChange $($f.Where) ORDER BY ChangeId DESC")
            if ($rows.Count -gt $cap) { return New-EpsWebExportTooBig -Context $c -Target 'TagChange' }   # rows added between the two reads
            New-EpsWebTableFile -Context $c -Rows $rows -Columns $cols -FileName 'eps-tag-changes' -Sheet 'Tag changes' `
                -Audit @{ Target = 'TagChange'; After = @{ filter = $f.Echo; rows = $rows.Count } } } }
        # SEC-08 row 10 (no person needs database admin rights): what Deploy-EpsAzureMonitorAlerts.ps1 builds the external
        # alarm from - the enabled break-glass accounts, the enabled tag types' attributes, the tamper allow list - as ONE
        # file to download and pass to the script (-InputFile); the script reads no SQL
        @{ Method = 'GET'; Pattern = '^/api/tamper/alarm-inputs$'; Summary = 'The inputs of the external Azure Monitor alarm (Deploy-EpsAzureMonitorAlerts.ps1 -InputFile): the enabled break-glass accounts, the watched tag attributes and the tamper allow list.'; Public = $false
           Role = 'Admin'; Action = 'tamper.alarm-inputs.export'; Handler = { param($c, $m)   # AUD-01: the break-glass list leaving the app is a READ mark
            $kinds = Get-EpsBreakGlassKindMap -ConnectionString $c.Ctx.ConnectionString   # 2.1.152 BREAKGLASS-PAGE-1: each Entra account's kind (the alarm rules per kind)
            $acc = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query "SELECT UserPrincipalName, Directory, CAST(ObjectId AS NVARCHAR(36)) AS ObjectId, Sid FROM eps.BreakGlassAccount WHERE Enabled = 1" | ForEach-Object {
                if ("$($_.Directory)" -eq 'AD') { [ordered]@{ Directory = 'AD'; Name = ("$($_.UserPrincipalName)" -split '@')[0]; Sid = "$($_.Sid)" } } else { [ordered]@{ Directory = 'Entra'; UserPrincipalName = "$($_.UserPrincipalName)"; ObjectId = "$($_.ObjectId)"; Kind = "$($kinds["$($_.UserPrincipalName)".Trim().ToLowerInvariant()])" } } })
            $att = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query 'SELECT DISTINCT Attribute FROM eps.TagType WHERE Enabled = 1' | ForEach-Object { "$($_.Attribute)" })
            $al = "$(Get-EpsSetting -ConnectionString $c.Ctx.ConnectionString -Name 'TamperMonitor.AllowList' -Default '')"
            $rcp = Get-EpsBreakGlassAlarmRecipients -ConnectionString $c.Ctx.ConnectionString
            New-EpsWebResponse -Body ([ordered]@{ kind = 'eps-alarm-inputs'; version = $c.Ctx.Version; createdUtc = [datetime]::UtcNow.ToString('o'); accounts = @($acc)
                # 2.1.128 (build (3) review A LOW): the stored ObjectId can lag the tenant (a recreated account) until the hourly targeting read
                # corrects it - the alarm rules match the user principal name OR the id (Get-EpsAzureMonitorRules), never the id alone
                matchNote = 'The alarm matches each Entra break-glass account by its user principal name OR its object id; the object id is the one Entra Policy Suite last read (the hourly targeting read keeps it true).'; watchedAttributes = @($att); allowList = @(if ($al.Trim()) { try { $al | ConvertFrom-Json } catch { } })
                # 2.1.152 BREAKGLASS-PAGE-1: the trusted admins the action group sends to (BreakGlass.AlarmMail / BreakGlass.AlarmSms)
                recipients = $rcp }) `
                -Audit @{ Target = 'AlarmInputs'; After = @{ accounts = @($acc).Count; watchedAttributes = @($att).Count; allowList = [bool]$al.Trim(); recipientsMail = @($rcp.Email).Count; recipientsSms = @($rcp.Sms).Count } } } }   # review A6: the recipients counted, never listed
        @{ Method = 'GET'; Pattern = '^/api/tamper$'; Summary = 'The tamper events: tag values changed outside Entra Policy Suite.'; Body = 'status: one state, e.g. Open'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $p = @{ s = "$($c.Query.status)" }
            # 2.1.147 BG-GONE-1: when the break-glass accounts were last checked ($null = no account in use on the list, or no check yet)
            $bgAt = @((Get-EpsBreakGlassAliveState -ConnectionString $c.Ctx.ConnectionString).Values | ForEach-Object { (ConvertTo-EpsBreakGlassAliveView -Entry $_).AtUtc } | Where-Object { $_ } | Sort-Object)[-1]
            New-EpsWebResponse -Body @{ breakGlassCheckedUtc = $bgAt; rows = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $p -Query "SELECT TOP (2000) EventId, FoundAtUtc, ObjectType, ObjectName, ObjectId, TagType, Attribute, OldValue, NewValue, Severity, Initiator, InitiatorKind, FoundBy, Detail, Status, ResolvedBy, ResolvedAtUtc, AlertedAtUtc FROM eps.TamperEvent WHERE (@s = '' OR Status = @s) ORDER BY FoundAtUtc DESC")) } } }
        @{ Method = 'POST'; Pattern = '^/api/tamper/(?<id>\d+)/accept$'; Summary = 'Accept an open tamper event: the new value stays (the engine closes the event at its next run).'; Public = $true
           Role = 'Admin'; Action = 'tamper.event.accept.request'; NeedsReason = $true; Handler = { param($c, $m)
            $id = [long]$m.id
            $before = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ id = $id } -Query 'SELECT EventId, Status, ObjectName, Attribute, OldValue, NewValue, Detail FROM eps.TamperEvent WHERE EventId = @id')[0]
            if (-not $before) { return New-EpsWebError 404 'no such event' }
            # 2.1.131 BG-REUSE-1: a reused break-glass sign-in name is answered only by its own two actions
            if ("$($before.Attribute)" -eq 'breakGlassAccount') { return New-EpsWebResponse -Status 409 -Body @{ error = 'This finding has no Accept: pick Keep the stored account, or (a SuperAdmin) Use the new account instead.' } -Audit @{ Target = "TamperEvent|$id"; Outcome = 'refused'; OutcomeText = 'break-glass sign-in name finding' } }
            if ("$($before.Attribute)" -eq $script:EpsBreakGlassGoneAttribute) { return New-EpsWebResponse -Status 409 -Body @{ error = 'This finding has no Accept: it closes by itself when the account works again in Entra or is taken off the break-glass list.' } -Audit @{ Target = "TamperEvent|$id"; Outcome = 'refused'; OutcomeText = 'break-glass account finding' } }   # 2.1.147 BG-GONE-1
            if ($before.Status -ne 'Open') { return New-EpsWebResponse -Status 409 -Body @{ error = "the event is $($before.Status), not Open" } -Audit @{ Target = "TamperEvent|$id"; Outcome = 'refused'; OutcomeText = "not Open ($($before.Status))" } }
            # Invardia 2026-11-13 (e): a restore waiting for the hybrid worker would still write the old value after an accept
            if ("$($before.Detail)" -match '\[restore (queued for the hybrid worker|applied in AD)[^\]]*\]\s*$') { return New-EpsWebResponse -Status 409 -Body @{ error = 'a restore of this event is waiting for the hybrid worker - accept it after the restore is read back or marked not applied' } -Audit @{ Target = "TamperEvent|$id"; Outcome = 'refused'; OutcomeText = 'restore pending' } }
            $before = $before | Select-Object EventId, Status, ObjectName, Attribute, OldValue, NewValue   # the audit's Before as before (no Detail)
            # SECURE-WEB-1 / review G point 5 (2.1.33): the web identity no longer writes eps.TamperEvent - closing a tamper
            # alarm goes through the signed-request gate like a restore; the engine checks the admin's token and closes it
            # one accept at a time per event (review of 2.1.33): a second click before the engine ran is refused, not queued
            $waitAcc = Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters @{ s = (@{ accept = @($id) } | ConvertTo-Json -Compress) } -Query "SELECT TOP 1 CONVERT(NVARCHAR(36), RequestId) FROM eps.JobRequest WHERE Job = 'TamperMonitor' AND Status IN ('Pending', 'Dispatched', 'Running') AND Scope = @s"
            if ($waitAcc) { return New-EpsWebResponse -Status 409 -Body @{ error = 'this change is already being accepted - it closes at the next monitor run'; requestId = "$waitAcc" } -Audit @{ Target = "TamperEvent|$id"; Outcome = 'refused'; OutcomeText = 'an accept is already waiting' } }
            $rq = New-EpsSignedJobRequest -Ctx $c -Job 'TamperMonitor' -Mode 'Apply' -Scope @{ accept = @($id) }
            New-EpsWebResponse -Status 202 -Body @{ requestId = $rq; text = 'The engine records the accept at its next run (within minutes).' } -Audit @{ Target = "TamperEvent|$id ($($before.ObjectName) $($before.Attribute))"; Before = $before; After = @{ requestId = $rq } } } }
        @{ Method = 'POST'; Pattern = '^/api/tamper/(?<id>\d+)/restore$'; Summary = 'Ask the engine to write the earlier value back for an open tamper event (at its next run).'; Public = $false
           Role = 'Admin'; Action = 'tamper.event.restore.request'; NeedsReason = $true; Handler = { param($c, $m)
            $id = [long]$m.id
            $ev = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ id = $id } -Query 'SELECT EventId, Status, ObjectName, Attribute FROM eps.TamperEvent WHERE EventId = @id')[0]
            if (-not $ev) { return New-EpsWebError 404 'no such event' }
            if ($ev.Status -ne 'Open') { return New-EpsWebResponse -Status 409 -Body @{ error = "the event is $($ev.Status), not Open" } -Audit @{ Target = "TamperEvent|$id"; Outcome = 'refused'; OutcomeText = "not Open ($($ev.Status))" } }
            # 2.1.131 BG-REUSE-1: a reused break-glass sign-in name has no Restore
            if ("$($ev.Attribute)" -eq 'breakGlassAccount') { return New-EpsWebResponse -Status 409 -Body @{ error = 'This finding has no Restore: pick Keep the stored account, or (a SuperAdmin) Use the new account instead.' } -Audit @{ Target = "TamperEvent|$id"; Outcome = 'refused'; OutcomeText = 'break-glass sign-in name finding' } }
            if ("$($ev.Attribute)" -eq $script:EpsBreakGlassGoneAttribute) { return New-EpsWebResponse -Status 409 -Body @{ error = 'This finding has no Restore here: restore or enable the account in Entra, or take it off the break-glass list.' } -Audit @{ Target = "TamperEvent|$id"; Outcome = 'refused'; OutcomeText = 'break-glass account finding' } }   # 2.1.147 BG-GONE-1
            $rq = New-EpsSignedJobRequest -Ctx $c -Job 'TamperMonitor' -Mode 'Apply' -Scope @{ restore = @($id) }
            New-EpsWebResponse -Status 202 -Body @{ requestId = $rq; text = 'The engine restores the value at its next run.' } -Audit @{ Target = "TamperEvent|$id ($($ev.ObjectName) $($ev.Attribute))"; After = @{ requestId = $rq } } } }
        # 2.1.131 BG-REUSE-1 (design agreed with Invardia): a break-glass account's sign-in name that now belongs to another user (the
        # tamper monitor's High finding, Attribute 'breakGlassAccount'). Two answers, applied by the engine from the signed request
        # (Save-EpsBreakGlassReuseDecision checks the finding and the stored id again): (a) keep the stored account - recommended, an
        # Admin, recorded and read back; (b) use the new account - a SuperAdmin (no reason needed: NO-REASON-1), read back and mailed. Both audited.
        @{ Method = 'POST'; Pattern = '^/api/tamper/(?<id>\d{1,18})/breakglass/keep$'; Summary = 'Keep the stored account as the break-glass account when its sign-in name now belongs to another user (recommended). The new user gets nothing.'; Body = 'reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'breakglass.reuse.keep'; NeedsReason = $true
           Precheck = { param($c, $m) Test-EpsWebBreakGlassReuse -Context $c -EventId ([long]$m.id) -Decision 'keep' }
           Handler = { param($c, $m)
            $id = [long]$m.id
            if ($no = Test-EpsWebBreakGlassReuse -Context $c -EventId $id -Decision 'keep') { return $no }
            $s = Save-EpsBreakGlassReuseDecision -ConnectionString $c.Ctx.ConnectionString -EventId $id -Decision 'keep' -By "$($c.Caller.identity)" -Role "$($c.Role)" -Reason "$($c.Body.reason)"
            ConvertTo-EpsWebBreakGlassReuseAnswer -Id $id -Result $s } }
        @{ Method = 'POST'; Pattern = '^/api/tamper/(?<id>\d{1,18})/breakglass/use-new$'; Summary = 'Use the new user as the break-glass account instead of the stored one, when its sign-in name now belongs to another user. SuperAdmin only; mailed to the alert recipients.'; Body = 'reason (optional)'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'breakglass.reuse.replace'; NeedsReason = $true
           Precheck = { param($c, $m) Test-EpsWebBreakGlassReuse -Context $c -EventId ([long]$m.id) -Decision 'replace' }
           Handler = { param($c, $m)
            $id = [long]$m.id
            if ($no = Test-EpsWebBreakGlassReuse -Context $c -EventId $id -Decision 'replace') { return $no }
            $s = Save-EpsBreakGlassReuseDecision -ConnectionString $c.Ctx.ConnectionString -EventId $id -Decision 'replace' -By "$($c.Caller.identity)" -Role "$($c.Role)" -Reason "$($c.Body.reason)"
            ConvertTo-EpsWebBreakGlassReuseAnswer -Id $id -Result $s } }
        @{ Method = 'GET'; Pattern = '^/api/jobs$'; Summary = 'The jobs with their schedule, on / off and last run, and the latest 200 job requests.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $impl = @{}; foreach ($d in Get-EpsDefaultJobSchedule) { $impl[$d.Job] = [bool]$d.Implemented }
            # 2.1.90 UX-A (owner 2026-12-05 "here it is red, but what is the problem"): the last status is the last REAL run's
            # (Get-EpsRealRunFilter - the rule of the red count), with its run id, held reason, first error line and whether
            # someone marked it seen; LastAnyRunUtc = the newest run of any kind (a Preview, a test run)
            $rows = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query "SELECT s.Job, s.Schedule, s.Enabled, s.LastStartedUtc, s.LastStartResult, r.Status AS LastStatus, r.StartedAtUtc AS LastRunUtc, r.RunId AS LastRunId, r.Mode AS LastMode, r.HeldReason AS LastHeldReason, r.AckedAtUtc AS LastAckedAtUtc, e.Message AS LastError, CASE WHEN r.Status = N'Succeeded' AND $(Get-EpsSourceGapFilter -Alias 'r') THEN r.SummaryJson END AS LastSummaryGap, z.StartedAtUtc AS LastAnyRunUtc FROM eps.JobSchedule s OUTER APPLY (SELECT TOP (1) x.RunId, x.Job, x.Mode, x.Status, x.StartedAtUtc, x.HeldReason, x.AckedAtUtc, x.SummaryJson FROM eps.Run x WHERE x.Job = s.Job AND $(Get-EpsRealRunFilter -Alias 'x') ORDER BY x.StartedAtUtc DESC) r OUTER APPLY (SELECT TOP (1) l.Message FROM eps.RunLog l WHERE l.RunId = r.RunId AND l.Level = N'Error' AND r.Status IN (N'Failed', N'PartlyFailed', N'Held') ORDER BY l.AtUtc, l.Seq) e OUTER APPLY (SELECT TOP (1) y.StartedAtUtc FROM eps.Run y WHERE y.Job = s.Job ORDER BY y.StartedAtUtc DESC) z WHERE s.Job <> N'UpdateNowForce' ORDER BY s.Job"))   # (UPDATE-NOW-FORCE-1 round 5: the forced order's state row is no job)
            Update-EpsWebHeldRuns -ConnectionString $c.Ctx.ConnectionString -Rows $rows -Status 'LastStatus' -Text 'LastHeldReason'   # 2.1.148
            foreach ($r in $rows) {
                # the sources the last run could not read (the whole summary is not sent - it can be large)
                $gap = if ($r.LastSummaryGap -is [string]) { ConvertTo-EpsSourceGap -SummaryJson $r.LastSummaryGap }
                $r.PSObject.Properties.Remove('LastSummaryGap'); $r | Add-Member -NotePropertyName LastUnread -NotePropertyValue $gap
                if ($r.LastError -is [string] -and $r.LastError.Length -gt 400) { $r.LastError = "$($r.LastError)".Substring(0, 400) + '...' }
            }
            # ADMIN-WALK: the next start per job (an off or manual job has none), in the install's time zone
            $tzn = "$(Get-EpsSetting -ConnectionString $c.Ctx.ConnectionString -Name 'Platform.TimeZone' -Default 'UTC')"; $now0 = [datetime]::UtcNow
            $tzo = try { [TimeZoneInfo]::FindSystemTimeZoneById($tzn) } catch { $tzn = 'UTC'; [TimeZoneInfo]::Utc }
            $toLocal = { param($u) [TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind([datetime]$u, 'Utc'), $tzo).ToString('yyyy-MM-dd HH:mm') }
            # SCHED-1 (2.1.104): an interval job's next start = its last run's END + N; JOB-PROGRESS (12.20): the running run's
            # phase record + the usual lengths. Their own reads, each in try: a database before schema v53 keeps the page as it was
            $fb = @{}; foreach ($d in Get-EpsDefaultJobSchedule) { if ($d.FinishBased) { $fb[$d.Job] = $true } }
            $ends = @{}; try { foreach ($e in @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query 'SELECT Job, MAX(EndedAtUtc) AS LastEnded FROM eps.Run WHERE EndedAtUtc IS NOT NULL GROUP BY Job')) { $ends["$($e.Job)"] = $e.LastEnded } } catch { }
            $runningNow = @{}; try { foreach ($e in @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query "SELECT Job, RunId, StartedAtUtc, Phase, PhaseDone, PhaseTotal, PhaseSinceUtc, ProgressAtUtc FROM eps.Run WHERE Status = N'Running' AND StartedAtUtc > DATEADD(DAY, -7, SYSUTCDATETIME()) ORDER BY StartedAtUtc")) { $runningNow["$($e.Job)"] = $e } } catch { }
            foreach ($r in $rows) {
                $r | Add-Member -NotePropertyName Implemented -NotePropertyValue ([bool]$impl[$r.Job])
                $fin = [bool](Test-EpsFinishBasedSchedule -Job "$($r.Job)" -Schedule "$($r.Schedule)" -DefaultFinishBased ([bool]$fb[$r.Job]))
                $le = $ends["$($r.Job)"]
                $r | Add-Member -NotePropertyName FinishBased -NotePropertyValue $fin
                $r | Add-Member -NotePropertyName LastEndedUtc -NotePropertyValue $(if ($le -and $le -isnot [DBNull]) { ConvertTo-EpsWebTime ([datetime]$le) })
                $r | Add-Member -NotePropertyName LastEndedLocal -NotePropertyValue $(if ($le -and $le -isnot [DBNull]) { & $toLocal $le })
                $rn = $runningNow["$($r.Job)"]
                $r | Add-Member -NotePropertyName Progress -NotePropertyValue $(if ($rn) { try { $pv = Get-EpsRunProgressView -StartedUtc ([datetime]$rn.StartedAtUtc) -NowUtc $now0 -Phase "$($rn.Phase)" -Done $rn.PhaseDone -Total $rn.PhaseTotal -PhaseSinceUtc $rn.PhaseSinceUtc -UsualMinutes @(Get-EpsJobUsualMinutes -ConnectionString $c.Ctx.ConnectionString -Job "$($r.Job)") -Job "$($r.Job)"; $pv.runId = "$($rn.RunId)"; $pv.startedUtc = ConvertTo-EpsWebTime ([datetime]$rn.StartedAtUtc); $pv } catch { $null } })
                $nx = if ($r.Enabled -and $impl[$r.Job] -and (Get-Command Get-EpsNextRunUtc -ErrorAction SilentlyContinue)) { Get-EpsNextRunUtc -Schedule "$($r.Schedule)" -NowUtc $now0 -LastStartedUtc $(if ($r.LastStartedUtc) { [datetime]$r.LastStartedUtc }) -TimeZone $tzn -FinishBased:$fin -LastEndedUtc $(if ($le -and $le -isnot [DBNull]) { [datetime]$le }) }
                # 2.1.139 (found when 2.1.138 was released): CA Policy Analyzer's own schedule is 'manual' (a monitor or Analyse now
                # starts it), but CA-DAILY-ANALYSIS-1 analyzes every policy daily - the row says that, with its next run, and when it is off
                if ("$($r.Job)" -eq 'CAPolicyAnalyzer' -and (Get-Variable -Name EpsCaDaily -Scope Script -ErrorAction SilentlyContinue)) {
                    $don = "$(Get-EpsSetting -ConnectionString $c.Ctx.ConnectionString -Name $script:EpsCaDaily.Setting -Default 'true')" -eq 'true' -and [bool]$r.Enabled
                    $dnx = if ($don) { Get-EpsNextRunUtc -Schedule $script:EpsCaDaily.Schedule -NowUtc $now0 -LastStartedUtc $null -TimeZone $tzn }
                    $r | Add-Member -NotePropertyName DailyAnalysis -NotePropertyValue ([ordered]@{ on = $don; schedule = $script:EpsCaDaily.Schedule; setting = $script:EpsCaDaily.Setting })
                    if ($dnx) { $nx = $dnx }
                }
                $r | Add-Member -NotePropertyName NextRunUtc -NotePropertyValue $(if ($nx) { ConvertTo-EpsWebTime $nx })
                # ADMIN-WALK-2 N3: the next start ALSO in the install's time zone - the zone the schedule is written in
                $r | Add-Member -NotePropertyName NextRunLocal -NotePropertyValue $(if ($nx) { & $toLocal $nx })
                # 2.1.103 THROTTLE-IS-NORMAL: a last run that failed ONLY by throttling is amber 'throttled', never red failed
                # v2 (2.1.138): LastFault says which - throttled (429) or no-answer (a Microsoft service did not answer)
                $lf = Get-EpsWebServiceFault -Status "$($r.LastStatus)" -Text "$($r.LastHeldReason) $($r.LastError)"
                $r | Add-Member -NotePropertyName LastThrottled -NotePropertyValue ([bool]$lf); $r | Add-Member -NotePropertyName LastFault -NotePropertyValue $lf
            }
            # 2.1.159 SECURITY-LANE-1: under the Update job, what an off switch means for security updates ('' = nothing to say). Its own read, in try
            try {
                if (Get-EpsSecurityLaneLive) {
                    $laneOn = { param($k) "$(Get-EpsSetting -ConnectionString $c.Ctx.ConnectionString -Name $k -Default 'true')" -eq 'true' }
                    foreach ($r in @($rows | Where-Object { "$($_.Job)" -eq 'Update' })) { $r | Add-Member -NotePropertyName SecurityNote -NotePropertyValue (Get-EpsUpdateJobNote -JobsOn (& $laneOn 'Platform.JobsEnabled') -JobOn ([bool]$r.Enabled) -UpdatesOn (& $laneOn 'Update.Enabled')); $r | Add-Member -NotePropertyName SecurityNoteOff -NotePropertyValue (Get-EpsUpdateJobNote -JobOn $false) }
                }
            } catch { }
            # 2.1.135 (owner 2026-12-14: "it newer shows as started or succeedd"): a request not started yet (Pending / Dispatched) is the
            # job's state on the page - Waiting / Starting with the engine's reason - instead of a bare "Started"
            try {
                $pend = @{}; foreach ($q in @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query "SELECT Job, Status, StatusText, RequestedAtUtc FROM eps.JobRequest WHERE Status IN (N'Pending', N'Dispatched') ORDER BY RequestedAtUtc")) { $pend["$($q.Job)"] = $q }
                foreach ($r in $rows) { $q = $pend["$($r.Job)"]
                    $r | Add-Member -NotePropertyName PendingRequest -NotePropertyValue $(if ($q) { [ordered]@{ status = $(if ("$($q.Status)" -eq 'Dispatched') { 'Starting' } else { 'Waiting' }); text = $(if ($q.StatusText -is [string] -and "$($q.StatusText)".Trim()) { "$($q.StatusText)" } elseif ("$($q.Status)" -eq 'Dispatched') { 'the engine is starting it' } else { 'waits for the engine to take it' }); atUtc = (ConvertTo-EpsWebTime $q.RequestedAtUtc) } }) -Force }
            } catch { }
            # 2.1.157: the page is open to Readers - the reason and the result of a request about a Temporary Access Pass name people: only a SuperAdmin
            # reads them here (as on Pending changes); decided in the statement, so the names never leave the database for another role
            $tapPath = "(CASE WHEN ISJSON(Scope) = 1 THEN JSON_VALUE(Scope, '$.path') END)"; $tapRow = "($tapPath LIKE N'/api/authreg/tap%' OR $tapPath LIKE N'/api/breakglass/tap%')"
            $rqText = if ("$($c.Role)" -eq 'SuperAdmin') { 'StatusText, EndJson, RunId, Reason' } else { "CASE WHEN $tapRow THEN N'Only a SuperAdmin sees the result of a Temporary Access Pass change' ELSE StatusText END AS StatusText, EndJson, RunId, CASE WHEN $tapRow THEN NULL ELSE Reason END AS Reason" }
            # 2.1.162 CA-MOVE-1: Conditional Access > Move to EPS-assigned groups counts as its own job, with its history (its own read; none before schema v68)
            $caMove = try { (Invoke-EpsWebTgt 'Get-EpsCaMoveJobRow' @{ ConnectionString = $c.Ctx.ConnectionString }).Value } catch { $null }
            # 2.1.162 INTUNE-MOVE-1: Intune > Move to EPS-assigned groups too (none before schema v71)
            $intuneMove = try { (Invoke-EpsWebTgt 'Get-EpsIntuneMoveJobRow' @{ ConnectionString = $c.Ctx.ConnectionString }).Value } catch { $null }
            New-EpsWebResponse -Body @{ rows = $rows; timeZone = $tzn; caMove = $caMove; intuneMove = $intuneMove; workersHung = @(Get-EpsWorkersHung -ConnectionString $c.Ctx.ConnectionString)   # 2.1.96 item 3
                workersDrained = @(Get-EpsWorkersDrained -ConnectionString $c.Ctx.ConnectionString)   # 2.1.120 (admin walk-through)
                requests = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query "SELECT TOP (200) RequestId, Job, Mode, RequestedBy, RequestedAtUtc, Status, $rqText FROM eps.JobRequest ORDER BY RequestedAtUtc DESC")) } } }
        # SECIMG-1 (2.1.74, owner 2026-11-25: "Baseline Image Security Update release log menu item"; the read path agreed
        # with Invardia 2026-11-26): the Security image release overview - this install's own security image releases as
        # the ENGINE last read them from Invardia. The web app never calls Invardia and holds no install key: it reads the
        # stored rows (as stored, nothing computed - TELEMETRY-SAME-1), the read's status and its time ("as of").
        @{ Method = 'GET'; Pattern = '^/api/security-image-releases$'; Summary = 'This install''s security image releases as last read from Invardia, with the status and time of that read.'; Body = 'days: 7, 30, 90 or 365 (anything else is 90)'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $days = Get-EpsSecImgDays -Value "$($c.Query.days)"
            $st = "$(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'secimg.status'")"
            # 2.1.119 fix round: the stored ImageLabel is read so the page names Microsoft's image (SEC-LANGUAGE-1); a database
            # whose schema step has not added the column yet is read without it (the page then says "Microsoft base image update")
            $hasLbl = "$(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Query "SELECT CASE WHEN COL_LENGTH('eps.SecurityImageRelease', 'ImageLabel') IS NULL THEN 0 ELSE 1 END")".Trim() -eq '1'
            $lblCol = if ($hasLbl) { ', ImageLabel' } else { '' }
            $rows = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ c = [datetime]::UtcNow.AddDays(-$days) } -Query "SELECT TOP (1000) Product, Version, DetectedAtUtc, StartedAtUtc, RingsJson, HoursToNewestRing, NewestRing, InProgress, Replaced, What$lblCol, FetchedAtUtc FROM eps.SecurityImageRelease WHERE DetectedAtUtc >= @c OR StartedAtUtc >= @c ORDER BY COALESCE(StartedAtUtc, DetectedAtUtc) DESC, SecurityImageReleaseId")
            # 2.1.121 (reviewer D LOW): what each part RUNS now (the heartbeat's runningImages) - the Microsoft base version + digest
            $runJ = try { "$(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters @{ n = 'update.runningImages' } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')" } catch { '' }
            New-EpsWebResponse -Body (ConvertTo-EpsSecImgAnswer -Rows $rows -StatusJson $st -Days $days -RunningJson $runJ) } }
        @{ Method = 'POST'; Pattern = '^/api/jobs/(?<job>[A-Za-z]{2,40})/run$'; Summary = 'Request a job run now: Preview (plan only, nothing written) or Apply. A tagging job takes an optional test scope.'; Body = 'mode: Preview or Apply; scopeName: a saved scope, or scope: a scope given now (tagging jobs only); createMissing: only false (a page from before 2.1.150 that sends true is told to reload; no group is made)'; Public = $true
           Role = 'Admin'; Action = 'job.run.request'; NeedsReason = $true; Handler = { param($c, $m)
            $def = @(Get-EpsDefaultJobSchedule | Where-Object { $_.Job -eq $m.job })[0]
            if ($def.Job -eq 'CAPolicyAnalyzer') { return New-EpsWebResponse -Status 400 -Body @{ error = 'the CA Policy Analyzer is started from its own page (Analyse now / a monitor)' } -Audit @{ Target = 'Job|CAPolicyAnalyzer'; Outcome = 'refused'; OutcomeText = 'use the analyzer page' } }
            if (-not $def -or -not $def.Implemented) { return New-EpsWebResponse -Status 400 -Body @{ error = "no job '$($m.job)' in this release" } -Audit @{ Target = "Job|$($m.job)"; Outcome = 'refused'; OutcomeText = 'unknown or not implemented job' } }
            $mode = "$($c.Body.mode)"
            if ($mode -notin 'Preview', 'Apply') { return New-EpsWebResponse -Status 400 -Body @{ error = 'mode must be Preview or Apply' } -Audit @{ Target = "Job|$($m.job)"; Outcome = 'refused'; OutcomeText = "mode '$mode'" } }
            # a test scope (DESIGN §5.8: "apply on a test scope"): given here, or a saved one by name; none = everyone
            $scope = $null; $sot = @{ UserTagging = 'User'; DeviceTagging = 'Device' }[$def.Job]
            # 2.1.149 REQ-SIGNED-1: making the missing EPS groups is asked for in the request's Scope (covered by its hash), never by a text
            if ($null -ne $c.Body.createMissing) {
                if ($def.Job -ne 'TargetingMembership' -or $c.Body.createMissing -isnot [bool] -or $mode -ne 'Apply') { return New-EpsWebResponse -Status 400 -Body @{ error = 'createMissing: true or false, only for TargetingMembership with mode Apply' } -Audit @{ Target = "Job|$($def.Job)"; Outcome = 'refused'; OutcomeText = 'createMissing' } }
                # 2.1.150 (review minor): the button that sent this (Move to EPS groups) is gone - the one Groups page creates groups. A page opened
                # before the update still sends it: nothing is queued, and the person is told plainly that no group was made and to reload
                if ($c.Body.createMissing) { return New-EpsWebResponse -Status 409 -Body @{ error = 'No groups were made. This page is from before the update of Entra Policy Suite: reload the page, then create the groups on Conditional Access > Groups or Intune > Groups.' } -Audit @{ Target = "Job|$($def.Job)"; Outcome = 'refused'; OutcomeText = 'createMissing from a page before the update' } }
            }
            if ($c.Body.scopeName -or $c.Body.scope) {
                if (-not $sot) { return New-EpsWebResponse -Status 400 -Body @{ error = "$($def.Job) runs on everything it watches - it has no scope" } -Audit @{ Target = "Job|$($def.Job)"; Outcome = 'refused'; OutcomeText = 'scope on a job without one' } }
                $body = $c.Body.scope
                if ($c.Body.scopeName) {
                    $sv = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ n = "$($c.Body.scopeName)" } -Query 'SELECT ObjectType, Definition FROM eps.Scope WHERE Name = @n')[0]
                    if (-not $sv -or $sv.ObjectType -ne $sot) { return New-EpsWebResponse -Status 400 -Body @{ error = "no saved $($sot.ToLowerInvariant()) scope '$($c.Body.scopeName)'" } -Audit @{ Target = "Job|$($def.Job)"; Outcome = 'refused'; OutcomeText = 'unknown scope' } }
                    $d = $sv.Definition | ConvertFrom-Json; $body = [pscustomobject]@{ kind = $d.Kind; values = $d.Values; property = $d.Property; pattern = $d.Pattern }
                }
                $sc = ConvertTo-EpsScope -ObjectType $sot -Body $body
                if (-not $sc.Ok) { return New-EpsWebResponse -Status 400 -Body @{ error = $sc.Error } -Audit @{ Target = "Job|$($def.Job)"; Outcome = 'refused'; OutcomeText = $sc.Error } }
                $scope = $sc.Scope
            }
            # 2.1.122 (security review LOW): the Invardia Support app's job.rerun fix runs HERE only in the engine, under the signed
            # change it verified - the rerun is queued by the ENGINE itself (no evidence on the row: the support change's evidence
            # is for the Config job's Apply only and is never copied onto another job's row), and only for a job the fix catalog
            # names (read-only jobs, which need no signature)
            $rqCtx = $c
            if ("$($c.Caller.identity)" -like 'app:*') {
                $fxJobs = "$($script:EpsSupportFixCatalog['job.rerun'].KeyPattern)"
                if (-not $c.Ctx.Engine -or -not $fxJobs -or $def.Job -notmatch $fxJobs) { return New-EpsWebResponse -Status 403 -Body @{ error = 'refused: an application may start only a job the support fix catalog names' } -Audit @{ Target = "Job|$($def.Job)"; Outcome = 'refused'; OutcomeText = 'application run of a job outside the support fix catalog' } }
                $rqCtx = $c.Clone(); $rqCtx.Caller = @{ identity = "engine (Invardia support fix by $($c.Caller.identity))"; objectId = ''; evidence = ''; verifiedAtUtc = $null }
            }
            $rq = New-EpsSignedJobRequest -Ctx $rqCtx -Job $def.Job -Mode $mode -Scope $scope
            # 2.1.90 UX-C (owner 2026-12-05 "messages is not customer fiendly"): the job's name, who, when and what it does - no
            # internal job name, no "the scheduler" as the subject
            $jobWords = Get-EpsJobDisplayName -Job $def.Job
            $who = if ($sot) { if ($scope) { " on the chosen $(if ($sot -eq 'User') { 'people' } else { 'devices' })" } else { ' on everyone' } } else { '' }
            $what = if ($mode -eq 'Preview') { ' (preview, nothing written)' } elseif ($sot) { ' (writes tags)' } else { '' }
            New-EpsWebResponse -Status 202 -Body @{ requestId = $rq; text = "$jobWords will run$who$what." } -Audit @{ Target = "Job|$($def.Job)"; After = @{ requestId = $rq; mode = $mode; scope = $scope }; WhatIf = ($mode -eq 'Preview') } } }
        # a job's schedule and on / off (DESIGN §4 "every schedule is a setting the customer can change in the GUI";
        # owner 2026-10-31 TAG-TRIGGER: "i must be able to configure this in the patform for both users + device tagging")
        @{ Method = 'PUT'; Pattern = '^/api/jobs/(?<job>[A-Za-z]{2,40})/schedule$'; Summary = 'Change the schedule of a job and switch it on or off.'; Body = 'schedule: daily 01:00, weekly sun 19:00, every 3h, every 15m or manual; enabled: true / false'; Public = $true
           Role = 'Admin'; Apply = 'Engine'; Action = 'job.schedule.change'; NeedsReason = $true; Handler = { param($c, $m)
            $def = @(Get-EpsDefaultJobSchedule | Where-Object { $_.Job -eq $m.job })[0]
            $t = "JobSchedule|$($m.job)"
            if (-not $def) { return New-EpsWebResponse -Status 404 -Body @{ error = "no job '$($m.job)'" } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'unknown job' } }
            if ($def.Job -eq 'CAPolicyAnalyzer') { return New-EpsWebResponse -Status 400 -Body @{ error = 'the CA Policy Analyzer has no schedule of its own: its monitors do (CA Policy Analyzer page)' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'use the monitors' } }
            $sch = "$($c.Body.schedule)".Trim()
            try { [void](ConvertFrom-EpsSchedule -Schedule $sch) } catch { return New-EpsWebResponse -Status 400 -Body @{ error = "$($_.Exception.Message)" } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "schedule '$sch'" } }
            if ($null -eq $c.Body.enabled) { return New-EpsWebResponse -Status 400 -Body @{ error = 'enabled (true / false) is required' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'enabled missing' } }
            $en = [bool]$c.Body.enabled
            $cur = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ j = $def.Job } -Query 'SELECT Schedule, Enabled FROM eps.JobSchedule WHERE Job = @j')[0]
            # 2.1.148: a job without a row (the first minutes of an install) gets it now; nobody waits for the next check
            if (-not $cur) { [void](Sync-EpsJobSchedule -ConnectionString $c.Ctx.ConnectionString); $cur = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ j = $def.Job } -Query 'SELECT Schedule, Enabled FROM eps.JobSchedule WHERE Job = @j')[0] }
            if (-not $cur) { return New-EpsWebResponse -Status 409 -Body @{ error = 'the job has no schedule row yet - the engine creates it at its next check (every 5 minutes)' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'no row yet' } }
            $before = @{ schedule = [string]$cur.Schedule; enabled = [bool]$cur.Enabled } | ConvertTo-Json -Compress
            $after = @{ schedule = $sch; enabled = $en } | ConvertTo-Json -Compress
            $p = @{ j = $def.Job; s = $sch; e = $en } + (New-EpsJournalParameters -Actor $c.Caller.identity -Entity 'JobSchedule' -Key $def.Job -Action 'Update' -Before $before -After $after)
            [void](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -NonQuery -Parameters $p -Query "SET XACT_ABORT ON; BEGIN TRAN; UPDATE eps.JobSchedule SET Schedule = @s, Enabled = @e, UpdatedAtUtc = SYSUTCDATETIME() WHERE Job = @j; $(Get-EpsJournalSql) COMMIT;")
            # 2.1.148: one switch. On here = on, also when the job's own switch was stored as off
            if ($en) { $jk = "$($def.Job).Enabled"; $je = Get-EpsSettingEntry $jk; if ($je -and ("$($je.role)" -ne 'SuperAdmin' -or $c.Role -eq 'SuperAdmin') -and "$(Get-EpsSetting -ConnectionString $c.Ctx.ConnectionString -Name $jk -Default "$($je.default)")" -ne 'true') { [void](Save-EpsSetting -ConnectionString $c.Ctx.ConnectionString -Entry $je -Value 'true' -Actor $c.Caller.identity) } }
            New-EpsWebResponse -Body @{ ok = $true; text = "$($def.Job): $(if ($en) { "runs $sch" } else { 'switched off - the schedule no longer starts it (Run now still works)' })." } -Audit @{ Target = $t; Before = ($before | ConvertFrom-Json); After = ($after | ConvertFrom-Json) } } }
        # ---- rules (DESIGN §5.9): one card per rule; a broken reference refuses the save, everything else is a hint ----
        @{ Method = 'GET'; Pattern = '^/api/rules$'; Summary = 'The tagging rules of one object type as cards, with their hints, how many objects each rule decided in the last run, the tag types and the condition types.'; Body = 'objectType: User (default) or Device'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $ot = if ("$($c.Query.objectType)" -eq 'Device') { 'Device' } else { 'User' }
            $x = Get-EpsEditContext -ConnectionString $c.Ctx.ConnectionString
            $cards = @(Read-EpsRuleCardsForEdit -ConnectionString $c.Ctx.ConnectionString -ObjectType $ot)
            $hints = @(Get-EpsRuleHints -Cards $cards -Catalog $x.Catalog -TagTypes $x.TagTypes) + @(Get-EpsRuleShadowHints -Cards $cards -TagTypes $x.TagTypes)
            $byRule = $hints | Group-Object { "$($_.RuleId)" } -AsHashTable -AsString
            $job = if ($ot -eq 'User') { 'UserTagging' } else { 'DeviceTagging' }
            # "Matched" (RULES-UX, owner 2026-10-31 "love it"): the objects each rule decided in the last run on everyone
            $last = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ j = $job } -Query "SELECT TOP 1 RunId, Mode, StartedAtUtc, SummaryJson FROM eps.Run WHERE Job = @j AND Scope IS NULL AND Status IN ('Succeeded', 'PartlyFailed', 'Held') AND SummaryJson LIKE '%`"Matched`"%' ORDER BY StartedAtUtc DESC")[0]
            $matched = if ($last) { try { ($last.SummaryJson | ConvertFrom-Json).Matched } catch { $null } }
            # 2.1.90 UX-A (owner 2026-12-05 "the 0 matched seems wrong"): the sources that run could not read - the rules that
            # need them decided nobody, so their Matched counts are too low (the page says so)
            $mGap = if ($last) { ConvertTo-EpsSourceGap -SummaryJson "$($last.SummaryJson)" }
            # PRIORITY-1 (2.1.94): the place of each rule in the processing order of its tag type - the engine's order
            $prio = Get-EpsRulePriority -Cards $cards
            $rows = foreach ($k in $cards) {
                $o = [ordered]@{}; foreach ($n in $k.Keys) { $o[$n] = $k[$n] }; $o.UpdatedAtUtc = ConvertTo-EpsWebTime $k.UpdatedAtUtc
                $pr = $prio["$($k.RuleId)"]; $o.Priority = [int]$pr.Priority; $o.PriorityOf = [int]$pr.Of
                $o.Matched = if ($matched) { [int]($matched."$($k.RuleId)") } else { $null }
                $o.Hints = @(if ($byRule -and $byRule["$($k.RuleId)"]) { $byRule["$($k.RuleId)"] | ForEach-Object { [ordered]@{ code = $_.Code; text = $_.Text } } }); $o }
            New-EpsWebResponse -Body @{ objectType = $ot; rows = @($rows); ruleSet = 'default'; queueOn = (Test-EpsCommitQueueOn -ConnectionString $c.Ctx.ConnectionString)
                # 2.1.147: rules of an import that wait for a group this tenant never had - one quiet note with one Switch off
                waitingForGroup = @(if ($last) { try { Get-EpsRulesWaitingForGroup -Summary ($last.SummaryJson | ConvertFrom-Json) -Cards $cards } catch { } })
                matchedRun =$(if ($matched) { [ordered]@{ runId = "$($last.RunId)"; mode = $last.Mode; startedAtUtc = (ConvertTo-EpsWebTime $last.StartedAtUtc); unread = $mGap } })
                tagTypes = @(foreach ($t in @($x.TagTypes.Values | Where-Object ObjectType -eq $ot | Sort-Object Name)) { [ordered]@{ name = $t.Name; enabled = [bool]$t.Enabled; valueMode = $t.ValueMode; attribute = $t.Attribute
                    values = @($x.Values["${ot}:$($t.Name)"] | Where-Object { $_ } | ForEach-Object { [ordered]@{ value = $_.Value; isPattern = [bool]$_.IsPattern; description = $_.Description } }) } })
                conditionTypes = @(foreach ($d in @($x.Catalog.Values | Where-Object ObjectType -eq $ot | Sort-Object Id)) { [ordered]@{ id = $d.Id; description = $d.Description; kind = $d.Kind; operator = $d.Operator; shipped = [bool]$d.Shipped; modifiesValue = [bool]$d.ModifiesValue } })
                featureEnabled = "$(Get-EpsSetting -ConnectionString $c.Ctx.ConnectionString -Name "$job.Enabled" -Default 'false')" -eq 'true' } } }
        # RULES-MATCHED (owner 2026-11-03: "maybe give more context here which users are in scope like a list" / "but a button
        # with more context"): who one rule decided in a run, and why nobody when it decided nobody
        @{ Method = 'GET'; Pattern = '^/api/rules/(?<ot>User|Device)/(?<id>\d{1,9})/matched$'; Summary = 'Who one tagging rule decided in a run (the last on everyone, or runId), with the value set and the value before; paged, q, format=csv; why when nobody.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $rid = "$($c.Query.runId)"; if ($rid -and $rid -notmatch '^[0-9a-fA-F-]{36}$') { return New-EpsWebError 400 'runId: a run id' }
            $page = 1; [void][int]::TryParse("$($c.Query.page)", [ref]$page)
            $csv = "$($c.Query.format)" -in 'csv', 'xlsx'   # EXPORT-XLSX-1: the file (CSV or Excel)
            if ($csv) {
                # 2.1.96 B-M4: the CSV is an export - only from this app's own page (the route is not an export by its path),
                # counted before it is read (at most 20,000 rows in the request; more = the engine's export job) and audited
                $sfs = "$(if ($c.Headers) { $c.Headers['Sec-Fetch-Site'] })"
                if ($sfs -and $sfs -notin 'same-origin', 'none') { return New-EpsWebError 403 'refused: an export is started from this app''s own page' }
                $x0 = Get-EpsRuleMatched -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -RuleId ([int]$m.id) -RunId $rid -Search "$($c.Query.q)" -Page 1 -PageSize 1
                if (-not $x0) { return New-EpsWebError 404 "no $($m.ot.ToLowerInvariant()) rule $($m.id)" }
                if ([int]$x0.stored -gt (Get-EpsWebExportCap $c)) { return New-EpsWebExportTooBig -Context $c -Rows ([int]$x0.stored) -Target "$($m.ot)TagRule|$($m.id)|matched" }
            }
            $x = Get-EpsRuleMatched -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -RuleId ([int]$m.id) -RunId $rid -Search "$($c.Query.q)" -Page $page -All:$csv
            if (-not $x) { return New-EpsWebError 404 "no $($m.ot.ToLowerInvariant()) rule $($m.id)" }
            if ($csv) {
                $cols = @('name', 'objectId', 'tagType', 'value', 'current', 'changed')
                if (-not $c.ExportJob) { [void](Write-EpsAuditEvent -ConnectionString $c.Ctx.ConnectionString -Action 'rules.matched.export' -Actor $c.Caller.identity -Target "$($m.ot)TagRule|$($m.id)" -Outcome 'ok' -After @{ rows = @($x.rows).Count; runId = $rid; q = "$($c.Query.q)" } -CorrelationId $c.Correlation) }
                return New-EpsWebTableFile -Context $c -Rows @($x.rows) -Columns $cols -FileName "eps-rule-$($m.id)-matched" -Sheet "Rule $($m.id) matched" `
                    -Audit @{ Action = 'rules.matched.export'; Target = "$($m.ot)TagRule|$($m.id)"; After = @{ rows = @($x.rows).Count; runId = $rid } }
            }
            New-EpsWebResponse -Body $x } }
        # TAG-TEST (owner 2026-11-05: "tagging troubeshooting mode must be a button, where i can scope the target group (who)
        # is impacted ... test something in test mode and then move to prod"; replaces "Try on a user"): a TEST RUN of the
        # tagging rules on the people picked - Test writes nothing, Apply writes only that scope - run by the engine as a
        # tagging run with the rule set hash; its result page shows per person every tag and why; Go live = ONE Apply on
        # everyone with the rules the test proved. The scheduled runs and their Mode setting are never changed by it.
        @{ Method = 'POST'; Pattern = '^/api/tagging/(?<ot>User|Device)/testrun$'; Summary = 'Start a test run of the tagging rules on the people you pick: Test (nothing is written) or Apply to that scope only.'; Body = 'who: { kind: Objects | Filter | Group | OU | Saved, values / property + pattern / name }; tagTypes: the tag types to test (none = all); how: Test or Apply; fromRun: repeat a test run on the same people; reason (needed for Apply)'; Public = $true
           Role = 'Admin'; Action = 'job.test.request'; Handler = { param($c, $m)
            $ot = $m.ot; $job = if ($ot -eq 'User') { 'UserTagging' } else { 'DeviceTagging' }; $t = "TestRun|$job"; $cs = $c.Ctx.ConnectionString
            $no = { param($s, $e) New-EpsWebResponse -Status $s -Body @{ error = $e } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $e } }
            $how = if ("$($c.Body.how)") { "$($c.Body.how)" } else { 'Test' }
            if ($how -notin 'Test', 'Apply') { return & $no 400 'how: Test (nothing is written) or Apply (to this scope only)' }
            # PREVIEW-WHEN-OFF (2.1.88): a Test writes nothing and runs while the feature is off; Apply to the scope needs it on
            if ($how -eq 'Apply' -and "$(Get-EpsSetting -ConnectionString $cs -Name "$job.Enabled" -Default 'false')" -ne 'true') { return & $no 400 (Get-EpsSwitchedOffText -Key "$job.Enabled") }   # 2.1.90 UX-C: plain words
            # 2.1.111 NO-REASON-1: no reason required for Apply
            # ADMIN-WALK: "Test these staged changes" - the commit queue's waiting rule changes, in memory; a TEST only (tags are
            # never written from rules that are not committed)
            $stagedRules = $c.Body.staged -eq $true
            if ($stagedRules -and $how -ne 'Test') { return & $no 400 'the staged rules can only be tested - commit them first to apply them' }
            $who = $c.Body.who; $types = @($c.Body.tagTypes | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() })
            if ($c.Body.fromRun) {
                if ("$($c.Body.fromRun)" -notmatch '^[0-9a-fA-F-]{36}$') { return & $no 400 'fromRun: a test run id' }
                $fr = Get-EpsTestRunRow -ConnectionString $cs -RunId "$($c.Body.fromRun)"
                if (-not $fr -or $fr.Job -ne $job -or -not $fr.IsTest) { return & $no 404 "no $($ot.ToLowerInvariant()) test run $($c.Body.fromRun)" }
                $who = [pscustomobject]@{ kind = $fr.Scope.Kind; values = $fr.Scope.Values; property = $fr.Scope.Property; pattern = $fr.Scope.Pattern }
                $types = @($fr.Scope.TagTypes | Where-Object { $_ })
                if ($fr.Scope.Staged -eq $true -and $c.Body.staged -ne $false) { $stagedRules = $true; if ($how -ne 'Test') { return & $no 400 'the staged rules can only be tested - commit them first to apply them' } }
                if ($how -eq 'Apply' -and $fr.RuleSetHash -ne (Get-EpsTagRuleSetHash -ConnectionString $cs -ObjectType $ot)) { return & $no 409 'the rules changed after that test run - test again before you apply them' }
            }
            $everyone = 'a test run needs the people to test on (a list, a filter, a group, an OU or a saved scope) - a preview on everyone is Jobs > Run now'
            if (-not $who) { return & $no 400 $everyone }
            if ("$($who.kind)" -eq 'Saved') {
                $sv = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ n = "$($who.name)" } -Query 'SELECT ObjectType, Definition FROM eps.Scope WHERE Name = @n')[0]
                if (-not $sv -or $sv.ObjectType -ne $ot) { return & $no 400 "no saved $($ot.ToLowerInvariant()) scope '$($who.name)'" }
                $d = $sv.Definition | ConvertFrom-Json; $who = [pscustomobject]@{ kind = $d.Kind; values = $d.Values; property = $d.Property; pattern = $d.Pattern }
            }
            if ("$($who.kind)" -in '', 'Everyone') { return & $no 400 $everyone }
            $sc = ConvertTo-EpsScope -ObjectType $ot -Body $who
            if (-not $sc.Ok) { return & $no 400 $sc.Error }
            # the tag types: each one of this object type and switched on (none = all)
            $known = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ o = $ot } -Query 'SELECT Name, Enabled FROM eps.TagType WHERE ObjectType = @o')
            $pick = [System.Collections.Generic.List[string]]::new()
            foreach ($x in $types) {
                $k = @($known | Where-Object { "$($_.Name)" -eq $x })[0]
                if (-not $k) { return & $no 400 "no $($ot.ToLowerInvariant()) tag type '$x'" }
                if (-not [bool]$k.Enabled) { return & $no 400 "the tag type '$x' is switched off" }
                if (-not $pick.Contains("$($k.Name)")) { $pick.Add("$($k.Name)") }
            }
            $scope = [ordered]@{}; foreach ($k in $sc.Scope.Keys) { $scope[$k] = $sc.Scope[$k] }
            $scope.Test = $true; if ($pick.Count) { $scope.TagTypes = @($pick) }
            if ($stagedRules) { $scope.Staged = $true }
            $text = Format-EpsScopeText $scope
            if (-not "$($c.Body.reason)".Trim()) { $c.Body | Add-Member -NotePropertyName reason -NotePropertyValue "test run on $text" -Force }
            $rq = New-EpsSignedJobRequest -Ctx $c -Job $job -Mode $(if ($how -eq 'Test') { 'Preview' } else { 'Apply' }) -Scope $scope
            $count = if ($scope.Kind -eq 'Objects') { @($scope.Values).Count } else { $null }
            New-EpsWebResponse -Status 202 -Body @{ requestId = $rq; queued = $true; count = $count; who = $text
                text = "$(if ($how -eq 'Test') { 'Test run' } else { 'Apply to this scope' }) requested on $text$(if ($null -eq $count) { ' (the engine counts them)' }) - the engine runs it$(if ($how -eq 'Test') { '; nothing is written' }). Its result is under Tagging > Test runs." } `
                -Audit @{ Target = $t; After = @{ requestId = $rq; how = $how; scope = $scope }; WhatIf = ($how -eq 'Test') } } }
        # 2.1.148 (owner 2026-12-17: "under tagging i am missing a possibility to do an actual lookup in the source on a user or device to see the
        # stored value" / "both a search + grid list"): Tagging > Users and devices. SQL only; a live read is ONE directory lookup the engine answers
        @{ Method = 'GET'; Pattern = '^/api/tagging/(?<ot>User|Device)/stored$'; Summary = 'Every user or device with the tag values stored on it, as Entra Policy Suite last read them.'; Body = 'q: only the ones with this text in the name, the sign-in name or a value'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            if ("$($c.Query.q)".Length -gt 100) { return New-EpsWebError 400 'q: at most 100 characters' }
            New-EpsWebResponse -Body (Get-EpsStoredTagList -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -Search "$($c.Query.q)") } }
        @{ Method = 'GET'; Pattern = '^/api/tagging/(?<ot>User|Device)/stored/(?<id>[0-9a-fA-F-]{36})$'; Summary = 'One user or device: what the rules gave it in the last run on everyone, by which rule, and its last tag changes with who and when.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $x = Get-EpsStoredTagDetail -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -ObjectId ([guid]$m.id)
            if (-not $x) { return New-EpsWebError 404 "this $($m.ot.ToLowerInvariant()) is not in the list" }
            New-EpsWebResponse -Body $x } }
        @{ Method = 'GET'; Pattern = '^/api/tagging/(?<ot>User|Device)/read/(?<id>\d{1,18})$'; Summary = 'The answer of a live read from Microsoft Entra (POST /api/directory/lookup with fresh): waiting, failed with why, or the tag values it found and when.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $r = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ id = [long]$m.id; k = $m.ot.ToLowerInvariant() } -Query 'SELECT Status, AnsweredAtUtc, Error, AnswerJson, RequestedBy FROM eps.DirectoryLookup WHERE LookupId = @id AND Kind = @k')[0]
            # 2.1.150 review A3: the answer is read only by the person who asked, or an Admin - anyone else gets the same 404 as a read that does not exist
            if (-not $r -or (-not (Test-EpsWebRole -Have $c.Role -Need 'Admin') -and "$($r.RequestedBy)" -ine "$($c.Caller.identity)")) { return New-EpsWebError 404 'no such read' }
            New-EpsWebResponse -Body ([ordered]@{ status = "$($r.Status)"; readAtUtc = $(if ($r.AnsweredAtUtc -is [datetime]) { ConvertTo-EpsWebTime $r.AnsweredAtUtc }); error = $(if ($r.Error -is [string]) { $r.Error } else { '' })
                gone = ("$($r.Error)" -match '404|ResourceNotFound|does not exist'); found = @(if ($r.AnswerJson -is [string] -and $r.AnswerJson) { $r.AnswerJson | ConvertFrom-Json }) }) } }
        @{ Method = 'GET'; Pattern = '^/api/tagging/(?<ot>User|Device)/testruns$'; Summary = 'The test runs and go lives of user or device tagging, newest first, and the ones still waiting for the engine.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $job = if ($m.ot -eq 'User') { 'UserTagging' } else { 'DeviceTagging' }; $cs = $c.Ctx.ConnectionString
            $cur = Get-EpsTagRuleSetHash -ConnectionString $cs -ObjectType $m.ot
            $rows = foreach ($r in @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ j = $job } -Query "SELECT TOP (100) RunId, Mode, Status, StartedAtUtc, EndedAtUtc, Objects, Planned, Overwrites, Applied, Failed, Skipped, HeldReason, Scope, JSON_VALUE(SummaryJson, '$.RuleSetHash') AS RuleSetHash, JSON_VALUE(SummaryJson, '$.GoLive.TestRunId') AS GoLiveOf FROM eps.Run WHERE Job = @j AND ((ISJSON(Scope) = 1 AND JSON_VALUE(Scope, '$.Test') = 'true') OR (ISJSON(SummaryJson) = 1 AND JSON_VALUE(SummaryJson, '$.GoLive.TestRunId') IS NOT NULL)) ORDER BY StartedAtUtc DESC")) {
                $sc = if ($r.Scope -is [string]) { $r.Scope | ConvertFrom-Json } else { $null }
                $isGo = $r.GoLiveOf -is [string] -and $r.GoLiveOf
                [ordered]@{ runId = "$($r.RunId)"; kind = $(if ($isGo) { 'Go live' } elseif ($r.Mode -eq 'Apply') { 'Apply to the scope' } else { 'Test' }); who = $(if ($isGo) { 'everyone' } else { Format-EpsScopeText $sc })
                    status = "$($r.Status)"; startedAtUtc = (ConvertTo-EpsWebTime $r.StartedAtUtc); endedAtUtc = $(if ($r.EndedAtUtc -is [datetime]) { ConvertTo-EpsWebTime $r.EndedAtUtc })
                    objects = $r.Objects; planned = $r.Planned; overwrites = $r.Overwrites; applied = $r.Applied; failed = $r.Failed; heldReason = $(if ($r.HeldReason -is [string]) { $r.HeldReason })
                    goLiveOf = $(if ($isGo) { "$($r.GoLiveOf)" }); rulesSame = ($r.RuleSetHash -is [string] -and $r.RuleSetHash -eq $cur) }
            }
            $wait = foreach ($q in @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ j = $job } -Query "SELECT RequestId, Mode, Status, RequestedBy, RequestedAtUtc, Scope FROM eps.JobRequest WHERE Job = @j AND Status IN ('Pending', 'Dispatched', 'Running') AND ISJSON(Scope) = 1 AND (JSON_VALUE(Scope, '$.Test') = 'true' OR JSON_VALUE(Scope, '$.GoLive') = 'true') ORDER BY RequestedAtUtc")) {
                $sc = $q.Scope | ConvertFrom-Json
                [ordered]@{ requestId = "$($q.RequestId)"; kind = $(if ($sc.GoLive) { 'Go live' } elseif ($q.Mode -eq 'Apply') { 'Apply to the scope' } else { 'Test' }); who = $(if ($sc.GoLive) { 'everyone' } else { Format-EpsScopeText $sc }); status = "$($q.Status)"; requestedBy = "$($q.RequestedBy)"; requestedAtUtc = (ConvertTo-EpsWebTime $q.RequestedAtUtc) }
            }
            New-EpsWebResponse -Body @{ objectType = $m.ot; currentHash = $cur; rows = @($rows); waiting = @($wait); tracedMax = $script:EpsTagTestTraceMax
                featureEnabled = "$(Get-EpsSetting -ConnectionString $cs -Name "$job.Enabled" -Default 'false')" -eq 'true' } } }
        @{ Method = 'GET'; Pattern = '^/api/tagging/testruns/(?<rid>[0-9a-fA-F-]{36})$'; Summary = 'One test run (or go live): its counts per tag type and per rule, and per person every tag - now, would be or written, the rule that decided it. Paged (page, q).'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString
            $r = Get-EpsTestRunRow -ConnectionString $cs -RunId $m.rid -Full
            if (-not $r -or (-not $r.IsTest -and -not $r.GoLiveOf)) { return New-EpsWebError 404 'no such test run' }
            $ot = if ($r.Job -eq 'UserTagging') { 'User' } else { 'Device' }
            $cur = Get-EpsTagRuleSetHash -ConnectionString $cs -ObjectType $ot
            $page = 1; [void][int]::TryParse("$($c.Query.page)", [ref]$page); if ($page -lt 1) { $page = 1 }
            # PRIORITY-1: the priority of a winning rule for the people without a trace - only when the run used these very rules
            $prNow = if ($r.RuleSetHash -and $r.RuleSetHash -eq $cur) { Get-EpsRulePriority -Cards @(Read-EpsRuleCardsForEdit -ConnectionString $cs -ObjectType $ot) }
            $ppl = ConvertTo-EpsTestRunPeople -ConnectionString $cs -Run $r -Search "$($c.Query.q)" -Page $page -PageSize 100 -Priority $prNow
            $finished = $r.Status -in 'Succeeded', 'PartlyFailed'
            $why = if (-not $r.IsTest) { 'this is a go live, not a test run' } elseif (-not $finished) { "the test run is $($r.Status) - only a finished test run goes live" } elseif (@($r.Scope.TagTypes | Where-Object { $_ }).Count) { 'the test covered only some tag types - test all tag types before you go live' } elseif ($r.RuleSetHash -ne $cur) { if ($r.Scope.Staged -eq $true) { 'this test ran on the STAGED rules - commit those changes (Tagging > Rules > Waiting for approval), then Go live runs the same rules on everyone' } else { 'the rules changed after this test run - test again, then go live' } }
            $stg = $r.Summary.Staged
            New-EpsWebResponse -Body ([ordered]@{
                ruleSet = $(if ($r.Scope.Staged -eq $true) { 'staged' } else { 'committed' }); ruleSetHash = $r.RuleSetHash
                staged = $(if ($stg) { [ordered]@{ waiting = $stg.Waiting; applied = @($stg.Applied); skipped = @($stg.Skipped) } })
                run = [ordered]@{ runId = "$($r.RunId)"; job = $r.Job; objectType = $ot; mode = $r.Mode; status = $r.Status; startedAtUtc = (ConvertTo-EpsWebTime $r.StartedAtUtc); endedAtUtc = $(if ($r.EndedAtUtc -is [datetime]) { ConvertTo-EpsWebTime $r.EndedAtUtc }); heldReason = $r.HeldReason; approvedBy = $r.ApprovedBy }
                kind = $(if ($r.GoLiveOf) { 'Go live' } elseif ($r.Mode -eq 'Apply') { 'Apply to the scope' } else { 'Test' }); who = $(if ($r.GoLiveOf) { 'everyone' } else { Format-EpsScopeText $r.Scope }); goLiveOf = $r.GoLiveOf
                tagTypes = @($r.Scope.TagTypes | Where-Object { $_ }); rulesSame = ($r.RuleSetHash -eq $cur); canGoLive = (-not $why); goLiveWhy = $why
                counts = [ordered]@{ objects = $r.Objects; changes = $r.Planned; overwrites = $r.Overwrites; applied = $r.Applied; failed = $r.Failed; skipped = $r.Skipped; unchanged = $r.Summary.Unchanged; objectsChanged = $r.Summary.ObjectsChanged; traced = @($r.Summary.Traces | Where-Object { $_ }).Count }
                byValue = @(foreach ($p in @($r.Summary.ByValue.PSObject.Properties | Where-Object { $_ })) { $kv = "$($p.Name)" -split '=', 2; [ordered]@{ tagType = $kv[0]; value = $(if ($kv.Count -gt 1) { $kv[1] } else { '' }); changes = [int]$p.Value } })
                byRule = @(Get-EpsTestRunRules -ConnectionString $cs -ObjectType $ot -Summary $r.Summary)
                unavailable = @(foreach ($p in @($r.Summary.Unavailable.PSObject.Properties | Where-Object { $_ })) { [ordered]@{ what = "$($p.Name)"; checks = [int]$p.Value } })
                people = @($ppl.People); total = $ppl.Total; page = $page; pageSize = 100; tracedMax = $r.Summary.TracedMax }) } }
        @{ Method = 'GET'; Pattern = '^/api/tagging/testruns/(?<rid>[0-9a-fA-F-]{36})/people/(?<oid>[A-Za-z0-9-]{1,64})$'; Summary = 'One person of a test run: the whole decision - every rule top down with each condition''s real value against its target, and the tag per tag type.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $r = Get-EpsTestRunRow -ConnectionString $c.Ctx.ConnectionString -RunId $m.rid -Full
            if (-not $r -or (-not $r.IsTest -and -not $r.GoLiveOf)) { return New-EpsWebError 404 'no such test run' }
            $tr = @(@($r.Summary.Traces) | Where-Object { $_ -and "$($_.ObjectId)" -eq $m.oid })[0]
            $ch = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ r = [guid]$m.rid; o = $m.oid } -Query 'SELECT ObjectName, Directory, TagType, Attribute, OldValue, NewValue, Reason, Persona, RuleIds, Status, Error, Via FROM eps.TagChange WHERE RunId = @r AND CAST(ObjectId AS NVARCHAR(64)) = @o'))
            if (-not $tr -and -not $ch.Count) { return New-EpsWebError 404 'this person is not in that run''s trace or changes' }
            New-EpsWebResponse -Body ([ordered]@{ objectId = $m.oid; traced = [bool]$tr; name = $(if ($tr) { $tr.Name } else { $ch[0].ObjectName }); synced = $(if ($tr) { [bool]$tr.Synced } else { $ch[0].Directory -eq 'AD' })
                # PRIORITY-1: each decision names the rule that won with its priority at run time (Rule)
                decisions = @(if ($tr) { foreach ($d in @($tr.Decisions | Where-Object { $_ })) { $d | Add-Member -NotePropertyName Rule -NotePropertyValue (Format-EpsRuleWinText -RuleIds @($d.RuleIds) -Persona "$($d.Persona)" -TagType "$($d.TagType)" -Recorded @($d.Priorities)) -Force -PassThru } }); rules = @(if ($tr) { $tr.Rules }); changes = $ch
                note = $(if (-not $tr) { "the full decision is recorded for the first $(if ($r.Summary.TracedMax) { $r.Summary.TracedMax } else { $script:EpsTagTestTraceMax }) people of a test run - for this one only its changes" }) }) } }
        @{ Method = 'POST'; Pattern = '^/api/tagging/testruns/(?<rid>[0-9a-fA-F-]{36})/golive$'; Summary = 'Go live: ONE Apply run on everyone with the rules this test run proved (refused when they changed since). The scheduled runs are not changed.'; Body = 'reason'; Public = $false
           Role = 'SuperAdmin'; Action = 'job.golive.request'; NeedsReason = $true; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString; $t = "GoLive|$($m.rid)"
            $no = { param($s, $e) New-EpsWebResponse -Status $s -Body @{ error = $e } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $e } }
            $r = Get-EpsTestRunRow -ConnectionString $cs -RunId $m.rid
            if (-not $r -or -not $r.IsTest) { return & $no 404 'no such test run' }
            # 2.1.111 NO-REASON-1: no reason required for Go live
            $ot = if ($r.Job -eq 'UserTagging') { 'User' } else { 'Device' }
            if ("$(Get-EpsSetting -ConnectionString $cs -Name "$($r.Job).Enabled" -Default 'false')" -ne 'true') { return & $no 400 (Get-EpsSwitchedOffText -Key "$($r.Job).Enabled") }   # 2.1.90 UX-C: plain words
            if ($r.Status -notin 'Succeeded', 'PartlyFailed') { return & $no 409 "the test run is $($r.Status) - only a finished test run goes live" }
            if (@($r.Scope.TagTypes | Where-Object { $_ }).Count) { return & $no 409 'the test covered only some tag types - test all tag types before you go live' }
            $cur = Get-EpsTagRuleSetHash -ConnectionString $cs -ObjectType $ot
            if (-not $r.RuleSetHash -or $r.RuleSetHash -ne $cur) { return & $no 409 'the rules changed after this test run - test again, then go live' }
            if ([int](Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ j = $r.Job } -Query "SELECT COUNT(*) FROM eps.JobRequest WHERE Job = @j AND Status IN ('Pending', 'Dispatched', 'Running') AND ISJSON(Scope) = 1 AND JSON_VALUE(Scope, '$.GoLive') = 'true'")) { return & $no 409 'a go live is already waiting for the engine' }
            $scope = [ordered]@{ Kind = 'Everyone'; GoLive = $true; TestRunId = "$($r.RunId)"; ExpectHash = $cur }
            $rq = New-EpsSignedJobRequest -Ctx $c -Job $r.Job -Mode 'Apply' -Scope $scope
            New-EpsWebResponse -Status 202 -Body @{ requestId = $rq; queued = $true; text = "Go live requested: ONE Apply run on everyone with the rules this test proved. The mass-change guard still holds it if it changes too much. The scheduled runs go on as before." } `
                -Audit @{ Target = $t; After = @{ requestId = $rq; job = $r.Job; testRunId = "$($r.RunId)"; ruleSetHash = $cur } } } }
        # a request's state - the page follows a queued configuration change until the engine has applied it (SEC-AUDIT-1 S1)
        # BULK-1: the page follows a bulk change with ONE call per round (owner 2026-11-02: 234 adopts at once - one call per
        # request every 5 s was ~47 calls a second)
        @{ Method = 'GET'; Pattern = '^/api/requests/mine$'; Summary = 'Your own requests since a time (since = ISO 8601, UTC): the state of each, at most 2,000.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $since = [datetime]::MinValue
            if (-not [datetime]::TryParse("$($c.Query.since)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$since)) { return New-EpsWebError 400 'since: a time (ISO 8601, UTC)' }
            $rows = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ by = "$($c.Caller.identity)"; s = $since } -Query "SELECT TOP (2000) q.RequestId, q.Job, q.Status, q.StatusText, q.EndJson, q.RequestedAtUtc, q.UpdatedAtUtc, CASE WHEN ISJSON(q.Scope) = 1 THEN JSON_VALUE(q.Scope, '$.method') END AS Method, CASE WHEN ISJSON(q.Scope) = 1 THEN JSON_VALUE(q.Scope, '$.path') END AS Path, r.Phase, r.PhaseDone, r.PhaseTotal, CASE WHEN q.Status IN ('Pending', 'Dispatched') THEN (SELECT COUNT(*) FROM eps.JobRequest o WHERE o.Job = q.Job AND o.Status IN ('Pending', 'Dispatched') AND o.RequestedAtUtc < q.RequestedAtUtc) + 1 END AS Place FROM eps.JobRequest q LEFT JOIN eps.Run r ON q.Status = 'Running' AND r.RunId = q.RunId AND r.Status = 'Running' WHERE q.RequestedBy = @by AND q.RequestedAtUtc >= @s ORDER BY q.RequestedAtUtc"))
            # 2.1.148 (owner 2026-12-17: ten policies "Failed - No answer after 20 minutes" that were made minutes later): waiting is never failed. The page
            # is told when nothing really happens: a request of this person has waited 10 minutes, and in those 10 minutes no request of anyone was
            # worked on or finished and no run is going on
            $silent = $false
            if (@($rows | Where-Object { $_.Status -in 'Pending', 'Dispatched' }).Count) { $silent = [int](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters @{ by = "$($c.Caller.identity)"; s = $since } -Query "SELECT CASE WHEN EXISTS (SELECT 1 FROM eps.JobRequest WHERE RequestedBy = @by AND RequestedAtUtc >= @s AND Status IN ('Pending', 'Dispatched') AND RequestedAtUtc < DATEADD(MINUTE, -10, SYSUTCDATETIME())) AND NOT EXISTS (SELECT 1 FROM eps.JobRequest WHERE Status NOT IN ('Pending', 'Dispatched') AND UpdatedAtUtc > DATEADD(MINUTE, -10, SYSUTCDATETIME())) AND NOT EXISTS (SELECT 1 FROM eps.Run WHERE Status = 'Running' AND StartedAtUtc > DATEADD(HOUR, -3, SYSUTCDATETIME())) THEN 1 ELSE 0 END") -eq 1 }
            New-EpsWebResponse -Body @{ rows = $rows; silent = $silent } } }
        # APPLY-FOLLOW-1 / SAVE-APPLIES-NOW-1 (owner 2026-12-07: "why do we still run things with a scheduler - we redeisnged
        # everything to delta"): the page follows ONE saved change by its id until the engine answers. One plain SELECT of
        # one row; a Reader reads only their OWN request, an Admin+ any; the answer is the state and its text only - never
        # the Scope, the signature or who asked (a 404 for another person's request, so an id says nothing about others)
        @{ Method = 'GET'; Pattern = '^/api/requests/(?<rid>[0-9a-fA-F-]{36})$'; Summary = 'The state of one of your requests: queued, running, done, failed or refused, with its result text (an Admin reads any).'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $q = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ id = [guid]$m.rid } -Query 'SELECT RequestId, Status, StatusText, EndJson, RequestedBy, UpdatedAtUtc FROM eps.JobRequest WHERE RequestId = @id')[0]
            if (-not $q) { return New-EpsWebError 404 'no such request' }
            if ("$($q.RequestedBy)" -ne "$($c.Caller.identity)" -and -not (Test-EpsWebRole -Have $c.Role -Need 'Admin')) { return New-EpsWebError 404 'no such request' }
            # 2.1.157: another person's request about a Temporary Access Pass: its result names people - only a SuperAdmin or the person who asked
            if ("$($q.RequestedBy)" -ne "$($c.Caller.identity)" -and "$($c.Role)" -ne 'SuperAdmin' -and (Test-EpsTapRequestRow -ConnectionString $c.Ctx.ConnectionString -RequestId $m.rid)) { $q.StatusText = 'Only a SuperAdmin sees the result of a Temporary Access Pass change' }
            New-EpsWebResponse -Body ([ordered]@{ RequestId = "$($q.RequestId)"; Status = "$($q.Status)"; StatusText = $(if ($q.StatusText -is [DBNull]) { $null } else { "$($q.StatusText)" }); EndJson = $(if ($q.EndJson -is [string]) { $q.EndJson }); UpdatedAtUtc = (ConvertTo-EpsWebTime $q.UpdatedAtUtc) }) } }
        @{ Method = 'GET'; Pattern = '^/api/rules/(?<ot>User|Device)/deleted$'; Summary = 'The latest deleted rules (to put one back).'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            New-EpsWebResponse -Body @{ rows = @(ConvertTo-EpsWebValue (Get-EpsConfigHistory -ConnectionString $c.Ctx.ConnectionString -Entity (Get-EpsRuleTable $m.ot) -Top 500 | Where-Object Action -eq 'Delete' | Select-Object -First 50)) } } }
        @{ Method = 'GET'; Pattern = '^/api/rules/(?<ot>User|Device)/(?<id>\d{1,9})/history$'; Summary = 'The change history of one rule.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            New-EpsWebResponse -Body @{ rows = @(ConvertTo-EpsWebValue (Get-EpsConfigHistory -ConnectionString $c.Ctx.ConnectionString -Entity (Get-EpsRuleTable $m.ot) -Key $m.id)) } } }
        @{ Method = 'POST'; Pattern = '^/api/rules/(?<ot>User|Device)$'; Summary = 'Create a rule.'; Body = 'tagType; enabled; notes; conditions: [ { conditionType, target } ]; users: persona, tagValueAD, tagValueCloud; devices: tagValue; insertAfter: the rule to put it after'; Public = $true
           Role = 'Admin'; Apply = 'Engine'; Action = 'rule.create'; NeedsReason = $true
           Stage = { param($c, $m)
            $v = ConvertTo-EpsRuleCard -ObjectType $m.ot -Body $c.Body -Context (Get-EpsEditContext -ConnectionString $c.Ctx.ConnectionString)
            if (-not $v.Ok) { return @{ Refusal = (New-EpsWebRuleRefusal -Target "$($m.ot)TagRule|new" -Errors $v.Errors) } }
            @{ ObjectType = $m.ot; Entity = "$($m.ot)TagRule"; Key = "new:$([guid]::NewGuid().ToString('N'))"; Op = 'Create'; Summary = "New $($m.ot.ToLowerInvariant()) rule: $(Get-EpsRuleCardText $v.Card)" } }
           Handler = { param($c, $m)
            $x = Get-EpsEditContext -ConnectionString $c.Ctx.ConnectionString
            $v = ConvertTo-EpsRuleCard -ObjectType $m.ot -Body $c.Body -Context $x
            if (-not $v.Ok) { return New-EpsWebRuleRefusal -Target "$($m.ot)TagRule|new" -Errors $v.Errors }
            $s = Save-EpsRuleCard -ConnectionString $c.Ctx.ConnectionString -Card $v.Card -InsertAfter ([int]((("$($c.Body.insertAfter)" -replace '\D', '') -replace '^$', '0'))) -Actor $c.Caller.identity
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status 409 -Body @{ error = 'the rule to put it after is gone - reload' } -Audit @{ Target = "$($m.ot)TagRule|new"; Outcome = 'refused'; OutcomeText = $s.Result } }
            $pv = Request-EpsAutoPreview -Ctx $c -ObjectType $m.ot
            New-EpsWebResponse -Body @{ ok = $true; ruleId = $s.RuleId; preview = $pv; text = "Rule $($s.RuleId) created. $($pv.text)" } -Audit @{ Target = "$($m.ot)TagRule|$($s.RuleId)"; After = ($s.After | ConvertFrom-Json); OutcomeText = $pv.text } } }
        @{ Method = 'PUT'; Pattern = '^/api/rules/(?<ot>User|Device)/(?<id>\d{1,9})$'; Summary = 'Change a rule.'; Body = 'the fields of Create; expected: when the rule was last changed as you saw it'; Public = $true
           Role = 'Admin'; Apply = 'Engine'; Action = 'rule.update'; NeedsReason = $true
           Stage = { param($c, $m)
            $cur = Get-EpsRuleCardById -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -RuleId ([int]$m.id)
            if (-not $cur) { return @{ Refusal = (New-EpsWebResponse -Status 404 -Body @{ error = 'no such rule (deleted?) - reload' } -Audit @{ Target = "$($m.ot)TagRule|$($m.id)"; Outcome = 'refused'; OutcomeText = 'missing' }) } }
            $v = ConvertTo-EpsRuleCard -ObjectType $m.ot -Body $c.Body -Context (Get-EpsEditContext -ConnectionString $c.Ctx.ConnectionString)
            if (-not $v.Ok) { return @{ Refusal = (New-EpsWebRuleRefusal -Target "$($m.ot)TagRule|$($m.id)" -Errors $v.Errors) } }
            @{ ObjectType = $m.ot; Entity = "$($m.ot)TagRule"; Key = "$($m.id)"; Op = 'Update'; Before = (ConvertTo-EpsRuleJournal -Card $cur -ObjectType $m.ot); Summary = "Rule $($m.id): $(Get-EpsRuleCardText $v.Card)" } }
           Handler = { param($c, $m)
            $x = Get-EpsEditContext -ConnectionString $c.Ctx.ConnectionString
            $v = ConvertTo-EpsRuleCard -ObjectType $m.ot -Body $c.Body -Context $x
            if (-not $v.Ok) { return New-EpsWebRuleRefusal -Target "$($m.ot)TagRule|$($m.id)" -Errors $v.Errors }
            $s = Save-EpsRuleCard -ConnectionString $c.Ctx.ConnectionString -Card $v.Card -RuleId ([int]$m.id) -Expected (ConvertTo-EpsExpectedText $c.Body.expected) -Actor $c.Caller.identity
            if ($s.Result -eq 'missing') { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such rule (deleted?) - reload' } -Audit @{ Target = "$($m.ot)TagRule|$($m.id)"; Outcome = 'refused'; OutcomeText = 'missing' } }
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status 409 -Body @{ error = 'someone else changed this rule after you opened it - reload and look again' } -Audit @{ Target = "$($m.ot)TagRule|$($m.id)"; Outcome = 'refused'; OutcomeText = 'changed by someone else' } }
            $pv = Request-EpsAutoPreview -Ctx $c -ObjectType $m.ot
            New-EpsWebResponse -Body @{ ok = $true; ruleId = [int]$m.id; preview = $pv; text = "Rule $($m.id) saved. $($pv.text)" } -Audit @{ Target = "$($m.ot)TagRule|$($m.id)"; Before = ($s.Before | ConvertFrom-Json); After = ($s.After | ConvertFrom-Json); OutcomeText = $pv.text } } }
        @{ Method = 'DELETE'; Pattern = '^/api/rules/(?<ot>User|Device)/(?<id>\d{1,9})$'; Summary = 'Delete a rule (Deleted rules can put it back).'; Body = 'expected: when the rule was last changed as you saw it'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'rule.delete'; NeedsReason = $true
           Stage = { param($c, $m)
            $cur = Get-EpsRuleCardById -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -RuleId ([int]$m.id)
            if (-not $cur) { return @{ Refusal = (New-EpsWebResponse -Status 404 -Body @{ error = 'no such rule' } -Audit @{ Target = "$($m.ot)TagRule|$($m.id)"; Outcome = 'refused'; OutcomeText = 'missing' }) } }
            @{ ObjectType = $m.ot; Entity = "$($m.ot)TagRule"; Key = "$($m.id)"; Op = 'Delete'; Before = (ConvertTo-EpsRuleJournal -Card $cur -ObjectType $m.ot); Summary = "Delete rule $($m.id): $(Get-EpsRuleCardText $cur)" } }
           Handler = { param($c, $m)
            $s = Remove-EpsRuleCard -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -RuleId ([int]$m.id) -Expected (ConvertTo-EpsExpectedText $c.Body.expected) -Actor $c.Caller.identity
            if ($s.Result -eq 'missing') { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such rule' } -Audit @{ Target = "$($m.ot)TagRule|$($m.id)"; Outcome = 'refused'; OutcomeText = 'missing' } }
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status 409 -Body @{ error = 'someone else changed this rule after you opened it - reload and look again' } -Audit @{ Target = "$($m.ot)TagRule|$($m.id)"; Outcome = 'refused'; OutcomeText = 'changed by someone else' } }
            $pv = Request-EpsAutoPreview -Ctx $c -ObjectType $m.ot
            New-EpsWebResponse -Body @{ ok = $true; preview = $pv; text = "Rule $($m.id) deleted (Deleted rules can put it back). $($pv.text)" } -Audit @{ Target = "$($m.ot)TagRule|$($m.id)"; Before = ($s.Before | ConvertFrom-Json); OutcomeText = $pv.text } } }
        # PRIORITY-1 (2.1.94, owner 2026-12-06: "make support for the priority to match the order it is processed in the gui +
        # grid mode"): priority = the rule's new place among the rules of its tag type (1 = tried first) - the same route, the
        # same signed request / ONE queue entry, the same renumbering and ONE journal row
        @{ Method = 'POST'; Pattern = '^/api/rules/(?<ot>User|Device)/(?<id>\d{1,9})/move$'; Summary = 'Move a rule one place up or down, or to a priority within its tag type (the order decides which rule wins).'; Body = 'direction: up or down (one place in the run order); or priority: the new place within its tag type (1 = tried first)'; Public = $true
           Role = 'Admin'; Apply = 'Engine'; Action = 'rule.move'; NeedsReason = $true
           # the queue off: what the engine would refuse is refused at the click (nothing requested); the engine checks again
           Precheck = { param($c, $m) $t = Test-EpsRuleMoveRequest -Context $c -Match $m; if ($t.Refusal) { $t.Refusal } }
           Stage = { param($c, $m)
            $t = Test-EpsRuleMoveRequest -Context $c -Match $m
            if ($t.Refusal) { return @{ Refusal = $t.Refusal } }
            $cur = $t.Card; $pr = $t.Prio
            if ($null -ne $t.Input.Priority) {
                return @{ ObjectType = $m.ot; Entity = "$($m.ot)TagRule"; Key = "move:$($m.id):$([guid]::NewGuid().ToString('N'))"; Op = 'Move'; Before = ([ordered]@{ order = $cur.Order; priority = [int]$pr.Priority } | ConvertTo-Json -Compress); Summary = "Rule $($m.id): priority $([int]$pr.Priority) -> $($t.Input.Priority) of $([int]$pr.Of) in $($cur.TagType)" }
            }
            @{ ObjectType = $m.ot; Entity = "$($m.ot)TagRule"; Key = "move:$($m.id):$([guid]::NewGuid().ToString('N'))"; Op = 'Move'; Before = (@{ order = $cur.Order } | ConvertTo-Json -Compress); Summary = "Move rule $($m.id) $($t.Input.Direction) (now number $($cur.Order))" } }
           Handler = { param($c, $m)
            $pv = Get-EpsRuleMoveInput -Body $c.Body
            if ($pv.Error) { return New-EpsWebResponse -Status 400 -Body @{ error = $pv.Error } -Audit @{ Target = "$($m.ot)TagRule|$($m.id)"; Outcome = 'refused'; OutcomeText = $pv.Error } }
            if ($null -ne $pv.Priority) {
                $s = Move-EpsRuleCard -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -RuleId ([int]$m.id) -Priority $pv.Priority -Actor $c.Caller.identity
                $err = switch ($s.Result) { 'missing' { 'no such rule' } 'range' { "priority is 1 to $($s.Of) in $($s.TagType)" } 'same' { "rule $($m.id) already has priority $($s.From) in $($s.TagType)" } 'conflict' { 'the rules changed meanwhile - reload' } }
                if ($err) { return New-EpsWebResponse -Status $(if ($s.Result -eq 'missing') { 404 } elseif ($s.Result -eq 'conflict') { 409 } else { 400 }) -Body @{ error = $err } -Audit @{ Target = "$($m.ot)TagRule|$($m.id)"; Outcome = 'refused'; OutcomeText = $s.Result } }
                $pv2 = Request-EpsAutoPreview -Ctx $c -ObjectType $m.ot
                return New-EpsWebResponse -Body @{ ok = $true; position = $s.Position; priority = $s.Priority; of = $s.Of; tagType = $s.TagType; preview = $pv2; text = "Rule $($m.id) now has priority $($s.Priority) of $($s.Of) in $($s.TagType) (was $($s.From)). $($pv2.text)" } `
                    -Audit @{ Target = "$($m.ot)TagRule|$($m.id)"; Before = @{ priority = $s.From }; After = @{ priority = $s.Priority; of = $s.Of; tagType = $s.TagType; position = $s.Position }; OutcomeText = $pv2.text }
            }
            $dir = $pv.Direction
            $s = Move-EpsRuleCard -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -RuleId ([int]$m.id) -Direction $dir -Actor $c.Caller.identity
            $st = @{ missing = 404; edge = 400; conflict = 409 }[$s.Result]
            if ($st) { return New-EpsWebResponse -Status $st -Body @{ error = @{ missing = 'no such rule'; edge = "it is already the $(if ($dir -eq 'up') { 'first' } else { 'last' })"; conflict = 'the rules changed meanwhile - reload' }[$s.Result] } -Audit @{ Target = "$($m.ot)TagRule|$($m.id)"; Outcome = 'refused'; OutcomeText = $s.Result } }
            $pv = Request-EpsAutoPreview -Ctx $c -ObjectType $m.ot
            New-EpsWebResponse -Body @{ ok = $true; position = $s.Position; preview = $pv; text = "Rule $($m.id) is now number $($s.Position). $($pv.text)" } -Audit @{ Target = "$($m.ot)TagRule|$($m.id)"; After = @{ direction = $dir; position = $s.Position }; OutcomeText = $pv.text } } }
        # ---- the grid (RULES-GRID, owner 2026-11-01: "multi select, duplicate, copy paste values search move", "like excel
        # edits"): a grid edit / paste / fill-down / bulk action / import is ONE batch, checked first (what would change, every
        # cell validated), then staged as ONE queue entry - or, with the queue off, applied by the engine (Apply = 'Engine')
        @{ Method = 'POST'; Pattern = '^/api/rules/(?<ot>User|Device)/batch/check$'; Summary = 'Check a grid batch without saving it: what would change, with every cell validated.'; Body = 'ops: the batch (create / update / delete / move per rule; addvalue = a plain value added to a tag type)'; Public = $true
           Role = 'Admin'; Action = 'rule.batch.check'; Handler = { param($c, $m)
            $chk = Test-EpsRuleBatch -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -Ops @($c.Body.ops)
            New-EpsWebResponse -Body (ConvertTo-EpsRuleBatchView $chk) -Audit @{ Target = "$($m.ot)TagRule|batch"; After = @{ ok = [bool]$chk.Ok; summary = $chk.Summary }; WhatIf = $true } } }
        @{ Method = 'POST'; Pattern = '^/api/rules/(?<ot>User|Device)/batch$'; Summary = 'Save a grid batch (edits, paste, fill-down, bulk actions, an import plan) as one change.'; Body = 'ops: the batch, as checked'; Public = $true
           Role = 'Admin'; Apply = 'Engine'; Action = 'rule.batch'; NeedsReason = $true
           Stage = { param($c, $m)
            $chk = Test-EpsRuleBatch -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -Ops @($c.Body.ops)
            if (-not $chk.Ok) { return @{ Refusal = (New-EpsWebRuleRefusal -Target "$($m.ot)TagRule|batch" -Errors $chk.Errors) } }
            @{ ObjectType = $m.ot; Entity = "$($m.ot)TagRule"; Key = "batch:$([guid]::NewGuid().ToString('N'))"; Op = 'Batch'; Before = (ConvertTo-Json -InputObject @($chk.Before) -Compress -Depth 6); Summary = "$($m.ot) rules, one batch: $($chk.Summary)" } }
           Handler = { param($c, $m)
            $t = "$($m.ot)TagRule|batch"
            $r = Invoke-EpsRuleBatch -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -Ops @($c.Body.ops) -Actor $c.Caller.identity
            if ($r.Result -eq 'refused') { return New-EpsWebRuleRefusal -Target $t -Errors $r.Errors }
            if ($r.Result -ne 'ok') { return New-EpsWebResponse -Status 409 -Body @{ error = "PARTLY applied: $($r.Applied) change(s) written, then change $($r.FailedAt) was refused ($($r.Why): the rules changed meanwhile) - reload and look again"; created = @($r.Created) } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = "partly: $($r.Applied) applied, change $($r.FailedAt) $($r.Why)"; After = @{ created = @($r.Created) } } }
            $pv = Request-EpsAutoPreview -Ctx $c -ObjectType $m.ot
            New-EpsWebResponse -Body @{ ok = $true; applied = $r.Applied; created = @($r.Created); preview = $pv; text = "Written: $($r.Check.Summary). $($pv.text)" } -Audit @{ Target = $t; Before = @($r.Check.Before); After = @{ summary = $r.Check.Summary; counts = $r.Check.Counts; created = @($r.Created); values = @($r.Values) }; OutcomeText = $pv.text } } }
        @{ Method = 'GET'; Pattern = '^/api/rules/(?<ot>User|Device)/export$'; Summary = 'The rules of one object type as a CSV file (the format the import reads).'; Public = $true
           Role = 'Reader'; Action = 'rules.export'; Handler = { param($c, $m)
            $tb = ConvertTo-EpsRuleCsvTable -Cards @(Read-EpsRuleCardsForEdit -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot) -ObjectType $m.ot
            New-EpsWebTableFile -Context $c -Rows $tb.Rows -Columns $tb.Columns -FileName "eps-$($m.ot.ToLowerInvariant())-rules" -Sheet "$($m.ot) rules" `
                -Audit @{ Target = "$($m.ot)TagRule"; After = @{ rows = $tb.Rows.Count } } } }
        # an import is a PLAN (nothing is staged here): the page shows it, then sends its batch to /batch
        @{ Method = 'POST'; Pattern = '^/api/rules/(?<ot>User|Device)/import$'; Summary = 'Read an import file and return its plan (the batch to save). Nothing is saved.'; Body = 'format: v2 (this app''s CSV) or v1 (the older scripts'' tagging files); text (v2) or files: [ { name, text } ] (v1); deleteMissing (v2); mode: append or replace-imported (v1); addValues: true = the plan also adds the tag values those files need (v1)'; Public = $true
           Role = 'Admin'; Action = 'rule.import.plan'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString; $fmt = "$($c.Body.format)"; $t = "$($m.ot)TagRule|import"
            $x = Get-EpsEditContext -ConnectionString $cs
            $cur = @(Read-EpsRuleCardsForEdit -ConnectionString $cs -ObjectType $m.ot)
            $info = $null; $rowErrors = @()
            if ($fmt -eq 'v2') {
                $txt = "$($c.Body.text)"
                if ($txt.Length -gt 900000) { return New-EpsWebResponse -Status 413 -Body @{ error = 'the file is larger than 900 KB' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'too large' } }
                $p = ConvertFrom-EpsRuleCsv -Text $txt -ObjectType $m.ot -Current $cur -DeleteMissing:([bool]$c.Body.deleteMissing)
                $ops = @($p.Ops); $rowErrors = @($p.Errors)
                if (-not $ops.Count -and $rowErrors.Count) { return New-EpsWebResponse -Status 400 -Body @{ error = ($rowErrors | Select-Object -First 10) -join '; '; errors = $rowErrors } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = ($rowErrors | Select-Object -First 3) -join '; ' } }
            } elseif ($fmt -eq 'v1') {
                $files = @(@($c.Body.files) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ name = [IO.Path]::GetFileName("$($_.name)"); text = "$($_.text)" } })
                if (@($files | Where-Object { $_.text.Length -gt 900000 }).Count) { return New-EpsWebResponse -Status 413 -Body @{ error = 'a file is larger than 900 KB' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'too large' } }
                $mode = if ("$($c.Body.mode)" -eq 'replace-imported') { 'replace-imported' } else { 'append' }
                $p = ConvertFrom-EpsV1Upload -Files $files -ObjectType $m.ot -Context $x -Current $cur -Mode $mode -AddValues:([bool]$c.Body.addValues) -V1Order $(if ("$($c.Body.v1Order)" -eq 'Pwsh7Sorted') { 'Pwsh7Sorted' } else { 'InputOrder' }) -V1Culture ("$($c.Body.v1Culture)".Trim())
                if ($p.Error) { return New-EpsWebResponse -Status 400 -Body @{ error = $p.Error } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $p.Error } }
                $ops = @($p.Ops); $info = $p.Info
            } else { return New-EpsWebResponse -Status 400 -Body @{ error = 'format is v2 (this app''s export) or v1 (Identity_Tagging / Device_Tagging)' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "format '$fmt'" } }
            $chk = if ($ops.Count) { Test-EpsRuleBatch -ConnectionString $cs -ObjectType $m.ot -Ops $ops -Context $x -Current $cur } else { $null }
            # a row that is exactly the rule already is left out of the batch (it would change nothing)
            if ($chk -and @($chk.Items | Where-Object unchanged).Count) {
                $ops = @(for ($i = 0; $i -lt $ops.Count; $i++) { if (-not $chk.Items[$i].unchanged) { $ops[$i] } })
                $chk = if ($ops.Count) { Test-EpsRuleBatch -ConnectionString $cs -ObjectType $m.ot -Ops $ops -Context $x -Current $cur } else { $null }
            }
            $view = if ($chk) { ConvertTo-EpsRuleBatchView $chk } else { [ordered]@{ ok = $false; errors = @('nothing changes: every row is as the rule already is'); summary = 'nothing changes'; items = @() } }
            New-EpsWebResponse -Body ([ordered]@{ format = $fmt; ops = @($ops); check = $view; rowErrors = @($rowErrors); v1 = $info }) -Audit @{ Target = $t; After = @{ format = $fmt; ops = $ops.Count; ok = [bool]$view.ok; rowErrors = $rowErrors.Count }; WhatIf = $true } } }

        # ---- Import v1 (SEC-08 row 8, 2.0.69: no person needs database rights to import v1): the page uploads the v1 files,
        # the check shows what would be added / changed (nothing is saved), a SuperAdmin approves and the ENGINE writes it
        # from the signed request (Apply = 'Engine') - the web role has no write right on any table the import fills
        @{ Method = 'POST'; Pattern = '^/api/v1import/check$'; Summary = 'Read the uploaded files of the older scripts and show what an import would add or change. Nothing is saved.'; Body = 'files: [ { name, text } ] - the older scripts'' DATA files (and Entra-ID-User-Tagging.ps1 for the attribute per tag type); v1Order: InputOrder (the CSV order, the default) or Pwsh7Sorted (the scripts ran on PowerShell 7 and you want its sorted order); v1Culture: that server''s culture, e.g. da-DK (empty = invariant)'; Public = $false
           Role = 'SuperAdmin'; Action = 'v1import.plan'; Handler = { param($c, $m)
            # V1-ORDER-1: v1Order = 'InputOrder' (the CSV order, the default since 2.1.94 - owner 2026-12-06) or 'Pwsh7Sorted' (PowerShell 7's sorted order, opt-in)
            $u = Read-EpsV1Upload -Files @($c.Body.files) -V1Order $(if ("$($c.Body.v1Order)" -eq 'Pwsh7Sorted') { 'Pwsh7Sorted' } else { 'InputOrder' }) -V1Culture ("$($c.Body.v1Culture)".Trim())
            if ($u.Error) { return New-EpsWebResponse -Status 400 -Body @{ error = $u.Error } -Audit @{ Target = 'V1Import'; Outcome = 'refused'; OutcomeText = $u.Error } }
            $p = Get-EpsV1ImportPlan -ConnectionString $c.Ctx.ConnectionString -Model $u.Model
            New-EpsWebResponse -Body ([ordered]@{ files = @($u.Files); plan = $p }) -Audit @{ Target = 'V1Import'; After = @{ files = @($u.Files); summary = $p.summary }; WhatIf = $true } } }
        # 2.1.104 V1-PARITY-1 (owner 2026-12-04): the parity check after every v1 import, per kind, from the newest Preview
        @{ Method = 'GET'; Pattern = '^/api/v1import/parity$'; Summary = 'The check after an import from the older scripts: per kind, the changes the newest Preview would make against the tags those scripts wrote.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m) New-EpsWebResponse -Body (Get-EpsV1Parity -ConnectionString $c.Ctx.ConnectionString) } }
        @{ Method = 'POST'; Pattern = '^/api/v1import$'; Summary = 'Import the files of the older scripts as checked: the engine writes their rules, tag types and values, settings and Conditional Access inputs.'; Body = 'files: the files as checked; v1Order, v1Culture: as checked; reason (user and device tagging are switched off until a Preview is checked)'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'v1import.apply'; NeedsReason = $true; Handler = { param($c, $m)
            $u = Read-EpsV1Upload -Files @($c.Body.files) -V1Order $(if ("$($c.Body.v1Order)" -eq 'Pwsh7Sorted') { 'Pwsh7Sorted' } else { 'InputOrder' }) -V1Culture ("$($c.Body.v1Culture)".Trim())
            if ($u.Error) { return New-EpsWebResponse -Status 400 -Body @{ error = $u.Error } -Audit @{ Target = 'V1Import'; Outcome = 'refused'; OutcomeText = $u.Error } }
            $p = Get-EpsV1ImportPlan -ConnectionString $c.Ctx.ConnectionString -Model $u.Model
            # V1-PARITY-1 (2.1.88): the page's import switches user and device tagging OFF - nothing is written until a
            # Preview has been checked against the v1 tags (the page says so)
            $n = Write-EpsV1Import -ConnectionString $c.Ctx.ConnectionString -Model $u.Model -Actor $c.Caller.identity -TaggingOff
            New-EpsWebResponse -Body @{ ok = $true; imported = $n; text = "Imported from the older scripts: $($n.UserRules) user rule(s), $($n.DeviceRules) device rule(s), $($n.TagTypes) tag type(s), $($n.Settings) setting(s), $($n.BreakGlassAccounts) break-glass account(s), $($n.AdminUnits) administrative unit(s), $($n.TargetGroups) target group(s), $($n.ServiceTags) service tag(s). Nothing in the tenant changed.$(if ($n.TaggingSwitchedOff) { ' Tagging is off until you check it: run a Preview of User tagging and Device tagging - it should show 0 changes against your imported tags. Switch tagging on when it does.' })$(if (@($n.TagTypesOff).Count) { " Shipped tag type(s) the older scripts did not use are off: $(@($n.TagTypesOff) -join ', ')." })"; taggingOff = [bool]$n.TaggingSwitchedOff; tagTypesOff = @($n.TagTypesOff) } `
                -Audit @{ Target = "V1Import ($(@($u.Files) -join ', '))"; Before = @{ plan = $p.summary }; After = $n } } }

        # ---- tag types and their values (DESIGN §5.6a) ----
        @{ Method = 'GET'; Pattern = '^/api/tagtypes$'; Summary = 'The tag types with their allowed values and how many rules use each.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $vals = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query 'SELECT ObjectType, TagType, Value, IsPattern, Description FROM eps.TagValue ORDER BY ObjectType, TagType, Value') | Group-Object { "$($_.ObjectType)|$($_.TagType)" } -AsHashTable -AsString
            $use = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query "SELECT 'User' AS ObjectType, TagType, COUNT(*) AS Rules FROM eps.UserTagRule GROUP BY TagType UNION ALL SELECT 'Device', TagType, COUNT(*) FROM eps.DeviceTagRule GROUP BY TagType") | Group-Object { "$($_.ObjectType)|$($_.TagType)" } -AsHashTable -AsString
            # ADMIN-WALK: per value, the rules that set it (before an admin removes one) - a value a rule sets cannot be removed
            $vu = @{}
            foreach ($r in @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query "SELECT 'User' AS ObjectType, TagType, TagValueAD AS V, RuleId FROM eps.UserTagRule WHERE TagValueAD IS NOT NULL UNION ALL SELECT 'User', TagType, TagValueCloud, RuleId FROM eps.UserTagRule WHERE TagValueCloud IS NOT NULL UNION ALL SELECT 'Device', TagType, TagValue, RuleId FROM eps.DeviceTagRule WHERE TagValue IS NOT NULL")) {
                $vk = "$($r.ObjectType)|$($r.TagType)|$("$($r.V)".ToLowerInvariant())"; if (-not $vu[$vk]) { $vu[$vk] = [System.Collections.Generic.HashSet[int]]::new() }; [void]$vu[$vk].Add([int]$r.RuleId) }
            $types = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query 'SELECT * FROM eps.TagType ORDER BY ObjectType, Name'))
            foreach ($t in $types) {
                $k = "$($t.ObjectType)|$($t.Name)"
                $t | Add-Member -NotePropertyName Values -NotePropertyValue @(if ($vals -and $vals[$k]) { foreach ($v in $vals[$k]) { $ids = $vu["$k|$("$($v.Value)".ToLowerInvariant())"]; [pscustomobject]@{ Value = $v.Value; IsPattern = $v.IsPattern; Description = $v.Description; UsedByRules = @(if ($ids) { @($ids) | Sort-Object }) } } })
                $t | Add-Member -NotePropertyName Rules -NotePropertyValue $(if ($use -and $use[$k]) { [int]$use[$k][0].Rules } else { 0 }) }
            New-EpsWebResponse -Body @{ rows = $types } } }
        @{ Method = 'PUT'; Pattern = '^/api/tagtypes/(?<ot>User|Device)/(?<name>[A-Za-z][A-Za-z0-9_]{1,59})$'; Summary = 'Create or change a tag type.'; Body = 'attribute, valueMode, enabled, description, allowMultiple, fallbackAD, fallbackCloud; expected'; Public = $true
           Role = 'Admin'; Apply = 'Engine'; Action = 'tagtype.change'; NeedsReason = $true
           Stage = { param($c, $m)
            $v = ConvertTo-EpsTagType -ObjectType $m.ot -Name $m.name -Body $c.Body
            if (-not $v.Ok) { return @{ Refusal = (New-EpsWebRuleRefusal -Target "TagType|$($m.ot):$($m.name)" -Errors $v.Errors) } }
            $cur = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ o = $m.ot; n = $m.name } -Query 'SELECT * FROM eps.TagType WHERE ObjectType = @o AND Name = @n')[0]
            @{ ObjectType = $m.ot; Entity = 'TagType'; Key = "$($m.ot):$($m.name)"; Op = $(if ($cur) { 'Update' } else { 'Create' }); Before = $(if ($cur) { ConvertTo-EpsWebValue @($cur) | Select-Object -First 1 }); Summary = "$(if ($cur) { 'Change' } else { 'New' }) $($m.ot.ToLowerInvariant()) tag type $($m.name)$(if ($c.Body.attribute) { " ($($c.Body.attribute))" })" } }
           Handler = { param($c, $m)
            $t = "TagType|$($m.ot):$($m.name)"
            $v = ConvertTo-EpsTagType -ObjectType $m.ot -Name $m.name -Body $c.Body
            if (-not $v.Ok) { return New-EpsWebRuleRefusal -Target $t -Errors $v.Errors }
            $s = Save-EpsTagType -ConnectionString $c.Ctx.ConnectionString -TagType $v.TagType -Expected (ConvertTo-EpsExpectedText $c.Body.expected) -Actor $c.Caller.identity
            if ($s.Result -eq 'refused') { return New-EpsWebResponse -Status 409 -Body @{ error = $s.Text } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "guard: $($s.Text)"; Guard = $true } }
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status 409 -Body @{ error = 'someone else changed this tag type after you opened it - reload' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'changed by someone else' } }
            New-EpsWebResponse -Body @{ ok = $true; text = "Tag type $($m.name) $(if ($s.Created) { 'created' } else { 'saved' })." } -Audit @{ Target = $t; Before = $(if ($s.Before) { $s.Before | ConvertFrom-Json }); After = ($s.After | ConvertFrom-Json) } } }
        @{ Method = 'DELETE'; Pattern = '^/api/tagtypes/(?<ot>User|Device)/(?<name>[A-Za-z][A-Za-z0-9_]{1,59})$'; Summary = 'Delete a tag type.'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'tagtype.delete'; NeedsReason = $true
           Stage = { param($c, $m)
            $cur = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ o = $m.ot; n = $m.name } -Query 'SELECT * FROM eps.TagType WHERE ObjectType = @o AND Name = @n')[0]
            if (-not $cur) { return @{ Refusal = (New-EpsWebResponse -Status 404 -Body @{ error = 'no such tag type' } -Audit @{ Target = "TagType|$($m.ot):$($m.name)"; Outcome = 'refused'; OutcomeText = 'missing' }) } }
            @{ ObjectType = $m.ot; Entity = 'TagType'; Key = "$($m.ot):$($m.name)"; Op = 'Delete'; Before = (ConvertTo-EpsWebValue @($cur) | Select-Object -First 1); Summary = "Delete $($m.ot.ToLowerInvariant()) tag type $($m.name)" } }
           Handler = { param($c, $m)
            $t = "TagType|$($m.ot):$($m.name)"
            $s = Remove-EpsTagType -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -Name $m.name -Actor $c.Caller.identity
            if ($s.Result -eq 'missing') { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such tag type' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'missing' } }
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status 409 -Body @{ error = $s.Text } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "guard: $($s.Text)"; Guard = $true } }
            New-EpsWebResponse -Body @{ ok = $true; text = "Tag type $($m.name) deleted." } -Audit @{ Target = $t } } }
        @{ Method = 'PUT'; Pattern = '^/api/tagtypes/(?<ot>User|Device)/(?<name>[A-Za-z][A-Za-z0-9_]{1,59})/values$'; Summary = 'Add or change an allowed value of a tag type.'; Body = 'value; description; isPattern: true / false'; Public = $true
           Role = 'Admin'; Apply = 'Engine'; Action = 'tagvalue.change'; NeedsReason = $true
           Stage = { param($c, $m)
            $val = "$($c.Body.value)".Trim()
            if (-not $val) { return @{ Refusal = (New-EpsWebResponse -Status 400 -Body @{ error = 'give the value' } -Audit @{ Target = "TagValue|$($m.ot):$($m.name):"; Outcome = 'refused'; OutcomeText = 'no value' }) } }
            if (-not [int](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters @{ o = $m.ot; n = $m.name } -Query 'SELECT COUNT(*) FROM eps.TagType WHERE ObjectType = @o AND Name = @n')) { return @{ Refusal = (New-EpsWebResponse -Status 404 -Body @{ error = 'no such tag type' } -Audit @{ Target = "TagValue|$($m.ot):$($m.name):$val"; Outcome = 'refused'; OutcomeText = 'missing' }) } }
            $cur = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ o = $m.ot; n = $m.name; v = $val } -Query 'SELECT Value, IsPattern, Description FROM eps.TagValue WHERE ObjectType = @o AND TagType = @n AND Value = @v')[0]
            @{ ObjectType = $m.ot; Entity = 'TagValue'; Key = "$($m.ot):$($m.name):$val"; Op = $(if ($cur) { 'Update' } else { 'Create' }); Before = $(if ($cur) { ConvertTo-EpsWebValue @($cur) | Select-Object -First 1 }); Summary = "$(if ($cur) { 'Change' } else { 'Add' }) value '$val' $(if ($cur) { 'in' } else { 'to' }) $($m.name)" } }
           Handler = { param($c, $m)
            $t = "TagValue|$($m.ot):$($m.name):$("$($c.Body.value)".Trim())"
            $s = Save-EpsTagValue -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -TagType $m.name -Body $c.Body -Actor $c.Caller.identity
            if ($s.Result -eq 'missing') { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such tag type' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'missing' } }
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status 400 -Body @{ error = $s.Text } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $s.Text } }
            New-EpsWebResponse -Body @{ ok = $true; text = "Value '$($s.Value)' $(if ($s.Created) { 'added to' } else { 'saved in' }) $($m.name)." } -Audit @{ Target = $t; After = ($s.After | ConvertFrom-Json) } } }
        @{ Method = 'DELETE'; Pattern = '^/api/tagtypes/(?<ot>User|Device)/(?<name>[A-Za-z][A-Za-z0-9_]{1,59})/values$'; Summary = 'Remove an allowed value from a tag type.'; Body = 'value'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'tagvalue.remove'; NeedsReason = $true
           Stage = { param($c, $m)
            $val = "$($c.Body.value)"
            $cur = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ o = $m.ot; n = $m.name; v = $val } -Query 'SELECT Value, IsPattern, Description FROM eps.TagValue WHERE ObjectType = @o AND TagType = @n AND Value = @v')[0]
            if (-not $cur) { return @{ Refusal = (New-EpsWebResponse -Status 404 -Body @{ error = 'no such value' } -Audit @{ Target = "TagValue|$($m.ot):$($m.name):$val"; Outcome = 'refused'; OutcomeText = 'missing' }) } }
            # ADMIN-WALK-2 N5: the tag type's fallback value is never staged for removal
            $tt = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ o = $m.ot; n = $m.name } -Query 'SELECT FallbackAD, FallbackCloud FROM eps.TagType WHERE ObjectType = @o AND Name = @n')[0]
            if ($tt -and ([string]::Equals("$($tt.FallbackAD)", $val, 'OrdinalIgnoreCase') -or [string]::Equals("$($tt.FallbackCloud)", $val, 'OrdinalIgnoreCase'))) { return @{ Refusal = (New-EpsWebResponse -Status 400 -Body @{ error = "'$val' is a fallback of $($m.name) - every object no rule decides gets it. Change the fallback (Edit the tag type) first." } -Audit @{ Target = "TagValue|$($m.ot):$($m.name):$val"; Outcome = 'refused'; OutcomeText = 'the fallback value' }) } }
            @{ ObjectType = $m.ot; Entity = 'TagValue'; Key = "$($m.ot):$($m.name):$val"; Op = 'Delete'; Before = (ConvertTo-EpsWebValue @($cur) | Select-Object -First 1); Summary = "Remove value '$val' from $($m.name)" } }
           Handler = { param($c, $m)
            $val = "$($c.Body.value)"; $t = "TagValue|$($m.ot):$($m.name):$val"
            $s = Remove-EpsTagValue -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -TagType $m.name -Value $val -Actor $c.Caller.identity
            if ($s.Result -eq 'missing') { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such value' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'missing' } }
            if ($s.Result -eq 'fallback') { return New-EpsWebResponse -Status 400 -Body @{ error = $s.Text } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'the fallback value' } }
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status 409 -Body @{ error = $s.Text } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "guard: $($s.Text)"; Guard = $true } }
            New-EpsWebResponse -Body @{ ok = $true; text = "Value '$val' removed from $($m.name)." } -Audit @{ Target = $t; Before = $s.Before } } }

        # ---- the customer's own property condition types (DESIGN §5.6b kind 1) ----
        @{ Method = 'GET'; Pattern = '^/api/conditions$'; Summary = 'The condition types: the shipped ones and your own.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $x = Get-EpsEditContext -ConnectionString $c.Ctx.ConnectionString
            $cat = @(foreach ($d in @($x.Catalog.Values | Sort-Object ObjectType, Id)) { [ordered]@{ objectType = $d.ObjectType; id = $d.Id; kind = $d.Kind; shipped = [bool]$d.Shipped; property = $d.Property; operator = $d.Operator; guard = $d.Guard; description = $d.Description; enabled = $true } })
            $cat += @(foreach ($d in @($x.Custom | Where-Object { -not $_.Enabled })) { [ordered]@{ objectType = $d.ObjectType; id = $d.Id; kind = 'Property'; shipped = $false; property = $d.Property; operator = $d.Operator; guard = $d.Guard; description = $d.Description; enabled = $false } })
            New-EpsWebResponse -Body @{ rows = @($cat) } } }
        @{ Method = 'PUT'; Pattern = '^/api/conditions/(?<ot>User|Device)/(?<cid>[A-Za-z][A-Za-z0-9_]{2,99})$'; Summary = 'Create or change one of your own property condition types.'; Body = 'property; operator; guard; description; enabled'; Public = $true
           Role = 'Admin'; Apply = 'Engine'; Action = 'condition.change'; NeedsReason = $true
           Stage = { param($c, $m)
            $cur = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ o = $m.ot; i = $m.cid } -Query 'SELECT Id, Property, Operator, Guard, Description, Enabled FROM eps.ConditionType WHERE ObjectType = @o AND Id = @i')[0]
            @{ ObjectType = $m.ot; Entity = 'ConditionType'; Key = "$($m.ot):$($m.cid)"; Op = $(if ($cur) { 'Update' } else { 'Create' }); Before = $(if ($cur) { ConvertTo-EpsWebValue @($cur) | Select-Object -First 1 }); Summary = "$(if ($cur) { 'Change' } else { 'New' }) condition type $($m.cid): $($c.Body.property) $($c.Body.operator)" } }
           Handler = { param($c, $m)
            $t = "ConditionType|$($m.ot):$($m.cid)"
            $s = Save-EpsConditionType -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -Id $m.cid -Body $c.Body -Context (Get-EpsEditContext -ConnectionString $c.Ctx.ConnectionString) -Actor $c.Caller.identity
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status 400 -Body @{ error = $s.Text } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $s.Text } }
            New-EpsWebResponse -Body @{ ok = $true; text = "Condition type $($m.cid) $(if ($s.Created) { 'created' } else { 'saved' }). The next run reads it." } -Audit @{ Target = $t; Before = $(if ($s.Before) { $s.Before | ConvertFrom-Json }); After = ($s.After | ConvertFrom-Json) } } }
        @{ Method = 'DELETE'; Pattern = '^/api/conditions/(?<ot>User|Device)/(?<cid>[A-Za-z][A-Za-z0-9_]{2,99})$'; Summary = 'Delete one of your own condition types.'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'condition.delete'; NeedsReason = $true
           Stage = { param($c, $m)
            $cur = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ o = $m.ot; i = $m.cid } -Query 'SELECT Id, Property, Operator, Guard, Description, Enabled FROM eps.ConditionType WHERE ObjectType = @o AND Id = @i')[0]
            if (-not $cur) { return @{ Refusal = (New-EpsWebResponse -Status 404 -Body @{ error = 'no such condition type of your own (shipped ones cannot be deleted)' } -Audit @{ Target = "ConditionType|$($m.ot):$($m.cid)"; Outcome = 'refused'; OutcomeText = 'missing' }) } }
            @{ ObjectType = $m.ot; Entity = 'ConditionType'; Key = "$($m.ot):$($m.cid)"; Op = 'Delete'; Before = (ConvertTo-EpsWebValue @($cur) | Select-Object -First 1); Summary = "Delete condition type $($m.cid)" } }
           Handler = { param($c, $m)
            $t = "ConditionType|$($m.ot):$($m.cid)"
            $s = Remove-EpsConditionType -ConnectionString $c.Ctx.ConnectionString -ObjectType $m.ot -Id $m.cid -Actor $c.Caller.identity
            if ($s.Result -eq 'missing') { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such condition type of your own (shipped ones cannot be deleted)' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'missing' } }
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status 409 -Body @{ error = $s.Text } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "guard: $($s.Text)"; Guard = $true } }
            New-EpsWebResponse -Body @{ ok = $true; text = "Condition type $($m.cid) deleted." } -Audit @{ Target = $t } } }

        # ---- the CA Policy Analyzer (DESIGN §5.7): READ ONLY - the web app reads what the engine stored and queues requests ----
        @{ Method = 'GET'; Pattern = '^/api/ca/policies$'; Summary = 'The CA policies as the engine last read them.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            # + the personas each is in (CA-PERSONA: the managed list - several, or none) and the monitors it is in now
            # (CA-MONADD: the small tags on each policy) - the analyzer groups and picks by persona
            $v = Get-EpsCaPersonaView -ConnectionString $c.Ctx.ConnectionString
            New-EpsWebResponse -Body @{ rows = @($v.Policies) } } }
        @{ Method = 'POST'; Pattern = '^/api/ca/analyze$'; Summary = 'Request a CA Policy Analyzer run now (read only), or a new read of the policy list.'; Body = 'policyIds, policyNames, policyPrefixes, policyPatterns: which policies; mode and its time window as on the page; listOnly: true reads the policy list again'; Public = $true
           Role = 'Admin'; Action = 'ca.analyze.request'; NeedsReason = $true; Handler = { param($c, $m)
            $v = ConvertTo-EpsCaRequest -Body $c.Body
            if (-not $v.Ok) { return New-EpsWebResponse -Status 400 -Body @{ error = $v.Error } -Audit @{ Target = 'CAPolicyAnalyzer'; Outcome = 'refused'; OutcomeText = $v.Error } }
            $b = [ordered]@{}; foreach ($p in $c.Body.PSObject.Properties) { if ($p.Name -notin 'reason') { $b[$p.Name] = $p.Value } }
            $rq = New-EpsSignedJobRequest -Ctx $c -Job 'CAPolicyAnalyzer' -Mode 'Preview' -Scope $b
            New-EpsWebResponse -Status 202 -Body @{ requestId = $rq; text = $(if ($v.Request.ListOnly) { 'Requested: the policy list is read again.' } else { "Requested: the analysis ($($v.Request.Mode)) runs - read only, nothing in the tenant is changed." }) } -Audit @{ Target = 'CAPolicyAnalyzer'; After = $b; WhatIf = $true } } }
        @{ Method = 'GET'; Pattern = '^/api/ca/analyses$'; Summary = 'The CA Policy Analyzer analyses, newest first.'; Body = 'q: search; monitor: one monitor''s analyses, or (daily) for the daily analysis; policy: one policy''s analyses (its id)'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            # ADMIN-WALK: policy = one policy's analyses (its page and the Move dialog show the last one's impacted count)
            $pg = Get-EpsWebPaging $c.Query; $p = @{ q = "$($c.Query.q)"; mo = "$($c.Query.monitor)"; pid = "$($c.Query.policy)"; k = $pg.Skip; n = $pg.Size }
            if ($p.pid -and $p.pid -notmatch '^[0-9a-fA-F-]{36}$') { return New-EpsWebError 400 'policy: a policy id' }
            $w = "WHERE (@q = '' OR DisplayName LIKE '%' + @q + '%') AND (@mo = '' OR Monitor = @mo) AND (@pid = '' OR PolicyId = TRY_CONVERT(uniqueidentifier, @pid)) AND (@mo <> '' OR @pid <> '' OR Monitor IS NULL OR Monitor <> N'(daily)')"   # 2.1.138: the daily analyses (one per policy) only when one policy, or (daily), is asked for
            New-EpsWebResponse -Body @{ total = Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters $p -Query "SELECT COUNT(*) FROM eps.CaAnalysis $w"
                rows = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $p -Query "SELECT AnalysisId, RunId, PolicyId, DisplayName, PolicyState, Mode, WindowStartUtc, WindowEndUtc, InScope, Impacted, NotImpacted, Errors, Monitor, CreatedAtUtc FROM eps.CaAnalysis $w ORDER BY CreatedAtUtc DESC OFFSET @k ROWS FETCH NEXT @n ROWS ONLY")) } } }
        @{ Method = 'GET'; Pattern = '^/api/ca/analyses/(?<aid>[0-9a-fA-F-]{36})$'; Summary = 'One analysis with its findings.'; Body = 'q: search; all: every row, not only the findings'; Public = $true
           Role = 'Reader'; Mark = 'ca.analysis.view'; Handler = { param($c, $m)
            $a = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ a = [guid]$m.aid } -Query 'SELECT * FROM eps.CaAnalysis WHERE AnalysisId = @a'))[0]
            if (-not $a) { return New-EpsWebError 404 'no such analysis' }
            $pg = Get-EpsWebPaging $c.Query; $p = @{ a = [guid]$m.aid; all = [bool]("$($c.Query.all)" -eq '1'); q = "$($c.Query.q)"; k = $pg.Skip; n = $pg.Size }
            $w = "WHERE AnalysisId = @a AND (@all = 1 OR Impacted = 1) AND (@q = '' OR UserPrincipalName LIKE '%' + @q + '%' OR DisplayName LIKE '%' + @q + '%' OR Classification = @q)"
            New-EpsWebResponse -Body @{ analysis = $a; total = Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters $p -Query "SELECT COUNT(*) FROM eps.CaAnalysisResult $w"
                rows = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $p -Query "SELECT * FROM eps.CaAnalysisResult $w ORDER BY Impacted DESC, Seq OFFSET @k ROWS FETCH NEXT @n ROWS ONLY")) } } }
        @{ Method = 'GET'; Pattern = '^/api/ca/analyses/(?<aid>[0-9a-fA-F-]{36})/export$'; Summary = 'One analysis as a CSV, Excel or HTML file.'; Body = 'format: csv (default), xlsx or html'; Answer = 'file (CSV, xlsx or HTML)'; Public = $true
           Role = 'Reader'; Action = 'ca.export'; Handler = { param($c, $m)
            $cols = 'UserPrincipalName', 'DisplayName', 'IsSpn', 'Classification', 'Impacted', 'Reason', 'GrantControls', 'SessionControls', 'LastSignInUtc', 'Country', 'City', 'IPAddress', 'DeviceOS', 'Browser', 'ClientApp', 'Application', 'RiskLevel', 'RiskState', 'CAResult', 'FailureReason', 'SignInCount', 'CountriesSeen', 'DistinctIPCount', 'UserId'
            # V1-PARITY P13 (v1's -OutputFormats CSV,Excel,HTML)
            $fmt = "$($c.Query.format)".ToLowerInvariant(); if (-not $fmt) { $fmt = 'csv' }
            if ($fmt -notin 'csv', 'xlsx', 'html') { return New-EpsWebResponse -Status 400 -Body @{ error = 'format is csv, xlsx or html' } -Audit @{ Target = "CaAnalysis|$($m.aid)"; Outcome = 'refused'; OutcomeText = "format '$fmt'" } }
            $rows = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ a = [guid]$m.aid } -Query "SELECT $($cols -join ', ') FROM eps.CaAnalysisResult WHERE AnalysisId = @a ORDER BY Impacted DESC, Seq")
            $file = "eps-ca-analysis-$($m.aid)"; $audit = @{ Target = "CaAnalysis|$($m.aid)"; After = @{ rows = $rows.Count; format = $fmt } }
            if ($fmt -eq 'html') {
                $a = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ a = [guid]$m.aid } -Query 'SELECT DisplayName, PolicyState, Mode, WindowStartUtc, WindowEndUtc, InScope, Impacted, NotImpacted, Errors, CreatedAtUtc FROM eps.CaAnalysis WHERE AnalysisId = @a')[0]
                if (-not $a) { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such analysis' } -Audit @{ Target = "CaAnalysis|$($m.aid)"; Outcome = 'refused'; OutcomeText = 'not found' } }
                return New-EpsWebResponse -Body (ConvertTo-EpsCaAnalysisHtml -Analysis $a -Rows $rows -Columns $cols) -ContentType 'text/html; charset=utf-8' -Headers @{ 'Content-Disposition' = "attachment; filename=""$file.html""" } -Audit $audit
            }
            # EXPORT-XLSX-1: CSV or Excel (format=xlsx) through the one writer - the same rows and columns
            New-EpsWebTableFile -Context $c -Rows $rows -Columns $cols -FileName $file -Sheet 'Analysis' -Audit $audit } }
        @{ Method = 'GET'; Pattern = '^/api/ca/monitors$'; Summary = 'The analyzer monitors: saved analyses that run on a schedule.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            # CA-MONPEND (owner 2026-11-05: "i added a monitor, but it was not shown even though i refreshed the page"): a
            # save is applied by the engine (followed to Applied) - the changes still waiting are listed, so the page can say so
            $pend = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query "SELECT RequestId, JSON_VALUE(Scope, '$.method') AS Method, SUBSTRING(JSON_VALUE(Scope, '$.path'), 18, 100) AS Name, Status, RequestedBy, RequestedAtUtc FROM eps.JobRequest WHERE Job = 'Config' AND Status IN ('Pending', 'Dispatched', 'Running') AND ISJSON(Scope) = 1 AND JSON_VALUE(Scope, '$.path') LIKE '/api/ca/monitors/%' ORDER BY RequestedAtUtc"))
            New-EpsWebResponse -Body @{ rows = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query 'SELECT Name, Definition, Schedule, Enabled, LastStartedUtc, LastStartResult, UpdatedAtUtc FROM eps.CaMonitor ORDER BY Name')); pending = $pend } } }
        @{ Method = 'PUT'; Pattern = '^/api/ca/monitors/(?<mn>[A-Za-z0-9_.%-]{1,300})$'; Summary = 'Create or change a monitor.'; Body = 'definition: the analysis (as for analyze; excludePolicyIds: policies left out of this monitor); schedule; enabled'; Public = $true
           Role = 'Admin'; Apply = 'Engine'; Action = 'ca.monitor.change'; NeedsReason = $true; Handler = { param($c, $m)
            $m.mn = [uri]::UnescapeDataString("$($m.mn)").Trim(); if ($m.mn -notmatch $script:EpsCaMonitorNamePattern) { return New-EpsWebError 400 'a monitor name is 1-100 letters, digits, spaces, - _ or .' }
            $t = "CaMonitor|$($m.mn)"
            $v = ConvertTo-EpsCaRequest -Body $c.Body.definition
            if (-not $v.Ok -or $v.Request.ListOnly) { $e = if ($v.Error) { $v.Error } else { 'a monitor names policies' }; return New-EpsWebResponse -Status 400 -Body @{ error = $e } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $e } }
            # V1-PARITY P13: a fixed window is for ONE analysis - a monitor reads the last hours at each run
            if ($v.Request.WindowStart) { $e = 'a monitor reads the last hours at each run - a fixed window (windowStart / windowEnd) is for one analysis'; return New-EpsWebResponse -Status 400 -Body @{ error = $e } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $e } }
            $sch = "$($c.Body.schedule)".Trim()
            try { $sx = ConvertFrom-EpsSchedule -Schedule $sch; if ($sx.Kind -eq 'every' -and $sx.Every -lt 60) { throw "'$sch': a monitor runs at most every 60m (every run reads the sign-in log)" } } catch { return New-EpsWebResponse -Status 400 -Body @{ error = "$($_.Exception.Message)" } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "schedule '$sch'" } }
            $def = $c.Body.definition | ConvertTo-Json -Compress -Depth 6
            $cur = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ n = $m.mn } -Query 'SELECT Definition, Schedule, Enabled FROM eps.CaMonitor WHERE Name = @n')[0]
            $after = @{ definition = $def; schedule = $sch; enabled = [bool]$c.Body.enabled } | ConvertTo-Json -Compress
            $p = @{ n = $m.mn; d = $def; s = $sch; e = [bool]$c.Body.enabled } + (New-EpsJournalParameters -Actor $c.Caller.identity -Entity 'CaMonitor' -Key $m.mn -Action $(if ($cur) { 'Update' } else { 'Create' }) -Before $(if ($cur) { @{ definition = $cur.Definition; schedule = $cur.Schedule; enabled = [bool]$cur.Enabled } | ConvertTo-Json -Compress }) -After $after)
            [void](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -NonQuery -Parameters $p -Query "SET XACT_ABORT ON; BEGIN TRAN; MERGE eps.CaMonitor AS x USING (SELECT @n AS Name) AS s ON x.Name = s.Name WHEN MATCHED THEN UPDATE SET Definition = @d, Schedule = @s, Enabled = @e, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Definition, Schedule, Enabled) VALUES (@n, @d, @s, @e); $(Get-EpsJournalSql) COMMIT;")
            New-EpsWebResponse -Body @{ ok = $true; text = "Monitor $($m.mn) saved$(if ($c.Body.enabled) { " - it runs $sch, read only" } else { ' (off)' })." } -Audit @{ Target = $t; After = ($after | ConvertFrom-Json) } } }
        @{ Method = 'DELETE'; Pattern = '^/api/ca/monitors/(?<mn>[A-Za-z0-9_.%-]{1,300})$'; Summary = 'Delete a monitor.'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'ca.monitor.delete'; NeedsReason = $true; Handler = { param($c, $m)
            $m.mn = [uri]::UnescapeDataString("$($m.mn)").Trim()
            $cur = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ n = $m.mn } -Query 'SELECT Definition, Schedule, Enabled FROM eps.CaMonitor WHERE Name = @n')[0]
            if (-not $cur) { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such monitor' } -Audit @{ Target = "CaMonitor|$($m.mn)"; Outcome = 'refused'; OutcomeText = 'missing' } }
            $p = @{ n = $m.mn } + (New-EpsJournalParameters -Actor $c.Caller.identity -Entity 'CaMonitor' -Key $m.mn -Action 'Delete' -Before (@{ definition = $cur.Definition; schedule = $cur.Schedule } | ConvertTo-Json -Compress) -After $null)
            [void](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -NonQuery -Parameters $p -Query "SET XACT_ABORT ON; BEGIN TRAN; DELETE FROM eps.CaMonitor WHERE Name = @n; $(Get-EpsJournalSql) COMMIT;")
            New-EpsWebResponse -Body @{ ok = $true; text = "Monitor $($m.mn) deleted. Its analyses stay." } -Audit @{ Target = "CaMonitor|$($m.mn)" } } }
        # ---- the analyzer's personas (CA-PERSONA, owner 2026-11-02: "it should be possible edit/delete/create existing
        # monitors persona. this functionality replaces the series button"): a name + picked policies + name rules; the
        # template personas are the starting list (seeded once by the engine); a monitor names personas and resolves them
        # at each run. Written by the engine from the signed request (Apply = 'Engine'), journaled and audited. ----
        @{ Method = 'GET'; Pattern = '^/api/ca/personas$'; Summary = 'The personas of the CA Policy Analyzer: each with its picked policies, its name rules, the policies it takes now and the monitors that name it.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $v = Get-EpsCaPersonaView -ConnectionString $c.Ctx.ConnectionString
            New-EpsWebResponse -Body @{ rows = @($v.Personas); seeded = $v.Seeded; seed = $v.Seed; nameRoots = @($script:EpsCaNameRoots) } } }   # 2.1.146: the page reads a policy's name as the engine does
        @{ Method = 'PUT'; Pattern = '^/api/ca/personas/(?<pn>[A-Za-z0-9_.-]{1,100})$'; Summary = 'Create or change a persona of the CA Policy Analyzer; a new name renames it and the monitors that name it follow.'; Body = 'policyIds: picked policy ids; rules: name rules, e.g. CA2 (every CA2xx), CA006, CA6*; excludeIds: policies a rule takes that stay out; newName: a new name (optional)'; Public = $true
           Role = 'Admin'; Apply = 'Engine'; Action = 'ca.persona.change'; NeedsReason = $true; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString; $t = "CaPersona|$($m.pn)"
            $v = ConvertTo-EpsCaPersonaBody -Body $c.Body -Name $m.pn
            if (-not $v.Ok) { return New-EpsWebResponse -Status 400 -Body @{ error = $v.Error } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $v.Error } }
            [void](Initialize-EpsCaPersonas -ConnectionString $cs)   # an edit before the first analyzer run starts from the seeded list
            $cur = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ n = [string]$m.pn } -Query 'SELECT Name, PolicyIdsJson, RulesJson, ExcludeIdsJson, Source FROM eps.CaPersona WHERE Name = @n')[0]
            if ($v.NewName -and -not $cur) { return New-EpsWebResponse -Status 404 -Body @{ error = "no persona '$($m.pn)' to rename - reload" } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'missing' } }
            $old = if ($cur) { [string]$cur.Name } else { [string]$m.pn }
            $new = if ($v.NewName) { $v.NewName } else { $old }
            $rename = [bool]$cur -and $new -cne $old
            if ($rename -and $new -ine $old -and [int](Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ n = $new } -Query 'SELECT COUNT(*) FROM eps.CaPersona WHERE Name = @n')) { return New-EpsWebResponse -Status 409 -Body @{ error = "a persona '$new' exists already" } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "'$new' exists" } }
            $ids = ConvertTo-Json -InputObject @($v.PolicyIds) -Compress; $rules = ConvertTo-Json -InputObject @($v.Rules) -Compress; $exc = ConvertTo-Json -InputObject @($v.ExcludeIds) -Compress
            $before = if ($cur) { [ordered]@{ name = $old; policyIds = @($cur.PolicyIdsJson | ConvertFrom-Json); rules = @($cur.RulesJson | ConvertFrom-Json); excludeIds = @("$($cur.ExcludeIdsJson)" | ConvertFrom-Json) } | ConvertTo-Json -Compress -Depth 4 }
            $after = [ordered]@{ name = $new; policyIds = @($v.PolicyIds); rules = @($v.Rules); excludeIds = @($v.ExcludeIds) } | ConvertTo-Json -Compress -Depth 4
            $p = @{ n = $old; nn = $new; i = $ids; r = $rules; x = $exc; by = [string]$c.Caller.identity; act = $(if ($cur) { 'Update' } else { 'Create' }); jb = $before; jaf = $after }
            # a rename: every monitor that names the old persona names the new one, in the same transaction (journaled each)
            $mons = [System.Collections.Generic.List[string]]::new(); $msql = ''; $jids = Get-EpsJournalIds   # 2.1.138 CONFIG-1.1
            if ($rename) {
                foreach ($mo in @(Invoke-EpsSql -ConnectionString $cs -Query 'SELECT Name, Definition FROM eps.CaMonitor ORDER BY Name')) {
                    if (-not @(Get-EpsCaMonitorPersonas -Definition "$($mo.Definition)" | Where-Object { $_ -ieq $old }).Count) { continue }
                    $d = "$($mo.Definition)" | ConvertFrom-Json
                    $d.personas = @(@($d.personas) | ForEach-Object { if ("$_".Trim() -ieq $old) { $new } else { "$_" } } | Select-Object -Unique)
                    $k = $mons.Count; $mons.Add([string]$mo.Name)
                    $p["mn$k"] = [string]$mo.Name; $p["mb$k"] = [string]$mo.Definition; $p["md$k"] = ($d | ConvertTo-Json -Compress -Depth 6)
                    $msql += "UPDATE eps.CaMonitor SET Definition = @md$k, UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @mn$k; INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, BeforeJson, AfterJson, Source$($jids.Cols)) VALUES (@by, 'CaMonitor', @mn$k, 'Update', @mb$k, @md$k, '$($jids.Source)'$($jids.Vals)); "
                }
            }
            $write = if ($cur) { 'UPDATE eps.CaPersona SET Name = @nn, PolicyIdsJson = @i, RulesJson = @r, ExcludeIdsJson = @x, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = @by WHERE Name = @n;' } else { "INSERT INTO eps.CaPersona (Name, PolicyIdsJson, RulesJson, ExcludeIdsJson, Source, UpdatedBy) VALUES (@nn, @i, @r, @x, 'custom', @by);" }
            [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters $p -Query "SET XACT_ABORT ON; BEGIN TRAN; $write INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, BeforeJson, AfterJson, Source$($jids.Cols)) VALUES (@by, 'CaPersona', @nn, @act, @jb, @jaf, '$($jids.Source)'$($jids.Vals)); $msql COMMIT;")
            $txt = if ($rename) { "Persona $old renamed to $new" + $(if ($mons.Count) { "; the monitor(s) $($mons -join ', ') follow" } else { '' }) + '.' } elseif ($cur) { "Persona $new saved." } else { "Persona $new created." }
            New-EpsWebResponse -Body @{ ok = $true; name = $new; monitors = @($mons); text = "$txt Monitors take the change at their next run." } -Audit @{ Target = "CaPersona|$new"; Before = $(if ($before) { $before | ConvertFrom-Json }); After = (@{ persona = ($after | ConvertFrom-Json); monitors = @($mons) }) } } }
        @{ Method = 'DELETE'; Pattern = '^/api/ca/personas/(?<pn>[A-Za-z0-9_.-]{1,100})$'; Summary = 'Delete a persona of the CA Policy Analyzer; refused while a monitor names it, unless force takes it out of those monitors.'; Body = 'force: true takes the persona out of the monitors that name it'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'ca.persona.delete'; NeedsReason = $true; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString; $t = "CaPersona|$($m.pn)"
            [void](Initialize-EpsCaPersonas -ConnectionString $cs)
            $cur = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ n = [string]$m.pn } -Query 'SELECT Name, PolicyIdsJson, RulesJson, ExcludeIdsJson, Source FROM eps.CaPersona WHERE Name = @n')[0]
            if (-not $cur) { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such persona' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'missing' } }
            $name = [string]$cur.Name
            # the last persona CAN be deleted (CA-LIMITS fix 4): the import happened once (its marker), so an empty list stays empty
            $users = @(Invoke-EpsSql -ConnectionString $cs -Query 'SELECT Name, Definition, Enabled FROM eps.CaMonitor ORDER BY Name' | Where-Object { @(Get-EpsCaMonitorPersonas -Definition "$($_.Definition)" | Where-Object { $_ -ieq $name }).Count })
            if ($users.Count -and -not ($c.Body.force -eq $true)) {
                $mn = @($users | ForEach-Object { [string]$_.Name })
                return New-EpsWebResponse -Status 409 -Body @{ error = "the monitor(s) $($mn -join ', ') name this persona - delete it again with force to take it out of them"; monitors = $mn } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "in use by $($mn -join ', ')" } }
            $before = [ordered]@{ name = $name; policyIds = @($cur.PolicyIdsJson | ConvertFrom-Json); rules = @($cur.RulesJson | ConvertFrom-Json); excludeIds = @("$($cur.ExcludeIdsJson)" | ConvertFrom-Json) } | ConvertTo-Json -Compress -Depth 4
            $p = @{ n = $name; by = [string]$c.Caller.identity; jb = $before }
            $msql = ''; $off = [System.Collections.Generic.List[string]]::new(); $k = 0; $jids = Get-EpsJournalIds   # 2.1.138 CONFIG-1.1
            foreach ($mo in $users) {
                $d = "$($mo.Definition)" | ConvertFrom-Json
                $d.personas = @(@($d.personas) | Where-Object { "$_".Trim() -ine $name })
                # a monitor left with nothing to analyse is switched off (it would only fail) - and the answer says so
                $empty = -not @(@($d.policyIds) + @($d.policyNames) + @($d.policyPrefixes) + @($d.policyPatterns) + @($d.personas) | Where-Object { "$_".Trim() }).Count
                if ($empty -and $mo.Enabled) { $off.Add([string]$mo.Name) }
                $p["mn$k"] = [string]$mo.Name; $p["mb$k"] = [string]$mo.Definition; $p["md$k"] = ($d | ConvertTo-Json -Compress -Depth 6); $p["me$k"] = [bool]$empty
                $msql += "UPDATE eps.CaMonitor SET Definition = @md$k, Enabled = CASE WHEN @me$k = 1 THEN 0 ELSE Enabled END, UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @mn$k; INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, BeforeJson, AfterJson, Source$($jids.Cols)) VALUES (@by, 'CaMonitor', @mn$k, 'Update', @mb$k, @md$k, '$($jids.Source)'$($jids.Vals)); "
                $k++
            }
            [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters $p -Query "SET XACT_ABORT ON; BEGIN TRAN; DELETE FROM eps.CaPersona WHERE Name = @n; INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, BeforeJson, AfterJson, Source$($jids.Cols)) VALUES (@by, 'CaPersona', @n, 'Delete', @jb, NULL, '$($jids.Source)'$($jids.Vals)); $msql COMMIT;")
            $mn = @($users | ForEach-Object { [string]$_.Name })
            $txt = "Persona $name deleted." + $(if ($mn.Count) { " Taken out of the monitor(s) $($mn -join ', ')." } else { '' }) + $(if ($off.Count) { " $($off -join ', ') named nothing else and is switched off." } else { '' })
            New-EpsWebResponse -Body @{ ok = $true; monitors = $mn; switchedOff = @($off); text = $txt } -Audit @{ Target = "CaPersona|$name"; Before = ($before | ConvertFrom-Json); After = @{ monitors = $mn; switchedOff = @($off) } } } }
        # ---- SIGNIN-WATCH-1 (DESIGN 24.9): Sign-in issues - the store's age, the issues (acknowledge / resolve), who is told
        # (defaults + an override per persona), the watches after a change. The page reads SQL only; the engine reads the tenant.
        @{ Method = 'GET'; Pattern = '^/api/signins$'; Summary = 'Sign-in issues: how fresh each read of the sign-in logs and Intune devices is, the open issues and the watches after a change.'; Body = 'state: open, all, resolved or closed; q; page'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $pg = 1; [void][int]::TryParse("$($c.Query.page)", [ref]$pg); $pg = [math]::Max(1, $pg)
            $o = Get-EpsSignInOverview -ConnectionString $c.Ctx.ConnectionString
            $l = Get-EpsSignInIssueList -ConnectionString $c.Ctx.ConnectionString -State "$($c.Query.state)" -Q "$($c.Query.q)" -Page $pg
            $o['total'] = $l.total; $o['rows'] = @($l.rows); $o['page'] = $pg
            New-EpsWebResponse -Body $o } }
        @{ Method = 'GET'; Pattern = '^/api/signins/export$'; Summary = 'Every sign-in issue with who was told and what was done, as a CSV or Excel file (personal data: audited).'; Body = 'state: open, all, resolved or closed; format: csv or xlsx'; Public = $false
           Role = 'Admin'; Action = 'signin.export'; Handler = { param($c, $m)
            $st = if ("$($c.Query.state)") { "$($c.Query.state)" } else { 'all' }
            $l = Get-EpsSignInIssueList -ConnectionString $c.Ctx.ConnectionString -State $st -Q "$($c.Query.q)" -Page 1 -PageSize 500
            $rows = [System.Collections.Generic.List[object]]::new(); foreach ($r in @($l.rows)) { $rows.Add($r) }
            $pg = 1; while ($rows.Count -lt $l.total -and $rows.Count -lt (Get-EpsWebExportCap $c)) { $pg++; $more = @((Get-EpsSignInIssueList -ConnectionString $c.Ctx.ConnectionString -State $st -Q "$($c.Query.q)" -Page $pg -PageSize 500).rows); if (-not $more.Count) { break }; foreach ($r in $more) { $rows.Add($r) } }
            New-EpsWebTableFile -Context $c -Rows @($rows) -FileName "sign-in-issues-$([datetime]::UtcNow.ToString('yyyyMMdd-HHmm'))" -Sheet 'Sign-in issues' `
                -Columns @('IssueId', 'Kind', 'Area', 'SubjectName', 'DisplayName', 'PolicyName', 'ReasonText', 'Persona', 'FirstUtc', 'LastUtc', 'Hits', 'State', 'Detail', 'RecentChange', 'NotifiedAtUtc', 'NotifiedTo', 'EscalatedAtUtc', 'AckBy', 'AckAtUtc', 'ResolvedBy', 'ResolvedAtUtc', 'CloseText') `
                -Audit @{ Target = "SignInIssue|export ($st)"; After = [ordered]@{ rows = $rows.Count; state = $st } } } }
        @{ Method = 'POST'; Pattern = '^/api/signins/issues/(?<id>\d{1,18})/(?<to>ack|resolve)$'; Summary = 'Acknowledge one sign-in issue (you take it), or mark it resolved.'; Body = 'reason (optional)'; Public = $false
           Role = 'Admin'; Action = 'signin.issue.ack'; Handler = { param($c, $m)
            $x = Set-EpsSignInIssueState -ConnectionString $c.Ctx.ConnectionString -IssueId ([long]$m.id) -To $m.to -By $c.Caller.identity
            $act = if ($m.to -eq 'ack') { 'signin.issue.ack' } else { 'signin.issue.resolve' }
            if (-not $x.Ok) { return New-EpsWebResponse -Status $x.Status -Body @{ error = "Not changed: $($x.Reason)." } -Audit @{ Action = $act; Target = "SignInIssue|$($m.id)"; Outcome = 'refused'; OutcomeText = $x.Reason } }
            New-EpsWebResponse -Body @{ ok = $true; text = "$(if ($m.to -eq 'ack') { 'Acknowledged' } else { 'Resolved' }): $($x.Before.SubjectName)$(if ("$($x.Before.PolicyName)") { " ($($x.Before.PolicyName))" })." } `
                -Audit @{ Action = $act; Target = "SignInIssue|$($m.id) ($($x.Before.SubjectName))"; Before = @{ state = "$($x.Before.State)" }; After = @{ state = $(if ($m.to -eq 'ack') { 'acked' } else { 'resolved' }) } } } }
        @{ Method = 'GET'; Pattern = '^/api/signins/rules$'; Summary = 'Who is told about sign-in issues: the default for Conditional Access and for Intune, and each persona with its override shown with the default.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m) New-EpsWebResponse -Body (Get-EpsSignInRuleView -ConnectionString $c.Ctx.ConnectionString) } }
        @{ Method = 'PUT'; Pattern = '^/api/signins/rules/(?<persona>[A-Za-z0-9_][A-Za-z0-9_.-]{0,99})$'; Summary = 'Set who is told about sign-in issues for a default or one persona: threshold, window, mail addresses and the escalation; clear = back to the default.'; Body = 'threshold (1-100); windowMinutes (5-240); target: mail addresses; escalateMinutes (0 = never, up to 1440); escalateTo: mail addresses; clear: true; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'signin.rule.change'; NeedsReason = $true
           Precheck = { param($c, $m) Test-EpsSignInRuleBody -Body $c.Body -Persona $m.persona }
           Handler = { param($c, $m)
            $chk = Test-EpsSignInRuleBody -Body $c.Body -Persona $m.persona
            if ($chk) { return $chk }
            $b = $c.Body; $tg = Test-EpsSignInAddressList $b.target; $ex = Test-EpsSignInAddressList $b.escalateTo
            $x = Save-EpsSignInRule -ConnectionString $c.Ctx.ConnectionString -Persona $m.persona -Threshold $b.threshold -WindowMinutes $b.windowMinutes -Target @($tg.List) -EscalateMinutes $b.escalateMinutes -EscalateTo @($ex.List) -Clear:($b.clear -eq $true) -By $c.Caller.identity
            New-EpsWebResponse -Body @{ ok = $true; text = "Who is told for $($m.persona) is saved$(if ($b.clear -eq $true) { ': back to the default' })." } -Audit @{ Target = "SignInRule|$($m.persona)"; Before = $x.Before; After = $x.After } } }
        @{ Method = 'GET'; Pattern = '^/api/signins/watches/(?<id>\d{1,18})$'; Summary = 'One watch after a policy change: the policy, its window and end, and who has sign-in issues since the change.'; Body = 'page'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $pg = 1; [void][int]::TryParse("$($c.Query.page)", [ref]$pg)
            $v = Get-EpsSignInWatchView -ConnectionString $c.Ctx.ConnectionString -WatchId ([long]$m.id) -Page ([math]::Max(1, $pg))
            if (-not $v) { return New-EpsWebError 404 'no such watch' }
            New-EpsWebResponse -Body $v } }
        @{ Method = 'POST'; Pattern = '^/api/signins/watches/(?<id>\d{1,18})$'; Summary = 'End one watch now, or change its window (5-240 minutes) or how long it runs (1-168 hours from the change).'; Body = 'end: true; windowMinutes; hours; reason (optional)'; Public = $false
           Role = 'Admin'; Action = 'signin.watch.change'; Handler = { param($c, $m)
            $b = $c.Body; $end = $b.end -eq $true
            $x = Set-EpsSignInWatchWeb -ConnectionString $c.Ctx.ConnectionString -WatchId ([long]$m.id) -End:$end -WindowMinutes $b.windowMinutes -Hours $b.hours -By $c.Caller.identity
            $act = if ($end) { 'signin.watch.end' } else { 'signin.watch.change' }
            if (-not $x.Ok) { return New-EpsWebResponse -Status $x.Status -Body @{ error = "Not changed: $($x.Reason)." } -Audit @{ Action = $act; Target = "SignInWatch|$($m.id)"; Outcome = 'refused'; OutcomeText = $x.Reason } }
            New-EpsWebResponse -Body @{ ok = $true; text = "$(if ($end) { 'The watch is ended' } else { 'The watch is changed' }): $($x.Before.PolicyName)." } -Audit @{ Action = $act; Target = "SignInWatch|$($m.id) ($($x.Before.PolicyName))"; Before = @{ windowMinutes = $x.Before.WindowMinutes; endsAtUtc = $x.Before.EndsAtUtc }; After = $x.After } } }
        # ---- template updates (TEMPLATE-UPDATES, owner 2026-11-02: "templates can be used for updates if new features are
        # added but always operator controlled. easy to see chg is importantant"): a newer library changes nothing by itself;
        # the view shows what is new / changed against what this install has taken, the operator takes persona changes,
        # and a template change is only marked as seen - policies are shown and exported, never written. ----
        @{ Method = 'GET'; Pattern = '^/api/ca/template-updates$'; Summary = 'What a newer template library brings against what this install has taken: new, changed and removed templates with a readable before and after, and the persona changes.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $u = Get-EpsCaTemplateUpdates -ConnectionString $c.Ctx.ConnectionString
            New-EpsWebResponse -Body @{ recorded = $u.Recorded; library = $u.Library; taken = @($u.Taken); templates = @($u.Templates); personas = @($u.Personas) } } }
        @{ Method = 'GET'; Pattern = '^/api/ca/template-updates/export$'; Summary = 'One template of the shipped library (or as this install took it) as a JSON file.'; Body = 'id: the CA number; which: after (the shipped template, default) or before (as taken)'; Answer = 'file (JSON)'; Public = $true
           Role = 'Reader'; Action = 'ca.export'; Handler = { param($c, $m)
            $id = "$($c.Query.id)".Trim().ToUpperInvariant()
            if ($id -notmatch $script:EpsCaTemplateIdRx) { return New-EpsWebError 400 'id: a CA number, e.g. CA101' }
            if ("$($c.Query.which)" -eq 'before') {
                $j = Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters @{ i = $id } -Query 'SELECT TemplateJson FROM eps.CaTemplateTaken WHERE TemplateId = @i'
                if ($null -eq $j -or $j -is [DBNull]) { return New-EpsWebError 404 "$id was not taken before" }
                $body = [ordered]@{ id = $id }; $h = "$j" | ConvertFrom-Json -AsHashtable -Depth 30; foreach ($k in $h.Keys) { $body[$k] = $h[$k] }; $file = "$id-taken"
            } else {
                $t = (Get-EpsCaTemplateCatalog).ById[$id]
                if (-not $t) { return New-EpsWebError 404 "$id is not in the shipped library" }
                $body = $t; $file = "$id-$($t.version)"
            }
            New-EpsWebResponse -Body ($body | ConvertTo-Json -Depth 30) -ContentType 'application/json; charset=utf-8' -Headers @{ 'Content-Disposition' = "attachment; filename=""$file.json""" } -Audit @{ Target = "CaTemplate|$id"; After = @{ which = $(if ("$($c.Query.which)" -eq 'before') { 'before' } else { 'after' }) } } } }
        @{ Method = 'POST'; Pattern = '^/api/ca/template-updates/take$'; Summary = 'Take what a newer template library brings: persona changes applied to the personas or skipped, template changes marked as seen; no policy is written.'; Body = 'templates: CA numbers whose change you have seen; personas: [{ name, apply: true = change the persona, false = skip }]'; Public = $true
           Role = 'Admin'; Apply = 'Engine'; Action = 'ca.template.take'; NeedsReason = $true; Handler = { param($c, $m)
            $t = 'CaTemplateTaken'
            $ids = @(@($c.Body.templates) | ForEach-Object { "$_".Trim().ToUpperInvariant() } | Where-Object { $_ } | Select-Object -Unique)
            $pers = @(@($c.Body.personas) | Where-Object { $_ })
            $bad = if (-not $ids.Count -and -not $pers.Count) { 'take at least one template or one persona change' }
                elseif ($ids.Count -gt 1000 -or $pers.Count -gt 200) { 'too many items in one request' }
                elseif (@($ids | Where-Object { $_ -notmatch $script:EpsCaTemplateIdRx }).Count) { "'$(@($ids | Where-Object { $_ -notmatch $script:EpsCaTemplateIdRx })[0])' is not a CA number" }
                elseif (@($pers | Where-Object { "$($_.name)" -notmatch $script:EpsCaPersonaNamePattern -or $_.apply -isnot [bool] }).Count) { 'each persona change: a name and apply true or false' }
            if ($bad) { return New-EpsWebResponse -Status 400 -Body @{ error = $bad } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $bad } }
            $r = Invoke-EpsCaTemplateTake -ConnectionString $c.Ctx.ConnectionString -Templates $ids -Personas $pers -Actor ([string]$c.Caller.identity)
            $parts = @()
            if ($r.Templates.Count) { $parts += "$($r.Templates.Count) template change(s) marked as seen" }
            if ($r.Applied.Count) { $parts += "persona(s) changed: $($r.Applied -join ', ')" }
            if ($r.Skipped.Count) { $parts += "persona change(s) skipped: $($r.Skipped -join ', ')" }
            if ($r.NotPending.Count) { $parts += "not pending (taken already or no change): $($r.NotPending -join ', ')" }
            if (-not ($r.Templates.Count + $r.Applied.Count + $r.Skipped.Count)) { return New-EpsWebResponse -Status 409 -Body @{ error = "nothing to take - $($parts -join '; ')"; notPending = @($r.NotPending) } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'nothing pending' } }
            New-EpsWebResponse -Body @{ ok = $true; templates = @($r.Templates); applied = @($r.Applied); skipped = @($r.Skipped); notPending = @($r.NotPending); text = "$($parts -join '; '). No Conditional Access policy was changed." } -Audit @{ Target = $t; After = @{ changes = @($r.Changes); notPending = @($r.NotPending) } } } }

        # ---- Conditional Access management, the READ-ONLY half (DESIGN §5.1; owner 2026-10-30: "dont touch any ca policy
        # stuff ... otherwise i can be locked out of my tenant"). The web app reads what the engine stored; Adopt / Release
        # are RECORDS the engine writes from the operator's signed request - nothing in the tenant ever changes. ----
        @{ Method = 'GET'; Pattern = '^/api/capolicies$'; Summary = 'The Conditional Access policies as the engine last read them: each one''s template, stage, differences, exclusions and whether it is adopted.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString
            $o = Get-EpsCaOverview -ConnectionString $cs
            $cat = Get-EpsCaTemplateCatalog
            # owner 2026-11-09 ("the prio here is wrong ... nothin about that i just chose to analyze or monitoring in
            # progress"): per policy, the analysis it waits for or had last, and the monitors that cover it
            $act = Get-EpsCaPolicyActivity -ConnectionString $cs
            $rowsOut = @(ConvertTo-EpsWebValue $o.Rows)
            foreach ($r in $rowsOut) {
                $k = "$($r.PolicyId)".ToLowerInvariant(); $a = $act[$k]
                $r | Add-Member -NotePropertyName Analysis -NotePropertyValue $(if ($a) { $a.Text } else { 'never analysed' }) -Force
                $r | Add-Member -NotePropertyName AnalysisState -NotePropertyValue $(if ($a) { $a.State } else { 'none' }) -Force
                $r | Add-Member -NotePropertyName AnalysisId -NotePropertyValue $(if ($a) { $a.AnalysisId } else { $null }) -Force
                $r | Add-Member -NotePropertyName Monitors -NotePropertyValue $(if ($a -and $a.Monitors) { $a.Monitors } else { '' }) -Force
                # 2.1.133 CA-IMPACTED-COL-1: the Impacted column (null = never analyzed: the page shows "not analyzed") and the date of that analysis
                $r | Add-Member -NotePropertyName Impacted -NotePropertyValue $(if ($a -and $null -ne $a.Impacted) { [int]$a.Impacted } else { $null }) -Force
                $r | Add-Member -NotePropertyName InScope -NotePropertyValue $(if ($a -and $null -ne $a.InScope) { [int]$a.InScope } else { $null }) -Force
                $r | Add-Member -NotePropertyName AnalyzedAtUtc -NotePropertyValue $(if ($a -and $a.AtUtc) { "$($a.AtUtc)" } else { $null }) -Force
            }
            # 2.1.135 D8: "Policies last checked" and a failed check, from the scheduled check's state (eps.UplinkState 'ca.check', read only)
            $chk = try { Get-EpsCaCheckState -ConnectionString $cs } catch { @{} }
            New-EpsWebResponse -Body @{ rows = $rowsOut; findings = @(ConvertTo-EpsWebValue $o.Findings)
                lastCheckedUtc = $(if ("$($chk.lastOkUtc)") { "$($chk.lastOkUtc)" }); checkFailedUtc = $(if ("$($chk.failedUtc)") { "$($chk.failedUtc)" }); checkFailedWhy = $(if ("$($chk.failedWhy)") { "$($chk.failedWhy)" })
                monitoring = "$(Get-EpsSetting -ConnectionString $cs -Name 'CA.Monitoring.Enabled' -Default 'true')" -eq 'true'
                method = "$(Get-EpsSetting -ConnectionString $cs -Name 'CA.GroupTargetingMethod' -Default '')"
                templates = @($cat.templates).Count; library = $cat.library; stages = @($cat.stages)
                readAtUtc = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $cs -Query 'SELECT MAX(SeenAtUtc) AS At FROM eps.CaPolicy'))[0].At } } }
        @{ Method = 'GET'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})$'; Summary = 'One Conditional Access policy: its body with the names, its review against the template, its adoption record and its findings.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $d = Get-EpsCaPolicyDetail -ConnectionString $c.Ctx.ConnectionString -PolicyId ([guid]$m.policy)
            if (-not $d) { return New-EpsWebError 404 'no such policy in the last read of the policy list' }
            $t = if ($d.Review -and $d.Review.templateId) { (Get-EpsCaTemplateCatalog).ById["$($d.Review.templateId)"] }
            New-EpsWebResponse -Body @{ policy = @(ConvertTo-EpsWebValue ($d.Policy | Select-Object PolicyId, DisplayName, State, ModifiedAtUtc, SeenAtUtc))[0]; body = $d.Body; names = $d.Names; review = $d.Review
                adoption = @(ConvertTo-EpsWebValue $d.Adoption)[0]; findings = @(ConvertTo-EpsWebValue $d.Findings); documentation = $d.Documentation; template = $t
                moves = @(ConvertTo-EpsWebValue $d.Moves); stageMoves = @(Get-EpsCaStageMoves "$($d.Review.stage)"); stages = @($script:EpsCaStageOrder)
                versionInfo = $d.VersionInfo; pair = $(if ($d.Pair) { @(ConvertTo-EpsWebValue ($d.Pair | Select-Object PairId, TemplateId, OldPolicyId, NewPolicyId, OldVersion, NewVersion, Status, CreatedBy, CreatedAtUtc, ChangedBy, ChangedAtUtc, Reason))[0] }) } } }
        # TEMPLATE-DIFF-VIEW-1 (owner 2026-12-09: "where is the view button to show the differences and what to fix"): the policy
        # as it would be like its template, from the last read - the page opens the policy's own Edit with it (plan, backup,
        # confirmation, the engine's write, read back). Changes nothing; asked only when the person clicks (the list stays fast).
        @{ Method = 'GET'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/template-fix$'; Summary = 'One Conditional Access policy as it would be like its template (each difference put in where its id is known), for the policy''s own Edit. Changes nothing.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString
            $d = Get-EpsCaPolicyDetail -ConnectionString $cs -PolicyId ([guid]$m.policy)
            if (-not $d -or -not $d.Body) { return New-EpsWebError 404 'no such policy in the last read of the policy list' }
            $rv = $d.Review
            if (-not $rv -or -not $rv.inLibrary) { return New-EpsWebError 409 'this policy has no template in the library to compare with' }
            if ($rv.matches -or -not @($rv.diff).Count) { return New-EpsWebError 409 'the policy is as its template already' }
            $fx = Get-EpsCaTemplateFixBody -Policy $d.Body -Diff @($rv.diff) -Names (Get-EpsCaNameMap -ConnectionString $cs) -Stage "$($rv.stage)"
            New-EpsWebResponse -Body @{ body = $fx.Body; filled = @($fx.Filled); unresolved = @($fx.Unresolved); names = $fx.Names; hash = "$($rv.hash)"; stage = "$($rv.stage)" } } }
        # CA-LIFECYCLE (owner 2026-11-03: "in ca policy i need buttons to easily controll and movevto another lufecycle phase
        # like pilot1, pilot2"; "Write on approval", "SuperAdmin only"): the preview of ONE move, from the last read - the
        # page shows it before the operator approves; the engine makes the plan again from the live policy before it writes
        @{ Method = 'GET'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/stage-plan$'; Summary = 'What moving one Conditional Access policy to another stage would change (its name, state and who it targets), from the last read. Changes nothing.'; Body = 'to: Pilot1, Pilot2, Pilot3, Prod or Disabled'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $to = "$($c.Query.to)"
            if ($to -notin @($script:EpsCaStageOrder) + 'Disabled') { return New-EpsWebError 400 'to: one of Pilot1, Pilot2, Pilot3, Prod or Disabled' }
            $plan = Get-EpsCaStagePlanFromStore -ConnectionString $c.Ctx.ConnectionString -PolicyId ([guid]$m.policy) -To $to
            if (-not $plan) { return New-EpsWebError 404 'no such policy in the last read of the policy list' }
            $ad = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ p = [guid]$m.policy } -Query 'SELECT Status FROM eps.CaAdoption WHERE PolicyId = @p')[0]
            $plan.adopted = [bool]($ad -and "$($ad.Status)" -eq 'Adopted')
            if ($plan.ok -and -not $plan.adopted) { $plan.ok = $false; $plan.reason = 'only an adopted policy moves through the stages - adopt it first' }
            New-EpsWebResponse -Body $plan } }
        @{ Method = 'POST'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/stage$'; Summary = 'Move one adopted Conditional Access policy to another stage, or disable it, after the engine checks it again (break-glass included).'; Body = 'to; expected: the review hash as you saw it; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.policy.stage'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaPolicy|$($m.policy)"; $to = "$($c.Body.to)"
            if ($to -notin @($script:EpsCaStageOrder) + 'Disabled') { return New-EpsWebResponse -Status 400 -Body @{ error = 'to: one of Pilot1, Pilot2, Pilot3, Prod or Disabled' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "bad stage '$to'" } }
            if (-not (Get-Command Invoke-EpsCaStageMove -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes a Conditional Access policy' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
            $s = Invoke-EpsCaStageMove -ConnectionString $c.Ctx.ConnectionString -PolicyId ([guid]$m.policy) -To $to -Expected "$($c.Body.expected)" -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            $code = switch ($s.Result) { 'ok' { 200 } 'missing' { 404 } 'changed' { 409 } 'notadopted' { 409 } 'refused' { 409 } default { 502 } }
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status $code -Body @{ error = $(if ($s.Unconfirmed) { "It is not certain whether the policy was changed: $($s.Reason)." } else { "Not moved: $($s.Reason). The policy was not changed." }) } -Audit @{ Target = $t; Outcome = $(if ($code -eq 502) { 'error' } else { 'refused' }); OutcomeText = "$($s.Reason)" } }
            $wt = if (Get-Command Start-EpsSignInWatchAfterChange -ErrorAction SilentlyContinue) { Start-EpsSignInWatchAfterChange -ConnectionString $c.Ctx.ConnectionString -PolicyId "$($m.policy)" -PolicyName "$($s.After.displayName)" -Change stage -ChangeText "moved it to $to" -By $c.Caller.identity -Asked $c.Body.watch -StateAfter "$($s.After.state)" } else { '' }   # SIGNIN-WATCH-1 "Watch it"
            New-EpsWebResponse -Body @{ ok = $true; verified = [bool]$s.Verified; watch = [bool]$wt.Trim(); text = "Moved $($s.Before.displayName) from $($s.Before.stage) to $to$(if ($s.After.displayName -cne $s.Before.displayName) { " (now $($s.After.displayName))" }).$(if (-not $s.Verified) { " Read back, it differs from the plan: $($s.Differs -join '; ')." })$wt" } `
                -Audit @{ Target = "$t ($($s.After.displayName))"; Before = $s.Before; After = $s.After } } }
        # CA-EDIT (owner 2026-11-05: "where is the option to modify or/and clone a policy" -> "Edit + clone, any field"; "but
        # it is always 100% opeator controlled"): the check of an edit / a copy (nothing written - the page shows it before
        # the operator approves), then the edit and the copy themselves, applied by the engine from his signed request
        @{ Method = 'POST'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/edit-plan$'; Summary = 'Check an edit or a copy of one Conditional Access policy without making it: what changes, and the break-glass check, from the last read. Changes nothing.'; Body = 'mode: Edit or Clone; policy: the policy as it should be (displayName, state, conditions, grantControls, sessionControls)'; Public = $false
           Role = 'SuperAdmin'; Action = 'ca.policy.edit.check'; Handler = { param($c, $m)
            $mode = if ("$($c.Body.mode)") { "$($c.Body.mode)" } else { 'Edit' }
            if ($mode -notin 'Edit', 'Clone') { return New-EpsWebError 400 'mode: Edit or Clone' }
            $plan = Get-EpsCaEditPlanFromStore -ConnectionString $c.Ctx.ConnectionString -PolicyId ([guid]$m.policy) -Edit $c.Body.policy -Mode $mode
            if (-not $plan) { return New-EpsWebError 404 'no such policy in the last read of the policy list' }
            New-EpsWebResponse -Body $plan -Audit @{ Target = "CaPolicy|$($m.policy)"; After = @{ mode = $mode; ok = [bool]$plan.ok; changes = @($plan.changes).Count }; WhatIf = $true } } }
        @{ Method = 'POST'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/edit$'; Summary = 'Edit one adopted Conditional Access policy (any part: name, state, conditions, grant, session) after the engine checks it again against the live policy (break-glass included).'; Body = 'policy: the policy as it should be; expected: the review hash as you saw it; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.policy.edit'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaPolicy|$($m.policy)"
            if (-not (Get-Command Invoke-EpsCaPolicyEdit -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes a Conditional Access policy' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
            $s = Invoke-EpsCaPolicyEdit -ConnectionString $c.Ctx.ConnectionString -PolicyId ([guid]$m.policy) -Policy $c.Body.policy -Expected "$($c.Body.expected)" -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            $code = switch ($s.Result) { 'ok' { 200 } 'invalid' { 400 } 'missing' { 404 } 'changed' { 409 } 'notadopted' { 409 } 'refused' { 409 } default { 502 } }
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status $code -Body @{ error = $(if ($s.Unconfirmed) { "It is not certain whether the policy was changed: $($s.Reason)." } else { "Not changed: $($s.Reason). The policy was not changed." }) } -Audit @{ Target = $t; Outcome = $(if ($code -eq 502) { 'error' } else { 'refused' }); OutcomeText = "$($s.Reason)" } }
            $wt = if ((Get-Command Start-EpsSignInWatchAfterChange -ErrorAction SilentlyContinue) -and ("$($s.Before.state)" -ne "$($s.After.state)" -or $c.Body.watch -eq $true)) { Start-EpsSignInWatchAfterChange -ConnectionString $c.Ctx.ConnectionString -PolicyId "$($m.policy)" -PolicyName "$($s.After.displayName)" -Change edit -ChangeText $(if ("$($s.Before.state)" -ne "$($s.After.state)") { "set it to $($s.After.state)" } else { 'changed it' }) -By $c.Caller.identity -Asked $c.Body.watch -StateAfter "$($s.After.state)" } else { '' }   # SIGNIN-WATCH-1: "Watch it" when the edit switches it (or the tick asks)
            New-EpsWebResponse -Body @{ ok = $true; verified = [bool]$s.Verified; watch = [bool]$wt.Trim(); text = "Changed $($s.Before.displayName) ($(@($s.After.parts) -join ', '))$(if ($s.After.displayName -cne $s.Before.displayName) { " - now $($s.After.displayName)" }).$(if (-not $s.Verified) { " Read back, it differs from the plan: $($s.Differs -join '; ')." })$wt" } `
                -Audit @{ Target = "$t ($($s.After.displayName))"; Before = $s.Before; After = $s.After } } }
        # BREAKGLASS-FIX-1 (owner 2026-12-07, Get started "Break-glass accounts": "where is the fix button" / "it is too noicy";
        # "ca096-099 should not have bga exclusions - othe must"): the PLAN of the one action, read only (Admin+ to view). The
        # page applies it row by row through the edit route above (SuperAdmin, signed, the engine: backup first, read back)
        @{ Method = 'GET'; Pattern = '^/api/capolicies/breakglass-exclude-plan$'; Summary = 'The plan to put the break-glass group (or accounts) in the Exclude of each policy that misses it, and to take it out of CA095-CA099, from the last read. Changes nothing.'; Public = $false
           Role = 'Admin'; Handler = { param($c, $m) New-EpsWebResponse -Body (Get-EpsCaBreakGlassFixPlan -ConnectionString $c.Ctx.ConnectionString) } }
        @{ Method = 'POST'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/clone$'; Summary = 'Copy one adopted Conditional Access policy into a new one, created off and adopted, after the engine checks it again (break-glass included).'; Body = 'policy: the copy as it should be (a new displayName); expected: the review hash of the source as you saw it; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.policy.clone'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaPolicy|$($m.policy)"
            if (-not (Get-Command Invoke-EpsCaPolicyClone -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes a Conditional Access policy' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
            $s = Invoke-EpsCaPolicyClone -ConnectionString $c.Ctx.ConnectionString -PolicyId ([guid]$m.policy) -Policy $c.Body.policy -Expected "$($c.Body.expected)" -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            $code = switch ($s.Result) { 'ok' { 200 } 'invalid' { 400 } 'missing' { 404 } 'changed' { 409 } 'notadopted' { 409 } 'refused' { 409 } default { 502 } }
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status $code -Body @{ error = "Not copied: $($s.Reason). Nothing was created." } -Audit @{ Target = $t; Outcome = $(if ($code -eq 502) { 'error' } else { 'refused' }); OutcomeText = "$($s.Reason)" } }
            New-EpsWebResponse -Body @{ ok = $true; verified = [bool]$s.Verified; policyId = $s.NewId; text = "Created $($s.After.displayName), a copy of $($s.Before.displayName): OFF, adopted - move it through the stages when it is ready.$(if (-not $s.Verified) { " Read back, it differs from the plan: $($s.Differs -join '; ')." })" } `
                -Audit @{ Target = "CaPolicy|$($s.NewId) ($($s.After.displayName))"; Before = $s.Before; After = $s.After } } }
        # CA-EDIT-PICKERS (owner 2026-11-05: "where are the add buttn" / "make dropdown for fx block" / "too shaky for a text
        # field" / "talk with graph to understand the optins per field"): the Edit form's options and its picker. The first
        # two read SQL only; "Search the tenant" is an Admin's request the engine runs (reads only), its finds stored as names
        @{ Method = 'GET'; Pattern = '^/api/capolicies/edit-options$'; Summary = 'What the policy Edit form offers per field (from Microsoft Graph), the tenant''s lists and the break-glass accounts and groups.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $o = Get-EpsCaEditOptions -ConnectionString $c.Ctx.ConnectionString
            New-EpsWebResponse -Body ([ordered]@{ fields = $o.fields; keywords = $o.keywords; tenant = $o.tenant; breakGlass = $o.breakGlass; graphVersion = $o.graphVersion
                discoveredAtUtc = @(ConvertTo-EpsWebValue ([pscustomobject]@{ At = $o.discoveredAtUtc }))[0].At }) } }
        @{ Method = 'GET'; Pattern = '^/api/capolicies/pick$'; Summary = 'Find users, groups, roles, named locations, applications or authentication strengths among the names Entra Policy Suite has stored.'; Body = 'kind: user, group, role, location, application or authStrength; q: part of the name; for: breakglass = tenant users only, the list entries apart'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $k = "$($c.Query.kind)"; if ($k -notin 'user', 'group', 'role', 'location', 'application', 'authStrength') { return New-EpsWebError 400 'kind: user, group, role, location, application or authStrength' }
            # 2.1.135: for=breakglass (the "Add a break-glass account" picker) - tenant users only, each marked when it is in the list
            # already; the list entries that match are answered apart (listed), never as tenant results
            if ($k -eq 'user' -and "$($c.Query['for'])" -eq 'breakglass') {
                $bp = Get-EpsBreakGlassPickListed -ConnectionString $c.Ctx.ConnectionString -Rows @(Find-EpsCaDirectoryNames -ConnectionString $c.Ctx.ConnectionString -Kind 'user' -Text "$($c.Query.q)" -TenantOnly) -Text "$($c.Query.q)"
                return New-EpsWebResponse -Body @{ rows = @($bp.Rows); listed = @($bp.Listed) }
            }
            New-EpsWebResponse -Body @{ rows = @(Find-EpsCaDirectoryNames -ConnectionString $c.Ctx.ConnectionString -Kind $k -Text "$($c.Query.q)") } } }
        @{ Method = 'POST'; Pattern = '^/api/directory/search$'; Summary = 'Search the tenant for objects whose name starts with the text (reads only); the finds are stored so the picker shows them.'; Body = 'kind; q; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'ca.directory.search'; NeedsReason = $true; Handler = { param($c, $m)
            $k = "$($c.Body.kind)"; $q = "$($c.Body.q)".Trim()
            if ($k -notin 'user', 'group', 'role', 'location', 'application', 'authStrength') { return New-EpsWebError 400 'kind: user, group, role, location, application or authStrength' }
            if ($q.Length -lt 2 -or $q.Length -gt 100) { return New-EpsWebError 400 'type 2 to 100 characters of the name' }
            if (-not (Get-Command Search-EpsCaTenantDirectory -ErrorAction SilentlyContinue)) { return New-EpsWebError 500 'only the engine reads the tenant' }
            $found = Search-EpsCaTenantDirectory -Kind $k -Text $q
            $n = Save-EpsCaPickNames -ConnectionString $c.Ctx.ConnectionString -Names $found
            New-EpsWebResponse -Body @{ ok = $true; found = $n; text = "Found $n $k$(if ($n -ne 1) { 's' }) starting with '$q'. Nothing in the tenant was changed." } -Audit @{ Target = "Directory|$k"; After = @{ kind = $k; q = $q; found = $n } } } }
        # CA-TEMPLATES (owner 2026-11-05: Templates "Side-by-side only"; "fully manageable in the gui"; "always 100%
        # operator controlled"; V1-PARITY P5 / P6): deploy a template as a NEW policy, test a newer version next to the
        # policy it replaces, then promote it / roll it back / remove the old one. The previews read SQL only; every change
        # is a SuperAdmin's request, applied by the engine (EPS-CaWrite.ps1) after it reads the tenant again.
        @{ Method = 'GET'; Pattern = '^/api/catemplates/(?<template>[A-Za-z0-9]{1,20})/deploy-plan$'; Summary = 'What deploying one template as a new policy would create (its name, state, who it targets, the groups it needs), from the last read. Changes nothing.'; Body = 'stage: Initial (off) or Pilot1 (report-only); with (optional): more templates, comma separated - what they need is one list; allowedPasskeys (optional): boundOnly or boundAndSynced'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $st = if ("$($c.Query.stage)") { "$($c.Query.stage)" } else { 'Initial' }
            $apk = "$($c.Query.allowedPasskeys)"; if ($apk -and $apk -notin 'boundOnly', 'boundAndSynced') { return New-EpsWebError 400 'allowedPasskeys: boundOnly or boundAndSynced' }   # 2.1.152 PASSKEY-1
            $plan = Get-EpsCaDeployPlanFromStore -ConnectionString $c.Ctx.ConnectionString -TemplateId $m.template -Stage $st -AllowedPasskeys $apk
            if (-not $plan) { return New-EpsWebError 404 'no such template in the library' }
            # 2.1.146: several templates in one dialog (with=CA002,CA003) - one list of what they need, each group once
            $with = @("$($c.Query.with)" -split ',' | ForEach-Object { $_.Trim().ToUpperInvariant() } | Where-Object { $_ -match '^CA\d{3}$' -and $_ -ne "$($m.template)".ToUpperInvariant() } | Select-Object -Unique -First 200)
            if ($with.Count) {
                $cat = Get-EpsCaTemplateCatalog; $all = @(@("$($m.template)".ToUpperInvariant()) + $with)
                # 2.1.148: what can only be left out (an app that is not in the tenant, Global Secure Access, a missing input) never stops the others
                $lo = @(Get-EpsDeployLeftOut -Other @(Get-EpsDeployOther -ConnectionString $c.Ctx.ConnectionString -Templates $all)); $loIds = @($lo | ForEach-Object { $_.Templates } | Select-Object -Unique)
                if ($loIds.Count -and $loIds.Count -lt $all.Count) { $plan.leftOut = $lo; $all = @($all | Where-Object { $_ -notin $loIds }) }
                $needs = @(foreach ($tid in $all) { if ($cat.ById[$tid]) { Get-EpsCaTemplateNeeds -Template $cat.ById[$tid] -Catalog $cat } })
                $plan.templates = $all; $plan.ready = Get-EpsDeployReady -ConnectionString $c.Ctx.ConnectionString -Module 'CA' -Needs $needs -Templates $all
                # what each template waits for, so the ready ones can be deployed without the others (the engine checks each one again)
                $plan.needsOf = [ordered]@{}; $othBad = [bool]@(@($plan.ready.Other) | Where-Object { $_.State -notin 'ready', 'check' }).Count
                foreach ($tid in $all) { if ($cat.ById[$tid]) { $plan.needsOf[$tid] = [ordered]@{ groups = @(Get-EpsCaTemplateNeeds -Template $cat.ById[$tid] -Catalog $cat | ForEach-Object { "$($_.DefinitionId)" }); other = @(if ($othBad) { Get-EpsDeployOther -ConnectionString $c.Ctx.ConnectionString -Templates @($tid) | ForEach-Object { "$($_.Key)" } }) } } }
            }
            # 2.1.148: an app is not in the tenant yet: the one command that adds it, this install's values filled in
            if (@(@($plan.leftOut) + @($plan.ready.Other) | Where-Object { $_ -and $_.Line }).Count) { $plan.appsFix = (Get-EpsOnboardFixCommands -TenantId "$($c.Ctx.AuthConfig.TenantId)" -InstallPlace (Get-EpsInstallPlace -ConnectionString $c.Ctx.ConnectionString)).apps; if ($plan.ready) { $plan.ready.AppsFix = $plan.appsFix } }
            New-EpsWebResponse -Body $plan } }
        @{ Method = 'POST'; Pattern = '^/api/catemplates/(?<template>[A-Za-z0-9]{1,20})/deploy$'; Summary = 'Deploy one template as a new, adopted policy (off or report-only), after the engine checks the tenant again; refused while the type of groups or a group it needs is missing.'; Body = 'stage: Initial or Pilot1; createGroups: true = first create the groups it needs; allowedPasskeys (optional): boundOnly or boundAndSynced (a passkey template; another choice than the template is created as a new policy); reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.policy.deploy'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaTemplate|$($m.template)"; $st = if ("$($c.Body.stage)") { "$($c.Body.stage)" } else { 'Initial' }
            if ($st -notin 'Initial', 'Pilot1') { return New-EpsWebResponse -Status 400 -Body @{ error = 'stage: Initial or Pilot1' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "bad stage '$st'" } }
            if (-not (Get-Command Invoke-EpsCaTemplateDeploy -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes a Conditional Access policy' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
            $apk = "$($c.Body.allowedPasskeys)"; if ($apk -and $apk -notin 'boundOnly', 'boundAndSynced') { return New-EpsWebResponse -Status 400 -Body @{ error = 'allowedPasskeys: boundOnly or boundAndSynced' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'bad allowedPasskeys' } }   # 2.1.152 PASSKEY-1
            $s = Invoke-EpsCaTemplateDeploy -ConnectionString $c.Ctx.ConnectionString -TemplateId $m.template -Stage $st -AllowedPasskeys $apk -Actor $c.Caller.identity -Reason "$($c.Body.reason)" -CreateGroups:($c.Body.createGroups -eq $true)
            $code = switch ($s.Result) { 'ok' { 200 } 'invalid' { 400 } 'missing' { 404 } 'changed' { 409 } 'notadopted' { 409 } 'refused' { 409 } default { 502 } }
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status $code -Body @{ error = "Not deployed: $($s.Reason). No policy was created." } -Audit @{ Target = $t; After = $(if (@($s.Groups).Count) { @{ groupsCreated = @($s.Groups) } }); Outcome = $(if ($code -eq 502) { 'error' } else { 'refused' }); OutcomeText = "$($s.Reason)" } }
            $wt = if (Get-Command Start-EpsSignInWatchAfterChange -ErrorAction SilentlyContinue) { Start-EpsSignInWatchAfterChange -ConnectionString $c.Ctx.ConnectionString -PolicyId "$($s.NewId)" -PolicyName "$($s.After.displayName)" -Change deploy -ChangeText "deployed it ($st)" -By $c.Caller.identity -Asked $c.Body.watch -StateAfter "$($s.After.state)" } else { '' }   # SIGNIN-WATCH-1 "Watch it"
            New-EpsWebResponse -Body @{ ok = $true; verified = [bool]$s.Verified; policyId = $s.NewId; watch = [bool]$wt.Trim(); text = "Created $($s.After.displayName) from $($s.After.template): $(if ($st -eq 'Initial') { 'OFF' } else { 'report-only for the pilot group' }), adopted$(if (@($s.Groups).Count) { "; created first: $(@($s.Groups) -join ', ')" }).$(if (-not $s.Verified) { " Read back, it differs from the plan: $($s.Differs -join '; ')." })$wt" } `
                -Audit @{ Target = "CaPolicy|$($s.NewId) ($($s.After.displayName))"; Before = $s.Before; After = $s.After } } }
        @{ Method = 'GET'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/version-plan$'; Summary = 'What testing a newer template version next to this policy, or promoting / rolling back / removing its version pair, would do, from the last read. Changes nothing.'; Body = 'action: test, promote, rollback or remove; stage (test): Pilot1 or Initial'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $a = "$($c.Query.action)"
            if ($a -eq 'test') { $apk = "$($c.Query.allowedPasskeys)"; if ($apk -and $apk -notin 'boundOnly', 'boundAndSynced') { return New-EpsWebError 400 'allowedPasskeys: boundOnly or boundAndSynced' }   # 2.1.152 PASSKEY-1
                $plan = Get-EpsCaDeployPlanFromStore -ConnectionString $c.Ctx.ConnectionString -TemplateId '' -Stage $(if ("$($c.Query.stage)") { "$($c.Query.stage)" } else { 'Pilot1' }) -VersionOf $m.policy -AllowedPasskeys $apk }
            elseif ($a -in 'promote', 'rollback', 'remove') { $plan = Get-EpsCaPairPlanFromStore -ConnectionString $c.Ctx.ConnectionString -PolicyId ([guid]$m.policy) -Action $(switch ($a) { 'promote' { 'Promote' } 'rollback' { 'Rollback' } default { 'Remove' } }) }
            else { return New-EpsWebError 400 'action: test, promote, rollback or remove' }
            if (-not $plan) { return New-EpsWebError 404 'no such policy in the last read of the policy list' }
            New-EpsWebResponse -Body $plan } }
        @{ Method = 'POST'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/newversion$'; Summary = 'Test the newer template version next to this adopted policy: a second policy, CAnnn-vX.Y-..., report-only for the pilot group (or off); this policy is not touched.'; Body = 'stage: Pilot1 or Initial; expected: the review hash of this policy as you saw it; allowedPasskeys (optional): boundOnly or boundAndSynced; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.policy.newversion'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaPolicy|$($m.policy)"; $st = if ("$($c.Body.stage)") { "$($c.Body.stage)" } else { 'Pilot1' }
            if ($st -notin 'Initial', 'Pilot1') { return New-EpsWebResponse -Status 400 -Body @{ error = 'stage: Pilot1 or Initial' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "bad stage '$st'" } }
            if (-not (Get-Command Invoke-EpsCaTemplateDeploy -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes a Conditional Access policy' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
            $apk = "$($c.Body.allowedPasskeys)"; if ($apk -and $apk -notin 'boundOnly', 'boundAndSynced') { return New-EpsWebResponse -Status 400 -Body @{ error = 'allowedPasskeys: boundOnly or boundAndSynced' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'bad allowedPasskeys' } }   # 2.1.152 PASSKEY-1
            $s = Invoke-EpsCaTemplateDeploy -ConnectionString $c.Ctx.ConnectionString -VersionOf $m.policy -Stage $st -AllowedPasskeys $apk -Expected "$($c.Body.expected)" -Actor $c.Caller.identity -Reason "$($c.Body.reason)" -CreateGroups:($c.Body.createGroups -eq $true)
            $code = switch ($s.Result) { 'ok' { 200 } 'invalid' { 400 } 'missing' { 404 } 'changed' { 409 } 'notadopted' { 409 } 'refused' { 409 } default { 502 } }
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status $code -Body @{ error = "Not created: $($s.Reason). Nothing was changed." } -Audit @{ Target = $t; Outcome = $(if ($code -eq 502) { 'error' } else { 'refused' }); OutcomeText = "$($s.Reason)" } }
            New-EpsWebResponse -Body @{ ok = $true; verified = [bool]$s.Verified; policyId = $s.NewId; text = "Created $($s.After.displayName) ($($s.After.template)) next to $($s.Before.displayName), which is not touched: $(if ($st -eq 'Initial') { 'OFF' } else { 'report-only for the pilot group' }). Promote it when it is ready." } `
                -Audit @{ Target = "CaPolicy|$($s.NewId) ($($s.After.displayName))"; Before = $s.Before; After = $s.After } } }
        @{ Method = 'POST'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/promote$'; Summary = 'Promote the version under test: the new version on in Prod first, then the old one off and kept, after the engine reads both again (break-glass included).'; Body = 'expectedOld, expectedNew: the review hashes as you saw them; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.policy.promote'; NeedsReason = $true; Handler = { param($c, $m) Invoke-EpsCaVersionRoute -Context $c -PolicyId $m.policy -Action 'Promote' } }
        @{ Method = 'POST'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/rollback$'; Summary = 'Roll a promote back: the old version on again as it was first, then the new one off, after the engine reads both again (break-glass included).'; Body = 'expectedOld, expectedNew: the review hashes as you saw them; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.policy.rollback'; NeedsReason = $true; Handler = { param($c, $m) Invoke-EpsCaVersionRoute -Context $c -PolicyId $m.policy -Action 'Rollback' } }
        @{ Method = 'POST'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/removeold$'; Summary = 'Delete the old version of a promoted pair from the tenant (it must be off; its name typed to confirm).'; Body = 'confirm: the old version''s name; expectedOld: its review hash as you saw it; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.policy.removeold'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaPolicy|$($m.policy)"
            if (-not (Get-Command Invoke-EpsCaRemoveOldVersion -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes a Conditional Access policy' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
            $s = Invoke-EpsCaRemoveOldVersion -ConnectionString $c.Ctx.ConnectionString -PolicyId ([guid]$m.policy) -ExpectedOld "$($c.Body.expectedOld)" -Confirm "$($c.Body.confirm)" -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            $code = switch ($s.Result) { 'ok' { 200 } 'missing' { 404 } 'changed' { 409 } 'refused' { 409 } default { 502 } }
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status $code -Body @{ error = "Not removed: $($s.Reason). Nothing was changed." } -Audit @{ Target = $t; Outcome = $(if ($code -eq 502) { 'error' } else { 'refused' }); OutcomeText = "$($s.Reason)" } }
            New-EpsWebResponse -Body @{ ok = $true; verified = [bool]$s.Verified; text = "Deleted $($s.Before.displayName) ($($s.Before.version)) from the tenant: $($s.After.version) replaces it.$(if (-not $s.Verified) { ' Read back, it is still there - read the policy list again.' })" } `
                -Audit @{ Target = "CaPolicy|$($s.Before.policyId) ($($s.Before.displayName))"; Before = $s.Before; After = $s.After } } }
        # CA-TEMPLATES left-over = v1's optional "REMOVE CA POLICIES" (E-CM L984-1003): policies that are OFF, picked or by a
        # name pattern - the plan (the web app, from the last read, nothing written) and the delete (the engine)
        @{ Method = 'POST'; Pattern = '^/api/capolicies/remove-plan$'; Summary = 'Which policies "Remove policies" would delete: the picked ones, or those whose name is like a pattern - only policies that are off. Changes nothing.'; Body = 'policyIds, or pattern (e.g. *-Initial-*)'; Public = $false
           Role = 'SuperAdmin'; Action = 'ca.policy.remove.check'; Handler = { param($c, $m)
            $plan = Get-EpsCaRemovePlanFromStore -ConnectionString $c.Ctx.ConnectionString -PolicyIds @(@($c.Body.policyIds) | Where-Object { $_ }) -Pattern "$($c.Body.pattern)"
            New-EpsWebResponse -Body $plan -Audit @{ Target = "CaPolicies|$(if ($plan.pattern) { "like $($plan.pattern)" } else { 'picked' })"; After = "$($plan.count) to remove"; WhatIf = $true } } }
        @{ Method = 'POST'; Pattern = '^/api/capolicies/remove$'; Summary = 'Delete policies that are off from the tenant (picked, or by a name pattern), after a backup of each, with the count typed to confirm.'; Body = 'policyIds or pattern; expected: { policyId: the review hash as you saw it }; confirm: DELETE <n>; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.policy.remove'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaPolicies|$(if ("$($c.Body.pattern)") { "like $($c.Body.pattern)" } else { 'picked' })"
            if (-not (Get-Command Invoke-EpsCaRemovePolicies -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes a Conditional Access policy' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
            $exp = @{}; $e0 = $c.Body.expected
            if ($e0 -is [System.Collections.IDictionary]) { foreach ($k in @($e0.Keys)) { $exp["$k".ToLowerInvariant()] = "$($e0[$k])" } }
            elseif ($e0) { foreach ($p in $e0.PSObject.Properties) { $exp["$($p.Name)".ToLowerInvariant()] = "$($p.Value)" } }
            $s = Invoke-EpsCaRemovePolicies -ConnectionString $c.Ctx.ConnectionString -PolicyIds @(@($c.Body.policyIds) | Where-Object { $_ }) -Pattern "$($c.Body.pattern)" -Expected $exp -Confirm "$($c.Body.confirm)" -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            $code = switch ($s.Result) { 'ok' { 200 } 'partial' { 207 } default { 409 } }
            if ($s.Result -eq 'refused' -and -not @($s.Items | Where-Object { "$($_.result)" -like 'deleted*' }).Count) { return New-EpsWebResponse -Status 409 -Body @{ error = "Not removed: $($s.Reason). Nothing was deleted." } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "$($s.Reason)" } }
            New-EpsWebResponse -Status $code -Body @{ ok = ($s.Result -eq 'ok'); partial = ($code -eq 207); why = "$($s.Reason)"; items = @($s.Items); text = "Remove policies: $($s.Text)." } -Audit @{ Target = $t; Outcome = $(if ($s.Result -eq 'ok') { 'ok' } else { 'error' }); OutcomeText = $s.Text; After = @{ items = @($s.Items) } } } }
        # UNDO-BACKUP (owner 2026-11-05: "i need to have both a new feature Undo + another new feature backup/restore. look
        # at how PIM does it"; "it must work for both ca policies + tagging so i can recover"; "ok go with daily keep 30"):
        # the backups (read), the plans (read, nothing written), and the restores / undos - each a request the engine applies
        # through the same gates as the change it puts back (CA: EPS-CaWrite.ps1 Invoke-EpsCaRestore; tagging: a new run)
        @{ Method = 'GET'; Pattern = '^/api/backups$'; Summary = 'The backups (Conditional Access and the tagging configuration), newest first, and the recent changes that can be undone.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString; $l = Get-EpsBackupList -ConnectionString $cs
            $moves = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $cs -Query "SELECT TOP (50) MoveId, PolicyId, DisplayName, FromStage, ToStage, Result, RequestedBy, Reason, MovedAtUtc FROM eps.CaStageMove WHERE Result LIKE 'applied%' ORDER BY MovedAtUtc DESC"))
            $runs = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $cs -Query @'
SELECT TOP (30) r.RunId, r.Job, r.Status, r.StartedAtUtc, r.Applied, (SELECT TOP (1) u.RunId FROM eps.Run u WHERE u.UndoOfRunId = r.RunId AND u.Mode = 'Undo' AND u.Status IN ('Succeeded', 'PartlyFailed')) AS UndoneBy
FROM eps.Run r WHERE r.Job IN ('UserTagging', 'DeviceTagging') AND r.Mode = 'Apply' AND (r.Status IN ('Succeeded', 'PartlyFailed') AND r.Applied > 0 OR r.Status = 'Cancelled' AND EXISTS (SELECT 1 FROM eps.TagChange c WHERE c.RunId = r.RunId AND c.Status = 'Applied')) ORDER BY r.StartedAtUtc DESC
'@))
            # 2.1.142 CONFIG-1 part (a) (framework CONFIG-1.2 "SuperAdmin sees and undoes every commit; Admin sees and undoes only
            # their own; delegated / read-only roles none"): the commit list follows the caller's role (Get-EpsCommitListScope)
            $cScope = Get-EpsCommitListScope -Role "$($c.Role)" -Actor "$($c.Caller.identity)"
            $commits = @(if ($cScope.See -ne 'none') { ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $cs -Parameters @{ all = [int]($cScope.See -eq 'all'); me = "$($cScope.Actor)" } -Query @'
SELECT TOP (30) p.CommitId, MAX(p.CommittedBy) AS CommittedBy, MAX(p.CommittedAtUtc) AS CommittedAtUtc, COUNT(*) AS Changes, MIN(p.Summary) AS FirstChange,
       (SELECT TOP (1) b.BackupId FROM eps.ConfigBackup b WHERE b.RefId = CONVERT(NVARCHAR(64), p.CommitId)) AS BackupId
FROM eps.PendingChange p WHERE p.Status = 'Applied' AND p.CommitId IS NOT NULL GROUP BY p.CommitId
HAVING @all = 1 OR LOWER(MAX(p.CommittedBy)) = LOWER(@me)
ORDER BY MAX(p.CommittedAtUtc) DESC
'@) })
            # 2.1.146 CONFIG-1.2: a commit is undone from its OWN journal records (not a backup) - the page offers it where there are some
            if ($commits.Count) {
                $jn = @{}; foreach ($x in @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ ids = (ConvertTo-Json -InputObject @($commits | ForEach-Object { "$($_.CommitId)" }) -Compress) } -Query 'SELECT CommitId, COUNT(*) AS N FROM eps.ConfigChange WHERE CommitId IN (SELECT value FROM OPENJSON(@ids)) GROUP BY CommitId')) { if ($x) { $jn["$($x.CommitId)".ToLowerInvariant()] = [int]$x.N } }
                foreach ($x in $commits) { $x | Add-Member -Force -NotePropertyName JournalRows -NotePropertyValue ([int]$jn["$($x.CommitId)".ToLowerInvariant()]) }
            }
            $cfgSeen = Select-EpsConfigBackupForScope -Rows @($l.Config) -Scope $cScope -VisibleCommits @($commits | ForEach-Object { "$($_.CommitId)".Trim() })   # 2.1.142: pre-commit backups follow the commit list's scope
            New-EpsWebResponse -Body @{ ca = @(ConvertTo-EpsWebValue $l.Ca); config = @(ConvertTo-EpsWebValue $cfgSeen); moves = $moves; runs = $runs; commits = $commits; keepDaily = ($kd = Get-EpsBackupRetentionDays -ConnectionString $c.Ctx.ConnectionString); keepDays = $kd } } }   # 2.1.104 CONFIG-1.3: Backup.RetentionDays
        @{ Method = 'GET'; Pattern = '^/api/backups/ca/(?<id>\d{1,18})$'; Summary = 'One Conditional Access backup: every policy, named location and authentication strength it holds, each policy compared with the last read of the tenant.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $d = Get-EpsCaBackupDetail -ConnectionString $c.Ctx.ConnectionString -BackupId ([long]$m.id)
            if (-not $d) { return New-EpsWebError 404 'no such backup (it may have been removed by the retention)' }
            New-EpsWebResponse -Body @{ backup = @(ConvertTo-EpsWebValue $d.Header)[0]; items = @(ConvertTo-EpsWebValue $d.Items) } } }
        @{ Method = 'GET'; Pattern = '^/api/backups/ca/(?<id>\d{1,18})/export$'; Summary = 'One Conditional Access backup as a zip of JSON files, one per policy, with the named locations and authentication strengths.'; Public = $false
           Role = 'Admin'; Action = 'backup.ca.export'; Handler = { param($c, $m)
            $z = Get-EpsCaBackupZip -ConnectionString $c.Ctx.ConnectionString -BackupId ([long]$m.id)
            if (-not $z) { return New-EpsWebError 404 'no such backup (it may have been removed by the retention)' }
            New-EpsWebResponse -Body $z.Bytes -ContentType 'application/zip' -Headers @{ 'Content-Disposition' = "attachment; filename=""$($z.Name)""" } -Audit @{ Target = "CaBackup|$($m.id)"; After = @{ files = $z.Files } } } }
        @{ Method = 'POST'; Pattern = '^/api/backups/ca/(?<id>\d{1,18})/restore-plan$'; Summary = 'What putting back the picked policies of one Conditional Access backup would change, per policy, with the break-glass check, from the last read. Changes nothing.'; Body = 'policyIds: the policies to put back (none = all)'; Public = $false
           Role = 'SuperAdmin'; Action = 'ca.policy.restore.check'; Handler = { param($c, $m)
            $plan = Get-EpsCaRestorePlanFromStore -ConnectionString $c.Ctx.ConnectionString -BackupId ([long]$m.id) -PolicyIds @(@($c.Body.policyIds) | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' })
            if (-not $plan) { return New-EpsWebError 404 'no such backup (it may have been removed by the retention)' }
            New-EpsWebResponse -Body $plan -Audit @{ Target = "CaBackup|$($m.id)"; After = $plan.summary; WhatIf = $true } } }
        @{ Method = 'POST'; Pattern = '^/api/backups/ca/(?<id>\d{1,18})/restore$'; Summary = 'Put the picked policies of one Conditional Access backup back (one that is gone is created again, off), after the engine checks each again (break-glass included).'; Body = 'policyIds; expected: { policyId: the review hash as you saw it }; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.policy.restore'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaBackup|$($m.id)"
            if (-not (Get-Command Invoke-EpsCaRestore -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes a Conditional Access policy' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
            $ids = @(@($c.Body.policyIds) | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
            if (-not $ids.Count -or $ids.Count -gt 200) { return New-EpsWebResponse -Status 400 -Body @{ error = 'policyIds: the policies to put back (1 to 200)' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'no policy named' } }
            $rows = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ b = [long]$m.id } -Query "SELECT ObjectId, DisplayName, BodyJson FROM eps.CaBackupItem WHERE BackupId = @b AND ItemType = 'policy'" | Where-Object { "$($_.ObjectId)".ToLowerInvariant() -in $ids })
            if (-not $rows.Count) { return New-EpsWebResponse -Status 404 -Body @{ error = 'the backup does not hold these policies (or it was removed by the retention)' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'not in the backup' } }
            $exp = $c.Body.expected
            $items = @(foreach ($r in $rows) { @{ PolicyId = "$($r.ObjectId)"; Mode = 'Restore'; Body = ($r.BodyJson | ConvertFrom-Json -AsHashtable -Depth 30); Expected = $(if ($exp) { "$($exp."$($r.ObjectId)")" }) } })
            $s = Invoke-EpsCaRestore -ConnectionString $c.Ctx.ConnectionString -Items $items -Source "the restore from backup $($m.id)" -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            $code = switch ($s.Result) { 'ok' { 200 } 'partial' { 207 } default { 409 } }
            New-EpsWebResponse -Status $code -Body @{ ok = ($s.Result -eq 'ok'); partial = ($code -eq 207); why = "$($s.Reason)"; items = @($s.Items); text = "Restore from backup $($m.id): $($s.Text)." } `
                -Audit @{ Target = $t; Outcome = $(if ($s.Result -eq 'ok') { 'ok' } elseif ($s.Done) { 'error' } else { 'refused' }); OutcomeText = $s.Text; After = @{ items = @($s.Items) } } } }
        # UNDO-BACKUP left-over: the named locations and authentication strengths of a backup put back (made again when gone,
        # their definition back when changed - never deleted); the plan (the web app, nothing written) and the write (engine)
        @{ Method = 'POST'; Pattern = '^/api/backups/ca/(?<id>\d{1,18})/restore-other-plan$'; Summary = 'What putting back the picked named locations and authentication strengths of one backup would change, compared with the newest backup. Changes nothing.'; Body = 'objectIds: the ones to put back (none = all)'; Public = $false
           Role = 'SuperAdmin'; Action = 'ca.object.restore.check'; Handler = { param($c, $m)
            $plan = Get-EpsCaObjectRestorePlanFromStore -ConnectionString $c.Ctx.ConnectionString -BackupId ([long]$m.id) -ObjectIds @(@($c.Body.objectIds) | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' })
            if (-not $plan) { return New-EpsWebError 404 'no such backup (it may have been removed by the retention)' }
            New-EpsWebResponse -Body $plan -Audit @{ Target = "CaBackup|$($m.id)"; After = $plan.summary; WhatIf = $true } } }
        @{ Method = 'POST'; Pattern = '^/api/backups/ca/(?<id>\d{1,18})/restore-other$'; Summary = 'Put the picked named locations and authentication strengths of one backup back (made again when gone, their definition back when changed; nothing is deleted), after the engine reads the tenant again.'; Body = 'objectIds; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.object.restore'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaBackup|$($m.id)"
            if (-not (Get-Command Invoke-EpsCaObjectRestore -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes named locations and authentication strengths' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
            $ids = @(@($c.Body.objectIds) | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | Select-Object -Unique)
            if (-not $ids.Count -or $ids.Count -gt 200) { return New-EpsWebResponse -Status 400 -Body @{ error = 'objectIds: the named locations / strengths to put back (1 to 200)' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'none named' } }
            $s = Invoke-EpsCaObjectRestore -ConnectionString $c.Ctx.ConnectionString -BackupId ([long]$m.id) -ObjectIds $ids -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            if ($s.Result -eq 'refused') { return New-EpsWebResponse -Status 409 -Body @{ error = "Not put back: $($s.Reason)." } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "$($s.Reason)" } }
            $code = switch ($s.Result) { 'ok' { 200 } 'partial' { 207 } default { 502 } }
            New-EpsWebResponse -Status $code -Body @{ ok = ($s.Result -eq 'ok'); partial = ($code -eq 207); why = "$($s.Reason)"; items = @($s.Items); text = "Restore from backup $($m.id): $($s.Text)." } -Audit @{ Target = $t; Outcome = $(if ($s.Result -eq 'ok') { 'ok' } else { 'error' }); OutcomeText = $s.Text; After = @{ items = @($s.Items) } } } }
        @{ Method = 'GET'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/undo-plan$'; Summary = 'What "Undo this change" would do for one change in a policy''s history (its body before it put back, or a copy / a deploy turned off), from the last read. Changes nothing.'; Body = 'move: the history row'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            if ("$($c.Query.move)" -notmatch '^\d{1,18}$') { return New-EpsWebError 400 'move: the history row to undo' }
            $plan = Get-EpsCaUndoPlanFromStore -ConnectionString $c.Ctx.ConnectionString -PolicyId ([guid]$m.policy) -MoveId ([long]$c.Query.move)
            if (-not $plan) { return New-EpsWebError 404 'no such change in this policy''s history' }
            New-EpsWebResponse -Body $plan } }
        @{ Method = 'POST'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/undo$'; Summary = 'Undo one change in a policy''s history: its body before the change put back (a copy or a deploy is turned off, never deleted), after the engine checks it again (break-glass included).'; Body = 'move: the history row; expected: the review hash as you saw it; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.policy.undo'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaPolicy|$($m.policy)"
            if (-not (Get-Command Invoke-EpsCaRestore -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes a Conditional Access policy' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
            if ("$($c.Body.move)" -notmatch '^\d{1,18}$') { return New-EpsWebResponse -Status 400 -Body @{ error = 'move: the history row to undo' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'no move' } }
            $mv = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ p = [guid]$m.policy; i = [long]$c.Body.move } -Query 'SELECT MoveId, PolicyId, DisplayName, FromStage, ToStage, BeforeJson, Result, MovedAtUtc FROM eps.CaStageMove WHERE PolicyId = @p AND MoveId = @i')[0]
            if (-not $mv) { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such change in this policy''s history' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'no such move' } }
            $u = Get-EpsCaUndoTarget -Move $mv
            if (-not $u.Ok) { return New-EpsWebResponse -Status 409 -Body @{ error = "Not undone: $($u.Reason)." } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $u.Reason } }
            $s = Invoke-EpsCaRestore -ConnectionString $c.Ctx.ConnectionString -Items @(@{ PolicyId = "$($m.policy)"; Mode = $u.Mode; Body = $u.Body; Expected = "$($c.Body.expected)" }) -Source $u.Label -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            $i = @($s.Items)[0]
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status $(if ("$($i.result)" -eq 'failed') { 502 } else { 409 }) -Body @{ error = "Not undone: $($i.text). The policy was not changed." } -Audit @{ Target = $t; Outcome = $(if ("$($i.result)" -eq 'failed') { 'error' } else { 'refused' }); OutcomeText = "$($i.text)" } }
            New-EpsWebResponse -Body @{ ok = $true; text = "$(if ($i.result -eq 'same') { "Nothing to undo: $($i.displayName) is as it was before that change already." } else { "Undone ($($u.Label)): $($i.displayName) - $($i.text)." })" } -Audit @{ Target = "$t ($($i.displayName))"; After = $i } } }
        @{ Method = 'GET'; Pattern = '^/api/backups/config/(?<id>\d{1,18})$'; Summary = 'One backup of the tagging configuration: what it holds.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $d = Get-EpsConfigBackupDetail -ConnectionString $c.Ctx.ConnectionString -BackupId ([long]$m.id)
            if (-not $d) { return New-EpsWebError 404 'no such backup (it may have been removed by the retention)' }
            # 2.1.145: a pre-commit backup (who committed, when, the commit id) follows the /api/backups list's scope - all for a
            # SuperAdmin, an Admin only their own commit's, a Reader none (the same answer as a backup that is not there)
            $cScope = Get-EpsCommitListScope -Role "$($c.Role)" -Actor "$($c.Caller.identity)"
            $ref = "$($d.Header.RefId)".Trim()
            $vis = @(if ($cScope.See -eq 'own' -and "$($d.Header.Cause)" -like 'before commit*' -and $ref -match '^[0-9a-fA-F-]{36}$') {
                $by = "$(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters @{ c = [guid]$ref } -Query 'SELECT TOP (1) CommittedBy FROM eps.PendingChange WHERE CommitId = @c')".Trim()
                if ($by -and $by -ieq "$($cScope.Actor)") { $ref } })
            if (-not @(Select-EpsConfigBackupForScope -Rows @($d.Header) -Scope $cScope -VisibleCommits $vis).Count) { return New-EpsWebError 404 'no such backup (it may have been removed by the retention)' }
            New-EpsWebResponse -Body @{ backup = @(ConvertTo-EpsWebValue $d.Header)[0]; items = @($d.Items | ForEach-Object { [ordered]@{ entity = $_.Entity; key = $_.ItemKey } }) } } }
        # 2.1.104 CONFIG-1.3 ("a backup can be pinned (kept past retention), e.g. before a large change"): the engine writes it
        @{ Method = 'POST'; Pattern = '^/api/backups/(?<kind>ca|config)/(?<id>\d{1,18})/pin$'; Summary = 'Pin a backup (kept past the retention, e.g. before a large change) or unpin it.'; Body = 'pinned: true to keep it, false to let the retention remove it; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'backup.pin'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "Backup|$($m.kind)|$($m.id)"
            if ($c.Body.pinned -isnot [bool]) { return New-EpsWebResponse -Status 400 -Body @{ error = 'pinned: true or false' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'pinned is not true / false' } }
            $n = Set-EpsBackupPinned -ConnectionString $c.Ctx.ConnectionString -Kind $m.kind -BackupId ([long]$m.id) -Pinned ([bool]$c.Body.pinned)
            if ($n -ne 1) { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such backup (it may have been removed by the retention)' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'no such backup' } }
            New-EpsWebResponse -Body @{ ok = $true; text = $(if ($c.Body.pinned) { "Backup $($m.id) is pinned: the retention keeps it until you unpin it." } else { "Backup $($m.id) is no longer pinned: the retention removes it when it is older than the retention." }) } -Audit @{ Target = $t; After = @{ pinned = [bool]$c.Body.pinned } } } }
        @{ Method = 'GET'; Pattern = '^/api/backups/config/(?<id>\d{1,18})/restore-plan$'; Summary = 'What restoring one tagging configuration backup would change, as the requests the pages make (rules, tag types, values, settings). Changes nothing.'; Public = $false
           Role = 'SuperAdmin'; Handler = { param($c, $m)   # 2.1.138 CONFIG-1.4: a restore is a SuperAdmin's (was Admin)
            $p = Get-EpsConfigRestorePlan -ConnectionString $c.Ctx.ConnectionString -BackupId ([long]$m.id)
            if (-not $p) { return New-EpsWebError 404 'no such backup (it may have been removed by the retention)' }
            New-EpsWebResponse -Body $p } }
        @{ Method = 'GET'; Pattern = '^/api/commits/(?<commit>[0-9a-fA-F-]{36})/undo-plan$'; Summary = 'What "Undo this commit" would change: one request per changed record; one changed again since is marked. An Admin only for their own commits. Changes nothing.'; Public = $false
           Role = 'Admin'; Handler = { param($c, $m)
            $p = Get-EpsCommitUndoPlan -ConnectionString $c.Ctx.ConnectionString -CommitId ([guid]$m.commit) -Role "$($c.Role)" -Actor "$($c.Caller.identity)"
            if ($p.notYours) { return New-EpsWebError 403 $p.reason }
            New-EpsWebResponse -Body $p } }
        # 2.1.104 ENV-REPORT-1 (owner 2026-10-09; name 2026-11-25): the System Documentation the update job made (the web app
        # reads nothing of the environment itself - it holds no ARM / Graph right). SuperAdmin and Admin only: a sensitive document.
        @{ Method = 'GET'; Pattern = '^/api/systemdoc$'; Summary = 'The System Documentation: the architecture and security report the update job read from this environment, as data and as a print-ready page (no secret value).'; Public = $false
           Role = 'Admin'; Action = 'systemdoc.read'; Handler = { param($c, $m)
            $r = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query 'SELECT TOP (1) Id, ReadAtUtc, ProductVersion, DocJson, Html, UnreadJson FROM eps.SystemDoc ORDER BY Id DESC')[0]
            if (-not $r) { return New-EpsWebResponse -Body ([ordered]@{ ok = $false; text = 'No System Documentation yet: the update check makes it (once a day). Run the update check now on the Jobs page, then open this page again.' }) }
            New-EpsWebResponse -Body ([ordered]@{ ok = $true; readAtUtc = (ConvertTo-EpsWebTime $r.ReadAtUtc); version = "$($r.ProductVersion)"; document = ("$($r.DocJson)" | ConvertFrom-Json -Depth 30); html = "$($r.Html)"
                notRead = @(if ($r.UnreadJson) { @("$($r.UnreadJson)" | ConvertFrom-Json) | ForEach-Object { "$($_.part)" } }) }) -Audit @{ Target = "SystemDoc|$($r.Id)" } } }
        @{ Method = 'GET'; Pattern = '^/api/runs/(?<id>[0-9a-fA-F-]{36})/undo-plan$'; Summary = 'What "Undo this run" would put back: the tags a tagging run applied, each to its old value. Changes nothing.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $p = Get-EpsTagRunUndoPreview -ConnectionString $c.Ctx.ConnectionString -RunId ([guid]$m.id)
            if (-not $p) { return New-EpsWebError 404 'no such run' }
            New-EpsWebResponse -Body $p } }
        @{ Method = 'POST'; Pattern = '^/api/runs/(?<id>[0-9a-fA-F-]{36})/undo$'; Summary = 'Undo a tagging run: a new run writes each tag it applied back to its old value (a tag changed since is left as it is), measured by the mass-change guard.'; Body = 'expected: the preview''s planHash; approve: true to apply a held undo; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'job.run.undo'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "Run|$($m.id)"
            if (-not (Get-Command Invoke-EpsApplyChanges -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine writes tags' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
            $s = Invoke-EpsTagRunUndo -ConnectionString $c.Ctx.ConnectionString -RunId ([guid]$m.id) -Actor $c.Caller.identity -Reason "$($c.Body.reason)" -Approve:([bool]$c.Body.approve) -Role "$($c.Role)" -ActorObjectId "$($c.Caller.objectId)" -ExpectedPlanHash "$($c.Body.expected)"   # 2.1.96 A-H1: an undo over MaxChanges objects needs a SuperAdmin; 2.1.104 GUARD-1.6: the preview's plan hash
            if ($s.Result -in 'missing', 'refused') { return New-EpsWebResponse -Status $(if ($s.Result -eq 'missing') { 404 } else { 409 }) -Body @{ error = "Not undone: $($s.Reason)." } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $s.Reason } }
            if ($s.Result -eq 'held') { return New-EpsWebResponse -Status 409 -Body @{ error = "HELD by the mass-change guard: $($s.Reason). Nothing was written - send the undo again with Approve to apply it."; runId = $s.RunId } -Audit @{ Target = $t; Outcome = 'held'; OutcomeText = $s.Reason; After = @{ undoRun = $s.RunId; planned = $s.Planned }; Guard = $true } }
            New-EpsWebResponse -Body @{ ok = $true; runId = $s.RunId; text = "Undone in run $($s.RunId): $($s.Applied) tag(s) put back$(if ($s.Queued) { ", $($s.Queued) queued for the hybrid worker (AD)" })$(if ($s.Failed) { ", $($s.Failed) FAILED" })$(if ($s.Reason) { " - $($s.Reason)" })$(if ($s.Skipped) { ", $($s.Skipped) left as they are (changed since the run)" })." } `
                -Audit @{ Target = $t; Outcome = $(if ($s.Failed) { 'error' } else { 'ok' }); After = @{ undoRun = $s.RunId; applied = $s.Applied; queued = $s.Queued; failed = $s.Failed; skipped = $s.Skipped } } } }
        # GET-STARTED (owner 2026-11-03: "i also need a get started wizard to onboard fxbreak glass, auth methods, naming
        # conv for groups etc. see all req in v1 scripts"; DESIGN §5.10): the engine checks, the page shows what it found
        @{ Method = 'GET'; Pattern = '^/api/onboarding$'; Summary = 'Get started: every onboarding step with what the last check found, the break-glass accounts and the targeting method.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m) New-EpsWebResponse -Body (Get-EpsOnboardingWebBody -Ctx $c.Ctx) } }
        @{ Method = 'POST'; Pattern = '^/api/onboarding/check$'; Summary = 'Check every onboarding step against the tenant now (reads only).'; Body = 'reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'onboarding.check'; NeedsReason = $true; Handler = { param($c, $m)
            if (-not (Get-Command Invoke-EpsOnboardingCheck -ErrorAction SilentlyContinue)) { return New-EpsWebError 500 'only the engine checks the tenant' }
            # 2.1.147 BG-GONE-1: the break-glass accounts first (Check now on Tamper Detection): deleted or disabled = the finding and its mail
            if (Get-Command Invoke-EpsBreakGlassAliveCheck -ErrorAction SilentlyContinue) { try { [void](Request-EpsBreakGlassAliveTurn -ConnectionString $c.Ctx.ConnectionString -Minutes 0); [void](Invoke-EpsBreakGlassAliveCheck -ConnectionString $c.Ctx.ConnectionString -Version $(try { ([IO.File]::ReadAllText((Join-Path $PSScriptRoot '..' '..' 'VERSION'))).Trim() } catch { '2.0.0' })) } catch { } }   # (it takes the turn of the scheduled check)
            $r = Invoke-EpsOnboardingCheck -ConnectionString $c.Ctx.ConnectionString
            Save-EpsOnboardingCheck -ConnectionString $c.Ctx.ConnectionString -Rows $r.Rows -Actor $c.Caller.identity
            # CA-GROUPS: the same check reads the managed groups for Conditional Access > Groups (reads only)
            if (Get-Command Read-EpsManagedGroupState -ErrorAction SilentlyContinue) { $mg = Get-EpsManagedGroups -ConnectionString $c.Ctx.ConnectionString; Save-EpsManagedGroupState -ConnectionString $c.Ctx.ConnectionString -Replace -Rows @(Read-EpsManagedGroupState -Names @($mg.Groups.Keys) -AdminUnits (Get-EpsManagedUnits -Managed $mg) -ConnectionString $c.Ctx.ConnectionString) }
            $n = { param($s) @($r.Rows | Where-Object { $_.state -eq $s }).Count }
            New-EpsWebResponse -Body @{ ok = $true; text = "Checked $(@($r.Rows).Count) item(s): $(& $n 'ok') ok, $(& $n 'missing') missing, $(& $n 'check') to check. Nothing in the tenant was changed." } -Audit @{ Target = 'Onboarding'; After = @{ items = @($r.Rows).Count; missing = (& $n 'missing') } } } }
        @{ Method = 'POST'; Pattern = '^/api/breakglass$'; Summary = 'Add or change a break-glass account in Entra Policy Suite''s list (the accounts every policy must exclude).'; Body = 'upn; displayName; method: MFA or FIDO; placement: where it is kept (no secret); enabled; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'breakglass.change'; NeedsReason = $true; Handler = { param($c, $m)
            $b = $c.Body; $upn = "$($b.upn)".Trim()
            $bad = if ($upn -notmatch '^[^@\s]{1,200}@[A-Za-z0-9.-]{3,100}$') { 'upn: a user principal name (name@domain)' } elseif ("$($b.method)" -notin '', 'MFA', 'FIDO') { 'method: MFA or FIDO' } elseif ("$($b.placement)".Length -gt 1000 -or "$($b.displayName)".Length -gt 200) { 'placement at most 1000, displayName at most 200 characters' } elseif ($null -ne $b.enabled -and $b.enabled -isnot [bool]) { 'enabled: true or false' }
            if ($bad) { return New-EpsWebResponse -Status 400 -Body @{ error = $bad } -Audit @{ Target = "BreakGlassAccount|$upn"; Outcome = 'refused'; OutcomeText = $bad } }
            $s = Save-EpsBreakGlassAccount -ConnectionString $c.Ctx.ConnectionString -UserPrincipalName $upn -DisplayName "$($b.displayName)" -Method "$($b.method)" -Placement "$($b.placement)" -Enabled $(if ($null -eq $b.enabled) { $true } else { [bool]$b.enabled }) -Actor $c.Caller.identity
            New-EpsWebResponse -Body @{ ok = $true; text = $(if ($s.Result -eq 'unchanged') { "Nothing to change for $upn." } else { "Saved $upn in the break-glass list. Nothing in the tenant changed - read the policy list again to check every policy excludes it." }) } -Audit @{ Target = "BreakGlassAccount|$upn"; Before = $s.Before; After = $s.After } } }
        # 2.1.135 (owner 2026-12-14: "i need the ability to adjust the bga accounts, as these were created by mistake in the dev tenant"):
        # Remove ONE entry that is switched off - a SuperAdmin, audited (the list's own action breakglass.change), applied by the engine;
        # an entry in use is refused with that reason. The account in Entra is not touched.
        @{ Method = 'POST'; Pattern = '^/api/breakglass/remove$'; Summary = 'Remove a break-glass account that is switched off from Entra Policy Suite''s list (the account in Entra is not touched).'; Body = 'upn; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'breakglass.change'; NeedsReason = $true; Handler = { param($c, $m)
            $upn = "$($c.Body.upn)".Trim()
            if ($upn -notmatch '^[^@\s]{1,200}@[A-Za-z0-9.-]{3,100}$') { return New-EpsWebResponse -Status 400 -Body @{ error = 'upn: a user principal name (name@domain)' } -Audit @{ Target = "BreakGlassAccount|$upn"; Outcome = 'refused'; OutcomeText = 'bad upn' } }
            if (-not (Get-Command Remove-EpsBreakGlassAccount -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes the list' } -Audit @{ Target = "BreakGlassAccount|$upn"; Outcome = 'error'; OutcomeText = 'not the engine' } }
            $s = Remove-EpsBreakGlassAccount -ConnectionString $c.Ctx.ConnectionString -UserPrincipalName $upn -Actor $c.Caller.identity
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status $(if ($s.Result -eq 'missing') { 404 } else { 409 }) -Body @{ error = "Not removed: $($s.Reason)." } -Audit @{ Target = "BreakGlassAccount|$upn"; Outcome = 'refused'; OutcomeText = "$($s.Reason)" } }
            New-EpsWebResponse -Body @{ ok = $true; text = "Removed $upn from the break-glass list. The account in Entra is not touched." } -Audit @{ Target = "BreakGlassAccount|$upn"; Before = $s.Before; After = @{ removed = $true } } } }
        # GET-STARTED phase 2, the rest (V1-PARITY P7 / P8 / P9; owner 2026-11-03 "Check + create on approval"; 2026-11-05
        # "it is always 100% opeator controlled"): the strengths, the denied-countries and trusted locations, the break-glass
        # accounts, as v1 makes them. The preview reads SQL only; every create is a SuperAdmin's request the engine applies
        @{ Method = 'GET'; Pattern = '^/api/onboarding/plan$'; Summary = 'What a Get started create would do, from the last check. Changes nothing.'; Body = 'action: strengths, deniedcountries, trusted or breakglass; names (comma separated); name, ranges, trusted (a trusted location)'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString; $sp = { param($v) @("$v" -split '[,;\s]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            $set = @{}; foreach ($n in 'CA.AuthStrengthFidoName', 'CA.AuthStrengthWhfbName', 'CA.DeniedCountriesLocationName', 'CA.PasskeyDeviceBoundAaguids') { $set[$n] = "$(Get-EpsSetting -ConnectionString $cs -Name $n -Default '')" }
            $loc = if ("$($c.Query.action)" -eq 'trusted') { @{ name = "$($c.Query.name)"; ranges = @(& $sp $c.Query.ranges); trusted = ("$($c.Query.trusted)" -ne 'false') } }
            $pl = Get-EpsOnboardPlan -Action "$($c.Query.action)" -State (Get-EpsOnboardPreviewState -ConnectionString $cs) -Names (& $sp $c.Query.names) -Location $loc -Settings $set
            New-EpsWebResponse -Body @{ ok = $pl.ok; reason = $pl.reason; action = $pl.action; summary = $pl.summary; items = @($pl.items | ForEach-Object { [ordered]@{ name = $_.name; do = $_.do; detail = $_.detail } }) } } }
        @{ Method = 'POST'; Pattern = '^/api/onboarding/strengths$'; Summary = 'Create the missing authentication strengths: FIDO2 + TAP (11 recommended key models) and Windows Hello + TAP.'; Body = 'names: FIDO, WHfB (empty = both); reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'onboarding.strengths'; NeedsReason = $true; Handler = { param($c, $m) Invoke-EpsOnboardRoute -Context $c -Action 'strengths' } }
        @{ Method = 'POST'; Pattern = '^/api/onboarding/deniedcountries$'; Summary = 'Create the denied-countries named location, or add the countries of the standard list it lacks (none is taken out).'; Body = 'reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'onboarding.deniedcountries'; NeedsReason = $true; Handler = { param($c, $m) Invoke-EpsOnboardRoute -Context $c -Action 'deniedcountries' } }
        @{ Method = 'POST'; Pattern = '^/api/onboarding/trusted$'; Summary = 'Create an IP named location (your office or NAT addresses), or set its ranges and trust.'; Body = 'name; ranges: CIDR ranges; trusted: true or false; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'onboarding.trusted'; NeedsReason = $true; Handler = { param($c, $m) Invoke-EpsOnboardRoute -Context $c -Action 'trusted' } }
        @{ Method = 'POST'; Pattern = '^/api/onboarding/breakglass$'; Summary = 'Create the break-glass accounts of the list that are not in the tenant (the password is never shown or kept).'; Body = 'names: user principal names (empty = every missing one); reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'onboarding.breakglass'; NeedsReason = $true; Handler = { param($c, $m) Invoke-EpsOnboardRoute -Context $c -Action 'breakglass' } }
        # 2.1.110 NL-ID-1 (owner 2026-12-09 "can you fix it"): the service-tag named locations with the id Entra Policy Suite keeps and
        # their duplicates; "Remove duplicate ..." is a SuperAdmin's click (plan, reason; the engine deletes, read back)
        @{ Method = 'GET'; Pattern = '^/api/namedlocations$'; Summary = 'The Azure service-tag named locations Entra Policy Suite keeps: the id it keeps for each name and the duplicates of that name.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m) New-EpsWebResponse -Body @{ rows = @(Get-EpsNamedLocationRows -ConnectionString $c.Ctx.ConnectionString) } } }
        @{ Method = 'GET'; Pattern = '^/api/namedlocations/plan$'; Summary = 'What "Remove duplicate" would do for one duplicate named location. Changes nothing.'; Body = 'locationId'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $pl = Get-EpsNamedLocationDuplicatePlan -ConnectionString $c.Ctx.ConnectionString -LocationId "$($c.Query.locationId)"
            New-EpsWebResponse -Body @{ ok = [bool]$pl.Ok; reasons = @($pl.Reasons); expected = "$($pl.Expected)"; summary = "$($pl.Summary)"; name = "$($pl.Name)"; keptId = "$($pl.KeptId)"; created = "$($pl.Created)" } } }
        @{ Method = 'POST'; Pattern = '^/api/namedlocations/remove-duplicate$'; Summary = 'Remove one duplicate of a service-tag named location (refused while a Conditional Access policy uses it), after the plan.'; Body = 'locationId; expected: from the plan; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'namedlocation.duplicate.remove'; NeedsReason = $true; Handler = { param($c, $m) Invoke-EpsNamedLocationRoute -Context $c } }
        # WIZARD-1 (framework §12.4, 2.1.89): Get Started as ONE page of steps - each step's settings (saved through PUT
        # /api/settings/{key}, the Settings page's own route) and whether it is done, computed from the data (EPS-Wizard.ps1)
        @{ Method = 'GET'; Pattern = '^/api/getstarted$'; Summary = 'Get Started: the steps, which are done (computed from the data), the open required steps and the support state.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            # HOME-CACHE-1 (2.1.110): the menu's read (no full=1, every 60 s) = the state the ENGINE stored after its last run (a
            # setting, a person or a tenant check changes only through an engine job); full=1 (the page) and nothing stored = now
            if ("$($c.Query.full)" -ne '1') {
                $gc = try { "$(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Query "SELECT ValueJson FROM eps.HomeCache WHERE Part = N'getstarted'")" } catch { '' }
                if ($gc -match '^\s*\{' -and $gc -match '\}\s*$') { return (New-EpsWebResponse -Body $gc) }
            }
            $g = Get-EpsWizardState -ConnectionString $c.Ctx.ConnectionString -Version "$($c.Ctx.Version)"
            # GETSTARTED-WIZARD-1 (PIM's lesson, 2026-12-07: ONE facts route - the web app answers one request at a time):
            # full=1 = the Get Started page's ONE read - the steps, the tenant check's findings (the /api/onboarding body) and
            # the settings the step cards show (the /api/settings rows, the same values the Settings page saves). SQL only.
            if ("$($c.Query.full)" -eq '1') {
                $g.onboarding = Get-EpsOnboardingWebBody -Ctx $c.Ctx
                $keys = @{}; foreach ($s in @(@($g.steps) + @($g.modules | ForEach-Object { $_.steps }))) { foreach ($k in @($s.settings)) { if ($k) { $keys["$k"] = $true } } }
                $g.settings = @(@((Get-EpsSettingsView -ConnectionString $c.Ctx.ConnectionString).rows) | Where-Object { $keys.ContainsKey("$($_.key)") })
                # 2.1.122 PRIVATE-NO-TLS-INSPECT-1 point 1: a private install's page names the hosts each subnet reaches without TLS
                # inspection and the DNS (the installer's own list, Get-EpsTlsExemptPlanLines); a public install: private = false, no lines
                $g.network = Get-EpsGetStartedNetwork -SqlAddresses @(Resolve-EpsWebSqlAddresses -ConnectionString $c.Ctx.ConnectionString) -DnsSuffix "$env:CONTAINER_APP_ENV_DNS_SUFFIX" -StorageAccount "$env:EPS_STORAGE_ACCOUNT"
            }
            New-EpsWebResponse -Body $g } }
        # 2.1.146 Get Started > Names (DESIGN 15.2b): the one start of every new name, with a preview of real names; saved into the existing
        # prefix settings by the engine (Save-EpsNameRoot)
        @{ Method = 'GET'; Pattern = '^/api/getstarted/names$'; Summary = 'How new group and policy names start, with examples for the chosen way of filling groups. Changes nothing.'; Body = 'root: the start to preview, e.g. EPS_ (optional: the saved one)'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m) New-EpsWebResponse -Body (Get-EpsNamesView -ConnectionString $c.Ctx.ConnectionString -Root "$($c.Query.root)") } }
        @{ Method = 'POST'; Pattern = '^/api/getstarted/names$'; Summary = 'Choose how new group and policy names start. Nothing that exists is renamed.'; Body = 'root: letters, digits and _, ending with _; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'setting.change'; NeedsReason = $true
           Precheck = { param($c, $m) $x = Test-EpsNameRoot -Root "$($c.Body.root)"; if (-not $x.Ok) { New-EpsWebResponse -Status 400 -Body @{ error = "Not saved: $($x.Reason)." } -Audit @{ Target = 'Setting|Names.Chosen'; Outcome = 'refused'; OutcomeText = $x.Reason } } }
           Handler = { param($c, $m)
            $s = Save-EpsNameRoot -ConnectionString $c.Ctx.ConnectionString -Root "$($c.Body.root)" -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            if (-not $s.Ok) { return New-EpsWebResponse -Status 400 -Body @{ error = "Not saved: $($s.Reason)." } -Audit @{ Target = 'Setting|Names.Chosen'; Outcome = 'refused'; OutcomeText = "$($s.Reason)" } }
            New-EpsWebResponse -Body @{ ok = $true; changed = $true; text = $s.Text; kept = [ordered]@{ root = $s.Kept.Root; policies = $s.Kept.Policies; groups = $s.Kept.Groups; text = $s.Kept.Text } } -Audit @{ Target = 'Setting|Names.Chosen'; After = @{ root = $s.Root } } } }
        # PEOPLE-SEARCH-1 (framework §12.4d, 2.1.89): the pickers search Entra Policy Suite's OWN store (SQL only - the web
        # app makes no Graph call); a typed name it does not hold is ONE validated lookup row the engine answers. No store
        # yet = 503 directory-unavailable, never an empty "nobody found".
        @{ Method = 'GET'; Pattern = '^/api/directory/find$'; Summary = 'Find users, groups, devices, applications or verified domains in Entra Policy Suite''s own directory list.'; Body = 'kind: user, group, device, application or domain (comma separated); q: part of the name; mail: 1 = only entries with a mail address'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $kinds = @("$($c.Query.kind)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            if (-not $kinds.Count -or @($kinds | Where-Object { $_ -notin 'user', 'group', 'device', 'application', 'domain' }).Count) { return New-EpsWebError 400 'kind: user, group, device, application or domain' }
            if ("$($c.Query.q)".Length -gt 100) { return New-EpsWebError 400 'q: at most 100 characters' }
            $f = Find-EpsDirectoryObjects -ConnectionString $c.Ctx.ConnectionString -Kind $kinds -Text "$($c.Query.q)" -MailOnly:("$($c.Query.mail)" -eq '1')
            if (-not $f.Available) { return New-EpsWebResponse -Status 503 -Body @{ error = 'directory-unavailable'; text = 'The directory list is not filled yet: the engine fills it at its next daily collect, and an Admin can look a name up now.' } }
            New-EpsWebResponse -Body @{ rows = @($f.Rows); lookup = $f.Lookup } } }
        @{ Method = 'POST'; Pattern = '^/api/directory/lookup$'; Summary = 'Ask the engine to look one typed name up in the tenant (reads only); the answer lands in the directory list.'; Body = 'kind: user, group, device, application or domain; q: the name, its start, a user principal name or an id; fresh: true = read it now, also when it was read less than 2 minutes ago'; Public = $false
           Role = 'Admin'; Action = 'directory.lookup'; Handler = { param($c, $m)
            $k = "$($c.Body.kind)"; $t = "Directory|$k"
            $r = Add-EpsDirectoryLookup -ConnectionString $c.Ctx.ConnectionString -Kind $k -Text "$($c.Body.q)" -RequestedBy $c.Caller.identity -Fresh:($c.Body.fresh -eq $true)
            if ($r.Result -eq 'refused') { return New-EpsWebResponse -Status 400 -Body @{ error = "$($r.Text)" } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "$($r.Text)" } }
            if ($r.Result -eq 'rate') { return New-EpsWebResponse -Status 429 -Body @{ error = "$($r.Text)" } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "$($r.Text)" } }
            if ($r.Result -eq 'queued') { [void](Send-EpsWake) }   # FAST-START: the wake job answers it at once (else the 5-minute check)
            New-EpsWebResponse -Body @{ ok = $true; result = $r.Result; lookupId = $r.LookupId; text = "$($r.Text)" } -Audit @{ Target = $t; After = @{ kind = $k; result = $r.Result; lookupId = $r.LookupId } } } }
        # WIZARD-1 "every field with a known set of values is a searchable list": the known lists that are not directory objects
        @{ Method = 'GET'; Pattern = '^/api/pick$'; Summary = 'A list a setting is picked from: the tag values, the identity report''s tag columns, or the Conditional Access templates by name.'; Body = 'list: tagValue, reportColumn or caTemplate'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $l = "$($c.Query.list)"; if ($l -notin 'tagValue', 'reportColumn', 'caTemplate') { return New-EpsWebError 400 'list: tagValue, reportColumn or caTemplate' }
            New-EpsWebResponse -Body @{ rows = @(Get-EpsPickList -ConnectionString $c.Ctx.ConnectionString -List $l) } } }
        # CA-GROUPS (owner 2026-11-05: "make sure to also include the underlying groups that must be provisioned and managed";
        # "Yes, Group.ReadWrite.All"; V1-PARITY): the groups the policies use, as v1 makes them. The page and the preview read
        # SQL only; every change is a SuperAdmin's request, applied by the engine (EPS-GroupWrite.ps1), read back, journaled
        @{ Method = 'GET'; Pattern = '^/api/groups$'; Summary = 'The groups the Conditional Access policies use (target, break-glass, registration, pilot and exclude groups) and their administrative units, as the engine last read them.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $o = Get-EpsGroupOverview -ConnectionString $c.Ctx.ConnectionString
            # 2.1.135 D9: the group setting and the target groups no chosen / adopted policy needs ("not needed - not made"); e8f81315 A: the
            # private notice (counts only - the list is GET /api/groups/nonmanaged)
            New-EpsWebResponse -Body @{ method = $o.Method; groupType = $o.GroupType; notNeeded = @($o.NotNeeded); nonManaged = (Get-EpsNonManagedNotice -ConnectionString $c.Ctx.ConnectionString); rows = @($o.Rows); adminUnits = @($o.AdminUnits); inUse = $o.InUse; checkedAtUtc = @(ConvertTo-EpsWebValue ([pscustomobject]@{ At = $o.CheckedAtUtc }))[0].At } } }
        # 2.1.135 owner decision e8f81315 A: who the corrected non-managed rule would add, which groups and policies - SQL only, changes nothing
        @{ Method = 'GET'; Pattern = '^/api/groups/nonmanaged$'; Summary = 'The non-managed users'' group membership: who an approval adds, to which groups, and the policies that use them, from the last reads. Changes nothing.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $closed = Get-EpsNonManagedClosed; if ($closed) { return $closed }
            $p = Get-EpsNonManagedPreview -ConnectionString $c.Ctx.ConnectionString
            New-EpsWebResponse -Body @{ approved = $p.Approved; approvedBy = $(if ($p.Approval) { $p.Approval.By }); approvedAtUtc = $(if ($p.Approval) { $p.Approval.AtUtc }); groups = @($p.Groups | Where-Object { $_.inTenant }); users = @($p.Users); userCount = $p.UserCount; policies = @($p.Policies); excluding = @($p.Excluding); stop = $p.Stop; fills = ("$(Get-EpsSetting -ConnectionString $c.Ctx.ConnectionString -Name 'Targeting.Membership.EpsFillsGroups' -Default 'false')" -eq 'true'); expected = $p.Expected } } }
        @{ Method = 'POST'; Pattern = '^/api/groups/nonmanaged/approve$'; Summary = 'Approve, once for this installation, the non-managed users'' group membership: the Entra dynamic groups get their rule now, EPS-assigned groups add the users at their next run.'; Body = 'expected: from the list you saw; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'groups.nonmanaged.approve'; NeedsReason = $true; Precheck = { param($c, $m) Get-EpsNonManagedClosed }; Handler = { param($c, $m) Invoke-EpsNonManagedApproveRoute -Context $c } }
        @{ Method = 'GET'; Pattern = '^/api/groups/plan$'; Summary = 'What a group change would do, from the last read. Changes nothing.'; Body = 'action: create, rule, members, forceupdate or au; names (comma separated); definitions (comma separated, instead of names: their groups of the chosen type); add, remove (user principal names, comma separated); template'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString; $sp = { param($v) @("$v" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            $nms = @(& $sp $c.Query.names)
            if ("$($c.Query.definitions)") { $wg = Get-EpsWantedGroups -ConnectionString $cs -Ids @(& $sp $c.Query.definitions | Where-Object { $_ -match '^[A-Za-z0-9_]{1,100}$' } | Select-Object -First 1000) -GroupType $(if ("$($c.Query.groupType)" -in 'EntraDynamic', 'EpsAssigned') { "$($c.Query.groupType)" } else { Get-EpsGroupType -ConnectionString $cs }); $nms = @($nms + @($wg.Values | ForEach-Object { $_.Name }) | Where-Object { $_ }) }
            $mg = Get-EpsManagedGroups -ConnectionString $cs -Names $nms -GroupType "$($c.Query.groupType)"
            $bg = @(Invoke-EpsSql -ConnectionString $cs -Query 'SELECT UserPrincipalName FROM eps.BreakGlassAccount' | ForEach-Object { "$($_.UserPrincipalName)" })
            $pl = Get-EpsGroupPlan -Managed $mg -State (Get-EpsManagedGroupState -ConnectionString $cs) -Action "$($c.Query.action)" -Names $nms -Add (& $sp $c.Query.add) -Remove (& $sp $c.Query.remove) -Template "$($c.Query.template)" -BreakGlassUpns $bg -Rule "$($c.Query.rule)" -Back:("$($c.Query.back)" -eq 'true') -Units:("$($c.Query.units)" -eq 'true')
            New-EpsWebResponse -Body @{ ok = $pl.ok; reason = $pl.reason; action = $pl.action; unitsMissing = @($pl.unitsMissing); summary = $pl.summary; items = @($pl.items | ForEach-Object { [ordered]@{ name = $_.name; do = $_.do; detail = $_.detail } }) } } }
        @{ Method = 'POST'; Pattern = '^/api/groups/check$'; Summary = 'Read the managed groups and administrative units in the tenant now (reads only); names = only those groups.'; Body = 'names (optional: only these groups); more (optional: names read besides the managed groups); templates (optional): the templates (CAnnn) about to be deployed that need them; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'ca.group.check'; NeedsReason = $true; Handler = { param($c, $m)
            if (-not (Get-Command Read-EpsManagedGroupState -ErrorAction SilentlyContinue)) { return New-EpsWebError 500 'only the engine reads the tenant' }
            # GROUPS-ACTIONS "Check": one group (or a few) read now, the other stored rows kept
            $only = @(@($c.Body.names) | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            # more = names the page also shows (groups that are not made yet): read with the rest, never a reason to refuse
            $more = @(@($c.Body.more) | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -First 1000)
            $mg = Get-EpsManagedGroups -ConnectionString $c.Ctx.ConnectionString -Names @($only + $more) -Templates @(@($c.Body.templates) | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^CA\d{3}$' } | Select-Object -First 200)
            $bad = @($only | Where-Object { -not $mg.Groups.Contains($_) })
            if ($bad.Count) { return New-EpsWebResponse -Status 400 -Body @{ error = "not a group Entra Policy Suite manages: $($bad -join ', ')" } -Audit @{ Target = 'Groups'; Outcome = 'refused'; OutcomeText = 'not managed' } }
            $rows = if ($only.Count) { @(Read-EpsManagedGroupState -Names $only -AdminUnits (Get-EpsManagedUnits -Managed $mg) -ConnectionString $c.Ctx.ConnectionString) } else { @(Read-EpsManagedGroupState -Names @($mg.Groups.Keys) -AdminUnits (Get-EpsManagedUnits -Managed $mg) -ConnectionString $c.Ctx.ConnectionString) }
            if ($only.Count) { Save-EpsManagedGroupState -ConnectionString $c.Ctx.ConnectionString -Rows @($rows | Where-Object { "$($_.Name)" -notlike 'au:*' }) } else { Save-EpsManagedGroupState -ConnectionString $c.Ctx.ConnectionString -Replace -Rows $rows }
            $gr = @($rows | Where-Object { "$($_.Name)" -notlike 'au:*' })
            New-EpsWebResponse -Body @{ ok = $true; text = $(if ($only.Count -eq 1) { $x = $gr[0]; "Read $($only[0]): $(if (Get-EpsSameNameWhy $x) { Get-EpsSameNameWhy $x } elseif ($null -eq $x.Found) { "could not be read ($($x.Error))" } elseif (-not $x.Found) { 'not in the tenant' } else { "in the tenant, $($x.Members) member(s)$(if ($x.Dynamic) { ", rule $($x.RuleInTenant) ($($x.Processing))" })" }). Nothing in the tenant was changed." } else { "Read $($gr.Count) group(s): $(@($gr | Where-Object { $_.Found -eq $false }).Count) missing. Nothing in the tenant was changed." }) } -Audit @{ Target = $(if ($only.Count -eq 1) { "Groups|check|$($only[0])" } else { 'Groups' }); After = @{ groups = $gr.Count } } } }
        # GROUPS-ACTIONS (owner 2026-11-05: "should i see buttn here like edit so i can modify a group dynamic membership or
        # create or validate etc"): Validate = Entra's own rule check BEFORE a save (nothing created or changed); Edit rule
        # = the operator's own rule, written and kept as this install's rule for the group (or back to v1's)
        @{ Method = 'POST'; Pattern = '^/api/groups/validate$'; Summary = 'Check a membership rule with Microsoft Entra before it is saved, and whether one user would be a member. Changes nothing.'; Body = 'rule; user: a user principal name to test with (optional); reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'ca.group.validate'; NeedsReason = $true; Handler = { param($c, $m)
            if (-not (Get-Command Test-EpsGroupRule -ErrorAction SilentlyContinue)) { return New-EpsWebError 500 'only the engine checks a rule with the tenant' }
            $u = "$($c.Body.user)".Trim()
            if ($u -and $u -notmatch '^[^@\s]{1,200}@[A-Za-z0-9.-]{3,100}$') { return New-EpsWebResponse -Status 400 -Body @{ error = 'user: a user principal name (name@domain)' } -Audit @{ Target = 'Groups|validate'; Outcome = 'refused'; OutcomeText = 'bad user' } }
            $v = Test-EpsGroupRule -Rule "$($c.Body.rule)" -TestUser $u
            New-EpsWebResponse -Body @{ ok = $true; valid = $v.Valid; matches = $v.Matches; user = $v.User; text = $v.Text } -Audit @{ Target = 'Groups|validate'; After = @{ valid = $v.Valid; user = $v.User }; WhatIf = $true } } }
        @{ Method = 'POST'; Pattern = '^/api/groups/editrule$'; Summary = 'Set your own membership rule on ONE dynamic group (kept as this install''s rule for it), or put the standard rule back.'; Body = 'name; rule; back: true = the standard rule again; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.group.editrule'; NeedsReason = $true; Handler = { param($c, $m) Invoke-EpsGroupRoute -Context $c -Action 'editrule' } }
        @{ Method = 'POST'; Pattern = '^/api/groups/create$'; Summary = 'Create the named groups that are missing (type, rule, description, administrative unit).'; Body = 'names: the groups; templates (optional): the templates (CAnnn) about to be deployed that need them; noUnits (optional): Target, Pilot, Exclude - the administrative units not to make; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.group.create'; NeedsReason = $true; Handler = { param($c, $m) Invoke-EpsGroupRoute -Context $c -Action 'create' } }
        @{ Method = 'POST'; Pattern = '^/api/groups/rule$'; Summary = 'Set the membership rule of the named dynamic groups to Entra Policy Suite''s (the standard rule, or the pilot rule of the policy''s stage).'; Body = 'names; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.group.rule'; NeedsReason = $true; Handler = { param($c, $m) Invoke-EpsGroupRoute -Context $c -Action 'rule' } }
        @{ Method = 'POST'; Pattern = '^/api/groups/members$'; Summary = 'Add or remove members of ONE assigned pilot, exclude or break-glass group (a break-glass account never leaves the break-glass group).'; Body = 'name; add, remove: user principal names; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.group.members'; NeedsReason = $true; Handler = { param($c, $m) Invoke-EpsGroupRoute -Context $c -Action 'members' } }
        @{ Method = 'POST'; Pattern = '^/api/groups/forceupdate$'; Summary = 'Group force update for ONE policy: its exclude group, and its dynamic pilot group back to the Pilot1 rule; a missing one is created.'; Body = 'template: CAnnn; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.group.forceupdate'; NeedsReason = $true; Handler = { param($c, $m) Invoke-EpsGroupRoute -Context $c -Action 'forceupdate' } }
        @{ Method = 'POST'; Pattern = '^/api/groups/au$'; Summary = 'Create the administrative units of the Conditional Access groups and place each managed group in its unit.'; Body = 'names (optional): only these units, or only these groups; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.group.au'; NeedsReason = $true; Handler = { param($c, $m) Invoke-EpsGroupRoute -Context $c -Action 'au' } }
        # ---- 2.1.94 TARGETING PACKAGES (owner 2026-12-06: "all must go in"; contract internal/specs/targeting-release-a-contract.md)
        # Reads: the snapshot through CORE's functions, filtered by the caller's package role (item 35k). Changes: Apply =
        # Engine with a Precheck - refused at the click, checked again by the engine, run by WRITE's functions (Principle 0).
        @{ Method = 'GET'; Pattern = '^/api/targeting/packages$'; Summary = 'The targeting packages you may see, with their dimensions, counts, settings, your role in each and the sync state.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString
            $lic = if (Get-Command Get-EpsLicence -ErrorAction SilentlyContinue) { try { "$((Get-EpsLicence -ConnectionString $cs).Edition)" } catch { 'community' } } else { 'community' }
            # 2.1.147 PERF-TGT-PACKAGES-1: the Targeting settings and the package grants are read once per request, not once per package
            Start-EpsSettingBatch -ConnectionString $cs
            try {
            $known = (Invoke-EpsWebTgt 'Get-EpsTgtRoleFacts' @{ ConnectionString = $cs; ObjectId = "$($c.Caller.objectId)" }).Value
            $x = Invoke-EpsWebTgt 'Get-EpsTgtPackages' @{ ConnectionString = $cs }
            $former = [System.Collections.Generic.List[object]]::new()   # review 2.1.142 (PUB-6): a former Pro install's custom packages - only to remove
            $pk = @(foreach ($p in (ConvertTo-EpsWebTgtList $x.Value)) {
                $id = "$(if ($p.id) { $p.id } else { $p.PackageId })"
                if ("$($p.edition)" -match '^(?i)pro$' -and $lic -eq 'community') { if ("$($p.product)" -match '^(?i)custom$' -and $c.Role -eq 'SuperAdmin') { $former.Add([ordered]@{ id = $id; name = "$(if ($p.name) { $p.name } else { $id })" }) }; continue }   # Custom packages: Pro only (a SuperAdmin may still remove one)
                $role = Get-EpsWebTgtPackageRole -Context $c -PackageId $id -Known $known
                if ($role -eq 'None') { continue }
                $p | Add-Member -Force -NotePropertyName myRole -NotePropertyValue $role
                if (-not $p.PSObject.Properties['settings']) { $st = Invoke-EpsWebTgt 'Get-EpsTgtPackageSettings' @{ ConnectionString = $cs; PackageId = $id }; if ($st.Ready -and $st.Value) { $p | Add-Member -Force -NotePropertyName settings -NotePropertyValue ([pscustomobject]$st.Value) } }
                $p })
            New-EpsWebResponse -Body ([ordered]@{ ready = $x.Ready; edition = $lic; packages = $pk; formerCustom = @($former); sync = (Get-EpsWebTgtSync -ConnectionString $cs); groupType = "$(Get-EpsSetting -ConnectionString $cs -Name 'CA.GroupType' -Default '')"   # 2.1.135 D9: the group setting (new groups default to its type)
                modes = $(if (Get-Command Get-EpsPackageGroupType -ErrorAction SilentlyContinue) { try { [ordered]@{ CA = (Get-EpsPackageGroupType -ConnectionString $cs); Intune = (Get-EpsPackageGroupType -ConnectionString $cs -Package 'Intune') } } catch { $null } } else { $null })   # 2.1.148: one mode per package
                prefixChosen = $(if (Get-Command Get-EpsNameRoot -ErrorAction SilentlyContinue) { try { [bool](Get-EpsNameRoot -ConnectionString $cs).Chosen } catch { $null } } else { $null })   # 2.1.146: $null = not known, the plan says it
                stops = @(Hide-EpsWebTgtStopPeople -Context $c -Rows @(ConvertTo-EpsWebTgtList (Invoke-EpsWebTgt 'Get-EpsTgtStopRows' @{ ConnectionString = $cs }).Value))
                proposals = @(ConvertTo-EpsWebTgtList (Invoke-EpsWebTgt 'Get-EpsTgtProposals' @{ ConnectionString = $cs }).Value) })
            } finally { Stop-EpsSettingBatch } } }
        # MENU-3 (2.1.95, review LOW): the menu's package roles - the same decision as every route (Get-EpsWebTgtPackageRole),
        # nothing else read; the page asks once per page load
        @{ Method = 'GET'; Pattern = '^/api/targeting/myroles$'; Summary = 'Your role in each targeting package (Viewer, Operator, Manager or None) - the menu shows only the packages you may see.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString
            $lic = if (Get-Command Get-EpsLicence -ErrorAction SilentlyContinue) { try { "$((Get-EpsLicence -ConnectionString $cs).Edition)" } catch { 'community' } } else { 'community' }
            $x = Invoke-EpsWebTgt 'Get-EpsTgtContent' @{ ConnectionString = $cs }
            $roles = [ordered]@{}
            if ($x.Ready -and $x.Value) { foreach ($p in @($x.Value.Packages.Values)) { if ("$($p.Raw.edition)" -match '^(?i)pro$' -and $lic -eq 'community') { continue }; $roles["$($p.Id)"] = Get-EpsWebTgtPackageRole -Context $c -PackageId "$($p.Id)" } }
            # D-1 / D-6 (2.1.96): the app role in each AREA (the same decision as every CA / Intune route), which packages have
            # a named person (unnamed = unrestricted), and the Intune requests waiting for their write grant (the PENDING badge)
            $areas = [ordered]@{ CA = (Get-EpsWebAreaRole -Context $c -Area 'CA'); Intune = (Get-EpsWebAreaRole -Context $c -Area 'Intune') }
            $named = [ordered]@{}; $nm = Get-EpsWebNamedPackages -ConnectionString $cs; foreach ($k in $nm.Keys) { $named[$k] = $true }
            $wait = 0
            if ($areas.Intune -and $roles['Intune'] -ne 'None') { try { $wait = @(ConvertTo-EpsWebTgtList (Invoke-EpsWebTgt 'Get-EpsTgtProposals' @{ ConnectionString = $cs; PackageId = 'Intune' }).Value | Where-Object { "$($_.status)" -eq 'needsgrant' }).Count } catch { $wait = 0 } }
            New-EpsWebResponse -Body ([ordered]@{ ready = [bool]$x.Ready; roles = $roles; areas = $areas; named = $named; intuneWaiting = $wait }) } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/sync$'; Summary = 'The targeting sync: each part''s last run and result, and the progress of a sync that runs now.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m) New-EpsWebResponse -Body (Get-EpsWebTgtSync -ConnectionString $c.Ctx.ConnectionString) } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/sync$'; Summary = 'Read the targeting groups, Conditional Access and Intune now (reads only); groupObjectId = read that group''s members.'; Body = 'groupObjectId (optional); reason'; Public = $false
           Role = 'Admin'; Action = 'targeting.sync.request'; NeedsReason = $true; Handler = { param($c, $m)
            $g = "$($c.Body.groupObjectId)"
            if ($g -and $g -notmatch '^[0-9a-fA-F-]{36}$') { return New-EpsWebResponse -Status 400 -Body @{ error = 'groupObjectId: a group' } -Audit @{ Target = 'Job|TargetingSync'; Outcome = 'refused'; OutcomeText = 'bad group id' } }
            $rq = New-EpsSignedJobRequest -Ctx $c -Job 'TargetingSync' -Mode 'Apply' -Scope $(if ($g) { @{ membersOf = @($g) } })
            New-EpsWebResponse -Status 202 -Body @{ requestId = $rq; text = $(if ($g) { 'The members of the group are read. Nothing in the tenant changes.' } else { 'The job Read the groups runs. It only reads - nothing in the tenant changes.' }) } -Audit @{ Target = 'Job|TargetingSync'; After = @{ requestId = $rq; members = $g }; WhatIf = $true } } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/groups$'; Summary = 'The groups of one package with purpose, lifecycle, target, role, dimensions, mode, links and expected and actual members.'; Body = 'package; view: type = also the groups of the package with their state (Conditional Access, Intune); type: EntraDynamic or EpsAssigned = of that mode, else the chosen one; quick: unused, unmanaged, unmanagedMembers, red or offTarget; q'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $pk = "$($c.Query.package)"; if ($pk -notmatch '^[A-Za-z0-9_-]{1,40}$') { return New-EpsWebError 400 'package: the package' }
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId $pk -Need Viewer) { return $no }
            New-EpsWebResponse -Body (Get-EpsWebTgtGroupsBody -Context $c -PackageId $pk -Quick "$($c.Query.quick)" -Search "$($c.Query.q)" -TypeView:("$($c.Query.view)" -eq 'type') -GroupType "$($c.Query.type)") } }
        # GROUPS-FAST-1 (2.1.160): the Groups page as the engine stored it, for the first look; the page then reads the newest behind it
        @{ Method = 'GET'; Pattern = '^/api/targeting/groups/stored$'; Summary = 'The Groups page of one package as the engine stored it after its last run, with the time of its numbers; asOfUtc is empty when nothing is stored for this version, content and choice.'; Body = 'package: CA or Intune'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $pk = "$($c.Query.package)"; if ($pk -notin 'CA', 'Intune') { return New-EpsWebError 400 'package: CA or Intune' }
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId $pk -Need Viewer) { return $no }
            New-EpsWebResponse -Body (Get-EpsPageCacheBody -ConnectionString $c.Ctx.ConnectionString -Package $pk -Version "$($c.Ctx.Version)" -Packages @('CA', 'Intune' | Where-Object { -not (Test-EpsWebTgtNeed -Context $c -PackageId $_ -Need Viewer) })) } }
        # GROUPS-FAST-1: the list of the window "Prepare the switch" as the engine stored it, for showing only (a move is planned again, then checked live)
        @{ Method = 'GET'; Pattern = '^/api/targeting/switch/stored$'; Summary = 'The list of the window that switches a package, as the engine stored it after its last read: what can move, and who it reaches now and after. For showing only; asOfUtc is empty when nothing is stored.'; Body = 'package: CA or Intune; to: EntraDynamic or EpsAssigned'; Public = $false
           Role = 'Reader'; Mark = 'targeting.plan.view'; Handler = { param($c, $m)
            $pk = "$($c.Query.package)"; $to = "$($c.Query.to)"; if ($pk -notin 'CA', 'Intune' -or $to -notin 'EntraDynamic', 'EpsAssigned') { return New-EpsWebError 400 'package: CA or Intune; to: EntraDynamic or EpsAssigned' }
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId $pk -Need Operator -Target 'Targeting|plan|switch') { return $no }
            New-EpsWebResponse -Body (Get-EpsPageCacheBody -ConnectionString $c.Ctx.ConnectionString -Package $pk -Version "$($c.Ctx.Version)" -SwitchTo $to) } }
        # 2.1.161 review N1: what the switch window waits on while a read of the policies runs - only that state (one small read), never the whole list again
        @{ Method = 'GET'; Pattern = '^/api/targeting/links/state$'; Summary = 'When the policies (Intune objects) of one package were last read from the tenant, whether that read went well, and whether a read of them runs now.'; Body = 'package: CA or Intune'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $pk = "$($c.Query.package)"; if ($pk -notin 'CA', 'Intune') { return New-EpsWebError 400 'package: CA or Intune' }
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId $pk -Need Viewer -Target "Targeting|links|$pk") { return $no }
            New-EpsWebResponse -Body (Get-EpsTgtLinksState -ConnectionString $c.Ctx.ConnectionString -Package $pk) } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/groups/export$'; Summary = 'The groups of one package as a CSV file, with the same filters as the page.'; Body = 'package; quick; q'; Public = $false
           Role = 'Reader'; Action = 'targeting.groups.export'; Handler = { param($c, $m)
            $pk = "$($c.Query.package)"; if ($pk -notmatch '^[A-Za-z0-9_-]{1,40}$') { return New-EpsWebError 400 'package: the package' }
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId $pk -Need Viewer -Target "Targeting|groups|$pk") { return $no }
            $rows = @(Get-EpsWebTgtGroupRows -Context $c -PackageId $pk -Quick "$($c.Query.quick)" -Search "$($c.Query.q)" -Sync (Get-EpsWebTgtSync -ConnectionString $c.Ctx.ConnectionString) | ForEach-Object {
                [pscustomobject]@{ Group = $_.name; Purpose = $_.purpose; Lifecycle = $_.lifecycle; Target = $_.target; Role = $_.role; FilledBy = $(switch ("$($_.filledBy)") { 'entra' { 'Entra dynamic' } 'hand' { 'By hand' } default { 'EPS-assigned' } }); UsedBy = (@($_.uses | Where-Object { $_ } | ForEach-Object { "$($_.text)$(if ($_.off) { ' (off)' })" }) -join '; ')
                    Dimensions = (@(if ($_.dims -is [System.Collections.IDictionary]) { foreach ($p in $_.dims.GetEnumerator()) { "$($p.Key)=$($p.Value)" } } elseif ($_.dims) { foreach ($p in $_.dims.PSObject.Properties) { "$($p.Name)=$($p.Value)" } }) -join '; '); UsedByCa = $_.usedByCa; UsedByIntune = $_.usedByIntune
                    Expected = $_.expected; Actual = $_.actual; MembersMatch = $_.parity; Unmanaged = [bool]$_.unmanaged; Prefix = $_.prefix; TargetPrefix = $_.targetPrefix; ObjectId = $_.objectId } })
            New-EpsWebTableFile -Context $c -Rows $rows -Columns @('Group', 'Purpose', 'Lifecycle', 'Target', 'Role', 'FilledBy', 'Dimensions', 'UsedBy', 'UsedByCa', 'UsedByIntune', 'Expected', 'Actual', 'MembersMatch', 'Unmanaged', 'Prefix', 'TargetPrefix', 'ObjectId') `
                -FileName "eps-targeting-$($pk.ToLowerInvariant())-groups" -Sheet "$pk groups" -Audit @{ Target = "Targeting|groups|$pk"; After = @{ rows = $rows.Count } } } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/groups/(?<oid>[0-9a-fA-F-]{36})$'; Summary = 'One targeting group: its row, rule, other group, links (used by) and whether its members match.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $x = Invoke-EpsWebTgt 'Get-EpsTgtGroup' @{ ConnectionString = $c.Ctx.ConnectionString; ObjectId = $m.oid }
            if (-not $x.Ready) { return New-EpsWebResponse -Body @{ ready = $false; group = $null; links = @() } }
            if (-not $x.Value) { return New-EpsWebError 404 'no such group in the last sync' }
            $g = Get-EpsWebTgtField $x.Value 'Group'; if (-not $g) { $g = $x.Value }
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId "$(Get-EpsWebTgtField $g 'packageId')" -Need Viewer -GroupObjectId $m.oid) { return $no }
            New-EpsWebResponse -Body ([ordered]@{ ready = $true; group = @(ConvertTo-EpsWebTgtList @($g))[0]; links = @(ConvertTo-EpsWebTgtList (Get-EpsWebTgtField $x.Value 'Links') 'Links')
                rule = (Get-EpsWebTgtField $x.Value 'Rule'); generatedRule = (Get-EpsWebTgtField $x.Value 'GeneratedRule'); twin = $($tw0 = Get-EpsWebTgtField $g 'twin'; if ($tw0) { @(ConvertTo-EpsWebTgtList @($tw0))[0] } else { Get-EpsWebTgtField $x.Value 'Twin' }); parityHistory = @(Get-EpsWebTgtField $x.Value 'ParityHistory')
                myRole = (Get-EpsWebTgtPackageRole -Context $c -PackageId "$(Get-EpsWebTgtField $g 'packageId')" -GroupObjectId $m.oid) }) } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/groups/(?<oid>[0-9a-fA-F-]{36})/members$'; Summary = 'The members of one group, each marked expected, unmanaged or missing.'; Body = 'view: all, expected, unmanaged or missing; q; page; pageSize'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId "$($c.Query.package)" -Need Viewer -GroupObjectId $m.oid) { return $no }
            $pg = Get-EpsWebPaging $c.Query
            # 2.1.96 B-M7: a group larger than CORE's bounded evaluation (it gives no member state there anyway) is paged IN SQL -
            # one page of the stored member list, the search in SQL - never the whole list read into the one request thread
            $cs0 = $c.Ctx.ConnectionString; $gid = [guid]$m.oid
            $cnt = [int](Invoke-EpsSql -ConnectionString $cs0 -Scalar -Parameters @{ g = $gid } -Query 'SELECT COUNT(*) FROM eps.TgtMemberSnap WHERE GroupObjectId = @g')
            $lim = if ($script:EpsTgtWebScopeMax) { [int]$script:EpsTgtWebScopeMax } else { 5000 }
            if ($cnt -gt $lim -and "$($c.Query.view)" -notin 'expected', 'unmanaged', 'missing') {
                $sq = "$($c.Query.q)".Trim(); $p = @{ g = $gid; q = $(if ($sq) { '%' + $sq.Replace('[', '[[]').Replace('%', '[%]').Replace('_', '[_]') + '%' } else { '' }); k = $pg.Skip; n = $pg.Size }
                $wh = "WHERE GroupObjectId = @g AND (@q = N'' OR DisplayName LIKE @q OR CONVERT(NVARCHAR(36), MemberId) LIKE @q)"
                $dyn = "$(Invoke-EpsSql -ConnectionString $cs0 -Scalar -Parameters @{ g = $gid } -Query 'SELECT GroupType FROM eps.TgtGroupSnap WHERE ObjectId = @g')" -eq 'Dynamic'
                $tot = if ($sq) { [int](Invoke-EpsSql -ConnectionString $cs0 -Scalar -Parameters $p -Query "SELECT COUNT(*) FROM eps.TgtMemberSnap $wh") } else { $cnt }
                $pr = @(foreach ($r in @(Invoke-EpsSql -ConnectionString $cs0 -Parameters $p -Query "SELECT CONVERT(NVARCHAR(36), MemberId) AS Id, DisplayName, MemberType, SeenAtUtc FROM eps.TgtMemberSnap $wh ORDER BY DisplayName, MemberId OFFSET @k ROWS FETCH NEXT @n ROWS ONLY")) {
                    [ordered]@{ id = "$($r.Id)"; displayName = "$(if ($r.DisplayName -is [string]) { $r.DisplayName })"; type = "$($r.MemberType)"; state = $null; addedBy = $(if ($dyn) { 'rule' } else { '' }); seenAtUtc = $r.SeenAtUtc } })
                return New-EpsWebResponse -Body ([ordered]@{ ready = $true; total = $tot; readAtUtc = $null; paged = 'sql'; note = "A group of more than $lim members: no member state here (the counts and parity are the engine's)."; rows = @($pr) })
            }
            # CORE answers the stored member list; the view (a member state) and the search are applied here, then the page
            $x = Invoke-EpsWebTgt 'Get-EpsTgtMembers' @{ ConnectionString = $c.Ctx.ConnectionString; ObjectId = $m.oid }
            $rows = @(ConvertTo-EpsWebTgtFilter (ConvertTo-EpsWebTgtList $x.Value) -View "$($c.Query.view)" -Search "$($c.Query.q)")
            $total = Get-EpsWebTgtField $x.Value 'Total'
            if ($null -eq $total) { $total = $rows.Count; $rows = @($rows | Select-Object -Skip $pg.Skip -First $pg.Size) }
            New-EpsWebResponse -Body ([ordered]@{ ready = $x.Ready; total = [int]$total; readAtUtc = (Get-EpsWebTgtField $x.Value 'ReadAtUtc'); rows = @($rows) }) } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/groups/(?<oid>[0-9a-fA-F-]{36})/members/export$'; Summary = 'The members of one group as a CSV file (personal data: audited).'; Body = 'view; q'; Public = $false
           Role = 'Reader'; Action = 'targeting.members.export'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId "$($c.Query.package)" -Need Viewer -GroupObjectId $m.oid -Target "Targeting|members|$($m.oid)") { return $no }
            # 2.1.96 B-H1: over 20,000 members = the engine's export job (the in-request cap)
            $cnt = [int](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters @{ g = [guid]$m.oid } -Query 'SELECT COUNT(*) FROM eps.TgtMemberSnap WHERE GroupObjectId = @g')
            if ($cnt -gt (Get-EpsWebExportCap $c)) { return New-EpsWebExportTooBig -Context $c -Rows $cnt -Target "Targeting|members|$($m.oid)" }
            $x = Invoke-EpsWebTgt 'Get-EpsTgtMembers' @{ ConnectionString = $c.Ctx.ConnectionString; ObjectId = $m.oid }
            $rows = @(ConvertTo-EpsWebTgtFilter (ConvertTo-EpsWebTgtList $x.Value) -View "$($c.Query.view)" -Search "$($c.Query.q)" | ForEach-Object { [pscustomobject]@{ Name = $_.displayName; Type = $_.type; State = $_.state; AddedBy = $_.addedBy; Id = $_.id } })
            New-EpsWebTableFile -Context $c -Rows $rows -Columns @('Name', 'Type', 'State', 'AddedBy', 'Id') -FileName "eps-targeting-members-$($m.oid.Substring(0, 8))" -Sheet 'Members' `
                -Audit @{ Target = "Targeting|members|$($m.oid)"; After = @{ rows = $rows.Count } } } }
        # 2.1.111 TGT-THREE-CONTROLS-1: "Compare twins" - the Dynamic group and its Assigned twin member by member (the stored lists)
        @{ Method = 'GET'; Pattern = '^/api/targeting/groups/(?<oid>[0-9a-fA-F-]{36})/compare$'; Summary = 'Compare an Entra dynamic group with its EPS-assigned group, member by member: who is only in the Entra dynamic group and who is only in the EPS-assigned group.'; Body = 'package; with (optional): another group of the same definition to compare with'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId "$($c.Query.package)" -Need Viewer -GroupObjectId $m.oid) { return $no }
            $x = Invoke-EpsWebTgt 'Get-EpsTgtTwinCompare' $(if ("$($c.Query.with)") { @{ ConnectionString = $c.Ctx.ConnectionString; GroupObjectId = $m.oid; WithObjectId = "$($c.Query.with)" } } else { @{ ConnectionString = $c.Ctx.ConnectionString; GroupObjectId = $m.oid } })
            if (-not $x.Ready) { return New-EpsWebResponse -Body @{ ready = $false; ok = $false } }
            $v = $x.Value
            New-EpsWebResponse -Body ([ordered]@{ ready = $true; ok = [bool]$v.Ok; reason = "$($v.Reason)"; dynamic = $v.Dynamic; assigned = $v.Assigned; same = $v.Same; gap = $v.Gap; readAtUtc = $v.ReadAtUtc; stale = @($v.Stale); bothEmpty = [bool]$v.BothEmpty
                onlyDynamic = @($v.OnlyDynamic); onlyAssigned = @($v.OnlyAssigned) }) } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/groups/(?<oid>[0-9a-fA-F-]{36})/compare/export$'; Summary = 'The comparison of an Entra dynamic group with its EPS-assigned group as a CSV or Excel file (personal data: audited).'; Body = 'format: csv or xlsx; with (optional): another group of the same definition'; Public = $false
           Role = 'Reader'; Action = 'targeting.compare.export'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId "$($c.Query.package)" -Need Viewer -GroupObjectId $m.oid -Target "Targeting|compare|$($m.oid)") { return $no }
            $old = [bool]"$($c.Query.with)"; $v = (Invoke-EpsWebTgt 'Get-EpsTgtTwinCompare' $(if ($old) { @{ ConnectionString = $c.Ctx.ConnectionString; GroupObjectId = $m.oid; WithObjectId = "$($c.Query.with)" } } else { @{ ConnectionString = $c.Ctx.ConnectionString; GroupObjectId = $m.oid } })).Value
            if (-not $v -or -not $v.Ok) { return New-EpsWebError 409 "$(if ($v) { $v.Reason } else { 'not available' })" }
            $rows = @(@($v.OnlyDynamic | ForEach-Object { [pscustomobject]@{ Where = "only in $($v.Dynamic.name)$(if (-not $old) { ' (Dynamic)' })"; Name = $_.name; Type = $_.type; Id = $_.id } }) + @($v.OnlyAssigned | ForEach-Object { [pscustomobject]@{ Where = "only in $($v.Assigned.name)$(if (-not $old) { ' (Assigned)' })"; Name = $_.name; Type = $_.type; Id = $_.id } }))
            New-EpsWebTableFile -Context $c -Rows $rows -Columns @('Where', 'Name', 'Type', 'Id') -FileName "eps-targeting-compare-$($m.oid.Substring(0, 8))" -Sheet 'Compare the two groups' -Audit @{ Target = "Targeting|compare|$($m.oid)"; After = @{ rows = $rows.Count } } } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/groups/(?<oid>[0-9a-fA-F-]{36})/history$'; Summary = 'The membership history of one group: who was added or removed, when, by what and why.'; Body = 'page; pageSize'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId "$($c.Query.package)" -Need Viewer -GroupObjectId $m.oid) { return $no }
            $pg = Get-EpsWebPaging $c.Query
            $x = Invoke-EpsWebTgt 'Get-EpsTgtHistory' @{ ConnectionString = $c.Ctx.ConnectionString; ObjectId = $m.oid; Page = $pg.Page; PageSize = $pg.Size }
            $rows = ConvertTo-EpsWebTgtList $x.Value; $total = Get-EpsWebTgtField $x.Value 'Total'
            if ($null -eq $total) { $total = $rows.Count; $rows = @($rows | Select-Object -Skip $pg.Skip -First $pg.Size) }
            New-EpsWebResponse -Body ([ordered]@{ ready = $x.Ready; total = [int]$total; rows = @($rows) }) } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/trace$'; Summary = 'Why a user or device is in scope: its groups, the dimension values that put it there and the policies and Intune objects they reach.'; Body = 'object: a user principal name, a device name or an object id'; Public = $false
           Role = 'Reader'; Mark = 'targeting.trace.view'; Handler = { param($c, $m)
            $o = "$($c.Query.object)".Trim(); if ($o.Length -lt 2 -or $o.Length -gt 256) { return New-EpsWebError 400 'object: a user principal name, a device name or an object id' }
            $x = Invoke-EpsWebTgt 'Get-EpsTgtTrace' @{ ConnectionString = $c.Ctx.ConnectionString; Object = $o; Identity = "$($c.Caller.identity)"; ObjectId = "$($c.Caller.objectId)"; AppRole = "$($c.Role)" }
            if (-not $x.Ready) { return New-EpsWebResponse -Body @{ ready = $false; found = $false } }
            if (-not $x.Value) { return New-EpsWebResponse -Body @{ ready = $true; found = $false } }
            New-EpsWebResponse -Body ([ordered]@{ ready = $true; found = $true; object = (Get-EpsWebTgtField $x.Value 'Object'); steps = @(ConvertTo-EpsWebTgtList (Get-EpsWebTgtField $x.Value 'Steps') 'Steps')
                intune = @(ConvertTo-EpsWebTgtList (Get-EpsWebTgtField $x.Value 'Intune') 'Intune') }) } }   # 2.1.116 item 18
        @{ Method = 'GET'; Pattern = '^/api/targeting/unmanaged$'; Summary = 'The groups whose name does not follow a package''s naming: listed only, never touched.'; Body = 'package (optional)'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $pk = "$($c.Query.package)"; if ($pk -and $pk -notmatch '^[A-Za-z0-9_-]{1,40}$') { return New-EpsWebError 400 'package: the package' }
            if ($pk -and ($no = Test-EpsWebTgtNeed -Context $c -PackageId $pk -Need Viewer)) { return $no }
            $x = Invoke-EpsWebTgt 'Get-EpsTgtUnmanaged' @{ ConnectionString = $c.Ctx.ConnectionString; Package = $(if ($pk) { $pk }) }
            # 2.1.110 TGT-UNUSED-DELETE-1: + the groups deleted from this page (Restore for 30 days)
            $dg = Invoke-EpsWebTgt 'Get-EpsTgtDeletedGroups' @{ ConnectionString = $c.Ctx.ConnectionString }
            New-EpsWebResponse -Body ([ordered]@{ ready = $x.Ready; rows = @(Select-EpsWebTgtVisibleRows -Context $c -Rows @(ConvertTo-EpsWebTgtList $x.Value)); deleted = @(if ($dg.Ready) { Select-EpsWebTgtVisibleRows -Context $c -Rows @(ConvertTo-EpsWebTgtList $dg.Value) }) }) } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/ca$'; Summary = 'Each Conditional Access policy with its guidance, lifecycle, linked groups, targeting check, break-glass check and whether its members match.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId 'CA' -Need Viewer) { return $no }
            # 2.1.116 PERF-TGT-LISTS-1: the built rows kept by the data stamp (Get-EpsWebTgtCached)
            $x = Get-EpsWebTgtCached -Key 'ca' -Stamp (Get-EpsWebTgtDataStamp -ConnectionString $c.Ctx.ConnectionString) -Build {
                $x0 = Invoke-EpsWebTgt 'Get-EpsTgtCaView' @{ ConnectionString = $c.Ctx.ConnectionString }
                @{ Ready = $x0.Ready; Rows = @(Add-EpsWebTgtLinkInfo -ConnectionString $c.Ctx.ConnectionString -Rows @(ConvertTo-EpsWebTgtList $x0.Value) -LinkProp 'linked') } }
            $rows = @($x.Rows)
            # CA-MOVE-ACTION-1 (2.1.110): whether EPS fills the Assigned groups - the policy row's "Move to its EPS group ..." shows only when on
            $fills = [bool](Invoke-EpsWebTgt 'Get-EpsTgtFillsGroups' @{ ConnectionString = $c.Ctx.ConnectionString }).Value
            New-EpsWebResponse -Body ([ordered]@{ ready = $x.Ready; sync = (Get-EpsWebTgtSync -ConnectionString $c.Ctx.ConnectionString); myRole = (Get-EpsWebTgtPackageRole -Context $c -PackageId 'CA'); epsFillsGroups = $fills; chosen = (Get-EpsWebTgtChosen -ConnectionString $c.Ctx.ConnectionString); rows = $rows }) } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/ca/export$'; Summary = 'The Conditional Access targeting view as a CSV file.'; Public = $false
           Role = 'Reader'; Action = 'targeting.ca.export'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId 'CA' -Need Viewer -Target 'Targeting|ca') { return $no }
            $rows = @(ConvertTo-EpsWebTgtList (Invoke-EpsWebTgt 'Get-EpsTgtCaView' @{ ConnectionString = $c.Ctx.ConnectionString }).Value | ForEach-Object {
                [pscustomobject]@{ Number = $_.number; Policy = $_.name; State = $_.state; Guidance = $_.guidance; GuidanceSource = $_.guidanceSource; Lifecycle = $_.lifecycle
                    Include = (@($_.linked | Where-Object { $_.role -eq 'Include' } | ForEach-Object { $_.name }) -join '; '); Exclude = (@($_.linked | Where-Object { $_.role -eq 'Exclude' } | ForEach-Object { $_.name }) -join '; ')
                    TargetingCheck = $_.targetingCheck; BreakGlass = $_.breakGlass; MembersMatch = $_.parity; PolicyId = $_.policyId } })
            New-EpsWebTableFile -Context $c -Rows $rows -Columns @('Number', 'Policy', 'State', 'Guidance', 'GuidanceSource', 'Lifecycle', 'Include', 'Exclude', 'TargetingCheck', 'BreakGlass', 'MembersMatch', 'PolicyId') `
                -FileName 'eps-targeting-ca' -Sheet 'CA targeting' -Audit @{ Target = 'Targeting|ca'; After = @{ rows = $rows.Count } } } }
        @{ Method = 'PUT'; Pattern = '^/api/targeting/ca/(?<pid>[0-9a-fA-F-]{36})/guidance$'; Summary = 'Override the implementation guidance of one Conditional Access policy (Minimum, Recommended or Optional), or go back to the default.'; Body = 'guidance: Minimum, Recommended, Optional or empty = the default; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.ca.guidance'; NeedsReason = $true
           Precheck = { param($c, $m) if ("$($c.Body.guidance)" -notin '', 'Minimum', 'Recommended', 'Optional') { return New-EpsWebResponse -Status 400 -Body @{ error = 'guidance: Minimum, Recommended, Optional or empty (the default)' } -Audit @{ Target = "Targeting|guidance|$($m.pid)"; Outcome = 'refused'; OutcomeText = 'bad guidance' } }; Test-EpsWebTgtNeed -Context $c -PackageId 'CA' -Need Manager -Target "Targeting|guidance|$($m.pid)" }
           Handler = { param($c, $m)
            if ("$($c.Body.guidance)" -notin '', 'Minimum', 'Recommended', 'Optional') { return New-EpsWebResponse -Status 400 -Body @{ error = 'guidance: Minimum, Recommended, Optional or empty (the default)' } -Audit @{ Target = "Targeting|guidance|$($m.pid)"; Outcome = 'refused'; OutcomeText = 'bad guidance' } }
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId 'CA' -Need Manager -Target "Targeting|guidance|$($m.pid)") { return $no }
            # contract: the override is the journaled setting Targeting.CaGuidance.<policyId> (eps.Setting + eps.ConfigChange)
            $k = "Targeting.CaGuidance.$($m.pid.ToLowerInvariant())"
            $s = Save-EpsSetting -ConnectionString $c.Ctx.ConnectionString -Entry @{ key = $k; group = 'Targeting' } -Value "$($c.Body.guidance)" -Actor $c.Caller.identity -Source 'gui'
            New-EpsWebResponse -Body @{ ok = $true; text = $(if ("$($c.Body.guidance)") { "The guidance is now $($c.Body.guidance) (your choice). The page shows it after the next targeting sync." } else { 'The guidance is back to the default from the grant controls.' }) } -Audit @{ Target = "Targeting|guidance|$($m.pid)"; Before = @{ value = $s.Before }; After = @{ value = "$($c.Body.guidance)" } } } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/ca/switch$'; Summary = 'Switch a Conditional Access policy from a group to its other group in the same slot - Dynamic to Assigned, or back - after the preview.'; Body = 'policyId; groupObjectId: the group in the slot now; twinObjectId: its other group of the other type (Dynamic or Assigned); expected: from the preview; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.ca.switch'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'caswitch' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'caswitch' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/ca/undo-switch$'; Summary = 'Roll back a switch of a Conditional Access policy: only the slot it changed, and only while it still holds what was written.'; Body = 'policyId; changeId; expected; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.ca.rollback'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'carollback' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'carollback' -Match $m } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/intune$'; Summary = 'Every assignable Intune object with its assignments, filters, intent, lifecycle, targeting check and whether its members match.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId 'Intune' -Need Viewer) { return $no }
            # 2.1.116 PERF-TGT-LISTS-1: the built view (rows, parts, filters) kept by the data stamp (Get-EpsWebTgtCached)
            $v = Get-EpsWebTgtCached -Key 'intune' -Stamp (Get-EpsWebTgtDataStamp -ConnectionString $c.Ctx.ConnectionString) -Build {
                $x = Invoke-EpsWebTgt 'Get-EpsTgtIntuneView' @{ ConnectionString = $c.Ctx.ConnectionString }
                @{ Ready = $x.Ready; Readable = $(if ($x.Ready -and $null -ne (Get-EpsWebTgtField $x.Value 'Readable')) { [bool](Get-EpsWebTgtField $x.Value 'Readable') } else { $x.Ready }); Reason = (Get-EpsWebTgtField $x.Value 'Reason'); Defaults = [int](Get-EpsWebTgtField $x.Value 'microsoftDefaults')
                   Parts = @(ConvertTo-EpsWebTgtList (Get-EpsWebTgtField $x.Value 'Parts') 'Parts'); Filters = @(ConvertTo-EpsWebTgtList (Get-EpsWebTgtField $x.Value 'Filters') 'Filters')
                   Rows = @(Add-EpsWebTgtLinkInfo -ConnectionString $c.Ctx.ConnectionString -Rows @(ConvertTo-EpsWebTgtList $x.Value) -LinkProp 'assignments') } }
            New-EpsWebResponse -Body ([ordered]@{ ready = $v.Ready; readable = $v.Readable; reason = $v.Reason
                parts = @($v.Parts); filters = @($v.Filters)
                sync = (Get-EpsWebTgtSync -ConnectionString $c.Ctx.ConnectionString); myRole = (Get-EpsWebTgtPackageRole -Context $c -PackageId 'Intune')
                # 2.1.111 CA-USE-EPS-GROUPS-1 (Intune): "Use EPS groups ..." needs EPS fills groups on
                epsFillsGroups = [bool](Invoke-EpsWebTgt 'Get-EpsTgtFillsGroups' @{ ConnectionString = $c.Ctx.ConnectionString }).Value
                chosen = (Get-EpsWebTgtChosen -ConnectionString $c.Ctx.ConnectionString -Package 'Intune')
                microsoftDefaults = [int]$v.Defaults   # 2.1.146: how many Microsoft defaults are left out
                rows = @($v.Rows) }) } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/intune/export$'; Summary = 'The Intune targeting view as a CSV file.'; Public = $false
           Role = 'Reader'; Action = 'targeting.intune.export'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId 'Intune' -Need Viewer -Target 'Targeting|intune') { return $no }
            $rows = @(ConvertTo-EpsWebTgtList (Invoke-EpsWebTgt 'Get-EpsTgtIntuneView' @{ ConnectionString = $c.Ctx.ConnectionString }).Value | ForEach-Object {
                [pscustomobject]@{ Name = $_.name; Type = $_.objectType; Platform = $_.platform; Lifecycle = $_.lifecycle; TargetingCheck = $_.targetingCheck; MembersMatch = $_.parity
                    Assignments = (@($_.assignments | ForEach-Object { "$($_.role) $($_.groupName)$(if ($_.filter) { " (filter $($_.filter))" })$(if ($_.intent) { " [$($_.intent)]" })" }) -join '; '); LastModified = $_.lastModified; ObjectId = $_.objectId } })
            New-EpsWebTableFile -Context $c -Rows $rows -Columns @('Name', 'Type', 'Platform', 'Lifecycle', 'Assignments', 'TargetingCheck', 'MembersMatch', 'LastModified', 'ObjectId') `
                -FileName 'eps-targeting-intune' -Sheet 'Intune targeting' -Audit @{ Target = 'Targeting|intune'; After = @{ rows = $rows.Count } } } }
        # 2.1.152 AUTHREG-1 (owner 2026-12-18 "i popose we add a menu item for Authentication Registration, where we can add our settings"):
        # the page (read), Read the tenant (a read in the engine) and Apply EPS settings (a SuperAdmin's signed request: a prepared change
        # that waits for its per-change write grant of Policy.ReadWrite.AuthenticationMethod)
        @{ Method = 'GET'; Pattern = '^/api/authreg$'; Summary = 'Authentication registration: the tenant against the passkey design, the checks, the rollout and the preview of the picked steps. Changes nothing.'; Body = 'picked (optional): item keys, comma separated; aaGuids (optional): the AAGUIDs, comma separated; confirm (optional): the switch''s named confirm; wave (optional): a tag value; group (optional): one registration group''s people; missingPage, peoplePage, syncedPage (optional): the page of each list in a large tenant'; Public = $false
           Role = 'Reader'; Mark = 'authreg.view'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId 'CA' -Need Viewer -Target 'AuthRegistration') { return $no }
            $pk = @("$($c.Query.picked)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[a-z0-9-]{1,40}$' })
            $aa = @("$($c.Query.aaGuids)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' } | Select-Object -First 50)
            $x = Invoke-EpsWebTgt 'Get-EpsArWebView' @{ ConnectionString = $c.Ctx.ConnectionString; Picked = $pk; AaGuids = $aa; Confirm = "$("$($c.Query.confirm)" -replace '[^a-z0-9 -]', '')"; Wave = "$("$($c.Query.wave)" -replace '[^A-Za-z0-9 _.-]', '')"
                Group = $(if ("$($c.Query.group)" -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { "$($c.Query.group)" } else { '' }); MissingPage = "$("$($c.Query.missingPage)" -replace '[^0-9]', '')"; PeoplePage = "$("$($c.Query.peoplePage)" -replace '[^0-9]', '')"; SyncedPage = "$("$($c.Query.syncedPage)" -replace '[^0-9]', '')" }
            if (-not $x.Ready) { return New-EpsWebResponse -Status 409 -Body @{ error = 'Authentication registration is not available in this version yet.' } }
            # 2.1.161 (Invardia's ruling B, 2026-12-20): the state of the Move to passkeys card, the first on this page (Pro; null when the
            # feature is off or the person may not read it) - the same answer as Home's line, in this page's one read
            $v = $x.Value; $pkm = if (Get-Command Get-EpsPkmHomeStatus -ErrorAction SilentlyContinue) { Get-EpsPkmHomeStatus -Context $c } else { $null }
            if ($null -eq $pkm) { <# nothing added: the answer stays as it was #> } elseif ($v -is [System.Collections.IDictionary]) { $v['passkeyMove'] = $pkm } elseif ($v) { $v | Add-Member -NotePropertyName passkeyMove -NotePropertyValue $pkm -Force }
            New-EpsWebResponse -Body $v } }
        @{ Method = 'POST'; Pattern = '^/api/authreg/check$'; Summary = 'Read the tenant for Authentication registration: passkey settings, campaign, strengths and the passkeys of the registration groups. Changes nothing.'; Body = 'reason (optional)'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'authreg.check'; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'archeck' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'archeck' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/authreg/deploy$'; Summary = 'Apply the picked steps of the passkey design: new objects and targets only, one-per-tenant settings as previewed; waits for its write grant.'; Body = 'items: item keys; aaGuids: the AAGUIDs of the allowed keys; expected: each one-per-tenant object as the preview read it (key:hash); confirm: the switch''s named confirm; undoOf: the switch a way back puts back; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'authreg.deploy'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'ardeploy' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'ardeploy' -Match $m } }
        # 2.1.153 AUTHREG-WAVES-1 (owner 2026-12-18 "i woud like to have a way to support nudging in waves controllin the registration"): the waves
        # and the registration-based groups (read), a wave saved (EPS's own row), started / ended (a SuperAdmin's signed request: the people and the
        # nudge group, then ONE prepared campaign change that waits for its write grant), registration-based groups made (new groups only)
        @{ Method = 'GET'; Pattern = '^/api/authreg/waves$'; Summary = 'Registration waves: each wave with who registered and who is missing, and the registration-based groups with the policies that use them. Changes nothing.'; Body = 'wave (optional): the wave to list the people of; page (optional): the page of that list in a large tenant'; Public = $false
           Role = 'Reader'; Mark = 'authreg.view'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId 'CA' -Need Viewer -Target 'AuthRegistration') { return $no }
            $x = Invoke-EpsWebTgt 'Get-EpsArwWebView' @{ ConnectionString = $c.Ctx.ConnectionString; WaveId = "$("$($c.Query.wave)" -replace '[^0-9]', '')"; Page = "$("$($c.Query.page)" -replace '[^0-9]', '')" }
            if (-not $x.Ready) { return New-EpsWebResponse -Status 409 -Body @{ error = 'Registration waves are not available in this version yet.' } }
            New-EpsWebResponse -Body $x.Value } }
        @{ Method = 'POST'; Pattern = '^/api/authreg/waves$'; Summary = 'Save a registration wave: its mode, who it asks, a start date and a deadline. Nothing in the tenant changes.'; Body = 'waveId (to change one not started); name; mode: Automatic | Manual | Pilot; selectBy + selectValue; groupIds; pilotRing; startAt; deadline; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'authreg.wave.save'; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'arwsave' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'arwsave' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/authreg/waves/start$'; Summary = 'Start a registration wave: its people and groups, then one campaign change that waits for its write grant.'; Body = 'waveId; turnOn (optional, a running wave): true prepares the change that turns the registration campaign on; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'authreg.wave.start'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'arwstart' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'arwstart' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/authreg/waves/end$'; Summary = 'End a registration wave: its groups leave the campaign by one change that waits for its write grant.'; Body = 'waveId; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'authreg.wave.end'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'arwend' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'arwend' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/authreg/help$'; Summary = 'Back to MFA: take one person who lost the phone out of the registration-based groups, until a new passkey is registered.'; Body = 'person: the sign-in name or object id; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'authreg.help'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'arwhelp' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'arwhelp' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/authreg/reggroups/create$'; Summary = 'Create the registration-based groups of a persona: the people with an active passkey. No policy changes.'; Body = 'persona; kinds: PasskeyDeviceBound, PasskeySynced; scopeKind: wave | group; scopeId; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'authreg.reggroup.create'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'arwgroups' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'arwgroups' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/intune/assign$'; Summary = 'Assign one or more Intune objects to a group (merged with their assignments, filter and intent kept), after the preview.'; Body = 'objectIds; groupObjectId; slot: Include or Exclude; filterId or newFilter; filterMode; intent; expected; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.intune.assign'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'intuneassign' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'intuneassign' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/intune/switch$'; Summary = 'Switch an Intune assignment from an Entra dynamic group to its EPS-assigned group, the filter kept, after the preview.'; Body = 'objectId; groupObjectId; twinObjectId; expected; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.intune.switch'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'intuneswitch' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'intuneswitch' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/intune/undo-switch$'; Summary = 'Roll back a switch of an Intune assignment: only what was changed, and only while it still holds what was written.'; Body = 'objectId; changeId; expected; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.intune.rollback'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'intunerollback' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'intunerollback' -Match $m } }
        # review M: an Intune write is made only under a write right granted for that ONE change (owner item 34) - a SuperAdmin
        # records the grant (after the right was given to the engine for it); the prepared change then runs
        @{ Method = 'POST'; Pattern = '^/api/targeting/intune/grant$'; Summary = 'Record the Intune write grant of one prepared link or switch (for a limited time), so it can be applied.'; Body = 'switchId: the prepared change; right (optional): its Intune write right; minutes: 5 to 240 (default 60; at most 60 for DeviceManagementScripts.ReadWrite.All); reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.intune.grant'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'intunegrant' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'intunegrant' -Match $m } }
        # 2.1.152 INTUNE-BASELINE-1 (owner 2026-12-18): the optional [INV] Intune baseline - the view and plan (read), Check the tenant (a read
        # in the engine), and the deploy (a SuperAdmin's signed request: a prepared change that waits for its per-change Intune write grants)
        @{ Method = 'GET'; Pattern = '^/api/intune/baseline$'; Summary = 'The optional [INV] Intune baseline: its policies, what the last check read, and the plan of the picked policies (create, skip or blocked). Changes nothing.'; Body = 'picked (optional): policy keys, comma separated (default: the core policies)'; Public = $false
           Role = 'Reader'; Mark = 'intune.baseline.view'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId 'Intune' -Need Viewer -Target 'IntuneBaseline') { return $no }
            $pk = @("$($c.Query.picked)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[a-z0-9-]{1,40}$' })
            $x = Invoke-EpsWebTgt 'Get-EpsIbWebView' @{ ConnectionString = $c.Ctx.ConnectionString; Picked = $pk }
            if (-not $x.Ready) { return New-EpsWebResponse -Status 409 -Body @{ error = 'The Intune baseline is not available in this version yet.' } }
            New-EpsWebResponse -Body $x.Value } }
        @{ Method = 'POST'; Pattern = '^/api/intune/baseline/check$'; Summary = 'Check the tenant for the Intune baseline: reads the [INV] objects there, the tenant settings it needs and the values resolved at deploy. Changes nothing in the tenant.'; Body = 'reason (optional)'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'intune.baseline.check'; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'ibcheck' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'ibcheck' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/intune/baseline/deploy$'; Summary = 'Deploy the picked [INV] Intune baseline policies: creates only [INV] objects that are not there, never changes another object; waits for its Intune write grants.'; Body = 'policies: [{ key; groups: group object ids (none = unassigned) }]; featureUpdateVersion (optional); reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'intune.baseline.deploy'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'ibdeploy' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'ibdeploy' -Match $m } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/plan$'; Summary = 'The preview of a targeting change: the people and devices that gain or lose each policy or Intune object, and the checks. Changes nothing.'; Body = 'action: switch, rollback, assign, members or proposal; and that change''s fields. migrate and moveback: plans = policy:group,group;policy:group looks at up to 25 policies at once'; Public = $false
           Role = 'Reader'; Mark = 'targeting.plan.view'; Handler = { param($c, $m)
            # 2.1.103: + delete, pause, rename (GROUPS-MENU-1, TARGETING-PREFIX-MIGRATE) and the move's twins, migrate, rollback (MOVE-OFF-DYNAMIC-1)
            # 2.1.111: + moveback (CA-USE-EPS-GROUPS-1), intunestage and intuneunassign (INTUNE-STAGES-1)
            $a = "$($c.Query.action)"; if ($a -notin 'switch', 'rollback', 'assign', 'members', 'proposal', 'release', 'releasemany', 'create', 'definition', 'package', 'delete', 'pause', 'rename', 'movetwins', 'migrate', 'moveback', 'intunestage', 'intuneunassign', 'unlinkeddelete', 'restore', 'standardname') { return New-EpsWebError 400 'action: switch, rollback, assign, members, proposal, release, releasemany, create, definition, package, delete, pause, rename, movetwins, migrate, moveback, intunestage, intuneunassign, unlinkeddelete, restore or standardname' }
            $pk = "$($c.Query.package)"; if ($pk -and $pk -notmatch '^[A-Za-z0-9_-]{1,40}$') { return New-EpsWebError 400 'package: the package' }
            # 2.1.103: a plan of many groups (groupObjectIds) needs Operator in EVERY group's package(s); else the package / the one group
            $gl = @("$($c.Query.groupObjectIds)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' })   # every one of them, never only the first ones
            # 2.1.159: plans = policyId:group,group;policyId:group - the switch window asks for many policies in one request; the same right for every group
            $many = [System.Collections.Generic.List[object]]::new()
            if ("$($c.Query.plans)") {
                $gx = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
                foreach ($one in @("$($c.Query.plans)" -split ';' | Where-Object { $_ })) { $hp = $one -split ':', 2; $hg = @("$($hp[1])" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }); if ($hp[0] -notmatch $gx -or -not $hg.Count -or @($hg | Where-Object { $_ -notmatch $gx }).Count) { return New-EpsWebError 400 'plans: policy:group,group;policy:group (ids)' }; $many.Add(@{ PolicyId = $hp[0]; Groups = $hg }) }
                if ($a -notin 'migrate', 'moveback' -or -not $many.Count -or $many.Count -gt 25) { return New-EpsWebError 400 'plans: 1 to 25 policies, for migrate and moveback' }
                $gl = @($many | ForEach-Object { $_.Groups } | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
            }
            # 2.1.159: package= never stands for what is asked about: the target, a definition, a stored change and every group count with their OWN package too (an
            # Operator of one package saw the names in a plan of the other)
            $own = Get-EpsWebTgtPlanPackages -Context $c -Action $a -Query $c.Query; if ($null -eq $own) { return New-EpsWebError 503 'what this plan is about could not be read just now - try again' }
            $gl = @(@($gl) + @("$($c.Query.groupObjectId)", "$($c.Query.twinObjectId)" | Where-Object { $_ -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' }) | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
            foreach ($p0 in @(@($pk) + @($own) | Where-Object { $_ } | Select-Object -Unique)) { if ($no = Test-EpsWebTgtNeed -Context $c -PackageId $p0 -Need Operator -Target "Targeting|plan|$a") { return $no } }
            foreach ($g0 in $gl) { if ($no = Test-EpsWebTgtNeed -Context $c -PackageId $pk -Need Operator -GroupObjectId $g0 -Target "Targeting|plan|$a") { return $no } }
            if (-not $gl.Count -and -not $pk -and -not @($own).Count -and ($no = Test-EpsWebTgtNeed -Context $c -PackageId '' -Need Operator -Target "Targeting|plan|$a")) { return $no }
            $q = @{}; foreach ($k in @($c.Query.Keys)) { if ("$k" -match '^[A-Za-z]{1,40}$') { $q["$k"] = "$($c.Query[$k])" } }
            # the GUI's preview (the bridge); WRITE's Get-EpsTgtPlan is the membership engine's own pure plan, not this
            $view = { param($p) [ordered]@{ ready = $true; ok = [bool](Get-EpsWebTgtField $p 'Ok'); moved = [bool](Get-EpsWebTgtField $p 'Moved'); reason = (Get-EpsWebTgtField $p 'Reason'); summary = (Get-EpsWebTgtField $p 'Summary'); expected = (Get-EpsWebTgtField $p 'Expected')
                allowed = (Get-EpsWebTgtField $p 'Allowed'); checks = @(ConvertTo-EpsWebTgtList (Get-EpsWebTgtField $p 'Checks') 'Checks'); people = @(ConvertTo-EpsWebTgtList (Get-EpsWebTgtField $p 'People') 'People')
                objects = @(ConvertTo-EpsWebTgtList (Get-EpsWebTgtField $p 'Objects') 'Objects'); before = (Get-EpsWebTgtField $p 'Before'); after = (Get-EpsWebTgtField $p 'After'); dryRun = (Get-EpsWebTgtField $p 'DryRun'); needsSecondApprover = (Get-EpsWebTgtField $p 'NeedsSecondApprover')
                confirmText = (Get-EpsWebTgtField $p 'ConfirmText'); newName = (Get-EpsWebTgtField $p 'NewName'); needs = (Get-EpsWebTgtField $p 'Needs')
                # 2.1.133 CA-SWITCH-SCOPE-1: Use EPS groups / Use Entra dynamic groups - the users in scope now and after, and who differs
                scope = (Get-EpsWebTgtField $p 'Scope')
                # 2.1.146 DEPLOY-READY-1: the prefix, the group type and the groups a new Intune assignment needs
                deploy = (Get-EpsWebTgtField $p 'Deploy') } }
            if ($many.Count) {
                $x = Invoke-EpsWebTgt 'Get-EpsTgtPlanPreviews' @{ ConnectionString = $c.Ctx.ConnectionString; Action = $a; Plans = $many.ToArray(); Query = $q; Identity = "$($c.Caller.identity)"; ObjectId = "$($c.Caller.objectId)"; AppRole = "$($c.Role)" }
                if (-not $x.Ready) { return New-EpsWebResponse -Body @{ ready = $false; ok = $false; reason = 'The preview is not available in this version yet.' } }
                $all = [ordered]@{}; foreach ($k in @($x.Value.Keys)) { $all[$k] = & $view $x.Value[$k] }
                return New-EpsWebResponse -Body ([ordered]@{ ready = $true; ok = $true; plans = $all })
            }
            $x = Invoke-EpsWebTgt 'Get-EpsTgtPlanPreview' @{ ConnectionString = $c.Ctx.ConnectionString; Action = $a; PackageId = $(if ($pk) { $pk }); Query = $q; Identity = "$($c.Caller.identity)"; ObjectId = "$($c.Caller.objectId)"; AppRole = "$($c.Role)" }
            if (-not $x.Ready) { return New-EpsWebResponse -Body @{ ready = $false; ok = $false; reason = 'The preview is not available in this version yet.' } }
            New-EpsWebResponse -Body (& $view $x.Value) } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/members$'; Summary = 'Add or remove members of one Manual targeting group, after the preview.'; Body = 'package; groupObjectId; add, remove: user principal names or device ids; until: an optional end date (yyyy-MM-dd) for the members added; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.members'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'members' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'members' -Match $m } }
        # ---- 2.1.138 PILOT-MEMBERS-1 (owner 2026-12-15: "build the one pilot members dialog"): what the dialog shows and its preview (one
        # read, SQL only), and the change of one EPS pilot group (the dialog sends one per group)
        @{ Method = 'GET'; Pattern = '^/api/targeting/pilot$'; Summary = 'Pilot members: who the Pilot tag brings into each EPS pilot group and who was added by hand; with add or remove the preview of that change.'; Body = 'policyIds, groupIds: comma lists (1 to 200 together); add: user|end date, comma separated; remove: object ids; fromTag: true = also fill a group filled by hand from the tag'; Public = $false
           Role = 'Reader'; Mark = 'targeting.plan.view'; Handler = { param($c, $m)
            $gx = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'; $cut = { param($v) @("$v" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique) }
            $pl0 = @(& $cut $c.Query.policyIds); $gl0 = @(& $cut $c.Query.groupIds); $rl0 = @(& $cut $c.Query['remove']); $al0 = @(& $cut $c.Query['add'])   # by index: without the value .add and .remove are the dictionary's own methods
            if (-not ($pl0.Count + $gl0.Count) -or ($pl0.Count + $gl0.Count) -gt 200) { return New-EpsWebError 400 'policyIds / groupIds: 1 to 200 policies or groups' }
            if (@(@($pl0) + @($gl0) + @($rl0) | Where-Object { $_ -notmatch $gx }).Count) { return New-EpsWebError 400 'policyIds, groupIds, remove: object ids' }
            if (($al0.Count + $rl0.Count) -gt 500) { return New-EpsWebError 400 'add / remove: at most 500 people' }
            if ($pl0.Count) { if ($no = Test-EpsWebTgtNeed -Context $c -PackageId 'CA' -Need Viewer -Target 'Targeting|pilot') { return $no } }
            foreach ($g0 in $gl0) { if ($no = Test-EpsWebTgtNeed -Context $c -PackageId '' -Need Viewer -GroupObjectId $g0 -Target 'Targeting|pilot') { return $no } }
            $ad0 = @($al0 | ForEach-Object { $h = $_ -split '\|', 2; @{ User = $h[0]; Until = $(if ($h.Count -gt 1) { $h[1] } else { '' }) } })
            $x = Invoke-EpsWebTgt 'Get-EpsTgtPilotView' @{ ConnectionString = $c.Ctx.ConnectionString; PolicyIds = $pl0; GroupIds = $gl0; Add = $ad0; Remove = $rl0; FromTag = ("$($c.Query.fromTag)" -eq 'true'); Identity = "$($c.Caller.identity)"; ObjectId = "$($c.Caller.objectId)"; AppRole = "$($c.Role)" }
            if (-not $x.Ready) { return New-EpsWebResponse -Body @{ ready = $false; groups = @(); leftOut = @() } }
            New-EpsWebResponse -Body ([ordered]@{ ready = $true; fills = [bool]$x.Value.Fills; groups = @($x.Value.Groups); leftOut = @($x.Value.LeftOut) }) } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/pilot$'; Summary = 'Pilot members: add or remove people by hand in one EPS pilot group (each with an optional end date), after the preview. People the Pilot tag brings in stay.'; Body = 'groupObjectId: the EPS pilot group; add: list of { user, until }; remove: object ids; fromTag: true = also fill a group filled by hand from the tag; expected: from the preview; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.members'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'pilotmembers' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'pilotmembers' -Match $m } }
        # ---- 2.1.99 (owner 2026-12-07: "we need to be able to create the groups thrugh eps" / "where i define as he design defines" /
        # "the logic must be configrable like with a configurator ..." / "where is the confiurator for custom packages" / "i feel i am
        # missing options to configure the groups also here as a super admin"): every group of every package, the definitions
        # editor with its configurator, group create and custom packages. Reads: the snapshot and the content (SQL); changes: signed
        # requests the ENGINE applies (Principle 0).
        @{ Method = 'GET'; Pattern = '^/api/targeting/groups/all$'; Summary = 'Every targeting group of every package you may see in one list, with its package, other group, mode and expected and actual members.'; Body = 'quick; q'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $sync = Get-EpsWebTgtSync -ConnectionString $c.Ctx.ConnectionString
            $roles = [ordered]@{}; $rows = [System.Collections.Generic.List[object]]::new()
            foreach ($pk0 in @(Get-EpsWebTgtPackageIds -Context $c)) {
                $r0 = Get-EpsWebTgtPackageRole -Context $c -PackageId $pk0; if ($r0 -eq 'None') { continue }
                $roles[$pk0] = $r0
                foreach ($x0 in @(Get-EpsWebTgtGroupRows -Context $c -PackageId $pk0 -Quick "$($c.Query.quick)" -Search "$($c.Query.q)" -Sync $sync)) { $rows.Add($x0) }
            }
            New-EpsWebResponse -Body ([ordered]@{ ready = [bool](Get-Command Get-EpsTgtGroups -ErrorAction SilentlyContinue); sync = $sync; roles = $roles; chosen = (Get-EpsWebTgtChosen -ConnectionString $c.Ctx.ConnectionString); total = $rows.Count; rows = @($rows) }) } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/definitions$'; Summary = 'The group definitions of one package (what each group is for, its dimensions, conditions and group types), searched and paged, with what the configurator offers.'; Body = 'package; q; page; pageSize'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $pk = "$($c.Query.package)"; if ($pk -notmatch '^[A-Za-z0-9_-]{1,40}$') { return New-EpsWebError 400 'package: the package' }
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId $pk -Need Viewer) { return $no }
            $pg = Get-EpsWebPaging $c.Query
            $x = Invoke-EpsWebTgt 'Get-EpsTgtDefinitionRows' @{ ConnectionString = $c.Ctx.ConnectionString; Package = $pk; Search = "$($c.Query.q)"; Page = $pg.Page; PageSize = $pg.Size }
            $ct = Invoke-EpsWebTgt 'Get-EpsTgtContent' @{ ConnectionString = $c.Ctx.ConnectionString }
            $meta = if ($ct.Ready -and $ct.Value) { (Invoke-EpsWebTgt 'Get-EpsTgtConfiguratorMeta' @{ Content = $ct.Value; Package = $pk }).Value }
            New-EpsWebResponse -Body ([ordered]@{ ready = $x.Ready; package = $pk; myRole = (Get-EpsWebTgtPackageRole -Context $c -PackageId $pk); total = [int](Get-EpsWebTgtField $x.Value 'Total'); rows = @(ConvertTo-EpsWebTgtList $x.Value); meta = $meta }) } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/definitions/(?<id>[A-Za-z0-9][A-Za-z0-9_.\-]{0,199})$'; Summary = 'One group definition for the editor: its fields, version, groups, the configurator''s choices and its names and rule.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $x = Invoke-EpsWebTgt 'Get-EpsTgtDefinitionDetail' @{ ConnectionString = $c.Ctx.ConnectionString; DefinitionId = $m.id }
            if (-not $x.Ready) { return New-EpsWebResponse -Body @{ ready = $false } }
            if (-not $x.Value) { return New-EpsWebError 404 'no such definition' }
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId "$($x.Value.packageId)" -Need Viewer) { return $no }
            $v = $x.Value
            New-EpsWebResponse -Body ([ordered]@{ ready = $true; definition = $v.definition; packageId = $v.packageId; version = $v.version; shipped = $v.shipped; customerEdited = $v.customerEdited; groups = @($v.groups); meta = $v.meta; preview = $v.preview
                myRole = (Get-EpsWebTgtPackageRole -Context $c -PackageId "$($v.packageId)") }) } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/configurator$'; Summary = 'The configurator''s live answer for a definition as you edit it: its checks, the group names, the Entra dynamic rule and Entra Policy Suite''s expected members (bounded). Changes nothing.'; Body = 'package; definition (JSON); mode: new, edit or duplicate; from'; Public = $false
           Role = 'Reader'; Mark = 'targeting.plan.view'; Handler = { param($c, $m)
            $pk = "$($c.Query.package)"; if ($pk -notmatch '^[A-Za-z0-9_-]{1,40}$') { return New-EpsWebError 400 'package: the package' }
            $dj = "$($c.Query.definition)"; if (-not $dj -or $dj.Length -gt 32000) { return New-EpsWebError 400 'definition: the definition as JSON (at most 32 KB)' }
            $md = if ("$($c.Query.mode)" -in 'new', 'edit', 'duplicate') { "$($c.Query.mode)" } else { 'new' }
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId $pk -Need Operator -Target "Targeting|configurator|$pk") { return $no }
            $x = Invoke-EpsWebTgt 'Get-EpsTgtDefinitionSavePlan' @{ ConnectionString = $c.Ctx.ConnectionString; PackageId = $pk; DefinitionJson = $dj; Mode = $md; From = "$($c.Query.from)" }
            if (-not $x.Ready) { return New-EpsWebResponse -Body @{ ready = $false; ok = $false; reasons = @('The configurator is not available in this version yet.') } }
            $p = $x.Value; $pv = $p.Preview
            New-EpsWebResponse -Body ([ordered]@{ ready = $true; ok = [bool]$p.Ok; reasons = @($p.Reasons); id = "$($p.Id)"; version = $p.Version; names = (Get-EpsWebTgtField $pv 'names'); rule = (Get-EpsWebTgtField $pv 'rule'); ruleClass = (Get-EpsWebTgtField $pv 'ruleClass'); ruleLength = (Get-EpsWebTgtField $pv 'ruleLength')
                expected = (Get-EpsWebTgtField $pv 'expected'); expectedNote = (Get-EpsWebTgtField $pv 'expectedNote'); expectedReason = (Get-EpsWebTgtField $pv 'expectedReason'); total = (Get-EpsWebTgtField $pv 'total'); sample = @(Get-EpsWebTgtField $pv 'sample' | Where-Object { $_ }); nameChanged = [bool]$p.NameChanged; groups = @($p.Groups | ForEach-Object { [ordered]@{ name = "$($_.Name)"; groupType = "$($_.GroupType)" } }) }) } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/definitions$'; Summary = 'Save a group definition - new, changed (a shipped one becomes your edit, kept by every update) or a copy - after its preview. Nothing in the tenant changes.'; Body = 'package; mode: new, edit or duplicate; definition; from (duplicate); version (edit); reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.definition.save'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'defsave' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'defsave' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/definitions/(?<id>[A-Za-z0-9][A-Za-z0-9_.\-]{0,199})/remove$'; Summary = 'Remove a group definition that has no group (it is switched off; an update never brings it back).'; Body = 'package; version; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.definition.remove'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'defremove' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'defremove' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/groups/create$'; Summary = 'Create a definition''s Entra dynamic group, its EPS-assigned group (an EPS-assigned group) or both in the tenant, with the description EPS:<definition>, after the preview.'; Body = 'package; definitionId; types: Dynamic and / or Assigned; expected: from the preview; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.group.create'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'groupcreate' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'groupcreate' -Match $m } }
        # ---- 2.1.103 GROUPS-MENU-1 (owner 2026-12-05: "i need gui to deploy, manage, delete, pau, etc" / "multi select"): delete and
        # pause / resume, many groups at once - each after its plan (GET /api/targeting/plan), a signed request the ENGINE applies
        @{ Method = 'POST'; Pattern = '^/api/targeting/groups/delete$'; Summary = 'Delete groups Entra Policy Suite made (refused while a policy or Intune object uses one), after the plan and the typed confirmation.'; Body = 'groupObjectIds; confirm: the group''s name (several: delete <n> groups); expected: from the plan; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.group.delete'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'groupdelete' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'groupdelete' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/groups/pause$'; Summary = 'Pause or resume groups: an Entra dynamic group''s rule processing, or Entra Policy Suite filling an EPS-assigned group, after the plan.'; Body = 'groupObjectIds; state: Paused or On; move (true: only groups no policy uses any more); expected: from the plan; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.group.pause'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'grouppause' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'grouppause' -Match $m } }
        # 2.1.110 TGT-UNUSED-DELETE-1 (owner 2026-12-09: "multiselect delete group option if it is not used anymore" / "unmanaged not
        # linked, can be deleted") and TGT-USED-IS-MANAGED-1 ("Rename to the standard name" - optional, never automatic)
        @{ Method = 'POST'; Pattern = '^/api/targeting/groups/delete-unlinked$'; Summary = 'Delete unmanaged groups nothing uses (no Conditional Access policy, no Intune assignment), after the plan and the typed confirmation. Each group is saved first and can be restored for 30 days.'; Body = 'groupObjectIds; confirm: the group''s name (several: the words the plan shows); expected: from the plan; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.group.deleteunlinked'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'unlinkeddelete' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'unlinkeddelete' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/deleted/(?<id>\d{1,9})/restore$'; Summary = 'Restore a group deleted from "Not linked - can be deleted" (within 30 days): made again with its name, description, type, rule and members.'; Body = 'expected: from the plan; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.group.restore'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'grouprestore' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'grouprestore' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/groups/standard-name$'; Summary = 'Rename one group whose name does not follow its package to the standard name (the plan names it; the same object id, so no policy changes).'; Body = 'groupObjectId; newName (optional: your own standard name); expected: from the plan; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.group.standardname'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'groupstdname' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'groupstdname' -Match $m } }
        # TARGETING-PREFIX-MIGRATE (owner 2026-12-06: "i want to mirate from entra-ca- to eps-entra-ca-"): the rename preview's names APPLIED
        @{ Method = 'POST'; Pattern = '^/api/targeting/packages/(?<pkg>[A-Za-z0-9_-]{1,40})/rename$'; Summary = 'Rename a package''s groups to the target name prefix, one at a time with a read back, stopping at the first failure, after the plan.'; Body = 'groupObjectIds (none = every group the plan can rename); expected: from the plan; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.group.rename'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'grouprename' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'grouprename' -Match $m } }
        # MOVE-OFF-DYNAMIC-1 (owner 2026-12-07: "we need to build the groups; verify the memberships matches current and then migrate the
        # ca policies + intune settings to the new groups and then turn off the old entra groups (pause them)"): the four clicked steps
        @{ Method = 'GET'; Pattern = '^/api/targeting/move$'; Summary = 'The move from Entra dynamic groups to the EPS-assigned groups Entra Policy Suite fills: per Entra dynamic group its other group, the verify, its policies and the step it is at.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $x = Invoke-EpsWebTgt 'Get-EpsTgtMoveRows' @{ ConnectionString = $c.Ctx.ConnectionString }
            if (-not $x.Ready) { return New-EpsWebResponse -Body @{ ready = $false; rows = @() } }
            $vis = @{}; foreach ($pk0 in @(Get-EpsWebTgtPackageIds -Context $c)) { if ((Get-EpsWebTgtPackageRole -Context $c -PackageId $pk0) -ne 'None') { $vis[$pk0] = $true } }
            $rows = @(ConvertTo-EpsWebTgtList $x.Value | Where-Object { $vis["$($_.packageId)"] })
            New-EpsWebResponse -Body ([ordered]@{ ready = $true; sync = (Get-EpsWebTgtSync -ConnectionString $c.Ctx.ConnectionString); total = $rows.Count; rows = @($rows) }) } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/move/verify$'; Summary = 'Verify step: the engine reads each Entra dynamic group''s members now and compares them with the members Entra Policy Suite works out; nothing in the tenant changes.'; Body = 'groupObjectIds; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.move.verify'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'moveverify' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'moveverify' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/move/accept$'; Summary = 'Verify step: accept the differences the verify found for one Entra dynamic group, so it is ready to move; nothing in the tenant changes.'; Body = 'groupObjectId; expected: the differences from the verify; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.move.accept'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'moveaccept' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'moveaccept' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/move/accept-picks$'; Summary = 'Accept the people added by hand to one EPS-assigned group as its difference from the Entra dynamic group; a switch of the whole package still stops on any difference.'; Body = 'groupObjectId: the EPS-assigned group; expected: the people from the plan; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.move.accept'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'movepicks' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'movepicks' -Match $m } }
        # 2.1.162 CA-MOVE-1 (DESIGN 24.4 / 24.8 step 3): Conditional Access > Move to EPS-assigned groups - the grid (SQL only, paged and filtered here), the move
        # (a server job: the engine moves 1-10 policies one at a time, the read-back decides) and its Roll back. The CA area (the CA package role, D-1)
        @{ Method = 'GET'; Pattern = '^/api/ca/move$'; Summary = 'The Conditional Access policies still on Entra dynamic groups, their groups now and after, and whether each can be moved to its EPS-assigned groups.'; Body = 'filter: ready or wait (none = all); q: a part of the name; page; pageSize (at most 100)'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId 'CA' -Need Viewer -Target 'Targeting|ca.move') { return $no }
            $pg = Get-EpsWebPaging $c.Query
            $x = Invoke-EpsWebTgt 'Get-EpsCaMoveGrid' @{ ConnectionString = $c.Ctx.ConnectionString; Filter = $(if ("$($c.Query.filter)" -in 'ready', 'wait') { "$($c.Query.filter)" } else { '' }); Search = "$($c.Query.q)"; Page = $pg.Page; PageSize = [math]::Min(100, $pg.Size) }
            if (-not $x.Ready) { return New-EpsWebResponse -Body @{ ready = $false; rows = @() } }
            $v = $x.Value; $v.ready = $true
            $v.canMove = [bool](-not (Test-EpsWebTgtNeed -Context $c -PackageId 'CA' -Need Manager) -and "$($c.Role)" -in 'Admin', 'SuperAdmin')
            New-EpsWebResponse -Body $v } }
        @{ Method = 'POST'; Pattern = '^/api/ca/move$'; Summary = 'Move 1 to 10 Conditional Access policies to their EPS-assigned groups, one at a time, each compared exactly, backed up and read back.'; Body = 'policies: list of { id, expected } (from the grid); reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.move.migrate'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'camove' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'camove' -Match $m } }
        # 2.1.162 INTUNE-MOVE-1 (DESIGN 24.4 / 24.8 step 5): Intune > Move to EPS-assigned groups - the grid (SQL only, paged and filtered here), the move (a server
        # job: 1-10 objects one at a time, the read-back decides), its Roll back, and a bulk assign / unassign of more than 10 objects. The Intune area (the Intune
        # package role): the Intune admin moves, never the SuperAdmin only, and nothing here changes a group or its members
        @{ Method = 'GET'; Pattern = '^/api/intune/move$'; Summary = 'The Intune objects still on Entra dynamic groups: assignments now and after, a lamp per pair, and whether each can be moved.'; Body = 'filter: ready or wait (none = all); q: a part of the name; ids: only these objects (at most 10); page; pageSize (at most 100)'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId 'Intune' -Need Viewer -Target 'Targeting|intune.move') { return $no }
            $pg = Get-EpsWebPaging $c.Query
            $x = Invoke-EpsWebTgt 'Get-EpsIntuneMoveGrid' @{ ConnectionString = $c.Ctx.ConnectionString; Filter = $(if ("$($c.Query.filter)" -in 'ready', 'wait') { "$($c.Query.filter)" } else { '' }); Search = "$($c.Query.q)"; Page = $pg.Page; PageSize = [math]::Min(100, $pg.Size); Ids = @("$($c.Query.ids)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            if (-not $x.Ready) { return New-EpsWebResponse -Body @{ ready = $false; rows = @() } }
            $v = $x.Value; $v.ready = $true
            $v.canMove = [bool](-not (Test-EpsWebTgtNeed -Context $c -PackageId 'Intune' -Need Manager) -and "$($c.Role)" -in 'Admin', 'SuperAdmin')
            New-EpsWebResponse -Body $v } }
        @{ Method = 'POST'; Pattern = '^/api/intune/move$'; Summary = 'Move 1 to 10 Intune objects to their EPS-assigned groups, one at a time, each compared exactly, backed up and read back.'; Body = 'objects: list of { id, expected } (from the grid); reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.move.migrate'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'intunemove' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'intunemove' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/intune/rollback$'; Summary = 'Roll back moved Intune objects to their Entra dynamic groups, per object or the last batch, each read back.'; Body = 'objectIds (1 to 10) or last: true; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.intune.rollback'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'intunemoverollback' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'intunemoverollback' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/intune/assign-batch$'; Summary = 'Assign or unassign a group on up to 100 Intune objects as a server job, one at a time, each backed up and read back.'; Body = 'objects: list of { id, expected }; groupObjectId; slot; filterId; filterMode; intent; removeGroupObjectIds; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.intune.assign'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'intuneassignbatch' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'intuneassignbatch' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/ca/rollback$'; Summary = 'Roll back moved Conditional Access policies to their Entra dynamic groups, per policy or the last batch, each read back.'; Body = 'policyIds (1 to 10) or last: true; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.ca.rollback'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'camoverollback' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'camoverollback' -Match $m } }
        # MEMBERS-PANEL-1 (DESIGN 24.11, owner 2026-12-20: "everywhere i must have an easy way to see members - i am in the blind here"): THE members panel of every
        # page - one group, or two side by side (who is missing / extra), who and why, searched, filtered and paged in SQL; /export = the same as Excel or CSV
        @{ Method = 'GET'; Pattern = '^/api/groups/members-view$'; Summary = 'The members of one group, or of two side by side with who is only in each, and why each member is in it.'; Body = 'ids: one or two group object ids (comma separated); view: all, missing, extra or both; q; page; pageSize'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m) Get-EpsWebMembersView -Context $c } }
        @{ Method = 'GET'; Pattern = '^/api/groups/members-view/export$'; Summary = 'The same members as a CSV or Excel file (personal data: audited).'; Body = 'ids; view; q; format: csv or xlsx'; Public = $false
           Role = 'Reader'; Action = 'targeting.members.export'; Handler = { param($c, $m) Get-EpsWebMembersView -Context $c -Export } }
        # 2.1.162 GROUP-PAIRS-1 (DESIGN 24.2 / 24.4 / 24.8 step 4): Groups > Group pairs - each old group and its EPS-assigned twin compared in SQL (the engine's last
        # compare), filtered and paged here; the export; and the end of a moved pair's watch. The groups admin's page: nothing here touches a policy
        @{ Method = 'GET'; Pattern = '^/api/groups/pairs$'; Summary = 'Each Entra dynamic group and its EPS-assigned twin: members of each, the difference, the lamp, used by and read at.'; Body = 'q; old; new; lamp (red, amber, grey, green); diff: yes or no; used: ca, intune, any or none; shadow: yes; read: stale; page; pageSize'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m) Get-EpsWebGroupPairs -Context $c } }
        @{ Method = 'GET'; Pattern = '^/api/groups/pairs/export$'; Summary = 'The same group pairs as a CSV or Excel file (audited).'; Body = 'the filters of the grid; format: csv or xlsx'; Public = $false
           Role = 'Reader'; Action = 'targeting.pairs.export'; Handler = { param($c, $m) Get-EpsWebGroupPairs -Context $c -Export } }
        @{ Method = 'POST'; Pattern = '^/api/groups/pairs/shadow/end$'; Summary = 'End the watch of one moved group pair now: its old group is no longer compared with its twin.'; Body = 'oldGroupId; newGroupId; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.pairs.shadow'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'shadowend' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'shadowend' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/links/read$'; Summary = 'Read the Conditional Access policies and their groups from the tenant again, unless read in the last 5 minutes or a read runs; Intune objects are not read on request.'; Body = 'package: CA or Intune; force: true = also when they were read a moment ago; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.sync.request'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'linksread' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'linksread' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/groups/prepare$'; Summary = 'Create the missing groups of one package in one go, of either type, also before a switch: each under the name shown; nothing uses them yet.'; Body = 'package: CA or Intune; groups: list of { definitionId, type: Dynamic or Assigned, name }; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.group.create'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'groupprepare' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'groupprepare' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/move/twins$'; Summary = 'Build step: create the EPS-assigned group of each Entra dynamic group (filled by Entra Policy Suite, used by nothing), after the plan.'; Body = 'groupObjectIds: the Entra dynamic groups; expected: from the plan; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.move.twins'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'movetwins' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'movetwins' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/move/migrate$'; Summary = 'Use the EPS-assigned groups in one Conditional Access policy or Intune object (per policy only): each dynamic group switched to its EPS-assigned group, backed up and read back.'; Body = 'groupObjectIds: the Entra dynamic groups; policyId: the policy or Intune object; targetKind: CA or Intune; expected: from the plan; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.move.migrate'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'movemigrate' -Match $m }; Handler = { param($c, $m) $mr = Invoke-EpsWebTgtChange -Context $c -Kind 'movemigrate' -Match $m
               if (Get-Command Start-EpsSignInWatchAfterMove -ErrorAction SilentlyContinue) { $mr = Start-EpsSignInWatchAfterMove -Context $c -Response $mr }   # SIGNIN-WATCH-1 "Watch it" after a move to EPS-assigned groups
               $mr } }
        # 2.1.111 CA-USE-EPS-GROUPS-1: "Use Entra dynamic groups ..." on ONE Conditional Access policy or Intune object
        @{ Method = 'POST'; Pattern = '^/api/targeting/move/back$'; Summary = 'Use the Entra dynamic groups again in one Conditional Access policy or Intune object: each EPS-assigned group in it switched back to its Entra dynamic group, one at a time, backed up and read back.'; Body = 'groupObjectIds: the Entra dynamic groups; policyId: the policy or Intune object; targetKind: CA or Intune; expected: from the plan; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.move.back'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'moveback' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'moveback' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/packages/custom$'; Summary = 'Make or change a custom package (Pro): name, purpose, prefix, naming template, the shared dimensions and their place in the name, allowed group types, who manages it and its second approver.'; Body = 'mode: new or edit; spec; contentVersion (edit); reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.package.custom'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'pkgsave' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'pkgsave' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/packages/(?<pkg>[A-Za-z0-9_-]{1,40})/remove$'; Summary = 'Remove a custom package that has no group and no definition.'; Body = 'reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.package.remove'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'pkgremove' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'pkgremove' -Match $m } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/dimensions$'; Summary = 'The dimensions of one package with their values, source attribute, condition and place in the name, and the open proposals.'; Body = 'package'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $pk = "$($c.Query.package)"; if ($pk -notmatch '^[A-Za-z0-9_-]{1,40}$') { return New-EpsWebError 400 'package: the package' }
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId $pk -Need Viewer) { return $no }
            $x = Invoke-EpsWebTgt 'Get-EpsTgtDimensions' @{ ConnectionString = $c.Ctx.ConnectionString; Package = $pk }
            New-EpsWebResponse -Body ([ordered]@{ ready = $x.Ready; package = $pk; myRole = (Get-EpsWebTgtPackageRole -Context $c -PackageId $pk); rows = @(ConvertTo-EpsWebTgtList $x.Value)
                proposals = @(ConvertTo-EpsWebTgtList (Invoke-EpsWebTgt 'Get-EpsTgtProposals' @{ ConnectionString = $c.Ctx.ConnectionString; PackageId = $pk }).Value) }) } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/proposals$'; Summary = 'Propose a dimension, value or naming change for a package: a SuperAdmin applies it after the impact preview.'; Body = 'package; kind: dimension, value or template; change; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.proposal.new'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'proposal' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'proposal' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/proposals/(?<id>\d{1,9})/approve$'; Summary = 'Approve a waiting targeting change (a proposal, or a change that needs a second approver): it is applied after its checks.'; Body = 'reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.proposal.approve'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'approve' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'approve' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/proposals/(?<id>\d{1,9})/reject$'; Summary = 'Reject a waiting targeting change: nothing is applied.'; Body = 'reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.proposal.reject'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'reject' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'reject' -Match $m } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/stops$'; Summary = 'The safety stops that hold membership writes, and why each fired.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $x = Invoke-EpsWebTgt 'Get-EpsTgtStopRows' @{ ConnectionString = $c.Ctx.ConnectionString }
            New-EpsWebResponse -Body ([ordered]@{ ready = $x.Ready; rows = @(Hide-EpsWebTgtStopPeople -Context $c -Rows @(Select-EpsWebTgtVisibleRows -Context $c -Rows @(ConvertTo-EpsWebTgtList $x.Value))) }) } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/stops/(?<id>\d{1,9})/release$'; Summary = 'Release a safety stop after its impact preview, so membership writes may continue.'; Body = 'expected: from the preview; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.stop.release'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'release' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'release' -Match $m } }
        # 2.1.111 GUARD-RELEASE-MANY-1 (owner 2026-12-09: "how can i release all guards in one go" / "i dont want to select 31 guards"):
        # several stops (at most 50 per request; the page sends a larger selection in parts of 50) after ONE impact preview; the
        # engine releases each exactly as the single release does (Clear-EpsTgtStop), audited per stop
        # NAME-ORDER-1 (owner 2026-12-17): who a policy's group is for first, then the policy number - the list old -> new, then one request per batch
        @{ Method = 'GET'; Pattern = '^/api/targeting/names/order$'; Summary = 'Read only: the pilot and exclusion groups Entra Policy Suite made with the policy number first in the name, each with its new name; back=1: the renamed ones with the name they had.'; Body = 'back: 1 = the way back'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId 'CA' -Need Viewer) { return $no }
            $x = Invoke-EpsWebTgt 'Get-EpsTgtOrderPlan' @{ ConnectionString = $c.Ctx.ConnectionString; Back = [switch]("$($c.Query.back)" -eq '1') }
            $v = $x.Value; New-EpsWebResponse -Body ([ordered]@{ ready = $x.Ready; total = @($v.Items).Count; rows = @($v.Items | ForEach-Object { [ordered]@{ objectId = $_.Id; name = $_.Name; newName = $_.NewName } }); left = @($v.Left | ForEach-Object { [ordered]@{ name = $_.Name; reason = $_.Reason } }); batches = @($v.Batches) }) } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/names/order$'; Summary = 'Rename one batch of that list in Microsoft Entra, by object id, each read back; members and policies stay as they are.'; Body = 'groupObjectIds: 1 to 25 groups; expected: both from one batch of the list; back: true = the way back; reason (optional)'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.group.rename'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'nameorder' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'nameorder' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/oldholds/release$'; Summary = 'Take out the people whose removal an older safety stop held before the update, as the Groups page names them.'; Body = 'expected: the list as the page showed it; reason (optional)'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.stop.release'; NeedsReason = $true
           Precheck = { param($c, $m)   # the list of the page, at the click; the engine checks it again
            $h = (Invoke-EpsWebTgt 'Get-EpsTgtOldHolds' @{ ConnectionString = $c.Ctx.ConnectionString }).Value; $pp = @($h.people | Where-Object { $_ })
            if (-not $pp.Count -or "$($c.Body.expected)" -ne "$((Invoke-EpsWebTgt 'Get-EpsTgtOldHoldsHash' @{ People = $pp }).Value)") { return New-EpsWebError 409 'the list changed since you opened the page - look at it again' } }
           Handler = { param($c, $m)
            $r = Approve-EpsTgtOldHolds -ConnectionString $c.Ctx.ConnectionString -Expected "$($c.Body.expected)" -Actor $c.Caller.identity
            if (-not $r.Ok) { return New-EpsWebResponse -Status 409 -Body @{ error = "Not done: $($r.Reason)." } -Audit @{ Target = 'Targeting|oldholds'; Outcome = 'refused'; OutcomeText = "$($r.Reason)" } }
            [void](Start-EpsTgtFillNow -ConnectionString $c.Ctx.ConnectionString -Actor $c.Caller.identity)
            New-EpsWebResponse -Body @{ ok = $true; text = "$($r.Count) $(if ($r.Count -eq 1) { 'person is' } else { 'people are' }) taken out of their groups now." } -Audit @{ Target = 'Targeting|oldholds'; After = @{ people = $r.Count } } } }
        # 2.1.150 review B3 (nothing changes in a tenant by itself after an update): EPS-assigned chosen while filling was STORED off - filling starts only
        # here, a SuperAdmin's signed request from the Groups page ("Start filling", the plan of the groups shown first); the member run goes on at once
        @{ Method = 'POST'; Pattern = '^/api/targeting/fills/start$'; Summary = 'Start filling the EPS-assigned groups where filling was switched off, after the groups and their members were shown.'; Body = 'reason (optional)'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.package.settings'; NeedsReason = $true
           Precheck = { param($c, $m) if ((Get-Command Get-EpsTgtFillsGroups -ErrorAction SilentlyContinue) -and (Get-EpsTgtFillsGroups -ConnectionString $c.Ctx.ConnectionString)) { return New-EpsWebError 409 'Entra Policy Suite fills these groups already' } }
           Handler = { param($c, $m) Invoke-EpsWebFillsStart -ConnectionString $c.Ctx.ConnectionString -Actor $c.Caller.identity } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/stops/release$'; Summary = 'Let several safety stops through once, after one impact preview (at most 50 per request).'; Body = 'stopIds: 1 to 50 stop ids; expected: from the preview; reason (optional)'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.stop.release'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'releasemany' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'releasemany' -Match $m } }
        # 2.1.103 GUARDS-NOT-SWITCHES-1 (e): every membership write is journaled and a run can be undone (Undo-EpsTgtMemberRun)
        @{ Method = 'POST'; Pattern = '^/api/targeting/runs/(?<id>[0-9a-fA-F-]{36})/undo$'; Summary = 'Undo the membership changes one targeting run wrote (the guard set holds).'; Body = 'reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.members.undo'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'membersundo' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'membersundo' -Match $m } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/packages/(?<pkg>[A-Za-z0-9_-]{1,40})/killswitch$'; Summary = 'Stop every membership write at once (package all = every package, the only value), or allow them again.'; Body = 'on: true or false; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.killswitch'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'killswitch' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'killswitch' -Match $m } }
        @{ Method = 'PUT'; Pattern = '^/api/targeting/packages/(?<pkg>[A-Za-z0-9_-]{1,40})/settings$'; Summary = 'Change a package''s settings: whether its Managers may create groups, and your own words in group names.'; Body = 'managersCreateGroups; nameTokens; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.package.settings'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'settings' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'settings' -Match $m } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/packages/(?<pkg>[A-Za-z0-9_-]{1,40})/access$'; Summary = 'Who may see, operate and manage a package, and who approves its changes as a second approver.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId $m.pkg -Need Viewer) { return $no }
            $x = Invoke-EpsWebTgt 'Get-EpsTgtPackageAccess' @{ ConnectionString = $c.Ctx.ConnectionString; PackageId = $m.pkg }
            New-EpsWebResponse -Body ([ordered]@{ ready = $x.Ready; package = $m.pkg; myRole = (Get-EpsWebTgtPackageRole -Context $c -PackageId $m.pkg)
                managers = @(ConvertTo-EpsWebTgtList (Get-EpsWebTgtField $x.Value 'Managers') 'Managers'); approvers = @(ConvertTo-EpsWebTgtList (Get-EpsWebTgtField $x.Value 'Approvers') 'Approvers')
                secondApprover = [bool](Get-EpsWebTgtField $x.Value 'SecondApprover'); warnings = @(Get-EpsWebTgtField $x.Value 'Warnings' | Where-Object { $_ }) }) } }
        # owner 2026-12-06 ("i want to mirate from entra-ca- to eps-entra-ca-"): READ ONLY - what a move to the target name prefix would
        # rename; applying renames comes in a later release (no Apply, no Action: nothing here changes a group)
        @{ Method = 'GET'; Pattern = '^/api/targeting/packages/(?<pkg>[A-Za-z0-9_-]{1,40})/rename-preview$'; Summary = 'Read only: the groups of a package that are not on its target name prefix, with the name each would get and whether that name is free and within the limits. Nothing is renamed.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId $m.pkg -Need Viewer) { return $no }
            $x = $null; $gone = $false
            try { $x = Invoke-EpsWebTgt 'Get-EpsTgtRenamePreview' @{ ConnectionString = $c.Ctx.ConnectionString; Package = $m.pkg } } catch { if ("$($_.Exception.Message)" -match 'does not exist') { $gone = $true } else { throw } }
            if ($gone) { return New-EpsWebError 404 'the package does not exist' }
            $v = $x.Value
            New-EpsWebResponse -Body ([ordered]@{ ready = $x.Ready; package = $m.pkg; targetPrefix = "$(Get-EpsWebTgtField $v 'targetPrefix')"; acceptedPrefixes = @(Get-EpsWebTgtField $v 'acceptedPrefixes' | Where-Object { $_ })
                total = [int](Get-EpsWebTgtField $v 'total'); renamable = [int](Get-EpsWebTgtField $v 'renamable'); note = 'A SuperAdmin renames them with Rename (2.1.103): the plan first, one group at a time, read back.'; rows = @(ConvertTo-EpsWebTgtList (Get-EpsWebTgtField $v 'rows') 'rows') }) } }
        # 2.1.96 B-M1: the package access dialog's picker - people and groups from the engine's directory store (eps.DirectoryObject,
        # what the engine read from Entra), each WITH its object id, so a role is given to that one object (never to a name)
        @{ Method = 'GET'; Pattern = '^/api/targeting/principals$'; Summary = 'People and groups to name in a package (picker): name, sign-in name and object id, from the directory the engine last read.'; Body = 'q (at least 2 characters); kind: user or group'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            # (a targeting read is a Reader GET by rule; the picker serves the access dialog - a SuperAdmin's - so it says so here)
            if ($c.Role -ne 'SuperAdmin') { return New-EpsWebError 403 'the picker serves Package access - a SuperAdmin names the people of a package' }
            $q = "$($c.Query.q)".Trim(); $k = "$($c.Query.kind)".ToLowerInvariant()
            if ($q.Length -lt 2 -or $q.Length -gt 100) { return New-EpsWebError 400 'q: at least 2 characters' }
            if ($k -and $k -notin 'user', 'group') { return New-EpsWebError 400 'kind: user or group' }
            $like = '%' + $q.Replace('[', '[[]').Replace('%', '[%]').Replace('_', '[_]') + '%'
            $rows = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ q = $like; k = $k } -Query "SELECT TOP (25) Kind, ObjectId, DisplayName, Principal FROM eps.DirectoryObject WHERE Kind IN (N'user', N'group') AND (@k = N'' OR Kind = @k) AND (DisplayName LIKE @q OR Principal LIKE @q OR Mail LIKE @q) ORDER BY Kind, DisplayName")
            # a name that several groups share is marked, so the dialog shows which is which
            $dup = @{}; foreach ($r in $rows) { $n = "$($r.Kind)|$("$($r.DisplayName)".ToLowerInvariant())"; $dup[$n] = 1 + [int]$dup[$n] }
            New-EpsWebResponse -Body @{ rows = @(foreach ($r in $rows) { [ordered]@{ kind = "$($r.Kind)"; objectId = "$($r.ObjectId)"; name = "$(if ($r.DisplayName -is [string]) { $r.DisplayName } else { $r.Principal })"
                principal = "$(if ($r.Principal -is [string] -and "$($r.Kind)" -eq 'user') { $r.Principal } elseif ($r.DisplayName -is [string]) { $r.DisplayName } else { $r.ObjectId })"; sameName = ($dup["$($r.Kind)|$("$($r.DisplayName)".ToLowerInvariant())"] -gt 1) } }) } } }
        @{ Method = 'PUT'; Pattern = '^/api/targeting/packages/(?<pkg>[A-Za-z0-9_-]{1,40})/access$'; Summary = 'Name the people and groups of a package with their role (Viewer, Operator, Manager) and its second approvers.'; Body = 'managers: [{ principal, objectId, kind: user or group, role }]; approvers; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'targeting.package.access'; NeedsReason = $true; Precheck = { param($c, $m) Test-EpsWebTgtChange -Context $c -Kind 'access' -Match $m }; Handler = { param($c, $m) Invoke-EpsWebTgtChange -Context $c -Kind 'access' -Match $m } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/reports$'; Summary = 'The targeting reports, each with its schedule and last result.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $x = Invoke-EpsWebTgt 'Get-EpsTgtReportList' @{ ConnectionString = $c.Ctx.ConnectionString; Identity = "$($c.Caller.identity)"; ObjectId = "$($c.Caller.objectId)"; AppRole = "$($c.Role)" }
            $have = @{}; foreach ($r in (ConvertTo-EpsWebTgtList $x.Value)) { $have["$($r.name)"] = $r }
            New-EpsWebResponse -Body ([ordered]@{ ready = $x.Ready; rows = @(foreach ($k in $script:EpsWebTgtReports.Keys) { $r = $have[$k]
                [ordered]@{ name = $k; title = $script:EpsWebTgtReports[$k]; schedule = $(if ($r) { $r.schedule }); lastRunUtc = $(if ($r) { $r.lastRunUtc }); flagged = $(if ($r) { $r.flagged }) } }) }) } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/reports/(?<name>[A-Za-z]{2,40})$'; Summary = 'One targeting report: each object it flags and why.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            if (-not $script:EpsWebTgtReports.Contains($m.name)) { return New-EpsWebError 404 'no such report' }
            $x = Invoke-EpsWebTgt 'Get-EpsTgtReportView' @{ ConnectionString = $c.Ctx.ConnectionString; Name = $m.name; Identity = "$($c.Caller.identity)"; ObjectId = "$($c.Caller.objectId)"; AppRole = "$($c.Role)" }
            if ($x.Ready -and (Get-EpsWebTgtField $x.Value 'Refused')) { return New-EpsWebError 403 "$(Get-EpsWebTgtField $x.Value 'Reason')" }
            New-EpsWebResponse -Body ([ordered]@{ ready = $x.Ready; name = $m.name; title = $script:EpsWebTgtReports[$m.name]; summary = (Get-EpsWebTgtField $x.Value 'Summary'); generatedUtc = (Get-EpsWebTgtField $x.Value 'GeneratedUtc'); rows = @(ConvertTo-EpsWebTgtList $x.Value) }) } }
        @{ Method = 'GET'; Pattern = '^/api/targeting/reports/(?<name>[A-Za-z]{2,40})/export$'; Summary = 'One targeting report as a CSV file.'; Public = $false
           Role = 'Reader'; Action = 'targeting.report.export'; Handler = { param($c, $m)
            if (-not $script:EpsWebTgtReports.Contains($m.name)) { return New-EpsWebError 404 'no such report' }
            $x = Invoke-EpsWebTgt 'Get-EpsTgtReportView' @{ ConnectionString = $c.Ctx.ConnectionString; Name = $m.name; Identity = "$($c.Caller.identity)"; ObjectId = "$($c.Caller.objectId)"; AppRole = "$($c.Role)" }
            if ($x.Ready -and (Get-EpsWebTgtField $x.Value 'Refused')) { return New-EpsWebResponse -Status 403 -Body @{ error = "$(Get-EpsWebTgtField $x.Value 'Reason')" } -Audit @{ Target = "Targeting|report|$($m.name)"; Outcome = 'refused'; OutcomeText = "$(Get-EpsWebTgtField $x.Value 'Reason')" } }
            $rows = @(ConvertTo-EpsWebTgtList $x.Value)
            $cols = @(if ($rows.Count) { $rows[0].PSObject.Properties.Name } else { 'name', 'why' })
            New-EpsWebTableFile -Context $c -Rows $rows -Columns $cols -FileName "eps-targeting-$($m.name.ToLowerInvariant())" -Sheet $m.name -Audit @{ Target = "Targeting|report|$($m.name)"; After = @{ rows = $rows.Count } } } }
        @{ Method = 'POST'; Pattern = '^/api/targeting/reports/(?<name>[A-Za-z]{2,40})/send$'; Summary = 'Send one targeting report by mail now, as its schedule does (reads only).'; Body = 'reason'; Public = $false
           # 2.1.94 wiring: made, kept and mailed by the ENGINE from the signed request (the Config run; WRITE's Invoke-EpsTgtReportRun)
           # - no job of its own to start; the caller needs Viewer in the report's package, at the click and in the engine
           Role = 'Admin'; Apply = 'Engine'; Action = 'targeting.report.send'; NeedsReason = $true
           Precheck = { param($c, $m)
            if (-not $script:EpsWebTgtReports.Contains($m.name)) { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such report' } -Audit @{ Target = "Targeting|report|$($m.name)"; Outcome = 'refused'; OutcomeText = 'unknown report' } }
            # review M: Send now respects TargetingReports.Enabled (off by default) - at the click and in the engine
            $off = (Invoke-EpsWebTgt 'Get-EpsTgtFeatureOff' @{ ConnectionString = $c.Ctx.ConnectionString; Key = 'TargetingReports.Enabled'; What = 'Sending a targeting report' }).Value
            if ($off) { return New-EpsWebResponse -Status 409 -Body @{ error = "$off" } -Audit @{ Target = "Targeting|report|$($m.name)"; Outcome = 'refused'; OutcomeText = "$off" } }
            Test-EpsWebTgtNeed -Context $c -PackageId $(if ($m.name -like 'Intune*') { 'Intune' } else { 'CA' }) -Need Viewer -Target "Targeting|report|$($m.name)" }
           Handler = { param($c, $m)
            if (-not $script:EpsWebTgtReports.Contains($m.name)) { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such report' } -Audit @{ Target = "Targeting|report|$($m.name)"; Outcome = 'refused'; OutcomeText = 'unknown report' } }
            if ($no = Test-EpsWebTgtNeed -Context $c -PackageId $(if ($m.name -like 'Intune*') { 'Intune' } else { 'CA' }) -Need Viewer -Target "Targeting|report|$($m.name)") { return $no }
            $x = Invoke-EpsWebTgt 'Send-EpsTgtReportNow' @{ ConnectionString = $c.Ctx.ConnectionString; Name = $m.name; Actor = "$($c.Caller.identity)"; ActorObjectId = "$($c.Caller.objectId)"; AppRole = "$($c.Role)" }
            if (-not $x.Ready) { return New-EpsWebResponse -Status 409 -Body @{ error = 'Not sent: the reports are not available in this version yet.' } -Audit @{ Target = "Targeting|report|$($m.name)"; Outcome = 'refused'; OutcomeText = 'Send-EpsTgtReportNow not loaded' } }
            if ("$(Get-EpsWebTgtField $x.Value 'Result')" -ne 'ok') { return New-EpsWebResponse -Status 409 -Body @{ error = "Not sent: $(Get-EpsWebTgtField $x.Value 'Reason')" } -Audit @{ Target = "Targeting|report|$($m.name)"; Outcome = 'refused'; OutcomeText = "$(Get-EpsWebTgtField $x.Value 'Reason')" } }
            New-EpsWebResponse -Body @{ ok = $true; text = "$(Get-EpsWebTgtField $x.Value 'Text')" } -Audit @{ Target = "Targeting|report|$($m.name)"; After = (Get-EpsWebTgtField $x.Value 'After') } } }
        @{ Method = 'GET'; Pattern = '^/api/capolicies/templates$'; Summary = 'The Conditional Access template library of this release (CA000-CA800), each template with its stages and its notes.'; Body = 'id: one template, with its body'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $cat = Get-EpsCaTemplateCatalog
            if ("$($c.Query.id)") { $t = $cat.ById["$($c.Query.id)".ToUpperInvariant()]; if (-not $t) { return New-EpsWebError 404 'no such template' }; return New-EpsWebResponse -Body @{ template = $t; refs = $cat.refs; stageState = $cat.stageState } }
            # CA-TEMPLATES: which templates are in the tenant already (a policy with its CA number, as last read)
            $inT = @{}; $inP = @{}; foreach ($x in @(Get-EpsCaExistingPolicies -ConnectionString $c.Ctx.ConnectionString | Where-Object { $_.own })) { if ($x.templateId) { $inT[$x.templateId] = @(@($inT[$x.templateId]) + "$($x.displayName)" | Where-Object { $_ }); $inP[$x.templateId] = @(@($inP[$x.templateId]) + [ordered]@{ id = $x.id; name = $x.displayName } | Where-Object { $_ }) } }
            # 2.1.148: a value only the customer can give is said here, on Templates - it is no step of a Set up. later = not deployed yet; choose = after the deploy
            $od = Get-EpsOnboardingDefaults
            $rows = @($cat.templates | ForEach-Object { [ordered]@{ id = $_.id; version = $_.version; name = $_.name; persona = $_.persona; breakGlassPolicy = [bool]$_.breakGlassPolicy; incomplete = [bool]$_.incomplete; notes = (@($_.gaps) -join '; '); later = "$($od.templatesComingLater[$_.id])"; choose = "$($od.templatesNeedingInput[$_.id])"
                    inTenant = $(if ($inT[$_.id]) { @($inT[$_.id]) -join ', ' } else { '' }); inTenantPolicies = @($inP[$_.id] | Where-Object { $_ }); allowedPasskeys = $(if (-not $_.breakGlassPolicy) { "$($_.allowedPasskeys)" } else { '' }); retire = $(if ($ri = Get-EpsCaRetireInfo -TemplateId "$($_.id)" -Catalog $cat) { $ri.text }); retireTo = $(if ($ri) { $ri.to }); retireMove = $(if ($ri) { $ri.move }) } })
            # TEMPLATES-TRIAGE-1 (owner 2026-12-20; DESIGN 24.8 step 2): one Status per row, joined with what the Updates view knows -
            # one call for the page. The updates are read only; a failed read leaves them out (the page still lists the templates).
            $upd = try { Get-EpsCaTemplateUpdates -ConnectionString $c.Ctx.ConnectionString -Catalog $cat } catch { $null }
            $st = Add-EpsCaTemplateStatus -Rows $rows -Updates $upd
            New-EpsWebResponse -Body @{ library = $cat.library; stages = @($cat.stages); refs = $cat.refs
                method = "$(Get-EpsSetting -ConnectionString $c.Ctx.ConnectionString -Name 'CA.GroupTargetingMethod' -Default '')"
                namesChosen = [bool](Get-EpsNameRoot -ConnectionString $c.Ctx.ConnectionString).Chosen; groupType = "$(Get-EpsSetting -ConnectionString $c.Ctx.ConnectionString -Name 'CA.GroupType' -Default '')".Trim()   # 2.1.146
                newCount = $st.New; updateCount = $st.Updates; updatesPending = $st.UpdatesPending; updatesKnown = [bool]($upd -and $upd.Recorded)
                rows = @($rows) } } }
        @{ Method = 'POST'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/adopt$'; Summary = 'Adopt a Conditional Access policy as it is: Entra Policy Suite records it (its body becomes the baseline). Nothing in the tenant changes.'; Body = 'expected: the review hash as you saw it; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.policy.adopt'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaPolicy|$($m.policy)"
            $s = Save-EpsCaAdoption -ConnectionString $c.Ctx.ConnectionString -PolicyId ([guid]$m.policy) -Expected "$($c.Body.expected)" -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            if ($s.Result -eq 'missing') { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such policy in the last read of the policy list (read it again)' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'missing' } }
            if ($s.Result -eq 'changed') { return New-EpsWebResponse -Status 409 -Body @{ error = 'the policy changed since you looked at it (a newer read of the tenant) - reload and look again' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'changed since seen' } }
            if ($s.Result -eq 'already') { return New-EpsWebResponse -Status 409 -Body @{ error = "the policy is already adopted (by $($s.By))" } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'already adopted' } }
            New-EpsWebResponse -Body @{ ok = $true; text = "Adopted $($s.After.displayName): recorded in Entra Policy Suite only - nothing in the tenant changed." } -Audit @{ Target = "$t ($($s.After.displayName))"; Before = $s.Before; After = $s.After } } }
        @{ Method = 'POST'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/release$'; Summary = 'Stop managing an adopted Conditional Access policy in Entra Policy Suite (the record says so). Nothing in the tenant changes.'; Body = 'reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.policy.release'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaPolicy|$($m.policy)"
            $s = Save-EpsCaRelease -ConnectionString $c.Ctx.ConnectionString -PolicyId ([guid]$m.policy) -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status 404 -Body @{ error = 'the policy is not adopted' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'not adopted' } }
            New-EpsWebResponse -Body @{ ok = $true; text = "Released $($s.Before.displayName): Entra Policy Suite no longer manages it - nothing in the tenant changed." } -Audit @{ Target = "$t ($($s.Before.displayName))"; Before = $s.Before; After = @{ status = 'Released' } } } }
        # BG-FINDING-EXEMPT-1 (B) (owner 2026-12-09 "yes C": "SuperAdmin, a reason required, 90 days, audited"; "the finding comes
        # back when the policy changes"): a RECORD the engine writes from the signed request - nothing in the tenant changes
        @{ Method = 'POST'; Pattern = '^/api/capolicies/findings/(?<finding>\d{1,18})/accept$'; Summary = 'Accept one break-glass finding for 90 days with a reason: it is hidden as accepted, and comes back by itself when the policy changes or the 90 days end. Nothing in the tenant changes.'; Body = 'expected: the policy''s review hash as you saw it; reason (required)'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.finding.accept'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaFinding|$($m.finding)"
            # 2.1.110 review round 1 (LOW 10): 'expected' (the hash the person saw) is REQUIRED - missing = refused
            if (-not "$($c.Body.expected)".Trim()) { return New-EpsWebResponse -Status 400 -Body @{ error = 'the version of the policy you looked at is missing (expected) - reload the page and accept again' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'no expected hash' } }
            $s = Save-EpsCaFindingAccept -ConnectionString $c.Ctx.ConnectionString -FindingId ([long]$m.finding) -Expected "$($c.Body.expected)" -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            $st = switch ("$($s.Result)") { 'ok' { 200 } 'missing' { 404 } 'notkind' { 400 } 'refused' { 400 } default { 409 } }
            if ($st -ne 200) { return New-EpsWebResponse -Status $st -Body @{ error = "$($s.Reason)" } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "$($s.Result)" } }
            New-EpsWebResponse -Body @{ ok = $true; text = "Accepted until $(([datetime]$s.After.untilUtc).ToUniversalTime().ToString('yyyy-MM-dd')) UTC: the break-glass finding of $($s.After.displayName) is hidden as accepted. It comes back by itself when the policy changes or the 90 days end. Nothing in the tenant changed." } -Audit @{ Target = "$t ($($s.After.displayName))"; After = $s.After } } }
        # 2.1.135 CA-PUTBACK-1 (owner 2026-12-14, decision cfce25ca A; DESIGN §15.7 c): a policy changed outside Entra Policy Suite -
        # Put back (the recorded version written back: Invoke-EpsCaRestore, the same guards as every CA write) or Keep (a record only)
        @{ Method = 'GET'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/putback-plan$'; Summary = 'What Put back would change for one adopted policy changed outside Entra Policy Suite, with the break-glass check, from the last read. Changes nothing.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            New-EpsWebResponse -Body (Get-EpsCaPutBackPlanFromStore -ConnectionString $c.Ctx.ConnectionString -PolicyId ([guid]$m.policy)) } }
        @{ Method = 'POST'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/putback$'; Summary = 'Put back one adopted policy changed outside Entra Policy Suite: its recorded version is written to the tenant after the engine checks it again (break-glass included).'; Body = 'expected: the review hash as you saw it; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.policy.putback'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaPolicy|$($m.policy)"
            if (-not (Get-Command Invoke-EpsCaRestore -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes a Conditional Access policy' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
            $a = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ p = [guid]$m.policy } -Query 'SELECT Status, AdoptedBodyJson, AdoptedBodyHash FROM eps.CaAdoption WHERE PolicyId = @p')[0]
            if (-not $a -or "$($a.Status)" -ne 'Adopted' -or -not $a.AdoptedBodyJson -or $a.AdoptedBodyJson -is [DBNull]) { return New-EpsWebResponse -Status 409 -Body @{ error = 'Not put back: only an adopted policy has a recorded version to put back - adopt it first. The policy was not changed.' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'not adopted' } }
            $s = Invoke-EpsCaRestore -ConnectionString $c.Ctx.ConnectionString -Items @(@{ PolicyId = "$($m.policy)"; Mode = 'Restore'; PutBackOf = ("$($a.AdoptedBodyJson)" | ConvertFrom-Json -AsHashtable -Depth 30); Expected = "$($c.Body.expected)" }) -Source 'Put back (changed outside Entra Policy Suite)' -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            $i = @($s.Items)[0]
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status $(if ("$($i.result)" -eq 'failed') { 502 } else { 409 }) -Body @{ error = "Not put back: $($i.text). The policy was not changed." } -Audit @{ Target = $t; Outcome = $(if ("$($i.result)" -eq 'failed') { 'error' } else { 'refused' }); OutcomeText = "$($i.text)" } }
            if ("$($i.result)" -eq 'same') { return New-EpsWebResponse -Body @{ ok = $true; text = "Nothing to put back: $($i.displayName) is as recorded already." } -Audit @{ Target = "$t ($($i.displayName))"; After = $i } }
            # read back against the RECORDED version: the restore keeps the policy as read back as its new record - the same hash = exact
            $now = "$(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters @{ p = [guid]$m.policy } -Query 'SELECT AdoptedBodyHash FROM eps.CaAdoption WHERE PolicyId = @p')"
            $exact = $now -eq "$($a.AdoptedBodyHash)"
            if ($exact) { [void](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -NonQuery -Parameters @{ p = [guid]$m.policy } -Query "UPDATE eps.CaFinding SET Status = 'Cleared', ClearedAtUtc = SYSUTCDATETIME() WHERE PolicyId = @p AND Kind = 'Drift' AND Status = 'Open'") }
            New-EpsWebResponse -Body @{ ok = $true; exact = $exact; text = "Put back: $($i.displayName) - $($i.text).$(if ($exact) { ' It reads as recorded again.' } else { ' It was written, but the tenant reads it slightly differently from the recorded version: the new reading is now the recorded version - check the policy.' })" } -Audit @{ Target = "$t ($($i.displayName))"; After = @{ item = $i; exact = $exact } } } }
        @{ Method = 'POST'; Pattern = '^/api/capolicies/policies/(?<policy>[0-9a-fA-F-]{36})/keep$'; Summary = 'Keep one adopted policy changed outside Entra Policy Suite as it is now: it becomes the recorded version. Nothing in the tenant changes.'; Body = 'expected: the review hash as you saw it; reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.policy.keep'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaPolicy|$($m.policy)"
            $s = Save-EpsCaKeep -ConnectionString $c.Ctx.ConnectionString -PolicyId ([guid]$m.policy) -Expected "$($c.Body.expected)" -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            $st = switch ("$($s.Result)") { 'ok' { 200 } 'missing' { 404 } default { 409 } }
            if ($st -ne 200) { return New-EpsWebResponse -Status $st -Body @{ error = "Not kept: $($s.Reason). Nothing was changed." } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "$($s.Result)" } }
            New-EpsWebResponse -Body @{ ok = $true; text = "Kept: $($s.After.displayName) as it is now is the recorded version. Nothing in the tenant changed." } -Audit @{ Target = "$t ($($s.After.displayName))"; Before = $s.Before; After = $s.After } } }
        # 2.1.135 CA-EXCEPTION-1 (owner 2026-12-14, decision cfce25ca A; DESIGN §15.7 b): exclude ONE user from all policies until a
        # date - the user in the policies' own exclude groups (no policy body changes), taken out again at the end date by the engine
        @{ Method = 'GET'; Pattern = '^/api/caexceptions$'; Summary = 'The exceptions: users left out of the Conditional Access policies until a date, the active ones with their end dates.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $l = Get-EpsCaExceptionList -ConnectionString $c.Ctx.ConnectionString
            New-EpsWebResponse -Body @{ exceptions = @(ConvertTo-EpsWebValue $l.Exceptions | ForEach-Object { $g = $l.Groups["$($_.ExceptionId)"]; $_ | Add-Member -NotePropertyName Groups -NotePropertyValue @(if ($g) { $g }) -Force -PassThru }); maxDays = $script:EpsCaExceptionMaxDays; maxActive = $script:EpsCaExceptionMaxActive } } }
        @{ Method = 'GET'; Pattern = '^/api/caexceptions/plan$'; Summary = 'What an exception for one user until a date would do: the exclude groups it uses and the policies it covers, from the last read. Changes nothing.'; Body = 'user: a user principal name; until: the last day (yyyy-MM-dd)'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            New-EpsWebResponse -Body (Get-EpsCaExceptionPlanFromStore -ConnectionString $c.Ctx.ConnectionString -User "$($c.Query.user)" -Until "$($c.Query.until)") } }
        @{ Method = 'POST'; Pattern = '^/api/caexceptions$'; Summary = 'Leave one user out of the Conditional Access policies until a date: added to the policies'' exclude groups, taken out again at the end date.'; Body = 'user; until (yyyy-MM-dd); reason (required: shown with the exception); expected: the plan''s planHash'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.exception.add'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaException|$("$($c.Body.user)".Trim())"
            if (-not (Get-Command Invoke-EpsCaExceptionAdd -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes a group' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
            $s = Invoke-EpsCaExceptionAdd -ConnectionString $c.Ctx.ConnectionString -User "$($c.Body.user)" -Until "$($c.Body.until)" -Reason "$($c.Body.reason)" -Expected "$($c.Body.expected)" -Actor $c.Caller.identity
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status $(if ($s.Result -eq 'failed') { 502 } else { 409 }) -Body @{ error = "No exception made: $($s.Reason)." } -Audit @{ Target = $t; Outcome = $(if ($s.Result -eq 'failed') { 'error' } else { 'refused' }); OutcomeText = "$($s.Reason)" } }
            New-EpsWebResponse -Body @{ ok = $true; exceptionId = $s.ExceptionId; text = "$($s.Text)." } -Audit @{ Target = "CaException|$($s.ExceptionId)"; After = @{ groups = @($s.Groups); covered = @($s.Covered).Count; notCovered = @($s.NotCovered).Count } } } }
        @{ Method = 'POST'; Pattern = '^/api/caexceptions/(?<id>\d{1,18})/end$'; Summary = 'End one exception now: the user is taken out of the exclude groups the exception added it to.'; Body = 'reason'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'ca.exception.end'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "CaException|$($m.id)"
            if (-not (Get-Command Invoke-EpsCaExceptionEnd -ErrorAction SilentlyContinue)) { return New-EpsWebResponse -Status 500 -Body @{ error = 'only the engine changes a group' } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = 'not the engine' } }
            $s = Invoke-EpsCaExceptionEnd -ConnectionString $c.Ctx.ConnectionString -ExceptionId ([long]$m.id) -Actor $c.Caller.identity -Why "ended by $($c.Caller.identity)"
            if ($s.Result -eq 'missing') { return New-EpsWebResponse -Status 404 -Body @{ error = "$($s.Reason)" } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'missing' } }
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status 502 -Body @{ error = "Not ended: $($s.Reason). The exception stays on the list; the engine tries again at its next run." } -Audit @{ Target = $t; Outcome = 'error'; OutcomeText = "$($s.Reason)" } }
            New-EpsWebResponse -Body @{ ok = $true; text = "Ended: the user is taken out of $($s.Removed) exclude group(s) it was added to." } -Audit @{ Target = $t; After = @{ removed = $s.Removed } } } }
        @{ Method = 'GET'; Pattern = '^/api/capolicies/documentation$'; Summary = 'The Conditional Access documentation: one row per policy, every id resolved to a name where it could be read.'; Body = 'ids: 1 keeps each id next to its name'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString
            $rows = @(Invoke-EpsSql -ConnectionString $cs -Query 'SELECT PolicyId, BodyJson, ReviewJson FROM eps.CaPolicy ORDER BY DisplayName')
            New-EpsWebResponse -Body @{ columns = @(Get-EpsCaDocColumns); rows = @(Get-EpsCaDocumentationRows -Rows $rows -Names (Get-EpsCaNameMap -ConnectionString $cs) -WithIds:("$($c.Query.ids)" -eq '1')) } } }
        @{ Method = 'GET'; Pattern = '^/api/capolicies/documentation/export$'; Summary = 'The Conditional Access documentation as an Excel or CSV file.'; Body = 'format: xlsx or csv; ids: 1 keeps each id next to its name'; Answer = 'file (xlsx or CSV)'; Public = $false
           Role = 'Reader'; Action = 'ca.documentation.export'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString; $ids = "$($c.Query.ids)" -eq '1'
            $rows = @(Get-EpsCaDocumentationRows -Rows @(Invoke-EpsSql -ConnectionString $cs -Query 'SELECT PolicyId, BodyJson, ReviewJson FROM eps.CaPolicy ORDER BY DisplayName') -Names (Get-EpsCaNameMap -ConnectionString $cs) -WithIds:$ids)
            $file = "Entra-CA-Policies-Documentation$(if ($ids) { '-with-IDs' })-$([datetime]::UtcNow.ToString('yyyyMMdd'))"
            $audit = @{ Target = 'CaPolicy|documentation'; After = @{ rows = $rows.Count; format = "$($c.Query.format)"; ids = $ids } }
            New-EpsWebTableFile -Context $c -Rows $rows -Columns @(Get-EpsCaDocColumns) -FileName $file -Sheet 'CA policies' -Audit $audit } }

        # ---- What's new (framework WHATS-NEW-1, owner 2026-11-13): every release's card, from the whats-new files of THIS
        # version (Invardia's shared renderer draws them in the browser, the same words as invardia.com and GitHub) ----
        @{ Method = 'GET'; Pattern = '^/api/whatsnew$'; Summary = "What's new: one card per release, newest first - new features and fixes in plain words."; Public = $true
           Role = 'Reader'; Handler = { param($c, $m) New-EpsWebResponse -Body @{ files = @(Get-EpsWhatsNewFiles) } } }
        # ---- the identity report (DESIGN §5.4): READ ONLY - the snapshot the engine wrote; saved views (LIST-1) ----
        @{ Method = 'GET'; Pattern = '^/api/identity$'; Summary = 'The identity report: the latest snapshot, its views (each gap with its severity) and the ready-made pivots.'; Body = 'run: an earlier snapshot'; Public = $true
           Role = 'Reader'; Mark = 'identity.view'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString
            $run = Get-EpsIdentityLatestRun -ConnectionString $cs -RunId "$($c.Query.run)"
            $counts = if ($run -and $run.ViewCountsJson) { $run.ViewCountsJson | ConvertFrom-Json -AsHashtable } else { @{} }
            # TRUST-1 gap 7 (Invardia 2026-11-13, option A): ONE honest marker when this snapshot could not read some role groups -
            # on every view whose answer rests on the Admin column, and on that column; never row by row (their members are unknown)
            $adminUnread = Get-EpsIdentityAdminUnread -NotesJson $(if ($run) { "$($run.NotesJson)" })
            $incomplete = if ($adminUnread) { "May be incomplete: $adminUnread role group(s) could not be read, so their members may not be counted as admins in this report." }
            # 2.1.106 TRUST-1 point 8: the held parts (mailbox type, devices) of a partial run - each view that rests on one says
            # how many users it left out as unknown and since when the source was read; the page marks the carried columns
            $partState = Get-EpsIdentityPartState -NotesJson $(if ($run) { "$($run.NotesJson)" })
            $carried = [ordered]@{}; foreach ($pk in @($partState.Keys)) { $carried[$pk] = [ordered]@{ from = "$($partState[$pk].CarriedFrom)"; kept = [int]$partState[$pk].Kept; unknown = [int]$partState[$pk].Unknown; lastRead = "$($partState[$pk].LastRead)"; stale = [int]$partState[$pk].Stale; staleSince = "$($partState[$pk].StaleSince)"; held = [bool]$partState[$pk].Held } }   # 2.1.127 TRUST-1 v2 points 8 / 9
            # 2.1.160: how many accounts are not known to a view that lists people without a method (kept with the snapshot)
            $nk = @{}; if ($run) { $cj = Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ r = [guid]"$($run.RunId)" } -Query 'SELECT ConfigJson FROM eps.IdentitySnapshot WHERE RunId = @r'; $nj = try { ("$cj" | ConvertFrom-Json -AsHashtable).NotKnown } catch { $null }; if ($nj -is [System.Collections.IDictionary]) { $nk = $nj } }
            $views = @(foreach ($v in Get-EpsIdentityViewCatalog) {
                $inc = @(@($(if ($incomplete -and "$($v.Test)" -match '\bIsAdmin\b') { $incomplete }), (Get-EpsIdentityViewUnknownText -View $v -State $partState)) | Where-Object { $_ })
                [ordered]@{ name = $v.Name; group = $v.Group; kind = $v.Kind; severity = $v.Severity; title = $v.Title; what = $v.What; fix = $v.Fix; assumes = @(Get-EpsIdentityViewAssumptions -View $v); columns = $v.Columns; v1 = $v.V1
                # 2.1.106 review round 2: a device view whose device list was not read (nothing kept) is UNKNOWN - no count, never a plain 0
                count = $(if (Test-EpsIdentityViewUnread -View $v -State $partState) { $null } elseif ($counts.ContainsKey($v.Name)) { $counts[$v.Name] } else { $null })
                unread = [bool](Test-EpsIdentityViewUnread -View $v -State $partState)
                restsOnAd = [bool](@(Get-EpsIdentityViewParts -View $v) -contains 'ad')   # 2.1.125: no Action on held AD values here
                restsOnExchange = [bool](@(Get-EpsIdentityViewParts -View $v) -contains 'exchange'); restsOnIntune = [bool](@(Get-EpsIdentityViewParts -View $v) -contains 'intune')   # 2.1.127: nor on held / stale Exchange / Intune values
                notChecked = (Get-EpsIdentityViewNotChecked -View $v -State $partState); notCheckedHeld = (Get-EpsIdentityViewNotCheckedHeld -View $v -State $partState)   # 2.1.127: the cards say a count includes such findings, and which kind
                notKnown = [int]$nk["$($v.Name)"]; notKnownText = (Get-EpsIdentityNotKnownText -Count ([int]$nk["$($v.Name)"]))
                incomplete = $(if ($inc.Count) { $inc -join ' ' } else { $null }) } })
            $hist = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $cs -Query 'SELECT TOP 30 RunId, CreatedAtUtc, Users, Devices, ViewCountsJson FROM eps.IdentitySnapshot ORDER BY CreatedAtUtc DESC'))
            # 2.1.107 (TRUST-1 point 8, "never shown as resolved"): the views the PREVIOUS snapshot could not read (its device list
            # not read, nothing kept) - the page shows no "since the previous snapshot" change for them (before 2.1.107 a snapshot
            # stored 0 there, not unknown)
            $prevUnread = @()
            if ($hist.Count -gt 1 -and "$($hist[1].RunId)") {
                $pr = Get-EpsIdentityLatestRun -ConnectionString $cs -RunId "$($hist[1].RunId)"
                $pps = if ($pr) { Get-EpsIdentityPartState -NotesJson "$($pr.NotesJson)" } else { @{} }
                if ($pps.Count) { $prevUnread = @(Get-EpsIdentityViewCatalog | Where-Object { Test-EpsIdentityViewUnread -View $_ -State $pps } | ForEach-Object { "$($_.Name)" }) }
                # 2.1.160: the previous report was made with older rules: the views whose rule changed show no "+N" (nothing happened in the tenant)
                $rl = @{}; foreach ($x in @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ a = [guid]"$($hist[0].RunId)"; b = [guid]"$($hist[1].RunId)" } -Query 'SELECT RunId, ConfigJson FROM eps.IdentitySnapshot WHERE RunId IN (@a, @b)')) { $rl["$($x.RunId)"] = Get-EpsIdentityRuleNumber -ConfigJson $x.ConfigJson }
                $prevUnread = @(@($prevUnread) + @(Get-EpsIdentityRuleChangedViews -From ([int]$rl["$($hist[1].RunId)"]) -To ([int]$rl["$($hist[0].RunId)"])) | Where-Object { $_ } | Select-Object -Unique)
            }
            $ad = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $cs -Query 'SELECT RequestedAtUtc, RefreshedAtUtc, Users, Error, (SELECT COUNT(*) FROM eps.WorkerHeartbeat) AS Workers FROM eps.AdUserSnapshotInfo WHERE Id = 1'))[0]
            # 2.1.147 (owner 2026-12-17: "why do you mention a hybrid worker when not enabled"): no worker set up and AD never read = nothing about AD
            if ($ad -and -not $ad.RefreshedAtUtc -and $null -ne $ad.Workers -and [int]$ad.Workers -eq 0) {
                $ad = $null
                if ($run -and "$($run.NotesJson)" -like '*no AD snapshot (no hybrid worker*') { $run = $run | Select-Object *; $run.NotesJson = ConvertTo-Json -InputObject @(@("$($run.NotesJson)" | ConvertFrom-Json) | Where-Object { "$_" -notlike 'no AD snapshot (no hybrid worker*' }) -Compress }
            }
            $cols = @{}; if ($run) { foreach ($k in 'User', 'Device') { $cols[$k] = Get-EpsIdentityColumns -ConnectionString $cs -RunId $run.RunId -Kind $k } }
            New-EpsWebResponse -Body @{ snapshot = $(if ($run) { @(ConvertTo-EpsWebValue ($run | Select-Object RunId, CreatedAtUtc, Users, Devices, NotesJson))[0] }); views = $views
                pivots = @(if ($run -and $run.PivotsJson) { $run.PivotsJson | ConvertFrom-Json }); history = $hist; prevUnread = @($prevUnread); ad = $ad; columns = $cols; adminIncomplete = $incomplete; carried = $carried
                enabled = "$(Get-EpsSetting -ConnectionString $cs -Name 'IdentityReport.Enabled' -Default 'true')" -eq 'true'; me = $c.Caller.identity; role = $c.Role; actionLists = (Get-EpsIdentityActionLists) } } }
        # ID-ACTIONS (owner 2026-11-03: "it must be possible to do multiselect and set the actions + responsible + set text")
        @{ Method = 'POST'; Pattern = '^/api/identity/actions$'; Summary = 'Set the follow-up fields (notes, action, who, status) on many users at once. A record only: nothing in the tenant changes.'; Body = 'ids: the users'' object ids (with view: the view they were picked in - empty or unknown = a view that rests on AD), or selection: { view, filters, q } (every user it shows, at most 5,000); set: { notes, action, actionWho, actionStatus } - a field left out stays, an empty one is cleared; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'identity.action.set'; NeedsReason = $true; Handler = { param($c, $m)
            $b = $c.Body; $cs = $c.Ctx.ConnectionString
            $ts = Test-EpsIdentityActionSet -Set $b.set
            if (-not $ts.Ok) { return New-EpsWebResponse -Status 400 -Body @{ error = $ts.Error } -Audit @{ Target = 'IdentityAction'; Outcome = 'refused'; OutcomeText = $ts.Error } }
            $ids = @($b.ids | Where-Object { $_ } | ForEach-Object { "$_" })
            if (-not $ids.Count -and $b.selection) {
                $sel = $b.selection; $qq = @{ view = "$($sel.view)"; filters = $(if ($sel.filters) { ConvertTo-Json -InputObject @($sel.filters) -Compress -Depth 5 } else { '' }); q = "$($sel.q)" }
                $q = Resolve-EpsIdentityQuery -ConnectionString $cs -Query $qq
                if (-not $q.Ok) { return New-EpsWebResponse -Status $q.Status -Body @{ error = $q.Error } -Audit @{ Target = 'IdentityAction'; Outcome = 'refused'; OutcomeText = $q.Error } }
                if ($q.Kind -ne 'User') { return New-EpsWebResponse -Status 400 -Body @{ error = 'the follow-up fields are per user: pick a user view' } -Audit @{ Target = 'IdentityAction'; Outcome = 'refused'; OutcomeText = 'not a user view' } }
                $ids = @(Invoke-EpsSql -ConnectionString $cs -Parameters $q.Parameters -Query "SELECT TOP 5001 r.ObjectId $($q.From) $($q.Where)" | ForEach-Object { "$($_.ObjectId)" })
            }
            if (-not $ids.Count) { return New-EpsWebResponse -Status 400 -Body @{ error = 'ids or selection: which users' } -Audit @{ Target = 'IdentityAction'; Outcome = 'refused'; OutcomeText = 'no users' } }
            if ($ids.Count -gt 5000) { return New-EpsWebResponse -Status 413 -Body @{ error = 'more than 5,000 users - narrow the filter' } -Audit @{ Target = 'IdentityAction'; Outcome = 'refused'; OutcomeText = 'over 5000' } }
            if (@($ids | Where-Object { $_ -notmatch '^[0-9a-fA-F-]{36}$' }).Count) { return New-EpsWebResponse -Status 400 -Body @{ error = 'ids: user object ids' } -Audit @{ Target = 'IdentityAction'; Outcome = 'refused'; OutcomeText = 'bad id' } }
            # 2.1.125 correctness review (TRUST-1 v2 point 9, "never offered for an action"): an Action / Action status from a view
            # that rests on AD values is refused for users whose AD values are held from an earlier AD read (notes and who stay open)
            # (fix round 3, owner's decision via Invardia: ONLY in views that rest on AD - the findings of the held source; the view name
            # the page sends is trusted on BOTH paths (ids: body.view, selection: selection.view); an empty or unknown view = an AD view.
            # An honesty guard, not a security boundary: an Admin sets the action)
            $why = Get-EpsIdentityActionAdRefusal -ConnectionString $cs -Set $ts.Set -ViewName "$(if ($b.selection) { $b.selection.view } else { $b.view })" -ObjectIds $ids
            if ($why) { return New-EpsWebResponse -Status 409 -Body @{ error = $why } -Audit @{ Target = 'IdentityAction'; Outcome = 'refused'; OutcomeText = $why } }
            $s = Save-EpsIdentityActions -ConnectionString $cs -ObjectIds $ids -Set $ts.Set -Actor $c.Caller.identity
            New-EpsWebResponse -Body @{ ok = $true; count = $s.Count; unknown = @($s.Unknown).Count; text = "Set on $($s.Count) user(s)$(if (@($s.Unknown).Count) { "; $(@($s.Unknown).Count) not in the latest report" }). A record only - nothing in the tenant changed." } `
                -Audit @{ Target = "IdentityAction|$($s.Count) user(s)"; After = @{ count = $s.Count; set = $ts.Set } } } }
        @{ Method = 'GET'; Pattern = '^/api/identity/rows$'; Summary = 'The rows of one view: filtered, sorted and one page at a time.'; Body = 'view; filters (JSON list of column / op / value); q; sort; dir; columns; page; pageSize'; Public = $true
           Role = 'Reader'; Mark = 'identity.view'; Handler = { param($c, $m)
            $q = Resolve-EpsIdentityQuery -ConnectionString $c.Ctx.ConnectionString -Query $c.Query
            if (-not $q.Ok) { return New-EpsWebError $q.Status $q.Error }
            $pg = Get-EpsWebPaging $c.Query; $p = $q.Parameters + @{ k = $pg.Skip; n = $pg.Size }
            $total = Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters $q.Parameters -Query "SELECT COUNT(*) $($q.From) $($q.Where)"
            $rows = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $p -Query "SELECT r.Data $($q.From) $($q.Where) $(Get-EpsIdentityOrderBy $q.Columns "$($c.Query.sort)" "$($c.Query.dir)") OFFSET @k ROWS FETCH NEXT @n ROWS ONLY" | ForEach-Object { $_.Data | ConvertFrom-Json })
            New-EpsWebResponse -Body @{ total = $total; rows = $rows; view = $q.View.Name; kind = $q.Kind } } }
        @{ Method = 'GET'; Pattern = '^/api/identity/pivot$'; Summary = 'The counts of one view by a column, or a column by a column.'; Body = 'view; rows; cols; filters; q'; Public = $true
           Role = 'Reader'; Mark = 'identity.view'; Handler = { param($c, $m)
            $q = Resolve-EpsIdentityQuery -ConnectionString $c.Ctx.ConnectionString -Query $c.Query
            if (-not $q.Ok) { return New-EpsWebError $q.Status $q.Error }
            $rk = "$($c.Query.rows)"; $ck = "$($c.Query.cols)"
            if (-not $q.Columns.Contains($rk)) { return New-EpsWebError 400 "pivot rows: unknown column '$rk'" }
            if ($ck -and -not $q.Columns.Contains($ck)) { return New-EpsWebError 400 "pivot columns: unknown column '$ck'" }
            $a = "ISNULL(NULLIF(JSON_VALUE(r.Data, '$.`"$rk`"'), ''), '(empty)')"; $b = if ($ck) { "ISNULL(NULLIF(JSON_VALUE(r.Data, '$.`"$ck`"'), ''), '(empty)')" } else { "'Count'" }
            $grp = if ($ck) { "$a, $b" } else { $a }   # a constant may not be in GROUP BY (found by Test-EpsLeastPrivilege)
            $cells = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $q.Parameters -Query "SELECT TOP 5000 $a AS R, $b AS C, COUNT(*) AS N $($q.From) $($q.Where) GROUP BY $grp")
            $byRow = [ordered]@{}; $colTot = @{}
            foreach ($x in $cells) { $r0 = [string]$x.R; $c0 = [string]$x.C; if (-not $byRow.Contains($r0)) { $byRow[$r0] = @{} }; $byRow[$r0][$c0] = [int]$x.N; $colTot[$c0] = [int]$colTot[$c0] + [int]$x.N }
            $columns = @($colTot.Keys | Sort-Object @{ e = { $colTot[$_] }; Descending = $true }, @{ e = { $_ } })
            $rows = @($byRow.Keys | ForEach-Object { $t = 0; foreach ($v in $byRow[$_].Values) { $t += $v }; [pscustomobject]@{ Value = $_; Counts = $byRow[$_]; Total = $t } } | Sort-Object @{ e = { $_.Total }; Descending = $true }, Value)
            New-EpsWebResponse -Body @{ rowKey = $rk; columnKey = $ck; columns = $columns; rows = $rows; total = ($rows | Measure-Object Total -Sum).Sum; truncated = ($cells.Count -ge 5000) } } }
        @{ Method = 'GET'; Pattern = '^/api/identity/export$'; Summary = 'One view, or the whole report, as an Excel or CSV file (at most 200,000 rows).'; Body = 'view; format: xlsx or csv; filters; q; sort; dir; columns'; Answer = 'file (xlsx or CSV)'; Public = $true
           Role = 'Reader'; Action = 'identity.export'; Handler = { param($c, $m)
            $q = Resolve-EpsIdentityQuery -ConnectionString $c.Ctx.ConnectionString -Query $c.Query
            if (-not $q.Ok) { return New-EpsWebResponse -Status $q.Status -Body @{ error = $q.Error } -Audit @{ Target = 'IdentityReport'; Outcome = 'refused'; OutcomeText = $q.Error } }
            # SEC-AUDIT-1 S9: one export may not hold the (single-threaded) web app for everyone - at most 200,000 rows
            $cnt = [int](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters $q.Parameters -Query "SELECT COUNT(*) $($q.From) $($q.Where)")
            # 2.1.96 B-H1: at most 20,000 rows inside the request (over it = 413 job: the engine builds the file); 200,000 in the job
            if ($cnt -gt (Get-EpsWebExportCap $c)) { return New-EpsWebExportTooBig -Context $c -Rows $cnt -Target "IdentityView|$($q.View.Name)" }
            $cols = @(if ("$($c.Query.columns)") { "$($c.Query.columns)" -split ',' | Where-Object { $q.Columns.Contains($_) } } else { $q.Columns.Keys })
            # 2.1.106 TRUST-1 point 8 ("a carried item is shown as carried, with its date, on every page and export"): a held column's
            # as-of column goes with it into the file whenever this snapshot has one
            $cols = @(Add-EpsIdentityAsOfColumns -Columns $cols -Available @($q.Columns.Keys) -Kind "$($q.Kind)")
            # 2.1.96 B-H1: SQL reads each column out of the row's JSON (JSON_VALUE, positional c0..cN - the names are the closed
            # list's own, checked above) - no ConvertFrom-Json per row on the web app's one request thread
            $sel = @(for ($i = 0; $i -lt $cols.Count; $i++) { "JSON_VALUE(r.Data, '$.`"$("$($cols[$i])".Replace("'", "''").Replace('"', '\"'))`"') AS [c$i]" }) -join ', '
            $pos = @(for ($i = 0; $i -lt $cols.Count; $i++) { "c$i" })
            $rows = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $q.Parameters -Query "SELECT $(if ($sel) { $sel } else { 'r.Name AS [c0]' }) $($q.From) $($q.Where) $(Get-EpsIdentityOrderBy $q.Columns "$($c.Query.sort)" "$($c.Query.dir)")")
            # 2.1.107 (TRUST-1 point 8, "never shown as resolved"): a device view whose device list was not read - the file's first
            # row says the result is unknown since its last read (never an empty file that reads as "none found")
            $unk = Get-EpsIdentityExportUnknownRow -View $q.View -State (Get-EpsIdentityPartState -NotesJson "$($q.Run.NotesJson)") -Columns $(if ($pos.Count) { $pos } else { @('c0') })
            $rowsN = $rows.Count
            # 2.1.127 (build (1) review B): the Exchange / Intune as-of columns' held: / stale: values in plain words, as in the workbook
            $asIx = @(for ($i = 0; $i -lt $cols.Count; $i++) { if ("$($cols[$i])" -cin 'MailTypeAsOfUtc', 'DevicesAsOfUtc') { $i } })
            if ($asIx.Count) { foreach ($rw in $rows) { foreach ($i in $asIx) { $pn = "c$i"; $pv = $rw.$pn; if ("$pv" -match '^(held|stale):') { $rw.$pn = ConvertTo-EpsIdentityAsOfText $pv } } } }
            if ($unk) { $rows = @($unk) + @($rows) }
            $file = "eps-identity-$($q.View.Name)-$(([datetime]$q.Run.CreatedAtUtc).ToString('yyyyMMdd'))"
            $audit = @{ Target = "IdentityView|$($q.View.Name)"; After = @{ rows = $rowsN; format = "$($c.Query.format)"; filters = "$($c.Query.filters)"; q = "$($c.Query.q)"; unknown = [bool]$unk } }
            # EXPORT-XLSX-1 (2.1.99): CSV or Excel through the one writer, in the request AND in the engine's export job (an
            # Excel file of more than 20,000 rows is no longer a CSV instead) - the positional c0..cN read with their names
            # (2.1.127 build (3) review B: the as-of columns under the page's labels)
            $hdr = @($cols | ForEach-Object { switch -CaseSensitive ("$_") { 'MailTypeAsOfUtc' { 'Mailbox type as of' } 'DevicesAsOfUtc' { 'Devices as of' } 'ADAsOfUtc' { 'AD as of' } default { "$_" } } })
            New-EpsWebTableFile -Context $c -Rows $rows -Columns $pos -Header $hdr -FileName $file -Sheet $q.View.Name -TypeText -Audit $audit } }
        # V1-PARITY P11: v1's exposure lists, read back from Log Analytics after the report run (the engine stores them)
        # not in the public API reference (Public = $false): the lists are security findings
        @{ Method = 'GET'; Pattern = '^/api/identity/exposure$'; Summary = 'The exposure lists from Log Analytics: service accounts and shared device users by location.'; Body = 'run: an earlier report run'; Public = $false
           Role = 'Reader'; Mark = 'identity.view'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString
            $on = "$(Get-EpsSetting -ConnectionString $cs -Name 'IdentityReport.LogAnalytics.Enabled' -Default 'false')" -eq 'true'
            $set = "$(Get-EpsSetting -ConnectionString $cs -Name 'IdentityReport.LogAnalytics.Target' -Default '')" -ne ''
            $x = Read-EpsIdentityExposure -ConnectionString $cs -RunId "$($c.Query.run)"
            $stored = @{}; if ($x -and $x.ExposureJson -isnot [DBNull] -and "$($x.ExposureJson)") { foreach ($e in @("$($x.ExposureJson)" | ConvertFrom-Json)) { $stored["$($e.name)"] = $e } }
            $lists = @(foreach ($q in Get-EpsExposureQueryCatalog) {
                $e = $stored[$q.Name]
                [ordered]@{ name = $q.Name; set = $q.Set; who = $q.Who; title = $q.Title; count = $(if ($e) { [int]$e.count } else { $null }); truncated = [bool]$e.truncated
                    error = $(if ($e) { $e.error }); columns = @(if ($e) { @($e.columns) | Where-Object { $null -ne $_ } }); rows = @(if ($e) { @($e.rows) | Where-Object { $null -ne $_ } | Select-Object -First 500 }) }
            })
            $run = if ($x) { [ordered]@{ runId = "$($x.RunId)"; checkedAtUtc = $x.CheckedAtUtc; uploadRows = $x.UploadRows; uploadSent = $x.UploadSent; uploadOk = [bool]$x.UploadOk
                uploadText = "$($x.UploadText)"; tables = @($(if ($x.TablesJson -isnot [DBNull] -and "$($x.TablesJson)") { "$($x.TablesJson)" | ConvertFrom-Json })); note = "$($x.Note)" } }
            New-EpsWebResponse -Body @{ enabled = $on; setUp = $set; run = $run; lists = $lists } } }
        @{ Method = 'GET'; Pattern = '^/api/identity/exposure/export$'; Summary = 'The exposure lists as an Excel workbook: a summary and one sheet per list.'; Body = 'set: service, shared or all; run'; Answer = 'file (xlsx)'; Public = $false
           Role = 'Reader'; Action = 'identity.export'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString
            $which = "$($c.Query.set)"; if (-not $which) { $which = 'all' }
            if ($which -notin 'service', 'shared', 'all') { return New-EpsWebResponse -Status 400 -Body @{ error = 'set: service, shared or all' } -Audit @{ Target = 'IdentityExposure'; Outcome = 'refused'; OutcomeText = "set $which" } }
            $x = Read-EpsIdentityExposure -ConnectionString $cs -RunId "$($c.Query.run)"
            if (-not $x) { return New-EpsWebResponse -Status 404 -Body @{ error = 'no exposure lists yet - they are built after a report run with Log Analytics switched on' } -Audit @{ Target = 'IdentityExposure'; Outcome = 'refused'; OutcomeText = 'none yet' } }
            $stored = @{}; if ($x.ExposureJson -isnot [DBNull] -and "$($x.ExposureJson)") { foreach ($e in @("$($x.ExposureJson)" | ConvertFrom-Json)) { $stored["$($e.name)"] = $e } }
            $qs = @(Get-EpsExposureQueryCatalog | Where-Object { $which -eq 'all' -or $_.Set -eq $which })
            $sheets = [ordered]@{ Summary = @([pscustomobject][ordered]@{ RunAtUTC = ([datetime]$x.CheckedAtUtc).ToString('yyyy-MM-dd HH:mm:ss'); Upload = "$($x.UploadText)"; Note = "$($x.Note)"
                Lists = (@($qs | ForEach-Object { "$($_.Name) $(if ($stored[$_.Name]) { $stored[$_.Name].count } else { '-' })" }) -join ', ') }) }
            foreach ($q in $qs) {
                $e = $stored[$q.Name]
                $sheets[$q.Name] = if (-not $e) { @([pscustomobject]@{ Info = 'Not read in this run' }) } elseif ($e.error) { @([pscustomobject]@{ Error = "$($e.error)" }) } elseif (-not @($e.rows).Count) { @([pscustomobject]@{ Info = 'No rows returned' }) } else { @($e.rows) }
            }
            $bytes = ConvertTo-EpsXlsx -Sheets $sheets
            $file = "eps-exposure-$which-$(([datetime]$x.CheckedAtUtc).ToString('yyyyMMdd'))"
            New-EpsWebResponse -Body $bytes -ContentType 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' -Headers @{ 'Content-Disposition' = "attachment; filename=""$file.xlsx""" } `
                -Audit @{ Target = "IdentityExposure|$which"; After = @{ lists = @($qs | ForEach-Object Name); run = "$($x.RunId)" } } } }
        @{ Method = 'POST'; Pattern = '^/api/identity/run$'; Summary = 'Request an identity report run now.'; Public = $true
           Role = 'Admin'; Action = 'identity.run.request'; NeedsReason = $true; Handler = { param($c, $m)
            if ("$(Get-EpsSetting -ConnectionString $c.Ctx.ConnectionString -Name 'IdentityReport.Enabled' -Default 'true')" -ne 'true') { return New-EpsWebResponse -Status 400 -Body @{ error = 'the identity report is switched off (Settings > Identity report)' } -Audit @{ Target = 'IdentityReport'; Outcome = 'refused'; OutcomeText = 'feature off' } }
            $rq = New-EpsSignedJobRequest -Ctx $c -Job 'IdentityReport' -Mode 'Preview' -Scope $null
            New-EpsWebResponse -Status 202 -Body @{ requestId = $rq; text = 'Requested: the report runs - read only, nothing in the tenant or AD is changed.' } -Audit @{ Target = 'IdentityReport'; After = @{ requestId = $rq } } } }
        @{ Method = 'GET'; Pattern = '^/api/identity/saved$'; Summary = 'Your saved views and the shared ones.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            New-EpsWebResponse -Body @{ rows = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ me = $c.Caller.identity; oid = [guid]$c.Caller.objectId } -Query "SELECT ViewId, Name, Owner, Shared, IsDefault, Definition, UpdatedAtUtc, CASE WHEN OwnerId = @oid OR (OwnerId IS NULL AND Owner = @me) THEN 1 ELSE 0 END AS Mine FROM eps.SavedView WHERE Page = 'identity' AND (Shared = 1 OR OwnerId = @oid OR (OwnerId IS NULL AND Owner = @me)) ORDER BY Shared DESC, Name")) } } }
        @{ Method = 'PUT'; Pattern = '^/api/identity/saved/(?<vid>[0-9a-fA-F-]{36})$'; Summary = 'Save a view: your own, or shared.'; Body = 'name; definition (view, filters, columns, pivot); shared; isDefault'; Public = $true
           Role = 'Reader'; Action = 'view.save'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString; $t = "SavedView|$($m.vid)"
            $name = "$($c.Body.name)".Trim(); $shared = [bool]$c.Body.shared; $def = [bool]$c.Body.isDefault
            if ($name.Length -lt 1 -or $name.Length -gt 100 -or $name -match '[\u0000-\u001f]') { return New-EpsWebResponse -Status 400 -Body @{ error = 'a name of 1 to 100 characters' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'name' } }
            if (($shared -or $def) -and -not (Test-EpsWebRole -Have $c.Role -Need 'SuperAdmin')) { return New-EpsWebResponse -Status 403 -Body @{ error = 'only a SuperAdmin saves a shared or default view (LIST-1); save it as your own' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'shared needs SuperAdmin' } }
            $v = Test-EpsSavedViewDefinition -Definition $c.Body.definition
            if (-not $v.Ok) { return New-EpsWebResponse -Status 400 -Body @{ error = $v.Error } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $v.Error } }
            $cur = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [guid]$m.vid } -Query 'SELECT Owner, OwnerId, Shared FROM eps.SavedView WHERE ViewId = @i')[0]
            $mine = $cur -and ($(if ($cur.OwnerId) { "$($cur.OwnerId)" -eq "$($c.Caller.objectId)" } else { $cur.Owner -eq $c.Caller.identity }))
            if ($cur -and -not $mine -and -not (Test-EpsWebRole -Have $c.Role -Need 'SuperAdmin')) { return New-EpsWebResponse -Status 403 -Body @{ error = 'this view is someone else''s' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'not the owner' } }
            $p = @{ i = [guid]$m.vid; n = $name; o = $c.Caller.identity; oid = [guid]$c.Caller.objectId; s = $shared; d = ($shared -and $def); j = $v.Json }
            $sql = if ($cur) { 'UPDATE eps.SavedView SET Name = @n, Shared = @s, IsDefault = @d, Definition = @j, UpdatedAtUtc = SYSUTCDATETIME() WHERE ViewId = @i' } else { "INSERT INTO eps.SavedView (ViewId, Page, Name, Owner, OwnerId, Shared, IsDefault, Definition) VALUES (@i, 'identity', @n, @o, @oid, @s, @d, @j)" }
            if ($p.d) { $sql = "SET XACT_ABORT ON; BEGIN TRAN; UPDATE eps.SavedView SET IsDefault = 0 WHERE Page = 'identity' AND ViewId <> @i; $sql; COMMIT;" }
            [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters $p -Query $sql)
            New-EpsWebResponse -Body @{ ok = $true; text = "View '$name' saved$(if ($shared) { ' (shared with everyone)' })." } -Audit @{ Target = $t; After = @{ name = $name; shared = $shared; isDefault = $p.d } } } }
        @{ Method = 'DELETE'; Pattern = '^/api/identity/saved/(?<vid>[0-9a-fA-F-]{36})$'; Summary = 'Delete a saved view.'; Public = $false
           Role = 'Reader'; Action = 'view.delete'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString; $t = "SavedView|$($m.vid)"
            $cur = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [guid]$m.vid } -Query 'SELECT Name, Owner, OwnerId, Shared FROM eps.SavedView WHERE ViewId = @i')[0]
            if (-not $cur) { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such view' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'missing' } }
            $mine = if ($cur.OwnerId) { "$($cur.OwnerId)" -eq "$($c.Caller.objectId)" } else { $cur.Owner -eq $c.Caller.identity }
            if (($cur.Shared -or -not $mine) -and -not (Test-EpsWebRole -Have $c.Role -Need 'SuperAdmin')) { return New-EpsWebResponse -Status 403 -Body @{ error = 'only its owner deletes a view; a shared view only a SuperAdmin' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'not allowed' } }
            [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ i = [guid]$m.vid } -Query 'DELETE FROM eps.SavedView WHERE ViewId = @i')
            New-EpsWebResponse -Body @{ ok = $true; text = "View '$($cur.Name)' deleted." } -Audit @{ Target = $t; Before = @{ name = $cur.Name; shared = [bool]$cur.Shared } } } }

        # 2.1.76 (Invardia 2026-11-27, item 1 A + B): READ ONLY, a person (Admin) only, no new right - the Alert mail group's
        # line while an SMTP relay still sends from the address it accepted before (ONE-SENDER-1 A1 drift); the same settings
        # the test mail reads. { mode, sender, from, drift = { sender, provenFrom } | null }
        @{ Method = 'GET'; Pattern = '^/api/mail/status$'; Summary = 'The alert mail mode, the sender, the address mail goes out from now, and whether a relay still sends from an earlier address.'; Public = $false
           Role = 'Admin'; Handler = { param($c, $m)
            $cfg = Get-EpsMailConfig -ConnectionString $c.Ctx.ConnectionString
            $from = if ("$($cfg.FromAddress)".Trim()) { "$($cfg.FromAddress)".Trim() } else { "$($cfg.Sender)" }
            $dr = if ("$($cfg.Mode)" -eq 'smtp' -and $cfg.Drift -and "$($cfg.Drift.ProvenFrom)".Trim() -and "$($cfg.Drift.Sender)".Trim()) { [ordered]@{ sender = "$($cfg.Drift.Sender)".Trim(); provenFrom = "$($cfg.Drift.ProvenFrom)".Trim() } } else { $null }
            New-EpsWebResponse -Body ([ordered]@{ mode = "$($cfg.Mode)"; sender = "$($cfg.Sender)"; from = $from; drift = $dr }) } }
        # "Send a test mail": the engine sends one through the configured sender, as ITS identity (the scoped right)
        @{ Method = 'POST'; Pattern = '^/api/mail/test$'; Summary = 'Ask the engine to send one test mail to the alert recipients.'; Public = $true
           Role = 'Admin'; Action = 'mail.test.request'; NeedsReason = $true; Handler = { param($c, $m)
            $cfg = Get-EpsMailConfig -ConnectionString $c.Ctx.ConnectionString
            # V1-PARITY P12: an SMTP relay (Mail.Mode = smtp) is a set-up mail too - its server must be set; the From is
            # Mail.Sender in both modes (ONE-SENDER-1 A)
            $smtpOk = $cfg.Mode -eq 'smtp' -and $cfg.SmtpServer -and $cfg.Sender
            if (-not $smtpOk -and ($cfg.Mode -ne 'sharedMailbox' -or -not $cfg.Sender)) { return New-EpsWebResponse -Status 400 -Body @{ error = 'alert mail is not set up yet - a SuperAdmin runs Initialize-EpsMailSender.ps1 (add -SmtpRelay for an SMTP relay), then Settings > Alert mail shows the sender' } -Audit @{ Target = 'Mail'; Outcome = 'refused'; OutcomeText = 'mail not set up' } }
            $from = $cfg.Sender
            $rq = New-EpsSignedJobRequest -Ctx $c -Job 'TamperMonitor' -Mode 'Preview' -Scope @{ testMail = $true }
            New-EpsWebResponse -Status 202 -Body @{ requestId = $rq; text = "Requested: the engine sends a test mail from $from to $(@($cfg.Recipients) -join ', ') (Jobs > Requests shows the result)." } -Audit @{ Target = "Mail|$from"; After = @{ requestId = $rq; recipients = @($cfg.Recipients) } } } }
        # ---- the commit queue (owner 2026-10-31, PIM's setup): staged tagging-config changes, committed by hand ----
        @{ Method = 'GET'; Pattern = '^/api/queue$'; Summary = 'The commit queue: staged tagging changes and what became of them.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString
            $rows = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $cs -Query "SELECT Id, ObjectType, Entity, EntityKey, Op, Summary, Action, BodyJson, BeforeJson, StagedBy, StagedAtUtc, StageReason, Status, CommitId, CommittedBy, CommittedAtUtc, Error, DiscardedBy, DiscardedAtUtc, DiscardReason FROM eps.PendingChange WHERE Status = 'Pending' OR Id IN (SELECT TOP (200) Id FROM eps.PendingChange WHERE Status <> 'Pending' ORDER BY Id DESC) ORDER BY Id DESC"))
            # ADMIN-WALK: what a commit starts, per object type - the job, its mode, on / off, and how many it covered last time
            # on everyone (the commit dialog says "UserTagging APPLY on 92 users")
            $jobs = [ordered]@{}
            foreach ($ot in 'User', 'Device') {
                $jn = "${ot}Tagging"
                $last = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ j = $jn } -Query "SELECT TOP (1) Objects FROM eps.Run WHERE Job = @j AND Scope IS NULL AND Objects IS NOT NULL ORDER BY StartedAtUtc DESC")[0]
                $jobs[$ot] = [ordered]@{ job = $jn; enabled = ("$(Get-EpsSetting -ConnectionString $cs -Name "$jn.Enabled" -Default 'false')" -eq 'true')
                    mode = "$(Get-EpsSetting -ConnectionString $cs -Name "$jn.Mode" -Default 'Preview')"; objects = $(if ($last -and $last.Objects -isnot [DBNull]) { [int]$last.Objects }) }
            }
            New-EpsWebResponse -Body @{ rows = $rows; enabled = (Test-EpsCommitQueueOn -ConnectionString $cs); jobs = $jobs
                secondApprover = "$(Get-EpsSetting -ConnectionString $cs -Name 'CommitQueue.SecondApprover' -Default 'off')"; me = $c.Caller.identity } } }
        @{ Method = 'POST'; Pattern = '^/api/queue/commit$'; Summary = 'Commit staged changes: they are written, then one tagging run is requested.'; Body = 'ids: the staged changes'; Public = $true
           Role = 'Admin'; Apply = 'Engine'; Action = 'queue.commit'; NeedsReason = $true; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString
            $ids = @($c.Body.ids | Where-Object { "$_" -match '^\d{1,18}$' } | ForEach-Object { [long]$_ })
            if (-not $ids.Count) { return New-EpsWebResponse -Status 400 -Body @{ error = 'select at least one change to commit' } -Audit @{ Target = 'PendingChange'; Outcome = 'refused'; OutcomeText = 'nothing selected' } }
            $pend = @(Invoke-EpsSql -ConnectionString $cs -Query "SELECT Id, StagedBy FROM eps.PendingChange WHERE Status = 'Pending'" | Where-Object { $ids -contains [long]$_.Id })
            if ($pend.Count -ne $ids.Count) { return New-EpsWebResponse -Status 409 -Body @{ error = 'some of the selected changes are no longer waiting (committed, discarded or replaced) - reload' } -Audit @{ Target = 'PendingChange'; Outcome = 'refused'; OutcomeText = 'stale selection' } }
            # four-eyes (PIM's PendingSecondApprover): 'all' = nobody commits a change they staged themselves
            if ("$(Get-EpsSetting -ConnectionString $cs -Name 'CommitQueue.SecondApprover' -Default 'off')" -eq 'all') {
                $own = @($pend | Where-Object { [string]::Equals([string]$_.StagedBy, [string]$c.Caller.identity, [StringComparison]::OrdinalIgnoreCase) })
                if ($own.Count) { return New-EpsWebResponse -Status 403 -Body @{ error = "a second approver is required (Settings > Commit queue): another admin must commit your own change(s) #$(@($own.Id) -join ', #')" } -Audit @{ Target = 'PendingChange'; Outcome = 'refused'; OutcomeText = 'second approver required'; Guard = $true } }
            }
            $r = Invoke-EpsCommitQueue -Commit $c -Ids $ids -Reason "$($c.Body.reason)"
            # 2.1.90 (owner 2026-12-05 "messages is not customer fiendly"): plain words, no route or internal job names
            $txt = "$(if ($r.Applied -eq 1) { '1 change committed' } else { "$($r.Applied) changes committed" })$(if ($r.Failed) { "; $($r.Failed) could not be committed - see the Commit queue" }). $(@($r.Runs | ForEach-Object text) -join ' ')".Trim()
            New-EpsWebResponse -Status $(if ($r.Applied) { 200 } else { 409 }) -Body @{ ok = [bool]$r.Applied; commitId = "$($r.CommitId)"; items = $r.Items; runs = $r.Runs; text = $txt; error = $(if (-not $r.Applied) { $txt }) } `
                -Audit @{ Target = "Commit|$($r.CommitId)"; After = @{ ids = $ids; applied = $r.Applied; failed = $r.Failed; runs = $r.Runs }; Outcome = $(if ($r.Failed -and -not $r.Applied) { 'error' } else { 'ok' }); OutcomeText = $txt } } }
        @{ Method = 'POST'; Pattern = '^/api/queue/discard$'; Summary = 'Discard staged changes. Nothing is written.'; Body = 'ids: the staged changes'; Public = $true
           Role = 'Admin'; Action = 'queue.discard'; NeedsReason = $true; Handler = { param($c, $m)
            $ids = @($c.Body.ids | Where-Object { "$_" -match '^\d{1,18}$' } | ForEach-Object { [long]$_ })
            if (-not $ids.Count) { return New-EpsWebResponse -Status 400 -Body @{ error = 'select at least one change to discard' } -Audit @{ Target = 'PendingChange'; Outcome = 'refused'; OutcomeText = 'nothing selected' } }
            $n = 0
            foreach ($id in $ids) { $n += [int](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -NonQuery -Parameters @{ id = $id; by = $c.Caller.identity; r = "$($c.Body.reason)" } -Query "UPDATE eps.PendingChange SET Status = 'Discarded', DiscardedBy = @by, DiscardedAtUtc = SYSUTCDATETIME(), DiscardReason = @r WHERE Id = @id AND Status IN ('Pending', 'Failed')") }
            New-EpsWebResponse -Body @{ ok = $true; text = "Discarded $n change(s). Nothing was written; they stay in the list as discarded." } -Audit @{ Target = "PendingChange|$($ids -join ',')"; After = @{ discarded = $n } } } }
        @{ Method = 'POST'; Pattern = '^/api/queue/discard-all$'; Summary = 'Discard every staged change at once.'; Body = 'expectedCount: how many you saw'; Public = $false
           Role = 'SuperAdmin'; Action = 'queue.discard-all'; NeedsReason = $true; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString
            $have = [int](Invoke-EpsSql -ConnectionString $cs -Scalar -Query "SELECT COUNT(*) FROM eps.PendingChange WHERE Status = 'Pending'")
            if ("$($c.Body.expectedCount)" -ne "$have") { return New-EpsWebResponse -Status 409 -Body @{ error = "the queue holds $have waiting change(s), not $($c.Body.expectedCount) - reload and look again" } -Audit @{ Target = 'PendingChange'; Outcome = 'refused'; OutcomeText = "expected $($c.Body.expectedCount), found $have" } }
            $n = [int](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ by = $c.Caller.identity; r = "$($c.Body.reason)" } -Query "UPDATE eps.PendingChange SET Status = 'Discarded', DiscardedBy = @by, DiscardedAtUtc = SYSUTCDATETIME(), DiscardReason = @r WHERE Status = 'Pending'")
            New-EpsWebResponse -Body @{ ok = $true; text = "Discarded all $n waiting change(s)." } -Audit @{ Target = 'PendingChange|all'; After = @{ discarded = $n } } } }
        # ---- 2.1.151 PENDING-QUEUE-1 (owner 2026-12-18: "like in pim" / "and then it redo the queue" / "it must be for everything, all changes"):
        # the Pending changes page - every change that waits, from every place EPS keeps waiting work (Get-EpsPendingQueue). A held item is kept
        # and goes on by itself after its release; Cancel through the engine; Try again = a new request signed by the person who clicks.
        @{ Method = 'GET'; Pattern = '^/api/pending$'; Summary = 'Pending changes: every change that waits, and those that ended in the last 7 days.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString
            $q = Get-EpsPendingQueue -ConnectionString $cs -Role "$($c.Role)"
            New-EpsWebResponse -Body ([ordered]@{ rows = $q.rows; open = $q.open; held = $q.held; unread = $q.unread; me = $c.Caller.identity
                # 2.1.158: a right given for one change that is still there (and one held from before), as the engine last read them
                rightsLeft = $(if (Get-Command Get-EpsTgtPerChangeView -ErrorAction SilentlyContinue) { try { Get-EpsTgtPerChangeView -ConnectionString $cs } catch { $null } })
                secondApprover = "$(Get-EpsSetting -ConnectionString $cs -Name 'CommitQueue.SecondApprover' -Default 'off')" }) } }
        @{ Method = 'POST'; Pattern = '^/api/pending/cancel$'; Summary = 'Cancel a change that waits and has not started. Nothing is written.'; Body = 'source, id'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'pending.cancel'; NeedsReason = $true; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString; $src = "$($c.Body.source)"; $id = "$($c.Body.id)"; $t = "Pending|$src|$id"
            $by = "$($c.Caller.identity)"; $why = "$($c.Body.reason)"
            $cur = switch ($src) {
                'change'  { if ($id -match '^\d{1,18}$') { @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [long]$id } -Query 'SELECT Status, StagedBy AS AskedBy FROM eps.PendingChange WHERE Id = @i')[0] } }
                'request' { if ($id -match '^[0-9a-fA-F-]{36}$') { @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [guid]$id } -Query 'SELECT Status, RequestedBy AS AskedBy FROM eps.JobRequest WHERE RequestId = @i')[0] } }
                'switch'  { if ($id -match '^\d{1,18}$') { @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [long]$id } -Query 'SELECT SwitchId, TargetType, Status, RequestedBy AS AskedBy FROM eps.TgtSwitch WHERE SwitchId = @i')[0] } }
                'resume'  { if ($id -match '^[0-9a-fA-F-]{1,64}$') { @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = $id } -Query "SELECT N'' AS Status, N'engine' AS AskedBy FROM eps.TgtResume WHERE GroupObjectId = @i AND ISNULL(Reason, N'') <> N'sending'")[0] } }
                'stop'    { @{ Status = 'Open'; AskedBy = 'engine' } }
                default   { $null }
            }
            if (-not $cur) { return New-EpsWebResponse -Status 404 -Body @{ error = 'this item is not in the list any more - reload' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'missing' } }
            $ok = Test-EpsPendingCancel -Source $src -Status "$($cur.Status)" -AskedBy "$($cur.AskedBy)" -Caller $by -Role "$($c.Role)"
            if (-not $ok.Allow) { return New-EpsWebResponse -Status 409 -Body @{ error = "It cannot be cancelled: $($ok.Text)." } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $ok.Text } }
            $txt = "Cancelled by $by$(if ($why) { ": $why" })"; # 2.1.157: a grant recorded for a cancelled change leaves its right with the engine - said in the result and the answer
            $left = if ($src -eq 'switch' -and (Get-Command Get-EpsTgtRightLeftText -ErrorAction SilentlyContinue)) { try { "$(Get-EpsTgtRightLeftText -ConnectionString $cs -SwitchId $id -Row $cur)" } catch { '' } } else { '' }
            $txt = "$($txt.Substring(0, [Math]::Min([Math]::Max(0, 1000 - $left.Length), $txt.Length)))$left"
            $n = switch ($src) {
                'change'  { [int](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ i = [long]$id; by = $by; r = $why } -Query "UPDATE eps.PendingChange SET Status = 'Discarded', DiscardedBy = @by, DiscardedAtUtc = SYSUTCDATETIME(), DiscardReason = @r WHERE Id = @i AND Status = 'Pending'") }
                'request' { [int](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ i = [guid]$id; t = $txt } -Query "UPDATE eps.JobRequest SET Status = 'Cancelled', StatusText = @t, UpdatedAtUtc = SYSUTCDATETIME() WHERE RequestId = @i AND Status IN ('Pending', 'Held')") }
                'switch'  { [int](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ i = [long]$id; t = $txt } -Query "UPDATE eps.TgtSwitch SET Status = 'Cancelled', ResultText = @t WHERE SwitchId = @i AND Status IN ('Requested', 'Prepared', 'AwaitingApproval', 'NeedsDelegation')") }
                'resume'  { [int](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ i = $id } -Query "DELETE FROM eps.TgtResume WHERE GroupObjectId = @i AND ISNULL(Reason, N'') <> N'sending'") }
            }
            if (-not $n) { return New-EpsWebResponse -Status 409 -Body @{ error = 'It started or ended meanwhile - reload.' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'changed meanwhile' } }
            New-EpsWebResponse -Body @{ ok = $true; text = $(if ($src -eq 'resume') { 'Cancelled. The members left to write are dropped; the next membership run plans them again.' } else { "Cancelled. Nothing was written; it stays in the list as cancelled.$left" }) } -Audit @{ Target = $t; Before = @{ status = "$($cur.Status)"; askedBy = "$($cur.AskedBy)" }; After = @{ status = 'Cancelled' } } } }
        # Approve / Refuse (with a word) of an item that waits for a second person (CommitQueue.SecondApprover = all). Never your own.
        # Approve = the commit of that staged change (Invoke-EpsCommitQueue, as the commit queue); Refuse closes it with the word.
        @{ Method = 'POST'; Pattern = '^/api/pending/approve$'; Summary = 'Approve a change that waits for a second person: it is written now. Never your own.'; Body = 'source, id'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'pending.approve'; NeedsReason = $true; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString; $id = "$($c.Body.id)"; $t = "Pending|$($c.Body.source)|$id"
            if ("$($c.Body.source)" -ne 'change' -or $id -notmatch '^\d{1,18}$') { return New-EpsWebResponse -Status 400 -Body @{ error = 'only a staged change waits for a second person' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'not approvable' } }
            $cur = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [long]$id } -Query 'SELECT Status, StagedBy FROM eps.PendingChange WHERE Id = @i')[0]
            $ok = Test-EpsPendingDecide -Status "$($cur.Status)" -AskedBy "$($cur.StagedBy)" -Caller "$($c.Caller.identity)" -SecondApprover "$(Get-EpsSetting -ConnectionString $cs -Name 'CommitQueue.SecondApprover' -Default 'off')" -Exists ([bool]$cur)
            if (-not $ok.Allow) { return New-EpsWebResponse -Status 409 -Body @{ error = "It cannot be approved: $($ok.Text)." } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $ok.Text; Guard = $true } }
            $r = Invoke-EpsCommitQueue -Commit $c -Ids @([long]$id) -Reason "$($c.Body.reason)"
            $txt = if ($r.Applied) { "Approved and written. $(@($r.Runs | ForEach-Object text) -join ' ')".Trim() } else { 'It could not be written - see Pending changes.' }
            New-EpsWebResponse -Status $(if ($r.Applied) { 200 } else { 409 }) -Body @{ ok = [bool]$r.Applied; text = $txt; error = $(if (-not $r.Applied) { $txt }) } -Audit @{ Target = $t; Before = @{ askedBy = "$($cur.StagedBy)" }; After = @{ approvedBy = "$($c.Caller.identity)"; applied = $r.Applied } } } }
        @{ Method = 'POST'; Pattern = '^/api/pending/refuse$'; Summary = 'Refuse a change that waits for a second person, with a word: it is closed and nothing is written.'; Body = 'source, id, reason: the word'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'pending.refuse'; NeedsReason = $true; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString; $src = "$($c.Body.source)"; $id = "$($c.Body.id)"; $t = "Pending|$src|$id"; $w = "$($c.Body.reason)".Trim()
            if (-not $w) { return New-EpsWebResponse -Status 400 -Body @{ error = 'say in a word why it is refused' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'no word' } }
            $by = "$($c.Caller.identity)"; $txt = "Refused by ${by}: $w"; $txt = $txt.Substring(0, [Math]::Min(1000, $txt.Length))
            # 2.1.151 review A: a Conditional Access / Intune change waiting for its package approver is refused only by who may approve it - the
            # same check as the switch's own page (Confirm-EpsTgtSwitchSigner: the package's second approvers and roles, from the signed request)
            if ($src -eq 'switch' -and $id -match '^\d{1,18}$') {
                $row = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [long]$id } -Query 'SELECT * FROM eps.TgtSwitch WHERE SwitchId = @i')[0]
                $conf = if ($c.Ctx.Engine -and $c.Caller.verifiedAtUtc) { @{ Allow = $true; Verified = $true; Identity = $by; ObjectId = "$($c.Caller.objectId)"; Text = 'signed request verified by the engine' } } else { @{ Allow = $false; Text = 'a change of a package runs only in the engine, from a signed request' } }
                $sg = if (-not $row) { @{ Ok = $false; Reason = 'it is not in the list any more' } } elseif (Get-Command Confirm-EpsTgtSwitchSigner -ErrorAction SilentlyContinue) { Confirm-EpsTgtSwitchSigner -ConnectionString $cs -Row $row -Confirmation $conf } else { @{ Ok = $false; Reason = 'the package approver check is not part of this component' } }
                if (-not $sg.Ok) { return New-EpsWebResponse -Status 403 -Body @{ error = "It cannot be refused by you: $($sg.Reason)." } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "$($sg.Reason)"; Guard = $true } }
            }
            $n = if ($src -eq 'change' -and $id -match '^\d{1,18}$') { [int](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ i = [long]$id; by = $by; r = $txt } -Query "UPDATE eps.PendingChange SET Status = 'Discarded', DiscardedBy = @by, DiscardedAtUtc = SYSUTCDATETIME(), DiscardReason = @r WHERE Id = @i AND Status = 'Pending'") }
                 elseif ($src -eq 'switch' -and $id -match '^\d{1,18}$') { [int](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ i = [long]$id; t = $txt } -Query "UPDATE eps.TgtSwitch SET Status = 'Refused', ResultText = @t WHERE SwitchId = @i AND Status = 'AwaitingApproval'") }
                 else { 0 }
            if (-not $n) { return New-EpsWebResponse -Status 409 -Body @{ error = 'It no longer waits for a second person - reload.' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'not waiting' } }
            New-EpsWebResponse -Body @{ ok = $true; text = 'Refused. Nothing was written; it stays in the list with your word.' } -Audit @{ Target = $t; After = @{ refusedBy = $by; word = $w } } } }
        @{ Method = 'POST'; Pattern = '^/api/pending/retry$'; Summary = 'Try a failed request again: a new request, signed by you, with the same job, mode and scope.'; Body = 'id: the failed request'; Public = $false
           Role = 'Admin'; Action = 'pending.retry'; NeedsReason = $true; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString; $id = "$($c.Body.id)"; $t = "JobRequest|$id"
            # a failed staged change: it waits again on Pending changes (Approve or commit writes it, with the same checks as the first time)
            if ("$($c.Body.source)" -eq 'change') {
                $t = "PendingChange|$id"
                if ($id -notmatch '^\d{1,18}$') { return New-EpsWebResponse -Status 400 -Body @{ error = 'choose a failed change' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'no id' } }
                $n = [int](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ i = [long]$id } -Query "UPDATE eps.PendingChange SET Status = 'Pending', Error = NULL WHERE Id = @i AND Status = 'Failed'")
                if (-not $n) { return New-EpsWebResponse -Status 409 -Body @{ error = 'It is not a failed change any more - reload.' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'not failed' } }
                return New-EpsWebResponse -Body @{ ok = $true; text = 'It waits again on Pending changes; it is written when it is committed or approved.' } -Audit @{ Target = $t; Before = @{ status = 'Failed' }; After = @{ status = 'Pending' } }
            }
            if ($id -notmatch '^[0-9a-fA-F-]{36}$') { return New-EpsWebResponse -Status 400 -Body @{ error = 'choose a failed request' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'no id' } }
            $r = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [guid]$id } -Query 'SELECT Job, Mode, Scope, RequestedBy, Status FROM eps.JobRequest WHERE RequestId = @i')[0]
            if (-not $r) { return New-EpsWebResponse -Status 404 -Body @{ error = 'this request is not in the list any more - reload' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'missing' } }
            $ok = Test-EpsPendingRetry -Job "$($r.Job)" -Status "$($r.Status)" -AskedBy "$($r.RequestedBy)" -Caller "$($c.Caller.identity)" -Role "$($c.Role)"
            if (-not $ok.Allow) { return New-EpsWebResponse -Status 409 -Body @{ error = "It cannot be tried again: $($ok.Text)." } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $ok.Text } }
            $sc = if ($r.Scope -is [DBNull] -or -not "$($r.Scope)".Trim()) { $null } else { "$($r.Scope)" | ConvertFrom-Json -AsHashtable }
            $rq = New-EpsSignedJobRequest -Ctx $c -Job "$($r.Job)" -Mode "$($r.Mode)" -Scope $sc
            New-EpsWebResponse -Status 202 -Body @{ requestId = $rq; text = 'Asked again. It starts within minutes; Pending changes shows the result.' } -Audit @{ Target = $t; After = @{ requestId = $rq; job = "$($r.Job)"; mode = "$($r.Mode)" } } } }

        # ---- saved scopes (DESIGN §5.8): "pilot users" ----
        @{ Method = 'GET'; Pattern = '^/api/scopes$'; Summary = 'The saved scopes: named test groups for Preview and Apply.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            New-EpsWebResponse -Body @{ rows = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query 'SELECT Name, ObjectType, Kind, Definition, UpdatedAtUtc FROM eps.Scope ORDER BY Name')) } } }
        @{ Method = 'PUT'; Pattern = '^/api/scopes/(?<sn>[A-Za-z0-9_.-]{1,100})$'; Summary = 'Create or change a saved scope.'; Body = 'objectType: User or Device; scope: { kind, values } or { kind, property, pattern }'; Public = $true
           Role = 'Admin'; Apply = 'Engine'; Action = 'scope.change'; NeedsReason = $true; Handler = { param($c, $m)
            $t = "Scope|$($m.sn)"; $ot = "$($c.Body.objectType)"
            if ($ot -notin 'User', 'Device') { return New-EpsWebResponse -Status 400 -Body @{ error = 'objectType is User or Device' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "objectType '$ot'" } }
            $v = ConvertTo-EpsScope -ObjectType $ot -Body $c.Body.scope
            if (-not $v.Ok -or -not $v.Scope) { $e = if ($v.Error) { $v.Error } else { 'a saved scope names objects or a filter (everyone needs no scope)' }; return New-EpsWebResponse -Status 400 -Body @{ error = $e } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $e } }
            $s = Save-EpsScope -ConnectionString $c.Ctx.ConnectionString -Name $m.sn -ObjectType $ot -Scope $v.Scope -Actor $c.Caller.identity
            New-EpsWebResponse -Body @{ ok = $true; text = "Scope $($m.sn) saved." } -Audit @{ Target = $t; Before = $(if ($s.Before) { $s.Before | ConvertFrom-Json }); After = ($s.After | ConvertFrom-Json) } } }
        @{ Method = 'DELETE'; Pattern = '^/api/scopes/(?<sn>[A-Za-z0-9_.-]{1,100})$'; Summary = 'Delete a saved scope.'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'scope.delete'; NeedsReason = $true; Handler = { param($c, $m)
            $s = Remove-EpsScope -ConnectionString $c.Ctx.ConnectionString -Name $m.sn -Actor $c.Caller.identity
            if ($s.Result -ne 'ok') { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such scope' } -Audit @{ Target = "Scope|$($m.sn)"; Outcome = 'refused'; OutcomeText = 'missing' } }
            New-EpsWebResponse -Body @{ ok = $true; text = "Scope $($m.sn) deleted." } -Audit @{ Target = "Scope|$($m.sn)"; Before = ($s.Before | ConvertFrom-Json) } } }
        # the settings catalog (SETTING-INFO-1): the page renders from it, every save is validated against it
        # CONFIG-IO-1 (DESIGN §3, framework CONFIG-IO-1): the whole configuration as one file, and the check of a file to
        # import - an import is the restore path (Get-EpsConfigRestorePlan -Items): the page sends each change through its
        # own route; nothing here writes. Secrets, approvals and records are never in a file and never imported.
        @{ Method = 'GET'; Pattern = '^/api/config/export$'; Summary = 'The configuration as one JSON file: rules, tag types and values, condition types, saved scopes, the non-secret settings, the personas and monitors of the CA Policy Analyzer.'; Public = $false
           Role = 'SuperAdmin'; Action = 'config.export'; Handler = { param($c, $m)
            # 2.1.104 CONFIG-IO-1: ?sections=Rules,Setting exports only those (the GUI's ticks, the script's -Section)
            $secs = @("$($c.Query.sections)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -in $script:EpsConfigEntities })
            $x = Get-EpsConfigExport -ConnectionString $c.Ctx.ConnectionString -ExportedBy $c.Caller.identity -Version $c.Ctx.Version -TenantId $(if ($c.Ctx.TenantId) { "$($c.Ctx.TenantId)" } else { "$env:EPS_TENANT_ID" }) -Sections $secs
            $name = "eps-configuration-$([datetime]::UtcNow.ToString('yyyyMMdd-HHmm')).json"
            New-EpsWebResponse -Body ([Text.Encoding]::UTF8.GetBytes(($x | ConvertTo-Json -Depth 30))) -ContentType 'application/json' -Headers @{ 'Content-Disposition' = "attachment; filename=""$name""" } -Audit @{ Target = 'Configuration'; After = $x.counts } } }
        @{ Method = 'POST'; Pattern = '^/api/config/import-plan$'; Summary = 'What importing a configuration file would change, as the changes the pages make (new / changed / the same / refused per item). Changes nothing.'; Body = 'text: the file''s content; sections: the parts to import (optional)'; Public = $false
           Role = 'SuperAdmin'; Action = 'config.import.check'; Handler = { param($c, $m)
            # 2.1.104 CONFIG-IO-1: a newer file refused; a file from another tenant remapped by name / flagged; sections: the ticked ones
            $secs = @(@($c.Body.sections) | ForEach-Object { "$_".Trim() } | Where-Object { $_ -in $script:EpsConfigEntities })
            $f = Read-EpsConfigImportFile -File "$($c.Body.text)" -RunningVersion "$($c.Ctx.Version)" -TenantId $(if ($c.Ctx.TenantId) { "$($c.Ctx.TenantId)" } else { "$env:EPS_TENANT_ID" }) -ConnectionString $c.Ctx.ConnectionString -Sections $secs
            if (-not $f.Ok) { return New-EpsWebResponse -Status 400 -Body @{ error = $f.Error } -Audit @{ Target = 'Configuration'; Outcome = 'refused'; OutcomeText = $f.Error } }
            $p = Get-EpsConfigRestorePlan -ConnectionString $c.Ctx.ConnectionString -Items $f.Items -Import
            $p.counts.refused += $f.Refused; foreach ($n in $f.Notes) { $p.notes += $n }
            $p.from = $f.From
            $p.summary = "$(@($p.requests).Count) change(s) to make - $($p.counts.new) new, $($p.counts.changed) changed, $($p.counts.same) the same, $($p.counts.refused) refused"
            if (-not @($p.requests).Count) { $p.ok = $false; $p.reason = 'nothing to change: the configuration is as in the file already' }
            New-EpsWebResponse -Body $p -Audit @{ Target = 'Configuration'; After = $p.counts; WhatIf = $true } } }
        @{ Method = 'GET'; Pattern = '^/api/settings$'; Summary = 'Every setting with its value, its default and its explanation.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            # SETTINGS-GROUPS-1 (2.1.110, owner 2026-12-09 "page is also very noicy"): the stored rows the catalog does not know
            # (the engine's own state) are for a SuperAdmin only - the page shows them behind one closed "Engine state" link
            $sv = Get-EpsSettingsView -ConnectionString $c.Ctx.ConnectionString
            if ($c.Role -ne 'SuperAdmin') { $sv.unknown = @() }
            # 2.1.113 CUSTOMER-TRUST-LAYER-1 (PERF-GATE-1: no 6th request on Settings): the read-only card's block rides on this answer
            $tl = try { Get-EpsTrustLayerView -ConnectionString $c.Ctx.ConnectionString } catch { $null }
            if ($sv -is [System.Collections.IDictionary]) { $sv['trustLayer'] = $tl } else { $sv | Add-Member -Force -NotePropertyName trustLayer -NotePropertyValue $tl }
            # 2.1.135 D14a (owner 2026-12-14 "why do i need to apply a azure sub to create a mailbox"): where the install lives, for
            # the script commands the page shows (Initialize-EpsMailSender: the subscription id, the resource group when not rg-eps)
            $ip = Get-EpsInstallPlace -ConnectionString $c.Ctx.ConnectionString
            if ($sv -is [System.Collections.IDictionary]) { $sv['installPlace'] = $ip } else { $sv | Add-Member -Force -NotePropertyName installPlace -NotePropertyValue $ip }
            New-EpsWebResponse -Body $sv } }
        @{ Method = 'GET'; Pattern = '^/api/settings/(?<key>[A-Za-z.]{3,200})/history$'; Summary = 'The change history of one setting.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            if (-not (Get-EpsSettingEntry $m.key)) { return New-EpsWebError 404 'no such setting' }
            New-EpsWebResponse -Body @{ key = $m.key; rows = @(ConvertTo-EpsWebValue (Get-EpsSettingHistory -ConnectionString $c.Ctx.ConnectionString -Key $m.key)) } } }
        # WRITE-RIGHT-BEFORE-SAVE-1 (2.1.104): asked by the page BEFORE it saves a value that writes in the tenant (Mode Apply, the
        # automatic restore): is the Graph write permission held (the last tenant check)? Refused = the grant step, nothing saved
        @{ Method = 'GET'; Pattern = '^/api/settings/(?<key>[A-Za-z.]{3,200})/write-right$'; Summary = 'Whether a value of a setting needs a Graph write permission the engine does not hold, and the grant step. Changes nothing.'; Body = 'value: the value you want to save'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            if (-not (Get-EpsSettingEntry $m.key)) { return New-EpsWebError 404 'no such setting' }
            New-EpsWebResponse -Body (Get-EpsSettingWriteRightCheck -ConnectionString $c.Ctx.ConnectionString -Key $m.key -Value "$($c.Query.value)" -TenantId "$($c.Ctx.AuthConfig.TenantId)") } }
        @{ Method = 'PUT'; Pattern = '^/api/settings/(?<key>[A-Za-z.]{3,200})$'; Summary = 'Change a setting.'; Body = 'value; expected: the value as you saw it; confirmV1: only to switch User or Device tagging on while differences against your imported tags are open - the confirm id of exactly those differences (GET /api/v1import/parity)'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'setting.change'; NeedsReason = $true
           # review M item 3: a Targeting safety setting is refused at the click too (the handler refuses it again in the engine)
           Precheck = { param($c, $m) if (Test-EpsWebTgtProtectedSetting $m.key) { $t = "$((Get-EpsSettingEntry $m.key).label)"; New-EpsWebResponse -Status 409 -Body @{ error = "$(if ($t) { $t } else { $m.key }) is changed on Administration > People & roles > Package access (the package's settings, or its kill switch), not here - there the package's checks and its second approver apply" } -Audit @{ Target = "Setting|$($m.key)"; Outcome = 'refused'; OutcomeText = 'a Targeting safety setting: changed on Administration > People & roles > Package access only' } }
               elseif (($pe = Get-EpsSettingEntry $m.key) -and -not (Test-EpsWebRole -Have $c.Role -Need $pe.role)) { New-EpsWebResponse -Status 403 -Body @{ error = "this setting needs the $($pe.role) role (you are $($c.Role))" } -Audit @{ Target = "Setting|$($m.key)"; Outcome = 'refused'; OutcomeText = "needs $($pe.role)" } }   # 2.1.96 review N1: the catalog role at the click too
               # WRITE-RIGHT-BEFORE-SAVE-1 (2.1.104): a value that writes in the tenant, while the last tenant check found its Graph write
               # permission NOT held, is refused at the click (the engine checks again, read now)
               elseif ($pe -and ($wr = Get-EpsSettingWriteRightCheck -ConnectionString $c.Ctx.ConnectionString -Key $m.key -Value "$((ConvertTo-EpsSettingValue -Entry $pe -Value $c.Body.value).Value)" -TenantId "$($c.Ctx.AuthConfig.TenantId)").refused) { New-EpsWebResponse -Status 409 -Body @{ error = $wr.reason; writeRight = $wr } -Audit @{ Target = "Setting|$($m.key)"; Outcome = 'refused'; OutcomeText = "write right $($wr.right) not held (the last tenant check)" } }
               # V1-PARITY-1 (2.1.138): tagging is not switched on over open v1 differences without a confirmation of exactly them
               elseif ($pe -and ($vg = Test-EpsV1ParityGate -ConnectionString $c.Ctx.ConnectionString -Key $m.key -Value "$((ConvertTo-EpsSettingValue -Entry $pe -Value $c.Body.value).Value)" -Confirm "$($c.Body.confirmV1)")) { New-EpsWebResponse -Status 409 -Body @{ error = $vg.Text; v1Parity = $vg.Parity } -Audit @{ Target = "Setting|$($m.key)"; Outcome = 'refused'; OutcomeText = "open differences against the imported tags, not confirmed: $($vg.Words)" } } }
           Handler = { param($c, $m)
            $key = $m.key; $e = Get-EpsSettingEntry $key; $t = "Setting|$key"
            $no = { param($status, $text) New-EpsWebResponse -Status $status -Body @{ error = $text } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $text } }
            if (-not $e) { return & $no 404 'no such setting' }
            # review M item 3: the Targeting safety settings (kill switches, live / dry run, stops, second approvers, name prefixes)
            # change ONLY through the Targeting Groups routes - a signed request with the package's role checks and its second approver
            if (Test-EpsWebTgtProtectedSetting $key) { return & $no 409 "$($e.label) is changed on Administration > People & roles > Package access (the package's settings, or its kill switch), not here - there the package's checks and its second approver apply" }
            if (-not (Test-EpsWebRole -Have $c.Role -Need $e.role)) { return & $no 403 "this setting needs the $($e.role) role (you are $($c.Role))" }
            if ($e.editable -eq $false) { return & $no 400 "this setting is not changed here: it is set by $($e.setBy)" }
            $v = ConvertTo-EpsSettingValue -Entry $e -Value $c.Body.value
            if (-not $v.Ok) { return & $no 400 "$($e.label): $($v.Error)" }
            # WRITE-RIGHT-BEFORE-SAVE-1 (2.1.104): the GUI is not the only guard - the engine reads its own rights NOW (-Live; the last
            # tenant check when they cannot be read) and refuses a value that writes in the tenant without its Graph write permission
            $wr = Get-EpsSettingWriteRightCheck -ConnectionString $c.Ctx.ConnectionString -Key $key -Value $v.Value -Live -TenantId "$($c.Ctx.AuthConfig.TenantId)"
            if ($wr.refused) { return New-EpsWebResponse -Status 409 -Body @{ error = $wr.reason; writeRight = $wr } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "write right $($wr.right) not held ($($wr.source))" } }
            # V1-PARITY-1 (2.1.138): checked again by the engine, right before it saves - the differences as they are NOW
            $vg = Test-EpsV1ParityGate -ConnectionString $c.Ctx.ConnectionString -Key $key -Value $v.Value -Confirm "$($c.Body.confirmV1)"
            if ($vg) { return New-EpsWebResponse -Status 409 -Body @{ error = $vg.Text; v1Parity = $vg.Parity } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = "open differences against the imported tags, not confirmed: $($vg.Words)" } }
            # 2.1.146 (DESIGN 15.2b): nothing that writes tags is switched on while v1 writes them
            if (Get-Command Get-EpsOldTagSaveStop -ErrorAction SilentlyContinue) { $ot = Get-EpsOldTagSaveStop -ConnectionString $c.Ctx.ConnectionString -Key $key -Value $v.Value; if ($ot) { return & $no 409 "Not saved: $ot" } }
            # dependsOnByValue (V1-PARITY P12): what each value needs - Alert mail = sharedMailbox needs the sender mailbox,
            # = smtp the relay and its from address; dependsOn = the same for every value but the off value
            $needs = if ($e.dependsOnByValue) { @($e.dependsOnByValue."$($v.Value)") } elseif ($e.dependsOn -and $v.Value -ne "$($e.offValue)") { @($e.dependsOn) } else { @() }
            if (@($needs | Where-Object { $_ }).Count) {
                foreach ($d in @($needs | Where-Object { $_ })) { if (-not "$(Get-EpsSetting -ConnectionString $c.Ctx.ConnectionString -Name $d -Default '')".Trim()) { return & $no 400 "$($e.label) = $($v.Value) needs '$((Get-EpsSettingEntry $d).label)' to be set first" } } }
            $s = Save-EpsSetting -ConnectionString $c.Ctx.ConnectionString -Entry $e -Value $v.Value -Actor $c.Caller.identity -CheckExpected:($c.Body.PSObject.Properties.Name -contains 'expected') -Expected $c.Body.expected
            if ($s.Conflict) { return & $no 409 'someone else changed this setting after you opened the page - reload and look again' }
            $before = if ($s.BeforeSet) { @{ value = $s.Before } } else { @{ value = $null; notSet = $true } }
            if (-not $s.Saved) { return New-EpsWebResponse -Body @{ ok = $true; changed = $false; value = $v.Value; text = 'No change: the setting already has this value.' } -Audit @{ Target = $t; Before = $before; OutcomeText = 'no change' } }
            # 2.1.135 D9 (DESIGN §15.2, decision 0e376ac7 A): choosing EPS-assigned turns on "EPS fills groups" in the SAME confirm, so an
            # EPS-assigned group is never left empty (the confirm says so; the safety switch's own journaled writer, the same actor)
            $also = Set-EpsWebGroupTypeFills -ConnectionString $c.Ctx.ConnectionString -Key $key -Value $v.Value -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            New-EpsWebResponse -Body @{ ok = $true; changed = $true; value = $v.Value; text = "Saved: $($e.label).$(if ($also) { " $also" })" } -Audit @{ Target = $t; Before = $before; After = $(if ("$($c.Body.confirmV1)" -match '^[0-9a-f]{32}$' -and $key -match '^(User|Device)Tagging\.Enabled$') { @{ value = $v.Value; also = $also; v1DifferencesConfirmed = "$($c.Body.confirmV1)" } } else { @{ value = $v.Value; also = $also } }) } } }
        # INSTALL-PRO (2.0.86, Invardia GO 2026-11-05): Administration > Licence - READ ONLY (SI's _LicenceUpdates; framework
        # §12.25: the licence is written by the update job only, never pasted or uploaded) + "Claim again"
        @{ Method = 'GET'; Pattern = '^/api/license$'; Summary = 'This install''s license: the edition, validity, users against the license, the Pro features, the request and the claim.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m) New-EpsWebResponse -Body (Get-EpsLicenceView -ConnectionString $c.Ctx.ConnectionString) } }
        @{ Method = 'POST'; Pattern = '^/api/license/claim-again$'; Summary = 'Claim again: forget a refused claim or a rejected license request, so the next update run asks Invardia again.'; Public = $false
           Role = 'SuperAdmin'; Action = 'license.claim.again'; Handler = { param($c, $m)
            $before = Get-EpsLicenceView -ConnectionString $c.Ctx.ConnectionString
            $n = Clear-EpsLicenceClaim -ConnectionString $c.Ctx.ConnectionString
            New-EpsWebResponse -Body @{ ok = $true; changed = ($n -gt 0); text = $(if ($n -gt 0) { 'Done: the next update run asks Invardia again (or start the update job now on the Jobs page).' } else { 'Nothing to clear: no licence request or claim is held here yet.' }) } `
                -Audit @{ Target = 'Licence'; Before = @{ claim = $before.claim; request = $before.request } } } }
        # RIGHTS-1.7 point 2 (framework): Administration > Optional components - each one's state, its missing rights, the script that adds them
        @{ Method = 'GET'; Pattern = '^/api/optional-components$'; Summary = 'The optional components: state, rights held and missing, and the script that adds exactly those rights.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m) New-EpsWebResponse -Body (Get-EpsOptionalComponents -ConnectionString $c.Ctx.ConnectionString) } }
        # WORKER-GUI (2.0.82, owner 2026-11-05: "i didnt see the ad hybrid worker anywhere in the gui or where to configure it
        # or see the services"): Administration > Hybrid worker
        @{ Method = 'GET'; Pattern = '^/api/worker$'; Summary = 'The hybrid workers (scheduled task, AD domain, environment, version, last seen), the AD work queue, the last connection tests and how to add a worker.'; Public = $true
           Role = 'Reader'; Handler = { param($c, $m)
            $pg = Get-EpsWorkerPage -ConnectionString $c.Ctx.ConnectionString -ReleaseVersion "$($c.Ctx.Version)"
            $pg.setup = @(Get-EpsWorkerSetup -ConnectionString "$($c.Ctx.ConnectionString)" -TenantId "$($c.Ctx.AuthConfig.TenantId)")
            New-EpsWebResponse -Body $pg } }
        @{ Method = 'POST'; Pattern = '^/api/worker/test$'; Summary = 'Test the hybrid worker connection: the next cycle of a worker (of the AD environment given) answers what it is connected to. Reads AD only.'; Body = 'environment (optional); reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'worker.test.request'; NeedsReason = $true; Handler = { param($c, $m)
            $env = "$($c.Body.environment)".Trim()
            if ($env -and $env -notmatch '^[A-Za-z0-9_-]{1,50}$') { return New-EpsWebError 400 "'$env' is not an AD environment name" }
            $id = New-EpsWorkerTestPackage -ConnectionString $c.Ctx.ConnectionString -Actor $c.Caller.identity -Environment $env
            New-EpsWebResponse -Body @{ ok = $true; packageId = $id; text = "Test queued (package $id). A worker$(if ($env) { " of $env" }) answers on its next cycle (every 5 minutes) - see 'Connection tests'." } -Audit @{ Target = "WorkPackage $id"; After = @{ environment = $env } } } }
        @{ Method = 'POST'; Pattern = '^/api/worker/retry$'; Summary = 'Try a failed AD tag change again: a new change record and a new work package (the failed ones stay as they are).'; Body = 'packageId; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'worker.retry'; NeedsReason = $true; Handler = { param($c, $m)
            $pid0 = 0L; if (-not [long]::TryParse("$($c.Body.packageId)", [ref]$pid0) -or $pid0 -le 0) { return New-EpsWebError 400 'packageId: the failed work package' }
            $r = Invoke-EpsWorkPackageRetry -ConnectionString $c.Ctx.ConnectionString -PackageId $pid0 -Actor $c.Caller.identity
            if (-not $r.Ok) { return New-EpsWebResponse -Status $r.Status -Body @{ error = $r.Reason } -Audit @{ Target = "WorkPackage $pid0"; Outcome = 'refused'; OutcomeText = $r.Reason } }
            New-EpsWebResponse -Body @{ ok = $true; packageId = $r.PackageId; changeId = $r.ChangeId; text = $r.Reason } -Audit @{ Target = "WorkPackage $pid0"; After = @{ packageId = $r.PackageId; changeId = $r.ChangeId } } } }
        # 2.1.99 WORKER-FAILED-CARD-1: "Mark as handled" - a failed AD tag change leaves the card and the badge (it stays Failed
        # in the history). eps.WorkPackage is the engine's: applied by the engine from the admin's signed request, audited
        @{ Method = 'POST'; Pattern = '^/api/worker/handled$'; Summary = 'Mark a failed AD tag change as handled: it no longer counts as failed on the page, the Overview or the Operations badge.'; Body = 'packageId; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'worker.package.handled'; NeedsReason = $true; Handler = { param($c, $m)
            $pid0 = 0L; if (-not [long]::TryParse("$($c.Body.packageId)", [ref]$pid0) -or $pid0 -le 0) { return New-EpsWebError 400 'packageId: the failed work package' }
            $r = Set-EpsWorkPackageHandled -ConnectionString $c.Ctx.ConnectionString -PackageId $pid0 -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            if (-not $r.Ok) { return New-EpsWebResponse -Status $r.Status -Body @{ error = $r.Reason } -Audit @{ Target = "WorkPackage $pid0"; Outcome = 'refused'; OutcomeText = $r.Reason } }
            New-EpsWebResponse -Body @{ ok = $true; packageId = $pid0; text = $r.Reason } -Audit @{ Target = "WorkPackage $pid0"; After = @{ handled = $true } } } }
        # 2.1.99 WORKER-REMOVE-1 (owner 2026-12-07): "Remove worker" - ONE heartbeat row of a worker
        # that has not reported for more than HybridWorker.StaleMinutes (a live one is refused), a reason, audited, journaled;
        # the work packages it took stay as history. eps.WorkerHeartbeat is read-only for the web: applied by the engine
        @{ Method = 'POST'; Pattern = '^/api/worker/remove$'; Summary = 'Remove a hybrid worker that no longer reports from the list (a worker that reports is refused); its AD changes stay in the history.'; Body = 'name; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'worker.remove'; NeedsReason = $true; Handler = { param($c, $m)
            $name = "$($c.Body.name)".Trim()
            if (-not $name -or $name.Length -gt 100 -or $name -match '[\x00-\x1f]') { return New-EpsWebError 400 'name: the worker to remove (as listed on the Hybrid worker page)' }
            $r = Remove-EpsWorker -ConnectionString $c.Ctx.ConnectionString -WorkerName $name -Actor $c.Caller.identity -Reason "$($c.Body.reason)"
            if (-not $r.Ok) { return New-EpsWebResponse -Status $r.Status -Body @{ error = $r.Reason } -Audit @{ Target = "HybridWorker|$name"; Outcome = 'refused'; OutcomeText = $r.Reason } }
            New-EpsWebResponse -Body @{ ok = $true; name = $name; text = $r.Reason } -Audit @{ Target = "HybridWorker|$name"; Before = $r.Before; After = @{ removed = $true } } } }
        # 2.1.120 DRAIN (owner decision 1ae9f825, 2026-12-11: "PIM and EPS build a drain switch"): drain a worker before its server
        # is patched (it takes no new work, lets running jobs finish within a bounded wait, then says drained) / undrain it after.
        # eps.WorkerHeartbeat is read-only for the web: applied by the engine (the four drain-request columns), audited, journaled
        @{ Method = 'POST'; Pattern = '^/api/worker/drain$'; Summary = 'Drain a hybrid worker before its server is patched (no new work; running jobs finish within the wait, then it says drained) or undrain it (it takes work again; what waited runs).'; Body = 'name; drain (true = drain, false = undrain); waitMinutes (1-240, default 15; drain only); holdMinutes (0-480, default 60: after the wait the drain clears itself; drain only); expect (undrain only: the drain''s requested time as the page showed it - a newer drain is never cleared); reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'worker.drain'; NeedsReason = $true; Handler = { param($c, $m)
            $name = "$($c.Body.name)".Trim()
            if (-not $name -or $name.Length -gt 100 -or $name -match '[\x00-\x1f]') { return New-EpsWebError 400 'name: the worker to drain or undrain (as listed on the Hybrid worker page)' }
            $dv = "$($c.Body.drain)".Trim().ToLowerInvariant()
            if ($dv -notin 'true', 'false') { return New-EpsWebError 400 'drain: true (drain) or false (undrain)' }
            $dp = @{ ConnectionString = $c.Ctx.ConnectionString; WorkerName = $name; Drain = ($dv -eq 'true'); Actor = $c.Caller.identity; Reason = "$($c.Body.reason)" }
            if ($dv -eq 'false') { $dp.Expect = "$($c.Body.expect)".Trim() }   # reviewer C: the drain the page showed - a newer one is never cleared
            $wt = "$($c.Body.waitMinutes)".Trim(); $wait = 0
            if ($wt) { if (-not [int]::TryParse($wt, [ref]$wait)) { return New-EpsWebError 400 'waitMinutes: 1 to 240 (minutes)' }; $dp.WaitMinutes = $wait }
            $ht = "$($c.Body.holdMinutes)".Trim(); $hold = 0
            if ($ht) { if (-not [int]::TryParse($ht, [ref]$hold)) { return New-EpsWebError 400 'holdMinutes: 0 to 480 (minutes)' }; $dp.HoldMinutes = $hold }
            $r = Set-EpsWorkerDrain @dp
            if (-not $r.Ok) { return New-EpsWebResponse -Status $r.Status -Body @{ error = $r.Reason } -Audit @{ Target = "HybridWorker|$name"; Outcome = 'refused'; OutcomeText = $r.Reason } }
            New-EpsWebResponse -Body @{ ok = $true; name = $name; drain = ($dv -eq 'true'); text = $r.Reason } -Audit @{ Target = "HybridWorker|$name"; Before = $r.Before; After = $r.After } } }
        @{ Method = 'GET'; Pattern = '^/api/access$'; Summary = 'Who has which role in this app.'; Public = $false
           Role = 'Admin'; Handler = { param($c, $m)
            New-EpsWebResponse -Body @{ rows = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query 'SELECT Principal, ObjectId, Role, GrantedBy, GrantedAtUtc FROM eps.WebAccess ORDER BY Role DESC, Principal')) } } }
        @{ Method = 'PUT'; Pattern = '^/api/access$'; Summary = 'Give a person a role in this app.'; Body = 'principal: the UPN; role: Reader, Admin or SuperAdmin'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'access.grant'; NeedsReason = $true; Handler = { param($c, $m)
            $who = "$($c.Body.principal)".Trim().ToLowerInvariant(); $role = "$($c.Body.role)"
            if ($who -notmatch '^[^@\s''"]+@[^@\s''"]+\.[^@\s''"]+$') { return New-EpsWebResponse -Status 400 -Body @{ error = 'give the person''s user principal name' } -Audit @{ Target = "WebAccess|$who"; Outcome = 'refused'; OutcomeText = 'not a UPN' } }
            if ($role -notin 'SuperAdmin', 'Admin', 'Reader') { return New-EpsWebResponse -Status 400 -Body @{ error = 'role must be SuperAdmin, Admin or Reader' } -Audit @{ Target = "WebAccess|$who"; Outcome = 'refused'; OutcomeText = "role '$role'" } }
            $before = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ p = $who } -Query 'SELECT Principal, Role FROM eps.WebAccess WHERE Principal = @p')[0]
            if ($before.Role -eq 'SuperAdmin' -and $role -ne 'SuperAdmin' -and (Test-EpsLastSuperAdmin -ConnectionString $c.Ctx.ConnectionString -Principal $who)) { return New-EpsLastSuperAdminRefusal -Who $who }
            # SEC-AUDIT-1 S7: the grant is bound to the person's OBJECT ID now (the engine reads it from Entra), never to
            # whichever account first signs in with that name
            $oid = & $script:EpsResolveUserObjectId $who
            if (-not $oid) { return New-EpsWebResponse -Status 400 -Body @{ error = "no user '$who' in this tenant" } -Audit @{ Target = "WebAccess|$who"; Outcome = 'refused'; OutcomeText = 'no such user' } }
            # SEC-AUDIT-1 I1 (2.1.121): the last-SuperAdmin guard is part of the write itself (one statement, the other SuperAdmins read
            # under UPDLOCK + HOLDLOCK) - a demotion that would leave none changes 0 rows and is refused, also with more replicas
            # 2.1.140 SUPPORT-ADD-PERSON-1: the statement is $script:EpsAccessGrantSql (EPS-SupportChange.ps1, the engine's file) -
            # Invardia support's add writes with the SAME one
            $wrote = Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -NonQuery -Parameters @{ p = $who; o = [guid]$oid; r = $role; by = $c.Caller.identity } -Query $script:EpsAccessGrantSql
            if ([int]$wrote -lt 1) { return New-EpsLastSuperAdminRefusal -Who $who }
            New-EpsWebResponse -Body @{ ok = $true } -Audit @{ Target = "WebAccess|$who"; Before = $before; After = @{ Principal = $who; Role = $role } } } }
        @{ Method = 'DELETE'; Pattern = '^/api/access/(?<p>[^/]{3,320})$'; Summary = 'Take a person''s role away (they become a Reader).'; Public = $false
           Role = 'SuperAdmin'; Apply = 'Engine'; Action = 'access.revoke'; NeedsReason = $true; Handler = { param($c, $m)
            $who = [uri]::UnescapeDataString($m.p).ToLowerInvariant()
            $before = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ p = $who } -Query 'SELECT Principal, Role FROM eps.WebAccess WHERE Principal = @p')[0]
            if (-not $before) { return New-EpsWebError 404 'no such person in the access list' }
            if ($before.Role -eq 'SuperAdmin' -and (Test-EpsLastSuperAdmin -ConnectionString $c.Ctx.ConnectionString -Principal $who)) { return New-EpsLastSuperAdminRefusal -Who $who }
            $gone = Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -NonQuery -Parameters @{ p = $who } -Query 'DELETE FROM eps.WebAccess WHERE Principal = @p AND (Role <> ''SuperAdmin'' OR EXISTS (SELECT 1 FROM eps.WebAccess x WITH (UPDLOCK, HOLDLOCK) WHERE x.Role = ''SuperAdmin'' AND x.Principal <> @p))'
            if ([int]$gone -lt 1) { return New-EpsLastSuperAdminRefusal -Who $who }   # SEC-AUDIT-1 I1 (2.1.121): the guard in the DELETE itself
            New-EpsWebResponse -Body @{ ok = $true } -Audit @{ Target = "WebAccess|$who"; Before = $before } } }
        @{ Method = 'GET'; Pattern = '^/api/audit$'; Summary = 'The audit trail, newest first, one page at a time.'; Body = 'q; category; outcome; kind: reads or changes; from, to (UTC); page; pageSize'; Public = $true
           Role = 'Admin'; Handler = { param($c, $m)
            $pg = Get-EpsWebPaging $c.Query; $f = Get-EpsWebAuditFilter $c.Query; $f.P.k = $pg.Skip; $f.P.n = $pg.Size
            New-EpsWebResponse -Body @{ total = Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters $f.P -Query "SELECT COUNT(*) FROM eps.AuditEvent $($f.Where)"
                rows = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $f.P -Query "SELECT Id, TsUtc, Action, Actor, ActorSource, Target, Reason, Outcome, OutcomeText, BeforeJson, AfterJson, CorrelationId, RunId, WhatIf FROM eps.AuditEvent $($f.Where) ORDER BY Id DESC OFFSET @k ROWS FETCH NEXT @n ROWS ONLY")) } } }
        @{ Method = 'GET'; Pattern = '^/api/audit/export$'; Summary = 'The audit rows that match the filter as a CSV file (at most 200,000 rows).'; Body = 'q; category; outcome; kind; from; to'; Public = $true
           Role = 'Admin'; Action = 'audit.export'; Handler = { param($c, $m)
            $f = Get-EpsWebAuditFilter $c.Query; $cols = 'Id', 'TsUtc', 'Action', 'Actor', 'ActorSource', 'Target', 'Reason', 'Outcome', 'OutcomeText', 'BeforeJson', 'AfterJson', 'CorrelationId', 'RunId', 'WhatIf'
            # 2.1.96 B-H1: at most 20,000 rows inside the request (over it = 413 job, the page asks the engine); 200,000 in the job
            $cap = Get-EpsWebExportCap $c; $f.P.cap1 = $cap + 1
            # 2.1.102 (gate: /healthz waited 4.2 s while 20,001 full rows were read only to be refused): COUNT first - a narrow,
            # capped count answers "too big" in milliseconds; the rows are read only when they fit
            $n = [int](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters $f.P -Query "SELECT COUNT(*) FROM (SELECT TOP (@cap1) Id FROM eps.AuditEvent $($f.Where)) t")
            if ($n -gt $cap) { return New-EpsWebExportTooBig -Context $c -Target 'AuditEvent' }   # SEC-AUDIT-1 S9
            $rows = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters $f.P -Query "SELECT TOP (@cap1) $($cols -join ', ') FROM eps.AuditEvent $($f.Where) ORDER BY Id DESC")
            if ($rows.Count -gt $cap) { return New-EpsWebExportTooBig -Context $c -Target 'AuditEvent' }   # rows added between the two reads
            New-EpsWebTableFile -Context $c -Rows $rows -Columns $cols -FileName 'eps-audit' -Sheet 'Audit' `
                -Audit @{ Target = 'AuditEvent'; After = @{ filter = $f.Echo; rows = $rows.Count } } } }
        # 2.1.123 PRIVATE-SUPPORT-READ-1 v4 point 6 ("the product shows it to the customer in its own portal, so the customer sees
        # every support read"): the support-query journal, read-only, for every role (Reader up) - through eps.GetSupportQueryJournal
        # (EXECUTE only: the web role holds no right on the journal tables), the helper's customer-facing view behind it.
        # Fix round 3: asks for 201 rows and shows at most 200 - capped only when the 201st came back
        @{ Method = 'GET'; Pattern = '^/api/support-reads$'; Summary = 'The Support reads page: the newest 200 reads Invardia made through the support query, for every role.'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $cs = $c.Ctx.ConnectionString
            New-EpsWebResponse -Body (Get-EpsSupportReadsBody -Top 200 -Read { @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ n = 201 } -Query 'EXEC eps.GetSupportQueryJournal @Top = @n') }.GetNewClosure()) } }
        # 2.1.96 B-H1 (reviewers + owner 2026-12-06): ONE job path for a large export of EVERY grid - the page asks for the
        # grid's own export (source = its export path, filter = its query); the ENGINE runs that export's own route (its role,
        # package checks and audit) as the requester, with the 200,000-row cap, and keeps the CSV in eps.TgtReportFile
        # (Kind = Export, 7 days); the page polls the status and downloads it - nothing large is built on the web app's thread
        @{ Method = 'POST'; Pattern = '^/api/exports$'; Summary = 'Ask the engine to build a large export (more than 20,000 rows) of one grid as a CSV or Excel file.'; Body = 'source: the grid''s export path (e.g. /api/changes/export); filter: its query (an object of strings; format: xlsx = Excel)'; Answer = 'request (202 with a request id)'; Public = $false
           Role = 'Reader'; Apply = 'Engine'; Action = 'export.request'
           Precheck = { param($c, $m) $s = Resolve-EpsWebExportSource -Source "$($c.Body.source)" -Context $c; if ($s.Error) { New-EpsWebResponse -Status $s.Status -Body @{ error = $s.Error } -Audit @{ Target = 'Export'; Outcome = 'refused'; OutcomeText = $s.Error } } }
           Handler = { param($c, $m)
            # runs in the ENGINE (Config job, the requester's verified signature): the grid's own export route builds the CSV
            $x = Invoke-EpsWebExportJob -Context $c
            if ($x.Refusal) { return $x.Refusal }
            # EXPORT-XLSX-1: an Excel file is kept as base64 text (Format = xlsx), a CSV as it is (Format = csv)
            [void](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -NonQuery -Parameters @{ r = [guid]"$($c.Correlation)"; f = $x.FileName; n = [int]$x.Rows; t = $x.Csv; b = "$($c.Caller.identity)"; fm = $x.Format } `
                -Query "INSERT INTO eps.TgtReportFile (Kind, RunId, FileName, Format, RowsFlagged, Content, RequestedBy) VALUES (N'Export', @r, @f, @fm, @n, @t, @b)")
            [void](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -NonQuery -Query "DELETE FROM eps.TgtReportFile WHERE Kind = N'Export' AND CreatedAtUtc < DATEADD(day, -7, SYSUTCDATETIME())")
            $a = $x.Audit
            New-EpsWebResponse -Body @{ ok = $true; text = "The file is ready: $($x.Rows) rows ($($x.FileName)) - download it on the page you asked from (kept 7 days)." } `
                -Audit @{ Action = $(if ($a.Action) { $a.Action } else { $x.Action }); Target = $(if ($a.Target) { $a.Target } else { "Export|$($x.Source)" }); After = @{ source = $x.Source; rows = $x.Rows; file = $x.FileName; viaJob = $true; detail = $a.After } } } }
        @{ Method = 'GET'; Pattern = '^/api/exports/(?<id>[0-9a-fA-F-]{36})$'; Summary = 'The state of one large export you asked for: building, ready (rows, file name) or not done (why).'; Public = $false
           Role = 'Reader'; Handler = { param($c, $m)
            $x = Get-EpsWebExportState -Context $c -RequestId $m.id
            if ($x.Error) { return New-EpsWebError $x.Status $x.Error }
            New-EpsWebResponse -Body $x.Body } }
        @{ Method = 'GET'; Pattern = '^/api/exports/(?<id>[0-9a-fA-F-]{36})/file$'; Summary = 'Download one large export you asked for (CSV or Excel).'; Answer = 'file (CSV or xlsx)'; Public = $false
           Role = 'Reader'; Action = 'export.download'; Handler = { param($c, $m)
            $x = Get-EpsWebExportState -Context $c -RequestId $m.id -WithContent
            if ($x.Error) { return New-EpsWebResponse -Status $x.Status -Body @{ error = $x.Error } -Audit @{ Target = "Export|$($m.id)"; Outcome = 'refused'; OutcomeText = $x.Error } }
            if ($x.Body.state -ne 'ready') { return New-EpsWebResponse -Status 409 -Body @{ error = "the file is not ready ($($x.Body.state))" } -Audit @{ Target = "Export|$($m.id)"; Outcome = 'refused'; OutcomeText = "not ready: $($x.Body.state)" } }
            $fn = "$($x.Body.fileName)" -replace '[^A-Za-z0-9._-]', '_'
            # 2.1.96 review: the file (at most 25 MB) goes gzip-compressed to a client that accepts it (every browser) - about a
            # tenth of the bytes, so writing it never holds the web app's one request thread for long
            $hd = @{ 'Content-Disposition' = "attachment; filename=`"$fn`""; 'Vary' = 'Accept-Encoding' }
            # EXPORT-XLSX-1: an Excel file (kept as base64) goes as its bytes - already a zip, so no gzip on top
            if ($x.Body.format -eq 'xlsx') {
                $bytes = try { [Convert]::FromBase64String("$($x.Content)") } catch { $null }
                if (-not $bytes) { return New-EpsWebResponse -Status 409 -Body @{ error = 'the file could not be read - ask for it again' } -Audit @{ Target = "Export|$($m.id)"; Outcome = 'error'; OutcomeText = 'stored Excel file unreadable' } }
                return New-EpsWebResponse -Body $bytes -ContentType $script:EpsXlsxContentType -Headers $hd `
                    -Audit @{ Target = "Export|$($m.id)"; After = @{ source = $x.Body.source; rows = $x.Body.rows; format = 'xlsx' } }
            }
            $out = "$($x.Content)"
            if ("$(if ($c.Headers) { $c.Headers['Accept-Encoding'] })" -match '(?i)\bgzip\b') { $out = ConvertTo-EpsWebGzip -Text $out; $hd['Content-Encoding'] = 'gzip' }
            New-EpsWebResponse -Body $out -ContentType 'text/csv; charset=utf-8' -Headers $hd `
                -Audit @{ Target = "Export|$($m.id)"; After = @{ source = $x.Body.source; rows = $x.Body.rows; gzip = [bool]$hd['Content-Encoding'] } } } }
        # REPORT-MAIL-1 (2.1.99, owner 2026-12-07): "Mail this" + Administration > Alerts & reports. A subscription is a
        # configuration change: the ENGINE writes it from the Admin's signed request (Apply = Engine, checked at the click by
        # the Precheck); only the engine sends (the hourly TargetingReports job, in EPS-Mail.ps1) - never this web app
        @{ Method = 'GET'; Pattern = '^/api/reportmail$'; Summary = 'Alerts and reports by mail: every subscription - what, to whom, how often, the last mail - and the alert kinds and levels.'; Public = $false
           Role = 'Admin'; Handler = { param($c, $m)
            $rows = @(foreach ($r in @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query 'SELECT Id, Name, Kind, Source, Filter, Frequency, Recipients, AlertKinds, AlertLevel, Enabled, CreatedBy, UpdatedBy, UpdatedAtUtc, LastSentUtc, LastCheckUtc, LastResult FROM eps.ReportMail ORDER BY Kind, Name')) {
                $o = @(ConvertTo-EpsWebValue $r)[0]
                $o.Recipients = @(try { "$($r.Recipients)" | ConvertFrom-Json } catch { @() }); $o.AlertKinds = @(try { if ("$($r.AlertKinds)") { "$($r.AlertKinds)" | ConvertFrom-Json } } catch { @() })
                $o.Filter = $(try { if ("$($r.Filter)") { "$($r.Filter)" | ConvertFrom-Json } } catch { $null }); $o.Enabled = [bool]$r.Enabled
                $o })
            # WIZARD-1 v2 option A: notice = the kind's mails carry no tenant or report data (any address may get them); roleHolders =
            # who holds an EPS role (the page refuses another address for a mail that carries data at once, named with the reason)
            # 2.1.119 MAIL-2 point 6: the built-in mails too (Get Started, data quality, tamper, guard holds) - recipients and
            # Next run in the install's time zone; a part that cannot be read leaves the list empty, never the page
            $bi = try { Get-EpsWebBuiltInMails -ConnectionString $c.Ctx.ConnectionString } catch { @{ timeZone = 'UTC'; rows = @() } }
            New-EpsWebResponse -Body @{ rows = $rows; kinds = @(foreach ($k in $script:EpsAlertKinds.Keys) { [ordered]@{ id = $k; label = $script:EpsAlertKinds[$k].Label; notice = [bool]$script:EpsAlertKinds[$k].Notice } }); levels = @($script:EpsAlertLevels)
                roleHolders = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query 'SELECT LOWER(Principal) AS P FROM eps.WebAccess ORDER BY P' | ForEach-Object { "$($_.P)" }); noRole = $script:EpsReportMailNoRole
                builtin = @($bi.rows); timeZone = "$($bi.timeZone)"
                # 2.1.142 ALERT-MAIL-1 pt 3: the install's ONE saved alert level ('' = never saved: each subscription keeps its own)
                installLevel = "$(Get-EpsInstallAlertLevel -ConnectionString $c.Ctx.ConnectionString)" } } }
        @{ Method = 'POST'; Pattern = '^/api/reportmail$'; Summary = 'Mail a report or a list on a schedule, or the alerts of the kinds picked, to people with a role in Entra Policy Suite.'; Body = 'kind: report or alerts; name; recipients; report: source (the export path), filter, frequency (daily, weekly or changes); alerts: alertKinds, alertLevel (critical, standard or everything); enabled; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'report.mail.change'; NeedsReason = $true
           Precheck = { param($c, $m) Test-EpsReportMailChange -Context $c }
           Handler = { param($c, $m)
            if ($no = Test-EpsReportMailChange -Context $c) { return $no }
            $v = (ConvertTo-EpsReportMailRequest -Body $c.Body).Row
            $id = Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Scalar -Parameters (ConvertTo-EpsReportMailParameters -Row $v -Actor "$($c.Caller.identity)") `
                -Query 'INSERT INTO eps.ReportMail (Name, Kind, Source, Filter, Frequency, Recipients, AlertKinds, AlertLevel, Enabled, CreatedBy, UpdatedBy) OUTPUT INSERTED.Id VALUES (@n, @k, @s, @f, @q, @r, @ak, @al, @e, @by, @by)'
            New-EpsWebResponse -Body @{ ok = $true; id = [int]$id; text = "Saved: $($v.Name) - $(if ($v.Kind -eq 'report') { "mailed $($v.Frequency)" } else { "alerts ($($v.AlertKinds -join ', '), level $($v.AlertLevel))" }) to $($v.Recipients.Count) person(s)." } `
                -Audit @{ Target = "ReportMail|$([int]$id)"; After = @{ name = $v.Name; kind = $v.Kind; source = $v.Source; frequency = $v.Frequency; recipients = @($v.Recipients); alertKinds = @($v.AlertKinds); alertLevel = $v.AlertLevel; enabled = $v.Enabled } } } }
        @{ Method = 'PUT'; Pattern = '^/api/reportmail/(?<id>\d{1,9})$'; Summary = 'Change one mail subscription: its recipients, how often, the alert kinds and level, on or off.'; Body = 'as for POST /api/reportmail'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'report.mail.change'; NeedsReason = $true
           Precheck = { param($c, $m) Test-EpsReportMailChange -Context $c -Id ([int]$m.id) }
           Handler = { param($c, $m)
            if ($no = Test-EpsReportMailChange -Context $c -Id ([int]$m.id)) { return $no }
            $v = (ConvertTo-EpsReportMailRequest -Body $c.Body).Row
            $b = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ i = [int]$m.id } -Query 'SELECT Name, Kind, Source, Frequency, Recipients, AlertKinds, AlertLevel, Enabled FROM eps.ReportMail WHERE Id = @i')[0]
            $p = (ConvertTo-EpsReportMailParameters -Row $v -Actor "$($c.Caller.identity)") + @{ i = [int]$m.id }
            [void](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -NonQuery -Parameters $p -Query 'UPDATE eps.ReportMail SET Name = @n, Kind = @k, Source = @s, Filter = @f, Frequency = @q, Recipients = @r, AlertKinds = @ak, AlertLevel = @al, Enabled = @e, UpdatedBy = @by, UpdatedAtUtc = SYSUTCDATETIME() WHERE Id = @i')
            New-EpsWebResponse -Body @{ ok = $true; text = "Saved: $($v.Name)$(if (-not $v.Enabled) { ' (off - nothing is mailed)' })." } `
                -Audit @{ Target = "ReportMail|$($m.id)"; Before = $(if ($b) { @{ name = "$($b.Name)"; frequency = "$($b.Frequency)"; recipients = "$($b.Recipients)"; alertKinds = "$($b.AlertKinds)"; alertLevel = "$($b.AlertLevel)"; enabled = [bool]$b.Enabled } }); After = @{ name = $v.Name; frequency = $v.Frequency; recipients = @($v.Recipients); alertKinds = @($v.AlertKinds); alertLevel = $v.AlertLevel; enabled = $v.Enabled } } } }
        @{ Method = 'DELETE'; Pattern = '^/api/reportmail/(?<id>\d{1,9})$'; Summary = 'Stop one mail subscription (it is removed; the mails already sent stay in the audit trail).'; Body = 'reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'report.mail.delete'; NeedsReason = $true; Handler = { param($c, $m)
            $b = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ i = [int]$m.id } -Query 'SELECT Name, Kind, Recipients FROM eps.ReportMail WHERE Id = @i')[0]
            if (-not $b) { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such subscription' } -Audit @{ Target = "ReportMail|$($m.id)"; Outcome = 'refused'; OutcomeText = 'missing' } }
            # 2.1.99 review: this hard delete of eps.ReportMail is allowed - SEC-AUDIT-1 S1 is about the WEB app writing
            # configuration; this handler runs in the ENGINE (Apply = 'Engine') from a signed request and is audited
            [void](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -NonQuery -Parameters @{ i = [int]$m.id } -Query 'DELETE FROM eps.ReportMail WHERE Id = @i')
            New-EpsWebResponse -Body @{ ok = $true; text = "Stopped: $($b.Name) - nothing more is mailed." } -Audit @{ Target = "ReportMail|$($m.id)"; Before = @{ name = "$($b.Name)"; kind = "$($b.Kind)"; recipients = "$($b.Recipients)" } } } }
        # 2.1.119 MAIL-2 point 2 (framework 12.11, Invardia 2026-12-11): Administration > Alerts & reports > Notifications - per
        # recipient the page the mail's button opens, each report / alert type on or off, a severity floor for alerts. The
        # list is read here; a change is a configuration change the ENGINE writes from the Admin's signed request (as the
        # subscriptions above). The senders read it at send time (EPS-Mail.ps1 Split-EpsMailRecipients).
        @{ Method = 'GET'; Pattern = '^/api/mailprefs$'; Summary = 'Notifications: every mail recipient Entra Policy Suite knows, with the page their mail button opens, the mail types switched off and the alert severity floor.'; Public = $false
           Role = 'Admin'; Handler = { param($c, $m)
            $known = Get-EpsMailPrefKnown -ConnectionString $c.Ctx.ConnectionString
            $st = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Query 'SELECT Recipient, Audience, OffTypes, SeverityFloor, UpdatedBy, UpdatedAtUtc FROM eps.MailRecipientPref')) { if ($r -and "$($r.Recipient)".Trim()) { $st["$($r.Recipient)".Trim().ToLowerInvariant()] = $r } }
            $addrs = @(@($known.Keys) + @($st.Keys) | Select-Object -Unique | Sort-Object)
            # 2.1.121 walk-through: a saved change the engine has not applied yet (a Config request for PUT /api/mailprefs still in
            # flight) - the row keeps "Saving - followed until it is applied" after a reload, read from the server
            $pend = Get-EpsMailPrefPending -ConnectionString $c.Ctx.ConnectionString
            $isSuper = "$($c.Role)" -eq 'SuperAdmin'
            $rows = @(foreach ($a in $addrs) {
                $s = $st[$a]; $v = if ($s) { ConvertFrom-EpsMailPrefRow $s } else { @{ Audience = ''; Off = @(); Floor = '' } }
                # 2.1.121 walk-through (GUI rule 2): Change is greyed for an Admin on a SuperAdmin's row ("needs: SuperAdmin") - the
                # same check the change itself runs (Test-EpsMailPrefChange), never hidden
                $needs = ''
                if (-not $isSuper) { $rr = Get-EpsMailPrefRecipientRole -ConnectionString $c.Ctx.ConnectionString -Address $a; if (-not $rr.Resolved -or $rr.Role -eq 'SuperAdmin') { $needs = 'SuperAdmin' } }
                [ordered]@{ address = $a; sources = @(if ($known.Contains($a)) { $known[$a] } else { 'no longer a recipient' }); audience = $v.Audience; off = @($v.Off); floor = $v.Floor
                    updatedBy = $(if ($s) { "$($s.UpdatedBy)" }); updatedAtUtc = $(if ($s -and $s.UpdatedAtUtc -is [datetime]) { ConvertTo-EpsWebTime ([datetime]$s.UpdatedAtUtc) })
                    pending = [bool]$pend.Contains($a); needs = $needs } })
            $ty = Get-EpsMailPrefTypes
            New-EpsWebResponse -Body @{ rows = $rows
                types = @(foreach ($k in $ty.Keys) { [ordered]@{ id = $k; label = $ty[$k] } })
                audiences = @(foreach ($k in $script:EpsMailAudiences.Keys) { [ordered]@{ id = $k; label = $script:EpsMailAudiences[$k].Label; page = $script:EpsMailAudiences[$k].Page; what = $script:EpsMailAudiences[$k].What } })
                floors = @(foreach ($k in $script:EpsMailFloors.Keys) { [ordered]@{ id = $k; label = $script:EpsMailFloors[$k] } })
                pinned = $script:EpsMailPinnedText } } }
        @{ Method = 'PUT'; Pattern = '^/api/mailprefs$'; Summary = 'Change the notifications of one mail recipient: the page their mail button opens, the mail types switched off and the alert severity floor (all at their default = the mails as before).'; Body = 'recipient (a mail address Entra Policy Suite mails); audience: empty, soc, posture or manager; off: the mail types switched off; floor: empty, warning or critical; reason'; Public = $false
           Role = 'Admin'; Apply = 'Engine'; Action = 'mail.pref.change'; NeedsReason = $true
           Precheck = { param($c, $m) Test-EpsMailPrefChange -Context $c }
           Handler = { param($c, $m)
            if ($no = Test-EpsMailPrefChange -Context $c) { return $no }
            $v = (ConvertTo-EpsMailPrefRequest -Body $c.Body).Row
            $b = @(Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -Parameters @{ a = $v.Recipient } -Query 'SELECT Audience, OffTypes, SeverityFloor FROM eps.MailRecipientPref WHERE Recipient = @a')[0]
            $dbn = [DBNull]::Value
            [void](Invoke-EpsSql -ConnectionString $c.Ctx.ConnectionString -NonQuery -Parameters @{ a = $v.Recipient; au = $(if ($v.Audience) { $v.Audience } else { $dbn }); o = $(if (@($v.Off).Count) { ConvertTo-Json -InputObject @($v.Off) -Compress } else { $dbn }); f = $(if ($v.Floor) { $v.Floor } else { $dbn }); by = "$($c.Caller.identity)" } `
                -Query 'MERGE eps.MailRecipientPref WITH (HOLDLOCK) AS t USING (SELECT @a AS Recipient) AS s ON t.Recipient = s.Recipient WHEN MATCHED THEN UPDATE SET Audience = @au, OffTypes = @o, SeverityFloor = @f, UpdatedBy = @by, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Recipient, Audience, OffTypes, SeverityFloor, UpdatedBy) VALUES (@a, @au, @o, @f, @by);')
            $def = -not $v.Audience -and -not @($v.Off).Count -and -not $v.Floor
            New-EpsWebResponse -Body @{ ok = $true; text = "Saved: $($v.Recipient)$(if ($def) { ' - every mail as before' })." } `
                -Audit @{ Target = "MailRecipientPref|$($v.Recipient)"; Before = $(if ($b) { @{ audience = "$($b.Audience)"; off = "$($b.OffTypes)"; floor = "$($b.SeverityFloor)" } }); After = @{ audience = $v.Audience; off = @($v.Off); floor = $v.Floor } } } }
        # 2.1.152 BREAKGLASS-PAGE-1 (owner 2026-12-18): Security > Break-glass - its routes live in EPS-BreakGlassPage.ps1
        if (Get-Command Get-EpsBreakGlassPageWebRoutes -ErrorAction SilentlyContinue) { Get-EpsBreakGlassPageWebRoutes }
        # 2.1.156 AUTHREG-TAP-1: Temporary Access Pass in bulk (Conditional Access > Registration) - its routes live in EPS-AuthRegTap.ps1
        if (Get-Command Get-EpsAuthRegTapWebRoutes -ErrorAction SilentlyContinue) { Get-EpsAuthRegTapWebRoutes }
        # 2.1.160 EXPOSURE-CLEANUP-1: Exposure Clean-up's facts (Community, read only) - its routes live in EPS-Exposure.ps1; the sign-off and the buttons are Pro
        if (Get-Command Get-EpsExposureWebRoutes -ErrorAction SilentlyContinue) { Get-EpsExposureWebRoutes }
        # EPS PRO (2026-11-05): the Pro package's own routes (pro/engine/*.ps1: each file's Get-EpsPro<Name>WebRoutes) - each checks its licence
        foreach ($pf in @(Get-Command -Name 'Get-EpsPro*WebRoutes' -CommandType Function -ErrorAction SilentlyContinue)) { & $pf }
    )
}

# ---- the API reference (framework APIDOC-1) ---------------------------------------------------------------------------
# Generated from the route table, never a hand-kept list: every route carries Summary (plain words), where useful Body (its
# parameters) and Answer, and Public. Public is FAIL CLOSED (APIDOC-1 item 6, owner 2026-11-01: the public reference shows only what an
# integrator needs): absent = not public; a DELETE, a SuperAdmin route, or a route whose path, action or text
# names a forbidden area is never public, even when marked. The full reference is shown only in the signed-in GUI,
# filtered to the person's role; the public profile is what is handed to invardia.com.
$script:EpsApiPublicForbidden = '(?i)break.?glass|emergency|restore|backup|support|diagnos|bundle|token|secret|password|credential|sign.?in|sign.?out|signature|signed|auth|access|security|\bkey\b|api.?key|/me\b|setting'

# ---- 2.1.99 SETTING-OFF-VISIBLE-1 (owner 2026-12-07: "it is important that all pages show if a setting is off, so we
# understand why something isnt working"): every switch, setting, mode, licence and prerequisite that is OFF, for the bar
# under the title of every page (app.js offBar). Each source is read the way the code that acts on it reads it (the
# setting with its catalog default, the package mode of Get-EpsTgtPackageSettings, the kill switches and open stops of
# Get-EpsTgtStops, the licence of /api/me, the mail sender and the worker of the Get Started check, the schedule of
# /api/jobs, the update job's setup.rights and health.jobs-converge). DESIGN §14 web budget: the ENGINE computes the whole list
# (2.1.101 OFFSWITCH-STORED-1); 2.1.131 SETTING-OFF-BAR-1 pt 2: the web app reads it together with the setting values in ONE
# SELECT at every page load and makes the setting lines from the values read now (Get-EpsOffSwitchesLive) - no cache anywhere.
# the ONE read of GET /api/offswitches: the stored list (u), the setting values the setting lines use (s), the targeting packages (p)
$script:EpsOffLiveQuery = "SELECT N'u' AS Src, Name, Value, UpdatedAtUtc AS At FROM eps.UplinkState WHERE Name = N'offswitches' UNION ALL SELECT N's', Name, Value, NULL FROM eps.Setting WHERE Name LIKE N'%Enabled' OR Name LIKE N'Targeting.Membership.%' OR Name LIKE N'Mail.%' UNION ALL SELECT N'p', PackageId, CAST(Enabled AS NVARCHAR(1)), NULL FROM eps.TgtPackage"
# 2.1.141 SETTING-OFF-BAR-1 pt 1: the switches the bar names are the catalog settings marked "offBar": true (not every name
# ending in Enabled - TamperMonitor.AutoRestore and the two RunOnDirectoryChange switches were missed). Their names come from the
# catalog (keys checked by Test-EpsSettingsCatalog: letters and dots only) and are added to the setting read by name.
function Get-EpsOffBarKeys {
    # PURE. The catalog's marked switches: boolean, "offBar": true, a safe key
    param([AllowNull()][object]$Catalog)
    if (-not $Catalog) { return @() }
    @(@($Catalog.settings) | Where-Object { $_ -and $_.offBar -eq $true -and "$($_.type)" -eq 'boolean' -and "$($_.key)" -cmatch '^[A-Z][A-Za-z]+(\.[A-Z][A-Za-z]+)+$' } | ForEach-Object { "$($_.key)" })
}
function Get-EpsOffSettingFilter {
    # PURE. The WHERE of the eps.Setting read: the old name patterns plus every marked switch by name
    param([AllowNull()][object]$Catalog)
    $w = "Name LIKE N'%Enabled' OR Name LIKE N'Targeting.Membership.%' OR Name LIKE N'Mail.%'"
    $ks = @(Get-EpsOffBarKeys -Catalog $Catalog | Where-Object { $_ -notlike '*Enabled' })
    if ($ks.Count) { $w += " OR Name IN ($((@($ks | ForEach-Object { "N'$_'" })) -join ', '))" }
    $w
}
function Get-EpsOffLiveQuery {
    # PURE. $script:EpsOffLiveQuery with the marked switches added to its eps.Setting read
    param([AllowNull()][object]$Catalog)
    $script:EpsOffLiveQuery.Replace("FROM eps.Setting WHERE Name LIKE N'%Enabled' OR Name LIKE N'Targeting.Membership.%' OR Name LIKE N'Mail.%'", "FROM eps.Setting WHERE $(Get-EpsOffSettingFilter -Catalog $Catalog)")
}
# the areas of the GUI (the menu's top entries); 'All' = an item every page shows (all jobs off)
$script:EpsOffAreas = @('Get Started', 'Conditional Access', 'Intune', 'Tagging', 'Targeting', 'Identity Gaps', 'Operations', 'Administration')
# a setting's area by its catalog group (a group not named here: Administration)
$script:EpsOffGroupAreas = @{ Platform = @('All'); CommitQueue = @('Tagging'); UserTagging = @('Tagging'); DeviceTagging = @('Tagging'); TamperMonitor = @('Tagging')
    CAPolicyAnalyzer = @('Conditional Access'); CA = @('Conditional Access'); NamedLocations = @('Conditional Access'); CaOptions = @('Conditional Access')
    IdentityReport = @('Identity Gaps'); SignInMethods = @('Identity Gaps'); ProPasskey = @('Identity Gaps'); ProStale = @('Identity Gaps'); ProLicenseOpt = @('Identity Gaps')
    Uplink = @('Operations', 'Administration'); Update = @('Operations', 'Administration'); Backup = @('Operations', 'Administration')
    TargetingSync = @('Targeting', 'Conditional Access', 'Intune'); TargetingMembership = @('Targeting'); TargetingReports = @('Targeting') }
# a job's area (Targeting* = Targeting; any other job: Operations only)
$script:EpsOffJobAreas = @{ UserTagging = 'Tagging'; DeviceTagging = 'Tagging'; TamperMonitor = 'Tagging'; IdentityReport = 'Identity Gaps'; SignInMethods = 'Identity Gaps'
    NamedLocations = 'Conditional Access'; CAPolicyAnalyzer = 'Conditional Access'; CaOptions = 'Conditional Access' }
# the words the targeting code refuses with (Get-EpsTgtFeatureOff - its -What texts)
$script:EpsOffTextOverride = @{
    'TargetingReports.Enabled' = 'No targeting report is made or mailed; Send now is refused.' }

function New-EpsOffItem {
    # PURE. One line of the off list: { key, area (the first), areas, kind, title, text, where, link (a GUI hash), role }
    param([Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][string[]]$Areas, [Parameter(Mandatory)][string]$Title, [string]$Text, [string]$Where, [string]$Link, [string]$Role, [string]$Kind = 'setting')
    if ("$Text".Length -gt 400) { $Text = "$Text".Substring(0, 400) + '...' }
    [ordered]@{ key = $Key; area = $Areas[0]; areas = @($Areas); kind = $Kind; title = $Title; text = "$Text"; where = "$Where"; link = "$Link"; role = "$Role" }
}

function Get-EpsOffSwitchesStored {
    <# 2.1.101 OFFSWITCH-STORED-1: GET /api/offswitches - the list the ENGINE last computed (eps.UplinkState 'offswitches',
       written by Save-EpsOffSwitchesStored in the hourly Uplink job and after every configuration request). One SELECT, never
       throws. Not computed yet = an empty list that says so (pending), never a guess. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $none = { param($why) [ordered]@{ items = @(); count = 0; readAtUtc = $null; unread = @($why); areas = @(); pending = $true } }
    try {
        $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Value, UpdatedAtUtc FROM eps.UplinkState WHERE Name = N'offswitches'")[0]
        if (-not $r -or -not "$($r.Value)") { return (& $none 'the list is computed by the engine every hour and after each settings change - not yet on this install') }
        $v = "$($r.Value)" | ConvertFrom-Json
        $v | Add-Member -Force -NotePropertyName storedAtUtc -NotePropertyValue ([datetime]::SpecifyKind([datetime]$r.UpdatedAtUtc, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"))
        $v
    } catch { & $none 'the stored list could not be read' }
}

function Get-EpsOffSwitchesLive {
    <# 2.1.131 SETTING-OFF-BAR-1 pt 2 (Invardia code audit 115: the bar reads the stored value every time and is gone at the next
       page load once the setting is on): GET /api/offswitches. ONE SELECT at every request, no cache ($script:EpsOffLiveQuery):
       the engine's stored list (the licence, worker, schedule and rights lines), the setting values (eps.Setting) and the targeting
       packages (eps.TgtPackage). The lines made from settings (Get-EpsOffSettingItems: the feature switches, EPS fills groups, the
       kill switches, the alert mail) are made HERE from the values read now and replace the stored ones; a job line whose switch is
       off now goes. Nothing stored yet = pending, as before. Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    $none = { param($why) [ordered]@{ items = @(); count = 0; readAtUtc = $null; unread = @($why); areas = @(); pending = $true } }
    $rows = $null
    $cat = $null; try { $cat = (Get-EpsSettingsCatalog).Catalog } catch { $cat = $null }   # 2.1.141: read first - its marked switches are read by name
    try { $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query (Get-EpsOffLiveQuery -Catalog $cat)) } catch { return (& $none 'the stored list could not be read') }
    $st = @($rows | Where-Object { $_ -and "$($_.Src)" -eq 'u' })[0]
    if (-not $st -or $st.Value -is [DBNull] -or -not "$($st.Value)") { return (& $none 'the list is computed by the engine every hour and after each settings change - not yet on this install') }
    $v = $null
    try { $v = "$($st.Value)" | ConvertFrom-Json } catch { return (& $none 'the stored list could not be read') }
    $storedAt = $(try { [datetime]::SpecifyKind([datetime]$st.At, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") } catch { $null })
    $set = @{}; $pk = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $rows) {
        if (-not $r) { continue }
        $val0 = if ($null -eq $r.Value -or $r.Value -is [DBNull]) { '' } else { "$($r.Value)" }
        if ("$($r.Src)" -eq 's') { $set["$($r.Name)"] = $val0 }
        elseif ("$($r.Src)" -eq 'p' -and $val0 -ne '0') { $pk.Add("$($r.Name)") }
    }
    # 2.1.141 NON-INTRUSIVE: the Pro lines (licence.*) of a list the engine stored before 2.1.141 are left out - Community never sees them
    $stored = @(@($v.items) | Where-Object { $_ -and "$($_.key)" -notlike 'licence.*' })
    $unread = [System.Collections.Generic.List[string]]::new(); foreach ($u in @($v.unread)) { if ("$u" -and "$u" -notin 'settings', 'targeting packages') { $unread.Add("$u") } }   # both read just now
    if (-not $cat) {
        # no catalog = the setting lines cannot be made: the stored list as the engine wrote it, said so
        if (-not $unread.Contains('settings catalog')) { $unread.Add('settings catalog') }
        return [ordered]@{ items = @($stored); count = $stored.Count; readAtUtc = $v.readAtUtc; storedAtUtc = $storedAt; unread = @($unread); areas = @($v.areas); edition = "$($v.edition)" }
    }
    # the licence as the engine read it (its stored edition; an older stored list: Community when it holds the licence lines)
    $pro = if ("$($v.edition)") { "$($v.edition)" -ne 'community' } else { -not @(@($v.items) | Where-Object { $_ -and "$($_.kind)" -eq 'licence' }).Count }
    $si = Get-EpsOffSettingItems -Settings $set -Catalog $cat -Pro $pro -Packages @($pk)
    $byKey = @{}; foreach ($s in @($cat.settings)) { $byKey["$($s.key)"] = $s }
    $on = { param($n, $d) "$(if ($set.ContainsKey($n) -and "$($set[$n])" -ne '') { $set[$n] } else { $d })".Trim().ToLowerInvariant() -eq 'true' }
    $jobsOn = & $on 'Platform.JobsEnabled' 'true'
    $fromSettings = { param($it) "$($it.kind)" -in 'setting', 'mode', 'stop' -or "$($it.key)" -in 'Mail.Sender', 'Mail.Recipients' }
    $jobGone = { param($it)
        if ("$($it.kind)" -ne 'job' -or "$($it.key)" -notlike 'job.*') { return $false }
        if (-not $jobsOn) { return $true }
        $fk = "$("$($it.key)".Substring(4)).Enabled"
        [bool]($byKey[$fk] -and -not (& $on $fk "$($byKey[$fk].default)")) }
    $keep = @($stored | Where-Object { -not (& $fromSettings $_) -and -not (& $jobGone $_) })
    # the engine's order: the setting lines, the licence lines, the mail lines, then the rest
    $items = @(@($si.Items) + @($keep | Where-Object { "$($_.kind)" -eq 'licence' }) + @($si.Mail) + @($keep | Where-Object { "$($_.kind)" -ne 'licence' }))
    [ordered]@{ items = $items; count = $items.Count; readAtUtc = $v.readAtUtc; settingsReadAtUtc = $NowUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"); storedAtUtc = $storedAt; unread = @($unread); areas = @($(if (@($v.areas).Count) { $v.areas } else { $script:EpsOffAreas })); edition = "$($v.edition)" }
}

function Save-EpsOffSwitchesStored {
    # 2.1.101 OFFSWITCH-STORED-1 (ENGINE only: the Uplink job, the Config job and the 5-minute tick): compute the list and store it for the web
    # app. Never throws - a failure keeps the last stored list.
    # -IfOlderThanMinutes (the 5-minute tick, review 2.1.101): only when nothing is stored or the stored list is older - so an
    # install with its jobs switched off (no Uplink run) still shows what is off, at most that many minutes late
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) }, [int]$IfOlderThanMinutes = 0)
    try {
        if ($IfOlderThanMinutes -gt 0) {
            $age = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT DATEDIFF(MINUTE, UpdatedAtUtc, SYSUTCDATETIME()) AS Age FROM eps.UplinkState WHERE Name = N'offswitches'")[0]
            if ($age -and $null -ne $age.Age -and [int]$age.Age -lt $IfOlderThanMinutes) { return }
        }
        $v = Get-EpsOffSwitches -ConnectionString $ConnectionString -Refresh
        $j = ConvertTo-Json -InputObject $v -Depth 8 -Compress
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $j } -Query "MERGE eps.UplinkState AS d USING (SELECT N'offswitches' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'offswitches', @v);" | Out-Null
        & $Log 'Info' "switched-off list stored for the web app: $(@($v.items).Count) item(s)"
    } catch { & $Log 'Warning' "the switched-off list could not be stored ($((("$($_.Exception.Message)") -split "`n")[0])) - the last stored list stays" }
}

function Get-EpsOffSwitches {
    <#
      The ENGINE's whole list (Save-EpsOffSwitchesStored stores it for GET /api/offswitches): @{ items = [New-EpsOffItem ...];
      count; readAtUtc; unread = [the sources that could not be read]; areas; edition }. Read only, never throws, never cached
      (2.1.131; -Refresh is kept for the callers and changes nothing). A source that cannot be read is named in unread - it is
      never reported as off (no guess).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$Refresh)
    $items = [System.Collections.Generic.List[object]]::new(); $unread = [System.Collections.Generic.List[string]]::new()
    $add = { param($k, $a, $t, $x, $w, $l, $r, $kind) $items.Add((New-EpsOffItem -Key $k -Areas $a -Title $t -Text $x -Where $w -Link $l -Role $r -Kind $kind)) }
    $sqlRows = { param($q) @(Invoke-EpsSql -ConnectionString $ConnectionString -Query $q) }
    $allTgt = @('Targeting', 'Conditional Access', 'Intune')

    # -- the settings (eps.Setting, the catalog's default when not set - Get-EpsSetting's rule) --
    $set = @{}; $setOk = $true
    # 2.1.141 SETTING-OFF-BAR-1 pt 1: the catalog first - its marked switches ("offBar": true) are read by name too
    $cat = $null; try { $cat = (Get-EpsSettingsCatalog).Catalog } catch { $unread.Add('settings catalog') }
    try { foreach ($r in (& $sqlRows "SELECT Name, Value FROM eps.Setting WHERE Name LIKE N'%Enabled' OR Name LIKE N'Targeting.Membership.%' OR Name LIKE N'Mail.%' OR Name = N'HybridWorker.StaleMinutes'$(if ($cat) { " OR $(Get-EpsOffSettingFilter -Catalog $cat)" })")) { $set["$($r.Name)"] = $(if ($null -eq $r.Value -or $r.Value -is [DBNull]) { '' } else { "$($r.Value)" }) } }
    catch { $setOk = $false; $unread.Add('settings') }
    $val = { param($n, $d) if ($set.ContainsKey($n) -and "$($set[$n])" -ne '') { "$($set[$n])" } else { "$d" } }
    $on = { param($n, $d = 'false') "$(& $val $n $d)".Trim().ToLowerInvariant() -eq 'true' }
    $grpLabel = @{}; $byKey = @{}
    if ($cat) { foreach ($g in @($cat.groups)) { $grpLabel["$($g.id)"] = "$($g.label)" }; foreach ($s in @($cat.settings)) { $byKey["$($s.key)"] = $s } }
    $roleOf = { param($k, $d = 'Admin') if ($byKey[$k] -and "$($byKey[$k].role)") { "$($byKey[$k].role)" } else { $d } }

    # -- the licence (as /api/me reads it): Community = the Pro features are off --
    $edition = 'community'
    if (Get-Command Get-EpsLicence -ErrorAction SilentlyContinue) { try { $e0 = "$((Get-EpsLicence -ConnectionString $ConnectionString).Edition)"; if ($e0) { $edition = $e0 } } catch { $edition = 'community' } }
    $pro = $edition -ne 'community'

    # -- eps.TgtPackage: the enabled packages (their kill switches; Get-EpsTgtPackages reads them the same way) --
    $pk = [System.Collections.Generic.List[string]]::new()
    try {
        foreach ($r in (& $sqlRows 'SELECT PackageId, Enabled FROM eps.TgtPackage')) {
            if ($null -ne $r.Enabled -and $r.Enabled -isnot [DBNull] -and -not [bool]$r.Enabled) { continue }
            $pk.Add("$($r.PackageId)")
        }
    } catch { $unread.Add('targeting packages') }

    # 2.1.131 SETTING-OFF-BAR-1 pt 2: the lines made from the setting values alone come from ONE pure function - the web app makes
    # the same lines from eps.Setting at every page load (Get-EpsOffSwitchesLive); the engine here, for its stored list
    $si = if ($setOk) { Get-EpsOffSettingItems -Settings $set -Catalog $cat -Pro $pro -Packages @($pk) } else { @{ Items = @(); Mail = @() } }
    foreach ($x in @($si.Items)) { $items.Add($x) }

    # -- Targeting: the open stops are NOT switched-off settings (2.1.111, owner 2026-12-09 on the screenshot of the bar "EPS-assigned
    #    groups: 31 groups are stopped" with a "Turn on" link): they are shown on Guards / Safety stops and in Home's attention
    #    line only. SUPERSEDES the three stop items (tenant, package, groups) of this list.

    # -- the Pro features on a Community licence (Test-EpsProFeatureForEdition: Community = off), one line per area --
    # DROPPED 2.1.141 NON-INTRUSIVE (framework, clarified 2026-12-15: "a Pro feature is named only where it lives, never as a
    # nag"): Community no longer gets these Pro lines in the bar on every page. The menu entry marked (Pro) and the License page
    # stay where the Pro features live. The edition is still stored with the list ($edition) for the web's live read.

    foreach ($x in @($si.Mail)) { $items.Add($x) }

    # -- the hybrid worker (the Get Started hybrid check; HybridWorker.StaleMinutes; Get-EpsWorkersHung) --
    try {
        $w = @(& $sqlRows 'SELECT WorkerName, LastSeenUtc FROM eps.WorkerHeartbeat')
        $stale = 15; [void][int]::TryParse("$(& $val 'HybridWorker.StaleMinutes' '15')", [ref]$stale); if ($stale -lt 5) { $stale = 15 }
        # 2.1.135 (owner 2026-12-14: "hybid is optional, as many dont have ad"): the line shows only when the tenant HAS AD-synced users
        # (Get-EpsAdSyncedUsersState) and no worker reports. 2.1.147 (owner 2026-12-17: "why do you mention a hybrid worker when not
        # enabled"): users not read yet = nothing is said (every rule carries an AD value, so the rules say nothing about the tenant)
        $adSy = if (Get-Command Get-EpsAdSyncedUsersState -ErrorAction SilentlyContinue) { try { Get-EpsAdSyncedUsersState -ConnectionString $ConnectionString } catch { $null } } else { $null }
        if (-not $w.Count -and $adSy -eq $true) { & $add 'worker.none' @('Tagging', 'Operations', 'Get Started') 'No hybrid worker reports' 'Your tenant has AD-synced users, but no hybrid worker is installed: their tags are not written in AD.' 'Operations > Jobs > Hybrid worker' '#worker' 'Admin' 'prerequisite' }
        foreach ($x in $w) {
            if ($x.LastSeenUtc -is [datetime] -and ($NowUtc - [datetime]$x.LastSeenUtc).TotalMinutes -gt $stale) {
                & $add "worker.stale.$($x.WorkerName)" @('Tagging', 'Operations') "The hybrid worker $($x.WorkerName) does not report" "Last seen $([int]($NowUtc - [datetime]$x.LastSeenUtc).TotalMinutes) minutes ago (late after $stale): AD tag changes wait for it. A worker no longer used is removed on the Hybrid worker page." 'Operations > Jobs > Hybrid worker' '#worker' 'Admin' 'prerequisite'
            }
        }
        if (Get-Command Get-EpsWorkersHung -ErrorAction SilentlyContinue) {
            foreach ($h in @(Get-EpsWorkersHung -ConnectionString $ConnectionString -NowUtc $NowUtc)) { if ($h) { & $add "worker.hung.$($h.name)" @('Tagging', 'Operations') "The hybrid worker $($h.name) hangs" "Its scheduled task has been running since $($h.sinceUtc): it takes no new AD work until it is restarted." 'Operations > Jobs > Hybrid worker' '#worker' 'Admin' 'prerequisite' } }
        }
        # 2.1.120 (admin walk-through): a drained / draining worker takes no AD work - said here, with how long and what waits
        if (Get-Command Get-EpsWorkersDrained -ErrorAction SilentlyContinue) {
            foreach ($d in @(Get-EpsWorkersDrained -ConnectionString $ConnectionString -NowUtc $NowUtc)) { if ($d) { & $add "worker.drain.$($d.name)" @('Tagging', 'Operations') $d.title $d.text 'Operations > Jobs > Hybrid worker' '#worker' 'Admin' 'prerequisite' } }
        }
    } catch { $unread.Add('hybrid worker') }

    # -- the schedule (eps.JobSchedule, as /api/jobs reads it): a job switched off, or manual where it runs by itself --
    if ($setOk -and (& $on 'Platform.JobsEnabled' 'true')) {
        try {
            $def = @{}; foreach ($d in @(Get-EpsDefaultJobSchedule)) { $def["$($d.Job)"] = $d }
            foreach ($r in (& $sqlRows 'SELECT Job, Schedule, Enabled FROM eps.JobSchedule')) {
                $j = "$($r.Job)"; $d = $def[$j]
                if (-not $d -or -not $d.Implemented -or $d.AlwaysOn) { continue }
                $fk = "$j.Enabled"; if ($byKey[$fk] -and -not (& $on $fk "$($byKey[$fk].default)")) { continue }   # its feature switch's line says it
                $nm = if (Get-Command Get-EpsJobDisplayName -ErrorAction SilentlyContinue) { Get-EpsJobDisplayName -Job $j } else { $j }
                $ar = @('Operations') + @(if ($j -like 'Targeting*') { 'Targeting' } elseif ($script:EpsOffJobAreas[$j]) { $script:EpsOffJobAreas[$j] })
                $sc = "$($r.Schedule)".Trim()
                $secT = if ($j -eq 'Update' -and (Get-Command Get-EpsUpdateJobNote -ErrorAction SilentlyContinue)) { Get-EpsUpdateJobNote -JobOn $false } else { '' }   # 2.1.159
                if ($r.Enabled -isnot [DBNull] -and -not [bool]$r.Enabled) { & $add "job.$j" $ar "The job $nm is switched off" "It does not start on its schedule ($sc).$(if ($secT) { " $secT" })" 'Operations > Jobs' '#jobs' 'Admin' 'job' }
                elseif ($sc -eq 'manual' -and "$($d.Schedule)" -ne 'manual') { & $add "job.$j" $ar "The job $nm runs only on Run now" "Its schedule is manual (by default: $($d.Schedule)): it never starts by itself." 'Operations > Jobs' '#jobs' 'Admin' 'job' }
            }
        } catch { $unread.Add('schedule') }
    }

    # -- the rights, as the update job last read them (eps.UplinkState setup.rights, health.jobs-converge; Get-EpsSetupSteps) --
    try {
        $us = @{}; foreach ($r in (& $sqlRows "SELECT Name, Value FROM eps.UplinkState WHERE Name IN (N'setup.rights', N'health.jobs-converge')")) { $us["$($r.Name)"] = $(if ($r.Value -is [DBNull]) { '' } else { "$($r.Value)" }) }
        $rightsAreas = @('Administration', 'Operations', 'Get Started')
        if ("$($us['setup.rights'])".Trim()) {
            foreach ($li in @(($us['setup.rights'] | ConvertFrom-Json).identities)) {
                if (-not $li -or "$($li.state)" -ne 'missing' -or "$($li.role)" -notmatch '^[a-z]{2,20}$') { continue }
                & $add "rights.$($li.role)" $rightsAreas "The $($li.role) identity misses rights on its approved list" "Missing: $(@($li.missing) -join '; ') - what needs them can fail until Invardia support grants them." 'Administration > Settings > Optional components' '#optional' 'Invardia support' 'rights'
            }
        }
        if ("$($us['health.jobs-converge'])".Trim()) {
            $jc = $us['health.jobs-converge'] | ConvertFrom-Json; $js0 = "$($jc.state)".Trim().ToLowerInvariant()
            if ($js0 -in 'needsgrant', 'refused', 'error') {
                $jn = @(@(@($jc.waiting) + @($jc.needsGrant)) | Where-Object { "$_".Trim() } | Select-Object -Unique)
                & $add 'jobs.grant' (@('Operations') + $rightsAreas[0] + $rightsAreas[2]) 'New work jobs are not there yet' $(if ($js0 -eq 'error') { "$(if ($jn.Count) { $jn -join ', ' } else { 'A work job' }) could not be made: the next update run tries again." } else { "$(if ($jn.Count) { $jn -join ', ' } else { 'The new work jobs' }) wait for the one-time queue grant - Invardia support grants it." }) 'Operations > Jobs' '#jobs' 'Invardia support' 'rights'
            }
        }
    } catch { $unread.Add('rights') }

    # 2.1.131 SETTING-OFF-BAR-1 pt 2: no process cache (the engine stores this list; the web app reads the setting values live)
    [ordered]@{ items = @($items); count = $items.Count; readAtUtc = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ'); unread = @($unread); areas = @($script:EpsOffAreas); edition = $edition }
}

function Get-EpsOffSettingItems {
    <# PURE. 2.1.131 SETTING-OFF-BAR-1 pt 2 (Invardia code audit 115: the bar reads the stored value every time): the off lines made
       from the setting values alone - every default-ON feature switch that is off, EPS fills groups, the kill switches, the alert
       mail. -Settings: Name -> Value as eps.Setting holds them (a name not there = the catalog default, Get-EpsSetting's rule);
       -Catalog: (Get-EpsSettingsCatalog).Catalog ($null = no switch line); -Pro: a Pro licence (Community: the Pro switches are not
       listed - the licence line says it); -Packages: the enabled targeting packages (none = CA and Intune).
       Returns @{ Items = the setting / mode / stop lines; Mail = the mail lines } - the caller keeps the list's order. #>
    param([hashtable]$Settings = @{}, [AllowNull()][object]$Catalog, [bool]$Pro = $false, [string[]]$Packages = @())
    $set = if ($Settings) { $Settings } else { @{} }
    $items = [System.Collections.Generic.List[object]]::new(); $mail = [System.Collections.Generic.List[object]]::new()
    $add = { param($k, $a, $t, $x, $w, $l, $r, $kind) $items.Add((New-EpsOffItem -Key $k -Areas $a -Title $t -Text $x -Where $w -Link $l -Role $r -Kind $kind)) }
    $addMail = { param($k, $a, $t, $x, $w, $l, $r, $kind) $mail.Add((New-EpsOffItem -Key $k -Areas $a -Title $t -Text $x -Where $w -Link $l -Role $r -Kind $kind)) }
    $allTgt = @('Targeting', 'Conditional Access', 'Intune')
    $val = { param($n, $d) if ($set.ContainsKey($n) -and "$($set[$n])" -ne '') { "$($set[$n])" } else { "$d" } }
    $on = { param($n, $d = 'false') "$(& $val $n $d)".Trim().ToLowerInvariant() -eq 'true' }
    $cat = $Catalog; $pro = $Pro
    $grpLabel = @{}; $byKey = @{}
    if ($cat) { foreach ($g in @($cat.groups)) { $grpLabel["$($g.id)"] = "$($g.label)" }; foreach ($s in @($cat.settings)) { $byKey["$($s.key)"] = $s } }
    $roleOf = { param($k, $d = 'Admin') if ($byKey[$k] -and "$($byKey[$k].role)") { "$($byKey[$k].role)" } else { $d } }

    if ($cat) {
        # every feature switch that is off; the Targeting group's own switches below. 2.1.141 SETTING-OFF-BAR-1 pt 1: a switch is
        # picked by its catalog mark "offBar": true (Get-EpsOffBarKeys), no longer by a key ending in Enabled
        $marked = @{}; foreach ($mk in @(Get-EpsOffBarKeys -Catalog $cat)) { $marked[$mk] = $true }
        foreach ($s in @($cat.settings)) {
            $k = "$($s.key)"; $grp = "$($s.group)"
            if ("$($s.type)" -ne 'boolean' -or -not $marked[$k] -or $grp -eq 'Targeting') { continue }
            if ($grp -like 'Pro*' -and -not $pro) { continue }   # Community: a Pro switch is never named in the bar (NON-INTRUSIVE)
            # 2.1.107 SETTING-OFF-BAR-1 (owner decision 834c9c9b, "everywhere i see these"): ONLY a switch whose catalog default is
            # ON and that is off now - someone switched off something that normally runs. A switch off by default (a feature off by
            # design, or waiting for a decision) is NEVER listed.
            if ("$($s.default)".Trim().ToLowerInvariant() -ne 'true') { continue }
            if (& $on $k "$($s.default)") { continue }
            # a switch whose parent switch is off: the parent's line says it
            if (@(@($s.dependsOn) | Where-Object { $_ -and -not (& $on "$_" "$(if ($byKey["$_"]) { $byKey["$_"].default })") }).Count) { continue }
            # 2.1.141: the same for a switch inside a feature (UserTagging.RunOnDirectoryChange) whose <Feature>.Enabled is off
            if ($k -cne "$grp.Enabled" -and $byKey["$grp.Enabled"] -and -not (& $on "$grp.Enabled" "$($byKey["$grp.Enabled"].default)")) { continue }
            $gl = if ($grpLabel[$grp]) { $grpLabel[$grp] } else { $grp }
            $ar = if ($script:EpsOffGroupAreas[$grp]) { @($script:EpsOffGroupAreas[$grp]) } else { @('Administration') }
            # <Feature>.Enabled is named by its settings group (User tagging, Backups), another switch by its own label (Get-EpsSwitchedOffText's rule)
            $title = if ($k -eq 'Platform.JobsEnabled') { 'All jobs are switched off' } elseif ($k -ceq "$grp.Enabled" -and $grpLabel[$grp]) { "$($grpLabel[$grp]) is off" } else { "$($s.label) is off" }
            $text = if ($script:EpsOffTextOverride[$k]) { "$($script:EpsOffTextOverride[$k]) $($s.info.disabled)" } else { "$($s.info.disabled)" }
            & $add $k $ar $title $text "Settings > $gl" "#settings/$k" "$(if ($s.role) { $s.role } else { 'Admin' })" 'setting'
        }

        # -- Targeting: the package mode (Get-EpsTgtPackageSettings: Off / DryRun / Live), the kill switches --
        $pk = @(@($Packages) | Where-Object { "$_".Trim() })
        if (-not $pk.Count) { $pk = @('CA', 'Intune') }
        $pkAreas = { param($p) @('Targeting') + @(switch ("$p") { 'CA' { 'Conditional Access' } 'Intune' { 'Intune' } }) }
        $tw = 'Groups'; $tl = '#targeting/groups'
        # 2.1.103 GUARDS-NOT-SWITCHES-1: ONE line for the ONE switch 'EPS fills groups' (SUPERSEDED: the membership switch, the
        # per-package dry run and the linked-groups lines). Never set = the migration of the old switches (Get-EpsTgtFillsGroups'
        # rule: the old membership switch AND a live package) - read from the same rows here
        $fillsSet = "$(& $val 'Targeting.Membership.EpsFillsGroups' '')".Trim().ToLowerInvariant()
        $fillsOn = if ($fillsSet -in 'true', 'false') { $fillsSet -eq 'true' } else { (& $on "Targeting.Membership.$('Enabled')") -and [bool]@($set.Keys | Where-Object { $_ -like 'Targeting.Membership.Live.*' -and "$($set[$_])".Trim().ToLowerInvariant() -eq 'true' }).Count }
        # 2.1.107 SETTING-OFF-BAR-1: EPS fills groups is off BY DEFAULT - listed only if its catalog default is ever ON
        if (-not $fillsOn -and "$(if ($byKey['Targeting.Membership.EpsFillsGroups']) { $byKey['Targeting.Membership.EpsFillsGroups'].default })".Trim().ToLowerInvariant() -eq 'true') {
            & $add 'Targeting.Membership.EpsFillsGroups' $allTgt 'EPS-assigned groups: Entra dynamic groups fill the groups (EPS fills groups is off)' 'The engine works out the member changes of the EPS-assigned groups and shows them; nothing is written in the tenant.' $tw $tl (& $roleOf 'Targeting.Membership.EpsFillsGroups' 'SuperAdmin') 'mode'
        }
        # the kill switches (Get-EpsTgtStops / Get-EpsTgtKillReason): ON = every membership write stops
        if (& $on 'Targeting.Membership.Freeze') { & $add 'Targeting.Membership.Freeze' $allTgt 'Stop all writes is on' 'Every membership write of every package is stopped until a SuperAdmin turns it off.' 'Settings > Guards' '#settings/Guard' 'SuperAdmin' 'stop' }
    }

    # -- the alert mail (the Get Started mail check's rule, EPS-Onboarding: Mail.Mode, Mail.Sender, Mail.SmtpServer) --
    $mm = "$(& $val 'Mail.Mode' 'none')".Trim().ToLowerInvariant(); $ms = "$(& $val 'Mail.Sender' '')".Trim(); $mx = "$(& $val 'Mail.SmtpServer' '')".Trim(); $mr = "$(& $val 'Mail.Recipients' '[]')"
    $mailAreas = @('Operations', 'Administration', 'Get Started', 'Tagging', 'Targeting', 'Identity Gaps')
    if (-not ($mm -ne 'none' -and $ms -and ($mm -ne 'smtp' -or $mx))) {
        & $addMail 'Mail.Sender' $mailAreas 'The alert mail sender is not set' $(if ($mm -eq 'smtp' -and $ms) { 'No mail is sent: the SMTP relay server is not set.' } else { 'No mail is sent - no alert, no report, no notice. An Exchange admin sets the sender up once (Initialize-EpsMailSender.ps1), then Settings > Alert mail.' }) 'Settings > Alert mail' '#settings/Mail' (& $roleOf 'Mail.Mode' 'SuperAdmin') 'prerequisite'
    } elseif ($mr -notmatch '@') {
        & $addMail 'Mail.Recipients' $mailAreas 'Nobody receives the alert mails' 'The sender is set, but no alert recipient is: the alerts are not mailed to anyone.' 'Settings > Alert mail' '#settings/Mail' (& $roleOf 'Mail.Recipients' 'Admin') 'prerequisite'
    }
    @{ Items = @($items); Mail = @($mail) }
}

function Get-EpsApiPublicForbidden { $script:EpsApiPublicForbidden }

# ---- 2.1.131 BG-REUSE-1: the two answers to a reused break-glass sign-in name (the routes POST /api/tamper/{id}/breakglass/*) ----
function Test-EpsWebBreakGlassReuse {
    <# SQL READ (the web app at the click, the engine again before it acts). $null = the answer may be sent; else the refusal (a web
       response, audited as refused): no such finding (404), not a break-glass sign-in name finding (400), not Open (409); "Use the
       new account instead" also needs a SuperAdmin (403). No reason is required (the owner's standing rule NO-REASON-1). #>
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][long]$EventId, [Parameter(Mandatory)][ValidateSet('keep', 'replace')][string]$Decision)
    $t = "TamperEvent|$EventId"
    $no = { param($s, $e) New-EpsWebResponse -Status $s -Body @{ error = $e } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $e } }
    $e = @(Invoke-EpsSql -ConnectionString $Context.Ctx.ConnectionString -Parameters @{ id = $EventId } -Query 'SELECT EventId, Status, Attribute FROM eps.TamperEvent WHERE EventId = @id')[0]
    if (-not $e) { return (& $no 404 'no such finding') }
    if ("$($e.Attribute)" -ne 'breakGlassAccount') { return (& $no 400 'this finding is not about a break-glass sign-in name') }
    if ("$($e.Status)" -ne 'Open') { return (& $no 409 "this finding is already closed$(if ("$($e.Status)" -eq 'Superseded') { ' (account changed)' }) - reload the page") }
    if ($Decision -eq 'replace') {
        if ("$($Context.Role)" -ne 'SuperAdmin') { return (& $no 403 'only a SuperAdmin can use the new account instead') }
    }
    $null
}

function ConvertTo-EpsWebBreakGlassReuseAnswer {
    # PURE. Save-EpsBreakGlassReuseDecision's result -> the web response with its audit (Before / After; a refusal audited as refused).
    param([Parameter(Mandatory)][long]$Id, [Parameter(Mandatory)]$Result)
    $t = "TamperEvent|$Id$(if ($Result.Before -and $Result.Before.account) { " ($($Result.Before.account))" })"
    $st = switch ("$($Result.Result)") { 'ok' { 200 } 'missing' { 404 } 'notkind' { 400 } 'refused' { 400 } 'failed' { 503 } default { 409 } }
    if ($st -ne 200) { return New-EpsWebResponse -Status $st -Body @{ error = "$($Result.Text)" } -Audit @{ Target = $t; Outcome = $(if ($st -eq 503) { 'error' } else { 'refused' }); OutcomeText = "$($Result.Text)"; Before = $Result.Before } }
    New-EpsWebResponse -Body @{ ok = $true; text = "$($Result.Text)" } -Audit @{ Target = $t; Before = $Result.Before; After = $Result.After }
}

# ---- 2.1.125 UPDATE-NOTICE-1 v3 (framework 2026-12-13): GET /api/version carries the product version AND the running image's
# Microsoft base digest, so the page can tell a base image patch (same version, new digest) from a feature update (a new
# version). The web identity holds no right to read its own container app, so the digest is NOT read from Azure: every EPS
# image carries the Dockerfile it was built from (tools/eps-engine/Dockerfile in the image's tree - the install and the update
# job build from the repo's, Invardia's shared image-update job from its staged copy whose ONLY change is the FROM digests,
# SOLUTIONS/EntraPolicySuite/engine/_shared/vendor/image-update/Invoke-SharedImageUpdate.ps1 Test-IuOnlyDigestsChanged).
# The final stage's FROM digest is therefore the Microsoft base the running image was built on. No new right, no new setting.
function Get-EpsImageBaseDigest {
    <# PURE. The Microsoft base digest of a Dockerfile's FINAL stage: the last FROM, followed through stage aliases (at most 10)
       to a FROM pinned by digest -> 'sha256:<64 hex>'; '' when there is none (never a guess). #>
    param([AllowEmptyString()][AllowNull()][string]$Dockerfile = '')
    $froms = @([regex]::Matches("$Dockerfile", '(?im)^[ \t]*FROM[ \t]+(?:--platform=\S+[ \t]+)?(\S+)(?:[ \t]+AS[ \t]+([A-Za-z0-9._-]+))?[ \t]*\r?$') | ForEach-Object { [pscustomobject]@{ Ref = $_.Groups[1].Value; Alias = $_.Groups[2].Value.ToLowerInvariant() } })
    if (-not $froms.Count) { return '' }
    $ref = $froms[-1].Ref
    for ($i = 0; $i -lt 10; $i++) {
        $al = @($froms | Where-Object { $_.Alias -and $_.Alias -eq $ref.ToLowerInvariant() })
        if (-not $al.Count) { break }
        $ref = $al[0].Ref
    }
    $m = [regex]::Match($ref, '@(sha256:[0-9a-f]{64})$')
    if ($m.Success) { $m.Groups[1].Value } else { '' }
}
$script:EpsRunningBaseDigest = $null
function Get-EpsVersionDigest {
    <# 2.1.125 fix round 4 (UPDATE-NOTICE-1 pt 2, Invardia's new rule text): the digest /api/version answers as baseDigest - the web
       app's OWN env IU_IMAGE_DIGEST (sha256:<hex>) when set: the shared image-update job (0.2.17+) writes it with every swap and
       rollback, and EPS's own image writes set or remove it, so it changes with a base patch; otherwise the Dockerfile's base digest
       (Get-EpsRunningBaseDigest) as before. -Env: a test seam (the value of IU_IMAGE_DIGEST). Never throws. #>
    param([AllowEmptyString()][string]$StaticRoot = '', [AllowNull()][string]$Env = $env:IU_IMAGE_DIGEST)
    if ("$Env".Trim() -cmatch '^sha256:[0-9a-f]{64}$') { return "$Env".Trim() }
    Get-EpsRunningBaseDigest -StaticRoot $StaticRoot
}

function Get-EpsRunningBaseDigest {
    <# The running image's Microsoft base digest (Get-EpsImageBaseDigest of the image's own tools/eps-engine/Dockerfile, found
       from the web app's static root tools/eps-web/www), read once per process; '' when the file cannot be read. Never throws. #>
    param([AllowEmptyString()][string]$StaticRoot = '')
    if ($null -ne $script:EpsRunningBaseDigest) { return $script:EpsRunningBaseDigest }
    $d = ''
    try {
        if ("$StaticRoot".Trim()) {
            $df = Join-Path (Split-Path -Parent (Split-Path -Parent $StaticRoot)) (Join-Path 'eps-engine' 'Dockerfile')
            if (Test-Path -LiteralPath $df) { $d = Get-EpsImageBaseDigest -Dockerfile ([IO.File]::ReadAllText($df)) }
        }
    } catch { $d = '' }
    $script:EpsRunningBaseDigest = $d
    $d
}

function Test-EpsApiRoutePublic {
    # the one place that decides whether a route is in the public profile
    param([Parameter(Mandatory)]$Route)
    if ($Route.Public -ne $true) { return $false }
    if ($Route.Method -eq 'DELETE' -or $Route.Role -eq 'SuperAdmin') { return $false }
    "$($Route.Pattern) $($Route.Action) $($Route.Summary) $($Route.Body) $($Route.Answer)" -notmatch $script:EpsApiPublicForbidden
}

function ConvertTo-EpsApiPath {
    # '^/api/rules/(?<ot>User|Device)/(?<id>\d{1,9})$' -> @{ Path = '/api/rules/{objectType}/{id}'; Params = (name, what) }
    param([Parameter(Mandatory)][string]$Pattern)
    $names = @{ ot = 'objectType'; rid = 'requestId'; aid = 'analysisId'; mn = 'monitor'; pn = 'persona'; vid = 'viewId'; sn = 'scope'; p = 'principal'; cid = 'conditionType' }
    $params = [System.Collections.Generic.List[object]]::new()
    $path = [regex]::Replace(($Pattern -replace '^\^', '' -replace '\$$', ''), '\(\?<(\w+)>([^()]*)\)', {
        param($mm)
        $n = $mm.Groups[1].Value; $x = $mm.Groups[2].Value; $nn = if ($names[$n]) { $names[$n] } else { $n }
        $what = if ($x -match '^[A-Za-z]+(\|[A-Za-z]+)+$') { ($x -split '\|') -join ' or ' } elseif ($x -like '*{36}*') { 'an id (GUID)' } elseif ($x -match '^\\d') { 'a number' } else { 'a name' }
        $params.Add([ordered]@{ name = $nn; value = $what })
        '{' + $nn + '}' })
    @{ Path = $path; Params = @($params) }
}

function Get-EpsApiReference {
    <#
      -Audience Full   : every route (the signed-in GUI), with -Role only the routes that role may call
      -Audience Public : the public profile only (Test-EpsApiRoutePublic) - routine routes with plain summaries
      Per route: area, method, path, path parameters, role, summary, parameters (query or body), whether a reason is
      required, the answer, how it is applied, the errors and the audit action.
    #>
    param([ValidateSet('Full', 'Public')][string]$Audience = 'Full', [string]$Role, [string]$Version)
    $areas = [ordered]@{ overview = 'Overview'; authreg = 'Authentication registration'; exports = 'Exports'; attention = 'Overview'; offswitches = 'Overview'; rules = 'Rules'; tagging = 'Test runs'; identity = 'Identity report'; queue = 'Commit queue'; pending = 'Pending changes'; tagtypes = 'Tag types and conditions'; conditions = 'Tag types and conditions'
        jobs = 'Jobs'; requests = 'Jobs'; scopes = 'Jobs'; mail = 'Jobs'; 'security-image-releases' = 'Jobs'; runs = 'Runs and changes'; changes = 'Runs and changes'; ca = 'CA Policy Analyzer'; capolicies = 'Conditional Access'; caexceptions = 'Conditional Access'; catemplates = 'Conditional Access'; groups = 'Conditional Access'; directory = 'Conditional Access'; tamper = 'Tamper'
        worker = 'Hybrid worker'; 'optional-components' = 'Optional components'; settings = 'Settings'; pick = 'Settings'; onboarding = 'Get started'; getstarted = 'Get started'; breakglass = 'Get started'; v1import = 'Get started'; access = 'Access'; audit = 'Audit'; 'support-reads' = 'Audit'; systemdoc = 'System Documentation'; guards = 'Jobs'; secrets = 'Settings'; backups = 'Backups and undo'; commits = 'Backups and undo'; config = 'Settings'; license = 'License'; targeting = 'Targeting'; reportmail = 'Alerts and reports'; mailprefs = 'Alerts and reports'; me = 'App'; version = 'App'; whatsnew = 'App'; reference = 'App'; pro = 'Pro features'; home = 'Overview'; namedlocations = 'Named locations'; trustlayer = 'Settings'; intune = 'Intune baseline'; exposure = 'Exposure Clean-up'; signins = 'Sign-in issues' }
    $errorText = [ordered]@{ '400' = 'the input is refused (the answer says why)'; '401' = 'not signed in'; '403' = 'not allowed'; '404' = 'not found'
        '409' = 'a conflict: it changed meanwhile, or it is not in a state that allows this - reload'; '413' = 'too large - narrow the filter or the file'; '500' = 'internal error (the answer carries a correlation id)' }
    $rows = foreach ($r in Get-EpsWebRoutes) {
        $isPublic = Test-EpsApiRoutePublic -Route $r
        if ($Audience -eq 'Public' -and -not $isPublic) { continue }
        if ($Audience -eq 'Full' -and $PSBoundParameters.ContainsKey('Role') -and -not (Test-EpsWebRole -Have $Role -Need $r.Role)) { continue }
        # a route that is closed in this version (it answers 404) is not in the list a person sees
        if ($PSBoundParameters.ContainsKey('Role') -and "$($r.Pattern)" -match 'groups/nonmanaged' -and (Get-EpsNonManagedClosed)) { continue }
        $code = "$($r.Handler) $($r.Stage)"
        $p = ConvertTo-EpsApiPath -Pattern $r.Pattern
        $seg = ($p.Path -split '/')[2]
        # the errors: what the handler answers, plus what every route of its kind can answer
        $err = [System.Collections.Generic.SortedSet[int]]::new()
        foreach ($mm in [regex]::Matches($code, '(?:-Status\s+|New-EpsWebError\s+|&\s*\$no\s+|\b[a-z]\w*\s*=\s*)([45]\d\d)\b')) { [void]$err.Add([int]$mm.Groups[1].Value) }
        if ($code -match 'New-EpsWebRuleRefusal') { [void]$err.Add(400) }
        if ($code -match 'New-EpsLastSuperAdminRefusal') { [void]$err.Add(409) }
        [void]$err.Add(500); if ($Audience -eq 'Full') { [void]$err.Add(401) }   # the public profile says nothing about the session
        if ($r.Role -ne 'Reader' -or $r.Method -ne 'GET' -or $r.Pattern -match 'export') { [void]$err.Add(403) }
        if ($r.Method -ne 'GET' -or $r.NeedsReason) { [void]$err.Add(400) }
        $answer = if ($r.Answer) { "$($r.Answer)" } elseif ($code -match 'New-EpsWebTableFile') { 'file (CSV, or xlsx with format=xlsx)' } elseif ($code -match 'text/csv') { 'CSV file' } elseif ($r.Apply -eq 'Engine' -or $code -match '-Status 202') { 'request (202 with a request id)' }
                  elseif ($r.Method -eq 'GET') { if ($code -match '\brows\s*=') { 'JSON list' } else { 'JSON object' } } else { 'JSON result' }
        $applied = if ($r.Apply -eq 'Engine') { 'applied by the engine (follow it with GET /api/requests/{requestId})' + $(if ($r.Stage) { '; while the commit queue is on it is staged first (202 with a pending id) and a commit applies it' }) }
                   elseif ($r.Method -eq 'GET') { 'read' } elseif ($answer -like 'request*') { 'queued for the engine' } else { 'at once' }
        $audit = @(if ($r.Action) { $r.Action }; if ($r.Mark) { $r.Mark }; if ($Audience -eq 'Full' -and $r.Apply -eq 'Engine') { 'config.request' }; if ($Audience -eq 'Full' -and $r.Stage) { 'queue.stage' })
        # D-8 (2.1.96): a route that changes the TENANT (Test-EpsWebTenantWrite, on the path made concrete) REQUIRES a reason;
        # a job run only when it writes (mode Apply)
        $reason = if ($r.NeedsReason) { 'optional (a note for the audit trail)' } else { 'none' }
        if ($r.Method -ne 'GET') {
            $sp = [regex]::Replace(("$($r.Pattern)" -replace '^\^', '' -replace '\$$', ''), '\(\?<(\w+)>([^()]*)\)', { param($mm) $x = $mm.Groups[2].Value
                if ($x -like '*{36}*') { '0f8fad5b-d9cb-469f-a165-70867728950e' } elseif ($x -match '^\\d') { '7' } elseif ($x -match '^([A-Za-z]+)\|') { $Matches[1] } else { 'Abc' } })
            if (Test-EpsWebTenantWrite -Method $r.Method -Path $sp -Body $null) { $reason = 'required (a change to your tenant - kept in the audit trail)' }
            elseif (Test-EpsWebTenantWrite -Method $r.Method -Path $sp -Body ([pscustomobject]@{ mode = 'Apply'; how = 'Apply' })) { $reason = 'optional; required with mode Apply (how Apply for a test run) (a change to your tenant - kept in the audit trail)' }
        }
        $o = [ordered]@{
            area = $(if ($areas[$seg]) { $areas[$seg] } else { 'Other' }); method = $r.Method; path = $p.Path; pathParams = @($p.Params)
            role = $(if ($r.Role) { $r.Role } else { 'Reader' }); summary = "$($r.Summary)"
            in = $(if ($r.Method -eq 'GET') { 'query' } else { 'body (JSON)' }); parameters = "$($r.Body)"; reason = $reason
            answer = $answer; applied = $applied; errors = @($err); audit = $audit }
        if ($Audience -eq 'Full') { $o.public = $isPublic }
        [pscustomobject]$o
    }
    if ($Audience -eq 'Public') { $errorText.Remove('401') }
    [ordered]@{ product = 'EntraPolicySuite'; version = "$Version"; profile = $Audience; role = $(if ($Audience -eq 'Full' -and $PSBoundParameters.ContainsKey('Role')) { $Role })
        roles = @('Reader', 'Admin', 'SuperAdmin'); errorCodes = $errorText; routes = @($rows) }
}

function Get-EpsWebChangeFilter {
    param($Query)
    $p = @{ run = $(if ("$($Query.runId)" -match '^[0-9a-fA-F-]{36}$') { [guid]$Query.runId } else { [guid]::Empty }); st = "$($Query.status)"; q = "$($Query.q)" }
    @{ P = $p; Echo = @{ runId = "$($Query.runId)"; status = $p.st; q = $p.q }
       Where = "WHERE (@run = '00000000-0000-0000-0000-000000000000' OR RunId = @run) AND (@st = '' OR Status = @st) AND (@q = '' OR ObjectName LIKE '%' + @q + '%' OR NewValue LIKE '%' + @q + '%' OR OldValue LIKE '%' + @q + '%' OR Persona LIKE '%' + @q + '%')" }
}

function Get-EpsWebAuditFilter {
    # AUDIT-1.4: free text over actor / action / target / outcome / change, a time window (from / to, UTC ISO), a category
    param($Query)
    $d = { param($v) $x = [datetime]::MinValue; if ([datetime]::TryParse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$x)) { $x } else { $null } }
    # ADMIN-WALK-2: kind = reads | changes (the page shows the changes by default; reads are views, exports, checks, plans,
    # searches, validations, sign-ins and what-ifs - they change nothing)
    $k = "$($Query.kind)"; if ($k -notin 'reads', 'changes') { $k = '' }
    $p = @{ q = "$($Query.q)"; cat = "$($Query.category)"; o = "$($Query.outcome)"; f = (& $d $Query.from); t = (& $d $Query.to); kind = $k }
    $isRead = "(Action LIKE '%.view' OR Action LIKE '%.export' OR Action LIKE '%.check' OR Action LIKE '%.plan' OR Action LIKE '%.search' OR Action LIKE '%.validate' OR Action IN ('auth.signin', 'ca.analyze.request', 'identity.run.request', 'onboarding.check') OR ISNULL(WhatIf, 0) = 1)"
    @{ P = $p; Echo = @{ q = $p.q; category = $p.cat; outcome = $p.o; from = "$($Query.from)"; to = "$($Query.to)"; kind = $k }
       Where = "WHERE (@q = '' OR Actor LIKE '%' + @q + '%' OR Action LIKE '%' + @q + '%' OR Target LIKE '%' + @q + '%' OR Outcome LIKE '%' + @q + '%' OR AfterJson LIKE '%' + @q + '%' OR BeforeJson LIKE '%' + @q + '%') AND (@cat = '' OR Action LIKE @cat + '.%') AND (@o = '' OR Outcome = @o) AND (@f IS NULL OR TsUtc >= @f) AND (@t IS NULL OR TsUtc < @t) AND (@kind = '' OR (@kind = 'reads' AND $isRead) OR (@kind = 'changes' AND NOT $isRead))" }
}

function Test-EpsLastSuperAdmin {
    param([string]$ConnectionString, [string]$Principal)
    [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = $Principal } -Query "SELECT COUNT(*) FROM eps.WebAccess WHERE Role = 'SuperAdmin' AND Principal <> @p") -eq 0
}

function New-EpsLastSuperAdminRefusal {
    # the guard (GUARD-1): never zero SuperAdmins - nobody could grant access again without SQL admin rights
    param([string]$Who)
    New-EpsWebResponse -Status 409 -Body @{ error = "$Who is the last SuperAdmin. Make someone else SuperAdmin first." } -Audit @{ Target = "WebAccess|$Who"; Outcome = 'refused'; OutcomeText = 'guard: the last SuperAdmin'; Guard = $true }
}

function New-EpsWebRuleRefusal {
    # a save the broken-reference guard (DESIGN §5.9 guard 2) or the validation refuses: 400 with every reason, audited
    param([string]$Target, [string[]]$Errors)
    New-EpsWebResponse -Status 400 -Body @{ error = ($Errors -join '; '); errors = @($Errors) } -Audit @{ Target = $Target; Outcome = 'refused'; OutcomeText = ($Errors -join '; ') }
}

function Request-EpsAutoPreview {
    # DESIGN §5.8 step 1: a changed rule set is previewed on everyone automatically - one waiting preview covers every
    # change made before it starts, so a burst of edits queues ONE. PREVIEW-WHEN-OFF (2.1.88): also while the feature is off - a preview writes nothing (only Apply needs the feature on).
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType)
    # a commit from the queue requests the real run itself, once for the whole commit (Invoke-EpsCommitQueue)
    if ($Ctx.Replay) { return @{ queued = $false; text = '' } }
    $job = if ($ObjectType -eq 'User') { 'UserTagging' } else { 'DeviceTagging' }
    $waiting = [int](Invoke-EpsSql -ConnectionString $Ctx.Ctx.ConnectionString -Scalar -Parameters @{ j = $job } -Query "SELECT COUNT(*) FROM eps.JobRequest WHERE Job = @j AND Mode = 'Preview' AND Scope IS NULL AND Status = 'Pending'")
    if ($waiting) { return @{ queued = $false; text = 'A preview on everyone is already waiting and will include this change.' } }
    $id = New-EpsSignedJobRequest -Ctx $Ctx -Job $job -Mode 'Preview'
    @{ queued = $true; requestId = $id; text = 'A preview on everyone is queued (nothing is written).' }
}

# ---- the commit queue (owner 2026-10-31: "so an admin can make changes and then we manually approve from a commit
# queue", "it must not instantly start when a single chg is made", "we have similar commit queue in pim, it must be same
# setup"). PIM's staged-edit lane: a save is STAGED (validated, with its before), a commit replays it through the SAME
# route handler (its validation, its journal, its audit) as the committer, then requests the tagging run once. Nothing is
# ever committed automatically; a row is never deleted.
function Test-EpsCommitQueueOn { param([Parameter(Mandatory)][string]$ConnectionString) "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CommitQueue.Enabled' -Default 'true')" -eq 'true' }

function Add-EpsPendingChange {
    # stages one change; a Pending row for the same thing (Entity + key; never a new rule, a move or a batch) is Superseded
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Stage, [Parameter(Mandatory)][string]$Action,
          [Parameter(Mandatory)][string]$Method, [Parameter(Mandatory)][string]$Path, $Body, [Parameter(Mandatory)][string]$By)
    $b = [ordered]@{}; if ($Body) { foreach ($p in $Body.PSObject.Properties) { $b[$p.Name] = $p.Value } }
    $reason = "$($b.reason)"
    $p = @{ o = $Stage.ObjectType; e = $Stage.Entity; k = [string]$Stage.Key; op = $Stage.Op; s = $Stage.Summary; a = $Action; m = $Method; pa = $Path
            bj = ($b | ConvertTo-Json -Compress -Depth 10); bf = $(if ($null -ne $Stage.Before) { if ($Stage.Before -is [string]) { $Stage.Before } else { $Stage.Before | ConvertTo-Json -Compress -Depth 10 } }); by = $By; r = $reason }
    $fold = if ($Stage.Key -notmatch '^(new|move|batch):') { "UPDATE eps.PendingChange SET Status = 'Superseded' WHERE Status = 'Pending' AND Entity = @e AND EntityKey = @k;" } else { '' }
    [long](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query "SET XACT_ABORT ON; BEGIN TRAN; $fold INSERT INTO eps.PendingChange (ObjectType, Entity, EntityKey, Op, Summary, Action, Method, Path, BodyJson, BeforeJson, StagedBy, StageReason) OUTPUT INSERTED.Id VALUES (@o, @e, @k, @op, @s, @a, @m, @pa, @bj, @bf, @by, @r); COMMIT;")
}

function Invoke-EpsWebReplay {
    # one staged change, through its own route handler as the committer; audited under the route's own action
    param([Parameter(Mandatory)]$Commit, [Parameter(Mandatory)]$Row, [AllowEmptyString()][string]$CommitReason = '')   # a reason is optional (2.0.19): an empty one must not fail the commit (internal 2026-11-09)
    $route = $null; $m = $null
    foreach ($r in Get-EpsWebRoutes) { if ($r.Method -eq $Row.Method -and $Row.Path -match $r.Pattern) { $route = $r; $m = $Matches; break } }
    if (-not $route) { return @{ Status = 500; Body = @{ error = "no route for $($Row.Method) $($Row.Path)" } } }
    # EPS full review 2026-11-26 (sql-flow reviewer 2 #1, SEC-AUDIT-1 S1): the engine replays a queued row through its route
    # AS THE COMMITTER - so it checks again here, never trusting the row: (a) only a route that can be queued (it has a Stage
    # handler) runs from the queue - a row naming any other route (a SuperAdmin route the web identity wrote) is refused;
    # (b) EVERY row needs the committer to hold the route's own role, whoever staged it (before: only application-staged rows)
    #     (the one other kind the queue holds: an application's HELD setting - §12.31 - on the setting route, always a SuperAdmin's)
    $heldSetting = "$($Row.Entity)" -eq 'Setting' -and "$($route.Action)" -eq 'setting.change'
    if (-not $route.Stage -and -not $heldSetting) { return @{ Status = 403; Body = @{ error = "$($Row.Method) $($Row.Path) is not a change the queue can hold - refused" } } }
    # §12.31: a change an APPLICATION staged is committed by a PERSON (never an application), with the route's own role; a
    # setting in the queue was HELD for a SuperAdmin (mass / weakening / a SuperAdmin setting) - whoever the row says staged it
    if ("$($Row.StagedBy)" -like 'app:*' -and "$($Commit.Caller.identity)" -like 'app:*') { return @{ Status = 403; Body = @{ error = 'a change an application proposed is committed by a person' } } }
    $needR = if ($heldSetting) { 'SuperAdmin' } else { $route.Role }
    if (-not (Test-EpsWebRole -Have $Commit.Role -Need $needR)) { return @{ Status = 403; Body = @{ error = "this change needs a $needR to commit it ($($Commit.Caller.identity) is $($Commit.Role))" } } }
    $body = if ($Row.BodyJson) { $Row.BodyJson | ConvertFrom-Json } else { [pscustomobject]@{} }
    $why = "$($Row.StageReason) (committed from the queue, #$($Row.Id), staged by $($Row.StagedBy): $CommitReason)"
    $body | Add-Member -NotePropertyName reason -NotePropertyValue $why -Force
    $c = @{ Ctx = $Commit.Ctx; Caller = $Commit.Caller; Role = $Commit.Role; Query = @{}; Body = $body; Correlation = $Commit.Correlation; Replay = $true }
    # SEC-AUDIT-1 S8: the replay's exception text stays in the log (and the audit row); the queue shows a fixed text + an id
    $res = try { & $route.Handler $c $m } catch { $cid = [guid]::NewGuid(); Write-Host "  [web] ERROR replaying $($Row.Method) $($Row.Path) ($cid): $($_.Exception.Message)" -ForegroundColor Red; @{ Status = 500; Body = @{ error = "internal error while committing (reference $cid - see the web app log)" }; Audit = @{ Outcome = 'error'; OutcomeText = "$($_.Exception.Message) ($cid)" } } }
    $a = if ($res.Audit) { $res.Audit } else { @{} }
    $outcome = if ($a.Outcome) { $a.Outcome } elseif ($res.Status -ge 400) { 'error' } else { 'ok' }
    [void](Write-EpsAuditEvent -ConnectionString $Commit.Ctx.ConnectionString -Action $(if ($a.Guard) { 'guard.event.trip' } else { $route.Action }) -Actor $Commit.Caller.identity -Target $(if ($a.Target) { $a.Target } else { "$($Row.Method) $($Row.Path)" }) `
        -Reason $(if ("$why".Trim()) { $why } else { 'no reason given' }) -Outcome $outcome -OutcomeText $a.OutcomeText -Before $a.Before -After $a.After -CorrelationId $Commit.Correlation)   # 2.1.111 NO-REASON-1
    $res
}

function Get-EpsCaPolicyActivity {
    <# Per policy (lower-case id): @{ State = requested | running | done | failed; Text; AnalysisId; Monitors }.
       requested / running = an ad hoc analysis request for it (CAPolicyAnalyzer, Pending / Dispatched / Running);
       else its newest analysis (when, impacted of in scope, errors, which monitor or ad hoc). Monitors = the monitors
       whose runs analysed it in the last 14 days. Read only; a part it cannot read is left out. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $out = @{}
    $fmt = { param($d) try { ([datetime]$d).ToUniversalTime().ToString('yyyy-MM-dd HH:mm') + 'Z' } catch { "$d" } }
    try {
        foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT x.PolicyId, x.CreatedAtUtc, x.InScope, x.Impacted, x.Errors, x.Monitor, x.AnalysisId, x.RunStatus FROM (SELECT a.*, r.Status AS RunStatus, ROW_NUMBER() OVER (PARTITION BY a.PolicyId ORDER BY CASE WHEN r.Status = 'Succeeded' THEN 0 ELSE 1 END, a.CreatedAtUtc DESC) AS rn FROM eps.CaAnalysis a LEFT JOIN eps.Run r ON r.RunId = a.RunId) x WHERE x.rn = 1")) {
            $k = "$($x.PolicyId)".ToLowerInvariant()
            # TRUST-1 points 1 + 2: the newest analysis of a run that FINISHED (Succeeded) is shown, with its date; one of an
            # unfinished / partial run only when the policy has no finished one - and then said so
            $partial = "$($x.RunStatus)" -ne 'Succeeded'
            # 2.1.133 CA-IMPACTED-COL-1 (owner 2026-12-14: "it would be great to see impacted count in an column the analysis is too wide and
            # detailed" / "it is just a count + click to view more"): the numbers of the same row, for the Impacted column - no new query
            $out[$k] = @{ State = $(if ([int]$x.Errors -gt 0 -or $partial) { 'failed' } else { 'done' }); AnalysisId = "$($x.AnalysisId)"; Monitors = ''; Partial = $partial
                Impacted = [int]$x.Impacted; InScope = [int]$x.InScope; AtUtc = $(try { ([datetime]$x.CreatedAtUtc).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") } catch { $null })
                Text ="$(& $fmt $x.CreatedAtUtc): $([int]$x.Impacted) impacted of $([int]$x.InScope)$(if ([int]$x.Errors -gt 0) { ", $([int]$x.Errors) error(s)" }) ($(if ($x.Monitor -is [DBNull] -or -not "$($x.Monitor)") { 'ad hoc' } elseif ("$($x.Monitor)" -eq '(daily)') { 'the daily analysis' } else { "monitor $($x.Monitor)" }))$(if ($partial) { ' - from a partial or unfinished run (no complete analysis yet)' })" }
        }
    } catch { }
    try {
        foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT LOWER(CONVERT(nvarchar(36), PolicyId)) AS P, STRING_AGG(Monitor, ', ') AS M FROM (SELECT DISTINCT PolicyId, Monitor FROM eps.CaAnalysis WHERE Monitor IS NOT NULL AND Monitor <> N'(daily)' AND CreatedAtUtc >= DATEADD(DAY, -14, SYSUTCDATETIME())) d GROUP BY PolicyId")) {
            $k = "$($x.P)"; if (-not $out[$k]) { $out[$k] = @{ State = 'none'; AnalysisId = $null; Text = 'never analysed'; Monitors = '' } }
            $out[$k].Monitors = "$($x.M)"
        }
    } catch { }
    try {
        foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT LOWER(j.value) AS P, q.Status, q.RequestedAtUtc FROM eps.JobRequest q CROSS APPLY OPENJSON(q.Scope, '$.policyIds') j WHERE q.Job = 'CAPolicyAnalyzer' AND q.Status IN ('Pending', 'Dispatched', 'Running') AND ISJSON(q.Scope) = 1")) {
            $k = "$($x.P)"; $prev = $out[$k]
            $out[$k] = @{ State = $(if ("$($x.Status)" -eq 'Pending') { 'requested' } else { 'running' }); AnalysisId = $(if ($prev) { $prev.AnalysisId }); Monitors = $(if ($prev) { $prev.Monitors } else { '' })
                Impacted = $(if ($prev) { $prev.Impacted }); InScope = $(if ($prev) { $prev.InScope }); AtUtc = $(if ($prev) { $prev.AtUtc })
                Text = "$(if ("$($x.Status)" -eq 'Pending') { 'requested' } else { 'running' }) $(& $fmt $x.RequestedAtUtc)$(if ($prev -and $prev.State -in 'done', 'failed') { " (last: $($prev.Text))" })" }
        }
    } catch { }
    $out
}

# 2.1.90 UX-A (owner 2026-12-05 "here it is red, but what is the problem" / "if a job has cleared, then it must clear the
# red"): ONE definition of "a job needs attention", used by the red count (Get-EpsAttentionCounts) AND the list behind it
# (GET /api/runs/attention), so the two can never disagree.
#   - a job is judged by its LATEST run on everyone (Scope IS NULL) that is real (Mode Apply / Undo): a Preview someone
#     tried, or a test run on a few people, never hides a failed real run and never makes a job red
#   - the jobs that only ever run as Preview (they write nothing: the identity report, the sign-in methods, the CA options,
#     the analyzer, the update check) and the tamper monitor (a quick Preview check every 15 minutes, a full one now and
#     then) are judged by their latest run whatever its mode; the analyzer (a run per monitor / policy list) and the
#     update check (an image-only run carries a scope) whatever its scope
#   - a tagging job that is SET to Preview (<Job>.Mode is not Apply) runs Preview on its schedule: those runs are its real ones
#   - counted: that run Failed / PartlyFailed / Held, or it Succeeded but a SOURCE was not read (owner 2026-12-05 "the 0
#     matched seems wrong": Exchange could not be read, the rules that need it decided nobody and left the tags as they
#     were - the run said Succeeded and nothing on screen said so). That is the tag run's own SummaryJson: UnknownTags > 0
#     with the code eps-src-0101 (a source not read, TRUST-1 point 3), the source named by its Unavailable key. The run's
#     status is NOT changed. And nobody marked it seen (eps.Run.AckedAtUtc, per run: the next run that fails is red
#     again); plus any run still Running after 3 hours (stuck)
$script:EpsAttentionAnyModeJobs = @('TamperMonitor', 'SignInMethods', 'IdentityReport', 'CaOptions', 'CAPolicyAnalyzer', 'Update')
$script:EpsAttentionAnyScopeJobs = @('CAPolicyAnalyzer', 'Update')
# the background checks the Runs page hides by default (GET /api/runs?background=0) - the same list as app.js BACKGROUND_JOBS
$script:EpsBackgroundJobs = @('Tick', 'Config', 'SupportAccess', 'SignInMethods', 'TamperMonitor', 'Wake', 'SignInWatch')   # SignInWatch: every 5 minutes (SIGNIN-WATCH-1)
function Get-EpsRealRunFilter {
    # PURE. The SQL condition "this run judges its job" (the rule above) on the eps.Run alias -Alias - the Jobs page's last
    # status and the attention list use the SAME text
    param([string]$Alias = 'r')
    $list = { param($a) (@($a) | ForEach-Object { "N'$_'" }) -join ', ' }
    "($Alias.Scope IS NULL OR $Alias.Job IN ($(& $list $script:EpsAttentionAnyScopeJobs))) AND ($Alias.Mode IN (N'Apply', N'Undo') OR $Alias.Job IN ($(& $list $script:EpsAttentionAnyModeJobs)) OR ($Alias.Job IN (N'UserTagging', N'DeviceTagging') AND ISNULL((SELECT TOP (1) CONVERT(NVARCHAR(20), st0.Value) FROM eps.Setting st0 WHERE st0.Name = $Alias.Job + N'.Mode'), N'Preview') <> N'Apply'))"
}
function Get-EpsSourceGapFilter {
    # PURE. The SQL condition "this tagging run could not read a source" on the eps.Run alias -Alias: its SummaryJson carries
    # the code eps-src-0101 and UnknownTags > 0 (the JSON is read only when it IS JSON - a Tick's summary is a list)
    param([string]$Alias = 'r')
    "($Alias.Job IN (N'UserTagging', N'DeviceTagging') AND $Alias.SummaryJson LIKE N'%eps-src-0101%' AND CASE WHEN ISJSON($Alias.SummaryJson) = 1 THEN TRY_CONVERT(INT, JSON_VALUE($Alias.SummaryJson, N'`$.UnknownTags')) END > 0)"
}
$script:EpsStoredTagMax = 10000   # 2.1.148: the rows one page gets; a larger tenant searches on the server
function Get-EpsStoredTagList {
    <# SQL READ (web). Every user / device of the targeting read (eps.TgtObject) with its 15 extension attributes. The rows come as ONE JSON text
       made by SQL (2,000 users = one read, no object per row here); an empty value is left out. @{ tagTypes; readAtUtc; total; max; rowsJson } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType, [string]$Search = '')
    $t = $ObjectType.ToLowerInvariant(); $q = "$Search".Trim(); if ($q) { $q = "%$($q -replace '([\[\]%_])', '[$1]')%" }
    $p = @{ t = $t; n = $script:EpsStoredTagMax; q = $q }
    $xc = @(1..15 | ForEach-Object { "x$_ NVARCHAR(1024) '`$.extensionAttribute$_'" }) -join ', '
    $xs = @(1..15 | ForEach-Object { "NULLIF(a.x$_, N'') AS x$_" }) -join ', '; $xn = @(1..15 | ForEach-Object { "a.x$_" }) -join ', '
    $from = "FROM eps.TgtObject o OUTER APPLY OPENJSON(CASE WHEN ISJSON(o.AttrJson) = 1 THEN o.AttrJson END) WITH (u NVARCHAR(320) '`$.userPrincipalName', e NVARCHAR(5) '`$.accountEnabled', s NVARCHAR(5) '`$.onPremisesSyncEnabled', os NVARCHAR(200) '`$.operatingSystem', d NVARCHAR(100) '`$.deviceId', $xc) a WHERE o.ObjectType = @t AND o.Deleted = 0 AND (@q = N'' OR CONCAT_WS(N' ', o.DisplayName, a.u, a.os, $xn) LIKE @q)"
    $json = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query "SELECT (SELECT TOP (@n) LOWER(CONVERT(NVARCHAR(36), o.ObjectId)) AS id, o.DisplayName AS n, a.u, a.e, a.s, a.os, a.d, $xs $from ORDER BY o.DisplayName, o.ObjectId FOR JSON PATH) AS J"
    $total = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query 'SELECT COUNT(*) FROM eps.TgtObject WHERE ObjectType = @t AND Deleted = 0')
    $at = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = "${t}s" } -Query 'SELECT LastDeltaUtc, LastFullUtc FROM eps.TgtDeltaLink WHERE Resource = @r')[0]
    $when = @($at.LastDeltaUtc, $at.LastFullUtc | Where-Object { $_ -is [datetime] } | Sort-Object -Descending)[0]
    [ordered]@{ objectType = $ObjectType; readAtUtc = $(if ($when) { ConvertTo-EpsWebTime $when }); total = $total; max = $script:EpsStoredTagMax; search = "$Search".Trim()
        tagTypes = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ o = $ObjectType } -Query 'SELECT Name, Attribute FROM eps.TagType WHERE ObjectType = @o AND Enabled = 1 ORDER BY LEN(Attribute), Attribute, Name' | ForEach-Object { [ordered]@{ name = "$($_.Name)"; attribute = "$($_.Attribute)" } })
        rowsJson = $(if ($json -is [string] -and $json) { $json } else { '[]' }) }
}
function Get-EpsStoredTagWanted {
    <# PURE. What the rules gave ONE object per tag type in a run on everyone: a rule that decided it (-Hits: RuleId, TagType, Value), else a
       tag that could not be worked out (-Unknown: tag types), else the tag type's own default, else nothing. -> @( @{ tagType; value; by; ruleId } ) #>
    param([object[]]$TagTypes = @(), [object[]]$Hits = @(), [string[]]$Unknown = @(), [hashtable]$Rules = @{}, [bool]$Synced)
    foreach ($tt in @($TagTypes)) {
        $n = "$($tt.Name)"; $h = @($Hits | Where-Object { $_ -and "$($_.TagType)" -eq $n })
        if ($h.Count) { $r = $Rules["$($h[0].RuleId)"]; [ordered]@{ tagType = $n; value = "$($h[0].Value)"; by = $(if ($r) { Get-EpsTagRuleLabel -Rule $r } else { 'a rule that is deleted now' }); ruleId = $(if ($r) { [int]$h[0].RuleId }) }; continue }
        if (@($Unknown) -contains $n) { [ordered]@{ tagType = $n; value = $null; by = 'left as it is: something a rule needs could not be read'; ruleId = $null }; continue }
        $d = if ($Synced) { $tt.FallbackAD } else { $tt.FallbackCloud }; $fp = $tt.FallbackFromProperty
        if ($d -is [string] -and $d) { [ordered]@{ tagType = $n; value = $d; by = 'no rule matched: the default of this tag'; ruleId = $null } }
        elseif ($fp -is [string] -and $fp) { [ordered]@{ tagType = $n; value = $null; by = "copied from $fp"; ruleId = $null } }
        else { [ordered]@{ tagType = $n; value = $null; by = 'no rule matched'; ruleId = $null } }
    }
}
function Get-EpsStoredTagDetail {
    # SQL READ (web). One object: what the rules gave it in the last finished run on everyone (and whether the rules changed since), and its
    # last 20 tag changes with who asked for the run
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType, [Parameter(Mandatory)][guid]$ObjectId)
    $cs = $ConnectionString; $job = "${ObjectType}Tagging"
    $o = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = $ObjectId; t = $ObjectType.ToLowerInvariant() } -Query 'SELECT DisplayName, AttrJson FROM eps.TgtObject WHERE ObjectId = @i AND ObjectType = @t')[0]
    if (-not $o) { return $null }
    $a = if ($o.AttrJson -is [string]) { try { $o.AttrJson | ConvertFrom-Json } catch { $null } }
    $run = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ j = $job } -Query "SELECT TOP (1) RunId, Mode, StartedAtUtc, JSON_VALUE(SummaryJson, '$.RuleSetHash') AS RuleSetHash FROM eps.Run WHERE Job = @j AND Scope IS NULL AND Status IN (N'Succeeded', N'PartlyFailed', N'Held') AND ISJSON(SummaryJson) = 1 ORDER BY StartedAtUtc DESC")[0]
    $want = @(); $same = $null
    if ($run) {
        $p = @{ r = [guid]"$($run.RunId)"; i = $ObjectId }
        $hits = @(Invoke-EpsSql -ConnectionString $cs -Parameters $p -Query 'SELECT RuleId, TagType, Value FROM eps.TagRuleHit WHERE RunId = @r AND ObjectId = @i ORDER BY RuleId')
        $unk = @(Invoke-EpsSql -ConnectionString $cs -Parameters $p -Query "SELECT DISTINCT TagType FROM eps.TagChange WHERE ObjectId = @i AND RunId = @r AND Reason = N'Unknown'" | ForEach-Object { "$($_.TagType)" })
        $rules = @{}; foreach ($k in @(Read-EpsRuleCardsForEdit -ConnectionString $cs -ObjectType $ObjectType)) { $rules["$($k.RuleId)"] = $k }
        $tts = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ o = $ObjectType } -Query 'SELECT Name, FallbackAD, FallbackCloud, FallbackFromProperty FROM eps.TagType WHERE ObjectType = @o AND Enabled = 1 ORDER BY LEN(Attribute), Attribute, Name')
        $want = @(Get-EpsStoredTagWanted -TagTypes $tts -Hits $hits -Unknown $unk -Rules $rules -Synced ($a.onPremisesSyncEnabled -eq $true))
        $now = try { Get-EpsTagRuleSetHash -ConnectionString $cs -ObjectType $ObjectType } catch { $null }
        $same = [bool]($now -and "$($run.RuleSetHash)" -eq $now)
    }
    $names = @("$($o.DisplayName)", "$($a.userPrincipalName)", "$ObjectId" | Where-Object { $_ })
    $ex = @(try { "$(Get-EpsSetting -ConnectionString $cs -Name "$job.ExcludeObjects" -Default '[]')" | ConvertFrom-Json } catch { }) | Where-Object { "$_".Trim() }
    $never = @($ex | Where-Object { $pat = "$_"; try { @($names | Where-Object { $_ -like $pat }).Count } catch { $false } }).Count -gt 0
    $chg = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = $ObjectId } -Query "SELECT TOP (20) c.AtUtc, c.RunId, c.TagType, c.OldValue, c.NewValue, c.Status, c.Reason, q.RequestedBy FROM eps.TagChange c OUTER APPLY (SELECT TOP (1) j.RequestedBy FROM eps.JobRequest j WHERE j.RunId = c.RunId ORDER BY j.RequestedAtUtc DESC) q WHERE c.ObjectId = @i AND c.Status IN (N'Applied', N'Queued', N'Failed') ORDER BY c.AtUtc DESC, c.ChangeId DESC")
    [ordered]@{ id = "$ObjectId"; wanted = $want; neverTag = $never
        run = $(if ($run) { [ordered]@{ runId = "$($run.RunId)"; atUtc = (ConvertTo-EpsWebTime $run.StartedAtUtc); rulesSame = $same } })
        changes = @(foreach ($x in $chg) { [ordered]@{ atUtc = (ConvertTo-EpsWebTime $x.AtUtc); runId = "$($x.RunId)"; tagType = "$($x.TagType)"; old = "$($x.OldValue)"; new = "$($x.NewValue)"; status = "$($x.Status)"; reason = "$($x.Reason)"; by = $(if ($x.RequestedBy -is [string] -and $x.RequestedBy) { $x.RequestedBy } else { 'the schedule' }) } }) }
}
. (Join-Path $PSScriptRoot 'EPS-TagWords.ps1')   # 2.1.147: a tagging run in words
function Get-EpsTagRunWordsView {
    <# SQL READ (web). The words a finished tagging run's page opens with (ConvertTo-EpsTagRunWords): from the run, its tag changes, the
       break-glass list as it is NOW and - only when a rule names a group that is not there - the rules as they are now. #>
    param([Parameter(Mandatory)][string]$ConnectionString, $Run, [object[]]$Counts = @())
    if (-not $Run -or "$($Run.Job)" -notin 'UserTagging', 'DeviceTagging' -or -not "$($Run.SummaryJson)".Trim()) { return }
    $s = try { "$($Run.SummaryJson)" | ConvertFrom-Json } catch { return }
    $p = @{ id = [guid]"$($Run.RunId)" }
    $rep = @(); $not = @(); $kept = @(); $now = @(); $rules = @{}
    if ("$($Run.Mode)" -ne 'Apply' -and [int]$Run.Overwrites -gt 0) { $rep = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query "SELECT TOP (5) ObjectName, TagType, OldValue, NewValue FROM eps.TagChange WHERE RunId = @id AND Status = N'Planned' AND ISNULL(OldValue, N'') <> N'' ORDER BY ChangeId") }
    if (@($Counts | Where-Object { "$($_.Status)" -eq 'Skipped' }).Count) {
        $sk = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query "SELECT TOP (50) ObjectName, NewValue, Error FROM eps.TagChange WHERE RunId = @id AND Status = N'Skipped' AND (Error LIKE N'a user (key %' OR Error LIKE N'a break-glass account (key %') ORDER BY ChangeId")
        $not = @($sk | Where-Object { "$($_.Error)" -like 'a user (key *' }); $kept = @($sk | Where-Object { "$($_.Error)" -like 'a break-glass account (key *' } | ForEach-Object { "$($_.ObjectName)" } | Select-Object -Unique)
        if ($not.Count) { $now = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT UserPrincipalName FROM eps.BreakGlassAccount WHERE Enabled = 1' | ForEach-Object { "$($_.UserPrincipalName)" }) }
    }
    if (@($s.MissingGroups | Where-Object { $_ }).Count) { foreach ($k in @(Read-EpsRuleCardsForEdit -ConnectionString $ConnectionString -ObjectType $(if ("$($Run.Job)" -eq 'UserTagging') { 'User' } else { 'Device' }))) { $rules["$($k.RuleId)"] = $k } }
    $gap = ConvertTo-EpsSourceGap -SummaryJson "$($Run.SummaryJson)"
    ConvertTo-EpsTagRunWords -Run $Run -Summary $s -Counts $Counts -Replaced $rep -NotListed $not -ListedNow $now -Kept $kept -Rules $rules -Sources @(if ($gap) { $gap.Sources })
}
function ConvertTo-EpsSourceGap {
    <# PURE. A tag run's SummaryJson -> @{ UnknownTags; Sources = the sources not read, in words ("Exchange recipients") }, or
       $null when every source was read. The words are the Unavailable keys without "were not read ..." (a condition that
       failed, or an unknown condition type, is not a source); without such a key the stable ids of Sources. #>
    param([AllowNull()][AllowEmptyString()][string]$SummaryJson)
    if (-not "$SummaryJson".Trim()) { return $null }
    $j = try { $SummaryJson | ConvertFrom-Json } catch { $null }
    if ($j -isnot [pscustomobject] -or [int]"0$($j.UnknownTags)" -le 0 -or @($j.Codes) -notcontains 'eps-src-0101') { return $null }
    $names = @(if ($j.Unavailable) { foreach ($k in @($j.Unavailable.PSObject.Properties.Name)) {
        if ("$k" -like 'the condition * failed' -or "$k" -like 'unknown condition type *') { continue }
        ("$k" -replace '\s+(were|was)\s+not\s+read.*$', '' -replace '\s+not\s+read.*$', '').Trim() } })
    if (-not $names.Count) { $names = @(@($j.Sources) | Where-Object { $_ } | ForEach-Object { "$_" }) }
    [ordered]@{ UnknownTags = [int]$j.UnknownTags; Sources = @($names | Where-Object { $_ } | Select-Object -Unique) }
}
function Get-EpsAttentionRunSql {
    # PURE. The rows that need attention: RunId, Job, Mode, Status, StartedAtUtc, EndedAtUtc, HeldReason, SummaryJson (only
    # for an 'unread' row), Kind (failed | unread = a source not read | stuck), FirstError (the run's first Error log line;
    # for an 'unread' row its first "... not read ..." warning), Schedule, ScheduleEnabled. No ORDER BY: the count wraps it.
    @'
SELECT a.RunId, a.Job, a.Mode, a.Status, a.StartedAtUtc, a.EndedAtUtc, a.HeldReason, a.Kind,
       CASE WHEN a.Kind = N'unread' THEN a.SummaryJson END AS SummaryJson, COALESCE(e.Message, w.Message) AS FirstError, sc.Schedule, sc.Enabled AS ScheduleEnabled
FROM (
    SELECT j.RunId, j.Job, j.Mode, j.Status, j.StartedAtUtc, j.EndedAtUtc, j.HeldReason, j.SummaryJson,
           CASE WHEN j.Status IN (N'Failed', N'PartlyFailed', N'Held') THEN N'failed' ELSE N'unread' END AS Kind
    -- 2.1.111 PERF-PREPARED-PAGES-1: each job's newest real run is ONE seek per job on IX_Run_JobReal (v55: the job, newest first,
    -- the columns the filter reads) - the Jobs page's own pattern - never a numbering of all of eps.Run (1.8 s on 30,000 runs)
    FROM (SELECT DISTINCT r0.Job FROM eps.Run r0) jj
    CROSS APPLY (
        SELECT TOP (1) r.RunId, r.Job, r.Mode, r.Status, r.StartedAtUtc, r.EndedAtUtc, r.HeldReason, r.SummaryJson, r.AckedAtUtc, 1 AS rn
        FROM eps.Run r
        WHERE r.Job = jj.Job AND #REAL#
        ORDER BY r.StartedAtUtc DESC, r.RunId DESC
    ) j
    WHERE j.rn = 1 AND (j.AckedAtUtc IS NULL OR (j.EndedAtUtc IS NOT NULL AND j.AckedAtUtc < j.EndedAtUtc))   -- 2.1.91 (review X of 2.1.90): a mark given while it ran (stuck) does not hide how it ENDED
      AND (j.Status IN (N'Failed', N'PartlyFailed', N'Held') OR (j.Status = N'Succeeded' AND #GAP#))
    UNION ALL
    SELECT x.RunId, x.Job, x.Mode, x.Status, x.StartedAtUtc, x.EndedAtUtc, x.HeldReason, NULL, N'stuck'
    FROM eps.Run x
    WHERE x.Status = N'Running' AND x.StartedAtUtc < DATEADD(HOUR, -3, SYSUTCDATETIME()) AND x.AckedAtUtc IS NULL
) a
OUTER APPLY (SELECT TOP (1) l.Message FROM eps.RunLog l WHERE l.RunId = a.RunId AND l.Level = N'Error' ORDER BY l.AtUtc, l.Seq) e
OUTER APPLY (SELECT TOP (1) l.Message FROM eps.RunLog l WHERE a.Kind = N'unread' AND l.RunId = a.RunId AND l.Level = N'Warning' AND l.Message LIKE N'% not read%' ORDER BY l.AtUtc, l.Seq) w
LEFT JOIN eps.JobSchedule sc ON sc.Job = a.Job
'@.Replace('#REAL#', (Get-EpsRealRunFilter -Alias 'r')).Replace('#GAP#', (Get-EpsSourceGapFilter -Alias 'j'))
}

function Test-EpsWebThrottledRun {
    <# PURE. 2.1.103 THROTTLE-IS-NORMAL for the web app (it does not load the uplink): an amber run - a FAILED run whose cause is
       Microsoft throttling it or a Microsoft service that did not answer (Get-EpsWebServiceFault). The uplink's classifier order
       (Get-EpsUplinkErrorClass; tests\Test-EpsWeb.ps1 checks both agree). #>
    param([string]$Status, [string]$Text)
    [bool](Get-EpsWebServiceFault -Status $Status -Text $Text)
}

function Get-EpsWebServiceFault {
    <# PURE. THROTTLE-IS-NORMAL v2 (2.1.138, "the words must be true"): 'throttled' = a 429 / rate limit; 'no-answer' = a Microsoft service
       answered 5xx, timed out or did not answer; '' = not amber (a real failure - Entra Policy Suite's own database or storage timing
       out too). Run limit and permission win, as in the uplink. #>
    param([string]$Status, [string]$Text)
    if ("$Status" -ne 'Failed' -or -not "$Text".Trim()) { return '' }
    if ("$Text" -match '(?i)run limit' -or "$Text" -match '(?i)\b(401|403)\b|forbidden|authoriz|insufficient privileges|access is denied|permission') { return '' }
    $k = Get-EpsServiceFaultKind -Text $Text
    if ($k -eq 'throttled') { return $k }
    if ($k -eq 'no-answer' -and "$Text" -notmatch '(?i)\bsql\b|login failed|18456|deadlock') { return $k }
    ''
}

function Get-EpsAttentionRuns {
    # 2.1.90 UX-A: the runs that need attention as the page shows them (GET /api/runs/attention), newest first. Unread = the
    # sources a tag run could not read and the tags it left as they were ({ UnknownTags; Sources }); ManualOnly = nothing
    # starts it by itself (schedule 'manual', switched off, or no schedule row) - only Run now
    param([Parameter(Mandatory)][string]$ConnectionString)
    $s = { param($v) if ($null -eq $v -or $v -is [DBNull]) { $null } else { "$v" } }
    $cut = { param($v, $n) $t = & $s $v; if ($t -and $t.Length -gt $n) { $t.Substring(0, $n) + '...' } else { $t } }
    $att = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "$(Get-EpsAttentionRunSql) ORDER BY a.StartedAtUtc DESC")
    Update-EpsWebHeldRuns -ConnectionString $ConnectionString -Rows $att
    foreach ($r in $att) {
        if ("$($r.Status)" -eq 'Released') { continue }   # 2.1.148: what it held was released - nobody has to do anything
        # 2.1.103 THROTTLE-IS-NORMAL: a run that failed ONLY by throttling needs no person - it is not on this list and not in
        # the red count (Get-EpsAttentionCounts counts this list); the Jobs page shows it amber 'throttled'
        if ("$($r.Kind)" -eq 'failed' -and (Test-EpsWebThrottledRun -Status "$($r.Status)" -Text "$(& $s $r.HeldReason) $(& $s $r.FirstError)")) { continue }
        $gap =if ("$($r.Kind)" -eq 'unread') { ConvertTo-EpsSourceGap -SummaryJson (& $s $r.SummaryJson) }
        $sch = & $s $r.Schedule
        [ordered]@{ RunId = "$($r.RunId)"; Job = "$($r.Job)"; Mode = "$($r.Mode)"; Status = "$($r.Status)"; Kind = "$($r.Kind)"
            StartedAtUtc = (ConvertTo-EpsWebTime $r.StartedAtUtc); EndedAtUtc = (ConvertTo-EpsWebTime $r.EndedAtUtc)
            HeldReason = (& $cut $r.HeldReason 600); FirstError = (& $cut $r.FirstError 400); Unread = $gap
            Schedule = $sch; ManualOnly = (-not $sch -or $sch -eq 'manual' -or ($r.ScheduleEnabled -is [bool] -and -not $r.ScheduleEnabled)) }
    }
}

function Get-EpsAttentionCounts {
    <# framework §12.5 PENDING-1: the red counts, each with the page it opens. Only what needs a person or failed:
         queue  - staged changes waiting for a commit, and committed ones that FAILED in the last 7 days (not discarded)
         runs   - the runs that need attention (Get-EpsAttentionRunSql, 2.1.90 UX-A): each job's last REAL run on everyone
                  that Failed / PartlyFailed / Held or could not read a source, not marked seen; plus runs stuck > 3 h
         tamper - open tamper events
         worker - a hybrid worker that has not reported within HybridWorker.StaleMinutes, plus AD writes that failed (7 days)
         stops  - (2.1.141) the open safety stops of EPS-assigned groups: held removals and writes waiting for a review
       A run in progress within its normal time is not counted. Never throws: a count it cannot read is 0. #>
    # HOME-CACHE-1 (2.1.110): -RunsFromCache (GET /api/attention, on every page): the runs count is the one the ENGINE stored after
    # its last run (eps.HomeCache 'attention' - the run list reads all of eps.Run and its log); the cheap counts stay live. Nothing
    # stored yet = counted live, as before.
    param([Parameter(Mandatory)][string]$ConnectionString, [switch]$RunsFromCache)
    $q = { param($sql) try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $sql) } catch { 0 } }
    $stale = 15; try { $stale = [int](Get-EpsSetting -ConnectionString $ConnectionString -Name 'HybridWorker.StaleMinutes' -Default '15') } catch { }
    $cachedRuns = $null
    if ($RunsFromCache) { try { $cj = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT ValueJson FROM eps.HomeCache WHERE Part = N'attention'")"; if ($cj.Trim()) { $cx = $cj | ConvertFrom-Json; if ($null -ne $cx.runs) { $cachedRuns = [int]$cx.runs } } } catch { $cachedRuns = $null } }
    [ordered]@{
        queue  = (& $q "SELECT COUNT(*) FROM eps.PendingChange WHERE Status = 'Pending'") + (& $q "SELECT COUNT(*) FROM eps.PendingChange WHERE Status = 'Failed' AND CommittedAtUtc >= DATEADD(DAY, -7, SYSUTCDATETIME())")
        # 2.1.90 UX-A: the same rule as the list (GET /api/runs/attention); 2.1.103 THROTTLE-IS-NORMAL: counted from that list, so a
        # run that failed only by throttling is never red (the SQL count is the fallback when the list cannot be built)
        runs   = $(if ($null -ne $cachedRuns) { $cachedRuns } else { try { @(Get-EpsAttentionRuns -ConnectionString $ConnectionString).Count } catch { & $q "SELECT COUNT(*) FROM ($(Get-EpsAttentionRunSql)) n" } })
        # 2.1.147 BG-GONE-1: a break-glass account that is deleted or disabled in Entra has its own count and its own line on Home
        breakglass = & $q "SELECT COUNT(*) FROM eps.TamperEvent WHERE Status = 'Open' AND Attribute = N'breakGlassGone'"
        breakglassName = & $q "SELECT COUNT(*) FROM eps.TamperEvent WHERE Status = 'Open' AND Attribute = N'breakGlassAccount'"
        tamper = & $q "SELECT COUNT(*) FROM eps.TamperEvent WHERE Status = 'Open' AND Attribute NOT IN (N'breakGlassGone', N'breakGlassAccount')"
        # 2.1.99 WORKER-FAILED-CARD-1: the failed AD writes = Get-EpsWorkerFailedFilter (7 days, not marked as handled), the
        # same rule as the Hybrid worker page's card; a removed worker (WORKER-REMOVE-1) has no row left to count
        worker = (& $q "SELECT COUNT(*) FROM eps.WorkerHeartbeat WHERE LastSeenUtc < DATEADD(MINUTE, -$([Math]::Max(1, $stale)), SYSUTCDATETIME())") + (& $q "SELECT COUNT(*) FROM eps.WorkPackage WHERE $(Get-EpsWorkerFailedFilter -Days 7)")
        # 2.1.141 PENDING-1 (conformance NO 2026-12-15: removals held for a review left the run Succeeded with only a "Partly held"
        # line, and no red count read them): every open safety stop - group removals held for a SuperAdmin, a package or tenant
        # stop - is a decision a person must take. Counted live on every load (one index seek, IX_TgtStop_Open), cleared when let
        # through. The menu shows it on Operations > Guards, the page that lets it through.
        stops  = & $q "SELECT COUNT(*) FROM eps.TgtStop WHERE Status = N'Open' AND ReleasedAtUtc IS NULL AND (Kind = N'BreakGlass' OR (Scope = N'Group' AND Kind = N'group' AND Reason LIKE N'%leave it empty%'))"
        # 2.1.151 PENDING-QUEUE-1: the Pending changes page - a request that ended Held (it goes on by itself after the release) and a
        # Conditional Access / Intune change waiting for a second approver or its write grant. The commit queue and the stops keep their own counts.
        pending = (& $q "SELECT COUNT(*) FROM eps.JobRequest WHERE Status = N'Held'") + (& $q "SELECT COUNT(*) FROM eps.TgtSwitch WHERE Status IN (N'AwaitingApproval', N'NeedsDelegation')")
        # 2.1.162 GROUP-PAIRS-1 (DESIGN 24.4): the moved pairs whose old group and EPS-assigned twin drifted apart in their shadow time (Groups > Group pairs)
        shadow = $(if (Get-Command Get-EpsGroupPairShadowAlert -ErrorAction SilentlyContinue) { try { [int](Get-EpsGroupPairShadowAlert -ConnectionString $ConnectionString).Count } catch { 0 } } else { 0 })
    }
}

# ---- 2.1.151 PENDING-QUEUE-1 (owner 2026-12-18: "i think of this as a pending task in an commit queue, like in pim" / "and then it redo the
# queue" / "it must be for everything, all changes" / "it must be done"): ONE list of every change that waits, from the places EPS keeps
# waiting work (eps.PendingChange, eps.JobRequest, eps.TgtSwitch, eps.TgtStop, eps.TgtResume). First version: a read over those tables, no
# new table and no new right; Cancel goes through the engine, Try again is a new request signed by the person who clicks.
function ConvertTo-EpsPendingState {
    <# PURE. A stored status of one source -> @{ State = the words on the page; Open = it still waits (counts) }. An unknown status is shown
       as it is and is not counted. #>
    # -End (2.1.160): the state a request ended with (eps.JobRequest.EndJson), so this page says what the page it was asked on said
    param([Parameter(Mandatory)][string]$Source, [string]$Status, [string]$End = '')
    $s = "$Status"
    if ($Source -eq 'request' -and $s -eq 'Done' -and $End) {
        $es = try { "$((ConvertFrom-Json $End).state)" } catch { '' }
        if ($es -eq 'partial') { $s = 'DonePartly' } elseif ($es -eq 'notShown') { $s = 'DoneLate' }
    }
    $map = switch ($Source) {
        'change'  { @{ Pending = 'Waiting for approval|1'; Failed = 'Failed|0'; Applied = 'Done|0'; Discarded = 'Cancelled|0'; Superseded = 'Replaced|0' } }
        'request' { @{ Pending = 'Waiting|1'; Dispatched = 'Running|1'; Running = 'Running|1'; Held = 'Held|1'; Done = 'Done|0'; DonePartly = 'Partly done|0'; DoneLate = 'Accepted, not shown yet|0'; Failed = 'Failed|0'; Refused = 'Refused|0'; Cancelled = 'Cancelled|0' } }
        'switch'  { @{ Requested = 'Waiting|1'; Prepared = 'Waiting|1'; AwaitingApproval = 'Waiting for approval|1'; NeedsDelegation = 'Held|1'; Applying = 'Running|1'; Applied = 'Done|0'; SentUnconfirmed = 'Accepted, not shown yet|0'; SentUnsure = 'Not certain|0'; Failed = 'Failed|0'; RolledBack = 'Rolled back|0'; Refused = 'Refused|0'; Cancelled = 'Cancelled|0' } }
        'stop'    { @{ Open = 'Held|1'; Released = 'Released|0' } }
        'resume'  { @{ '' = 'Held|1' } }
        default   { @{} }
    }
    $v = if ($Source -eq 'resume') { $map[''] } else { $map[$s] }
    if (-not $v) { return @{ State = $(if ($s) { $s } else { 'Unknown' }); Open = $false } }
    $p = $v -split '\|'; @{ State = $p[0]; Open = ($p[1] -eq '1') }
}
function Test-EpsPendingCancel {
    <# PURE. May this person cancel this item? -> @{ Allow; Text }. Only an item that still waits and has not started; the person who asked it
       or an Admin (the route already needs Admin; a SuperAdmin always may). A held safety stop is let through or kept on Guards, never
       cancelled here. #>
    param([Parameter(Mandatory)][string]$Source, [string]$Status, [string]$AskedBy, [string]$Caller, [string]$Role)
    if ($Source -eq 'stop') { return @{ Allow = $false; Text = 'a safety stop is let through or kept on Operations > Guards' } }
    $st = ConvertTo-EpsPendingState -Source $Source -Status $Status
    if (-not $st.Open) { return @{ Allow = $false; Text = "it no longer waits ($($st.State.ToLowerInvariant()))" } }
    if ($st.State -eq 'Running') { return @{ Allow = $false; Text = 'it is running now - it can no longer be cancelled' } }
    $mine = [string]::Equals("$AskedBy".Trim(), "$Caller".Trim(), [StringComparison]::OrdinalIgnoreCase)
    if (-not $mine -and $Role -notin 'Admin', 'SuperAdmin') { return @{ Allow = $false; Text = 'only the person who asked for it or an Admin cancels it' } }
    @{ Allow = $true; Text = '' }
}
function Test-EpsPendingDecide {
    <# PURE. May this person approve (commit) a staged change? -> @{ Allow; Text }. Only a change that still waits; while
       CommitQueue.SecondApprover is on (all) never your own; off (the default) any admin commits it. #>
    param([string]$Status, [string]$AskedBy, [string]$Caller, [string]$SecondApprover, [bool]$Exists = $true)
    if (-not $Exists) { return @{ Allow = $false; Text = 'it is not in the list any more' } }
    if ("$Status" -ne 'Pending') { return @{ Allow = $false; Text = 'it no longer waits' } }
    # second approver off (the default): any admin commits, also their own change
    if ("$SecondApprover" -ne 'all') { return @{ Allow = $true; Text = '' } }
    if ([string]::Equals("$AskedBy".Trim(), "$Caller".Trim(), [StringComparison]::OrdinalIgnoreCase)) { return @{ Allow = $false; Text = 'you never approve your own change - another admin approves it' } }
    @{ Allow = $true; Text = '' }
}
function Test-EpsPendingRetry {
    <# PURE. May this person try a FAILED request again? -> @{ Allow; Text }. Only a failed request (never a settings save - that is saved
       again on its page); the person who asked for it or a SuperAdmin. Try again = a NEW request signed by the person who clicks. #>
    param([string]$Job, [string]$Status, [string]$AskedBy, [string]$Caller, [string]$Role)
    if ("$Status" -ne 'Failed') { return @{ Allow = $false; Text = 'only a failed request is tried again' } }
    if ("$Job" -eq 'Config' -or -not "$Job".Trim()) { return @{ Allow = $false; Text = 'a saved change is saved again on its own page' } }
    $mine = [string]::Equals("$AskedBy".Trim(), "$Caller".Trim(), [StringComparison]::OrdinalIgnoreCase)
    if (-not $mine -and $Role -ne 'SuperAdmin') { return @{ Allow = $false; Text = 'only the person who asked for it or a SuperAdmin tries it again' } }
    @{ Allow = $true; Text = '' }
}
function Test-EpsTapRequestRow {
    <# SQL READ. Is this request about a Temporary Access Pass (its result then names people)? No such row = true: never a name by mistake. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RequestId)
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = [guid]$RequestId } -Query "SELECT CASE WHEN ISJSON(Scope) = 1 THEN JSON_VALUE(Scope, '$.path') END AS Path FROM eps.JobRequest WHERE RequestId = @id")[0]
    if (-not $r) { return $true }
    "$($r.Path)" -match '^/api/(authreg|breakglass)/tap(/|$)'
}
function Get-EpsPendingQueue {
    <# SQL READ. Every item that waits (all of them) and those that ended in the last -Days (at most 200 per place), newest first, open ones
       first. Row: source, id, what, kind, askedBy, whenUtc, status, state, open, why, result, link; a change that waits for its write grant also
       rights (what that change needs) and authreg (a sign-in method change). A place that cannot be read is named in unread, never shown as empty.
       -Role: only a SuperAdmin reads who a Temporary Access Pass is for (no role given = not a SuperAdmin) - the page is open to Readers. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$Days = 7, [string]$Role = '')
    $super = $Role -eq 'SuperAdmin'; $hidden = 'Only a SuperAdmin sees the result of a Temporary Access Pass change'
    $rows = [System.Collections.Generic.List[object]]::new(); $unread = [System.Collections.Generic.List[string]]::new()
    $d = [Math]::Max(1, [Math]::Min(90, $Days))
    $s = { param($v) if ($null -eq $v -or $v -is [DBNull]) { '' } else { "$v" } }
    $t = { param($v) if ($v -is [datetime]) { ConvertTo-EpsWebTime $v } else { $null } }
    $add = { param($src, $id, $what, $kind, $by, $when, $status, $why, $result, $link, $end = '')
        $st = ConvertTo-EpsPendingState -Source $src -Status $status -End $end
        $rows.Add([ordered]@{ source = $src; id = "$id"; what = "$what"; kind = $kind; askedBy = "$by"; whenUtc = $when; status = "$status"; state = $st.State; open = $st.Open; why = "$why"; result = "$result"; link = $link; end = $(if ($end) { "$end" }) }) }
    # 2.1.151 review B: the words follow the second approver setting (CommitQueue.SecondApprover)
    $two = try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CommitQueue.SecondApprover' -Default 'off')" -eq 'all' } catch { $false }
    try {
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (300) Id, ObjectType, Entity, Op, Summary, StagedBy, StagedAtUtc, StageReason, Status, Error, CommittedBy, DiscardedBy, DiscardReason FROM eps.PendingChange WHERE Status = N'Pending' OR StagedAtUtc >= DATEADD(DAY, -$d, SYSUTCDATETIME()) ORDER BY Id DESC")) {
            $why = if ("$($r.Status)" -eq 'Pending') { if ($two) { 'Another admin approves it here' } else { 'An admin approves or commits it here' } } else { '' }
            $res = switch ("$($r.Status)") { 'Applied' { "Committed by $(& $s $r.CommittedBy)" } 'Failed' { & $s $r.Error } 'Discarded' { "Cancelled by $(& $s $r.DiscardedBy)$(if (& $s $r.DiscardReason) { ": $(& $s $r.DiscardReason)" })" } default { '' } }
            & $add 'change' $r.Id (& $s $r.Summary) "$(& $s $r.ObjectType) $(& $s $r.Entity)".Trim() (& $s $r.StagedBy) (& $t $r.StagedAtUtc) $r.Status $why $res '#queue'
        }
    } catch { $unread.Add('changes waiting for approval') }
    try {
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (300) RequestId, Job, Mode, RequestedBy, RequestedAtUtc, Status, StatusText, EndJson, Reason, RunId, CASE WHEN ISJSON(Scope) = 1 THEN JSON_VALUE(Scope, '$.path') END AS Path FROM eps.JobRequest WHERE Status IN (N'Pending', N'Dispatched', N'Running', N'Held') OR RequestedAtUtc >= DATEADD(DAY, -$d, SYSUTCDATETIME()) ORDER BY RequestedAtUtc DESC")) {
            $st = "$($r.Status)"
            $why = switch ($st) { 'Pending' { 'Starts at the next check of the engine, within minutes' } 'Held' { "$(& $s $r.StatusText) - it goes on by itself when the hold is let through on Operations > Guards" } default { '' } }
            $what = "$(& $s $r.Job) ($(& $s $r.Mode))$(if (& $s $r.Reason) { ": $(& $s $r.Reason)" })"
            $res = if ($st -ne 'Held') { & $s $r.StatusText }
            # the request behind a pass change carries the same names in its answer
            if (-not $super -and "$(& $s $r.Path)" -match '^/api/(authreg|breakglass)/tap(/|$)') { $what = 'Request about a Temporary Access Pass'; $res = $hidden; if ($st -eq 'Held') { $why = '' } }
            & $add 'request' $r.RequestId $what 'Request' (& $s $r.RequestedBy) (& $t $r.RequestedAtUtc) $st $why $res $(if (& $s $r.RunId) { "#run/$($r.RunId)" } else { '#runs' }) (& $s $r.EndJson)
        }
    } catch { $unread.Add('requests') }
    try {
        $swr = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (300) SwitchId, Kind, TargetKind, TargetType, TargetName, TargetId, Status, Reason, RequestedBy, RequestedAtUtc, ApprovedBy, ResultText FROM eps.TgtSwitch WHERE Status IN (N'Requested', N'Prepared', N'AwaitingApproval', N'NeedsDelegation', N'Applying') OR RequestedAtUtc >= DATEADD(DAY, -$d, SYSUTCDATETIME()) ORDER BY SwitchId DESC" | Where-Object { $_ })
        # 2.1.157: an Intune change says the object, its kind and the group by name - whoever records the right sees what it is for
        $inames = if (Get-Command Get-EpsTgtIntuneChangeNames -ErrorAction SilentlyContinue) { Get-EpsTgtIntuneChangeNames -ConnectionString $ConnectionString -Rows $swr } else { @{} }
        foreach ($r in $swr) {
            $st = "$($r.Status)"
            $why = switch ($st) { 'AwaitingApproval' { 'A second approver of this package approves it' } 'NeedsDelegation' { if ("$($r.Kind)" -eq 'AuthRegTap') { 'It waits for the write grant of this change (UserAuthMethod-TAP.ReadWrite.All); then the person who asked makes the passes on its page' } elseif ("$($r.TargetKind)" -eq 'Entra') { 'It waits for the write grant of this change (Policy.ReadWrite.AuthenticationMethod)' } else { 'It waits for the Intune write grant' } } default { '' } }
            $what = "$(& $s $r.Kind): $(if (& $s $r.TargetName) { & $s $r.TargetName } else { & $s $r.TargetId })"; $res = & $s $r.ResultText; $link = '#targeting/waitlist'
            $in = $inames["$($r.SwitchId)"]; if ($in) { $what = "Intune, $($in.What): $($in.Object)" }
            $bg = "$($r.TargetType)" -eq 'authRegTapBreakGlass'; $tap = $bg -or "$($r.TargetType)" -eq 'authRegTap' -or "$($r.Kind)" -eq 'AuthRegTap'; $ar = $tap -or "$($r.TargetType)" -eq 'authRegistration'
            # a pass and a registration change are not in the Intune list: the link goes to the page where the change is made
            if ($ar) { $link = if ($bg) { '#breakglass' } else { '#authreg' } }
            if ($tap -and -not $super) { $what = if ($bg) { 'Temporary Access Pass for one break-glass account' } else { 'Temporary Access Passes' }; $res = $hidden }
            & $add 'switch' $r.SwitchId $what "$(& $s $r.TargetKind)" (& $s $r.RequestedBy) (& $t $r.RequestedAtUtc) $(if ($st -eq 'SentUnconfirmed' -and "$($r.TargetKind)" -ne 'Intune') { 'SentUnsure' } else { $st }) $why $res $link
            if ($st -eq 'NeedsDelegation') { $rows[$rows.Count - 1].authreg = $ar; $rows[$rows.Count - 1].rights = @(if (Get-Command Get-EpsTgtGrantRights -ErrorAction SilentlyContinue) { Get-EpsTgtGrantRights -ConnectionString $ConnectionString -Row $r }) }
        }
    } catch { $unread.Add('Conditional Access and Intune changes') }
    try {
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (300) StopId, Scope, ScopeKey, Kind, Status, Reason, RaisedAtUtc, ReleasedBy FROM eps.TgtStop WHERE Status = N'Open' OR RaisedAtUtc >= DATEADD(DAY, -$d, SYSUTCDATETIME()) ORDER BY StopId DESC")) {
            & $add 'stop' $r.StopId "$(& $s $r.Scope) $(& $s $r.ScopeKey)" 'Safety stop' 'engine' (& $t $r.RaisedAtUtc) $r.Status (& $s $r.Reason) $(if (& $s $r.ReleasedBy) { "Let through by $(& $s $r.ReleasedBy)" }) '#guards'
        }
    } catch { $unread.Add('safety stops') }
    try {
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (300) GroupObjectId, RunId, PackageId, Reason, CreatedAtUtc FROM eps.TgtResume WHERE ISNULL(Reason, N'') <> N'sending' ORDER BY CreatedAtUtc DESC")) {
            & $add 'resume' $r.GroupObjectId "Members left to write in group $(& $s $r.GroupObjectId)" 'Group members' 'engine' (& $t $r.CreatedAtUtc) '' "$(if (& $s $r.Reason) { & $s $r.Reason } else { 'Paused' }) - the next membership run writes them" '' "#run/$($r.RunId)"
        }
    } catch { $unread.Add('group members left to write') }
    $sorted = @($rows | Sort-Object -Property @{ Expression = { [int](-not $_.open) } }, @{ Expression = { "$($_.whenUtc)" }; Descending = $true })
    [ordered]@{ rows = $sorted; open = @($sorted | Where-Object { $_.open }).Count; held = @($sorted | Where-Object { $_.open -and $_.state -eq 'Held' }).Count; unread = @($unread) }
}

function ConvertTo-EpsHomeGaps {
    <# PURE. HOME-DASHBOARD-1 (2.1.108): the identity gap tiles from the report's views ({ severity; count; unread }) - the SAME
       rule as the Identity Gaps page's cards: a gap = a view of that severity with a count above 0. No snapshot = $null
       (unknown, never 0). A view whose source was not read counts in <sev>Unread, never as 0. #>
    param([object[]]$Views = @(), [bool]$HasSnapshot)
    if (-not $HasSnapshot) { return $null }
    $o = [ordered]@{}
    foreach ($sev in 'High', 'Medium') {
        $of = @($Views | Where-Object { "$($_.severity)" -eq $sev })
        $open = @($of | Where-Object { -not $_.unread -and $null -ne $_.count -and [int]$_.count -gt 0 })
        # 2.1.108 review: a view with no count in the snapshot (and not unread) is unknown too, never 0
        $o[$sev.ToLowerInvariant()] = $open.Count
        $o["$($sev.ToLowerInvariant())Objects"] = [int](($open | ForEach-Object { [int]$_.count } | Measure-Object -Sum).Sum)
        $o["$($sev.ToLowerInvariant())Unread"] = @($of | Where-Object { $_.unread -or $null -eq $_.count }).Count
        # 2.1.127 (build (1) review B): the oldest "not checked since" date among the OPEN views of this severity ('' = none) - the tile
        # says its count includes findings held / carried from that read
        $nc = @($open | ForEach-Object { "$($_.notChecked)" } | Where-Object { $_ } | Sort-Object)
        $o["$($sev.ToLowerInvariant())NotCheckedSince"] = $(if ($nc.Count) { $nc[0] } else { '' })
        $o["$($sev.ToLowerInvariant())NotCheckedHeld"] = [bool]($nc.Count -and @($open | Where-Object { "$($_.notChecked)" -eq $nc[0] -and $_.notCheckedHeld }).Count)
    }
    $o
}

function Get-EpsOverviewBody {
    <# GET /api/overview (and HOME-CACHE-1: the engine stores it for Home, Save-EpsHomeCache): enabled rules, open tamper events,
       open requests, queued work, the last run of each job, the hybrid workers and the Invardia telemetry state. SQL reads only.
       2.1.110 HOME-CACHE-1: the last run of each job is ONE seek per job (CROSS APPLY TOP (1) on IX_Run_Job), never a MAX()
       subquery per row of eps.Run. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
            $q = { param($sql) Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $sql }
            # UPLINK-1: the support state Invardia answered to the heartbeat (SECAUDIT-1a) - shown, nothing is granted from it
            $sup = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TOP (1) State, AccessLevel, Reason, TicketNumber, OpenedBy, MaxUntilUtc, ReceivedAtUtc, LastSeenUtc, CAST(CASE WHEN State = ''open'' AND MaxUntilUtc > SYSUTCDATETIME() THEN 1 ELSE 0 END AS BIT) AS Active FROM eps.SupportEvent ORDER BY SupportEventId DESC'))[0]
            $ul = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Name, Value FROM eps.UplinkState WHERE Name IN ('last', 'heartbeat', 'health.sqladmin-persons')")) { $ul["$($r.Name)"] = $(if ($r.Value -is [DBNull]) { $null } else { "$($r.Value)" }) }
            # SQLADMIN-PERSON-1: the backup job's daily count of persons with standing SQL admin group membership (never a name)
            $sap = $null; if ($ul['health.sqladmin-persons']) { try { $x = $ul['health.sqladmin-persons'] | ConvertFrom-Json; $sap = [ordered]@{ checked = [bool]$x.checked; count = [int]$x.count; checkedUtc = "$($x.checkedUtc)"; reason = "$($x.reason)" } } catch { $sap = $null } }
            # MAIL-RETRY (2.1.74, Invardia 2026-11-26): the Support app's fix notices not mailed yet (sent again for 7 days) and
            # the ones given up after that - the admins see a fix they were never told about
            $sn = try { @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $ConnectionString -Query @'
SELECT SUM(CASE WHEN q.UpdatedAtUtc > DATEADD(DAY, -7, SYSUTCDATETIME()) THEN 1 ELSE 0 END) AS pending,
       SUM(CASE WHEN q.UpdatedAtUtc <= DATEADD(DAY, -7, SYSUTCDATETIME()) THEN 1 ELSE 0 END) AS givenUp,
       MIN(CASE WHEN q.UpdatedAtUtc <= DATEADD(DAY, -7, SYSUTCDATETIME()) THEN q.UpdatedAtUtc END) AS givenUpOldestUtc
FROM eps.JobRequest q
WHERE q.Job = N'Config' AND q.NoticeSentAtUtc IS NULL AND q.Status IN (N'Done', N'Failed', N'Refused')
  AND q.RequestedBy = N'app:' + (SELECT TOP (1) LOWER(LTRIM(RTRIM(CONVERT(NVARCHAR(400), s.Value)))) FROM eps.Setting s WHERE s.Name = N'Security.SupportApp')
'@))[0] } catch { $null }
            ([ordered]@{
                userRules = & $q 'SELECT COUNT(*) FROM eps.UserTagRule WHERE Enabled = 1'; deviceRules = & $q 'SELECT COUNT(*) FROM eps.DeviceTagRule WHERE Enabled = 1'
                # 2.1.147: changed tags only - a break-glass account that is gone has its own count (Get-EpsAttentionCounts breakglass)
                tamperOpen = & $q "SELECT COUNT(*) FROM eps.TamperEvent WHERE Status = 'Open' AND Attribute NOT IN (N'breakGlassGone', N'breakGlassAccount')"; tamperOpenHigh = & $q "SELECT COUNT(*) FROM eps.TamperEvent WHERE Status = 'Open' AND Severity = 'High' AND Attribute NOT IN (N'breakGlassGone', N'breakGlassAccount')"
                requestsOpen = & $q "SELECT COUNT(*) FROM eps.JobRequest WHERE Status IN ('Pending', 'Dispatched', 'Running')"
                workPackagesQueued = & $q "SELECT COUNT(*) FROM eps.WorkPackage WHERE Status IN ('Queued', 'Claimed')"
                schemaVersion = & $q 'SELECT MAX(Version) FROM eps.SchemaVersion'
                lastRuns = $(try { $lrs = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $ConnectionString -Query (Get-EpsLastRunPerJobSql))); Update-EpsWebHeldRuns -ConnectionString $ConnectionString -Rows $lrs; , $lrs } catch { throw })
                workers = @(ConvertTo-EpsWebValue (Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT WorkerName, Machine, Version, LastSeenUtc, LastResult, Environment, TaskState FROM eps.WorkerHeartbeat ORDER BY WorkerName'))
                workerStaleMinutes = [int](Get-EpsSetting -ConnectionString $ConnectionString -Name 'HybridWorker.StaleMinutes' -Default '15')
                workersHung = @(Get-EpsWorkersHung -ConnectionString $ConnectionString)   # 2.1.96 item 3
                workersDrained = @(Get-EpsWorkersDrained -ConnectionString $ConnectionString)   # 2.1.120 (admin walk-through)
                workPackagesFailed = & $q "SELECT COUNT(*) FROM eps.WorkPackage WHERE $(Get-EpsWorkerFailedFilter -Days 7)"   # 2.1.99 WORKER-FAILED-CARD-1: 7 days, not handled
                uplink = @{ last = $ul.last; heartbeatUtc = $ul.heartbeat }
                support = $sup
                supportNotices = $(if ($sn) { [ordered]@{ pending = [int]"0$($sn.pending)"; givenUp = [int]"0$($sn.givenUp)"; givenUpOldestUtc = $(if ($sn.givenUpOldestUtc) { $sn.givenUpOldestUtc }) } })
                sqlAdminPersons = $sap
                # 2.1.158: the rights given for one change that are still there without a valid grant (never the ones held from before)
                rightsLeft = $(if (Get-Command Get-EpsTgtPerChangeView -ErrorAction SilentlyContinue) { try { $pcv = Get-EpsTgtPerChangeView -ConnectionString $ConnectionString; if ($pcv -and @($pcv.left).Count) { [ordered]@{ readUtc = $pcv.readUtc; left = @($pcv.left) } } } catch { $null } })
                # 2.1.111 CUSTOMER-TRUST-LAYER-1: the customer's own root certificates (read only) - Home shows their warnings
                trustLayer = $(try { Get-EpsTrustLayerView -ConnectionString $ConnectionString } catch { $null })
            })
}

# ---- 2.1.111 CUSTOMER-TRUST-LAYER-1 (owner 2026-12-09: "no gui option, but info and alerts should be shown in gui. we must also get
# warnings when the cert expire"): the app SHOWS the layer (Settings card, Home lines) from the block the update job stores in
# eps.UplinkState 'trust.layer' (the shared helper's Get-CustomerTrustHeartbeat - never the PEM). Nothing here changes it.
function ConvertTo-EpsTrustLayerView {
    <#
      PURE. The stored block (JSON text) -> { enabled (true | false | null = unknown); readUtc; stale (read more than 24 h ago);
      certs [{ subject; thumbprint; notAfter; daysLeft; stage expired | 7 | 14 | 30 | ok }] (soonest first); notMounted []; invalidBlocks;
      warnings [{ severity critical | warning; text }] } - the same stages as the alert mails (30 / 14 / 7 / 0 days).
    #>
    # 2.1.143 (CUSTOMER-TRUST-LAYER-1 v7 point 4): -WeakText = the update job's list of accepted-weak certificates (eps.UplinkState
    # 'trust.layer.weak': [{ subject; thumbprint; bits }]) - each certificate on the card that is in it gets CT-GUI-WEAK, word for word
    param([AllowEmptyString()][AllowNull()][string]$Text, [datetime]$NowUtc = [datetime]::UtcNow, [AllowEmptyString()][AllowNull()][string]$WeakText = '')
    # 2.1.115 (CUSTOMER-TRUST-LAYER-1 Text set, word for word): the card's words come from here (texts), the page only lays them out
    $cols = Get-EpsCtPart -Part Columns; $al = Get-EpsCtPart -Part Alert
    $texts = [ordered]@{ title = (Get-EpsCtText -Id 'CT-GUI-TITLE'); on = (Get-EpsCtText -Id 'CT-GUI-ON'); off = (Get-EpsCtText -Id 'CT-GUI-OFF')
        partial = (Get-EpsCtText -Id 'CT-GUI-PARTIAL'); notMounted = ''; invalid = ''; notRead = (Get-EpsCtText -Id 'CT-GUI-NOTREAD')
        columns = @($cols.Headers); expired = $cols.Expired; daysLeft = $cols.DaysLeft; support = (Get-EpsCtText -Id 'CT-GUI-SUPPORT'); alert = ''; weak = @() }
    $v = [ordered]@{ enabled = $null; readUtc = $null; stale = $false; certs = @(); notMounted = @(); invalidBlocks = 0; warnings = @(); texts = $texts }
    if (-not "$Text".Trim() -or "$Text" -match '-----(BEGIN|END) ') { return $v }
    $iso = "yyyy-MM-dd'T'HH:mm:ss'Z'"; $ci = [Globalization.CultureInfo]::InvariantCulture; $ds = [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal'
    try {
        $doc = [System.Text.Json.JsonDocument]::Parse("$Text")
        try {
            $r = $doc.RootElement; $e = [System.Text.Json.JsonElement]::new()
            if ($r.ValueKind -ne 'Object' -or -not $r.TryGetProperty('enabled', [ref]$e) -or $e.ValueKind -notin 'True', 'False') { return $v }
            $en = $e.GetBoolean()
            $rd = if ($r.TryGetProperty('readUtc', [ref]$e) -and $e.ValueKind -eq 'String') { $e.GetString() } else { '' }
            $certs = [System.Collections.Generic.List[object]]::new()
            if ($r.TryGetProperty('certs', [ref]$e) -and $e.ValueKind -eq 'Array') {
                foreach ($c in $e.EnumerateArray()) {
                    if ($c.ValueKind -ne 'Object') { continue }
                    $x = @{}; foreach ($p in $c.EnumerateObject()) { if ($p.Value.ValueKind -eq 'String') { $x[$p.Name] = $p.Value.GetString() } }
                    $na = [datetime]::MinValue
                    if (-not [datetime]::TryParseExact("$($x.notAfter)", $iso, $ci, $ds, [ref]$na)) { continue }
                    # ONE days-left rule with the alert mails (Get-EpsTrustLayerStage, EPS-Mail.ps1)
                    $sg = Get-EpsTrustLayerStage -NotAfterUtc $na -NowUtc $NowUtc
                    $certs.Add([ordered]@{ subject = "$($x.subject)"; thumbprint = "$($x.thumbprint)"; notAfter = "$($x.notAfter)"; daysLeft = $sg.Days; stage = $sg.Stage })
                }
            }
            $nm = @(if ($r.TryGetProperty('notMounted', [ref]$e) -and $e.ValueKind -eq 'Array') { foreach ($s in $e.EnumerateArray()) { if ($s.ValueKind -eq 'String') { $s.GetString() } } })
            $inv = 0; if ($r.TryGetProperty('invalidBlocks', [ref]$e) -and $e.ValueKind -eq 'Number') { [void]$e.TryGetInt32([ref]$inv) }
            # 2.1.115 (framework v4 points 6 / 13): the update job could not read the layer - it changed nothing (state 'unreadable')
            $unread = $r.TryGetProperty('state', [ref]$e) -and $e.ValueKind -eq 'String' -and $e.GetString() -ceq 'unreadable'
        } finally { $doc.Dispose() }
    } catch { return $v }
    $rdt = [datetime]::MinValue
    $v.readUtc = $(if ([datetime]::TryParseExact($rd, $iso, $ci, $ds, [ref]$rdt)) { $rd } else { $null })
    $v.stale = (-not $v.readUtc) -or ($NowUtc.ToUniversalTime() - $rdt).TotalHours -gt 24
    $v.enabled = $en
    if ($unread) {
        # CT-MAIL-5, the shared text word for word - one line, nothing else is claimed (no certificate, no list)
        $v.state = 'unreadable'
        $v.warnings = @([ordered]@{ severity = 'warning'; title = $script:EpsCtMail5.Title; text = $script:EpsCtMail5.Text })
        return $v
    }
    if (-not $en) { return $v }
    $v.certs = @($certs | Sort-Object { $_.notAfter }); $v.notMounted = @($nm); $v.invalidBlocks = $inv
    $w = [System.Collections.Generic.List[object]]::new()
    # 2.1.115: every line the shared text set word for word - the same title and text as the alert mail (CT-MAIL-1..5); the card's
    # own lines (CT-GUI-NOTMOUNTED / -INVALID / -ALERT-EXPIRED / -EXPIRING) in texts
    foreach ($c in $v.certs) {
        if ($c.stage -eq 'ok') { continue }
        $vals = @{ subject = $c.subject; date = $c.notAfter.Substring(0, 10); days = $c.stage }
        $ml = Get-EpsCtMail -N $(if ($c.stage -eq 'expired') { 3 } else { 4 }) -Values $vals
        $w.Add([ordered]@{ severity = $(if ($c.stage -in 'expired', '7') { 'critical' } else { 'warning' }); title = $ml.Title; text = $ml.Text })
        if (-not $texts.alert) { $texts.alert = Format-EpsCtText -Text $(if ($c.stage -eq 'expired') { $al.Expired } else { $al.Expiring }) -Values $vals }
    }
    if (@($nm).Count) {
        $ml = Get-EpsCtMail -N 1 -Values @{ names = (@($nm) -join ', ') }
        $w.Add([ordered]@{ severity = 'warning'; title = $ml.Title; text = $ml.Text })
        $texts.notMounted = Get-EpsCtText -Id 'CT-GUI-NOTMOUNTED' -Values @{ names = (@($nm) -join ', ') }
    }
    # CT-MAIL-2 (blocks that are not a readable CA certificate) / CT-MAIL-5 (no readable certificate at all)
    if ($inv -gt 0) {
        $ml = Get-EpsCtMail -N 2 -Values @{ n = $inv }
        $w.Add([ordered]@{ severity = 'warning'; title = $ml.Title; text = $ml.Text })
        $texts.invalid = Get-EpsCtText -Id 'CT-GUI-INVALID' -Values @{ n = $inv }
    } elseif (-not $v.certs.Count) { $w.Add([ordered]@{ severity = 'warning'; title = $script:EpsCtMail5.Title; text = $script:EpsCtMail5.Text }) }
    if ($v.stale) { $w.Add([ordered]@{ severity = 'warning'; text = 'The update job has not read your own root certificates in the last 24 hours - what is shown may be old.' }) }
    # 2.1.143 (v7 point 4): a certificate accepted on the customer's responsibility (a self-signed root with an RSA key of 1024..2047
    # bits) - CT-GUI-WEAK on the card for each one the card lists (matched by its SHA-256 thumbprint); an unreadable list = no line
    $weakRows = @(try { if ("$WeakText".Trim()) { @("$WeakText" | ConvertFrom-Json -Depth 5) } } catch { @() })
    $texts.weak = @(foreach ($c in $v.certs) { $wk = @($weakRows | Where-Object { $_ -and "$($_.thumbprint)" -ceq "$($c.thumbprint)" -and "$($_.bits)" -match '^\d{3,4}$' })[0]; if ($wk) { Get-EpsCtText -Id 'CT-GUI-WEAK' -Values @{ subject = $c.subject; bits = "$($wk.bits)" } } })
    $v.warnings = @($w)
    $v
}

function Get-EpsTrustLayerView {
    # the web app's read: the stored block only (no Azure call, no Key Vault read); never stored = enabled unknown (null)
    param([Parameter(Mandatory)][string]$ConnectionString)
    # 2.1.143 (v7 point 4): + the update job's accepted-weak list (trust.layer.weak) for CT-GUI-WEAK; not readable = no line
    ConvertTo-EpsTrustLayerView -Text "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'trust.layer'")" `
        -WeakText "$(try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'trust.layer.weak'" } catch { '' })"
}

function Get-EpsLastRunPerJobSql {
    # PURE. HOME-CACHE-1 (2.1.110): "The last run of each job" - one TOP (1) seek per job on IX_Run_Job (Job, StartedAtUtc DESC).
    # The old form (WHERE StartedAtUtc = (SELECT MAX ... per row)) read every row of eps.Run (84 s on internal's Home).
    # One row per job, also when two runs of a job started at the same time.
    @'
SELECT x.Job, x.RunId, x.Mode, x.Status, x.StartedAtUtc, x.EndedAtUtc, x.Objects, x.Planned, x.Applied, x.Failed, x.HeldReason
FROM (SELECT DISTINCT Job FROM eps.Run) j
CROSS APPLY (SELECT TOP (1) r.Job, r.RunId, r.Mode, r.Status, r.StartedAtUtc, r.EndedAtUtc, r.Objects, r.Planned, r.Applied, r.Failed, r.HeldReason
             FROM eps.Run r WHERE r.Job = j.Job ORDER BY r.StartedAtUtc DESC, r.RunId DESC) x
ORDER BY x.Job
'@
}

function Get-EpsHomeFacts {
    <# HOME-DASHBOARD-1 (owner decision 834c9c9b, 2026-12-08): the Home page's fact tiles in ONE answer (GET /api/overview/facts).
       Reads only what the pages already store; each part that cannot be read is $null (the tile says unknown), one failing
       part never fails the others. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version)
    $cs = $ConnectionString
    $f = [ordered]@{ tagging = $null; identity = $null; ca = $null; guards = $null; jobs = $null; version = [ordered]@{ version = "$Version"; ring = $null } }
    # users and devices: the last finished run of each tagging job on everyone (a run for one object is left out)
    try {
        $t = [ordered]@{ user = $null; device = $null }
        foreach ($r in @(Invoke-EpsSql -ConnectionString $cs -Query @'
SELECT j.Job, x.RunId, x.Mode, x.Status, x.StartedAtUtc, x.EndedAtUtc, x.Objects
FROM (VALUES (N'UserTagging'), (N'DeviceTagging')) AS j(Job)
CROSS APPLY (SELECT TOP (1) RunId, Mode, Status, StartedAtUtc, EndedAtUtc, Objects FROM eps.Run WHERE Job = j.Job AND Status <> N'Running' AND Scope IS NULL ORDER BY StartedAtUtc DESC) AS x
'@)) {
            $k = if ("$($r.Job)" -eq 'UserTagging') { 'user' } else { 'device' }
            $t[$k] = [ordered]@{ objects = $(if ($r.Objects -is [DBNull] -or $null -eq $r.Objects) { $null } else { [int]$r.Objects }); status = "$($r.Status)"; mode = "$($r.Mode)"
                startedUtc = (ConvertTo-EpsWebTime $r.StartedAtUtc); endedUtc = (ConvertTo-EpsWebTime $r.EndedAtUtc); runId = "$($r.RunId)" }
        }
        $f.tagging = $t
    } catch { }
    # identity gaps: the newest snapshot's views, the same counts and unread rule as GET /api/identity
    try {
        $run = Get-EpsIdentityLatestRun -ConnectionString $cs
        $views = @()
        if ($run) {
            $counts = if ($run.ViewCountsJson -and $run.ViewCountsJson -isnot [DBNull]) { "$($run.ViewCountsJson)" | ConvertFrom-Json -AsHashtable } else { @{} }
            $ps = Get-EpsIdentityPartState -NotesJson "$($run.NotesJson)"
            # 2.1.127 (build (1) review B): + notChecked - the oldest "not checked since" date of the held / stale part the view rests on
            $views = @(foreach ($v in Get-EpsIdentityViewCatalog) { $un = [bool](Test-EpsIdentityViewUnread -View $v -State $ps)
                @{ severity = $v.Severity; unread = $un; count = $(if ($un) { $null } elseif ($counts -and $counts.ContainsKey($v.Name)) { $counts[$v.Name] } else { $null }); notChecked = (Get-EpsIdentityViewNotChecked -View $v -State $ps); notCheckedHeld = (Get-EpsIdentityViewNotCheckedHeld -View $v -State $ps) } })
        }
        $g = ConvertTo-EpsHomeGaps -Views $views -HasSnapshot ([bool]$run)
        # 2.1.160: admins whose sign-in methods are not known leave the two High lists of admins - Home says them on a line of its own
        if ($g) { $g.snapshotUtc = (ConvertTo-EpsWebTime $run.CreatedAtUtc); $g.adminsNotKnown = [int]$(if ($counts -and $counts.ContainsKey('Admins_MethodsNotKnown')) { $counts['Admins_MethodsNotKnown'] } else { 0 }) }
        $f.identity = $g
    } catch { }
    # Conditional Access: adopted policies and the CA monitor's open findings (unknown while the monitor is off)
    try {
        $mon = "$(Get-EpsSetting -ConnectionString $cs -Name 'CA.Monitoring.Enabled' -Default 'true')" -eq 'true'
        # 2.1.110 review round 1 (MEDIUM 2): an accept counts only while it is VALID - the same SQL the CA page uses
        # (Get-EpsCaAcceptedSql: not ended, inside its 90 days, AND the policy's body hash unchanged), so a changed policy's finding counts again at once
        $ca = @(Invoke-EpsSql -ConnectionString $cs -Query @"
SELECT (SELECT COUNT(*) FROM eps.CaAdoption WHERE Status = N'Adopted') AS Adopted,
       (SELECT COUNT(*) FROM eps.CaFinding WHERE Status = N'Open' AND Kind = N'Drift') AS Drift,
       (SELECT COUNT(*) FROM eps.CaFinding f WHERE f.Status = N'Open' AND f.Kind = N'BreakGlass'
          AND NOT $(Get-EpsCaAcceptedSql 'f')) AS BreakGlass,
       CASE WHEN EXISTS (SELECT 1 FROM eps.Run WHERE Job = N'CAPolicyAnalyzer' AND Status IN (N'Succeeded', N'PartlyFailed')) THEN 1 ELSE 0 END AS MonitorRan
"@)[0]
        # 2.1.108 review: the monitor on but never run (no finished CA Policy Analyzer run) = unknown, never 0
        $ran = $mon -and [int]$ca.MonitorRan -eq 1
        # 2.1.135 D8: the scheduled check (eps.UplinkState 'ca.check'): "Policies last checked", and a check that failed (a finding of its own)
        $chk = try { Get-EpsCaCheckState -ConnectionString $cs } catch { @{} }
        if ($mon -and "$($chk.lastOkUtc)") { $ran = $true }
        $f.ca = [ordered]@{ adopted = [int]$ca.Adopted; drift = $(if ($ran) { [int]$ca.Drift }); breakGlass = $(if ($ran) { [int]$ca.BreakGlass }); monitoring = $mon
            lastCheckedUtc = $(if ("$($chk.lastOkUtc)") { "$($chk.lastOkUtc)" }); checkFailedUtc = $(if ("$($chk.failedUtc)") { "$($chk.failedUtc)" }); checkFailedWhy = $(if ("$($chk.failedWhy)") { "$($chk.failedWhy)" }) }
    } catch { }
    try { $f.guards = [ordered]@{ holds = @(Get-EpsActiveGuards -ConnectionString $cs -Strict).Count } } catch { }
    # job health: the jobs with a run that needs attention (the red Runs count's list, Get-EpsAttentionRuns)
    try { $f.jobs = [ordered]@{ failing = @(@(Get-EpsAttentionRuns -ConnectionString $cs) | ForEach-Object { "$($_.Job)" } | Select-Object -Unique).Count } } catch { }
    try {
        $hc = "$(Invoke-EpsSql -ConnectionString $cs -Scalar -Query "SELECT Value FROM eps.Setting WHERE Name = N'update-head-check'")"
        if ($hc.Trim()) { $rg = "$(($hc | ConvertFrom-Json).ring)"; if ($rg -match '^[0-3]$') { $f.version.ring = [int]$rg } }
    } catch { }
    $f
}

# ---- HOME-CACHE-1 (owner 2026-12-09 "people have moved off the page by then" / "yes build the cache") --------------------------
# Home took ~2 minutes at internal: the web app answers one request at a time and Home asked five slow ones (the fact tiles,
# the licence, Get Started, the red counts, the overview with its last run of each job). Now the ENGINE computes Home's numbers
# after each run that can change them (every work job's end, the wake-up after a person's request, and the 5-minute check
# when they are missing or no job has stored them for an hour, 2.1.159) and stores them in eps.HomeCache, one row per
# part with its time. Home reads only that table (GET /api/home: one SELECT, the stored JSON passed through); a part never
# computed is null - the page says unknown, never 0.
$script:EpsHomeCacheParts = @('facts', 'overview', 'getstarted', 'attention', 'license', 'passkeyMove')   # passkeyMove: 2.1.161, Pro Move to passkeys' state for Home's line

function Get-EpsHomeCacheValue {
    # ENGINE (Save-EpsHomeCache): one part's value, computed now by the SAME function the live route answers with
    # -StoredOnly (2.1.160): the 5-minute check (512 MiB) - Get Started's group numbers only from the stored Groups page, never worked out
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Part, [string]$Version, [switch]$StoredOnly)
    switch ($Part) {
        'facts'      { return (Get-EpsHomeFacts -ConnectionString $ConnectionString -Version $Version) }
        'overview'   { return (Get-EpsOverviewBody -ConnectionString $ConnectionString) }
        'getstarted' { return (Get-EpsWizardState -ConnectionString $ConnectionString -Version $Version -StoredOnly:$StoredOnly) }   # 2.1.160: -Version = the stored Groups page's count
        'attention'  { return (Get-EpsAttentionCounts -ConnectionString $ConnectionString) }
        'license'    { return (Get-EpsLicenceView -ConnectionString $ConnectionString) }
        # 2.1.161 review (HOME-CACHE-1): Pro Move to passkeys' state for Home's line, stored here - Home makes no call of its own for it; without the Pro package: off
        'passkeyMove' { return $(if (Get-Command Get-EpsPkmHomeStoredValue -ErrorAction SilentlyContinue) { Get-EpsPkmHomeStoredValue -ConnectionString $ConnectionString } else { [ordered]@{ on = $false } }) }
    }
    throw "unknown Home part '$Part'"
}

function Get-EpsProcessMemoryText {
    # 2.1.160: the memory of this process after a step, as the log names it - the highest RSS so far and the anonymous memory now (Linux only; '' elsewhere). Never throws
    try {
        if (-not [IO.File]::Exists('/proc/self/status')) { return '' }
        $h = 0; $a = 0; foreach ($l in [IO.File]::ReadAllLines('/proc/self/status')) { if ($l -match '^VmHWM:\s+(\d+) kB') { $h = [int]$Matches[1] } elseif ($l -match '^RssAnon:\s+(\d+) kB') { $a = [int]$Matches[1] } }
        " (highest $([math]::Round($h / 1024)) MiB, anon $([math]::Round($a / 1024)) MiB)"
    } catch { '' }
}
function Clear-EpsUnusedMemory {
    # ENGINE. 2.1.159: gives memory that nothing uses back to the system at once. The small jobs have 512 MiB and the libraries take about 340 of
    # them; left alone, .NET waits with it until the limit is near. The web app has its own way and is left alone
    if ($global:EpsWebShared -is [System.Collections.IDictionary]) { return }
    [GC]::Collect(2, [System.GCCollectionMode]::Aggressive, $true, $true); [GC]::WaitForPendingFinalizers(); [GC]::Collect(2, [System.GCCollectionMode]::Aggressive, $true, $true)
}
# GROUPS-FAST-1 (2.1.160): the engine stores the Groups page (eps.PageCache) - kept apart from the targeting routes, which write no SQL; the web app only reads it (Get-EpsPageCacheBody)
function Save-EpsPageCache {
    <# ENGINE only (job-entry.ps1, the end of the runs that read the groups and of those that fill them - both every hour): the Groups page of each package
       whose choice is made, as the live route answers it. Rows of another version or another content go first. A page that fails keeps its last stored
       answer. Never throws. Not after a person's own change: the page reads fresh then, and the next change never waits for it #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Version, [scriptblock]$Log = { param($l, $m) }, [switch]$Plans)   # -Plans: the window's list too (the job that reads the groups)
    $store = { param($page, $json, $atUtc) [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ p = $page; j = $json; s = $stamp; a = $atUtc; v = $Version } -Query 'MERGE eps.PageCache AS d USING (SELECT @p AS Page) AS s ON d.Page = s.Page WHEN MATCHED THEN UPDATE SET ValueJson = @j, ContentStamp = @s, ReadAtUtc = @a, ProductVersion = @v WHEN NOT MATCHED THEN INSERT (Page, ValueJson, ContentStamp, ReadAtUtc, ProductVersion) VALUES (@p, @j, @s, @a, @v);') }
    try {
        $stamp = Get-EpsTgtContentStamp -ConnectionString $ConnectionString; if (-not $stamp) { & $Log 'Warning' 'the stored Groups page: the content could not be read - not stored now'; return }
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $Version; s = $stamp } -Query 'DELETE FROM eps.PageCache WHERE ProductVersion <> @v OR ContentStamp <> @s')
    } catch { & $Log 'Warning' "the stored Groups page: not stored now ($((("$($_.Exception.Message)") -split "`n")[0]))"; return }
    foreach ($pk in 'CA', 'Intune') {
        Clear-EpsUnusedMemory; $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $mode = Get-EpsPackageGroupType -ConnectionString $ConnectionString -Package $pk; if (-not $mode) { continue }
            $at = [datetime](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT SYSUTCDATETIME()')
            $body = Get-EpsWebTgtGroupsBody -Context @{ Ctx = @{ ConnectionString = $ConnectionString } } -PackageId $pk -TypeView; $j = ConvertTo-Json -InputObject $body -Depth 10 -Compress
            & $store "groups|$pk|$mode" $j $at
            & $Log 'Info' "the Groups page stored for the web app: $pk, $([int]($j.Length / 1KB)) KB, $([int]$sw.Elapsed.TotalMilliseconds) ms"
        } catch { & $Log 'Warning' "the Groups page NOT stored, the last one stays: $pk ($((("$($_.Exception.Message)") -split "`n")[0]))"; continue }
        # the list of the switch's window: only while the page offers a switch (policies still use groups of the other kind), and only the way it offers
        if (-not $Plans) { continue }
        Clear-EpsUnusedMemory; $sw.Restart()
        try {
            $left = [int]$body.type.usedOtherMode; $way = if ("$($body.type.switchTo)") { "$($body.type.switchTo)" } else { $mode }; $view = if ($way -eq $mode) { $body.type }; $body = $null
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ l = "switch|$pk|%"; p = $(if ($left) { "switch|$pk|$way" } else { '' }) } -Query 'DELETE FROM eps.PageCache WHERE Page LIKE @l AND Page <> @p')
            if (-not $left) { continue }
            $at = [datetime](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT SYSUTCDATETIME()')
            $j = ConvertTo-Json -InputObject (Get-EpsSwitchWindowBody -ConnectionString $ConnectionString -Package $pk -To $way -View $view) -Depth 10 -Compress
            & $store "switch|$pk|$way" $j $at
            & $Log 'Info' "the list of the switch stored for the web app: $pk, $([int]($j.Length / 1KB)) KB, $([int]$sw.Elapsed.TotalMilliseconds) ms"
        } catch { & $Log 'Warning' "the list of the switch NOT stored, the last one stays: $pk ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    }
}

function Save-EpsHomeCache {
    <# HOME-CACHE-1, ENGINE only (job-entry.ps1's end of every work job, the wake-up and the 5-minute check): compute Home's
       parts and store each in eps.HomeCache (MERGE, one row per part, with its time and the engine version). Never throws: a
       part that fails keeps its last stored value (and its older time - the page shows how old it is).
       -IfOlderThanMinutes (the 5-minute check): only when a part is missing or older than that. #>
    # -StoredOnly (2.1.160): the 5-minute check (512 MiB) - nothing heavy is worked out (Get-EpsHomeCacheValue -StoredOnly)
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version, [scriptblock]$Log = { param($l, $m) }, [int]$IfOlderThanMinutes = 0, [string[]]$Parts = $script:EpsHomeCacheParts, [switch]$StoredOnly)
    $want = @($Parts | Where-Object { $script:EpsHomeCacheParts -contains $_ })
    if (-not $want.Count) { return }
    try {
        if ($IfOlderThanMinutes -gt 0) {
            $st = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT COUNT(*) AS N, MAX(DATEDIFF(MINUTE, ComputedAtUtc, SYSUTCDATETIME())) AS Age FROM eps.HomeCache')[0]
            if (Test-EpsHomeCacheFresh -Count $st.N -AgeMinutes $st.Age -Parts $want.Count -IfOlderThanMinutes $IfOlderThanMinutes) { return }
        }
    } catch { & $Log 'Warning' "Home numbers: the stored ones could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - not refreshed now"; return }
    $ok = [System.Collections.Generic.List[string]]::new(); $bad = [System.Collections.Generic.List[string]]::new()
    foreach ($p in $want) {
        $v = $null; $j = $null; Clear-EpsUnusedMemory   # what the steps before and the last part left behind goes first
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $v = Get-EpsHomeCacheValue -ConnectionString $ConnectionString -Part $p -Version $Version -StoredOnly:$StoredOnly
            if ($null -eq $v) { throw 'no value' }
            $j = ConvertTo-Json -InputObject $v -Depth 10 -Compress
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ p = $p; j = $j; pv = "$Version" } -Query 'MERGE eps.HomeCache AS d USING (SELECT @p AS Part) AS s ON d.Part = s.Part WHEN MATCHED THEN UPDATE SET ValueJson = @j, ComputedAtUtc = SYSUTCDATETIME(), ProductVersion = @pv WHEN NOT MATCHED THEN INSERT (Part, ValueJson, ProductVersion) VALUES (@p, @j, @pv);')
            if ($p -eq 'getstarted' -and (Get-Command Save-EpsAdSyncedState -ErrorAction SilentlyContinue)) { Save-EpsAdSyncedState -ConnectionString $ConnectionString }
            $ok.Add("$p $([int]$sw.Elapsed.TotalMilliseconds) ms$(Get-EpsProcessMemoryText)")
        } catch { $bad.Add("$p ($((("$($_.Exception.Message)") -split "`n")[0]))") }
    }
    if ($ok.Count) { & $Log 'Info' "Home numbers stored for the web app: $($ok -join ', ')" }
    if ($bad.Count) { & $Log 'Warning' "Home numbers NOT refreshed (the last stored value stays): $($bad -join '; ')" }
}

function Test-EpsHomeCacheFresh {
    # PURE. The 5-minute check's rule: fresh = every part stored, the oldest younger than -IfOlderThanMinutes (by which version does not matter, 2.1.159)
    param($Count, $AgeMinutes, [int]$Parts, [int]$IfOlderThanMinutes)
    if ($null -eq $Count -or $Count -is [DBNull] -or [int]$Count -lt $Parts) { return $false }
    if ($null -eq $AgeMinutes -or $AgeMinutes -is [DBNull] -or [int]$AgeMinutes -ge $IfOlderThanMinutes) { return $false }
    $true
}

function Get-EpsHomeCacheBody {
    <# HOME-CACHE-1, the web app's GET /api/home: ONE SELECT of eps.HomeCache - never computes a part. The stored JSON is passed
       through as it is (no parse, no date rewrite): { "parts": { "<part>": { "asOfUtc": "<time>" | null, "value": <json> | null } } }
       for every part of $script:EpsHomeCacheParts; a part never stored = asOfUtc and value null (the page says unknown). #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $rows = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Part, ValueJson, ComputedAtUtc FROM eps.HomeCache')) { $rows["$($r.Part)"] = $r }
    ConvertTo-EpsHomeCacheBody -Rows $rows
}

# 2.1.135 (simplify walk TOP 7, task walk T10 fix 3: "Support reads line only when above 0"): Home's one line about Invardia's
# support reads shows only when there is a read to see. The count comes from the SAME read-only procedure the Support reads page
# reads (eps.GetSupportQueryJournal - the web role's EXECUTE, no new right), once per 10 minutes per web process; a read that
# fails is unknown (null) and the page shows the line as before - never hidden on an error (PRIVATE-SUPPORT-READ-1 point 6).
$script:EpsHomeSupportReads = @{ At = [datetime]::MinValue; Count = $null; Capped = $false; Minutes = 10 }
function Get-EpsHomeSupportReadCount {
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Read)
    $k = $script:EpsHomeSupportReads
    if ($null -ne $k.Count -and ($NowUtc - $k.At).TotalMinutes -lt $k.Minutes -and ($NowUtc - $k.At).TotalMinutes -ge 0) { return @{ Count = $k.Count; Capped = $k.Capped } }
    if (-not $Read) { $Read = { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = 201 } -Query 'EXEC eps.GetSupportQueryJournal @Top = @n') }.GetNewClosure() }
    $b = Get-EpsSupportReadsBody -Top 200 -Read $Read -NowUtc $NowUtc
    if (-not $b.readable) { return @{ Count = $null; Capped = $false } }
    $k.Count = [int]$b.count; $k.Capped = [bool]$b.capped; $k.At = $NowUtc
    @{ Count = $k.Count; Capped = $k.Capped }
}
function Add-EpsHomeSupportReads {
    # PURE. The /api/home JSON text + "supportReads": { "count": <n> | null, "capped": <bool> } as its last member
    param([Parameter(Mandatory)][string]$Body, $Count, [bool]$Capped)
    $t = $Body.TrimEnd()
    if (-not $t.EndsWith('}')) { return $Body }
    $n = if ($null -eq $Count) { 'null' } else { "$([int]$Count)" }
    $t.Substring(0, $t.Length - 1) + ',"supportReads":{"count":' + $n + ',"capped":' + $(if ($Capped) { 'true' } else { 'false' }) + '}}'
}

function Add-EpsHomeMember {
    # PURE. The /api/home JSON text + "<Name>": <Value as JSON, or null> as its last member (2.1.161: passkeyMove)
    param([Parameter(Mandatory)][string]$Body, [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z]{1,40}$')][string]$Name, $Value)
    $t = $Body.TrimEnd()
    if (-not $t.EndsWith('}')) { return $Body }
    $v = if ($null -eq $Value) { 'null' } else { ConvertTo-Json -InputObject $Value -Compress -Depth 6 }
    $t.Substring(0, $t.Length - 1) + ',"' + $Name + '":' + $v + '}'
}

function ConvertTo-EpsHomeCacheBody {
    # PURE. The stored rows (part -> { ValueJson; ComputedAtUtc }) -> the /api/home JSON text, the parts in their fixed order.
    # A value that is not a JSON object / array (never written by Save-EpsHomeCache) is null, never passed through.
    param([hashtable]$Rows = @{})
    $sb = [System.Text.StringBuilder]::new('{"parts":{')
    $i = 0
    foreach ($p in $script:EpsHomeCacheParts) {
        $r = $Rows[$p]
        $val = if ($r -and $r.ValueJson -isnot [DBNull] -and "$($r.ValueJson)" -match '^\s*[\{\[]' -and "$($r.ValueJson)" -match '[\}\]]\s*$') { "$($r.ValueJson)" } else { 'null' }
        $at = if ($val -ne 'null' -and $r.ComputedAtUtc -is [datetime]) { '"' + [datetime]::SpecifyKind($r.ComputedAtUtc, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") + '"' } else { 'null' }
        if ($i++) { [void]$sb.Append(',') }
        [void]$sb.Append('"').Append($p).Append('":{"asOfUtc":').Append($at).Append(',"value":').Append($val).Append('}')
    }
    [void]$sb.Append('}}')
    $sb.ToString()
}

function Invoke-EpsCommitQueue {
    # commits the chosen Pending rows (oldest first); each one Applied or Failed with the save's own answer. Then ONE
    # tagging run per object type that changed, in the job's own mode (owner 2026-10-31: "Job's mode"), signed by the
    # committer. -Ids empty = refused (the GUI's Commit all sends every id it shows).
    param([Parameter(Mandatory)]$Commit, [long[]]$Ids = @(), [AllowEmptyString()][string]$Reason = '')   # optional (2.0.19); empty failed every commit without a reason
    $cs = $Commit.Ctx.ConnectionString
    $rows = @(Invoke-EpsSql -ConnectionString $cs -Query "SELECT * FROM eps.PendingChange WHERE Status = 'Pending' ORDER BY Id" | Where-Object { $Ids -contains [long]$_.Id })
    $commitId = [guid]::NewGuid(); $done = [System.Collections.Generic.List[object]]::new(); $types = @{}
    # UNDO-BACKUP (PIM: "a snapshot before every commit"): the configuration as it is, stored BEFORE the commit - the base
    # of "Undo this commit". No backup = no commit (every row stays Pending)
    if ($rows.Count) {
        $bk = Backup-EpsConfigBeforeCommit -ConnectionString $cs -CommitId $commitId -Actor $Commit.Caller.identity
        if (-not $bk.Ok) { return @{ CommitId = $commitId; Items = @($rows | ForEach-Object { [ordered]@{ id = [long]$_.Id; summary = [string]$_.Summary; applied = $false; error = "$($bk.Reason) - nothing was committed"; text = '' } }); Runs = @(); Applied = 0; Failed = $rows.Count } }
    }
    $outerJournal = $script:EpsJournalContext
    foreach ($r in $rows) {
        # 2.1.104 CONFIG-1.1: the rows of this commit carry ITS id (eps.PendingChange.CommitId), the committer as ApprovedBy
        # when another person staged the change, and the commit an undo reverses (its stage reason or the commit reason)
        $script:EpsJournalContext = @{ CommitId = "$commitId"; ApprovedBy = $(if ("$($r.StagedBy)" -ine "$($Commit.Caller.identity)") { "$($Commit.Caller.identity)" } else { '' })
                                       UndoOf = (Get-EpsJournalUndoOf -Reason "$($r.StageReason) $Reason"); Source = (Get-EpsJournalSource -Reason "$($r.StageReason) $Reason") }
        $res = try { Invoke-EpsWebReplay -Commit $Commit -Row $r -CommitReason $Reason } finally { $script:EpsJournalContext = $outerJournal }
        $ok = $res.Status -lt 400
        if ($ok) { Write-EpsConfigUndoAudit -ConnectionString $cs -Reason "$($r.StageReason) $Reason" -Actor "$($Commit.Caller.identity)" -What "$($r.Summary)" -CorrelationId $Commit.Correlation }   # 2.1.138 CONFIG-1.2 / 1.4
        $err = if (-not $ok) { "$(if ($res.Body.error) { $res.Body.error } else { "HTTP $($res.Status)" })" }
        [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ id = [long]$r.Id; s = $(if ($ok) { 'Applied' } else { 'Failed' }); c = $commitId; by = $Commit.Caller.identity; e = $err } `
            -Query "UPDATE eps.PendingChange SET Status = @s, CommitId = @c, CommittedBy = @by, CommittedAtUtc = SYSUTCDATETIME(), Error = @e WHERE Id = @id AND Status = 'Pending'")
        if ($ok -and "$($r.ObjectType)" -in 'User', 'Device') { $types[[string]$r.ObjectType] = $true }   # a held setting (ObjectType Setting) starts no tagging run
        $done.Add([ordered]@{ id = [long]$r.Id; summary = [string]$r.Summary; applied = $ok; error = $err; text = "$($res.Body.text)" })
    }
    $runs = [System.Collections.Generic.List[object]]::new()
    foreach ($ot in @($types.Keys | Sort-Object)) {
        $job = "${ot}Tagging"
        $mode = [string](Get-EpsSetting -ConnectionString $cs -Name "$job.Mode" -Default 'Preview'); if ($mode -notin 'Preview', 'Apply') { $mode = 'Preview' }
        # PREVIEW-WHEN-OFF (2.1.88): a Preview writes nothing and is requested while the feature is off; an Apply is not
        $jobWords = if ($ot -eq 'User') { 'User tagging' } else { 'Device tagging' }   # 2.1.90: the name people see on the Runs page
        if ($mode -eq 'Apply' -and "$(Get-EpsSetting -ConnectionString $cs -Name "$job.Enabled" -Default 'false')" -ne 'true') { $runs.Add([ordered]@{ job = $job; requested = $false; text = "$jobWords is switched off in Settings, so no tags are written now." }); continue }
        $c2 = @{ Ctx = $Commit.Ctx; Caller = $Commit.Caller; Correlation = $Commit.Correlation; Body = [pscustomobject]@{ reason = "commit $commitId`: $Reason" } }
        $rq = New-EpsSignedJobRequest -Ctx $c2 -Job $job -Mode $mode
        $runs.Add([ordered]@{ job = $job; requested = $true; mode = $mode; requestId = $rq; text = $(if ($mode -eq 'Apply') { "$jobWords runs on everyone and writes the changed tags." } else { "A $($jobWords.ToLowerInvariant()) preview runs on everyone (nothing is written)." }) })
    }
    @{ CommitId = $commitId; Items = @($done); Runs = @($runs); Applied = @($done | Where-Object applied).Count; Failed = @($done | Where-Object { -not $_.applied }).Count }
}

function Get-EpsRuleCardById {
    param([string]$ConnectionString, [string]$ObjectType, [int]$RuleId)
    @(Read-EpsRuleCardsForEdit -ConnectionString $ConnectionString -ObjectType $ObjectType -RuleId $RuleId)[0]
}

function Get-EpsRuleMoveInput {
    # the move route's body (PRIORITY-1): direction up / down, OR priority = a whole number from 1 (never both).
    # Returns @{ Direction; Priority ($null = a direction move); Error }
    param($Body)
    $dir = "$($Body.direction)"; $raw = $Body.priority
    if ($null -ne $raw -and "$raw" -ne '') {
        if ($dir) { return @{ Error = 'give a direction or a priority, not both' } }
        $n = 0
        if (($raw -is [string] -or $raw -is [ValueType]) -and "$raw".Trim() -match '^\d{1,4}$' -and [int]::TryParse("$raw".Trim(), [ref]$n) -and $n -ge 1) { return @{ Priority = $n } }
        return @{ Error = 'priority is a whole number from 1 (1 = tried first in its tag type)' }
    }
    if ($dir -notin 'up', 'down') { return @{ Error = 'direction is up or down' } }
    @{ Direction = $dir; Priority = $null }
}

function Test-EpsRuleMoveRequest {
    # the move route's check, the SAME for the click (Precheck), the queue (Stage) and - through Move-EpsRuleCard - the
    # engine: the input, the rule, and for a priority the range 1 .. the rules of its tag type and not the place it has.
    # Returns @{ Refusal (a response) | Input; Card; Prio = @{ Priority; Of } }
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Match)
    $t = "$($Match.ot)TagRule|$($Match.id)"
    $no = { param($s, $e) @{ Refusal = (New-EpsWebResponse -Status $s -Body @{ error = $e } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $e }) } }
    $in = Get-EpsRuleMoveInput -Body $Context.Body
    if ($in.Error) { $o = & $no 400 $in.Error; $o.Input = $in; return $o }
    $cs = $Context.Ctx.ConnectionString
    $all = @(Read-EpsRuleCardsForEdit -ConnectionString $cs -ObjectType $Match.ot)
    $cur = @($all | Where-Object { "$($_.RuleId)" -eq "$($Match.id)" })[0]
    if (-not $cur) { $o = & $no 404 'no such rule'; $o.Input = $in; return $o }
    $pr = (Get-EpsRulePriority -Cards $all)["$($Match.id)"]
    if ($null -ne $in.Priority) {
        $bad = if ($in.Priority -gt [int]$pr.Of) { "priority is 1 to $([int]$pr.Of) in $($cur.TagType)" } elseif ($in.Priority -eq [int]$pr.Priority) { "rule $($Match.id) already has priority $($in.Priority) in $($cur.TagType)" }
        if ($bad) { $o = & $no 400 $bad; $o.Input = $in; return $o }
    }
    @{ Input = $in; Card = $cur; Prio = $pr }
}

function Get-EpsRuleCardText {
    param($Card) if (-not $Card) { return '' }
    "$($Card.Persona) $($Card.TagType) = $(if ($Card.TagValueCloud) { $Card.TagValueCloud } else { $Card.TagValueAD }) when $(@($Card.Conditions | ForEach-Object { "$($_.ConditionType) $($_.Target)" }) -join ' AND ')"
}

# ---- 2.1.96 B-H1: the one job path for large exports ------------------------------------------------------------------
function Get-EpsWebRouteTable {
    # the route table, built ONCE per process (2.1.96 low: it used to be built for every request - thousands of script blocks)
    # (built again only when the Pro package's route functions change - a test that loads them after a first request)
    $pk = @(Get-Command -Name 'Get-EpsPro*WebRoutes' -CommandType Function -ErrorAction SilentlyContinue).Count
    if (-not $script:EpsWebRouteTable -or $script:EpsWebRouteTableKey -ne $pk) { $script:EpsWebRouteTable = @(Get-EpsWebRoutes); $script:EpsWebRouteTableKey = $pk }
    $script:EpsWebRouteTable
}
$script:EpsWebRouteTable = $null; $script:EpsWebRouteTableKey = -1   # (a second load of this file builds the table again)
function Resolve-EpsWebExportSource {
    # a large export's source: a GET route of this app that answers a CSV file (its handler names text/csv), never the job's
    # own routes; the caller must hold that route's role. @{ Route; Match; Role } or @{ Error; Status }
    # 2.1.96 review (D-1): the role is the one the SOURCE route would get from the dispatcher - in the Conditional Access /
    # Intune area min(app role, package role) (Get-EpsWebAreaRole; who is named unreadable = refused). Role = that narrowed
    # role: the job runs the source's handler with it, and the state / download check it again (each call resolves anew).
    # -Context: the caller (Ctx, Caller, Role); -Role alone (no context) = the app role, no area narrowing (pure tests only)
    param([string]$Source, [string]$Role, $Context)
    if ($Context) { $Role = "$($Context.Role)" }
    $s = "$Source".Trim()
    if ($s -notmatch '^/api/[A-Za-z0-9/_.-]{1,200}$' -or $s -match '\.\.' -or $s -like '/api/exports*' -or $s -like '/api/app*') { return @{ Error = 'source: the export path of a grid of this app (e.g. /api/changes/export)'; Status = 400 } }
    foreach ($r in Get-EpsWebRouteTable) {
        if ($r.Method -eq 'GET' -and $s -match $r.Pattern) {
            $mt = $Matches
            if ("$($r.Handler)" -notmatch $script:EpsWebFileHandler) { return @{ Error = "$s is not an export of a grid (it answers no CSV file)"; Status = 400 } }
            # 2.1.97 (Invardia API-SECURITY-REVIEW-1 follow-up a): the SOURCE route's own checks of the dispatcher, here too -
            # the job path calls its handler directly. SEC-AUDIT-1 S12: an export only from this app's own page (a request that
            # carries Sec-Fetch-Site from another site is refused; the engine's job carries no browser header). EPS Pro: a
            # source route marked Pro = '<feature>' needs that feature on the licence (fail closed when the gate is not there).
            $sfs = "$(if ($Context -and $Context.Headers) { $Context.Headers['Sec-Fetch-Site'] })"
            if ($sfs -and $sfs -notin 'same-origin', 'none') { return @{ Error = 'refused: an export is started from this app''s own page'; Status = 403 } }
            if ($r.Pro) {
                if (-not $Context) { return @{ Error = "this export is a Pro feature ($($r.Pro)) - not without the caller"; Status = 403 } }
                if (-not (Get-Command Test-EpsProGate -CommandType Function -ErrorAction SilentlyContinue)) { return @{ Error = 'pro feature'; Status = 403 } }
                $pd = Test-EpsProGate -ConnectionString $Context.Ctx.ConnectionString -Feature "$($r.Pro)"
                if ($pd) { return @{ Error = "$(if ($pd.Body -and $pd.Body.error) { $pd.Body.error } else { 'pro feature' })"; Status = $(if ($pd.Status) { [int]$pd.Status } else { 403 }) } }
            }
            $area = Get-EpsWebRouteArea -Path $s
            if ($area) {
                if (-not $Context) { return @{ Error = "this export is checked against the $area package - not without the caller"; Status = 403 } }
                $areaName = if ($area -eq 'CA') { 'Conditional Access' } else { $area }
                $ar = Get-EpsWebAreaRole -Context $Context -Area $area
                if (-not $ar -and $script:EpsWebNamedReadFailed) { return @{ Error = "who may use the $areaName package could not be read - try again in a minute"; Status = 503 } }
                if (-not $ar) { return @{ Error = "you have no access to $areaName. A SuperAdmin can give it to you (Administration > People & roles > Package access)"; Status = 403 } }
                if (-not (Test-EpsWebRole -Have $ar -Need $r.Role)) { return @{ Error = "this export needs the $($r.Role) role in the $areaName package (you are $ar there)"; Status = 403 } }
                $Role = $ar
            }
            if (-not (Test-EpsWebRole -Have $Role -Need $r.Role)) { return @{ Error = "this export needs the $($r.Role) role (you are $Role)"; Status = 403 } }
            return @{ Route = $r; Match = $mt; Role = $Role }
        }
    }
    @{ Error = "no export at $s"; Status = 404 }
}
function ConvertTo-EpsWebExportFilter {
    # PURE. The grid's query for its export: names of letters / digits / _ (at most 40), values plain text (at most 8,000
    # characters each); format=xlsx stays xlsx (EXPORT-XLSX-1: the job keeps an Excel file), anything else is csv
    param($Filter)
    $q = @{}
    if ($Filter) {
        $props = if ($Filter -is [System.Collections.IDictionary]) { @($Filter.Keys | ForEach-Object { [pscustomobject]@{ Name = "$_"; Value = $Filter[$_] } }) } else { @($Filter.PSObject.Properties | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Value = $_.Value } }) }
        foreach ($p in @($props | Select-Object -First 40)) {
            if ($p.Name -notmatch '^[A-Za-z][A-Za-z0-9_]{0,40}$' -or $null -eq $p.Value) { continue }
            $v = if ($p.Value -is [string] -or $p.Value -is [ValueType]) { "$($p.Value)" } else { ConvertTo-Json -InputObject $p.Value -Depth 6 -Compress }
            if ($v.Length -le 8000) { $q[$p.Name] = $v }
        }
    }
    $q.format = if ("$($q.format)".Trim().ToLowerInvariant() -eq 'xlsx') { 'xlsx' } else { 'csv' }
    $q
}
function Invoke-EpsWebExportJob {
    <#
      THE ENGINE builds one large export (POST /api/exports, Config job): the source's own route handler runs as the requester
      with ExportJob = $true (the 200,000-row cap) and answers its CSV. Returns @{ Refusal } or @{ Csv; FileName; Rows; Source;
      Action; Audit } - the route handler keeps the file.
    #>
    param([Parameter(Mandatory)]$Context)
    $c = $Context
    $src = Resolve-EpsWebExportSource -Source "$($c.Body.source)" -Context $c
    if ($src.Error) { return @{ Refusal = (New-EpsWebResponse -Status $src.Status -Body @{ error = $src.Error } -Audit @{ Target = 'Export'; Outcome = 'refused'; OutcomeText = $src.Error }) } }
    # the source's handler runs with the role the dispatcher would give it there (the area-narrowed role, resolved now)
    $ic = @{ Ctx = $c.Ctx; Caller = $c.Caller; Role = $src.Role; Query = (ConvertTo-EpsWebExportFilter $c.Body.filter); Body = [pscustomobject]@{}; Correlation = $c.Correlation; Headers = @{}; Via = ''; ExportJob = $true }
    $res = $null
    foreach ($once in 1) { $res = & $src.Route.Handler $ic $src.Match }
    if ($res -isnot [System.Collections.IDictionary]) { $res = @(@($res) | Where-Object { $_ -is [System.Collections.IDictionary] -and $_.Contains('Status') })[-1] }
    if ($null -eq $res) { throw "the export $($c.Body.source) answered nothing" }
    if ([int]$res.Status -ge 400) { return @{ Refusal = $res } }
    # EXPORT-XLSX-1 (2.1.99): an Excel answer (bytes) is kept as base64 text, Format = xlsx
    $isXlsx = "$($res.ContentType)" -eq $script:EpsXlsxContentType -and $res.Body -is [byte[]]
    if (-not $isXlsx -and ("$($res.ContentType)" -notmatch 'text/csv' -or $res.Body -isnot [string])) { return @{ Refusal = (New-EpsWebResponse -Status 400 -Body @{ error = "$($c.Body.source) answered no CSV or Excel file" } -Audit @{ Target = 'Export'; Outcome = 'refused'; OutcomeText = 'no CSV' }) } }
    # 2.1.96 review: a kept file holds at most 25 MB - the download of a bigger one would hold the web app's one request thread
    if ($res.Body.Length -gt $script:EpsWebExportFileMax) {
        $mb = [Math]::Ceiling($res.Body.Length / 1MB)
        return @{ Refusal = (New-EpsWebResponse -Status 413 -Body @{ error = "the file would be about $mb MB - too large; narrow the filter (an export file holds at most $([int]($script:EpsWebExportFileMax / 1MB)) MB)" } -Audit @{ Target = "Export|$($c.Body.source)"; Outcome = 'refused'; OutcomeText = "too large: about $mb MB" }) }
    }
    $fn = if ("$($res.Headers['Content-Disposition'])" -match 'filename="?([^";]+)"?') { $Matches[1] } else { 'eps-export.csv' }
    $a = if ($res.Audit) { $res.Audit } else { @{} }
    $rows = if ($a.After -and $null -ne $a.After.rows) { [int]$a.After.rows } elseif ($isXlsx) { 0 } else { [Math]::Max(0, ([regex]::Matches($res.Body, "`r`n")).Count - 1) }
    $text = if ($isXlsx) { [Convert]::ToBase64String($res.Body) } else { [string]$res.Body }
    @{ Csv = $text; Format = $(if ($isXlsx) { 'xlsx' } else { 'csv' }); FileName = $fn; Rows = $rows; Source = "$($c.Body.source)"; Action = $(if ($src.Route.Action) { "$($src.Route.Action)" } else { 'export.request' }); Audit = $a }
}
function Get-EpsWebExportState {
    # one large export of the CALLER's (nobody sees another person's): building / ready / failed; -WithContent: the CSV too.
    # The caller must still hold the source route's role (checked again at the download). @{ Body; Content } or @{ Error; Status }
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][string]$RequestId, [switch]$WithContent)
    $cs = $Context.Ctx.ConnectionString
    $q = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [guid]$RequestId; b = "$($Context.Caller.identity)" } -Query "SELECT RequestId, Status, StatusText, Scope, CorrelationId, RequestedAtUtc, UpdatedAtUtc FROM eps.JobRequest WHERE RequestId = @i AND Job = N'Config' AND RequestedBy = @b")[0]
    if (-not $q) { return @{ Error = 'no such export of yours'; Status = 404 } }
    $sc = try { "$($q.Scope)" | ConvertFrom-Json } catch { $null }
    if (-not $sc -or "$($sc.path)" -ne '/api/exports') { return @{ Error = 'no such export of yours'; Status = 404 } }
    $source = "$($sc.body.source)"
    $src = Resolve-EpsWebExportSource -Source $source -Context $Context
    if ($src.Error) { return @{ Error = $src.Error; Status = $(if ($src.Status -in 403, 503) { $src.Status } else { 404 }) } }
    $st = "$($q.Status)"
    $body = [ordered]@{ requestId = "$($q.RequestId)"; source = $source; state = 'building'; text = 'The engine is building the file - it shows here when it is ready.'; requestedAtUtc = $q.RequestedAtUtc }
    if ($st -in 'Refused', 'Failed', 'Cancelled') { $body.state = 'failed'; $body.text = "Not built: $(if ("$($q.StatusText)") { "$($q.StatusText)" } else { $st })" }
    elseif ($st -eq 'Done') {
        $f = if ("$($q.CorrelationId)" -notmatch '^[0-9a-fA-F-]{36}$') { $null } else { @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ r = [guid]"$($q.CorrelationId)"; b = "$($Context.Caller.identity)" } -Query "SELECT TOP (1) FileId, FileName, Format, RowsFlagged, CreatedAtUtc$(if ($WithContent) { ', Content' }) FROM eps.TgtReportFile WHERE Kind = N'Export' AND RunId = @r AND RequestedBy = @b ORDER BY FileId DESC")[0] }
        if ($f) { $body.state = 'ready'; $body.fileName = "$($f.FileName)"; $body.format = $(if ("$($f.Format)" -eq 'xlsx') { 'xlsx' } else { 'csv' }); $body.rows = [int]"0$($f.RowsFlagged)"; $body.createdAtUtc = $f.CreatedAtUtc; $body.text = "Ready: $($body.rows) rows." }
        else { $body.state = 'failed'; $body.text = "Not built: $(if ("$($q.StatusText)") { "$($q.StatusText)" } else { 'the file is no longer kept (7 days)' })" }
        if ($f -and $WithContent) { return @{ Body = $body; Content = "$($f.Content)" } }
    }
    @{ Body = $body }
}

function ConvertTo-EpsReportMailRequest {
    <#
      PURE. REPORT-MAIL-1: one mail subscription from a request body, closed values only -> @{ Ok; Error; Row }.
      kind report: name, source (a grid's export path), filter (its query, as the export job takes it - the file format is
      the mail's own: a summary + Excel), frequency daily | weekly | changes. kind alerts: name, alertKinds (runs, tamper,
      worker, ca, grant, outofstep), alertLevel critical | standard (default) | everything. Recipients: 1-20 sign-in names.
    #>
    param($Body)
    $no = { param($e) @{ Ok = $false; Error = $e } }
    if (-not $Body) { return & $no 'a body' }
    $kind = "$($Body.kind)".Trim().ToLowerInvariant(); if ($kind -notin 'report', 'alerts') { return & $no 'kind: report or alerts' }
    $name = "$($Body.name)".Trim(); if (-not $name -or $name.Length -gt 200 -or $name -match '[\x00-\x1F]') { return & $no 'name: 1 to 200 characters' }
    $rc = @(@($Body.recipients) | ForEach-Object { "$_" -split '[,;\s]+' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
    if (-not $rc.Count -or $rc.Count -gt 20) { return & $no 'recipients: 1 to 20 people (their sign-in names)' }
    $bad = @($rc | Where-Object { $_.Length -gt 320 -or $_ -notmatch '^[^@\s<>,;"'']+@[^@\s<>,;"'']+\.[^@\s<>,;"'']+$' })
    if ($bad.Count) { return & $no "recipients: not a sign-in name: $($bad -join ', ')" }
    $row = [ordered]@{ Name = $name; Kind = $kind; Recipients = $rc; Enabled = ($Body.enabled -ne $false); Source = $null; Filter = $null; Frequency = 'changes'; AlertKinds = @(); AlertLevel = $null }
    if ($kind -eq 'report') {
        $src = "$($Body.source)".Trim()
        if ($src -notmatch '^/api/[A-Za-z0-9/_.-]{1,200}$' -or $src -match '\.\.' -or $src -like '/api/exports*' -or $src -like '/api/app*' -or $src -like '/api/reportmail*') { return & $no 'source: the export path of a list of this app (e.g. /api/changes/export)' }
        $fq = "$($Body.frequency)".Trim().ToLowerInvariant(); if ($fq -notin 'daily', 'weekly', 'changes') { return & $no 'frequency: daily, weekly or changes' }
        $fl = ConvertTo-EpsWebExportFilter $Body.filter; [void]$fl.Remove('format')
        $row.Source = $src; $row.Frequency = $fq; $row.Filter = $fl
    } else {
        $known = if ($script:EpsAlertKinds) { @($script:EpsAlertKinds.Keys) } else { @('runs', 'tamper', 'worker', 'ca', 'grant', 'outofstep') }
        $ks = @(@($Body.alertKinds) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
        if (-not $ks.Count -or @($ks | Where-Object { $_ -notin $known }).Count) { return & $no "alertKinds: one or more of $($known -join ', ')" }
        $lv = "$($Body.alertLevel)".Trim().ToLowerInvariant(); if (-not $lv) { $lv = 'standard' }
        if ($lv -notin 'critical', 'standard', 'everything') { return & $no 'alertLevel: critical, standard or everything' }
        $row.AlertKinds = $ks; $row.AlertLevel = $lv
    }
    @{ Ok = $true; Row = $row }
}
function ConvertTo-EpsReportMailParameters {
    # PURE. The SQL parameters of one subscription row (ConvertTo-EpsReportMailRequest's Row)
    param([Parameter(Mandatory)]$Row, [Parameter(Mandatory)][string]$Actor)
    $dbn = [DBNull]::Value
    @{ n = $Row.Name; k = $Row.Kind; s = $(if ($Row.Source) { $Row.Source } else { $dbn }); f = $(if ($Row.Filter) { ConvertTo-Json -InputObject $Row.Filter -Compress -Depth 4 } else { $dbn })
       q = $Row.Frequency; r = (ConvertTo-Json -InputObject @($Row.Recipients) -Compress); ak = $(if (@($Row.AlertKinds).Count) { ConvertTo-Json -InputObject @($Row.AlertKinds) -Compress } else { $dbn })
       al = $(if ($Row.AlertLevel) { $Row.AlertLevel } else { $dbn }); e = [bool]$Row.Enabled; by = $Actor }
}
function Test-EpsReportMailChange {
    <#
      REPORT-MAIL-1: the checks of a subscription change - at the click (the route's Precheck, in the web app) and again in
      the engine before it writes. $null = fine, else the refusal. Every recipient must be a person with a role in Entra
      Policy Suite (each gets only what his own role may see - the engine builds the report as him); a report's source must
      be a list the Admin who sets it up may export himself.
    #>
    param([Parameter(Mandatory)]$Context, [int]$Id = 0)
    $t = "ReportMail|$(if ($Id) { $Id } else { 'new' })"
    $v = ConvertTo-EpsReportMailRequest -Body $Context.Body
    if (-not $v.Ok) { return New-EpsWebResponse -Status 400 -Body @{ error = $v.Error } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $v.Error } }
    $cs = $Context.Ctx.ConnectionString
    if ($Id -and -not [int](Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ i = $Id } -Query 'SELECT COUNT(*) FROM eps.ReportMail WHERE Id = @i')) { return New-EpsWebResponse -Status 404 -Body @{ error = 'no such subscription' } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = 'missing' } }
    # WIZARD-1 v2 option A (Invardia 2026-12-10): a NOTIFICATION-ONLY alert subscription (Test-EpsReportMailNoticeOnly: no tenant or
    # report data in its mails) may go to any mail address - a mail-enabled group, an address outside the tenant. Every other
    # one ("Mail this", alerts that tell about the tenant) stays role-holders only, each refused address named with the reason.
    if (-not (Test-EpsReportMailNoticeOnly -Kind $v.Row.Kind -AlertKinds @($v.Row.AlertKinds))) {
        $known = @(Invoke-EpsSql -ConnectionString $cs -Query 'SELECT LOWER(Principal) AS P FROM eps.WebAccess' | ForEach-Object { "$($_.P)" })
        $miss = @($v.Row.Recipients | Where-Object { $known -notcontains $_ })
        if ($miss.Count) { $e = "refused - $($script:EpsReportMailNoRole): $($miss -join ', '). This mail carries data each person may see only with a role in Entra Policy Suite: give them a role in People & roles first, or remove them."; return New-EpsWebResponse -Status 400 -Body @{ error = $e; refused = @($miss); reason = $script:EpsReportMailNoRole } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $e } }
    }
    if ($v.Row.Kind -eq 'report') {
        $s = Resolve-EpsWebExportSource -Source $v.Row.Source -Context $Context
        if ($s.Error) { return New-EpsWebResponse -Status $(if ($s.Status -in 403, 503) { $s.Status } else { 400 }) -Body @{ error = $s.Error } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $s.Error } }
    }
    $null
}

# ---- 2.1.119 MAIL-2 points 2 + 6 (framework 12.11, Invardia 2026-12-11) -------------------------------------------------
function ConvertTo-EpsMailPrefRequest {
    <# PURE. MAIL-2 point 2: one recipient's notifications from a request body, closed values only -> @{ Ok; Error; Row }.
       recipient: a mail address (lower case); audience: '' (the page the mail is about) | soc | posture | manager; off: the
       mail types switched off (Get-EpsMailPrefTypes); floor: '' (every alert) | warning | critical. #>
    param($Body)
    $no = { param($e) @{ Ok = $false; Error = $e } }
    if (-not $Body) { return & $no 'a body' }
    $rc = "$($Body.recipient)".Trim().ToLowerInvariant()
    if ($rc.Length -gt 320 -or $rc -notmatch '^[^@\s<>,;"'']+@[^@\s<>,;"'']+\.[^@\s<>,;"'']+$') { return & $no 'recipient: one mail address' }
    $au = "$($Body.audience)".Trim().ToLowerInvariant()
    if ($au -and $au -notin 'soc', 'posture', 'manager') { return & $no 'audience: empty (the page the mail is about), soc, posture or manager' }
    $known = if (Get-Command Get-EpsMailPrefTypes -ErrorAction SilentlyContinue) { @((Get-EpsMailPrefTypes).Keys) } else { @('report', 'runs', 'tamper', 'worker', 'ca', 'grant', 'outofstep', 'getstarted') }
    $off = @(@($Body.off) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
    $bad = @($off | Where-Object { $_ -notin $known })
    if ($bad.Count) { return & $no "off: one or more of $($known -join ', ') (not known: $($bad -join ', '))" }
    $fl = "$($Body.floor)".Trim().ToLowerInvariant()
    if ($fl -and $fl -notin 'warning', 'critical') { return & $no 'floor: empty (every alert), warning or critical' }
    @{ Ok = $true; Row = [ordered]@{ Recipient = $rc; Audience = $au; Off = @($off | Sort-Object); Floor = $fl } }
}

function Get-EpsMailPrefKnown {
    <# The recipients Entra Policy Suite mails, each with where it knows them from: the people with a role (People & roles),
       the alert recipients (Settings > Alert mail) and the recipients of each subscription (Alerts & reports). Read only.
       -> ordered: lower-case address -> @(sources) #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $out = [ordered]@{}
    $add = { param($a, $why) $k = "$a".Trim().ToLowerInvariant(); if ($k -notmatch '^[^@\s]+@[^@\s]+$') { return }; if (-not $out.Contains($k)) { $out[$k] = [System.Collections.Generic.List[string]]::new() }; if (-not $out[$k].Contains($why)) { $out[$k].Add($why) } }
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT LOWER(Principal) AS P, Role FROM eps.WebAccess')) { if ($r) { & $add $r.P "role: $($r.Role)" } }
    $mr = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.Setting WHERE Name = N'Mail.Recipients'"
    foreach ($a in @(try { if ($mr -and $mr -isnot [DBNull]) { "$mr" | ConvertFrom-Json } } catch { @() })) { & $add $a 'alert recipient (Settings > Alert mail)' }
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Name, Recipients FROM eps.ReportMail')) {
        if (-not $r) { continue }
        foreach ($a in @(try { "$($r.Recipients)" | ConvertFrom-Json } catch { @() })) { & $add $a "mail: $($r.Name)" }
    }
    $res = [ordered]@{}; foreach ($k in $out.Keys) { $res[$k] = @($out[$k]) }
    $res
}

function Get-EpsMailPrefPending {
    <# 2.1.121 walk-through: the recipients with a notifications change saved but not applied yet - a Config request for
       PUT /api/mailprefs the engine has not answered (Pending / Dispatched / Running, the last hour). Read only; a read that
       fails = none (the row then shows its stored values). -> HashSet of lower-case addresses #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    try {
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (200) Scope FROM eps.JobRequest WHERE Job = N'Config' AND Status IN (N'Pending', N'Dispatched', N'Running') AND RequestedAtUtc >= DATEADD(HOUR, -1, SYSUTCDATETIME()) AND Scope LIKE N'%/api/mailprefs%' ORDER BY RequestedAtUtc DESC")) {
            if (-not $r -or $r.Scope -is [DBNull]) { continue }
            $sc = try { "$($r.Scope)" | ConvertFrom-Json } catch { $null }
            if ($sc -and "$($sc.method)" -eq 'PUT' -and "$($sc.path)" -eq '/api/mailprefs' -and "$($sc.body.recipient)".Trim()) { [void]$set.Add("$($sc.body.recipient)".Trim().ToLowerInvariant()) }
        }
    } catch { }
    , $set
}

function Test-EpsMailPrefChange {
    <# MAIL-2 point 2: the checks of a notifications change - at the click (the route's Precheck) and again in the engine
       before it writes. $null = fine, else the refusal: the input (ConvertTo-EpsMailPrefRequest) and the recipient must be one
       Entra Policy Suite mails or already has settings for (Get-EpsMailPrefKnown). #>
    param([Parameter(Mandatory)]$Context)
    $v = ConvertTo-EpsMailPrefRequest -Body $Context.Body
    if (-not $v.Ok) { return New-EpsWebResponse -Status 400 -Body @{ error = $v.Error } -Audit @{ Target = 'MailRecipientPref|new'; Outcome = 'refused'; OutcomeText = $v.Error } }
    $t = "MailRecipientPref|$($v.Row.Recipient)"
    $cs = $Context.Ctx.ConnectionString
    $kn = Get-EpsMailPrefKnown -ConnectionString $cs
    if (-not $kn.Contains($v.Row.Recipient) -and -not [int](Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ a = $v.Row.Recipient } -Query 'SELECT COUNT(*) FROM eps.MailRecipientPref WHERE Recipient = @a')) {
        $e = "refused - $($v.Row.Recipient) gets no mail from Entra Policy Suite: add the address to a mail first (People & roles, Settings > Alert mail or Alerts & reports)"
        return New-EpsWebResponse -Status 400 -Body @{ error = $e } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $e }
    }
    # 2.1.120 (Invardia 12.32 L1): a SuperAdmin's notifications are changed only by a SuperAdmin - an Admin may still change
    # his own, another Admin's and a Reader's. Fix round (reviewer C Low): the recipient's role is resolved as Get-EpsWebRole
    # resolves a person (object id, then name) plus a role through a group (Get-EpsMailPrefRecipientRole); a role that cannot
    # be resolved refuses a non-SuperAdmin's change (fail closed), with the reason
    if ("$($Context.Role)" -ne 'SuperAdmin') {
        $rr = Get-EpsMailPrefRecipientRole -ConnectionString $cs -Address $v.Row.Recipient
        $e = if (-not $rr.Resolved) { "refused - the role of $($v.Row.Recipient) could not be resolved ($($rr.Why)), so it could be a SuperAdmin's: only a SuperAdmin can change these notifications" }
             elseif ($rr.Role -eq 'SuperAdmin') { "refused - $($v.Row.Recipient) is a SuperAdmin$(if ($rr.Via) { " ($($rr.Via))" }): only a SuperAdmin can change a SuperAdmin's notifications" }
        if ($e) { return New-EpsWebResponse -Status 403 -Body @{ error = $e } -Audit @{ Target = $t; Outcome = 'refused'; OutcomeText = $e } }
    }
    $null
}

function Get-EpsMailPrefRecipientRole {
    <# 2.1.120 fix round (reviewer C Low): the EPS role of the person behind ONE mail address, for the Notifications check.
       The address -> the user(s) the engine's directory data knows by that UPN or mail (eps.DirectoryObject), plus the
       eps.WebAccess rows named by the address. Their role = the highest of: a row bound to the user's object id (as
       Get-EpsWebRole), a row by name (the address or the user's UPN), a row bound to a GROUP the user is a member of (the
       engine's transitive members, eps.TgtPrincipalGroup). -> @{ Resolved; Role (SuperAdmin | Admin | Reader); Via; Why }.
       Resolved = $false when the address is neither a known user nor a WebAccess name, or a read fails. Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Address)
    $a = "$Address".Trim().ToLowerInvariant()
    try {
        $users = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ a = $a } -Query "SELECT LOWER(ObjectId) AS ObjectId, LOWER(Principal) AS Principal FROM eps.DirectoryObject WHERE Kind = N'user' AND (LOWER(Principal) = @a OR LOWER(Mail) = @a)" | Where-Object { $_ })
        $named = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ a = $a } -Query 'SELECT LOWER(CONVERT(NVARCHAR(36), ObjectId)) AS ObjectId FROM eps.WebAccess WHERE LOWER(Principal) = @a' | Where-Object { $_ })
        if (-not $users.Count -and -not $named.Count) { return @{ Resolved = $false; Role = ''; Via = ''; Why = 'not a user the directory data knows by this address, and no role is named by it' } }
        $ids = @(@(@($users) + @($named) | Where-Object { $_.ObjectId -isnot [DBNull] -and "$($_.ObjectId)" -match '^[0-9a-f-]{36}$' } | ForEach-Object { "$($_.ObjectId)" }) | Select-Object -Unique)
        $names = @(@($a) + @($users | Where-Object { $_.Principal -isnot [DBNull] -and "$($_.Principal)" } | ForEach-Object { "$($_.Principal)" }) | Select-Object -Unique)
        $q = "SELECT w.Role, CASE WHEN LOWER(CONVERT(NVARCHAR(36), w.ObjectId)) IN (SELECT LOWER(value) FROM OPENJSON(@o)) THEN N'id' WHEN LOWER(w.Principal) IN (SELECT LOWER(value) FROM OPENJSON(@n)) THEN N'name' ELSE N'group' END AS Via " +
             "FROM eps.WebAccess w WHERE LOWER(w.Principal) IN (SELECT LOWER(value) FROM OPENJSON(@n)) OR LOWER(CONVERT(NVARCHAR(36), w.ObjectId)) IN (SELECT LOWER(value) FROM OPENJSON(@o)) " +
             "OR w.ObjectId IN (SELECT pg.GroupId FROM eps.TgtPrincipalGroup pg WHERE LOWER(CONVERT(NVARCHAR(36), pg.UserId)) IN (SELECT LOWER(value) FROM OPENJSON(@o)))"
        $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = (ConvertTo-Json -InputObject @($names) -Compress); o = (ConvertTo-Json -InputObject @($ids) -Compress) } -Query $q | Where-Object { $_ })
        $best = @($rows | Sort-Object { -[int]$script:EpsWebRoleRank["$($_.Role)"] })[0]
        # 2.1.121 (reviewer C Low): a missing or stale group read never lowers a role. When a role ABOVE the one found is bound to
        # a group (a known group in the directory data, or a group whose members the engine reads) and the person's group memberships (eps.TgtPrincipalGroup) are not read
        # or were read before the last read of the role groups (eps.TgtSyncState 'roles', with 30 minutes for the run itself),
        # the role is not resolved - a non-SuperAdmin's change is refused (fail closed)
        $rank = if ($best) { [int]$script:EpsWebRoleRank["$($best.Role)"] } else { 1 }
        $higher = @($script:EpsWebRoleRank.Keys | Where-Object { [int]$script:EpsWebRoleRank[$_] -gt $rank })
        if ($higher.Count) {
            $grp = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ h = (ConvertTo-Json -InputObject @($higher) -Compress); o = (ConvertTo-Json -InputObject @($ids) -Compress) } -Query ("SELECT COUNT(*) FROM eps.WebAccess w WHERE w.ObjectId IS NOT NULL AND w.Role IN (SELECT value FROM OPENJSON(@h)) " +
                "AND LOWER(CONVERT(NVARCHAR(36), w.ObjectId)) NOT IN (SELECT LOWER(value) FROM OPENJSON(@o)) " +
                "AND (EXISTS (SELECT 1 FROM eps.DirectoryObject d WHERE d.Kind = N'group' AND LOWER(d.ObjectId) = LOWER(CONVERT(NVARCHAR(36), w.ObjectId))) OR EXISTS (SELECT 1 FROM eps.TgtPrincipalGroup g WHERE g.GroupId = w.ObjectId))"))
            if ($grp -gt 0) {
                $read = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ o = (ConvertTo-Json -InputObject @($ids) -Compress) } -Query ("DECLARE @s DATETIME2 = (SELECT MAX(LastRunUtc) FROM eps.TgtSyncState WHERE Part = N'roles'); " +
                    "SELECT COUNT(*) AS N, CASE WHEN MAX(pg.SeenAtUtc) < DATEADD(MINUTE, -30, @s) THEN 1 ELSE 0 END AS Stale " +
                    "FROM eps.TgtPrincipalGroup pg WHERE LOWER(CONVERT(NVARCHAR(36), pg.UserId)) IN (SELECT LOWER(value) FROM OPENJSON(@o))"))[0]
                if (-not $read -or [int]$read.N -eq 0) { return @{ Resolved = $false; Role = ''; Via = ''; Why = 'a higher role is given to a group and this person''s group memberships are not read yet' } }
                if ([int]$read.Stale -eq 1) { return @{ Resolved = $false; Role = ''; Via = ''; Why = 'a higher role is given to a group and this person''s group memberships were read before the last sync' } }
            }
        }
        if (-not $best) { return @{ Resolved = $true; Role = 'Reader'; Via = ''; Why = '' } }
        @{ Resolved = $true; Role = "$($best.Role)"; Via = $(if ("$($best.Via)" -eq 'group') { 'through a group' } else { '' }); Why = '' }
    } catch {
        # 2.1.121 (Invardia 12.32 L3): the reason the person reads is plain text only; the exception goes to the app log
        Write-Host "  [web] mail notifications: the roles of $a could not be read: $((("$($_.Exception.Message)") -split "`n")[0])" -ForegroundColor Yellow
        @{ Resolved = $false; Role = ''; Via = ''; Why = 'the roles could not be read just now - try again' }
    }
}

function Get-EpsBuiltInMailPlan {
    <#
      PURE. MAIL-2 point 6: the mails Entra Policy Suite sends by itself to the alert recipients, for Administration > Alerts
      & reports - each with its recipients, when it goes, whether it is on and its Next run in the install's time zone
      (-TimeZone; local text 'yyyy-MM-dd HH:mm', $null = no time: nextNote says why). The engine checks every hour.
        Get Started not completed  once a day, 07:00-19:00 install time, while a required step is open (as Get-EpsGetStartedReminderPlan)
        Data quality alert         the first check of each hour, at most once a UTC day, only when something is off (Anomaly.Mail.Enabled)
        Tamper detections          after each tamper check run that finds new changes (TamperMonitor.Enabled; the job's next run)
        Guard holds                when a guard holds a run (Guard.Mail.Enabled) - no fixed time
    #>
    param([hashtable]$Settings = @{}, [int]$OpenRequired = -1, $GetStartedSentUtc, $TamperNextUtc, [datetime]$NowUtc = [datetime]::UtcNow, [string]$TimeZone = 'UTC', [System.Collections.IDictionary]$Prefs)
    $tzi = try { [TimeZoneInfo]::FindSystemTimeZoneById($(if ("$TimeZone".Trim()) { "$TimeZone".Trim() } else { 'UTC' })) } catch { [TimeZoneInfo]::Utc }
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    $loc = { param($u) if ($null -eq $u) { $null } else { [TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind([datetime]$u, 'Utc'), $tzi).ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) } }
    $hour1 = $now.Date.AddHours($now.Hour + 1)
    $rcpt = @(try { if ("$($Settings['Mail.Recipients'])".Trim()) { "$($Settings['Mail.Recipients'])" | ConvertFrom-Json } } catch { @() }) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }
    $mailOn = "$($Settings['Mail.Mode'])".Trim() -notin '', 'none' -and @($rcpt).Count
    $isOn = { param($k) "$($Settings[$k])".Trim().ToLowerInvariant() -ne 'false' }
    # 2.1.120 (walk-through): the Get Started row's To leaves out each person who switched that mail off on Notifications (-Prefs,
    # Get-EpsMailRecipientPrefs - as the sender does, Split-EpsMailRecipients -Type getstarted); the other three are not covered there
    $gsTo = @($rcpt | Where-Object { $pp = if ($Prefs) { $Prefs["$_".ToLowerInvariant()] }; -not ($pp -and @($pp.Off) -contains 'getstarted') })
    # 2.1.142 MAIL-2 pt 2: the other three follow the Notifications page too, as their senders now do (Send-EpsMail -PrefType):
    # data quality and guard holds = Runs needing attention, tamper = Tamper Detection (a HIGH tamper value still reaches everyone)
    $typeOf = @{ getstarted = 'getstarted'; dataquality = 'runs'; guard = 'runs'; tamper = 'tamper' }
    $toOf = { param($id) $t = $typeOf[$id]; @($rcpt | Where-Object { $pp = if ($Prefs) { $Prefs["$_".ToLowerInvariant()] }; -not ($t -and $pp -and @($pp.Off) -contains $t) }) }
    # (2.1.138: @() stands OUTSIDE the if - a $(if ...) hands on ONE recipient as a text, not a list, and the page did not open)
    $row = { param($id, $name, $when, $on, $next, $note) [ordered]@{ id = $id; name = $name; to = @(& $toOf $id); when = $when; on = [bool]$on; nextRunLocal = $(if ($on -and $mailOn) { & $loc $next }); nextNote = $(if (-not $mailOn) { 'alert mail is not set up (Settings > Alert mail)' } elseif (-not $on) { 'off' } else { $note }) } }
    # Get Started: the first hour in the install's 07:00-19:00 at least 20 hours after the last mail
    $gsNext = $null; $gsNote = ''
    if ($OpenRequired -eq 0) { $gsNote = 'none - every required step is done' }
    elseif ($OpenRequired -lt 0) { $gsNote = 'while a required step is open (could not be read now)' }
    else {
        $last = if ($GetStartedSentUtc -is [datetime]) { [datetime]::SpecifyKind($GetStartedSentUtc, 'Utc') } else { $null }
        for ($i = 0; $i -lt 72 -and -not $gsNext; $i++) {
            $cand = $hour1.AddHours($i); $lh = [TimeZoneInfo]::ConvertTimeFromUtc($cand, $tzi).Hour
            if ($lh -ge 7 -and $lh -lt 19 -and (-not $last -or ($cand - $last).TotalHours -ge 20)) { $gsNext = $cand }
        }
    }
    # data quality: once a UTC day - mailed today = the first check of tomorrow (UTC)
    $dqNext = if ("$($Settings['anomaly.mail-day'])" -eq $now.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)) { $now.Date.AddDays(1) } else { $hour1 }
    @(
        (& $row 'getstarted' 'Get Started not completed' 'Once a day between 07:00 and 19:00 while a required Get Started step is open' $true $gsNext $gsNote)
        (& $row 'dataquality' 'Data quality alert' 'At most once a day, only when a number of the newest runs is outside its usual range' (& $isOn 'Anomaly.Mail.Enabled') $dqNext 'only when a number is off')
        (& $row 'tamper' 'Tamper Detection of Attribute Changes' 'After each tamper check that finds new changes to watched tags' (& $isOn 'TamperMonitor.Enabled') $TamperNextUtc $(if ($TamperNextUtc) { 'only when new changes are found' } else { 'the tamper check is not scheduled' }))
        (& $row 'guard' 'Guard holds' 'When a run would empty a group a policy uses, or a large tag overwrite while Entra fills the groups from tags, or a change to the break-glass group waits for a SuperAdmin'(& $isOn 'Guard.Mail.Enabled') $null 'when a guard holds a run')
    )
}

function Get-EpsWebBuiltInMails {
    # MAIL-2 point 6: the facts for Get-EpsBuiltInMailPlan, read only (settings, the Get Started state and its last mail, the
    # tamper check's schedule) -> @{ timeZone; rows }. A part that cannot be read is left as unknown, never an error.
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    $set = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Name, Value FROM eps.Setting WHERE Name IN (N'Mail.Recipients', N'Mail.Mode', N'Platform.TimeZone', N'Anomaly.Mail.Enabled', N'TamperMonitor.Enabled', N'Guard.Mail.Enabled', N'anomaly.mail-day')")) { if ($r) { $set["$($r.Name)"] = $(if ($r.Value -is [DBNull]) { '' } else { "$($r.Value)" }) } }
    $tzn = if ("$($set['Platform.TimeZone'])".Trim()) { "$($set['Platform.TimeZone'])".Trim() } else { 'UTC' }
    $openN = -1
    try { if (Get-Command Get-EpsWizardState -ErrorAction SilentlyContinue) { $openN = @((Get-EpsWizardState -ConnectionString $ConnectionString -StepsOnly).openRequired | Where-Object { $_ }).Count } } catch { $openN = -1 }
    $gsSent = $null
    try {
        $mk = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'getstarted.reminder'"
        if ($mk -and $mk -isnot [DBNull]) { $mo = "$mk" | ConvertFrom-Json; if ($mo.sentUtc) { $gsSent = [datetime]::SpecifyKind([datetimeoffset]::Parse("$(if ($mo.sentUtc -is [datetime]) { ([datetime]$mo.sentUtc).ToString('o') } else { $mo.sentUtc })", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime, 'Utc') } }
    } catch { $gsSent = $null }
    $tmNext = $null
    try {
        $js = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Schedule, Enabled, LastStartedUtc FROM eps.JobSchedule WHERE Job = N'TamperMonitor'")[0]
        if ($js -and $js.Enabled -and (Get-Command Get-EpsNextRunUtc -ErrorAction SilentlyContinue)) { $tmNext = Get-EpsNextRunUtc -Schedule "$($js.Schedule)" -NowUtc $NowUtc -LastStartedUtc $(if ($js.LastStartedUtc -and $js.LastStartedUtc -isnot [DBNull]) { [datetime]$js.LastStartedUtc }) -TimeZone $tzn }
    } catch { $tmNext = $null }
    @{ timeZone = $tzn; rows = @(Get-EpsBuiltInMailPlan -Settings $set -OpenRequired $openN -GetStartedSentUtc $gsSent -TamperNextUtc $tmNext -NowUtc $NowUtc -TimeZone $tzn -Prefs $(try { Get-EpsMailRecipientPrefs -ConnectionString $ConnectionString } catch { @{} })) }
}

function New-EpsSignedJobRequest {
    # one way (§12.11f): a request row carrying the caller's verified evidence and the time it was verified; the tick starts
    # the job, the job verifies the evidence again. Preview requests carry it too (harmless, and the engine can tell who).
    # 2.1.115 SIGNED-EVIDENCE-1: the evidence (Get-EpsSignedEvidence) - never a token the API accepts as a bearer
    # -SealKey (2.1.156 AUTHREG-TAP-1, Invardia's design): the browser's one-time public key (body.publicKey) is written into the TAP key table (EPS-AuthRegTap.ps1)
    # with its SHA-256 IN THE SAME TRANSACTION as the request row - only the web app's role may insert there (sql/eps-grants.json)
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][string]$Mode, $Scope, [switch]$SealKey)
    # 2.1.116 (framework SECURITY-BASELINE-1 v3): ONE ID token per change - the database refuses a row whose ID token another
    # change (another CorrelationId) already used (TR_JobRequest_Stamp, THROW 51116; a race = the claim's primary key): thrown
    # on as 'EPS-PROOF-REPLAY', which the web app answers 401 'proof'
    $id = [guid]::NewGuid()
    try {
        $p = @{
            # -Depth 12: a Config request carries a grid batch (body > ops > rule > conditions)
            id = $id; j = $Job; m = $Mode; s = $(if ($Scope) { $Scope | ConvertTo-Json -Compress -Depth 12 }); by = $Ctx.Caller.identity
            tok = $(if ("$($Ctx.Caller.evidence)".Trim()) { "$($Ctx.Caller.evidence)" }); at = $Ctx.Caller.verifiedAtUtc; c = $Ctx.Correlation; r = "$($Ctx.Body.reason)"
        }
        $q = 'INSERT INTO eps.JobRequest (RequestId, Job, Mode, Scope, RequestedBy, SignedToken, SignedVerifiedAtUtc, CorrelationId, Reason) VALUES (@id, @j, @m, @s, @by, @tok, @at, @c, @r)'
        if ($SealKey) {
            $ki = Get-EpsTapKeyInfo -PublicKey "$($Ctx.Body.publicKey)"
            if (-not $ki.Ok) { throw "EPS-TAP-KEY: $($ki.Reason)" }
            $p.tkspki = $ki.Spki; $p.tksha = $ki.Sha256
            $q = "SET XACT_ABORT ON; BEGIN TRAN; $q; $(Get-EpsTapKeyInsertSql) COMMIT;"
        }
        [void](Invoke-EpsSql -ConnectionString $Ctx.Ctx.ConnectionString -NonQuery -Parameters $p -Query $q)
    } catch {
        if ("$($_.Exception.Message)" -match 'EPS-PROOF-REPLAY|PK_SignedTokenUse') { throw "EPS-PROOF-REPLAY: $script:EpsProofUsedText" }
        throw
    }
    [void](Send-EpsWake)   # FAST-START: the engine checks now, not at its next 5-minute check (best effort - the check runs anyway)
    "$id"
}

# FAST-START (owner 2026-11-09: "why is it not starting automatically if not running" -> "Web may send a wake-up" / "just
# make it like fx pim does it with delta"): ONE message on the wake queue (eps-wake) starts caj-eps-wake, which runs a normal
# engine check (Invoke-EpsTick: the same claims, guards and run record) - a request starts within seconds. The web identity
# may only SEND to that one queue; the message carries no parameter. At most one wake-up per 20 seconds (a batch of
# requests needs one check). Never throws: without the setting, the right or the queue the next timer check (every 5 or 15
# minutes, ENGINE-ONDEMAND-1) takes the request. The web identity holds Sender only, so it cannot peek the queue first
# (EVENTS-WAKE-1's peek is the engine's, Send-EpsEngineWake); the wake job takes every waiting wake-up in one check.
$script:EpsWakeLast = [datetime]::MinValue
# 2.1.96 (B-M8): in the web app (Start-EpsWeb sets $script:EpsWebDeferWake) the wake-up is sent AFTER the answer went out -
# a request only marks it; the queue call (2 s timeout) never holds the one request thread
$script:EpsWebDeferWake = $false; $script:EpsWakePending = $false
function Send-EpsWake {
    param([string]$StorageAccount = $env:EPS_STORAGE_ACCOUNT, [scriptblock]$Post, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$Now)
    if (-not $StorageAccount) { return $false }
    if ($script:EpsWebDeferWake -and -not $Now -and -not $Post) { $script:EpsWakePending = $true; return $true }
    $script:EpsWakePending = $false
    # 2.1.111: in the web app the 20 s are shared by its workers (one wake-up for a burst of requests on any of them)
    $wk = $global:EpsWebShared
    if ($wk -is [System.Collections.IDictionary] -and $wk['Wake'] -is [System.Collections.IDictionary]) {
        $ws = $wk['Wake']
        $go = Invoke-EpsWebLocked -Store $ws -Do { if (($NowUtc - [datetime]$ws['Last']).TotalSeconds -lt 20) { $false } else { $ws['Last'] = $NowUtc; $true } }
        if (-not $go) { return $false }
    } else {
        if (($NowUtc - $script:EpsWakeLast).TotalSeconds -lt 20) { return $false }
        $script:EpsWakeLast = $NowUtc
    }
    try {
        $text = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((@{ job = 'caj-eps-wake'; env = @{} } | ConvertTo-Json -Compress)))
        $uri = "https://$StorageAccount.queue.core.windows.net/eps-wake/messages?messagettl=600"
        $body = "<QueueMessage><MessageText>$text</MessageText></QueueMessage>"
        if ($Post) { return [bool](& $Post $uri $body) }
        $tok = Get-EpsManagedIdentityToken -Resource 'https://storage.azure.com/'
        $r = Invoke-WebRequest -Method POST -Uri $uri -Body $body -ContentType 'application/xml' -Headers @{ Authorization = "Bearer $tok"; 'x-ms-version' = '2021-08-06' } -SkipHttpErrorCheck -TimeoutSec 2
        return ([int]$r.StatusCode -lt 300)
    } catch { return $false }
}

# ---- TAG-TEST: the test run pages (owner 2026-11-05) - READ ONLY over eps.Run / eps.TagChange ----------------------
function Get-EpsTestRunRow {
    # one tagging run as the test run pages read it: its scope (Test, TagTypes), the rule set hash it ran with, the test
    # run a go live came from; -Full also the summary (counts per value / rule, the traces)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RunId, [switch]$Full)
    if ($RunId -notmatch '^[0-9a-fA-F-]{36}$') { return $null }
    $sel = if ($Full) { 'SummaryJson' } else { "JSON_VALUE(SummaryJson, '$.RuleSetHash') AS RuleSetHash, JSON_VALUE(SummaryJson, '$.GoLive.TestRunId') AS GoLiveOf" }
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = [guid]$RunId } -Query "SELECT RunId, Job, Mode, Status, StartedAtUtc, EndedAtUtc, Objects, Planned, Overwrites, Applied, Failed, Skipped, HeldReason, ApprovedBy, Scope, $sel FROM eps.Run WHERE RunId = @r AND Job IN ('UserTagging', 'DeviceTagging')")[0]
    if (-not $r) { return $null }
    $n = { param($v) if ($v -is [DBNull]) { $null } else { $v } }
    $sc = if ($r.Scope -is [string]) { try { $r.Scope | ConvertFrom-Json } catch { $null } }
    $sum = $null
    if ($Full) { $sum = if ($r.SummaryJson -is [string]) { try { $r.SummaryJson | ConvertFrom-Json } catch { $null } }; if (-not $sum) { $sum = [pscustomobject]@{} } }
    $hash = if ($Full) { "$($sum.RuleSetHash)" } elseif ($r.RuleSetHash -is [string]) { $r.RuleSetHash } else { '' }
    $go = if ($Full) { if ($sum.GoLive) { "$($sum.GoLive.TestRunId)" } } elseif ($r.GoLiveOf -is [string]) { $r.GoLiveOf }
    [pscustomobject]@{ RunId = "$($r.RunId)"; Job = "$($r.Job)"; Mode = "$($r.Mode)"; Status = "$($r.Status)"; StartedAtUtc = $r.StartedAtUtc; EndedAtUtc = (& $n $r.EndedAtUtc)
        Objects = (& $n $r.Objects); Planned = (& $n $r.Planned); Overwrites = (& $n $r.Overwrites); Applied = (& $n $r.Applied); Failed = (& $n $r.Failed); Skipped = (& $n $r.Skipped)
        HeldReason = (& $n $r.HeldReason); ApprovedBy = (& $n $r.ApprovedBy); Scope = $sc; IsTest = [bool]($sc -and $sc.Test); RuleSetHash = $hash; GoLiveOf = $go; Summary = $sum }
}

function ConvertTo-EpsTestRunPeople {
    # per person of a run every tag: now -> would be (or written), its status, the rule (persona) that decided it. The
    # traced people (the first of a test run) come with EVERY tag type, also the ones already right; the others with
    # their changes. Sorted by name, filtered by -Search (name contains), paged.
    # PRIORITY-1 (2.1.94): each tag names the rule that won it with its priority ("rule 12 Admins (priority 2 of 5 in
    # Classification)") - from the run's own trace (the order at run time); for the people without a trace from -Priority,
    # which the caller gives only when the run used exactly the rules as they are now
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Run, [string]$Search, [int]$Page = 1, [int]$PageSize = 100, [hashtable]$Priority)
    $s = { param($v) if ($null -eq $v -or $v -is [DBNull]) { '' } else { "$v" } }
    $by = [ordered]@{}
    foreach ($t in @($Run.Summary.Traces | Where-Object { $_ })) {
        $p = [ordered]@{ objectId = "$($t.ObjectId)"; name = "$($t.Name)"; synced = [bool]$t.Synced; traced = $true; changed = $false; tags = [System.Collections.Generic.List[object]]::new() }
        foreach ($d in @($t.Decisions | Where-Object { $_ })) {
            $p.tags.Add([ordered]@{ tagType = "$($d.TagType)"; now = (& $s $d.Current); next = (& $s $d.Wanted); action = "$($d.Action)"
                status = $(if ($d.Action -eq 'Change') { 'Planned' } elseif ($d.Action -eq 'Skipped') { 'Skipped' } else { 'Already so' }); persona = (& $s $d.Persona); reason = (& $s $d.Reason); error = (& $s $d.Why)
                rule = (Format-EpsRuleWinText -RuleIds @($d.RuleIds) -Persona (& $s $d.Persona) -TagType "$($d.TagType)" -Priority $Priority -Recorded @($d.Priorities)) })
        }
        $by["$($t.ObjectId)".ToLowerInvariant()] = $p
    }
    foreach ($c in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = [guid]$Run.RunId } -Query 'SELECT TOP (50000) CAST(ObjectId AS NVARCHAR(64)) AS ObjectId, ObjectName, Directory, TagType, OldValue, NewValue, Reason, Persona, RuleIds, Status, Error FROM eps.TagChange WHERE RunId = @r')) {
        $k = "$($c.ObjectId)".ToLowerInvariant()
        if (-not $by.Contains($k)) { $by[$k] = [ordered]@{ objectId = $k; name = (& $s $c.ObjectName); synced = ("$($c.Directory)" -eq 'AD'); traced = $false; changed = $true; tags = [System.Collections.Generic.List[object]]::new() } }
        $p = $by[$k]; $p.changed = $true
        $hit = @($p.tags | Where-Object { $_.tagType -eq "$($c.TagType)" })[0]
        if ($hit) { $hit.status = "$($c.Status)"; $hit.error = (& $s $c.Error) }
        else { $p.tags.Add([ordered]@{ tagType = "$($c.TagType)"; now = (& $s $c.OldValue); next = (& $s $c.NewValue); action = 'Change'; status = "$($c.Status)"; persona = (& $s $c.Persona); reason = (& $s $c.Reason); error = (& $s $c.Error)
            rule = $(if ("$($c.Reason)" -eq 'Rule') { Format-EpsRuleWinText -RuleIds @((& $s $c.RuleIds) -split ',') -Persona (& $s $c.Persona) -TagType "$($c.TagType)" -Priority $Priority } else { '' }) }) }
    }
    $all = @($by.Values | Where-Object { -not $Search -or $_.name.IndexOf($Search, [StringComparison]::OrdinalIgnoreCase) -ge 0 } | Sort-Object { $_.name })
    @{ People = @($all | Select-Object -Skip (($Page - 1) * $PageSize) -First $PageSize); Total = $all.Count }
}

function Get-EpsTestRunRules {
    # a run's counts per rule, each rule in words ("persona: tag type = value"): the changes it planned and the objects it
    # decided (changed or already right)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType, $Summary)
    $t = if ($ObjectType -eq 'User') { 'UserTagRule' } else { 'DeviceTagRule' }
    $cols = if ($ObjectType -eq 'User') { 'RuleId, Persona, TagType, TagValueCloud AS Value' } else { 'RuleId, TagType AS Persona, TagType, TagValue AS Value' }
    $names = @{}; foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT $cols FROM eps.$t")) { $names["$($x.RuleId)"] = $x }
    $ids = @(@($Summary.ByRule.PSObject.Properties | Where-Object { $_ } | ForEach-Object Name) + @($Summary.Matched.PSObject.Properties | Where-Object { $_ } | ForEach-Object Name) | Where-Object { $_ } | Select-Object -Unique)
    @(foreach ($id in $ids) {
        $x = $names["$id"]
        [ordered]@{ ruleId = "$id"; rule = $(if ($x) { "$($x.Persona): $($x.TagType) = $(if ($x.Value -is [DBNull]) { '' } else { $x.Value })" } else { "rule $id (no longer there)" }); changes = [int]$Summary.ByRule."$id"; decided = [int]$Summary.Matched."$id" }
    }) | Sort-Object { -$_.changes }, { -$_.decided }
}

# ---- the identity report page (DESIGN §5.4; owner 2026-10-31: "gui view with filters", "that shows gaps", "similar to
# excel pivots", "save views like fx si can"). READ ONLY: the web app reads the snapshot the engine wrote. Filters follow
# framework LIST-1: columns from a CLOSED list (the snapshot's own columns), values only as parameters.
$script:EpsIdColumnCache = @{}
$script:EpsListOps = 'contains', 'notContains', 'equals', 'startsWith', 'anyOf', 'atLeast', 'atMost'

function Get-EpsWhatsNewFiles {
    <# WHATS-NEW-1: the whats-new\<version>.json files shipped with this version (one per release), parsed. A file that does
       not parse is left out (the release gate refuses one, so this only guards a damaged install). Newest first. #>
    param([string]$Folder = (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'whats-new'))
    if (-not (Test-Path -LiteralPath $Folder)) { return @() }
    # 2.1.123 IMAGE-NO-VERSION-1 point 4 / SEC-LANGUAGE-1: a person never reads a four-part number - a file named <base>.N, or
    # one whose version has four parts, is never served (a security update is named by Microsoft's image, not by a card)
    $out = foreach ($f in @(Get-ChildItem -LiteralPath $Folder -Filter '*.json' -File | Where-Object { $_.BaseName -notmatch '^\d+\.\d+\.\d+\.\d+' })) { try { Get-Content -LiteralPath $f.FullName -Raw -Encoding utf8 | ConvertFrom-Json -Depth 10 } catch { } }
    @($out | Where-Object { $_ -and "$($_.version)" -match '^\d+\.\d+\.\d+(-[\w.]+)?$' } | Sort-Object { [version](("$($_.version)" -split '[-]')[0]) } -Descending)
}

function Get-EpsIdentityLatestRun {
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$RunId)
    if ($RunId) { if ($RunId -notmatch '^[0-9a-fA-F-]{36}$') { return $null }; return @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = [guid]$RunId } -Query 'SELECT RunId, CreatedAtUtc, Users, Devices, ViewCountsJson, PivotsJson, NotesJson FROM eps.IdentitySnapshot WHERE RunId = @r')[0] }
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TOP 1 RunId, CreatedAtUtc, Users, Devices, ViewCountsJson, PivotsJson, NotesJson FROM eps.IdentitySnapshot ORDER BY CreatedAtUtc DESC')[0]
}

function Add-EpsIdentityAsOfColumns {
    # PURE (2.1.106). -Columns + the as-of column of each held part they include (MailType -> MailTypeAsOfUtc; a device column ->
    # DevicesAsOfUtc), right after the first such column - only when the snapshot has that as-of column (-Available)
    # -Kind Device (2.1.106 review round 2): a device row as a whole comes from the device list - DevicesAsOfUtc goes with it
    param([string[]]$Columns = @(), [string[]]$Available = @(), [string]$Kind = 'User')
    $out = [System.Collections.Generic.List[string]]::new()
    if ($Kind -eq 'Device' -and $Available -ccontains 'DevicesAsOfUtc' -and @($Columns) -cnotcontains 'DevicesAsOfUtc') { $Columns = @(@($Columns) + 'DevicesAsOfUtc') }
    foreach ($c in @($Columns)) {
        if ($out.Contains($c)) { continue }
        $out.Add($c)
        # 2.1.125 TRUST-1 v2 point 9: a held AD column -> ADAsOfUtc ("not known since" that read)
        $flag = if ($c -ceq 'MailType') { 'MailTypeAsOfUtc' } elseif ($c -cmatch '^(DeviceCount_\w+|Device_\w+)$') { 'DevicesAsOfUtc' } elseif ($c -cmatch '^(Description_AD|AD_(LastSignInDateTime|Enabled|LockedOut|CannotChangePassword|AccountExpirationDate|PasswordNeverExpires))$') { 'ADAsOfUtc' } else { '' }
        if ($flag -and $Available -ccontains $flag -and -not $out.Contains($flag) -and @($Columns) -cnotcontains $flag) { $out.Add($flag) }
    }
    $out.ToArray()
}

function Get-EpsIdentityColumns {
    # the closed column list of a snapshot's rows of one kind: name -> number | boolean | date | text (from a sample row)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$Kind)
    $key = "$RunId|$Kind"
    if ($script:EpsIdColumnCache.ContainsKey($key)) { return $script:EpsIdColumnCache[$key] }
    $cols = [ordered]@{}
    foreach ($s in Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = $RunId; k = $Kind } -Query 'SELECT TOP 50 Data FROM eps.IdentityRow WHERE RunId = @r AND Kind = @k') {
        $o = $s.Data | ConvertFrom-Json -AsHashtable
        foreach ($n in $o.Keys) {
            if ($n -notmatch '^[A-Za-z][A-Za-z0-9_]{0,79}$') { continue }
            $v = $o[$n]; $t = if ($v -is [bool]) { 'boolean' } elseif ($v -is [int] -or $v -is [long] -or $v -is [double] -or $v -is [decimal]) { 'number' } elseif ($v -is [datetime] -or "$v" -match '^\d{4}-\d\d-\d\dT\d\d:\d\d') { 'date' } elseif ($null -eq $v) { $null } else { 'text' }
            if (-not $cols.Contains($n) -or ($null -eq $cols[$n] -and $t)) { $cols[$n] = $t }
        }
    }
    foreach ($n in @($cols.Keys)) { if (-not $cols[$n]) { $cols[$n] = 'text' } }
    foreach ($n in 'MailTypeAsOfUtc', 'DevicesAsOfUtc', 'ADAsOfUtc') { if ($cols.Contains($n)) { $cols[$n] = 'text' } }   # 2.1.127 build (3) review B
    # ID-ACTIONS (owner 2026-11-03): the four follow-up fields on every user row (merged in by Resolve-EpsIdentityQuery)
    if ($Kind -eq 'User') { foreach ($n in $script:EpsIdentityActionColumns.Keys) { $cols[$n] = $script:EpsIdentityActionColumns[$n] } }
    if ($script:EpsIdColumnCache.Count -gt 20) { $script:EpsIdColumnCache.Clear() }
    $script:EpsIdColumnCache[$key] = $cols
    $cols
}

function ConvertTo-EpsListFilterSql {
    <#
    .SYNOPSIS
        LIST-1 filters + search -> a SQL condition over the JSON column, with parameters. Pure. @{ Ok; Sql; Parameters; Error }.
        -Columns: the closed list (name -> type). -Expr: the JSON column ('r.Data').
    #>
    param([object[]]$Filters = @(), [string]$Search, [Parameter(Mandatory)][System.Collections.IDictionary]$Columns, [string]$Expr = 'r.Data')
    $parts = [System.Collections.Generic.List[string]]::new(); $p = @{}; $i = 0
    $jv = { param($col) "JSON_VALUE($Expr, '$.`"$col`"')" }
    if ("$Search".Trim()) { $p.q = "$Search".Trim(); $parts.Add("$Expr LIKE '%' + @q + '%'") }
    if (@($Filters).Count -gt 30) { return @{ Ok = $false; Error = 'at most 30 filters' } }
    foreach ($f in @($Filters)) {
        if ($null -eq $f) { continue }
        $col = [string]$f.col; $op = [string]$f.op
        if ($op -notin $script:EpsListOps) { return @{ Ok = $false; Error = "unknown filter '$op'" } }
        if ($col -ne '*' -and -not $Columns.Contains($col)) { return @{ Ok = $false; Error = "unknown column '$col'" } }
        if ($op -in 'atLeast', 'atMost' -and ($col -eq '*' -or $Columns[$col] -ne 'number')) { return @{ Ok = $false; Error = "'$op' needs a number column" } }
        $x = if ($col -eq '*') { $Expr } else { & $jv $col }
        $n = "f$i"; $i++
        switch ($op) {
            'contains'    { $p[$n] = [string]$f.value; $parts.Add("$x LIKE '%' + @$n + '%'") }
            'notContains' { $p[$n] = [string]$f.value; $parts.Add("($x IS NULL OR $x NOT LIKE '%' + @$n + '%')") }
            'startsWith'  { $p[$n] = [string]$f.value; $parts.Add("$x LIKE @$n + '%'") }
            'equals'      { $v = [string]$f.value; if ($v -eq '' -or $v -eq '(empty)') { $parts.Add("($x IS NULL OR $x = '')") } else { $p[$n] = $v; $parts.Add("$x = @$n") } }
            'anyOf'       {
                $vals = @($f.values | ForEach-Object { [string]$_ }); if (-not $vals.Count) { continue }
                if ($vals.Count -gt 100) { return @{ Ok = $false; Error = 'at most 100 values in one filter' } }
                $or = [System.Collections.Generic.List[string]]::new(); $j = 0
                foreach ($v in $vals) { if ($v -eq '' -or $v -eq '(empty)') { $or.Add("$x IS NULL OR $x = ''") } else { $p["${n}_$j"] = $v; $or.Add("$x = @${n}_$j"); $j++ } }
                $parts.Add("($($or -join ' OR '))") }
            'atLeast'     { $d = 0.0; if (-not [double]::TryParse("$($f.value)", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return @{ Ok = $false; Error = "'$($f.value)' is not a number" } }; $p[$n] = $d; $parts.Add("TRY_CAST($x AS float) >= @$n") }
            'atMost'      { $d = 0.0; if (-not [double]::TryParse("$($f.value)", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return @{ Ok = $false; Error = "'$($f.value)' is not a number" } }; $p[$n] = $d; $parts.Add("TRY_CAST($x AS float) <= @$n") }
        }
    }
    @{ Ok = $true; Sql = $(if ($parts.Count) { ' AND ' + ($parts -join ' AND ') } else { '' }); Parameters = $p }
}

function Resolve-EpsIdentityQuery {
    # one grid / pivot / export request -> the FROM + WHERE over the snapshot, validated. @{ Ok; Error; Status; Run; View; Kind; Columns; From; Where; Parameters }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Query)
    $run = Get-EpsIdentityLatestRun -ConnectionString $ConnectionString -RunId "$($Query.run)"
    if (-not $run) { return @{ Ok = $false; Status = 404; Error = 'no identity report yet - switch the report on (Settings) and run it (Run now)' } }
    $name = if ("$($Query.view)") { "$($Query.view)" } else { 'Users_ALL' }
    $view = @(Get-EpsIdentityViewCatalog | Where-Object Name -eq $name)[0]
    if (-not $view) { return @{ Ok = $false; Status = 400; Error = "unknown view '$name'" } }
    $cols = Get-EpsIdentityColumns -ConnectionString $ConnectionString -RunId $run.RunId -Kind $view.Kind
    $filters = @(); if ("$($Query.filters)") { try { $filters = @("$($Query.filters)" | ConvertFrom-Json) } catch { return @{ Ok = $false; Status = 400; Error = 'filters is not JSON' } } }
    $f = ConvertTo-EpsListFilterSql -Filters $filters -Search "$($Query.q)" -Columns $cols
    if (-not $f.Ok) { return @{ Ok = $false; Status = 400; Error = $f.Error } }
    $p = $f.Parameters + @{ run = [guid]$run.RunId; kind = $view.Kind }
    $from = "FROM (SELECT x.RunId, x.Kind, x.ObjectId, x.Name, CASE WHEN a.ObjectId IS NULL THEN x.Data ELSE JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(x.Data, '`$.Notes', a.Notes), '`$.Action', a.Action), '`$.ActionWho', a.ActionWho), '`$.ActionStatus', a.ActionStatus) END AS Data FROM eps.IdentityRow x LEFT JOIN eps.IdentityAction a ON a.Kind = x.Kind AND a.ObjectId = x.ObjectId) r"
    if ($view.Group -ne 'Lists') { $p.view = $view.Name; $from += ' JOIN eps.IdentityViewMember m ON m.RunId = r.RunId AND m.Kind = r.Kind AND m.ObjectId = r.ObjectId AND m.ViewName = @view' }
    @{ Ok = $true; Run = $run; View = $view; Kind = $view.Kind; Columns = $cols; From = $from; Where = "WHERE r.RunId = @run AND r.Kind = @kind$($f.Sql)"; Parameters = $p }
}

function Get-EpsIdentityOrderBy {
    param($Columns, [string]$Sort, [string]$Dir)
    $d = if ("$Dir" -eq '-1' -or "$Dir" -eq 'desc') { 'DESC' } else { 'ASC' }
    if ($Sort -and $Columns.Contains($Sort)) {
        $x = "JSON_VALUE(r.Data, '$.`"$Sort`"')"
        if ($Columns[$Sort] -eq 'number') { $x = "TRY_CAST($x AS float)" }
        return "ORDER BY $x $d, r.Name, r.ObjectId"
    }
    'ORDER BY r.Name, r.ObjectId'
}

function Test-EpsSavedViewDefinition {
    # a saved view (LIST-1 layout + base view + pivot): @{ Ok; Error; Json }
    param($Definition)
    if ($null -eq $Definition) { return @{ Ok = $false; Error = 'definition is missing' } }
    $j = $Definition | ConvertTo-Json -Depth 8 -Compress
    if ($j.Length -gt 20000) { return @{ Ok = $false; Error = 'the view is too large (20,000 characters at most)' } }
    $d = $j | ConvertFrom-Json
    if ([int]$d.v -ne 1) { return @{ Ok = $false; Error = 'definition.v must be 1' } }
    if (-not @(Get-EpsIdentityViewCatalog | Where-Object Name -eq "$($d.base)")) { return @{ Ok = $false; Error = "unknown base view '$($d.base)'" } }
    foreach ($f in @($d.filters)) { if ($null -ne $f -and [string]$f.op -notin $script:EpsListOps) { return @{ Ok = $false; Error = "unknown filter '$($f.op)'" } } }
    foreach ($c in @($d.columns) + @($d.hidden) + @($d.pivot.rows, $d.pivot.columns, $d.sort.col)) { if ($c -and "$c" -notmatch '^[A-Za-z][A-Za-z0-9_]{0,79}$') { return @{ Ok = $false; Error = "'$c' is not a column name" } } }
    if ($d.pageSize -and [int]$d.pageSize -notin 0, 25, 50, 100, 200) { return @{ Ok = $false; Error = 'pageSize: 25, 50, 100 or 200' } }
    @{ Ok = $true; Json = $j }
}

function Resolve-EpsWebRequestCaller {
    # the person behind a request, from its HEADERS only: their own bearer token, or the platform's access token header (the
    # ONE place that header is read) - used by the dispatcher and, before any body byte is read, by the web app's loop (B-H2)
    param([Parameter(Mandatory)]$Headers, [Parameter(Mandatory)]$Config)
    $h = $Headers
    Resolve-EpsWebCaller -Authorization "$($h['Authorization'])" -PlatformAccessToken "$($h['X-MS-TOKEN-AAD-ACCESS-TOKEN'])" -PlatformIdToken "$($h['X-MS-TOKEN-AAD-ID-TOKEN'])" -ScriptIdToken "$($h['X-EPS-ID-TOKEN'])" -Config $Config
}

function Invoke-EpsWebRequest {
    <#
      -Request @{ Method; Path; Query (hashtable); Headers (hashtable, case-insensitive); Body (string) }
      -Ctx     @{ ConnectionString; AuthConfig (Get-EpsWebAuthConfig); Version; StaticRoot }
      Returns  @{ Status; Body (object -> JSON, or a string); ContentType; Headers }
    #>
    param([Parameter(Mandatory)]$Request, [Parameter(Mandatory)]$Ctx)
    $method = "$($Request.Method)".ToUpperInvariant(); $path = "$($Request.Path)"
    $h = $Request.Headers
    $base = @{ 'X-EPS-Version' = $Ctx.Version; 'Cache-Control' = 'no-store' }
    # 2.1.35: the browser security headers the sign-in front used to add (vendor/signin-front SecurityHeaders) - with
    # Microsoft's built-in sign-in nothing else adds them, so the app does, on every answer (the same values)
    foreach ($kv in $script:EpsWebSecurityHeaders.GetEnumerator()) { $base[$kv.Key] = $kv.Value }
    $out = { param($r) foreach ($k in $base.Keys) { if (-not $r.Headers.ContainsKey($k)) { $r.Headers[$k] = $base[$k] } }; $r.Remove('Audit'); $r }
    if ($path -eq '/healthz' -and $method -in 'GET', 'HEAD') { return (& $out (New-EpsWebResponse -Body 'ok' -ContentType 'text/plain; charset=utf-8')) }
    # EPS PRO (2.0.90): the API for scripts (/mcp/api/...) and the MCP server (/mcp) - the sign-in front's bearer path, so a
    # person's own access token; the code is the Pro package's (pro/engine/EPS-ProMcp.ps1): without it, 404 as for any path
    $isMcp = $path -eq '/mcp' -or $path -like '/mcp/*'
    $proMcp = [bool](Get-Command Invoke-EpsProMcpRequest -ErrorAction SilentlyContinue)
    # CLOSED (owner 2026-11-16, §12.35): while $script:EpsMcpOpen is not $true the MCP server, the API for scripts and their
    # sign-in metadata do not exist - 404 as for any unknown path, before any token is read
    if ($script:EpsMcpOpen -ne $true -and ($isMcp -or $path -like '/.well-known/oauth-protected-resource*')) { return (& $out (New-EpsWebError 404 'not found')) }
    if ($method -eq 'GET' -and $path -in '/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp') {
        # where an MCP client learns which tenant and scope sign it in (no secret in it) - only while MCP is switched on
        if (-not $proMcp -or (Test-EpsProGate -ConnectionString $Ctx.ConnectionString -Feature 'mcp')) { return (& $out (New-EpsWebError 404 'not found')) }
        return (& $out (New-EpsWebResponse -Body (Get-EpsProMcpResourceMetadata -AuthConfig $Ctx.AuthConfig -HostName (Get-EpsProMcpHost -Headers $h))))
    }

    # §12.30 / §12.31: the API for APPLICATIONS has its own door - an application's token, both enrolment layers, the
    # fixed tiers (EPS-WebAppApi.ps1). Nothing below (the person path) ever takes an application's token.
    # CLOSED (owner 2026-11-16, §12.35): while $script:EpsAppApiOpen is not $true the door does not exist - 404 as for any
    # unknown path, before any token is read
    if ($path -eq '/api/app' -or $path -like '/api/app/*') {
        if ($script:EpsAppApiOpen -ne $true) { return (& $out (New-EpsWebError 404 'not found')) }
        return (& $out (Invoke-EpsAppApiRequest -Request $Request -Ctx $Ctx))
    }

    # 2. the caller - on every path, pages and files too
    # 2.1.96 (B-H2): the web app's request loop verifies the token from the headers BEFORE it reads a body and hands the
    # verified caller in (PreVerifiedCaller - set in-process only, never from a header); everything else resolves it here
    $caller = if ($Request.PreVerifiedCaller -and $Request.PreVerifiedCaller.trusted) { $Request.PreVerifiedCaller } else { Resolve-EpsWebRequestCaller -Headers $h -Config $Ctx.AuthConfig }
    if (-not $caller.trusted) {
        if ($isMcp -and $proMcp) {
            # an MCP client without a (valid) token: 401 + where to learn how to sign in (MCP authorization, RFC 9728)
            $hn = Get-EpsProMcpHost -Headers $h
            $r401 = New-EpsWebResponse -Status 401 -Body @{ error = 'not signed in: send your own access token (Authorization: Bearer)'; version = $Ctx.Version }
            if ($hn) { $r401.Headers['WWW-Authenticate'] = "Bearer resource_metadata=`"https://$hn/.well-known/oauth-protected-resource/mcp`"" }
            return (& $out $r401)
        }
        $key = "$($caller.reason)"; $now = [datetime]::UtcNow
        # 2.1.111: the throttle is shared by the web app's workers (the check and the claim under one lock)
        $thr = Get-EpsWebSharedStore -Name 'AuditThrottle' -Fallback $script:EpsWebAuditThrottle
        $auditNow = Invoke-EpsWebLocked -Store $thr -Do { if (-not $thr[$key] -or ($now - $thr[$key]).TotalMinutes -ge 5) { $thr[$key] = $now; $true } else { $false } }
        if ($auditNow) {
            [void](Write-EpsAuditEvent -ConnectionString $Ctx.ConnectionString -Action 'auth.request.refused' -Actor 'unknown' -Target "$method $path" -Outcome 'refused' -OutcomeText $caller.reason)
        }
        Write-Host "  [auth] REFUSED $method $path - $($caller.reason)" -ForegroundColor Red
        return (& $out (New-EpsWebResponse -Status 401 -Body @{ error = 'not signed in'; version = $Ctx.Version }))
    }
    $caller.verifiedAtUtc = [datetime]::UtcNow
    # 2.1.115 SIGNED-EVIDENCE-1 (reviews A / B): a browser change whose session ID token ends within 10 minutes (or ended) is not
    # taken - 401 'refresh': the page renews its session through /.auth/refresh and sends it once more (app.js api())
    if ($caller.refresh -and $path -like '/api/*' -and $method -notin 'GET', 'HEAD') { return (& $out (New-EpsWebResponse -Status 401 -Body @{ error = 'not signed in'; reason = 'refresh'; version = $Ctx.Version })) }
    # review A (MEDIUM): a person's CHANGE needs the proof the engine verifies - a verified ID token (the browser session's, or a
    # script's X-EPS-ID-TOKEN). Without one (an MCP client that sends none, Cloud Shell, an older script, another person's ID
    # token) it is refused HERE, nothing queued - not queued and refused by the engine later
    if ($method -notin 'GET', 'HEAD' -and ($path -like '/api/*' -or $path -like '/mcp/api/*') -and "$($caller.evidence)" -notlike 'eyJ*') {
        Write-Host "  [auth] REFUSED $method $path for $($caller.identity): $script:EpsNoProofText" -ForegroundColor Red
        return (& $out (New-EpsWebResponse -Status 401 -Body @{ error = $script:EpsNoProofText; reason = 'proof'; version = $Ctx.Version }))
    }
    # 2.1.116 / 2.1.118 (framework SECURITY-BASELINE-1 v3): ONE ID token per change - the claim is step 4d below, after the
    # anti-forgery, role and area checks (a request those refuse uses no token and writes no claim); a refusal AFTER the claim
    # (the Pro gate, the route's staging or its precheck) has used the token - fail closed, the page signs in again
    $correlation = [guid]::NewGuid()
    # 2.1.96 (low): the page's own files need no role - no SQL read for them (the page's first /api call reads it and marks the sign-in)
    if (-not $isMcp -and $path -notlike '/api/*') {
        if ($method -notin 'GET', 'HEAD') { return (& $out (New-EpsWebError 405 'method not allowed')) }
        return (& $out (Get-EpsWebStaticFile -Ctx $Ctx -Path $path))
    }
    $role = Get-EpsWebRole -ConnectionString $Ctx.ConnectionString -Identity $caller.identity -ObjectId $caller.objectId
    # AUD-01: the SIGN-IN mark - the person's first verified request of a sign-in period (pages and files count too)
    [void](Write-EpsWebMark -ConnectionString $Ctx.ConnectionString -Action 'auth.signin' -Actor $caller.identity -Hours 8 `
        -After @{ role = $role; name = "$($caller.name)"; objectId = "$($caller.objectId)"; tokenIssuedUtc = $(if ($caller.iat) { ([datetime]$caller.iat).ToString('o') }) })
    # the first sign-in of a person named by UPN pins the row to their object id (a renamed UPN keeps its role; a new
    # account that takes the old UPN does not inherit it)

    $viaScript = ''
    if ($isMcp) {
        if (-not $proMcp) { return (& $out (New-EpsWebError 404 'not found')) }   # Community: no such path
        # §12.35 L7: per person, a sliding minute; over it = 429, audited once a minute per person
        # (a tool call's own in-process request - ViaMcp - is not counted again)
        if ($Request.ViaMcp -ne $true -and -not (Test-EpsMcpRate -Identity "$($caller.identity)")) {
            [void](Write-EpsWebMark -ConnectionString $Ctx.ConnectionString -Action 'mcp.refused' -Actor $caller.identity -Target 'Mcp' -Hours (1 / 60) -After @{ reason = "over $script:EpsMcpPerMinute calls a minute"; request = "$method $path" })
            $r429 = New-EpsWebResponse -Status 429 -Body @{ error = "too many calls: at most $script:EpsMcpPerMinute a minute"; version = $Ctx.Version }
            $r429.Headers['Retry-After'] = '60'
            return (& $out $r429)
        }
        if ($path -in '/mcp', '/mcp/') {
            if ($pd = Test-EpsProGate -ConnectionString $Ctx.ConnectionString -Feature 'mcp') { return (& $out $pd) }
            return (& $out (Invoke-EpsProMcpRequest -Request $Request -Ctx $Ctx -Caller $caller -Role $role))
        }
        if ($path -notlike '/mcp/api/*') { return (& $out (New-EpsWebError 404 'not found')) }
        # a tool call of the MCP server comes through here too (ViaMcp is set in-process only - never from a header)
        $viaScript = if ($Request.ViaMcp -eq $true) { 'mcp' } else { 'api' }
        if ($pd = Test-EpsProGate -ConnectionString $Ctx.ConnectionString -Feature $viaScript) { return (& $out $pd) }
        $path = $path.Substring(4)
        # a USE mark: a person's script calls, at most one row per person per hour (each change is audited by its route)
        if ($viaScript -eq 'api') { [void](Write-EpsWebMark -ConnectionString $Ctx.ConnectionString -Action 'api.use' -Actor $caller.identity -Target 'ScriptApi' -Hours 1 -After @{ role = $role }) }
    }

    if ($path -notlike '/api/*') {
        if ($method -notin 'GET', 'HEAD') { return (& $out (New-EpsWebError 405 'method not allowed')) }
        return (& $out (Get-EpsWebStaticFile -Ctx $Ctx -Path $path))
    }
    $route = $null; $m = $null
    foreach ($r in Get-EpsWebRouteTable) { if ($r.Method -eq $method -and $path -match $r.Pattern) { $route = $r; $m = $Matches; break } }
    if (-not $route) { return (& $out (New-EpsWebError 404 'no such API')) }

    $refuse = { param($status, $text)
        [void](Write-EpsAuditEvent -ConnectionString $Ctx.ConnectionString -Action 'web.request.refused' -Actor $caller.identity -Target "$(if ($viaScript) { "$viaScript " })$method $path" -Outcome 'refused' -OutcomeText $text -CorrelationId $correlation)
        & $out (New-EpsWebError $status $text) }
    # the API for scripts / MCP: the PUBLIC profile only (owner 2026-11-01 "Yes, as is": settings, the access list, restores,
    # discard-all and every DELETE stay in the app)
    if ($viaScript -and -not (Test-EpsApiRoutePublic -Route $route)) { return (& $refuse 403 'refused: this is done in the app only - it is not in the API for scripts') }
    $body = $null
    # SEC-AUDIT-1 S12: an export (a GET that writes an audit row and hands out data) only from this app's own page - another
    # site's link would be followed with the session cookie (SameSite=Lax)
    # (AUD-01: every audited GET - the alarm inputs too - is such an export)
    if ($method -eq 'GET' -and ($route.Pattern -match 'export' -or $route.Action) -and "$($h['Sec-Fetch-Site'])" -and "$($h['Sec-Fetch-Site'])" -notin 'same-origin', 'none') {
        return (& $refuse 403 'refused: an export is started from this app''s own page')
    }
    if ($method -ne 'GET') {
        # 3. anti-forgery
        $site = "$($h['Sec-Fetch-Site'])"
        if ("$($h['X-EPS-Request'])" -ne '1' -or "$($h['Content-Type'])" -notmatch '^application/json' -or ($site -and $site -notin 'same-origin', 'none')) {
            return (& $refuse 403 'refused: not a request from this app''s own page')
        }
        try { $body = if ("$($Request.Body)".Trim()) { $Request.Body | ConvertFrom-Json } else { [pscustomobject]@{} } } catch { return (& $refuse 400 'the body is not JSON') }
    }
    # 4. the role
    if (-not (Test-EpsWebRole -Have $role -Need $route.Role)) { return (& $refuse 403 "this needs the $($route.Role) role (you are $role)") }
    # 4b. D-1 (2.1.96): a Conditional Access / Intune route needs its role IN that package's area too - min(app role, package
    # role); a package nobody is named in narrows nothing. The handler (and the engine, which runs it again) sees the narrowed role.
    $area = Get-EpsWebRouteArea -Path $path -Body $body
    if ($area) {
        $areaRole = Get-EpsWebAreaRole -Context @{ Ctx = $Ctx; Caller = $caller; Role = $role } -Area $area
        $areaName = if ($area -eq 'CA') { 'Conditional Access' } else { $area }
        if (-not $areaRole -and $script:EpsWebNamedReadFailed) { return (& $refuse 503 "who may use the $areaName package could not be read - try again in a minute") }
        if (-not $areaRole) { return (& $refuse 403 "you have no access to $areaName. A SuperAdmin can give it to you (Administration > People & roles > Package access)") }
        if (-not (Test-EpsWebRole -Have $areaRole -Need $route.Role)) { return (& $refuse 403 "this needs the $($route.Role) role in the $areaName package (you are $areaRole there) - a SuperAdmin names its people (Administration > People & roles > Package access)") }
        $role = $areaRole
    }
    # 4c. D-8 (2.1.96): a change to the TENANT needs a reason (the audit trail keeps it); other changes keep it optional
    # 2.1.111 NO-REASON-1 (owner 2026-12-09: "and turn off all the reason shit, i hate it") SUPERSEDES 4c: no change is refused for
    # an empty reason any more - the plan and the confirm click stay; the audit stores "no reason given"
    # a reason is OPTIONAL (owner 2026-11-02: "things are too complex with all these reasons"): a note the audit trail keeps if given

    $c = @{ Ctx = $Ctx; Caller = $caller; Role = $role; Query = $(if ($Request.Query) { $Request.Query } else { @{} }); Body = $body; Correlation = $correlation; Headers = $h; Via = $viaScript }
    # the commit queue: a tagging-config save is validated and STAGED, not written (owner 2026-10-31); a commit replays it
    $stage = $route.Stage -and (Test-EpsCommitQueueOn -ConnectionString $Ctx.ConnectionString)
    # 4d. 2.1.118 (framework SECURITY-BASELINE-1 v3; Invardia §12.32): EVERY change request that passed the checks above - every
    # method but GET / HEAD: a queued change and a direct write alike (a secret value, the commit queue's staging and discard,
    # Claim again, saved views, a directory lookup) - CLAIMS its ID token here, just before its route runs
    # (Request-EpsSignedTokenClaim, EPS-WebAuth.ps1): the SHA-256 of the token's signed part recorded under this request's
    # correlation id in one atomic step, or found there already = 401 'proof'. The request rows this change then writes carry
    # the same correlation id, so TR_JobRequest_Stamp lets them through and still refuses a row of ANOTHER change with the token.
    # A directory lookup (POST) is claimed too: it writes a row the engine acts on, and the page sends every POST with a fresh
    # sign-in (app.js apiChange). The store not written (or no database connection) = a plain 503 'proof'; a deadlock is tried
    # once more, then 401 'proof' (the page renews its sign-in and sends it again). The reason stays in the web app's log.
    if ($method -ne 'HEAD' -and $method -ne 'GET') {
        $claim = Request-EpsSignedTokenClaim -ConnectionString "$($Ctx.ConnectionString)" -Token "$($caller.evidence)" -CorrelationId $correlation
        if ($claim -eq 'unread') {
            Write-Host "  [auth] REFUSED $method $path for $($caller.identity): $script:EpsProofUnreadText" -ForegroundColor Red
            return (& $out (New-EpsWebResponse -Status 503 -Body @{ error = $script:EpsProofUnreadText; reason = 'proof'; version = $Ctx.Version }))
        }
        if ($claim -eq 'busy') {
            Write-Host "  [auth] REFUSED $method $path for $($caller.identity): $script:EpsProofUnreadText" -ForegroundColor Red
            return (& $out (New-EpsWebResponse -Status 401 -Body @{ error = $script:EpsProofUnreadText; reason = 'proof'; version = $Ctx.Version }))
        }
        if ($claim -ne 'claimed') {
            Write-Host "  [auth] REFUSED $method $path for $($caller.identity): $script:EpsProofUsedText" -ForegroundColor Red
            return (& $out (New-EpsWebResponse -Status 401 -Body @{ error = $script:EpsProofUsedText; reason = 'proof'; version = $Ctx.Version }))
        }
    }
    try {
        # EPS Pro: a route marked Pro = '<feature>' is refused (403 'pro feature') before anything is staged, QUEUED or run
        # when the licence does not switch that feature on (the handler and the engine check again)
        if ($route.Pro -and ($pd = Test-EpsProGate -ConnectionString $Ctx.ConnectionString -Feature "$($route.Pro)")) { $res = $pd }
        elseif ($stage) {
            $st = & $route.Stage $c $m
            if ($st.Refusal) { $res = $st.Refusal }
            else {
                $pid0 = Add-EpsPendingChange -ConnectionString $Ctx.ConnectionString -Stage $st -Action $route.Action -Method $method -Path $path -Body $body -By $caller.identity
                $res = New-EpsWebResponse -Status 202 -Body @{ ok = $true; staged = $true; pendingId = $pid0; text = "Staged in the commit queue (#$pid0): $($st.Summary). Nothing changes until an admin commits it (Commit queue page)." } `
                    -Audit @{ Action = 'queue.stage'; Target = "PendingChange|$pid0 ($($st.Entity) $($st.Key))"; After = @{ op = $st.Op; summary = $st.Summary } }
            }
        }
        elseif ($route.Apply -eq 'Engine' -and $route.Precheck -and ($pre = & $route.Precheck $c $m)) {
            # 2.1.94 (Targeting, item 35c): a route with a Precheck refuses at the click what the engine would refuse
            # (input, package role) - the engine runs the same check again before it acts; nothing is queued
            $res = $pre
        }
        elseif ($route.Apply -eq 'Engine') {
            # SEC-AUDIT-1 S1: the web app never writes configuration - the engine applies it from the requester's signed
            # request (the same handler, validation, journal and audit, run by the engine as the requester)
            $rq = New-EpsSignedJobRequest -Ctx $c -Job 'Config' -Mode 'Apply' -Scope ([ordered]@{ method = $method; path = $path; body = $body }) -SealKey:([bool]$route.SealKey)
            $res = New-EpsWebResponse -Status 202 -Body @{ ok = $true; queued = $true; requestId = $rq; text = 'Requested: the engine applies it (Jobs > Requests shows the result).' } `
                -Audit @{ Action = 'config.request'; Target = "$method $path"; After = @{ requestId = $rq } }
        }
        else {
            # 2.1.95: a stray 'break' / 'continue' in a handler stops at this one-pass loop (never at the web app's request
            # loop); a handler that answered nothing is an error answered as JSON
            $res = $null
            foreach ($once in 1) { $res = & $route.Handler $c $m }
            if ($res -isnot [System.Collections.IDictionary]) { $res = @(@($res) | Where-Object { $_ -is [System.Collections.IDictionary] -and $_.Contains('Status') })[-1] }
            if ($null -eq $res) { throw 'the route answered nothing' }
        }
    }
    catch {
        # 2.1.116 SECURITY-BASELINE-1 v3: the database refused a request row whose ID token another change already used
        # (New-EpsSignedJobRequest) - 401 'proof' with the reason, as the check above
        if ("$($_.Exception.Message)" -like 'EPS-PROOF-REPLAY*') {
            Write-Host "  [auth] REFUSED $method $path for $($caller.identity): $script:EpsProofUsedText" -ForegroundColor Red
            if ($route.Action) { [void](Write-EpsAuditEvent -ConnectionString $Ctx.ConnectionString -Action $route.Action -Actor $caller.identity -Target "$method $path" -Reason $(if ("$($body.reason)".Trim()) { "$($body.reason)" } else { 'no reason given' }) -Outcome 'refused' -OutcomeText $script:EpsProofUsedText -CorrelationId $correlation) }
            return (& $out (New-EpsWebResponse -Status 401 -Body @{ error = $script:EpsProofUsedText; reason = 'proof'; version = $Ctx.Version }))
        }
        Write-Host "  [web] ERROR $method $path ($correlation): $($_.Exception.Message) $($_.ScriptStackTrace -split "`n" | Select-Object -First 1)" -ForegroundColor Red
        if ($route.Action) { [void](Write-EpsAuditEvent -ConnectionString $Ctx.ConnectionString -Action $route.Action -Actor $caller.identity -Target "$method $path" -Reason $(if ("$($body.reason)".Trim()) { "$($body.reason)" } else { 'no reason given' }) -Outcome 'error' -OutcomeText 'internal error (see the web app log)' -CorrelationId $correlation) }
        # 2.1.95: a Targeting route says in plain words what happened (the page shows it), never an empty answer
        $msg = if ($path -like '/api/targeting*') { "The targeting data could not be read just now. Try again in a minute; if it stays, the web app log has the details (correlation id $correlation)." } else { 'internal error' }
        return (& $out (New-EpsWebResponse -Status 500 -Body @{ error = $msg; correlationId = "$correlation" }))
    }
    # 5. audited by construction
    if ($route.Action) {
        $a = if ($res.Audit) { $res.Audit } else { @{} }
        $outcome = if ($a.Outcome) { $a.Outcome } elseif ($res.Status -ge 400) { 'error' } else { 'ok' }
        [void](Write-EpsAuditEvent -ConnectionString $Ctx.ConnectionString -Action $(if ($a.Guard) { 'guard.event.trip' } elseif ($a.Action) { $a.Action } else { $route.Action }) -Actor $caller.identity -Target $(if ($a.Target) { $a.Target } else { "$method $path" }) `
            -Reason $(if ("$($body.reason)".Trim()) { "$($body.reason)" } else { 'no reason given' }) -Outcome $outcome -OutcomeText $a.OutcomeText -Before $a.Before -After $a.After -CorrelationId $correlation -WhatIf:([bool]$a.WhatIf))
    }
    # AUD-01: a READ mark (route Mark) for a sensitive read shown on screen - once per person per view per hour
    if ($route.Mark -and $res.Status -lt 400) {
        $mt = "$path$(if ("$($c.Query.view)") { "|view=$("$($c.Query.view)" -replace '[^A-Za-z0-9_.-]', '')" })"
        [void](Write-EpsWebMark -ConnectionString $Ctx.ConnectionString -Action $route.Mark -Actor $caller.identity -Target $mt -Hours 1 -After @{ role = $role })
    }
    & $out $res
}

function Get-EpsWebStaticFile {
    # the page's own files only: no directory listing, no path outside the root, a closed list of types
    param([Parameter(Mandatory)]$Ctx, [string]$Path)
    $types = @{ '.html' = 'text/html; charset=utf-8'; '.js' = 'text/javascript; charset=utf-8'; '.css' = 'text/css; charset=utf-8'; '.svg' = 'image/svg+xml'; '.png' = 'image/png'; '.ico' = 'image/x-icon' }
    $rel = if ($Path -in '/', '') { 'index.html' } else { [uri]::UnescapeDataString($Path.TrimStart('/')) }
    if ($rel -match '\.\.|[\\:]' ) { return New-EpsWebError 404 'not found' }
    # INSTALL-PRO (2.0.86): a Pro page's script (<solution>/pro/web/<feature>.js, only in the Pro package) is served ONLY when
    # the verified licence switches that feature on here (Test-EpsProFeature) - a Community install answers 404, as for any
    # file it does not have. Pro code never becomes a security control: it only adds pages.
    if ($rel -match '^pro/([a-z-]{2,40})\.js$') {
        $feat = $Matches[1]
        $on = $false; if (Get-Command Test-EpsProFeature -ErrorAction SilentlyContinue) { try { $on = [bool](Test-EpsProFeature -ConnectionString $Ctx.ConnectionString -Feature $feat).Enabled } catch { $on = $false } }
        $pf = Join-Path (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent ([IO.Path]::GetFullPath($Ctx.StaticRoot))))) "pro\web\$feat.js"
        if (-not $on -or -not (Test-Path -LiteralPath $pf -PathType Leaf)) { return New-EpsWebError 404 'not found' }
        return New-EpsWebResponse -Body ([IO.File]::ReadAllBytes($pf)) -ContentType 'text/javascript; charset=utf-8' -Headers @{ 'Cache-Control' = 'no-cache' }
    }
    $root = [IO.Path]::GetFullPath($Ctx.StaticRoot)
    $full = [IO.Path]::GetFullPath((Join-Path $root $rel))
    $ext = [IO.Path]::GetExtension($full).ToLowerInvariant()
    if (-not $full.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -or -not $types[$ext] -or -not (Test-Path -LiteralPath $full -PathType Leaf)) { return New-EpsWebError 404 'not found' }
    if ($ext -eq '.html') { return New-EpsWebResponse -Body ((Get-Content -LiteralPath $full -Raw).Replace('{{VERSION}}', [Net.WebUtility]::HtmlEncode($Ctx.Version))) -ContentType $types[$ext] -Headers @{ 'Cache-Control' = 'no-cache' } }
    New-EpsWebResponse -Body ([IO.File]::ReadAllBytes($full)) -ContentType $types[$ext] -Headers @{ 'Cache-Control' = 'no-cache' }
}
