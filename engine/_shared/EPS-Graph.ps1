# EntraPolicySuite -- Graph REST and the sources (DESIGN §2a "collect", §7: no Microsoft.Graph module).
# One pass per object type with exactly the fields the enabled rules need (Get-EpsConditionSelect), paged, with
# Retry-After on 429 / 503 / 504.
#
# Two hooks, so the same code runs in the product, in a test and in a live check:
#   $global:EPS_TokenProvider = { param($Resource) <token> }   default: the managed identity (EPS-SqlStore.ps1)
#   $script:EpsHttp           = { param($Method, $Uri, $Headers, $Body) -> @{ Status; Headers; Body } }   tests stub it
# A live check through the Invardia Support app sets the token provider to Get-InvardiaSupportToken.

Set-StrictMode -Off
$script:EpsGraphRoot = 'https://graph.microsoft.com'
# GRAPH-BETA-1 (owner 2026-12-17: "you must always use beta graph api across all products, as many limitations across the whole ms
# stack is limited on v1.0 ... only beta. for example authentication methods are only stored on beta and not on v1.0"): the ONE base
# address of every Graph call EPS makes. Callers give the path WITHOUT a version ('users/<id>', 'identity/conditionalAccess/policies');
# links in a body (@odata.id, members@odata.bind) are made with Get-EpsGraphUri. Only the monthly job that compares the two
# versions' $metadata names the other version (internal/build/ca-baseline).
$script:EpsGraphBase = "$script:EpsGraphRoot/beta"

function Get-EpsGraphUri {
    <# PURE. A Graph path -> the full address under the ONE base (beta). A full https address is kept as it is (a next page Graph
       gave); a leading version a caller still wrote is taken off, so every call goes to the base. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Path)
    if ($Path -match '^https://') { return $Path }
    "$($script:EpsGraphBase.TrimEnd('/'))/$(($Path.TrimStart('/')) -replace '^(?i)(v1\.0|beta)/', '')"
}

function Test-EpsGraphLinkOnBase {
    <# PURE. GRAPH-BETA-1: $true = a stored Graph link (a delta link) is under the ONE base. A link taken before the move (another
       version) is not: the caller drops it once and reads fresh - a delta token belongs to the version that gave it. #>
    param([AllowEmptyString()][string]$Link)
    if (-not "$Link".Trim()) { return $false }
    if ($Link -notmatch '^https://') { return $true }
    $Link.StartsWith("$($script:EpsGraphBase.TrimEnd('/'))/", [StringComparison]::OrdinalIgnoreCase)
}

function Get-EpsToken {
    param([Parameter(Mandatory)][string]$Resource)
    if ($global:EPS_TokenProvider) { return (& $global:EPS_TokenProvider $Resource) }
    $key = "tok|$Resource"
    if (-not $script:EpsTokens) { $script:EpsTokens = @{} }
    $c = $script:EpsTokens[$key]
    if ($c -and $c.Expires -gt [datetime]::UtcNow) { return $c.Token }
    $t = Get-EpsManagedIdentityToken -Resource $Resource
    $script:EpsTokens[$key] = @{ Token = $t; Expires = [datetime]::UtcNow.AddMinutes(45) }
    $t
}

function Get-EpsHttpRequestBody {
    <# PURE. The body as it goes on the wire. A JSON body (no content type of the caller's own) goes as UTF-8 BYTES with
       'application/json; charset=utf-8' (found 2026-11-12 by PIM: since ~17:55Z Graph sendMail refuses a JSON body with
       non-ASCII text that is not sent as UTF-8 - HTTP 400 RequestBodyRead "missing parameters: Message"; a mail naming a
       user with æ / ø / å is exactly that). A caller's own content type (the storage queue's XML, a form post) is kept. #>
    param($Body, [string]$CallerContentType = '')
    # MAIL-UTF8-1 (2.1.89): a caller's own JSON content type (the support link's records to Invardia) goes the same way -
    # UTF-8 bytes, charset=utf-8 - never a .NET string the transport encodes as it likes
    if ($CallerContentType -match '^(?i)\s*application/json\s*(;|$)' -and $Body -is [string]) { return @{ Body = [Text.Encoding]::UTF8.GetBytes($Body); ContentType = 'application/json; charset=utf-8' } }
    if ($CallerContentType) { return @{ Body = $Body; ContentType = $CallerContentType } }
    if ($Body -is [string]) { return @{ Body = [Text.Encoding]::UTF8.GetBytes($Body); ContentType = 'application/json; charset=utf-8' } }
    @{ Body = $Body; ContentType = 'application/json; charset=utf-8' }
}

$script:EpsHttp = if ($global:EPS_HttpOverride) { $global:EPS_HttpOverride } else {
    {
        param($Method, $Uri, $Headers, $Body)
        $p = @{ Method = $Method; Uri = $Uri; Headers = $Headers; SkipHttpErrorCheck = $true; TimeoutSec = 120 }
        if ($null -ne $Body) {
            # a caller that names its own content type (the storage queue's XML, 2.0.9) - as a parameter, not a header
            $own = ''
            if ($Headers -and $Headers.ContainsKey('Content-Type')) { $own = "$($Headers['Content-Type'])"; $h2 = @{} + $Headers; $h2.Remove('Content-Type'); $p.Headers = $h2 }
            $rb = Get-EpsHttpRequestBody -Body $Body -CallerContentType $own
            $p.Body = $rb.Body; $p.ContentType = $rb.ContentType
        }
        $r = Invoke-WebRequest @p
        # 2.1.106: a file served as bytes (download.microsoft.com's ServiceTags_Public_<n>.json is
        # application/octet-stream) is DECODED as UTF-8 text - [string] on a byte[] gave "239 187 191 123 ..." (the BOM's bytes)
        @{ Status = [int]$r.StatusCode; Headers = $r.Headers; Body = (ConvertTo-EpsHttpText $r.Content) }
    }
}   # $global:EPS_HttpOverride: a test (or a live check) that runs a whole entry script in another scope
# 2.1.114: the product's own HTTP (never an override) - a reader that sends many GETs at once (the tenant check's $batch waves)
# does so only while $script:EpsHttp is still this one; a stubbed or overridden one is sent one by one through it
$script:EpsHttpStock = if (-not $global:EPS_HttpOverride) { $script:EpsHttp }

function ConvertTo-EpsHttpText {
    <# PURE (2.1.106). An HTTP answer's content as text: bytes = UTF-8 decoded; a leading byte order mark dropped; $null = ''. #>
    param($Content)
    if ($null -eq $Content) { return '' }
    $s = if ($Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($Content) } else { [string]$Content }
    $s.TrimStart([char]0xFEFF)
}

function Test-EpsTransportError {
    <# PURE. Did this request get NO HTTP answer at all - a TLS handshake that failed, a connection that was reset or
       refused, a name that did not resolve, a timeout? An HTTP status is never one: it comes back as a status. #>
    param($ErrorRecord)
    $e = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord }
    for ($x = $e; $x; $x = $x.InnerException) {
        if ($x -is [System.Net.Http.HttpRequestException] -or $x -is [System.IO.IOException] -or $x -is [System.Net.Sockets.SocketException] -or
            $x -is [System.Security.Authentication.AuthenticationException] -or $x -is [System.TimeoutException] -or $x -is [System.Threading.Tasks.TaskCanceledException]) { return $true }
        if ("$($x.Message)" -match '(?i)SSL connection could not be established|error occurred while sending the request|connection was (forcibly )?closed|connection (was )?reset|response ended prematurely|No such host is known|HttpClient\.Timeout|request was canceled|timed out') { return $true }
        if ($x -isnot [Exception]) { break }
    }
    $false
}

function New-EpsNoAnswerError {
    <# THROTTLE-IS-NORMAL v2 (2.1.138): a call that got NO answer at all says WHOSE it was ("Graph GET https://... got no answer: <the error>") -
       .NET's own text ("HttpClient.Timeout of 100 seconds elapsing") never names the service, so a run could not say it truthfully. The
       first error stays in the text and as InnerException (Test-EpsTransportError / Test-EpsHttpTimeout still see it). #>
    param([Parameter(Mandatory)][string]$What, [Parameter(Mandatory)]$ErrorRecord)
    $x = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord }
    [System.Management.Automation.RuntimeException]::new("$What got no answer: $((("$($x.Message)") -split "`n")[0].Trim())", $x)
}

$script:EpsReadRetryWaitSeconds = 5
function Invoke-EpsHttpRead {
    <# One request that only READS. When it got no HTTP answer at all (Test-EpsTransportError), it is sent ONCE more
       after a short wait - internal 2026-11-13 01:01Z: one failed TLS handshake at the Exchange recipients read failed
       the whole identity report. A second failure throws as before. Never used for a call that changes something. The
       parameter names are the HTTP hook's own (a test's hook sees the caller's variables). #>
    param($Method, $Uri, $Headers, $Body)
    try { return (& $script:EpsHttp $Method $Uri $Headers $Body) }
    catch {
        if (-not (Test-EpsTransportError $_)) { throw }
        $epsReadFirst = (("$($_.Exception.Message)") -split "`n")[0]
        Write-Warning "a read of $(try { ([uri]$Uri).Host } catch { 'the service' }) got no answer ($epsReadFirst) - sent once more"
        Start-Sleep -Seconds $script:EpsReadRetryWaitSeconds
        & $script:EpsHttp $Method $Uri $Headers $Body
    }
}

$script:EpsGraphUse = @{ Calls = 0; Waits = 0; WaitSeconds = 0 }   # this process: calls sent, "too many requests" answers, seconds waited for them (the numbers of a run)
function Invoke-EpsGraph {
    <#
    .SYNOPSIS
        One Graph call (or every page of a collection with -All). Returns the parsed body, or with -All the items.
        Retries 429 / 503 / 504 after Retry-After (at most -MaxRetry times); any other error throws with Graph's message.
    #>
    # -MaxItems (with -All): stop reading pages once that many items are in (0 = every page) - the analyzer's sign-in cap
    # -Lookup (2.1.96 review A-M2): a POST that CREATES something is never sent again blindly after a 503 / 504 - the service
    # may have created it before it timed out. The scriptblock looks the object up (by its name / tag) and returns it when it is
    # there (then that is the answer, nothing is sent again); only when it is not there is the POST sent again. A creating POST
    # without -Lookup is not sent again at all (the error is thrown). 429 (not taken) and the POSTs that only read or set a
    # whole list (Test-EpsGraphPostRepeatable) are retried as before.
    param([string]$Method = 'GET', [Parameter(Mandatory)][string]$Path, $Body, [switch]$All, [switch]$Eventual, [int]$MaxRetry = 6, [int]$MaxItems = 0, [scriptblock]$Lookup)
    $uri = Get-EpsGraphUri -Path $Path
    $items = [System.Collections.Generic.List[object]]::new()
    $json = if ($null -ne $Body -and $Body -isnot [string]) { $Body | ConvertTo-Json -Depth 10 -Compress } else { $Body }
    $postOnce = $Method -eq 'POST' -and -not (Test-EpsGraphPostRepeatable -Path $Path -Body $json)
    while ($uri) {
        $try = 0
        while ($true) {
            $h = @{ Authorization = "Bearer $(Get-EpsToken -Resource 'https://graph.microsoft.com')" }
            if ($Eventual) { $h.ConsistencyLevel = 'eventual' }
            # a GET only reads: one with no answer at all is sent once more (Invoke-EpsHttpRead); a write never is
            $r = try { if ($Method -eq 'GET') { Invoke-EpsHttpRead $Method $uri $h $json } else { & $script:EpsHttp $Method $uri $h $json } }
                 catch { if (-not (Test-EpsTransportError $_)) { throw }; throw (New-EpsNoAnswerError -What "Graph $Method $($uri -replace '\?.*$', '')" -ErrorRecord $_) }
            $script:EpsGraphUse.Calls++; if ($r.Status -eq 429) { $script:EpsGraphUse.Waits++ }
            if ($r.Status -in 429, 503, 504 -and $try -lt $MaxRetry) {
                if ($postOnce -and $r.Status -ne 429 -and -not $Lookup) { break }   # a creating POST: never sent again blindly
                $try++
                $wait = 0; $ra = if ($r.Headers) { $r.Headers['Retry-After'] }
                if (-not [int]::TryParse([string](@($ra)[0]), [ref]$wait)) { $wait = [math]::Min(60, [math]::Pow(2, $try)) }
                $script:EpsGraphUse.WaitSeconds += [math]::Max(1, $wait); Start-Sleep -Seconds ([math]::Max(1, $wait))
                if ($postOnce -and $r.Status -ne 429) {
                    $found = & $Lookup
                    if ($found) { Write-Warning "Graph POST $($uri -replace '\?.*$', '') answered $($r.Status), but the object is there - taken, not sent again"; return $found }
                }
                continue
            }
            break
        }
        if ($r.Status -ge 400) {
            $msg = try { ($r.Body | ConvertFrom-Json).error.message } catch { $r.Body }
            # 2.1.131 (2.1.130 review low): the same message as before, plus Graph's status and error code on the exception (Data
            # GraphStatus / GraphCode), so a caller tells a 404 by the code field first (Test-EpsGraphNotFound) - never by words only
            $code = try { "$(($r.Body | ConvertFrom-Json).error.code)" } catch { '' }
            $gx = [System.Management.Automation.RuntimeException]::new("Graph $Method $($uri -replace '\?.*$', '') -> $($r.Status): $msg")
            $gx.Data['GraphStatus'] = [int]$r.Status; $gx.Data['GraphCode'] = $code
            throw $gx
        }
        if ($script:EpsWatchOn) { [EpsRunWatchdog]::Step() }   # STALL-1: a page read is progress (a 429 retry is not)
        $obj = if ($r.Body) { $r.Body | ConvertFrom-Json -Depth 20 }
        if (-not $All) { return $obj }
        foreach ($v in @($obj.value)) { if ($null -ne $v) { $items.Add($v) } }
        $uri = $obj.'@odata.nextLink'
        if ($MaxItems -gt 0 -and $items.Count -ge $MaxItems) { $uri = $null }
        # SEC-AUDIT-1 S10: the bearer token goes to Graph only - a next page elsewhere is refused
        if ($uri -and ([uri]$uri).Host -ne ([uri]$script:EpsGraphRoot).Host) { throw "Graph returned a next page on another host ($(([uri]$uri).Host)) - refused" }
    }
    # the items, one by one (", $items" made "-All | Where-Object" see ONE object: the list; "@(...)[0]" the whole list)
    $items.ToArray()
}

function Read-EpsGraphPages {
    <#
      SCALE-OUT-1 (owner 2026-12-19: "you cannot have 1000000 users in memory"): a Graph list of ANY size, one page at a time. Each page's
      objects go to -OnPage { param($Rows) }; nothing is collected here, so the memory is one page. Every page is one Invoke-EpsGraph call:
      the same retry, throttling, token and error handling. A list that does not come whole throws - the caller never takes half a list for
      all of it. Returns @{ Pages; Rows; DeltaLink }. (The names in here start with epsPg: the block sees them.)
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][scriptblock]$OnPage, [switch]$Eventual, [int]$MaxRetry = 6)
    $epsPgOut = [pscustomobject]@{ Pages = 0; Rows = 0L; DeltaLink = '' }
    $epsPgNext = $Path
    while ($epsPgNext) {
        # the bearer token goes to Graph only, and only to the ONE base (beta)
        if ($epsPgNext -match '^https?://' -and (([uri]$epsPgNext).Host -ne ([uri]$script:EpsGraphRoot).Host -or -not (Test-EpsGraphLinkOnBase -Link $epsPgNext))) { throw "Graph returned a next page on another address ($(([uri]$epsPgNext).Host)$(([uri]$epsPgNext).AbsolutePath -replace '^(/[^/]*).*$', '$1')) - refused" }
        $epsPgObj = Invoke-EpsGraph -Path $epsPgNext -Eventual:$Eventual -MaxRetry $MaxRetry
        if ($null -eq $epsPgObj -or -not $epsPgObj.PSObject.Properties['value']) { throw "Graph GET $($epsPgNext -replace '\?.*$', ''): page $($epsPgOut.Pages + 1) came without a list - the read is not complete" }
        $epsPgRows = @(foreach ($epsPgRow in $epsPgObj.value) { if ($null -ne $epsPgRow) { $epsPgRow } })
        $epsPgPrev = $epsPgNext; $epsPgNext = $epsPgObj.'@odata.nextLink'
        if ($epsPgObj.'@odata.deltaLink') { $epsPgOut.DeltaLink = [string]$epsPgObj.'@odata.deltaLink' }
        $epsPgObj = $null
        $epsPgOut.Pages++; $epsPgOut.Rows += $epsPgRows.Count
        $null = & $OnPage $epsPgRows
        if ($epsPgNext -and $epsPgNext -ceq $epsPgPrev) { throw "Graph GET $($Path -replace '\?.*$', ''): page $($epsPgOut.Pages) names itself as the next one - the read is not complete" }
    }
    $epsPgOut
}

function Send-EpsGraphListToParts {
    <#
      SCALE-OUT-1: the PRODUCER. Streams a Graph list into the parts of a new run of -Step and puts one message per part on the queue
      (engine/_shared/parts - load PartSql.ps1 from there first). -CountPath ('users/$count'): the list's size, read first, so the parts follow
      the objects' ids; a size that cannot be read = the parts are cut by size as the rows come. -Key: the property that names an object.
      Returns @{ RunId; Parts; Rows; Pages; DeltaLink }. A list that does not come whole: the run is stopped, nothing of it is used, and it throws.
    #>
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Step, [Parameter(Mandatory)][string]$Path, [string]$CountPath = '', [string]$Key = 'id', [switch]$Eventual,
          [int]$RowsPerPart = 0, [long]$BlockBytes = 0, [long]$BufferBytes = 0, [string]$Producer = '', [int]$MaxRetry = 6)
    if (-not (Get-Command New-PartRun -ErrorAction SilentlyContinue)) { throw 'the parts are not loaded (engine/_shared/parts/PartSql.ps1)' }
    $epsLpCount = 0L
    if ($CountPath) {
        try { $epsLpCount = [long](Invoke-EpsGraph -Path $CountPath -Eventual) } catch { Write-Warning "the size of the list could not be read ($($_.Exception.Message)) - the parts are cut by size" }
    }
    $epsLpRun = New-PartRun -Account $Account -Step $Step -Rows $epsLpCount -RowsPerPart $RowsPerPart -BlockBytes $BlockBytes -BufferBytes $BufferBytes -Producer $Producer
    $epsLpKey = $Key
    try { $epsLpRead = Read-EpsGraphPages -Path $Path -Eventual:$Eventual -MaxRetry $MaxRetry -OnPage { param($epsLpRows) Add-PartPage -Run $epsLpRun -Rows $epsLpRows -Key $epsLpKey } }
    catch { Stop-PartRun -Run $epsLpRun -Why "the list was not read to its end: $($_.Exception.Message)"; throw }
    $epsLpMan = Complete-PartRun -Run $epsLpRun
    [pscustomobject]@{ RunId = $epsLpRun.RunId; Parts = [int]$epsLpMan.Parts; Rows = [long]$epsLpMan.Objects; Pages = $epsLpRead.Pages; DeltaLink = $epsLpRead.DeltaLink }
}

function Test-EpsGraphNotFound {
    <# PURE. 2.1.131 (2.1.130 review low): $true = the Graph error says the object is not there. The error CODE field first (Invoke-EpsGraph
       puts Graph's status and code on the exception: GraphStatus 404, GraphCode Request_ResourceNotFound), the message text only as the
       fallback (an error thrown without them). -Fallback: the caller's own text pattern (default: '-> 404' or Request_ResourceNotFound). #>
    param($ErrorRecord, [string]$Fallback = '-> 404\b|Request_ResourceNotFound')
    $ex = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } elseif ($ErrorRecord -is [System.Exception]) { $ErrorRecord } else { $null }
    if ($ex -and $ex.Data -and $ex.Data.Contains('GraphStatus')) {
        if ([int]$ex.Data['GraphStatus'] -eq 404 -or "$($ex.Data['GraphCode'])" -eq 'Request_ResourceNotFound') { return $true }
        if ("$($ex.Data['GraphCode'])" -or [int]$ex.Data['GraphStatus'] -gt 0) { return $false }   # the fields say: another error
    }
    $m = if ($ex) { "$($ex.Message)" } else { "$ErrorRecord" }
    [bool]($Fallback -and $m -match $Fallback)
}

function Test-EpsGraphRefused {
    # PURE. 2.1.159: $true = Graph answered clearly that it did NOT do it (a 4xx, but not 408 = it gave up waiting). A 5xx or no answer at all is no refusal: the
    # change may have been made
    param($ErrorRecord)
    $ex = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord }; $st = 0
    if ($ex -is [System.Exception] -and $ex.Data -and $ex.Data.Contains('GraphStatus')) { $st = [int]$ex.Data['GraphStatus'] } elseif ("$(if ($ex -is [System.Exception]) { $ex.Message } else { $ex })" -match '-> (\d{3})\b') { $st = [int]$Matches[1] }
    $st -ge 400 -and $st -lt 500 -and $st -ne 408
}

function Test-EpsGraphPostRepeatable {
    <# PURE (2.1.96 review A-M2). A POST that may be sent again after a 503 / 504: it only reads (checkMemberGroups, getByIds,
       evaluateDynamicMembership, a $batch of GETs only) or it sets a whole list (Intune's /assign - the same list again is the
       same result). Every other POST creates something and is never sent again blindly. #>
    param([string]$Path, $Body)
    $p = ("$Path" -replace '\?.*$', '').TrimEnd('/')
    if ($p -match '(?i)/(checkMemberGroups|checkMemberObjects|getMemberGroups|getMemberObjects|getByIds|evaluateDynamicMembership|assign)$') { return $true }
    if ($p -match '(?i)(^|/)\$batch$') {
        $b = try { if ($Body -is [string]) { $Body | ConvertFrom-Json } else { $Body } } catch { $null }
        $reqs = @($b.requests)
        return ($reqs.Count -gt 0 -and -not @($reqs | Where-Object { "$($_.method)".ToUpperInvariant() -ne 'GET' }).Count)
    }
    $false
}

function Get-EpsCaPolicyByName {
    # 2.1.96 A-M2: the -Lookup of a CA policy create - the ONE policy with exactly this name, else $null
    param([Parameter(Mandatory)][string]$DisplayName)
    $m = @(Invoke-EpsGraph -Path 'identity/conditionalAccess/policies?$select=id,displayName,state' -All | Where-Object { "$($_.displayName)" -ceq $DisplayName })
    if ($m.Count -eq 1) { $m[0] } else { $null }
}

# ---- GROUP-LONG-NAME-1 (a customer, 2026-12-17): Microsoft Graph refuses a filter on displayName with a value of more than 120 characters
# (400 "Unsupported or invalid query filter clause"), while a group's name may have 256. A longer name is asked by its first 120
# characters and compared whole here. Every group look-up by name builds its filter with this -------------------------------------------
$script:EpsGraphNameFilterMax = 120
function Get-EpsGraphNameFilter {
    # PURE. The $filter (not URL-encoded) that finds the objects with this name; a name over the limit finds more: compare its answer whole
    param([Parameter(Mandatory)][string]$Name)
    if ($Name.Length -le $script:EpsGraphNameFilterMax) { return "displayName eq '$($Name.Replace("'", "''"))'" }
    "startswith(displayName,'$($Name.Substring(0, $script:EpsGraphNameFilterMax).Replace("'", "''"))')"
}
function Get-EpsGroupsNamed {
    # the groups with this name, whatever its length (as Graph's own eq: upper and lower case are the same). -Select must hold displayName
    param([Parameter(Mandatory)][string]$Name, [string]$Select = 'id,displayName')
    $g = @(Invoke-EpsGraph -Path "groups?`$filter=$([uri]::EscapeDataString((Get-EpsGraphNameFilter -Name $Name)))&`$select=$Select" -All)
    if ($Name.Length -gt $script:EpsGraphNameFilterMax) { $g = @($g | Where-Object { "$($_.displayName)" -ieq $Name }) }
    $g
}
function ConvertTo-EpsPlainReadError {
    # a question Graph did not understand (400) is ours, not the person's: plain words for the pages, the detail in the log
    param([string]$Text, [string]$What = 'a group')
    if ($Text -notmatch '(?i)\b400\b|query filter|BadRequest') { return $Text }
    Write-Warning "$What could not be read: $Text"
    'could not be read'
}

function Get-EpsGroupByName {
    # 2.1.96 A-M2: the -Lookup of a group create - the ONE group with exactly this name (and mail nickname when given), else $null.
    # GROUP-SAME-NAME-1: several = an error, never $null (a caller read $null as "not there" and made one more)
    param([Parameter(Mandatory)][string]$DisplayName, [string]$MailNickname)
    $m = @(Get-EpsGroupsNamed -Name $DisplayName -Select 'id,displayName,mailNickname' | Where-Object { "$($_.displayName)" -ceq $DisplayName -and (-not $MailNickname -or "$($_.mailNickname)" -ieq $MailNickname) })
    if ($m.Count -gt 1) { throw "$(Get-EpsSameNameText -Count $m.Count): $($script:EpsSameNameFix)" }
    if ($m.Count -eq 1) { $m[0] } else { $null }
}

# ---- GROUP-SAME-NAME-1 (owner 2026-12-17: "Create makes a duplicate group each time"): several groups (or administrative units)
# with one name is its own state, never "missing"; and the object id each create got is kept (eps.UplinkState 'made:...'), because
# Microsoft Entra's search by name can miss an object for a while after it is made - a read BY ID does not ----------------------
$script:EpsSameNameFix = 'keep one, delete the others in Microsoft Entra'
function Get-EpsSameNameText { param([int]$Count, [string]$Kind = 'group') "$Count $(if ($Kind -eq 'au') { 'administrative units' } else { 'groups' }) have this name" }   # PURE (the page and Get-EpsSameNameWhy read this text)

function ConvertTo-EpsSameNameRow {
    # PURE. One of the objects that share a name, as the pages show it: the object id, when it was made (UTC), its member count
    param([Parameter(Mandatory)]$Object, $Members)
    $c = $Object.createdDateTime
    $at = if ($c -is [datetime]) { $c.ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) } elseif ("$c" -match '^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})') { "$($Matches[1]) $($Matches[2])" } else { '' }
    [ordered]@{ id = "$($Object.id)"; created = $at; members = $Members }
}

function Get-EpsSameNameList {
    # PURE. "<n> groups have this name: created 2026-12-14 10:15 UTC, 0 members, id ...; ..." - enough to choose the one to keep
    param([int]$Count, [string]$Kind = 'group', [object[]]$Rows = @())
    $l = @(foreach ($x in @($Rows | Where-Object { $_ })) { (@($(if ($x.created) { "created $($x.created) UTC" }), $(if ($null -ne $x.members) { "$($x.members) member$(if ([int]$x.members -ne 1) { 's' })" }), "id $($x.id)") | Where-Object { $_ }) -join ', ' })
    "$(Get-EpsSameNameText -Count $Count -Kind $Kind)$(if ($l.Count) { ": $($l -join '; ')$(if ($Count -gt $l.Count) { "; and $($Count - $l.Count) more" })" })"
}

function Get-EpsCreateMarkName {
    # PURE. The eps.UplinkState name that keeps the last create of one group / administrative unit (the name hashed: at most 150 characters)
    param([string]$Kind = 'group', [Parameter(Mandatory)][string]$Name)
    $h = [System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Name.ToLowerInvariant()))
    "made:${Kind}:$([Convert]::ToHexString($h).Substring(0, 40).ToLowerInvariant())"
}

function Get-EpsCreateMarks {
    # ENGINE (SQL read). What the last create of each name left: name -> @{ Value ('making', the object id, or ''); Id; AgeSeconds }
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Kind = 'group', [string[]]$Names = @())
    $o = @{}; $by = @{}; foreach ($n in @($Names | Where-Object { $_ })) { $by[(Get-EpsCreateMarkName -Kind $Kind -Name $n)] = $n }
    if (-not $by.Count) { return $o }
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($by.Keys) -Compress) } -Query 'SELECT Name, Value, DATEDIFF(SECOND, UpdatedAtUtc, SYSUTCDATETIME()) AS AgeSeconds FROM eps.UplinkState WHERE Name IN (SELECT value FROM OPENJSON(@j))')) {
        $n = if ("$($r.Name)") { $by["$($r.Name)"] }; if (-not $n) { continue }
        $v = if ($r.Value -is [DBNull]) { '' } else { "$($r.Value)" }
        $o[$n] = @{ Value = $v; Id = $(if ($v -match '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$') { $v }); AgeSeconds = [int]$r.AgeSeconds }
    }
    $o
}

function Get-EpsGraphPageSize {
    # gap (4): 999 (Graph's maximum) - smaller after repeated failed runs of the job (Get-EpsShrunkSize, EPS-SqlStore)
    if (Get-Command Get-EpsShrunkSize -ErrorAction SilentlyContinue) { Get-EpsShrunkSize -Base 999 -Min 100 } else { 999 }
}

function Get-EpsUsers {
    # Every user with the given fields, 999 per page (Graph's maximum for users; smaller after repeated failed runs).
    param([Parameter(Mandatory)][string[]]$Select, [string]$Filter)
    $q = "users?`$select=$($Select -join ',')&`$top=$(Get-EpsGraphPageSize)"
    if ($Filter) { $q += "&`$filter=$([uri]::EscapeDataString($Filter))&`$count=true" }
    Invoke-EpsGraph -Path $q -All -Eventual:([bool]$Filter)
}

function Get-EpsDevices {
    param([Parameter(Mandatory)][string[]]$Select, [string]$Filter)
    $q = "devices?`$select=$($Select -join ',')&`$top=$(Get-EpsGraphPageSize)"
    if ($Filter) { $q += "&`$filter=$([uri]::EscapeDataString($Filter))&`$count=true" }
    Invoke-EpsGraph -Path $q -All -Eventual:([bool]$Filter)
}

function Get-EpsSkuPartNumbers {
    # skuId -> skuPartNumber for the tenant (one call per run; Teams_Room_Like reads it).
    $map = @{}
    foreach ($s in (Invoke-EpsGraph -Path 'subscribedSkus?$select=skuId,skuPartNumber' -All)) { $map[[string]$s.skuId] = [string]$s.skuPartNumber }
    $map
}

function Get-EpsEntraGroupMembers {
    # display name -> the set of member object ids, for exactly the groups the MemberOfGroup rules name (v1: by display
    # name, transitive members not included - v1 used Get-MgGroupMember). A name that matches no group is left out, so
    # the rule simply does not match.
    # SEC-AUDIT-1 S2: a display name is not unique - anyone allowed to create a group could create a namesake and pull its
    # members into the rule. So, with -ConnectionString, the name is PINNED to the group's object id the first time it
    # resolves to exactly one group (eps.GroupPin), and later runs read that group by id; a name that matches more than one
    # group (and has no pin) is REFUSED, and so is a pinned group that is gone. Each refusal is a note (-Notes).
    # -Refused (TRUST-1 point 3, Invardia 2026-11-12 Q2): each REFUSED name is added - its membership is UNKNOWN (the
    # MemberOfGroup condition then leaves the tag as it is), never "nobody is a member"
    # 2.1.96 (review A low): a name that matches NO group is UNAVAILABLE too (added to -Refused, so its rules leave their tags
    # as they are) and WARNED on every run - never a silent "nobody is a member". -Missing (a scope's caller): such names go
    # there instead, the caller says what a missing scope group means.
    # SUPERSEDED by 2.1.99 GROUP-MISSING-1 (owner 2026-12-07 "yes do all"): a name that matches no group = an EMPTY member set
    # (nobody is a member), still warned by name on every run; -Missing unchanged.
    # -Gone (2.1.108 GROUP-MISSING-RULE-1): each name with NO group in the tenant - never there, or its pinned group is gone -
    # is added, so the tagging run reports the rules that name it as a rule finding (eps-rule-0105, the customer fixes the
    # rule), never as a source not read (eps-src-0101). What each case means for the tags is unchanged.
    param([string[]]$GroupNames, [string]$ConnectionString, [System.Collections.Generic.List[string]]$Notes, [System.Collections.Generic.HashSet[string]]$Refused, [System.Collections.Generic.HashSet[string]]$Missing, [System.Collections.Generic.HashSet[string]]$Gone)
    $out = @{}
    $note = { param($m) if ($null -ne $Notes) { $Notes.Add($m) } else { Write-Warning $m } }
    foreach ($name in @($GroupNames | Where-Object { $_ } | Select-Object -Unique)) {
        $gid = $null
        $pin = if ($ConnectionString) { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $name } -Query "SELECT ObjectId FROM eps.GroupPin WHERE Source = 'Entra' AND Name = @n" }
        if ($pin) {
            $g = try { Invoke-EpsGraph -Path "groups/$([guid]$pin)?`$select=id,displayName" } catch { if ("$_" -match '-> 404') { $null } else { throw } }
            if (-not $g) { if ($null -eq $Gone) { & $note "group '$name': the pinned group $pin no longer exists - the rule leaves its tags as they are until its pin is cleared" }; if ($null -ne $Refused) { [void]$Refused.Add($name) }; if ($null -ne $Gone) { [void]$Gone.Add($name) }; continue }
            $gid = [string]$g.id
        } else {
            $groups = @(Get-EpsGroupsNamed -Name $name)
            if (-not $groups.Count) {
                if ($null -ne $Missing) { [void]$Missing.Add($name); continue }
                # 2.1.99 GROUP-MISSING-1 (owner 2026-12-07, internal: 3 old v1 rules on groups that do not exist held 89 tags on
                # every run): a group that does not exist has no members - KNOWN, not unknown. Nobody is a member, and the run
                # still says so by name on every run. Unknown stays for two groups with one name and a pinned group that is gone.
                # 2.1.147: a caller with -Gone names the group and its rules itself, in ONE line (Get-EpsMissingGroupLines)
                if ($null -eq $Gone) { & $note "group '$name': no group in the tenant has this name - nobody is a member, so the rules that name it do not match (create the group, or change or delete the rule)" }
                $out[$name] = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                if ($null -ne $Gone) { [void]$Gone.Add($name) }
                continue
            }
            if ($groups.Count -gt 1) { & $note "group '$name': $($groups.Count) groups have this name - refused (the rule leaves its tags as they are until one is pinned)"; if ($null -ne $Refused) { [void]$Refused.Add($name) }; continue }
            $gid = [string]$groups[0].id
            if ($ConnectionString) { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $name; o = [guid]$gid } -Query "IF NOT EXISTS (SELECT 1 FROM eps.GroupPin WHERE Source = 'Entra' AND Name = @n) INSERT INTO eps.GroupPin (Source, Name, ObjectId) VALUES ('Entra', @n, @o)" | Out-Null }
        }
        $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($m in (Invoke-EpsGraph -Path "groups/$gid/members?`$select=id&`$top=999" -All)) { [void]$set.Add([string]$m.id) }
        $out[$name] = $set
    }
    $out
}
function Set-EpsUserAttribute {
    # A cloud-only user's extensionAttribute (Graph: onPremisesExtensionAttributes). A synced user is written in AD by
    # the hybrid worker, never here (Entra refuses it for a synced user).
    param([Parameter(Mandatory)][string]$UserId, [Parameter(Mandatory)][string]$Attribute, [AllowEmptyString()][AllowNull()][string]$Value)
    $v = if ([string]::IsNullOrEmpty($Value)) { $null } else { $Value }
    [void](Invoke-EpsGraph -Method PATCH -Path "users/$UserId" -Body @{ onPremisesExtensionAttributes = @{ $Attribute = $v } })
}

function Set-EpsDeviceAttribute {
    param([Parameter(Mandatory)][string]$DeviceObjectId, [Parameter(Mandatory)][string]$Attribute, [AllowEmptyString()][AllowNull()][string]$Value)
    $v = if ([string]::IsNullOrEmpty($Value)) { $null } else { $Value }
    [void](Invoke-EpsGraph -Method PATCH -Path "devices/$DeviceObjectId" -Body @{ extensionAttributes = @{ $Attribute = $v } })
}

function Read-EpsGraphListStrict {
    # ENGINE (Graph beta, read only). 2.1.158: one list, page by page (the rule of Read-EpsTapList, EPS-AuthRegTap.ps1, which the jobs do not all
    # load): EVERY page must have its "value" list (an empty one is fine) - an answer without it is thrown, never "none". A next page is
    # followed only on Graph itself, and never twice. Graph's own errors go on as they are
    param([Parameter(Mandatory)][string]$Path)
    $items = [System.Collections.Generic.List[object]]::new(); $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal); $next = $Path
    while ($next) {
        if (-not $seen.Add($next)) { throw 'Graph gave the same page of a list twice - the list is not read' }
        $o = Invoke-EpsGraph -Path $next
        if (-not $o -or -not $o.PSObject.Properties['value'] -or $o.value -isnot [array]) { throw 'Graph answered a page without its list - the list is not read' }
        foreach ($v in $o.value) { if ($null -ne $v) { $items.Add($v) } }
        $next = "$($o.'@odata.nextLink')"
        if ($next -and $next -notmatch '^https://graph\.microsoft\.com/') { throw 'Graph gave a next page on another address - the list is not read' }
    }
    $items.ToArray()
}

function Read-EpsGraphHeldRights {
    # The Microsoft Graph application rights the service principal -ObjectId holds, by name, read strictly. Throws when any part is not read
    param([Parameter(Mandatory)][string]$ObjectId)
    $sp = @(Read-EpsGraphListStrict -Path "servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'&`$select=id,appRoles")[0]
    if (-not "$($sp.id)" -or -not @($sp.appRoles).Count) { throw 'the list of Microsoft Graph rights could not be read' }
    $byId = @{}; foreach ($r in @($sp.appRoles)) { $byId["$($r.id)"] = "$($r.value)" }
    @(Read-EpsGraphListStrict -Path "servicePrincipals/$ObjectId/appRoleAssignments" | Where-Object { "$($_.resourceId)" -eq "$($sp.id)" } | ForEach-Object { $byId["$($_.appRoleId)"] } | Where-Object { $_ })
}

# ---- 2.1.159 SHOWN-LATER-1 (owner 2026-12-19, live: 5 of 7 renamed groups were called a failure, because Microsoft still answered with the old name
# some seconds after it had accepted the new one). A write Microsoft accepted is DONE. The read after it only says whether Microsoft shows it yet: an
# old value is read again in short steps, and after the limit it is "not shown yet", never "failed". A check BEFORE a write stays strict ---------------
$script:EpsGroupReadBackWaits = @(0.5, 1, 1, 2, 2, 3, 5, 5, 5, 8, 8, 8, 8, 10.5)   # sum 67 s = the old cap (2.1.135 D10)
$script:EpsNotShownText = 'Microsoft accepted the change but has not shown it yet.'
$script:EpsNextCheckText = 'Entra Policy Suite looks again at the next check.'   # said where the next read of the groups / of Intune settles it
function Wait-EpsWriteShows {
    # ENGINE (reads only). -Read: one read (a block; an error = not shown yet); -Shown { param($x) } -> is the new value there? -> @{ Shown; Value (the last read);
    # Differs }. -StillOld { param($x) } -> is it the value from BEFORE the change? Only that is "not shown yet": after the limit anything else is a real
    # difference (Differs), which the caller says as failed with what was found
    param([Parameter(Mandatory)][scriptblock]$Read, [Parameter(Mandatory)][scriptblock]$Shown, [double[]]$Waits = @($script:EpsGroupReadBackWaits), [scriptblock]$StillOld)
    $wsTry = 0; $wsLast = $null
    while ($true) {
        try { $wsLast = & $Read; if (& $Shown $wsLast) { return @{ Shown = $true; Value = $wsLast; Differs = $false } } } catch { }
        if ($wsTry -ge @($Waits).Count) { $wsDiff = $false; if ($StillOld -and $null -ne $wsLast) { $wsDiff = try { -not (& $StillOld $wsLast) } catch { $false } }; return @{ Shown = $false; Value = $wsLast; Differs = [bool]$wsDiff } }
        Invoke-EpsReadBackPause -Seconds @($Waits)[$wsTry]; $wsTry++
    }
}
function Invoke-EpsReadBackPause {
    # 2.1.135 D10: one read-back poll's pause, in fractions of a second ($script:EpsReadBackSleep = a test's own clock; the
    # targeting jobs' whole-second $script:EpsTgtSleep is never used here - it would round 0.5 s down to nothing)
    param([double]$Seconds)
    if ($script:EpsReadBackSleep) { & $script:EpsReadBackSleep $Seconds; return }
    Start-Sleep -Milliseconds ([int][math]::Round([math]::Max(0, $Seconds) * 1000))
}
