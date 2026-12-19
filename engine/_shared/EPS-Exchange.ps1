# EntraPolicySuite -- Exchange Online through its admin REST API, no ExchangeOnlineManagement module (DESIGN §7, D6).
#   POST https://outlook.office365.com/adminapi/beta/<tenantId>/InvokeCommand
#   { "CmdletInput": { "CmdletName": "Get-Recipient", "Parameters": { "ResultSize": "Unlimited" } } }
# The reply is OData: value[] + @odata.nextLink (paging: see the note above Invoke-EpsExchangeCommand). $select on the URL trims each recipient from ~146 fields to the ones
# asked for (proven 2026-10-29 in a test tenant: 17 recipients, 3 fields, 3.7 KB, one page). Dot-source EPS-Graph.ps1
# first (Get-EpsToken, $script:EpsHttp).

Set-StrictMode -Off
$script:EpsExchangeRoot = 'https://outlook.office365.com/adminapi/beta'

# How the next page is read (researched 2.1.93, after a 400 "Invalid Operation" on page 2 at a customer install):
#  - Microsoft Learn, Exchange Online admin API (https://learn.microsoft.com/exchange/reference/admin-api-get-started):
#    "To get the next page, POST to the @odata.nextLink URL using the same headers and authentication", "Don't change
#    parameters between pages", "Always POST to the @odata.nextLink URL". (That page documents adminapi/v2.0; the beta
#    InvokeCommand endpoint pages the same way in every public sample: M365Permissions new-ExOQuery.ps1 and monkey365
#    Get-PSExoAdminApiObject.ps1 POST the nextLink unchanged with the same body and headers.)
#  - "Invalid Operation" on page 2 is Exchange's "Expired or Invalid pagination request" (Microsoft Q&A 1023619): the
#    page cookie lives on the server that answered page 1. Michev's write-ups (michev.info posts 5822 / 3883) send
#    X-AnchorMailbox and X-ResponseFormat on every page; a reader there: a fixed connection-id per run keeps the session
#    on one server and "If your X-Anchor header is invalid, pagination will not work".
#  - No public source says how %24 / %2B / the skiptoken must be encoded: the nextLink goes as the STRING Exchange gave
#    (never rebuilt through [uri] / UriBuilder), with nothing added, removed or reordered (2.1.93 drops the old
#    "$select put back" - Learn: do not change parameters between pages).
# So every page of one read sends: the same body, the same X-AnchorMailbox / X-ResponseFormat / Prefer, and ONE
# connection-id (a new GUID per read).
$script:EpsExchangePageSize = 1000

function Test-EpsExchangeAppToken {
    # PURE. Is the token an APP-ONLY token (the engine's managed identity: idtyp 'app', no upn / scp)? A person's own
    # sign-in (the setup scripts) is not. An unreadable token counts as NOT app-only (2.1.92's request shape is kept).
    param([string]$Token)
    $p = "$Token".Split('.'); if ($p.Count -lt 2) { return $false }
    $s = $p[1].Replace('-', '+').Replace('_', '/'); switch ($s.Length % 4) { 2 { $s += '==' } 3 { $s += '=' } }
    $c = try { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) | ConvertFrom-Json } catch { $null }
    if (-not $c) { return $false }
    ("$($c.idtyp)" -eq 'app') -or (-not "$($c.upn)" -and -not "$($c.scp)" -and "$($c.roles)")
}

function Get-EpsExchangeHeaders {
    # PURE but for the token. The headers of every page of one read (-ConnectionId: one GUID per read, the same on each page).
    # 2.1.93 review L (as PIM _PimMailSetup.ps1 / SI ExchangeAdminClient choose by token type): the APP anchor + connection-id +
    # page size go ONLY with an app-only token (the engine), the anchor in PIM's form (below). A person's sign-in (the setup scripts:
    # Initialize-EpsMailSender, Initialize-EpsExchangeTagRole, Grant-EpsEnginePermissions) sends only Authorization - exactly
    # the request shape of 2.1.92, which works there.
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$ConnectionId, [string]$Token)
    $h = @{ Authorization = "Bearer $Token" }
    if (Test-EpsExchangeAppToken -Token $Token) {
        # 2.1.93 review K: the anchor in PIM's form (_PimMailSetup.ps1 Get-PimExoAnchor: "what the EXO V3 module sends") -
        # the system mailbox of the tenant's INITIAL domain; when that domain cannot be read, no paging headers at all
        # (2.1.92's request shape, never a guessed anchor)
        $dom = Get-EpsExchangeInitialDomain -TenantId $TenantId
        if ($dom) {
            $h['X-ResponseFormat'] = 'json'
            $h['X-AnchorMailbox'] = "UPN:SystemMailbox{bb558c35-97f1-4cb9-8ff7-d53741dc928c}@$dom"
            $h['connection-id'] = $ConnectionId
            $h['Prefer'] = "odata.maxpagesize=$script:EpsExchangePageSize"
        }
    }
    $h
}

$script:EpsExchangeInitialDomain = @{}
function Get-EpsExchangeInitialDomain {
    # The tenant's initial domain (<name>.onmicrosoft.com), read once per process from Graph's organization (the engine holds
    # Organization.Read.All always); '' when it cannot be read - and then asked again on the next call
    param([Parameter(Mandatory)][string]$TenantId)
    if ($script:EpsExchangeInitialDomain.ContainsKey($TenantId)) { return $script:EpsExchangeInitialDomain[$TenantId] }
    # 2.1.93 reviews K + L: the Graph root is the bare host - the version comes from the ONE Graph base (GRAPH-BETA-1)
    $d = try { $o = Invoke-EpsGraph -Path 'organization?$select=verifiedDomains'; @(@($o.value)[0].verifiedDomains | Where-Object { $_.isInitial -eq $true })[0].name } catch { '' }
    if ("$d".Trim()) { $script:EpsExchangeInitialDomain[$TenantId] = "$d".Trim().ToLowerInvariant() }
    "$d".Trim().ToLowerInvariant()
}

function Invoke-EpsExchangeCommand {
    # One Exchange cmdlet over REST. -All follows every page: each page is the same POST (same body, same headers, one
    # connection-id) to the nextLink EXACTLY as Exchange gave it. Returns the items (-All) or the parsed reply.
    # -Log: one line per page (page number, items, whether a next page came) - never the token or the URL.
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$Cmdlet, [hashtable]$Parameters = @{}, [string[]]$Select, [switch]$All, [int]$MaxRetry = 6, [scriptblock]$Log = { param($l, $m) })
    $sel = if ($Select) { "`$select=$($Select -join ',')" }
    $uri = "$script:EpsExchangeRoot/$TenantId/InvokeCommand$(if ($sel) { "?$sel" })"
    $body = @{ CmdletInput = @{ CmdletName = $Cmdlet; Parameters = $Parameters } } | ConvertTo-Json -Depth 6 -Compress
    $items = [System.Collections.Generic.List[object]]::new()
    $exHost = ([uri]$uri).Host
    $connId = [guid]::NewGuid().ToString()
    # 2.1.93 review L: the headers are decided ONCE per read (every page the same anchor / connection-id / page size); only
    # the token is fetched fresh for each request (it may renew on a long read)
    $h0 = Get-EpsExchangeHeaders -TenantId $TenantId -ConnectionId $connId -Token (Get-EpsToken -Resource 'https://outlook.office365.com')
    $page = 0
    while ($uri) {
        $page++
        $try = 0
        while ($true) {
            $h = @{} + $h0; $h['Authorization'] = "Bearer $(Get-EpsToken -Resource 'https://outlook.office365.com')"
            # a Get-* cmdlet only reads: one with no answer at all is sent once more (Invoke-EpsHttpRead); a Set-* never is
            $r = try { if ($Cmdlet -like 'Get-*') { Invoke-EpsHttpRead 'POST' $uri $h $body } else { & $script:EpsHttp 'POST' $uri $h $body } }
                 catch { if (-not (Test-EpsTransportError $_)) { throw }; throw (New-EpsNoAnswerError -What "Exchange $Cmdlet" -ErrorRecord $_) }
            if ($r.Status -in 429, 503, 504 -and $try -lt $MaxRetry) {
                $try++; $wait = 0; $ra = if ($r.Headers) { $r.Headers['Retry-After'] }
                if (-not [int]::TryParse([string](@($ra)[0]), [ref]$wait)) { $wait = [math]::Min(60, [math]::Pow(2, $try)) }
                Start-Sleep -Seconds ([math]::Max(1, $wait)); continue
            }
            break
        }
        if ($r.Status -ge 400) {
            # 2.1.90 (a customer install, 2026-12-05): an error body can come back as BYTES - the run log then showed "123 34 101 ..."
            # instead of Exchange's message; decode it first
            if ($r.Body -is [byte[]]) { $r.Body = [System.Text.Encoding]::UTF8.GetString($r.Body) }
            elseif ($r.Body -is [object[]] -and @($r.Body).Count -and @($r.Body | Where-Object { -not (($_ -is [byte]) -or ($_ -is [int] -and $_ -ge 0 -and $_ -le 255)) }).Count -eq 0) { $r.Body = [System.Text.Encoding]::UTF8.GetString([byte[]]@($r.Body)) }
            $msg = try { $e = $r.Body | ConvertFrom-Json; if ($e.error.details) { ($e.error.details | ForEach-Object { $_.message }) -join '; ' } else { $e.error.message } } catch { $r.Body }
            # the page number goes in the reason (2.1.93): a failure on page 2+ is a paging fault, on page 1 the request's own
            if ($All) { & $Log 'Warning' "Exchange $Cmdlet page ${page}: refused ($($r.Status))" }
            throw "Exchange $Cmdlet -> $($r.Status)$(if ($All) { " (page $page)" }): $msg"
        }
        $obj = if ($r.Body) { $r.Body | ConvertFrom-Json -Depth 20 }
        if (-not $All) { return $obj }
        $n = 0
        foreach ($v in @($obj.value)) { if ($null -ne $v) { $items.Add($v); $n++ } }
        # 2.1.93: the nextLink as the STRING Exchange gave (no cast, no re-encoding, nothing added - see the top of this file).
        # Up to 2.1.92 a $select the nextLink lacked was put back (before 2.1.90 even next to an encoded one: 400 "Query
        # option '$select' was specified more than once"); Learn: never change parameters between pages - so no more
        $uri = [string]$obj.'@odata.nextLink'
        & $Log 'Info' "Exchange $Cmdlet page ${page}: $n item(s), next page: $(if ($uri) { 'yes' } else { 'no' })"
        if ($uri -and ([uri]$uri).Host -ne $exHost) { throw "Exchange returned a next page on another host ($(([uri]$uri).Host)) - refused" }   # SEC-AUDIT-1 S10 (the cast only READS the host)
    }
    # the items, one by one (", $items" made "-All | Where-Object" see ONE object: the list; "@(...)[0]" the whole list)
    $items.ToArray()
}

function Set-EpsExchangeCustomAttribute {
    # v1's fallback, over REST: a mail-enabled user's extensionAttributeN IS Exchange's CustomAttributeN, and Entra
    # refuses the write through Graph for it - so it is set in Exchange (Set-Mailbox for a mailbox, Set-MailUser for a
    # mail user), which syncs it back to Entra. A cleared value is sent as null.
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$ObjectId, [Parameter(Mandatory)][string]$RecipientTypeDetails,
          [Parameter(Mandatory)][ValidatePattern('^extensionAttribute([1-9]|1[0-5])$')][string]$Attribute, [AllowEmptyString()][AllowNull()][string]$Value)
    $cmdlet = if ($RecipientTypeDetails -like '*MailUser') { 'Set-MailUser' } elseif ($RecipientTypeDetails -like '*Mailbox') { 'Set-Mailbox' }
              else { throw "Exchange recipient type '$RecipientTypeDetails' has no custom attributes the engine writes" }
    $n = $Attribute -replace '^extensionAttribute', 'CustomAttribute'
    $v = if ([string]::IsNullOrEmpty($Value)) { $null } else { $Value }
    [void](Invoke-EpsExchangeCommand -TenantId $TenantId -Cmdlet $cmdlet -Parameters @{ Identity = $ObjectId; $n = $v })
    $cmdlet
}

function Get-EpsExchangeRecipients {
    # Entra object id -> RecipientTypeDetails for every recipient, in one pass per run (the Mailbox_* condition
    # modules read it). Recipients without an Entra object (e.g. the DiscoveryMailbox) are left out. A page that fails
    # throws (no partial map is ever returned: an incomplete list must never decide a Mailbox_* condition).
    param([Parameter(Mandatory)][string]$TenantId, [scriptblock]$Log = { param($l, $m) })
    $map = @{}
    foreach ($r in (Invoke-EpsExchangeCommand -TenantId $TenantId -Cmdlet 'Get-Recipient' -Parameters @{ ResultSize = 'Unlimited' } -Select 'ExternalDirectoryObjectId', 'RecipientTypeDetails' -All -Log $Log)) {
        $id = [string]$r.ExternalDirectoryObjectId
        if ($id) { $map[$id] = [string]$r.RecipientTypeDetails }
    }
    $map
}
