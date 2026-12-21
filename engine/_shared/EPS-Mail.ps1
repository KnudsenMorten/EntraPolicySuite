# EntraPolicySuite -- mail (framework MAIL-1 / MAIL-3, one place for every mail the product sends).
#   MAIL-1: a shared mailbox (no licence); the product's OWN managed identity sends with Graph app-only
#           POST /users/<mailbox>/sendMail; the right is Exchange RBAC 'Application Mail.Send' scoped to that ONE
#           mailbox (Initialize-EpsMailSender.ps1) - never a tenant-wide Mail.Send consent.
#   MAIL-3 + MAIL-ENV (12.11a): subject  [<KIND>] <environment> - <severity word if relevant> <what happened> [Entra Policy Suite], max 120 characters,
#           only <what happened> is shortened; every mail names its environment in the footer (name, tenant, product,
#           version).
# Settings: Mail.Mode (none | sharedMailbox; default none), Mail.Sender (the mailbox's UPN or id), Mail.Recipients
# (a JSON array), Platform.EnvironmentName. Dot-source EPS-SqlStore and EPS-Graph first.

Set-StrictMode -Off
$script:EpsProductName = 'Entra Policy Suite'
# BRAND-3: the mail header's logo (reversed, on brand-ink) - Invardia's brand page, https only, no tracking parameter
$script:EpsMailLogoUrl = 'https://invardia.com/brand/Invardia-EntraPolicySuite-logo/horizontal/invardia-entrapolicysuite-horizontal-reversed-512w.png'

function New-EpsMailSubject {
    # MAIL-3. -Severity: Failed | Warning | 'Action needed' | '' (none on a normal mail).
    param([Parameter(Mandatory)][string]$Environment, [Parameter(Mandatory)][string]$What, [ValidateSet('', 'Failed', 'Warning', 'Action needed')][string]$Severity = '', [string]$Ticket)
    # MAIL-ENV (framework 12.11a, owner 2026-11-12 "What eng is this"): the ENVIRONMENT first - its label ("[PROD] internal",
    # Get-EpsMailEnvironmentLabel), then " - ", the severity and what happened: "[PROD] internal - Warning: ... [Entra Policy Suite]"
    $head = "$("$Environment".Trim()) - " + $(if ($Severity) { "$Severity`: " } else { '' })
    $tail = $(if ($Ticket) { " [$Ticket]" } else { '' }) + " [$script:EpsProductName]"
    $room = 120 - $head.Length - $tail.Length
    $w = if ($What.Length -gt $room) { $What.Substring(0, [math]::Max(0, $room - 3)) + '...' } else { $What }
    "$head$w$tail"
}

function ConvertTo-EpsHtml([string]$s) { [Net.WebUtility]::HtmlEncode($s) }

function Get-EpsMailLink {
    # MAIL-2 item 1: a STABLE deep link to one page of the web app (its #page route), never a session URL. '' when the
    # install has no web address (the install sets EPS_WEB_URL on every job) or the page id is not a plain id.
    param([string]$WebUrl = $env:EPS_WEB_URL, [string]$Page = '')
    # MAIL-LINK-1 (2.1.108, owner ticket "Add link to open result in the mail"): only the support link and
    # update jobs carry EPS_WEB_URL; every other job (CA analyzer, identity report, tagging, the tick) uses the address
    # those jobs stored (Get-EpsMailWebUrl, read by Get-EpsMailConfig). Unknown = no link, never a guess.
    if (-not "$WebUrl") { $WebUrl = "$script:EpsMailWebUrl" }
    if ("$WebUrl" -notmatch '^https://[A-Za-z0-9.-]+(:\d+)?/?$') { return '' }
    $u = "$WebUrl".TrimEnd('/') + '/'
    if ($Page -and $Page -match '^[a-z]+(/[A-Za-z0-9._-]+)?$') { $u += "#$Page" }
    $u
}

$script:EpsMailWebUrl = $null
function Get-EpsMailWebUrl {
    # MAIL-LINK-1: the web app's address for mail links - this job's EPS_WEB_URL, else the one the support link / update job
    # stored (eps.UplinkState 'web.url', Save-EpsMailWebUrl); '' when neither is a plain https address. Never throws.
    param([string]$ConnectionString, [string]$WebUrl = $env:EPS_WEB_URL)
    $rx = '^https://[A-Za-z0-9.-]+(:\d+)?/?$'
    if ("$WebUrl" -match $rx) { return "$WebUrl" }
    if (-not $ConnectionString) { return '' }
    try {
        $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = 'web.url'"
        if ($null -ne $v -and $v -isnot [DBNull] -and "$v" -match $rx) { return "$v" }
    } catch { }
    ''
}

function Save-EpsMailWebUrl {
    # MAIL-LINK-1: a job that carries EPS_WEB_URL (support link, update) keeps it in eps.UplinkState 'web.url' for the jobs
    # that do not; written only when it changed. Never throws.
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$WebUrl = $env:EPS_WEB_URL)
    if ("$WebUrl" -notmatch '^https://[A-Za-z0-9.-]+(:\d+)?/?$') { return }
    try {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = "$WebUrl" } -Query "MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT N'web.url' AS Name) AS s ON t.Name = s.Name WHEN MATCHED AND (t.Value IS NULL OR t.Value <> @v) THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'web.url', @v);")
    } catch { }
}

# ---- 2.1.122 UPLINK-CAUSES (Invardia, one way for all products; the owner's wording 2026-10-16, as SI's
# SI-InvardiaPortalLink.ps1): the customer's failure / incident mails end with ONE line to the install's page in the Invardia
# portal. The environment id is the one Invardia names for this install: the newest eps.SupportEvent row that carries it (the
# engine reads that table; eps.SupportQueryInstall is no product role's - 2.1.122). Not known = no line - never a broken or a
# start-page link.
$script:EpsInvardiaPortalUrlFormat = 'https://portal.invardia.com/#/environments/{0}'
$script:EpsInvardiaPortalText = 'See details and history:'

function Get-EpsInvardiaPortalUrl {
    # PURE. The install's page in the Invardia portal; '' when the id is not a GUID.
    param([AllowNull()][AllowEmptyString()][string]$EnvironmentId)
    $id = "$EnvironmentId".Trim().ToLowerInvariant()
    if ($id -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { return '' }
    $script:EpsInvardiaPortalUrlFormat -f $id
}

function Get-EpsInvardiaPortalLine {
    # PURE. The ONE line, as text: "See details and history: https://portal.invardia.com/#/environments/<id>"; '' when the id is
    # not known (not a GUID).
    param([AllowNull()][AllowEmptyString()][string]$EnvironmentId)
    $u = Get-EpsInvardiaPortalUrl -EnvironmentId $EnvironmentId
    if (-not $u) { return '' }
    "$script:EpsInvardiaPortalText $u"
}

function Get-EpsInvardiaEnvironmentId {
    # The environment id Invardia names for this install (lower-case GUID), '' when not known. Never throws.
    param([string]$ConnectionString)
    if (-not $ConnectionString) { return '' }
    $rx = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    foreach ($q in @("IF OBJECT_ID(N'eps.SupportEvent') IS NOT NULL SELECT TOP (1) LOWER(CONVERT(nvarchar(36), EnvironmentId)) FROM eps.SupportEvent WHERE EnvironmentId IS NOT NULL ORDER BY SupportEventId DESC")) {
        try { $v = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $q)".Trim().ToLowerInvariant(); if ($v -match $rx) { return $v } } catch { }
    }
    ''
}

function New-EpsMailBody {
    # The calm format (framework 12.11): a summary, the facts, what to do, the details - and the footer that names the
    # environment (MAIL-1 "every mail names its environment"). MAIL-2 (framework 12.11 items 1, 4, 7): the product's
    # wordmark on the BRAND-2 header, ONE blue button that deep-links to the page the mail is about (-ButtonText +
    # -ButtonPage, a #page route of the web app) and a plain link to the product's home in the footer.
    param([Parameter(Mandatory)][string]$Summary, [object[]]$Rows = @(), [string[]]$Columns = @(), [string]$WhatToDo,
          [Parameter(Mandatory)][hashtable]$Footer, [string]$ButtonText, [string]$ButtonPage, [string]$WebUrl = $env:EPS_WEB_URL,
          [string]$SummaryHtml)
    if (Get-Command ConvertTo-EpsPlainWho -ErrorAction SilentlyContinue) { $Summary = ConvertTo-EpsPlainWho $Summary }   # 2.1.147: no internal note in a mail
    $sb = [Text.StringBuilder]::new()
    # MAIL-UTF8-1 (2.1.89): the HTML declares UTF-8 (the body goes as UTF-8 bytes with charset=utf-8, EPS-Graph)
    [void]$sb.Append("<html><head><meta http-equiv=""Content-Type"" content=""text/html; charset=utf-8""><meta charset=""utf-8""></head><body style=""font-family:Segoe UI,Arial,sans-serif;font-size:14px;color:#1b1b1b"">")
    # BRAND-2.1 + BRAND-3 (owner via Invardia 2026-11-08): the brand-ink header with the Invardia Entra Policy Suite logo
    # (reversed, served by invardia.com/brand) and the 1 px brand-blue line under it. Mail clients block images by default,
    # so the product name is the image's alt text, in brand-wordmark - a blocked image still reads "Entra Policy Suite".
    [void]$sb.Append("<div style=""background:#0B1633;border-bottom:1px solid #1B4FE4;padding:10px 16px""><img src=""$script:EpsMailLogoUrl"" alt=""$script:EpsProductName"" height=""32"" style=""display:block;height:32px;width:auto;border:0;color:#9FC3FF;font-size:18px;font-weight:600""></div>")
    # MAIL-ENV (framework 12.11a): the FIRST line names the environment and the tenant (display name + id) - every mail
    # WIZARD-1 v2 option A (Invardia 2026-12-10, "take the safer side"): a mail to a recipient WITHOUT a role (a mail-enabled group
    # or an outside address, notification-only alerts) carries no tenant id - the caller leaves Footer.TenantId empty; the
    # environment and the tenant's display name stay. An empty id is never shown as "()".
    $tidTxt = if ("$($Footer.TenantId)".Trim()) { " ($(ConvertTo-EpsHtml $Footer.TenantId))" } else { '' }
    [void]$sb.Append("<p style=""font-size:12px;color:#444;margin:12px 0 4px""><b>$(ConvertTo-EpsHtml $Footer.Environment)</b>$(if ("$($Footer.TenantName)$($Footer.TenantId)".Trim()) { " &middot; tenant $(ConvertTo-EpsHtml $(if ("$($Footer.TenantName)".Trim()) { $Footer.TenantName } else { '(name not known)' }))$tidTxt" })</p>")
    [void]$sb.Append("<p>$(ConvertTo-EpsHtml $Summary)</p>")
    # -SummaryHtml: markup the CALLER built and encoded (e.g. a list); never a value from outside unencoded
    if ($SummaryHtml) { [void]$sb.Append($SummaryHtml) }
    if ($Rows.Count -and $Columns.Count) {
        [void]$sb.Append('<table style="border-collapse:collapse;font-size:13px"><tr>')
        foreach ($c in $Columns) { [void]$sb.Append("<th style=""text-align:left;border-bottom:1px solid #ccc;padding:4px 10px"">$(ConvertTo-EpsHtml $c)</th>") }
        [void]$sb.Append('</tr>')
        foreach ($r in $Rows) {
            [void]$sb.Append('<tr>')
            foreach ($c in $Columns) { [void]$sb.Append("<td style=""border-bottom:1px solid #eee;padding:4px 10px"">$(ConvertTo-EpsHtml ([string]$r.$c))</td>") }
            [void]$sb.Append('</tr>')
        }
        [void]$sb.Append('</table>')
    }
    if ($WhatToDo) { [void]$sb.Append("<p><b>What to do:</b> $(ConvertTo-EpsHtml $WhatToDo)</p>") }
    $link = Get-EpsMailLink -WebUrl $WebUrl -Page $ButtonPage
    if ($link -and $ButtonText) {
        # a table-cell button: Outlook draws a padded <a> without its background
        [void]$sb.Append("<table role=""presentation"" style=""border-collapse:collapse;margin:16px 0""><tr><td style=""background:#1B4FE4;border-radius:6px""><a href=""$(ConvertTo-EpsHtml $link)"" style=""display:inline-block;padding:10px 18px;color:#ffffff;font-weight:600;text-decoration:none"">$(ConvertTo-EpsHtml $ButtonText)</a></td></tr></table>")
        # MAIL-LINK-1: the same address as a plain line too (a client that hides the button still shows it)
        [void]$sb.Append("<p style=""font-size:13px"">Open in the web app: <a href=""$(ConvertTo-EpsHtml $link)"" style=""color:#0969da"">$(ConvertTo-EpsHtml $link)</a></p>")
    }
    [void]$sb.Append("<hr style=""border:0;border-top:1px solid #ddd""><p style=""font-size:12px;color:#666"">")
    [void]$sb.Append("Environment: $(ConvertTo-EpsHtml $Footer.Environment) &middot; tenant $(ConvertTo-EpsHtml $Footer.TenantName)$tidTxt &middot; $script:EpsProductName $(ConvertTo-EpsHtml $Footer.Version)")
    $homeLink = Get-EpsMailLink -WebUrl $WebUrl
    if ($homeLink) { [void]$sb.Append(" &middot; <a href=""$(ConvertTo-EpsHtml $homeLink)"" style=""color:#0969da"">$(ConvertTo-EpsHtml $homeLink)</a>") }
    [void]$sb.Append('</p>')
    # 2.1.122 UPLINK-CAUSES (Invardia, the owner's wording 2026-10-16): a failure / incident mail ENDS with the install's page in
    # the Invardia portal - only when its caller sets Footer.PortalEnvironmentId and the id is known (a GUID); else no line
    $portal = Get-EpsInvardiaPortalLine -EnvironmentId "$($Footer.PortalEnvironmentId)"
    if ($portal) {
        $pu = Get-EpsInvardiaPortalUrl -EnvironmentId "$($Footer.PortalEnvironmentId)"
        [void]$sb.Append("<p data-eps-portal-link=""1"" style=""font-size:13px"">$(ConvertTo-EpsHtml $script:EpsInvardiaPortalText) <a href=""$(ConvertTo-EpsHtml $pu)"" style=""color:#0969da"">$(ConvertTo-EpsHtml $pu)</a></p>")
    }
    [void]$sb.Append('</body></html>')
    $sb.ToString()
}

function Get-EpsEnvironmentName {
    <#
      In EPS-Mail (loaded by the engine and the web app - both may read eps.Setting + eps.UplinkState; the hybrid
      worker never loads it). NAM-02 (framework alignment, Invardia 2026-11-03: Invardia is master of the environment name): the name every page
      header, alert mail and heartbeat uses. Invardia's displayName (GET /api/enrollments/environment, kept by the uplink
      in eps.UplinkState 'environment' - the last good answer, so it holds offline) wins; an install Invardia does not know
      (no install key) falls back to the local setting Platform.EnvironmentName, then to -Default. Never throws.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Default = '')
    try {
        $j = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = 'environment'"
        if ($null -ne $j -and $j -isnot [DBNull] -and "$j".Trim()) { $e = "$j" | ConvertFrom-Json; if ("$($e.displayName)".Trim()) { return "$($e.displayName)".Trim() } }
    } catch { }
    try {
        $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.Setting WHERE Name = 'Platform.EnvironmentName'"
        if ($null -ne $v -and $v -isnot [DBNull] -and "$v".Trim()) { return "$v".Trim() }
    } catch { }
    $Default
}

function Get-EpsMailEnvironmentLabel {
    <#
      MAIL-ENV (framework 12.11a, corrected 2026-11-12 00:42Z - owner: "In the mail I see only prod and not <handle>"):
      the environment as every mail names it - "[<KIND>] <handle>", the display name after it only when it says more
      ("[PROD] internal (Production)"). Handle, display name and kind are Invardia's (eps.UplinkState 'environment', the
      last good answer of GET /api/enrollments/environment); an install without a key (Community without the yes) has no
      record and uses its own name (Get-EpsEnvironmentName). Only THIS install's names. Never throws.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Default = '')
    $rec = $null
    try {
        $j = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = 'environment'"
        if ($null -ne $j -and $j -isnot [DBNull] -and "$j".Trim()) { $rec = "$j" | ConvertFrom-Json }
    } catch { }
    $local = if ($rec) { '' } else { Get-EpsEnvironmentName -ConnectionString $ConnectionString -Default $Default }
    ConvertTo-EpsMailEnvironmentLabel -Handle "$($rec.handle)" -DisplayName "$($rec.displayName)" -Kind "$($rec.kind)" -LocalName $local -Default $Default
}

function ConvertTo-EpsMailEnvironmentLabel {
    # PURE. MAIL-ENV: "[<KIND>] <handle>" + " (<display name>)" only when the display name differs from the handle and is
    # not just the kind ("PROD" says nothing). No handle: the display name; no Invardia record: the local name.
    param([string]$Handle, [string]$DisplayName, [string]$Kind, [string]$LocalName, [string]$Default = '')
    $tag = ConvertTo-EpsMailKindTag -Kind $Kind
    $h = "$Handle".Trim(); $d = "$DisplayName".Trim()
    $name = if ($h) { $h } elseif ($d) { $d } elseif ("$LocalName".Trim()) { "$LocalName".Trim() } else { $Default }
    $extra = if ($h -and $d -and $d -ine $h -and $d -ine $tag -and $d -ine "[$tag]" -and $d -ine "$Kind".Trim()) { " ($d)" } else { '' }
    $lab = "$name$extra"
    if ($tag -and $lab -notlike "[$tag]*") { "[$tag] $lab" } else { $lab }
}
function ConvertTo-EpsMailKindTag {
    # PURE. Invardia's environment kind -> the subject tag: prod / production -> PROD, test -> TEST, dev / development -> DEV,
    # demo -> DEMO; another plain word (2-12 letters) in capitals; anything else none.
    param([string]$Kind)
    $k = "$Kind".Trim().ToLowerInvariant()
    switch -Regex ($k) {
        '^(prod|production)$' { return 'PROD' }
        '^(dev|development)$' { return 'DEV' }
        '^[a-z]{2,12}$'       { return $k.ToUpperInvariant() }
        default               { return '' }
    }
}

$script:EpsMailTenantName = $null
function Get-EpsMailTenantName {
    # MAIL-ENV: the tenant's display name for the body - the setting Platform.TenantName, else the directory's own name
    # (Graph /organization, read once per process); '' when neither can be read. Never throws.
    param([string]$Setting)
    if ("$Setting".Trim()) { return "$Setting".Trim() }
    if ($null -ne $script:EpsMailTenantName) { return $script:EpsMailTenantName }
    $script:EpsMailTenantName = ''
    try { $o = Invoke-EpsGraph -Path 'organization?$select=displayName'; $v = @($o.value)[0].displayName; if ("$v".Trim()) { $script:EpsMailTenantName = "$v".Trim() } } catch { }
    $script:EpsMailTenantName
}

$script:EpsTenantVerifiedDomains = $null
function Get-EpsTenantVerifiedDomains {
    # MAIL-TENANT-1 (2.1.74, review tools-pro-2 #12): the tenant's own verified domains, lower case - Graph GET /organization
    # verifiedDomains (the same read and right as the tenant name above: Organization.Read.All, granted always). Read once
    # per process (only a good answer is kept); @() when it cannot be read. Never throws.
    if ($null -ne $script:EpsTenantVerifiedDomains) { return @($script:EpsTenantVerifiedDomains) }
    try {
        $o = Invoke-EpsGraph -Path 'organization?$select=verifiedDomains'
        $d = @(@(@($o.value)[0].verifiedDomains) | ForEach-Object { "$($_.name)".Trim().TrimEnd('.').ToLowerInvariant() } | Where-Object { $_ })
        if ($d.Count) { $script:EpsTenantVerifiedDomains = $d }
        return $d
    } catch { return @() }
}

function Test-EpsMailAddressInDomains {
    # PURE. MAIL-TENANT-1: $true when -Address is one mailbox address (local@domain) whose domain IS one of -Domains (case
    # does not matter; exact - Entra lists each verified subdomain itself, so a look-alike or a subdomain of a verified
    # domain outside the verified list is outside).
    param([AllowEmptyString()][string]$Address, [string[]]$Domains = @())
    $a = "$Address".Trim()
    if ($a -notmatch '^[^@\s<>,;]+@([^@\s<>,;]+)$') { return $false }
    $dom = $Matches[1].TrimEnd('.').ToLowerInvariant()
    [bool](@($Domains | Where-Object { "$_".Trim().TrimEnd('.').ToLowerInvariant() -eq $dom }).Count)
}

function Resolve-EpsMailFrom {
    <#
      PURE. ONE-SENDER-1 A1 (framework, agreed 2026-11-26): an update never switches an install to an unproven From.
      SMTP mode: Mail.SmtpFrom is the From the relay has already accepted (the proven From). While it holds a value that
      differs from Mail.Sender, it STAYS the From and the two keys are DRIFT (@{ Sender; ProvenFrom }); Mail.Sender becomes
      the From when its test mail passes (Send-EpsTestMail, which then clears Mail.SmtpFrom). Mail.SmtpFrom empty or equal
      to Mail.Sender: From = Mail.Sender, no drift. Graph (sharedMailbox) mode: Mail.SmtpFrom is an SMTP-only key and has
      no meaning there - From = Mail.Sender, no drift. Returns @{ From; Drift } (Drift $null = none).
    #>
    param([string]$Mode, [string]$Sender, [string]$SmtpFrom)
    $s = "$Sender".Trim(); $p = "$SmtpFrom".Trim()
    if ($Mode -eq 'smtp' -and $p -and $p -ne $s) { return [pscustomobject]@{ From = $p; Drift = [ordered]@{ Sender = $s; ProvenFrom = $p } } }
    [pscustomobject]@{ From = $s; Drift = $null }
}

function Get-EpsMailConfig {
    param([Parameter(Mandatory)][string]$ConnectionString)
    $g = { param($n, $d) $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $n } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n'; if ($null -eq $v -or "$v" -eq '') { $d } else { [string]$v } }
    $rcpt = & $g 'Mail.Recipients' '[]'
    $mode = & $g 'Mail.Mode' 'none'; $snd = & $g 'Mail.Sender' ''
    # ONE-SENDER-1 A1: the From an SMTP send uses - the relay's proven From (Mail.SmtpFrom) while it differs from Mail.Sender
    $sel = Resolve-EpsMailFrom -Mode $mode -Sender $snd -SmtpFrom (& $g 'Mail.SmtpFrom' '')
    # MAIL-LINK-1: every mail built after this read links to the web app (Get-EpsMailLink), also from a job without EPS_WEB_URL
    $script:EpsMailWebUrl = Get-EpsMailWebUrl -ConnectionString $ConnectionString
    [pscustomobject]@{
        WebUrl = $script:EpsMailWebUrl
        # ONE-SENDER-1 A (framework, 2026-11-25): Mail.Sender is the one sender key in both modes; A1 (2026-11-26): through
        # the SMTP relay the From is FromAddress (Resolve-EpsMailFrom) - Sender keeps its meaning for the Graph probe
        Mode = $mode; Sender = $snd; ProbeMailbox = & $g 'Mail.ProbeMailbox' ''
        FromAddress = $sel.From; Drift = $sel.Drift
        # V1-PARITY P12: v1's SMTP relay (its $global:SMTPserver / SMTPPort / SMTP_UseSSL / SMTPUser); the password, when
        # the relay needs one, is a Key Vault secret the engine reads at send time - never a value in SQL. The relay's
        # SIGN-IN user name (Mail.SmtpUser) is a credential, never a From (Invardia 2026-11-25)
        SmtpServer = & $g 'Mail.SmtpServer' ''; SmtpPort = [int](& $g 'Mail.SmtpPort' '25'); SmtpUseTls = ((& $g 'Mail.SmtpUseTls' 'true') -eq 'true')
        SmtpUser = & $g 'Mail.SmtpUser' ''; SmtpCredentialSecret = & $g 'Mail.SmtpCredentialSecret' ''
        Recipients = @(try { $rcpt | ConvertFrom-Json } catch { @() }) | Where-Object { $_ }
        Environment = (Get-EpsMailEnvironmentLabel -ConnectionString $ConnectionString -Default $(if ($env:EPS_TENANT_ID) { "tenant $($env:EPS_TENANT_ID)" } else { 'Entra Policy Suite' }))
        TenantId = $env:EPS_TENANT_ID; TenantName = (Get-EpsMailTenantName -Setting (& $g 'Platform.TenantName' ''))
        ConnectionString = $ConnectionString   # the send right's check before the first send records its result here
        # 2.1.119 BRAND-2.10 (mails name the install's time zone, never bare UTC): the zone of Settings > General
        TimeZone = (& $g 'Platform.TimeZone' 'UTC')
        # 2.1.119 MAIL-2 point 2: the per-recipient Notifications settings, read at send time (none = the mails as before)
        RecipientPrefs = (Get-EpsMailRecipientPrefs -ConnectionString $ConnectionString)
        # 2.1.122 UPLINK-CAUSES: the environment id Invardia names for this install ('' = not known) - the failure / incident
        # mails end with its portal line (Footer.PortalEnvironmentId)
        InvardiaEnvironmentId = (Get-EpsInvardiaEnvironmentId -ConnectionString $ConnectionString)
    }
}

# ==== 2.1.119 MAIL-2 points 1 + 2 (framework 12.11, Invardia 2026-12-11): per-recipient notifications ======================
# Each recipient (by mail address) may have: an AUDIENCE - the page the mail's blue button opens (SOC analyst, posture,
# manager; none = the page the mail is about, as before), mail types switched off, and a severity floor for alerts. Kept in
# eps.MailRecipientPref (Administration > Alerts & reports > Notifications; the engine writes it from an Admin's signed
# request). NO row, or a row with every value at its default, = the mail exactly as before. Security alerts that must reach
# the people they are addressed to (a HIGH tamper value, a missing break-glass exclusion) are never held back by it.
$script:EpsMailAudiences = [ordered]@{
    # 2.1.119 fix round (IT-admin walk-through): the label is the PAGE the button opens, never a role name; keys unchanged
    soc     = @{ Label = 'Tamper Detection'; Page = 'tamper'; Button = 'Open Tamper Detection'; What = 'alerts and tamper detections' }
    posture = @{ Label = 'Identity Gaps'; Page = 'identity'; Button = 'Open Identity Gaps'; What = 'identity gaps and exposure' }
    manager = @{ Label = 'Home'; Page = 'overview'; Button = 'Open Home'; What = 'the overview: what needs attention' }
}
$script:EpsMailPinnedAlerts = @('eps.tamper.high', 'eps.ca.breakglass-exclusion-missing')
# 2.1.120 (Invardia 12.32 L2): "cannot be switched off on this page" - never a promise that a mail always arrives
# (2.1.142 MAIL-2: + the break-glass account change mail, now that every mail follows the page; was: 'Two security alerts cannot
# be switched off ... and a Conditional Access policy that does not exclude the break-glass accounts.')
$script:EpsMailPinnedText = 'Four security mails cannot be switched off on this page or held back by a severity floor here - they go to the people their mail is addressed to: a watched tag changed to a HIGH value outside Entra Policy Suite (Tamper Detection), a Conditional Access policy that does not exclude the break-glass accounts, a break-glass account that is deleted or disabled in Entra, and a change of which account is a break-glass account.'
$script:EpsMailFloors = [ordered]@{ '' = 'Every alert'; warning = 'Warnings and critical'; critical = 'Critical only' }
$script:EpsMailSevRank = @{ info = 0; warning = 1; critical = 2 }

function Get-EpsMailPrefTypes {
    # PURE. The mail types a recipient can switch on / off: reports ("Mail this"), each alert kind, the Get Started reminder
    $t = [ordered]@{ report = 'Reports ("Mail this")' }
    foreach ($k in $script:EpsAlertKinds.Keys) { $t[$k] = "$($script:EpsAlertKinds[$k].Label)" }
    $t['getstarted'] = 'Get Started not completed'
    $t
}

function ConvertFrom-EpsMailPrefRow {
    # PURE. One stored row -> @{ Audience (a known one or ''); Off (known types, lower case); Floor ('' | warning | critical) }
    param($Row)
    $aud = "$($Row.Audience)".Trim().ToLowerInvariant(); if (-not $script:EpsMailAudiences.Contains($aud)) { $aud = '' }
    $offT = @(@(try { if ("$($Row.OffTypes)".Trim()) { "$($Row.OffTypes)" | ConvertFrom-Json } } catch { @() }) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
    $flr = "$($Row.SeverityFloor)".Trim().ToLowerInvariant(); if ($flr -notin 'warning', 'critical') { $flr = '' }
    @{ Audience = $aud; Off = $offT; Floor = $flr }
}

function Get-EpsMailRecipientPrefs {
    # The stored notification settings: lower-case address -> ConvertFrom-EpsMailPrefRow. Never throws: a store that cannot
    # be read = no settings = every mail exactly as before (a preference never stops a mail it cannot read).
    param([Parameter(Mandatory)][string]$ConnectionString)
    $out = @{}
    try {
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Recipient, Audience, OffTypes, SeverityFloor FROM eps.MailRecipientPref')) {
            if ($r -and "$($r.Recipient)".Trim()) { $out["$($r.Recipient)".Trim().ToLowerInvariant()] = ConvertFrom-EpsMailPrefRow $r }
        }
    } catch { }
    $out
}

function Split-EpsMailRecipients {
    <#
      PURE. MAIL-2 point 2 at send time: the recipients of ONE mail -> who still gets it, grouped by the page their button
      opens. -Type: report | an alert kind | getstarted; -Severity / -AlertId for an alert. A recipient whose settings switch
      -Type off, or whose severity floor is above -Severity, is left out (Dropped) - except for a pinned security alert
      ($script:EpsMailPinnedAlerts), which reaches everyone it is addressed to. -> @{ Groups = @(@{ Audience; To }) in the
      order first met ('' = the mail's own page); Dropped = @(addresses) }. No settings = ONE group, every recipient, in order.
    #>
    param([object[]]$To = @(), [System.Collections.IDictionary]$Prefs, [string]$Type, [string]$Severity = '', [string]$AlertId = '', [switch]$Pinned)
    # 2.1.142: -Pinned = a security mail that reaches everyone it is addressed to (only the button follows the audience)
    $pinned = [bool]($Pinned -or ("$AlertId" -and $script:EpsMailPinnedAlerts -contains "$AlertId".ToLowerInvariant()))
    $grp = [ordered]@{}; $drop = [System.Collections.Generic.List[string]]::new()
    $tp = "$Type".ToLowerInvariant(); $sv = "$Severity".Trim().ToLowerInvariant()
    foreach ($t in @($To)) {
        if (-not "$t".Trim()) { continue }
        $p = if ($Prefs -and $Prefs.Count) { $Prefs["$t".Trim().ToLowerInvariant()] } else { $null }
        $aud = ''
        if ($p) {
            if (-not $pinned) {
                if (@($p.Off) -contains $tp) { $drop.Add("$t"); continue }
                if ($sv -and $p.Floor -and [int]$script:EpsMailSevRank[$sv] -lt [int]$script:EpsMailSevRank["$($p.Floor)"]) { $drop.Add("$t"); continue }
            }
            if ($script:EpsMailAudiences.Contains("$($p.Audience)")) { $aud = "$($p.Audience)" }
        }
        if (-not $grp.Contains($aud)) { $grp[$aud] = [System.Collections.Generic.List[object]]::new() }
        $grp[$aud].Add($t)
    }
    @{ Groups = @(foreach ($k in $grp.Keys) { @{ Audience = "$k"; To = @($grp[$k]) } }); Dropped = @($drop) }
}

function Get-EpsMailAudienceButton {
    # PURE. MAIL-2 point 1: the blue button of an audience -> @{ Text; Page }; $null for none (the mail keeps its own button)
    param([string]$Audience)
    if (-not "$Audience" -or -not $script:EpsMailAudiences.Contains("$Audience")) { return $null }
    @{ Text = "$($script:EpsMailAudiences["$Audience"].Button)"; Page = "$($script:EpsMailAudiences["$Audience"].Page)" }
}

function Set-EpsMailAudienceButton {
    <# PURE. 2.1.142 MAIL-2 point 1 for EVERY mail of the product: a mail body made by New-EpsMailBody -> the same body with ITS
       blue button (and the plain "Open in the web app" line under it) leading to the page of the recipient's audience
       (Get-EpsMailAudienceButton); a mail with no button gets the audience's button before its footer. No audience, no known
       web address, or not a New-EpsMailBody body = the body unchanged. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Html, [string]$Audience, [string]$WebUrl = $env:EPS_WEB_URL)
    $b = Get-EpsMailAudienceButton -Audience $Audience
    if (-not $b) { return $Html }
    $link = Get-EpsMailLink -WebUrl $WebUrl -Page "$($b.Page)"
    if (-not $link) { return $Html }
    $hl = ConvertTo-EpsHtml $link; $ht = ConvertTo-EpsHtml "$($b.Text)"
    $btnRx = '(<td style="background:#1B4FE4;border-radius:6px"><a href=")[^"]*(" style="display:inline-block;padding:10px 18px;color:#ffffff;font-weight:600;text-decoration:none">)[^<]*(</a>)'
    $lineRx = '(<p style="font-size:13px">Open in the web app: <a href=")[^"]*(" style="color:#0969da">)[^<]*(</a></p>)'
    if ([regex]::IsMatch($Html, $btnRx)) {
        $o = ([regex]$btnRx).Replace($Html, { param($m) "$($m.Groups[1].Value)$hl$($m.Groups[2].Value)$ht$($m.Groups[3].Value)" }, 1)
        return ([regex]$lineRx).Replace($o, { param($m) "$($m.Groups[1].Value)$hl$($m.Groups[2].Value)$hl$($m.Groups[3].Value)" }, 1)
    }
    $foot = '<hr style="border:0;border-top:1px solid #ddd">'
    $i = $Html.IndexOf($foot)
    if ($i -lt 0) { return $Html }
    $ins = "<table role=""presentation"" style=""border-collapse:collapse;margin:16px 0""><tr><td style=""background:#1B4FE4;border-radius:6px""><a href=""$hl"" style=""display:inline-block;padding:10px 18px;color:#ffffff;font-weight:600;text-decoration:none"">$ht</a></td></tr></table><p style=""font-size:13px"">Open in the web app: <a href=""$hl"" style=""color:#0969da"">$hl</a></p>"
    $Html.Insert($i, $ins)
}

function Format-EpsMailTime {
    <# PURE. BRAND-2.10 (mails and generated reports): a UTC time in the install's time zone, the zone named -
       "2026-12-11 10:00 Europe/Copenhagen"; the zone UTC (the default), none or one this machine does not know = "... UTC".
       -Utc: a [datetime] (taken as UTC) or ISO text. '' when it cannot be read. #>
    param($Utc, [string]$TimeZone = 'UTC')
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $d = if ($Utc -is [datetime]) { [datetime]::SpecifyKind($(if ($Utc.Kind -eq 'Local') { $Utc.ToUniversalTime() } else { $Utc }), 'Utc') }
         elseif ("$Utc".Trim()) { try { [datetime]::SpecifyKind([datetimeoffset]::Parse("$Utc".Trim(), $inv, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime, 'Utc') } catch { $null } } else { $null }
    if ($null -eq $d) { return '' }
    $zn = "$TimeZone".Trim()
    if ($zn -and $zn -notin 'UTC', 'Etc/UTC') {
        try { return "$([TimeZoneInfo]::ConvertTimeFromUtc($d, [TimeZoneInfo]::FindSystemTimeZoneById($zn)).ToString('yyyy-MM-dd HH:mm', $inv)) $zn" } catch { }
    }
    "$($d.ToString('yyyy-MM-dd HH:mm', $inv)) UTC"
}

function ConvertTo-EpsMailErrorCode {
    # PURE. A failed send's reason -> ONE closed code for the heartbeat (never the text): denied | not-found | throttled |
    # server | auth | network | other
    param([string]$Reason)
    $r = "$Reason"
    if ($r -match '(?i)-> (401|403)\b|Access is denied|AccessDenied|Authorization_RequestDenied') { return 'denied' }
    if ($r -match '(?i)-> 404\b|ResourceNotFound|MailboxNotEnabled|InvalidUser|not a mailbox') { return 'not-found' }
    if ($r -match '(?i)-> 429\b|throttl|ApplicationThrottled') { return 'throttled' }
    if ($r -match '(?i)-> 5\d\d\b') { return 'server' }
    # a relay that refuses the From (5.7.1 / "send as") is a refusal of the address, not of the sign-in
    if ($r -match '(?i)\b5\.7\.1\b|send as|SendAsDenied') { return 'denied' }
    if ($r -match '(?i)\b5\.7\.\d+\b|authentication|Key Vault secret') { return 'auth' }
    if ($r -match '(?i)timed? ?out|connection|resolve|unreachable|No such host') { return 'network' }
    'other'
}

function Save-EpsMailOutcome {
    # 2.1.74 (Invardia 2026-11-26: the heartbeat's Mail block must reflect EVERY send, not only the alert mails): the
    # outcome of one send in eps.UplinkState - 'mail.lastSent' (the time) or 'mail.lastFailed' ({ at, code }). A send
    # that was not attempted (mail off, no sender, no recipient) records nothing. Never throws.
    param([string]$ConnectionString, [bool]$Sent, [string]$Reason)
    if (-not $ConnectionString) { return }
    try {
        $now = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        $name = if ($Sent) { 'mail.lastSent' } else { 'mail.lastFailed' }
        $val = if ($Sent) { $now } else { ([ordered]@{ at = $now; code = (ConvertTo-EpsMailErrorCode $Reason) } | ConvertTo-Json -Compress) }
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $name; v = $val } -Query 'MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT @n AS Name) AS s ON t.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);')
    } catch { }
}

function Send-EpsMail {
    <# One mail, its outcome recorded (Save-EpsMailOutcome). NEVER throws; returns @{ Sent; Reason } as Send-EpsMailCore.
       2.1.142 MAIL-2 points 1 + 2 for EVERY mail type (was: only the subscriptions and the Get Started mail): -PrefType names the
       mail's type on the Notifications page (report | an alert kind: runs, tamper, worker, ca, grant, outofstep); with it, each
       recipient's own settings apply at send time (Split-EpsMailRecipients) - the type switched off, or -Severity under his
       severity floor = he is left out; the rest get one mail per audience, its blue button to that audience's page
       (Set-EpsMailAudienceButton). -Pinned / a pinned -AlertId = a security mail that reaches everyone it is addressed to.
       No -PrefType, or no stored settings = the mail exactly as before. Every recipient switched it off = nothing sent,
       @{ Sent = $true; Skipped = $true; Reason } (handled: it stays on its page, it is not tried again). #>
    param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)][string]$Subject, [Parameter(Mandatory)][string]$Html, [string]$Importance = 'normal', [object[]]$Attachments = @(), [int]$MaxAttachmentBytes = 3000000,
          [string]$PrefType = '', [string]$Severity = '', [string]$AlertId = '', [switch]$Pinned, [switch]$SecurityAlert)
    # 2.1.145 ALERT-MAIL-1 pt 3: the install's alert level (Mail.AlertLevel, once SAVED) holds for every warning mail - the data
    # quality alert, the sign-in impact mail, ... - not only the Alerts & reports subscriptions. "Critical alerts (data at risk,
    # security, a guard that held data) are always sent at every level": a critical, pinned or -SecurityAlert mail (changed tags,
    # changed Conditional Access policies) is never held by the level; -SecurityAlert still follows each person's own settings.
    # A mail without -Severity (a report, the test mail) is no alert; never saved = as before.
    $always = $Pinned -or $SecurityAlert
    $lvGate = Test-EpsMailAlertLevelGate -Severity $Severity -Pinned:$always -Level $(if ("$Severity".Trim() -and "$Severity" -ne 'critical' -and -not $always) { Get-EpsInstallAlertLevel -ConnectionString "$($Config.ConnectionString)" } else { '' })
    if (-not $lvGate.Send) { return @{ Sent = $true; Skipped = $true; Reason = $lvGate.Reason } }
    $prefs = $Config.RecipientPrefs
    if ("$PrefType" -and $prefs -is [System.Collections.IDictionary] -and $prefs.Count -and @($Config.Recipients).Count) {
        $sp = Split-EpsMailRecipients -To @($Config.Recipients) -Prefs $prefs -Type "$PrefType" -Severity "$Severity" -AlertId "$AlertId" -Pinned:$Pinned
        if (-not @($sp.Groups).Count) { return @{ Sent = $true; Skipped = $true; Reason = "not mailed: every recipient switched this mail off on the Notifications page ($(@($sp.Dropped).Count))" } }
        $res = @(foreach ($g in @($sp.Groups)) {
            $c = if ($Config -is [System.Collections.IDictionary]) { $h = [ordered]@{}; foreach ($k in @($Config.Keys)) { $h[$k] = $Config[$k] }; [pscustomobject]$h } else { $Config.PSObject.Copy() }
            $c.Recipients = @($g.To)
            $h = Set-EpsMailAudienceButton -Html $Html -Audience "$($g.Audience)" -WebUrl $(if ("$($Config.WebUrl)") { "$($Config.WebUrl)" } else { $env:EPS_WEB_URL })
            Send-EpsMailOne -Config $c -Subject $Subject -Html $h -Importance $Importance -Attachments $Attachments -MaxAttachmentBytes $MaxAttachmentBytes
        })
        $drop = if (@($sp.Dropped).Count) { "; $(@($sp.Dropped).Count) recipient(s) switched it off on the Notifications page" } else { '' }
        # the mail counts as sent only when every group got it (a failed group = tried again, as the CA analyzer's split)
        return @{ Sent = -not @($res | Where-Object { -not $_.Sent }).Count; Reason = "$(@($res | ForEach-Object { "$($_.Reason)" }) -join '; ')$drop" }
    }
    Send-EpsMailOne -Config $Config -Subject $Subject -Html $Html -Importance $Importance -Attachments $Attachments -MaxAttachmentBytes $MaxAttachmentBytes
}

function Send-EpsMailOne {
    # One mail as built, its outcome recorded (Save-EpsMailOutcome). NEVER throws; returns @{ Sent; Reason } as Send-EpsMailCore.
    param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)][string]$Subject, [Parameter(Mandatory)][string]$Html, [string]$Importance = 'normal', [object[]]$Attachments = @(), [int]$MaxAttachmentBytes = 3000000)
    $r = Send-EpsMailCore -Config $Config -Subject $Subject -Html $Html -Importance $Importance -Attachments $Attachments -MaxAttachmentBytes $MaxAttachmentBytes
    $tried = $r.Sent -or ("$($r.Reason)" -notmatch '^(alert mail is |the sender mailbox is not set|no alert recipient is set|the SMTP server is not set)')
    if ($tried) { Save-EpsMailOutcome -ConnectionString "$($Config.ConnectionString)" -Sent ([bool]$r.Sent) -Reason "$($r.Reason)" }
    $r
}

function Send-EpsMailCore {
    # One mail. NEVER throws (an alert that cannot be mailed must not fail the job): returns @{ Sent; Reason }.
    # Mode none, no sender or no recipient = not sent, and said why.
    # -Attachments: @{ Name; Bytes; ContentType } - inline (Graph sendMail takes ~3 MB in all); a larger one is left out
    # and the mail says so (the GUI has the export).
    param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)][string]$Subject, [Parameter(Mandatory)][string]$Html, [string]$Importance = 'normal', [object[]]$Attachments = @(), [int]$MaxAttachmentBytes = 3000000)
    if ($Config.Mode -eq 'smtp') { return (Send-EpsSmtpMail -Config $Config -Subject $Subject -Html $Html -Importance $Importance -Attachments $Attachments -MaxAttachmentBytes $MaxAttachmentBytes) }
    if ($Config.Mode -ne 'sharedMailbox') { return @{ Sent = $false; Reason = "alert mail is $(if ("$($Config.Mode)" -in '', 'none') { 'off' } else { "'$($Config.Mode)'" }) - no mail is sent (set it up with Initialize-EpsMailSender.ps1)" } }
    if (-not $Config.Sender) { return @{ Sent = $false; Reason = 'the sender mailbox is not set' } }
    if (-not @($Config.Recipients).Count) { return @{ Sent = $false; Reason = 'no alert recipient is set' } }
    # ONE-SENDER-1 D: before this process's first send, the send right is checked once and recorded (it never stops a mail)
    # (in an engine job only - EPS_JOB is set by the install on every job; a test or a script sends without it)
    if ($env:EPS_JOB -and $Config.ConnectionString -and -not $script:EpsMailCheckedThisProcess) { $script:EpsMailCheckedThisProcess = $true; try { [void](Invoke-EpsMailRestrictionCheck -ConnectionString $Config.ConnectionString -Config $Config) } catch { } }
    $att = @(); $left = @()
    foreach ($a in $Attachments) {
        if (@($a.Bytes).Count -gt $MaxAttachmentBytes) { $left += $a.Name; continue }
        $att += @{ '@odata.type' = '#microsoft.graph.fileAttachment'; name = [string]$a.Name; contentType = [string]$a.ContentType; contentBytes = [Convert]::ToBase64String([byte[]]$a.Bytes) }
    }
    if ($left) { $Html += "<p><i>$([System.Net.WebUtility]::HtmlEncode(($left -join ', '))) is too large to attach - export it from the web app.</i></p>" }
    $msg = @{ message = @{ subject = $Subject; importance = $Importance; body = @{ contentType = 'HTML'; content = $Html }
                           toRecipients = @(foreach ($r in $Config.Recipients) { @{ emailAddress = @{ address = [string]$r } } }) }; saveToSentItems = $true }
    if ($att) { $msg.message.attachments = $att }
    try {
        [void](Invoke-EpsGraph -Method POST -Path "users/$([uri]::EscapeDataString($Config.Sender))/sendMail" -Body $msg)
        @{ Sent = $true; Reason = "sent to $(@($Config.Recipients).Count) recipient(s)" }
    } catch { @{ Sent = $false; Reason = "sendMail failed: $($_.Exception.Message)" } }
}

function Get-EpsSmtpSecret {
    # the SMTP relay's password from a Key Vault secret (Mail.SmtpCredentialSecret = its https://<vault>.vault.azure.net/
    # secrets/<name> address), read as the engine's identity at send time - it needs 'Key Vault Secrets User' on that
    # secret. Never stored, logged or returned in a reason. @{ Ok; Value; Reason }.
    param([Parameter(Mandatory)][string]$SecretUri)
    if ($SecretUri -notmatch $script:EpsSmtpSecretPattern) { return @{ Ok = $false; Reason = 'the SMTP password is not a Key Vault secret address (https://<vault>.vault.azure.net/secrets/<name>)' } }
    try {
        $r = & $script:EpsHttp 'GET' ("$($SecretUri.TrimEnd('/'))?api-version=7.4") @{ Authorization = "Bearer $(Get-EpsToken -Resource 'https://vault.azure.net')" } $null
        if ($r.Status -ne 200) { return @{ Ok = $false; Reason = "the Key Vault secret could not be read ($($r.Status)) - the engine identity needs 'Key Vault Secrets User' on it" } }
        $v = "$((($r.Body | ConvertFrom-Json).value))"
        if (-not $v) { return @{ Ok = $false; Reason = 'the Key Vault secret is empty' } }
        @{ Ok = $true; Value = $v }
    } catch { @{ Ok = $false; Reason = 'the Key Vault secret could not be read (the engine identity needs ''Key Vault Secrets User'' on it)' } }
}
$script:EpsSmtpSecretPattern = '^https://[A-Za-z0-9-]{3,24}\.vault\.azure\.net/secrets/[A-Za-z0-9-]{1,127}(/[0-9a-f]{32})?/?$'

# a test replaces the sender: @{ Server; Port; Tls; From; User; Password; To; Subject; Html; Importance; Attachments }
$script:EpsSmtpSend = {
    param($m)
    $msg = [System.Net.Mail.MailMessage]::new()
    try {
        $msg.From = [System.Net.Mail.MailAddress]::new($m.From)
        foreach ($t in $m.To) { $msg.To.Add([System.Net.Mail.MailAddress]::new([string]$t)) }
        $msg.Subject = $m.Subject; $msg.Body = $m.Html; $msg.IsBodyHtml = $true; $msg.BodyEncoding = [Text.Encoding]::UTF8; $msg.SubjectEncoding = [Text.Encoding]::UTF8
        $msg.Priority = if ($m.Importance -eq 'high') { [System.Net.Mail.MailPriority]::High } else { [System.Net.Mail.MailPriority]::Normal }
        foreach ($a in $m.Attachments) { $msg.Attachments.Add([System.Net.Mail.Attachment]::new([IO.MemoryStream]::new([byte[]]$a.Bytes), [string]$a.Name, [string]$a.ContentType)) }
        $c = [System.Net.Mail.SmtpClient]::new($m.Server, [int]$m.Port)
        try {
            $c.EnableSsl = [bool]$m.Tls; $c.Timeout = 60000
            if ($m.Password) { $c.UseDefaultCredentials = $false; $c.Credentials = [System.Net.NetworkCredential]::new($m.User, $m.Password) }
            $c.Send($msg)
        } finally { $c.Dispose() }
    } finally { $msg.Dispose() }
}

function Send-EpsSmtpMail {
    # V1-PARITY P12 (v1's Send-MailMessage through its relay): Mail.Mode = smtp. From = the config's FromAddress
    # (ONE-SENDER-1 A1, Resolve-EpsMailFrom: the relay's proven From while it differs from Mail.Sender, else Mail.Sender).
    # Anonymous when no credential secret is set (v1's Mail_SendAnonymous), else Mail.SmtpUser + the Key Vault secret's
    # password. TLS (STARTTLS) by Mail.SmtpUseTls. NEVER throws; the password never appears in a reason. @{ Sent; Reason }.
    param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)][string]$Subject, [Parameter(Mandatory)][string]$Html, [string]$Importance = 'normal', [object[]]$Attachments = @(), [int]$MaxAttachmentBytes = 3000000)
    if (-not $Config.SmtpServer) { return @{ Sent = $false; Reason = 'the SMTP server is not set' } }
    $from = if ("$($Config.FromAddress)".Trim()) { "$($Config.FromAddress)".Trim() } else { "$($Config.Sender)" }
    if (-not $from) { return @{ Sent = $false; Reason = 'the sender mailbox is not set (Initialize-EpsMailSender.ps1 -SmtpRelay sets it)' } }
    if (-not @($Config.Recipients).Count) { return @{ Sent = $false; Reason = 'no alert recipient is set' } }
    $pw = $null
    if ($Config.SmtpCredentialSecret) {
        if (-not $Config.SmtpUser) { return @{ Sent = $false; Reason = 'the SMTP user name is not set - the relay credential needs its user name (Initialize-EpsMailSender.ps1 -SmtpRelay -SmtpUser)' } }
        $s = Get-EpsSmtpSecret -SecretUri $Config.SmtpCredentialSecret; if (-not $s.Ok) { return @{ Sent = $false; Reason = $s.Reason } }; $pw = $s.Value
    }
    $att = @(); $left = @()
    foreach ($a in $Attachments) { if (@($a.Bytes).Count -gt $MaxAttachmentBytes) { $left += $a.Name } else { $att += $a } }
    if ($left) { $Html += "<p><i>$([System.Net.WebUtility]::HtmlEncode(($left -join ', '))) is too large to attach - export it from the web app.</i></p>" }
    try {
        & $script:EpsSmtpSend @{ Server = $Config.SmtpServer; Port = $(if ($Config.SmtpPort) { $Config.SmtpPort } else { 25 }); Tls = [bool]$Config.SmtpUseTls; From = $from; User = $Config.SmtpUser; Password = $pw
                                 To = @($Config.Recipients); Subject = $Subject; Html = $Html; Importance = $Importance; Attachments = $att }
        @{ Sent = $true; Reason = "sent to $(@($Config.Recipients).Count) recipient(s) through $($Config.SmtpServer)" }
    } catch {
        $e = "$($_.Exception.InnerException.Message)"; if (-not $e) { $e = "$($_.Exception.Message)" }
        if ($pw) { $e = $e.Replace($pw, '***') }
        @{ Sent = $false; Reason = "SMTP send through $($Config.SmtpServer) failed: $e" }
    }
}

# ---- ONE-SENDER-1 D (framework, 2026-11-25 - SI's Graph probe, NO new right): is the engine's send right the scoped one
# for exactly Mail.Sender? Two sendMail calls WITHOUT a recipient (nothing can be delivered): as the sender it must be
# ALLOWED, as the probe mailbox DENIED, and the engine's token must not hold the tenant-wide Graph Mail.Send. Once a day
# (the Backup job) and before a process's first send. The result: eps.UplinkState 'mail.restriction' (JSON) - the
# heartbeat reads it. It only reads; it never stops a mail.
function Get-EpsMailProbeVerdict {
    # PURE (SI's Get-SIMailProbeVerdict). allowed = 202, or 400 on the missing recipient (past the authorization);
    # denied = 401 / 403; not-found = 404 / no such mailbox; error = anything else
    param([int]$StatusCode, [string]$Body)
    $code = ''; $msg = "$Body"; try { $e = ($Body | ConvertFrom-Json).error; $code = "$($e.code)"; $msg = "$($e.message)" } catch { }
    if ($StatusCode -eq 202) { return 'allowed' }
    if ($StatusCode -eq 400 -and ($code -match '(?i)InvalidRecipients' -or $msg -match '(?i)recipient')) { return 'allowed' }
    if ($StatusCode -in 401, 403 -or $code -match '(?i)AccessDenied|Authorization_RequestDenied') { return 'denied' }
    if ($StatusCode -eq 404 -or $code -match '(?i)InvalidUser|ResourceNotFound|MailboxNotEnabled') { return 'not-found' }
    'error'
}

function Get-EpsMailRestrictionVerdict {
    <#
      PURE. @{ State = verified | pending | failed; Detail }:
        verified  may send as the sender; may NOT as the probe mailbox (or no probe given); no tenant-wide Mail.Send
        pending   may not send as the sender YET - the scoped right is missing or not active yet (Exchange: up to 2 hours)
        failed    the sender is no mailbox, the right is not restricted (the probe mailbox is allowed, or the token holds
                  the tenant-wide Mail.Send), or the check said nothing
    #>
    # -Candidate (2.1.76, 2.1.73 two-agent check A#3): the probe of a CANDIDATE sender during a change. The change has just
    # removed the tenant-wide Graph Mail.Send (Initialize-EpsMailSender reads it back as gone before this probe), but a
    # managed identity's token is kept for up to 24 hours - a token that still carries it is NOT a failed restriction: it is
    # 'pending' (exit 3) with that reason, and passes once the token is renewed. The daily stored check keeps 'failed'.
    param([bool]$TokenHasMailSend, [string]$Self, [string]$Other, [string]$Sender, [string]$ProbeMailbox, [switch]$Candidate)
    $r = { param($s, $d) [pscustomobject]@{ State = $s; Detail = $d } }
    if ($Self -eq 'not-found') { return (& $r 'failed' "the sender $Sender is not a mailbox") }
    if ($Self -eq 'denied') { return (& $r 'pending' "the engine may not send as $Sender yet - its 'Application Mail.Send' right for it is missing or not active yet (Exchange takes up to 2 hours); run Initialize-EpsMailSender.ps1") }
    if ($Self -ne 'allowed') { return (& $r 'failed' "the send right on $Sender could not be checked") }
    if ($Candidate -and $TokenHasMailSend) { return (& $r 'pending' "the engine's token still carries the tenant-wide Graph Mail.Send this change removed - a managed identity keeps a token for up to 24 hours; the check passes once it is renewed during the wait") }
    if ($Other -eq 'allowed') { return (& $r 'failed' "NOT restricted: the engine could also send as $ProbeMailbox$(if ($TokenHasMailSend) { ' - it holds the tenant-wide Graph Mail.Send; run Initialize-EpsMailSender.ps1 (it removes it)' })") }
    if ($TokenHasMailSend) { return (& $r 'failed' 'NOT restricted: the engine holds the tenant-wide Graph Mail.Send - run Initialize-EpsMailSender.ps1 (it removes it)') }
    $d = "restricted to $Sender (Exchange RBAC for Applications; no tenant-wide Mail.Send)"
    if ($Other -eq 'denied') { $d += "; sending as $ProbeMailbox is refused" } elseif ($ProbeMailbox -and $Other) { $d += "; the probe mailbox $ProbeMailbox could not be used ($Other)" }
    & $r 'verified' $d
}

function Test-EpsMailProbeStore {
    <#
      PURE. 2.1.76 (2.1.73 two-agent check A#5; reviewer U M1): does the MailProbe job STORE its check (as the current
      sender's own, like the daily one)? Only when the setup ASKED for it (EPS_MAIL_PROBE_STORE = 1 - its one call after the
      settings switch) AND the settings now name that sender in sharedMailbox mode AND the probe mailbox is the stored one.
      Every other probe - the wait loop's, also for the sender the settings already name - is a candidate check (-NoStore).
    #>
    param([bool]$Store, $Config, [string]$Candidate, [string]$Probe)
    if (-not $Store -or -not $Config -or "$($Config.Mode)" -ne 'sharedMailbox') { return $false }
    $eq = { param($a, $b) [string]::Equals("$a".Trim(), "$b".Trim(), [StringComparison]::OrdinalIgnoreCase) }
    [bool]((& $eq $Config.Sender $Candidate) -and "$Candidate".Trim() -and (& $eq $Config.ProbeMailbox $Probe))
}

function Resolve-EpsMailProbeMailbox {
    <# PURE. 2.1.135 UPLINK-SETUP (Invardia task 39d27004): the probe mailbox of the MailProbe job. The setup's ONE after-switch
       call (-Store) given no probe mailbox uses the one the settings keep, so Test-EpsMailProbeStore sees the stored probe and
       the check is stored; every other call keeps what it was given (a candidate check is never stored). #>
    param([bool]$Store, $Config, [string]$Given)
    if ($Store -and -not "$Given".Trim() -and $Config -and "$($Config.ProbeMailbox)".Trim()) { return "$($Config.ProbeMailbox)".Trim() }
    "$Given"
}

function Test-EpsTokenHasMailSend {
    # PURE. Whether a Graph access token's roles claim holds the tenant-wide Mail.Send
    param([string]$Token)
    try { $p = "$Token".Split('.')[1].Replace('-', '+').Replace('_', '/'); while ($p.Length % 4) { $p += '=' }; return [bool](@(([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json).roles) -contains 'Mail.Send') } catch { $false }
}

function Invoke-EpsMailRestrictionCheck {
    # The probe as the engine (sharedMailbox mode), stored in eps.UplinkState 'mail.restriction'. Never throws; returns
    # @{ State; Detail; Sender; ProbeMailbox; CheckedUtc } (State 'not-applicable' when mail is not sent through Graph).
    # -NoStore: the MailProbe job's check of a CANDIDATE sender during a change (it must not overwrite the current one's)
    param([Parameter(Mandatory)][string]$ConnectionString, $Config, [switch]$NoStore)
    $now = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    if (-not $Config) { $Config = try { Get-EpsMailConfig -ConnectionString $ConnectionString } catch { $null } }
    $out = [ordered]@{ State = 'not-applicable'; Detail = ''; Sender = "$($Config.Sender)"; ProbeMailbox = "$($Config.ProbeMailbox)"; Mode = "$($Config.Mode)"; CheckedUtc = $now
                       # ONE-SENDER-1 A1: the From mail goes out with, and the drift of the two SMTP keys (@{ Sender; ProvenFrom } or null)
                       From = $(if ("$($Config.FromAddress)".Trim()) { "$($Config.FromAddress)".Trim() } else { "$($Config.Sender)" }); Drift = $(if ($Config.Drift) { $Config.Drift } else { $null }) }
    if ($out.Drift) { $out.Detail = "the relay's proven From $($out.Drift.ProvenFrom) stays the From; the saved sender $($out.Drift.Sender) becomes the From when its test mail passes (Settings > Alert mail > Send a test mail)" }
    if ($Config -and $Config.Mode -eq 'sharedMailbox' -and $Config.Sender) {
        try {
            $tok = Get-EpsToken -Resource 'https://graph.microsoft.com'
            $body = @{ message = @{ subject = 'Entra Policy Suite permission check (never delivered: no recipient)'; body = @{ contentType = 'Text'; content = '-' }; toRecipients = @() }; saveToSentItems = $false } | ConvertTo-Json -Depth 5 -Compress
            $ask = { param($box) $x = & $script:EpsHttp 'POST' (Get-EpsGraphUri -Path "users/$([uri]::EscapeDataString($box))/sendMail") @{ Authorization = "Bearer $tok"; 'Content-Type' = 'application/json' } $body; Get-EpsMailProbeVerdict -StatusCode ([int]$x.Status) -Body "$($x.Body)" }
            $self = & $ask $Config.Sender
            $other = if ($self -eq 'allowed' -and $Config.ProbeMailbox -and $Config.ProbeMailbox -ne $Config.Sender) { & $ask $Config.ProbeMailbox } else { '' }
            $v = Get-EpsMailRestrictionVerdict -TokenHasMailSend (Test-EpsTokenHasMailSend $tok) -Self $self -Other $other -Sender $Config.Sender -ProbeMailbox $Config.ProbeMailbox -Candidate:$NoStore
            $out.State = $v.State; $out.Detail = $v.Detail
        } catch { $out.State = 'failed'; $out.Detail = "the send right could not be checked: $($_.Exception.Message)" }
    }
    if (-not $NoStore) { try {
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = (ConvertTo-Json $out -Compress) } -Query "MERGE eps.UplinkState AS d USING (SELECT N'mail.restriction' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'mail.restriction', @v);" | Out-Null
    } catch { } }
    # MAIL-RETRY (2.1.74): a passed probe of the CURRENT sender = mail works again - the unsent Support fix notices go at once
    # (never for a candidate's -NoStore probe; never inside a resend that is already sending)
    if (-not $NoStore -and $out.State -eq 'verified' -and -not $script:EpsNoticeResendActive) {
        $nr = Invoke-EpsSupportNoticeResend -ConnectionString $ConnectionString
        if ($nr.Lines.Count) { $out.NoticeResend = (@($nr.Lines) -join '; ') }
    }
    [pscustomobject]$out
}

function Get-EpsMailDrift {
    # PURE. ONE-SENDER-1 point 4: drift = the last check was not 'verified', or it checked another sender than the one key
    # holds now (the setting changed since, or a component used its own copy). @{ Drift; Reason }
    # ONE-SENDER-1 A1 (smtp mode): drift = the relay's proven From (-ProvenFrom, the Mail.SmtpFrom key) holds a value that
    # differs from the sender key - that proven From stays the From until the sender's test mail passes
    param($Check, [string]$Sender, [string]$Mode, [string]$ProvenFrom = '')
    if ($Mode -eq 'smtp') {
        $sel = Resolve-EpsMailFrom -Mode $Mode -Sender $Sender -SmtpFrom $ProvenFrom
        if ($sel.Drift) { return @{ Drift = $true; Reason = "the relay's proven From $($sel.Drift.ProvenFrom) stays the From; the sender key is $($sel.Drift.Sender)" } }
        return @{ Drift = $false; Reason = '' }
    }
    if ($Mode -ne 'sharedMailbox') { return @{ Drift = $false; Reason = '' } }
    if (-not $Check) { return @{ Drift = $true; Reason = 'the send right was never checked' } }
    if ("$($Check.Sender)" -ne $Sender) { return @{ Drift = $true; Reason = "the last check was for $($Check.Sender), the sender is $Sender" } }
    if ("$($Check.State)" -ne 'verified') { return @{ Drift = $true; Reason = "$($Check.State): $($Check.Detail)" } }
    @{ Drift = $false; Reason = '' }
}

function Send-EpsTestMail {
    # "Send a test mail" (Settings > Alert mail): proves the sender works AS THE ENGINE'S IDENTITY - the scoped
    # Application Mail.Send - not as the person who set it up. @{ Sent; Reason }; never throws.
    # ONE-SENDER-1 A1 (smtp mode with drift): the test mail is sent FROM the saved Mail.Sender. It passes = the relay accepts
    # it: Mail.Sender is then proven, Mail.SmtpFrom is cleared (journaled + audited) and Mail.Sender is the From of every
    # mail. It fails = nothing changes; the proven From stays the From. @{ Sent; Reason; Promoted }
    # 2.1.138: that change of a setting is made only for a request with a VERIFIED sign-in proof (-Verified: the engine's gate said
    # so); any other request sends its mail and changes nothing
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$RequestedBy, [string]$Version = '2.0.0', [switch]$Verified)
    $cfg = Get-EpsMailConfig -ConnectionString $ConnectionString
    $drift = if ($cfg.Mode -eq 'smtp' -and $cfg.Drift -and "$($cfg.Drift.Sender)".Trim()) { $cfg.Drift }
    if ($drift) { $cfg.FromAddress = "$($drift.Sender)".Trim() }
    # MAIL-3 subject + the MAIL-2 body like every other mail (was a hand-made '[EntraPolicySuite] <env>: test mail')
    $how = if ($cfg.Mode -eq 'smtp') { "through the SMTP relay $($cfg.SmtpServer) as $(if ("$($cfg.FromAddress)".Trim()) { $cfg.FromAddress } else { $cfg.Sender })" } else { "as $($cfg.Sender)" }
    $dSay = if ($drift -and $Verified) { " It comes from the saved sender $($drift.Sender): when the relay accepts it, $($drift.Sender) is the From of every mail (until now $($drift.ProvenFrom))." } else { '' }
    $html = New-EpsMailBody -Summary "This is a test mail from Entra Policy Suite $Version ($($cfg.Environment)), sent by the engine $how. Requested by $RequestedBy at $([datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm')) UTC. Tamper alerts and every other mail come the same way.$dSay" `
        -ButtonText 'Open the mail settings' -ButtonPage 'settings' -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; Version = $Version }
    $r = Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $cfg.Environment -What 'Test mail') -Html $html
    $out = @{ Sent = [bool]$r.Sent; Reason = "$($r.Reason)"; Promoted = $false }
    if (-not $drift) { return $out }
    if (-not $r.Sent) { $out.Reason += "; the proven From $($drift.ProvenFrom) stays the From"; return $out }
    if (-not $Verified) { $out.Reason += "; the From stays $($drift.ProvenFrom): the change to $($drift.Sender) needs a person's signed-in request - send the test mail from Settings"; return $out }
    # LOW A#3 (2.1.74 review): the promotion is narrow on purpose - it only clears Mail.SmtpFrom after the relay accepted the Mail.Sender an Admin
    # already saved, with the same mode and relay server, all held under one lock
    $p = Complete-EpsMailFromPromotion -ConnectionString $ConnectionString -Sender "$($drift.Sender)" -ProvenFrom "$($drift.ProvenFrom)" -RequestedBy $RequestedBy -SmtpServer "$($cfg.SmtpServer)"
    $out.Promoted = [bool]$p.Promoted; $out.Reason += "; $($p.Reason)"
    $out
}

function Complete-EpsMailFromPromotion {
    <#
      ONE-SENDER-1 A1: the saved Mail.Sender passed its test mail through the relay - it is now the proven From. Clears
      Mail.SmtpFrom in one transaction, only while BOTH keys still hold what the test used (a change in between = nothing
      cleared; the next test mail proves the new value), with the setting journal row (eps.ConfigChange, Source 'test-mail')
      and an audit event (setting.change). The engine's own rights (eps.Setting UPDATE, eps.ConfigChange INSERT, eps.AuditEvent
      INSERT) - no new right. Never throws: @{ Promoted; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Sender, [Parameter(Mandatory)][string]$ProvenFrom, [string]$RequestedBy, [string]$SmtpServer = '')
    $by = 'engine (test mail)'
    # 2.1.75 re-review B LOW (2.1.76): every compared value trimmed on BOTH sides - a stray space fails safe but blocked the promotion
    $Sender = "$Sender".Trim(); $ProvenFrom = "$ProvenFrom".Trim(); $SmtpServer = "$SmtpServer".Trim()
    try {
        $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ s = $Sender; p = $ProvenFrom; a = $by; v = $SmtpServer } -Query @'
SET NOCOUNT ON; SET XACT_ABORT ON;
BEGIN TRAN;
DECLARE @n INT = 0;
IF EXISTS (SELECT 1 FROM eps.Setting WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'Mail.Sender' AND LTRIM(RTRIM(CONVERT(NVARCHAR(400), Value))) = @s)
   AND EXISTS (SELECT 1 FROM eps.Setting WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'Mail.Mode' AND LOWER(LTRIM(RTRIM(CONVERT(NVARCHAR(40), Value)))) = N'smtp')
   AND (@v = N'' OR EXISTS (SELECT 1 FROM eps.Setting WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'Mail.SmtpServer' AND LTRIM(RTRIM(CONVERT(NVARCHAR(400), Value))) = @v))
BEGIN
    UPDATE eps.Setting SET Value = N'', UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = @a WHERE Name = N'Mail.SmtpFrom' AND LTRIM(RTRIM(CONVERT(NVARCHAR(400), Value))) = @p;
    SET @n = @@ROWCOUNT;
    IF @n > 0
        INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, BeforeJson, AfterJson, Source, CommitId)
        VALUES (@a, 'Setting', N'Mail.SmtpFrom', 'Update', (SELECT @p AS value FOR JSON PATH, WITHOUT_ARRAY_WRAPPER), (SELECT N'' AS value FOR JSON PATH, WITHOUT_ARRAY_WRAPPER), N'test-mail', CONVERT(NVARCHAR(64), NEWID()));
END
COMMIT;
SELECT @n AS Cleared;
'@)[0]
        if ([int]"$($row.Cleared)" -lt 1) { return @{ Promoted = $false; Reason = "the mail keys changed during the test - the From is as before; send the test mail again" } }
        $aud = $false
        if (Get-Command Write-EpsAuditEvent -ErrorAction SilentlyContinue) {
            $aud = [bool](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'setting.change' -Actor $by -ActorSource 'job' -Target 'Setting|Mail.SmtpFrom' `
                -Reason "the test mail $(if ($RequestedBy) { "requested by $RequestedBy " })passed from the saved sender $Sender" -Before @{ value = $ProvenFrom } -After @{ value = ''; from = $Sender })
        }
        # review B LOW 4: the change is journaled in the same transaction; an audit row that could not be written is said
        @{ Promoted = $true; Reason = "$Sender is now the From of every mail (it replaces $ProvenFrom)$(if (-not $aud) { ' - the audit trail entry could not be written; the configuration journal has it' })" }
    } catch { @{ Promoted = $false; Reason = "the From is as before ($ProvenFrom): the switch to $Sender could not be saved ($($_.Exception.Message)) - send the test mail again" } }
}

function Get-EpsSupportActionEnd {
    <# PURE. 2.1.160: how a change by Invardia Support ended -> done | partly | notShown | refused | failed | open. -Result =
       "<Status> - <the route's answer>". A partly done change and one Microsoft does not show yet have the status Done: their answer says it
       at its begin. -EndJson (eps.JobRequest.EndJson, once the engine writes it) is the same as data and wins. #>
    param([string]$Result, [string]$EndJson = '')
    $m = [regex]::Match("$Result", '^\s*(Done|Refused|Failed|Running|Pending)\b\s*(?:-\s*)?(.*)$', 'Singleline')
    $st = $m.Groups[1].Value; $txt = $m.Groups[2].Value.Trim()
    if ($st -eq 'Refused') { return 'refused' }; if ($st -eq 'Failed') { return 'failed' }; if ($st -ne 'Done') { return 'open' }
    $j = if ("$EndJson".Trim()) { try { "$EndJson" | ConvertFrom-Json } catch { $null } }
    if ($j) { if ($j.partial -or "$($j.state)" -eq 'partial') { return 'partly' }; if ($j.notShown -or "$($j.state)" -in 'unsure', 'notShown') { return 'notShown' }; if ("$($j.state)" -eq 'different') { return 'failed' }; return 'done' }
    if ($txt -match '^(Only )?partly done\b') { return 'partly' }
    if ($txt -match '^(Microsoft (has )?accepted|Accepted by Microsoft)') { return 'notShown' }
    'done'
}

function Send-EpsSupportActionMail {
    <#
      §12.30 / §12.32 (owner 2026-11-16): every change the Invardia Support app makes here (a catalogued fix, on a ticket) is
      MAILED to the install's admins (Mail.Recipients): what, the ticket, the result. Sent by the engine when it takes the
      Support app's request. Only for the ENROLLED Support app (Security.SupportApp); any other requester = nothing sent.
      Never throws: @{ Sent; Reason }.
    #>
    # -At (MAIL-RETRY 2.1.74): when the fix was applied - a notice sent again names the time of the fix, not of the resend
    # -OldValue / -NewValue (2.1.110 SUPPORT-SETTABLE-1): a SETTING the Support app changed (What = PUT /api/settings/<key>) is
    # mailed as "changed the setting <key> from <old> to <new>", never as "applied a fix"
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RequestedBy, [string]$What, [string]$Reason, [string]$Result, [string]$Version = '2.0.0', [datetime]$At = [datetime]::UtcNow,
          [AllowNull()][AllowEmptyString()][string]$OldValue, [AllowNull()][AllowEmptyString()][string]$NewValue,
          [AllowNull()][AllowEmptyString()][string]$EndJson)   # -EndJson (2.1.160): how the change ended, as data (eps.JobRequest.EndJson); without it the begin of the answer says it
    try {
        $sup = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.Setting WHERE Name = N'Security.SupportApp'")".Trim().ToLowerInvariant()
        if (-not $sup -or "$RequestedBy".ToLowerInvariant() -ne "app:$sup") { return @{ Sent = $false; Reason = 'not the Support app' } }
        $cfg = Get-EpsMailConfig -ConnectionString $ConnectionString
        # 2.1.140 SUPPORT-ADD-PERSON-1 point 5: Invardia support's add of a person is mailed to EVERY SuperAdmin of this install (not the
        # alert recipients): the engine's own sentence ("Invardia support added <person> as <role>, ticket <SUP-...>, reason ...")
        if ("$What" -ceq 'POST /api/app/support/access') {
            $supers = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Principal FROM eps.WebAccess WHERE Role = N'SuperAdmin' ORDER BY Principal" | ForEach-Object { "$($_.Principal)".Trim() } | Where-Object { $_ })
            if (-not $supers.Count) { return @{ Sent = $false; Reason = 'no SuperAdmin to mail' } }
            $cfg.Recipients = $supers
            $said = @("$Result" -split "`r?`n")
            $first = ($said[0] -replace '^(Done|Refused|Failed|Running|Pending) - ', '').Trim()
            $line = @($said | Where-Object { $_ -like 'SUPPORT-CHANGE *' })[0]
            $res = if ("$line" -match '\bresult=(\w+)') { $Matches[1] } else { 'unknown' }
            $tk = if ($first -match '\bticket (SUP-[A-Za-z0-9-]+?)(?=[,;.\s]|$)') { $Matches[1] } else { 'no ticket id' }
            $added = $res -in 'added', 'raised'
            $html = New-EpsMailBody -Summary $first `
                -Rows @([pscustomobject]@{ Ticket = $tk; Result = $res; When = $(if ($At.Kind -eq 'Local') { $At.ToUniversalTime() } else { $At }).ToString('yyyy-MM-dd HH:mm') + ' UTC' }) -Columns 'Ticket', 'Result', 'When' `
                -WhatToDo $(if ($added) { 'Nothing, if your organization asked Invardia for it. If not, remove the person on People & roles > App access and contact Invardia. The audit trail shows the change.' } else { 'Nothing - nothing was changed. The audit trail shows the request.' }) -ButtonText 'Open People & roles' -ButtonPage 'access' `
                -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; Version = $Version }
            return (Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $cfg.Environment -What $(if ($added) { "Invardia support added a person ($tk)" } else { "Invardia support asked to add a person ($tk)" })) -Html $html)
        }
        $ticket = if ("$Reason" -match '\bSUP-\d{4}-\d{5}\b') { $Matches[0] } else { 'no ticket id' }
        $setKey = if ("$What" -match '^PUT /api/settings/([A-Za-z.]{3,200})$') { $Matches[1] } else { '' }
        # 2.1.160: the first sentence says how it ENDED (Get-EpsSupportActionEnd), never "applied" for a change that was refused or failed
        $end = Get-EpsSupportActionEnd -Result $Result -EndJson $EndJson
        $fromTo = "from $(if ("$OldValue".Trim()) { "$OldValue".Trim() } else { 'its default' }) to $(if ("$NewValue".Trim()) { "$NewValue".Trim() } else { 'unknown' })"
        $doing = if ($setKey) { "the setting $setKey $fromTo" } else { 'a fix' }
        $did = switch ($end) {
            'done'     { if ($setKey) { "Invardia Support changed $doing in Entra Policy Suite on ticket $ticket." } else { "Invardia Support applied a fix in Entra Policy Suite on ticket $ticket." } }
            'partly'   { "Invardia Support made only a part of a change in Entra Policy Suite on ticket $($ticket): $doing. The result below says what is not done." }
            'notShown' { "Invardia Support made a change in Entra Policy Suite on ticket $($ticket): $doing. Microsoft accepted it but does not show it yet." }
            'refused'  { "Invardia Support asked to change something in Entra Policy Suite on ticket $($ticket): $doing. Entra Policy Suite refused it. Nothing was changed." }
            'failed'   { "Invardia Support tried to change something in Entra Policy Suite on ticket $($ticket): $doing. It failed. The result below says what happened." }
            default    { "Invardia Support asked for a change in Entra Policy Suite on ticket $($ticket): $doing. The result below says how far it is." }
        }
        $summary = "$did $(if ($setKey) { 'This was during a support session you allowed. Invardia Support can only change a short, fixed list of settings, through the same checks and audit trail as a person.' } else { 'Invardia Support can only apply a fix Entra Policy Suite offers for a reported failure, through the same checks and audit trail as a person.' })"
        # a notice sent again later: the setting may have another value by now
        if ($setKey -and $end -eq 'done' -and ([datetime]::UtcNow - $(if ($At.Kind -eq 'Local') { $At.ToUniversalTime() } else { $At })).TotalMinutes -gt 10) {
            $cur = try { $cv = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $setKey } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n'; if ($null -eq $cv -or $cv -is [DBNull]) { 'its default' } else { "$cv".Trim() } } catch { $null }
            if ($null -ne $cur -and $cur -cne "$NewValue".Trim()) { $summary = "$summary The setting has been changed again since: it is now $cur." }
        }
        $html = New-EpsMailBody -Summary $summary `
            -Rows @([pscustomobject]@{ Ticket = $ticket; Fix = $(if ($setKey) { "setting $setKey`: $(if ("$OldValue".Trim()) { "$OldValue".Trim() } else { 'default' }) -> $("$NewValue".Trim())" } else { "$What" }); Result = "$Result"; When = $(if ($At.Kind -eq 'Local') { $At.ToUniversalTime() } else { $At }).ToString('yyyy-MM-dd HH:mm') + ' UTC' }) -Columns 'Ticket', 'Fix', 'Result', 'When' `
            -WhatToDo "$(if ($end -eq 'refused') { 'Nothing: nothing was changed.' } elseif ($end -in 'partly', 'failed') { 'Nothing, if you asked for it: Invardia Support sees the same result.' } else { 'Nothing, if you asked for it.' }) If you did not ask for it, remove the Support app''s assignment (Set-EpsApiAuth.ps1 -SupportApp -Remove) and contact Invardia. The audit trail shows every call." -ButtonText 'Open the audit trail' -ButtonPage 'audit' `
            -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; Version = $Version }
        Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $cfg.Environment -What $(switch ($end) {
            'done' { if ($setKey) { "Invardia Support changed the setting $setKey ($ticket)" } else { "Invardia Support applied a fix ($ticket)" } }
            'partly' { "A change by Invardia Support is only partly done ($ticket)" } 'notShown' { "Invardia Support made a change, not shown by Microsoft yet ($ticket)" }
            'refused' { "A change by Invardia Support was refused ($ticket)" } 'failed' { "A change by Invardia Support failed ($ticket)" } default { "Invardia Support asked for a change ($ticket)" } })) -Html $html
    } catch { @{ Sent = $false; Reason = "not mailed: $($_.Exception.Message)" } }
}

# ---- MAIL-RETRY (2.1.74, Invardia 2026-11-26): an unsent Support fix notice is sent again ------------------------------
# The record of a Support app action is its eps.JobRequest row (Job Config, RequestedBy app:<the Support app>) - the audit
# trail is append-only (DENY UPDATE) and cannot be marked. NoticeSentAtUtc is set only when the notice went out. The tick
# sends an unsent one again once an hour, and at once after a passed mail probe (Invoke-EpsMailRestrictionCheck verified:
# the Backup job's daily check, the check before a process's first send). After 7 days it is given up: counted in the
# heartbeat (Mail.noticesGivenUp + Mail.noticesGivenUpOldestUtc) and shown on the Overview's Invardia support section.
$script:EpsSupportNoticeDays = 7
$script:EpsNoticeResendActive = $false

function Split-EpsSupportNoticeBacklog {
    # PURE. Unsent notices (rows with UpdatedAtUtc = when the fix was applied) -> @{ Due = under -Days old; GivenUp = older }
    param([object[]]$Rows = @(), [datetime]$NowUtc = [datetime]::UtcNow, [int]$Days = $script:EpsSupportNoticeDays)
    $r = @($Rows | Where-Object { $_ -and $_.UpdatedAtUtc -and $_.UpdatedAtUtc -isnot [DBNull] })
    $cut = $NowUtc.AddDays(-$Days)
    @{ Due = @($r | Where-Object { [datetime]$_.UpdatedAtUtc -gt $cut }); GivenUp = @($r | Where-Object { [datetime]$_.UpdatedAtUtc -le $cut }) }
}

function Set-EpsSupportNoticeSent {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RequestId)
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $RequestId } -Query 'UPDATE eps.JobRequest SET NoticeSentAtUtc = SYSUTCDATETIME(), NoticeClaimAtUtc = NULL WHERE RequestId = @id AND NoticeSentAtUtc IS NULL')
}

function Request-EpsSupportNoticeClaim {
    # 2.1.75 review L3: $true when THIS caller claimed the unsent notice (no claim yet, or one older than 10 min); $false = another
    # sender has it, or it was sent meanwhile. One UPDATE, so two senders can never both get it.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RequestId)
    1 -eq [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $RequestId } -Query 'UPDATE eps.JobRequest SET NoticeClaimAtUtc = SYSUTCDATETIME() WHERE RequestId = @id AND NoticeSentAtUtc IS NULL AND (NoticeClaimAtUtc IS NULL OR NoticeClaimAtUtc < DATEADD(MINUTE, -10, SYSUTCDATETIME()))')
}

function Get-EpsSupportNoticeState {
    # the given-up notices (unsent, older than 7 days) of the enrolled Support app: @{ GivenUp; OldestUtc } - for the
    # heartbeat. Never throws ($null when it cannot be read).
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$Days = $script:EpsSupportNoticeDays)
    try {
        $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = $Days } -Query @'
SELECT COUNT(*) AS GivenUp, MIN(q.UpdatedAtUtc) AS OldestUtc FROM eps.JobRequest q
WHERE q.Job = N'Config' AND q.NoticeSentAtUtc IS NULL AND q.Status IN (N'Done', N'Failed', N'Refused') AND q.UpdatedAtUtc <= DATEADD(DAY, -@d, SYSUTCDATETIME())
  AND q.RequestedBy = N'app:' + (SELECT TOP (1) LOWER(LTRIM(RTRIM(CONVERT(NVARCHAR(400), s.Value)))) FROM eps.Setting s WHERE s.Name = N'Security.SupportApp')
'@)[0]
        @{ GivenUp = [int]$row.GivenUp; OldestUtc = $(if ($row.OldestUtc -is [DBNull]) { $null } else { $row.OldestUtc }) }
    } catch { $null }
}

function Invoke-EpsSupportNoticeResend {
    <#
      Sends again the Support app's fix notices that were not sent and are under 7 days old (the mail rebuilt from the
      request row: the fix, the ticket in its reason, the result and when it was applied - the same mail). Never throws;
      never runs inside itself (a send's own first-send check would start it again). @{ Resent; Failed; Lines }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version = '', [datetime]$NowUtc = [datetime]::UtcNow)
    # the footer's version: the caller's, else the VERSION file this code shipped with (the probe's call knows none)
    if (-not $Version) { $Version = try { ([IO.File]::ReadAllText((Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'VERSION'))).Trim() } catch { '2.0.0' } }
    $out = @{ Resent = 0; Failed = 0; Claimed = 0; Lines = [System.Collections.Generic.List[string]]::new() }
    if ($script:EpsNoticeResendActive) { return $out }
    $script:EpsNoticeResendActive = $true
    try {
        $sup = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.Setting WHERE Name = N'Security.SupportApp'")".Trim().ToLowerInvariant()
        if (-not $sup) { return $out }
        $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ a = "app:$sup"; d = ($script:EpsSupportNoticeDays + 1) } -Query @'
SELECT TOP (50) RequestId, RequestedBy, Scope, Status, StatusText, UpdatedAtUtc FROM eps.JobRequest
WHERE Job = N'Config' AND RequestedBy = @a AND NoticeSentAtUtc IS NULL AND Status IN (N'Done', N'Failed', N'Refused') AND UpdatedAtUtc > DATEADD(DAY, -@d, SYSUTCDATETIME())
ORDER BY UpdatedAtUtc
'@)
        $b = Split-EpsSupportNoticeBacklog -Rows $rows -NowUtc $NowUtc
        foreach ($x in $b.Due) {
            # 2.1.75 review L3: claim the row first - the tick and a passed probe (the Backup job) may resend at the same time;
            # only the sender whose UPDATE took it sends (a claim older than 10 min is taken over: a sender that died)
            if (-not (Request-EpsSupportNoticeClaim -ConnectionString $ConnectionString -RequestId ([guid]$x.RequestId))) { $out.Claimed++; $out.Lines.Add("Support action notice of request $($x.RequestId): another sender has it - not sent here"); continue }
            $sc = try { "$($x.Scope)" | ConvertFrom-Json } catch { $null }
            $txt = if ($x.StatusText -is [DBNull]) { '' } else { "$($x.StatusText)" }
            $m = try { Send-EpsSupportActionMail -ConnectionString $ConnectionString -RequestedBy "$($x.RequestedBy)" -What "$(if ($sc) { "$($sc.method) $($sc.path)" })" -Reason "$(if ($sc.body) { $sc.body.reason })" -Result "$($x.Status) - $txt" -Version $Version -At ([datetime]$x.UpdatedAtUtc) -OldValue "$(if ($sc.body) { $sc.body.expected })" -NewValue "$(if ($sc.body) { $sc.body.value })" } catch { @{ Sent = $false; Reason = "$($_.Exception.Message)" } }
            if ($m.Sent) { Set-EpsSupportNoticeSent -ConnectionString $ConnectionString -RequestId ([guid]$x.RequestId); $out.Resent++ }
            else { try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [guid]$x.RequestId } -Query 'UPDATE eps.JobRequest SET NoticeClaimAtUtc = NULL WHERE RequestId = @id AND NoticeSentAtUtc IS NULL') } catch { }; $out.Failed++ }
            $out.Lines.Add("Support action notice of request $($x.RequestId) sent again: $(if ($m.Sent) { 'sent' } else { "NOT sent ($($m.Reason))" })")
        }
    } catch { $out.Lines.Add("the unsent Support action notices could not be sent again: $($_.Exception.Message)") }
    finally { $script:EpsNoticeResendActive = $false }
    $out
}

function Get-EpsTamperLiveValue {
    <# 2.1.160: the value of a watched tag in Microsoft Entra NOW, right before the mail about it -> @{ Read; Value }. Never throws (not read =
       the mail says what the last read said). #>
    param([Parameter(Mandatory)]$Row)
    try {
        $dev = "$($Row.ObjectType)" -eq 'Device'; $ext = if ($dev) { 'extensionAttributes' } else { 'onPremisesExtensionAttributes' }
        $o = Invoke-EpsGraph -Path "$(if ($dev) { 'devices' } else { 'users' })/$([uri]::EscapeDataString("$($Row.ObjectId)"))?`$select=id,$ext"
        if (-not $o -or -not "$($o.id)") { return @{ Read = $false; Value = '' } }
        @{ Read = $true; Value = "$($o.$ext.("$($Row.Attribute)"))" }
    } catch { @{ Read = $false; Value = '' } }
}

function Get-EpsTamperMailState {
    <# PURE. 2.1.160: what is true of ONE changed tag at the time of the mail -> @{ State = need | back | waiting | done | accepted; Text }.
       -Live = Get-EpsTamperLiveValue's answer. #>
    param([Parameter(Mandatory)]$Row, $Live = @{ Read = $false; Value = '' })
    $mk = Get-EpsRestoreMarker -Detail "$($Row.Detail)"
    $at = { param($v) if ($v -and $v -isnot [DBNull]) { "$(([datetime]$v).ToString('yyyy-MM-dd HH:mm')) UTC" } else { 'an unknown time' } }
    $same = { param($a, $b) [string]::Equals("$a", "$b", [StringComparison]::OrdinalIgnoreCase) }
    switch ("$($Row.Status)") {
        'Accepted' { return @{ State = 'accepted'; Text = "Accepted by $($Row.ResolvedBy) at $(& $at $Row.ResolvedAtUtc). The new value stays." } }
        'Restored' {
            if ($Live.Read -and (& $same $Live.Value $Row.NewValue)) { return @{ State = 'done'; Text = "Put back at $(& $at $Row.ResolvedAtUtc) by $($Row.ResolvedBy). Microsoft accepted it but still shows the changed value; that can take some minutes." } }
            return @{ State = 'done'; Text = "Put back at $(& $at $Row.ResolvedAtUtc) by $($Row.ResolvedBy)." }
        }
    }
    if ($mk.Kind -in 'queued', 'syncWait') { return @{ State = 'waiting'; Text = $(if ($mk.Kind -eq 'syncWait') { 'Being put back: written in Active Directory, waiting for the directory sync.' } else { 'Being put back: the hybrid worker writes the value to Active Directory.' }) } }
    if ($Live.Read -and -not (& $same $Live.Value $Row.NewValue) -and (& $same $Live.Value $Row.OldValue)) { return @{ State = 'back'; Text = 'The value from before is back, not through Entra Policy Suite. The entry is still open on the Tamper page.' } }
    if ($mk.Kind -eq 'notApplied') { return @{ State = 'need'; Text = "Could not be put back: $(($mk.Text -replace '^restore not applied:\s*', '').TrimEnd('.'))." } }
    @{ State = 'need'; Text = $(if ($Live.Read -and -not (& $same $Live.Value $Row.NewValue)) { "Open. The value is now '$($Live.Value)'." } else { 'Open. Not put back.' }) }
}

function Send-EpsTamperAlert {
    <#
    .SYNOPSIS
        The tamper monitor's alert (DESIGN §5.7a): ONE mail about the changed tags that were not told yet, the ones that need a person
        first (the HIGH ones first), each with what it means; the events are then marked AlertedAtUtc (an event is alerted once, a
        failed send is tried again by the next run). Allowed writers' changes are never alerted. A security alert: mailed at
        every alert level (ALERT-MAIL-1 pt 3). Not mailed (every recipient switched it off) = Skipped, never marked alerted.
        2.1.160: sent AFTER the automatic restore (Invoke-EpsTamperAutoRestore) and it says what is true then, read again right before the
        send: put back at ..., being put back, could not be put back, accepted. "Action needed" only when one of them needs a person. A change
        that was told and is settled later (the restore was read back or could not be written, somebody restored or accepted it) is told once
        more: its AlertedAtUtc is cleared when it is settled.
        Returns @{ Events; Need; Sent; Skipped; Reason }. (A break-glass account deleted, disabled or made again in Entra is no changed tag: it has its
        own mail, Send-EpsBreakGlassGoneAlert.)
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version = '2.0.0')
    $due = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT * FROM eps.TamperEvent WHERE AlertedAtUtc IS NULL AND Attribute NOT IN (N'breakGlassGone', N'breakGlassAccount') AND (Status = 'Open' OR (Status IN ('Restored', 'Accepted') AND ResolvedAtUtc > DATEADD(hour, -24, SYSUTCDATETIME()))) ORDER BY CASE Severity WHEN 'High' THEN 0 ELSE 1 END, FoundAtUtc")
    if (-not $due.Count) { return @{ Events = 0; Need = 0; Sent = $false; Reason = 'nothing new to alert' } }
    $n = 0
    $items = @(foreach ($e in $due) {
        $live = if ("$($e.Status)" -ne 'Accepted' -and $n -lt 50) { $n++; Get-EpsTamperLiveValue -Row $e } else { @{ Read = $false; Value = '' } }
        $s = Get-EpsTamperMailState -Row $e -Live $live
        [pscustomobject]@{ E = $e; State = $s.State; Text = $s.Text }
    })
    $need = @($items | Where-Object State -eq 'need'); $wait = @($items | Where-Object State -eq 'waiting'); $done = @($items | Where-Object State -in 'done', 'back'); $acc = @($items | Where-Object State -eq 'accepted')
    $cfg = Get-EpsMailConfig -ConnectionString $ConnectionString
    $highNeed = @($need | Where-Object { $_.E.Severity -eq 'High' }).Count; $high = @($due | Where-Object Severity -eq 'High').Count
    $parts = @($(if ($need.Count) { "$($need.Count) change(s) to watched tags not made by the engine$(if ($highNeed) { ", $highNeed HIGH" })" }), $(if ($done.Count) { "$($done.Count) changed tag(s) put back" }),
               $(if ($wait.Count) { "$($wait.Count) changed tag(s) being put back" }), $(if ($acc.Count) { "$($acc.Count) changed tag(s) accepted" })) | Where-Object { $_ }
    $what = $parts -join ', '
    $subject = New-EpsMailSubject -Environment $cfg.Environment -What $what -Severity $(if ($need.Count) { 'Action needed' } else { '' })
    $rows = @(foreach ($i in @($need + $wait + $done + $acc)) { $e = $i.E; [pscustomobject]@{ Severity = $e.Severity; Object = $e.ObjectName; Tag = "$($e.TagType) ($($e.Attribute))"; Change = "'$($e.OldValue)' -> '$($e.NewValue)'"; Who = $(if ($e.Initiator) { $e.Initiator } else { 'unknown' }); Found = ([datetime]$e.FoundAtUtc).ToString('yyyy-MM-dd HH:mm') + ' UTC'; Now = $i.Text } })
    $said = @($(if ($need.Count) { "$($need.Count) need(s) you" }), $(if ($done.Count) { "$($done.Count) put back" }), $(if ($wait.Count) { "$($wait.Count) being put back" }), $(if ($acc.Count) { "$($acc.Count) accepted" })) | Where-Object { $_ }
    $html = New-EpsMailBody -Summary "The Entra Policy Suite tamper monitor found $($items.Count) tag(s) that somebody or something else than Entra Policy Suite changed: $($said -join ', '). The tags drive the dynamic groups and the Conditional Access policies that read them, so a changed tag can move a user out of a policy (a break-glass value or a cleared Authentication tag takes the user out of MFA)." `
        -Rows $rows -Columns 'Severity', 'Object', 'Tag', 'Change', 'Who', 'Found', 'Now' `
        -WhatToDo $(if ($need.Count) { "Open the Tamper page and look at the $($need.Count) that need(s) you: Restore puts the engine's value back, Accept keeps the new one. A known writer (e.g. an HR provisioning app) can be added to the allow list in Settings > Tamper monitor." }
                    elseif ($wait.Count) { 'Nothing now. You get one more mail when the values are back, or when one could not be put back.' }
                    else { 'Nothing. If you do not know who made the change, the Tamper page has the details.' }) -ButtonText 'Open the Tamper page' -ButtonPage 'tamper' `
        -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; Version = $Version; PortalEnvironmentId = "$($cfg.InvardiaEnvironmentId)" }
    # 2.1.142 MAIL-2 pts 1 + 2: each recipient's Notifications settings (Tamper Detection on / off, his severity floor); a HIGH value
    # is the pinned security alert eps.tamper.high - it reaches everyone it is addressed to (also when it was put back: somebody changed it)
    $r = Send-EpsMail -Config $cfg -Subject $subject -Html $html -Importance $(if ($highNeed) { 'high' } else { 'normal' }) -PrefType 'tamper' -Severity $(if ($high) { 'critical' } else { 'warning' }) -AlertId $(if ($high) { 'eps.tamper.high' } else { '' }) -SecurityAlert
    $mailed = [bool]$r.Sent -and -not $r.Skipped   # 2.1.145: AlertedAtUtc = mailed (the heartbeat's lastMail reads it)
    if ($mailed) {
        $ids = (@($due | ForEach-Object { [long]$_.EventId }) -join ',')
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query "UPDATE eps.TamperEvent SET AlertedAtUtc = SYSUTCDATETIME() WHERE EventId IN ($ids)" | Out-Null
    }
    @{ Events = $due.Count; Need = $need.Count; High = $high; Sent = $mailed; Skipped = [bool]$r.Skipped; Reason = $r.Reason; Subject = $subject }
}

# ==== REPORT-MAIL-1 (2.1.99, owner 2026-12-07) =========================================================================
# "Mail this": a report or list page mailed to people on a schedule (daily / weekly / when it changes) - a summary in the
# mail and the rows as an Excel file - and the alert kinds each recipient wants (runs needing attention, tamper, a silent
# worker, Conditional Access findings, changes waiting for a grant, groups out of step), one mail per problem (framework
# ALERT-MAIL-1 + ALERT-QUIET-1, applied to these mails). The subscriptions are eps.ReportMail rows (an Admin's signed
# request, written by the engine). They are SENT BY THE ENGINE only - the hourly TargetingReports job calls
# Invoke-EpsReportMailSchedule - never by the web app, through the install's one sender (Send-EpsMail, ONE-SENDER-1).
# A report never carries more than the recipient's role may see: the grid's own export route builds it AS THE RECIPIENT
# (his app role and his package roles - Invoke-EpsWebExportJob, the large-export path), and it goes only to a person with
# an Entra Policy Suite role (eps.WebAccess) whose address is in one of the tenant's verified domains (MAIL-TENANT-1).

$script:EpsAlertKinds = [ordered]@{
    # (2.1.111 CUSTOMER-TRUST-LAYER-1: the customer's own root certificates - expiry 30 / 14 / 7 / 0 days, not carried - go with the
    # platform's own alerts, so every admin who gets the update and support link alerts gets them; no new kind to tick)
    # WIZARD-1 v2 mail recipients (2.1.116, Invardia ruling option A 2026-12-10): Notice = the kind's mails are NOTIFICATION-ONLY -
    # the text names only this install's own jobs, versions, minutes and run counts (Get-EpsUplinkAlerts: eps.job.*, eps.update.*,
    # eps.uplink.*, eps.worker.silent), never a tenant object, a finding or report rows - so a subscription of ONLY such kinds may
    # also go to a mail-enabled group or an address outside the tenant. Every other kind tells about the tenant (foreign changes
    # to tag values, Conditional Access findings, prepared Intune changes, groups out of step): role-holders only.
    # 2.1.117 (review C M1): the customer's own root certificate alerts (eps.trust.*) stay under 'runs' but are NOT notice-only -
    # cert-expiry names the certificate's SUBJECT, not-mounted names the parts: they go to ROLE-HOLDERS only, never to a plain
    # address or a group, also in a notification-only subscription ($script:EpsAlertDataPrefixes, Test-EpsAlertNoticeOnly).
    runs      = @{ Label = 'Runs needing attention'; Prefix = @('eps.job.', 'eps.update.', 'eps.uplink.', 'eps.trust.', 'eps.licence.'); Area = ''; Notice = $true }
    tamper    = @{ Label = 'Tamper Detection of Attribute Changes'; Prefix = @('eps.tamper.'); Area = ''; Notice = $false }
    worker    = @{ Label = 'Hybrid worker not reporting'; Prefix = @('eps.worker.'); Area = ''; Notice = $true }
    ca        = @{ Label = 'Conditional Access findings'; Prefix = @('eps.ca.'); Area = 'CA'; Notice = $false }
    grant     = @{ Label = 'Changes waiting for a grant or an approver'; Prefix = @('eps.targeting.waiting'); Area = 'any'; Notice = $false }
    outofstep = @{ Label = 'Target groups out of sync'; Prefix = @('eps.targeting.out-of-step'); Area = 'any'; Notice = $false }
}
# 2.1.117 (review C M1): alerts inside a Notice kind that DO carry customer data - mailed to role-holders only
$script:EpsAlertDataPrefixes = @('eps.trust.', 'eps.licence.refused')   # 2.1.160: why a licence was refused can name a tenant; that it ends names a date only
function Test-EpsAlertNoticeOnly {
    <# PURE. May ONE alert go to a plain address (a mail-enabled group, an address outside the tenant)? Its kind is a Notice
       kind with no area, and it is not one of the data alerts inside it ($script:EpsAlertDataPrefixes: eps.trust.*). #>
    param([string]$AlertId)
    $k = Get-EpsAlertKindOf $AlertId
    if (-not $k -or -not $script:EpsAlertKinds[$k].Notice -or "$($script:EpsAlertKinds[$k].Area)") { return $false }
    -not @($script:EpsAlertDataPrefixes | Where-Object { "$AlertId".StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count
}
# the refusal every check says for a recipient of a mail that carries data (the save, the send, the page)
$script:EpsReportMailNoRole = 'holds no role in Entra Policy Suite'

function Test-EpsReportMailNoticeOnly {
    <# PURE. WIZARD-1 v2 (option A): $true when a subscription carries NO tenant or report data - kind alerts and every alert
       kind picked is a Notice kind ($script:EpsAlertKinds). A report ("Mail this") never is. Then a recipient may be any
       mail address (a mail-enabled group, an address outside the tenant); otherwise only a person with an EPS role. #>
    param([string]$Kind, [object[]]$AlertKinds = @())
    if ("$Kind".Trim().ToLowerInvariant() -ne 'alerts') { return $false }
    $ks = @($AlertKinds | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    if (-not $ks.Count) { return $false }
    -not @($ks | Where-Object { -not $script:EpsAlertKinds.Contains($_) -or -not $script:EpsAlertKinds[$_].Notice }).Count
}
$script:EpsAlertLevels = @('critical', 'standard', 'everything')

# 2.1.142 ALERT-MAIL-1 point 3 (framework: "A card with Critical only / Standard (default) / Everything, per install ... listed on
# the Settings page (SETTING-PAGE-1) and audited when changed"): the install's ONE alert level is the setting Mail.AlertLevel
# (engine/settings/catalog.json, Settings > Alert mail > Alert level; a save is audited as every setting is). Once it is SAVED it is the
# level of every alert subscription and of the heartbeat's Alerts.level; while it was never saved each subscription keeps the level
# it was saved with (as before - nothing changes for an install until someone picks a level). Critical alerts go at every level.
function Get-EpsInstallAlertLevel {
    # The SAVED install alert level ('critical' | 'standard' | 'everything'), '' when it was never saved or cannot be read. Never throws.
    param([string]$ConnectionString)
    if (-not $ConnectionString) { return '' }
    try {
        $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.Setting WHERE Name = N'Mail.AlertLevel'"
        $x = if ($null -eq $v -or $v -is [DBNull]) { '' } else { "$v".Trim().ToLowerInvariant() }
        if ($x -in $script:EpsAlertLevels) { $x } else { '' }
    } catch { '' }
}

function Resolve-EpsAlertLevel {
    # PURE. ALERT-MAIL-1 pt 3: the level one alert subscription mails at - the install's saved level, else the subscription's own,
    # else 'standard' (the default)
    param([string]$Install = '', [string]$Subscription = '')
    $i = "$Install".Trim().ToLowerInvariant(); if ($i -in $script:EpsAlertLevels) { return $i }
    $s = "$Subscription".Trim().ToLowerInvariant(); if ($s -in $script:EpsAlertLevels) { return $s }
    'standard'
}
$script:EpsReportMailHourUtc = 6   # a daily / weekly report goes at the first hourly check from 06:00 UTC

# 2.1.114 CT-MAIL-5 (Invardia, the shared text of every product; {product} = Entra Policy Suite) - byte for byte: the mail's
# subject and text and the Home line when the customer CA layer cannot be read
. (Join-Path $PSScriptRoot 'EPS-CustomerTrustText.ps1')   # 2.1.115: the whole shared text set (CT-MAIL / CT-GUI / CT-NET / CT-SCRIPT)
$script:EpsCtMail5 = [ordered]@{
    Title = (Get-EpsCtMail -N 5).Title
    Text  = (Get-EpsCtMail -N 5).Text
}

function Get-EpsTrustLayerStage {
    <# PURE. 2.1.111 CUSTOMER-TRUST-LAYER-1: ONE days-left rule for the alert (EPS-Uplink) and the app's view (EPS-WebApi) - days
       left = the whole days until notAfter, rounded UP (23 h left = 1 day); expired at or after notAfter. Stage: expired | 7 | 14 |
       30 | ok. -> @{ Days; Stage } #>
    param([Parameter(Mandatory)][datetime]$NotAfterUtc, [datetime]$NowUtc = [datetime]::UtcNow)
    $t = ($NotAfterUtc.ToUniversalTime() - $NowUtc.ToUniversalTime()).TotalDays
    $d = [int][math]::Ceiling($t)
    $stage = if ($t -le 0) { 'expired' } elseif ($d -le 7) { '7' } elseif ($d -le 14) { '14' } elseif ($d -le 30) { '30' } else { 'ok' }
    @{ Days = $(if ($t -le 0) { 0 } else { $d }); Stage = $stage }
}

function Get-EpsAlertKindOf {
    # PURE. The alert kind of one alert id ('' = none of the kinds)
    param([string]$AlertId)
    foreach ($k in $script:EpsAlertKinds.Keys) { foreach ($p in $script:EpsAlertKinds[$k].Prefix) { if ("$AlertId".StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) { return $k } } }
    ''
}

function Test-EpsAlertLevel {
    # PURE. ALERT-MAIL-1 pt 3: is a severity mailed at this level? critical = critical only; standard (the default) = critical
    # and warning; everything = every alert. A critical alert is mailed at every level.
    param([string]$Severity, [string]$Level = 'standard')
    $s = "$Severity".ToLowerInvariant()
    if ($s -eq 'critical') { return $true }
    switch ("$Level".ToLowerInvariant()) { 'critical' { $false } 'everything' { $true } default { $s -eq 'warning' } }
}

function Test-EpsMailAlertLevelGate {
    # PURE. 2.1.145 ALERT-MAIL-1 pt 3 for every warning mail (Send-EpsMail): -Level = the install's SAVED level ('' = never saved:
    # no gate, as before). A mail with no severity, a critical or a pinned one always goes. -> @{ Send; Reason }
    param([string]$Severity = '', [string]$Level = '', [switch]$Pinned)
    $s = "$Severity".Trim().ToLowerInvariant(); $l = "$Level".Trim().ToLowerInvariant()
    if (-not $s -or $Pinned -or $s -eq 'critical' -or $l -notin $script:EpsAlertLevels) { return @{ Send = $true; Reason = '' } }
    if (Test-EpsAlertLevel -Severity $s -Level $l) { return @{ Send = $true; Reason = '' } }
    @{ Send = $false; Reason = "not mailed: a $s mail, and the install's alert level is $l (Settings > Alert mail > Alert level)" }
}

function Test-EpsReportMailDue {
    # PURE. A report is due: daily = not mailed yet this UTC day and it is 06:00 UTC or later; weekly = a Monday from 06:00
    # UTC and not mailed in the last 6 days; changes = at every check (it is mailed only when its rows changed)
    param([string]$Frequency, $LastSentUtc, [datetime]$NowUtc = [datetime]::UtcNow)
    $last = if ($LastSentUtc -is [datetime]) { $LastSentUtc } else { $null }
    switch ("$Frequency") {
        'daily'   { return ($NowUtc.Hour -ge $script:EpsReportMailHourUtc -and (-not $last -or $last.Date -lt $NowUtc.Date)) }
        'weekly'  { return ($NowUtc.DayOfWeek -eq [DayOfWeek]::Monday -and $NowUtc.Hour -ge $script:EpsReportMailHourUtc -and (-not $last -or ($NowUtc - $last).TotalDays -ge 6)) }
        'changes' { return $true }
    }
    $false
}

# 2.1.138 ALERTS-READ-1: the sources the open alerts are read from, and the alert ids each one gives. A source that could not be READ is
# not "nothing open": its alerts are neither resolved nor reminded, and the heartbeat's Alerts block is not complete
$script:EpsAlertParts = [ordered]@{
    'job runs'               = @('eps.job.repeat-failure', 'eps.job.throttle-stuck', 'eps.job.failed-daily', 'eps.job.stopped-outside')
    'stuck threshold'        = @('eps.job.throttle-stuck')
    'job schedules'          = @('eps.job.failed-daily')
    'running jobs'           = @('eps.job.silent-run')
    'update stops'           = @('eps.update.stopped')
    'update waits'           = @('eps.update.blocked')
    'licence'                = @('eps.licence.refused', 'eps.licence.ends')
    'signed requests'        = @('eps.security.mode-changed-outside')   # 2.1.139 SIGNED-MODE-VISIBLE-1 (raised only once Invardia lists the id)
    'root certificates'      = @('eps.trust.*')
    'support link'           = @('eps.uplink.refused')
    'tamper events'          = @('eps.tamper.*')
    'Conditional Access findings' = @('eps.ca.*')
    'hybrid worker'          = @('eps.worker.*')
    'targeting requests'     = @('eps.targeting.waiting')
    'targeting groups'       = @('eps.targeting.out-of-step')
}
function Test-EpsAlertPartFailed {
    # PURE. Does this alert id come from a source that could not be read this time? -Failed: the names of $script:EpsAlertParts
    param([string]$AlertId, [string[]]$Failed = @())
    $AlertId = ("$AlertId" -split '\|', 2)[0]   # 2.1.138: a per-job key (<alert id>|<job>) comes from the same source
    foreach ($p in @($Failed | Where-Object { $_ })) { foreach ($rx in @($script:EpsAlertParts["$p"])) { if ($rx -and "$AlertId" -like $rx) { return $true } } }
    $false
}

function Get-EpsAlertObjectOf {
    <# PURE. 2.1.160: WHAT an alert is about, for the alerts that can change their name while the fault is the same one: the job of an
       eps.job.* alert (<alert id>|<job>, or -Object), 'Update' for an eps.update.* one; '' for every other (its id is the problem). #>
    param([string]$Key, [string]$Object = '', [string]$Text = '')
    $p = "$Key" -split '\|', 2
    if ($p[0] -like 'eps.update.*') { return 'Update' }
    if ($p[0] -notlike 'eps.job.*') { return '' }
    if ($p.Count -gt 1 -and $p[1]) { return $p[1] }
    if ($Object) { return $Object }
    if ("$Text" -cmatch '^The ([A-Za-z]+) (job|run) ') { return $Matches[1] }   # mailed before 2.1.160: only its text names the job
    ''
}

function Get-EpsAlertEnd {
    <# 2.1.160: an alert that was mailed is not open any more - WAS IT SEEN SOLVED? -> @{ Solved; Text (what was seen, '' = nothing to add) }.
       A job or an update alert ends also when the job stands still or its runs are too old to be read: solved only when the job's newest
       finished run ended well. Records Invardia refused only grow old: never seen solved. Every other alert is read from what is there now
       (a tag, a policy, a worker): gone = solved. A read that fails = not seen solved. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Key, [string]$Text = '')
    if ($Key -like 'eps.uplink.refused*') { return @{ Solved = $false; Text = 'Nothing more was refused in the last 24 hours.' } }
    if ($Key -like 'eps.licence.ends*') {
        try {
            $l = Get-EpsLicenceNow -ConnectionString $ConnectionString
            if ($l -and "$($l.Status)" -eq 'Valid') { return @{ Solved = $true; Text = "The licence is valid until $(([datetime]$l.ValidTo).ToString('yyyy-MM-dd'))." } }
            return @{ Solved = $false; Text = $(if ($l -and $l.ValidTo) { "The licence ended on $(([datetime]$l.ValidTo).ToString('yyyy-MM-dd')) and no new one came, so only the Community features go on." } else { 'There is no valid licence here now, so only the Community features go on.' }) }
        } catch { return @{ Solved = $false; Text = '' } }
    }
    if ($Key -notlike 'eps.job.*' -and $Key -notlike 'eps.update.*') { return @{ Solved = $true; Text = '' } }
    $job = Get-EpsAlertObjectOf -Key $Key -Text $Text
    if (-not $job) { return @{ Solved = $false; Text = '' } }
    try {
        $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $job } -Query "SELECT TOP (1) Job, Status, HeldReason, EndedAtUtc, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_VALUE(SummaryJson, '$.PartialKind') END AS PartialKind FROM eps.Run WHERE Job = @j AND EndedAtUtc IS NOT NULL AND Status NOT IN ('Running', 'Cancelled') ORDER BY EndedAtUtc DESC")[0]
    } catch { return @{ Solved = $false; Text = '' } }
    if (-not $r -or -not (Get-Command Test-EpsRunIncomplete -ErrorAction SilentlyContinue)) { return @{ Solved = $false; Text = '' } }
    $jn = if ($job -eq 'Tick') { 'engine check' } else { "$job run" }
    $at = "$(([datetime]$r.EndedAtUtc).ToString('yyyy-MM-dd HH:mm')) UTC"
    $bad = Test-EpsRunIncomplete -Job $job -Status "$($r.Status)" -HeldReason "$($r.HeldReason)" -PartialKind "$($r.PartialKind)"
    if (-not $bad -and $job -eq 'Update' -and "$($r.HeldReason)" -match 'not installed|waits for the database setup identity|the check did not complete|waited \d{1,4} min') { $bad = $true }
    if ($bad) { return @{ Solved = $false; Text = "The last $jn ended $at and did not complete." } }
    @{ Solved = $true; Text = "The last $jn completed at $at." }
}

function Get-EpsAlertToldText {
    <# 2.1.160: does the mail say that Invardia support knows? Only what is so: the support link and its alerts are on, and the record of
       this fault was taken - the alert itself (eps.UplinkState 'alert:<id>', not one Invardia refused) or the failed run (the job's
       'watermark:' is past the time the fault began, and nothing was skipped since). The link works (a heartbeat was taken in the last day)
       but has not sent it yet = it says that. Else it says that nobody was told. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Alert, [datetime]$NowUtc = [datetime]::UtcNow)
    $no = 'Invardia support has not been told. If you need help, send Invardia support the log of the run.'
    try {
        foreach ($n in 'Uplink.Enabled', 'Uplink.Alerts.Enabled') { if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name $n -Default 'true')" -ne 'true') { return $no } }
        $job = Get-EpsAlertObjectOf -Key "$(if ($Alert.Key) { $Alert.Key } else { $Alert.AlertId })" -Object "$($Alert.Object)"
        $st = @{}; foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ a = "alert:$($Alert.AlertId)"; w = "watermark:$(Get-EpsUplinkJobId $job)" } -Query "SELECT Name, Value FROM eps.UplinkState WHERE Name IN (@a, @w, N'uplink.skipped', N'heartbeat')")) { if ($x.Value -isnot [DBNull]) { $st["$($x.Name)"] = "$($x.Value)" } }
        $from = if ($Alert.FirstSeenUtc) { [datetime]::SpecifyKind([datetime]$Alert.FirstSeenUtc, 'Utc') }
        $ep = try { "$($st["alert:$($Alert.AlertId)"])" | ConvertFrom-Json } catch { $null }
        # one alert record names ONE job: with several failing jobs only the run record proves that this one was told
        $one = "$($Alert.AlertId)" -like 'eps.update.*'
        $sent = if ($ep -and $ep.refused -ne $true) { ConvertFrom-EpsUplinkTime "$($ep.sentUtc)" }
        $mark = ConvertFrom-EpsUplinkTime "$($st["watermark:$(Get-EpsUplinkJobId $job)"])"
        $skip = try { ConvertFrom-EpsUplinkTime "$(("$($st['uplink.skipped'])" | ConvertFrom-Json).lastUtc)" } catch { $null }
        $told = ($one -and $sent) -or ($mark -and $from -and $mark -ge $from -and -not ($skip -and $skip -ge $from))
        if (-not $told) {
            $beat = ConvertFrom-EpsUplinkTime "$($st['heartbeat'])"
            return $(if ($beat -and ($NowUtc - $beat).TotalHours -lt 24 -and -not ($skip -and $from -and $skip -ge $from)) { 'Invardia support has not been told yet. The support link sends it at its next run, within about an hour.' } else { $no })
        }
        if ($one) { 'Invardia support has been told; no action is needed on your side unless support asks.' } else { 'Invardia support has been told.' }
    } catch { $no }
}

function Get-EpsReportMailAlertPlan {
    <#
      PURE. 2.1.160: one fault, one problem - an alert that only changes its name (a daily job's first failure, then three in a row; an
      update that waited, then stopped) goes on as the same problem: no "resolved", and a new mail only when it became critical. An update
      alert takes the place of the job alert of the Update job. -Hidden = alerts that are open but not wanted at this level now: kept
      silently, never "resolved". -Ends (key -> Get-EpsAlertEnd's answer) for what was mailed and is gone: not seen solved = Kind 'ended'
      (it says so), never 'resolved'; not given = solved, as before.
      PURE. ALERT-MAIL-1 pt 2 + ALERT-QUIET-1 for one alert subscription. -Open = the open alerts it wants now (AlertId,
      Severity, ActionText, Page); -State = what it mailed before (alertId -> @{ first; last; n; sev; text; page }).
      One problem, one mail: a NEW problem is mailed once; while it stays open at most ONE "still happening (N checks)"
      reminder per 24 h; a "resolved" mail only for a problem that was mailed. The thresholds are the alert's own
      (Get-EpsUplinkAlerts: 3 runs in a row that did not complete, a worker silent over 60 min) - below them nothing is
      open: still recorded in the app and the heartbeat, never mailed. Returns @{ Mails = @(@{ Kind = new | reminder |
      resolved; Alert; Count; Since }); State = the new state }.
      -Failed (2.1.138): the sources that could not be read - an alert of one of them that was mailed before gets no "resolved" and no
      reminder, and its state stays as it was; everything from the sources that were read goes on as always.
      2.1.138 (Invardia's audit): a problem is the alert id AND its object - an alert with a Key (<alert id>|<job>) is its own problem, so a second
      failing job is mailed while the first is still open. What was mailed before this release (kept under the id alone) goes on as the
      job(s) its text names: no second "new" mail and no false "resolved".
    #>
    param([object[]]$Open = @(), [System.Collections.IDictionary]$State = @{}, [datetime]$NowUtc = [datetime]::UtcNow, [string[]]$Failed = @(), [string[]]$Hidden = @(), [System.Collections.IDictionary]$Ends = @{})
    $keyOf = { param($a) if ("$($a.Key)") { "$($a.Key)" } else { "$($a.AlertId)" } }
    $Open = @($Open | Where-Object { $_ -and "$($_.AlertId)" })
    $upd = [bool]@($Open | Where-Object { "$($_.AlertId)" -like 'eps.update.*' }).Count
    if ($upd) { $Open = @($Open | Where-Object { -not ("$($_.AlertId)" -like 'eps.job.*' -and (Get-EpsAlertObjectOf -Key (& $keyOf $_) -Object "$($_.Object)") -eq 'Update') }) }
    $openKeys = @($Open | ForEach-Object { & $keyOf $_ }); $rank = @{ info = 0; warning = 1; critical = 2 }
    $mails = [System.Collections.Generic.List[object]]::new(); $new = [ordered]@{}
    $now = $NowUtc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
    $txt = { param($a) $t = "$($a.ActionText)"; if ($t.Length -gt 600) { $t.Substring(0, 600) } else { $t } }
    $was = @{}; foreach ($k in @($State.Keys)) { $was["$k"] = $State[$k] }; $moved = @{}
    foreach ($a in $Open) {
        if (-not $a -or -not "$($a.AlertId)") { continue }
        $id = if ("$($a.Key)") { "$($a.Key)" } else { "$($a.AlertId)" }; $s = $was[$id]
        if (-not $s -and "$($a.Key)" -and $was.ContainsKey("$($a.AlertId)") -and "$($was["$($a.AlertId)"].text)" -cmatch "(?<![A-Za-z])$([regex]::Escape("$($a.Object)"))(?![A-Za-z])") { $s = $was["$($a.AlertId)"]; $moved["$($a.AlertId)"] = $true }
        if (-not $s) {
            # the same job (or the update) under another alert name: the problem goes on
            $ob = Get-EpsAlertObjectOf -Key $id -Object "$($a.Object)"
            # every earlier alert of the same object goes on in this one (an update that waited, then failed as a job, then stopped = ONE problem); the one of the same kind first
            $froms = if ($ob) { @($was.Keys | Where-Object { $openKeys -notcontains $_ -and $Hidden -notcontains $_ -and -not $moved[$_] -and (Get-EpsAlertObjectOf -Key $_ -Text "$($was[$_].text)") -eq $ob } | Sort-Object { if (("$_" -split '\.')[1] -eq ("$($a.AlertId)" -split '\.')[1]) { 0 } else { 1 } }, { $_ }) } else { @() }
            $froms = @($froms | Where-Object { $_ }); $from = if ($froms.Count) { $froms[0] } else { $null }
            if ($from) {
                $s = $was[$from]; foreach ($f2 in $froms) { $moved[$f2] = $true }
                if ([int]$rank["$($a.Severity)"] -gt [int]$rank["$($s.sev)"]) {
                    $mails.Add(@{ Kind = 'new'; Alert = $a; Count = [int]$s.n + 1; Since = "$($s.first)"; Key = $id })
                    $new[$id] = [ordered]@{ first = "$($s.first)"; last = $now; n = [int]$s.n + 1; sev = "$($a.Severity)"; text = (& $txt $a); page = "$($a.Page)" }
                    continue
                }
            }
        }
        if (-not $s) {
            $mails.Add(@{ Kind = 'new'; Alert = $a; Count = 1; Since = $now })
            $new[$id] = [ordered]@{ first = $now; last = $now; n = 1; sev = "$($a.Severity)"; text = (& $txt $a); page = "$($a.Page)" }
            if ("$($a.Stage)") { $new[$id].stage = "$($a.Stage)" }
            continue
        }
        if (Test-EpsAlertPartFailed -AlertId $id -Failed $Failed) { $new[$id] = $s; continue }
        $n = [int]$s.n + 1
        # 2.1.111 (CUSTOMER-TRUST-LAYER-1, reviewer B): an alert with a Stage (the certificate expiry: 30 / 14 / 7 / expired) is
        # mailed again ONLY when its stage changes - a new mail, never a daily reminder; its state keeps the stage
        if ("$($a.Stage)") {
            $changed = "$($s.stage)" -cne "$($a.Stage)"
            if ($changed) { $mails.Add(@{ Kind = 'new'; Alert = $a; Count = $n; Since = "$($s.first)" }) }
            $new[$id] = [ordered]@{ first = "$($s.first)"; last = $(if ($changed) { $now } else { "$($s.last)" }); n = $n; sev = "$($a.Severity)"; text = (& $txt $a); page = "$($a.Page)"; stage = "$($a.Stage)" }
            continue
        }
        $last = [datetime]::MinValue
        $okLast = [datetime]::TryParse("$($s.last)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$last)
        $remind = (-not $okLast) -or ($NowUtc.ToUniversalTime() - $last).TotalHours -ge 24
        if ($remind) { $mails.Add(@{ Kind = 'reminder'; Alert = $a; Count = $n; Since = "$($s.first)" }) }
        $new[$id] = [ordered]@{ first = "$($s.first)"; last = $(if ($remind) { $now } else { "$($s.last)" }); n = $n; sev = "$($a.Severity)"; text = (& $txt $a); page = "$($a.Page)" }
    }
    foreach ($id in @($State.Keys)) {
        if ($new.Contains("$id") -or $moved["$id"]) { continue }
        $s = $State[$id]
        if (Test-EpsAlertPartFailed -AlertId "$id" -Failed $Failed) { $new["$id"] = $s; continue }   # not read is not resolved
        if ($upd -and "$id" -like 'eps.job.*' -and (Get-EpsAlertObjectOf -Key "$id" -Text "$($s.text)") -eq 'Update') { continue }   # 2.1.160: both were mailed before: the update alert goes on alone
        if ($Hidden -contains "$id") { $new["$id"] = $s; continue }   # 2.1.160: still open, only not wanted at this level
        $end = $Ends["$id"]
        $mails.Add(@{ Key = "$id"; End = "$($end.Text)"; Kind = $(if ($end -and -not $end.Solved) { 'ended' } else { 'resolved' }); Alert = @{ AlertId = ("$id" -split '\|', 2)[0]; Severity = "$($s.sev)"; ActionText = "$($s.text)"; Page = "$($s.page)" }; Count = [int]$s.n; Since = "$($s.first)" })
    }
    @{ Mails = @($mails); State = $new }
}

function ConvertFrom-EpsReportMailState {
    # PURE. 2.1.110 mail rate limit fail closed: an alert subscription's State text -> the map (empty / no text = nothing mailed
    # yet = @{}); text that is not a JSON object = $null (UNREADABLE - the caller sends no mail)
    param([AllowEmptyString()][AllowNull()][string]$Text)
    if (-not "$Text".Trim()) { return @{} }
    $s = try { "$Text" | ConvertFrom-Json -AsHashtable } catch { $null }
    if ($s -is [System.Collections.IDictionary]) { return $s }
    $null
}

function Get-EpsReportMailAlerts {
    <#
      The open alerts of every kind, each with AlertId, Severity (critical | warning | info), ActionText (what happened and
      the one next step) and Page: the uplink's alert facts (Get-EpsUplinkAlerts - runs, tamper, worker, Conditional Access;
      the same thresholds as Invardia's alerts) plus two of the targeting packages: prepared changes waiting for a write
      grant or a second approver, and target groups out of step. Never throws.
      2.1.138 ALERTS-READ-1: a source that cannot be read is SAID, never taken as "nothing open": -Failed (a dictionary the caller gives)
      gets <source> = <why> for each one, and the console log names it. An empty -Failed after the call = every source was read.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow, [System.Collections.IDictionary]$Failed = @{}, [switch]$PerJob)   # -PerJob: one alert per failing job (the mails)
    $out = [System.Collections.Generic.List[object]]::new()
    $miss = { param($part, $err) $Failed["$part"] = (("$($err.Exception.Message)") -split "`n")[0] }
    # (the uplink's own sources each say their failure in -Failed; a throw = none of them is known)
    try { foreach ($a in @(Get-EpsUplinkAlerts -ConnectionString $ConnectionString -NowUtc $NowUtc -Failed $Failed -PerJob:$PerJob)) { if ($a) { $out.Add($a) } } }
    catch { foreach ($p in @($script:EpsAlertParts.Keys | Where-Object { $_ -notlike 'targeting*' })) { & $miss $p $_ } }
    try {
        $w = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Status, COUNT(*) AS N FROM eps.TgtSwitch WHERE Status IN ('AwaitingApproval', 'NeedsDelegation') GROUP BY Status")
        $ng = [int](@($w | Where-Object { "$($_.Status)" -eq 'NeedsDelegation' })[0].N); $aw = [int](@($w | Where-Object { "$($_.Status)" -eq 'AwaitingApproval' })[0].N)
        if ($ng + $aw -gt 0) {
            $out.Add(@{ AlertId = 'eps.targeting.waiting'; Severity = 'warning'; Page = 'targeting/waiting'
                ActionText = "$ng prepared change(s) wait for their Intune write grant and $aw for a second approver. Nothing is written until a person acts - open Waiting requests: a SuperAdmin records the grant, the requester runs the change." })
        }
    } catch { & $miss 'targeting requests' $_ }
    try {
        $red = 0
        foreach ($g in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT ExpectedCount, MemberCount, ProcessingState FROM eps.TgtGroupSnap WHERE Unmanaged = 0 AND ExpectedCount IS NOT NULL AND MemberCount IS NOT NULL')) {
            if ((Get-EpsWebTgtParity -Expected $g.ExpectedCount -Actual $g.MemberCount -ProcessingState "$($g.ProcessingState)") -eq 'red') { $red++ }
        }
        if ($red) {
            $out.Add(@{ AlertId = 'eps.targeting.out-of-step'; Severity = 'info'; Page = 'targeting/ca'
                ActionText = "$red target group(s) are out of sync: their members differ from who the dimensions say should be in them by more than 5 %. Open the group to see who is missing or extra; an Entra dynamic group catches up by itself after Entra processes its rule." })
        }
    } catch { & $miss 'targeting groups' $_ }
    # 2.1.162 GROUP-PAIRS-1 (DESIGN 24.4, the shadow after a move): a pair a policy was moved onto whose old group and EPS-assigned twin drifted apart in the
    # shadow time - the same kind (Target groups out of sync), its own problem (Key), so it is mailed once, reminded daily and said resolved when they agree again
    try {
        if (Get-Command Get-EpsGroupPairShadowAlert -ErrorAction SilentlyContinue) {
            $sha = Get-EpsGroupPairShadowAlert -ConnectionString $ConnectionString
            if ($sha.Count) {
                $out.Add(@{ AlertId = 'eps.targeting.out-of-step'; Key = 'eps.targeting.out-of-step|shadow'; Severity = 'warning'; Page = 'targeting/pairs'
                    ActionText = "$($sha.Count) group pair(s) that Conditional Access policies or Intune objects were moved onto no longer hold the same people: $(@($sha.Names) -join '; '). Open Groups > Group pairs, Show the difference; if one must go back, Roll back is under Conditional Access > Move to EPS groups or Intune > Move to EPS groups." })
            }
        }
    } catch { & $miss 'targeting groups' $_ }
    # 2.1.160: "Invardia support has been told" only where it is so (the faults of the product itself: a job that fails again and again, an
    # update that stopped) - said beside the alert's own text (Told), never in what Invardia gets
    foreach ($a in $out) { if ("$($a.AlertId)" -in 'eps.job.repeat-failure', 'eps.update.stopped') { $a.Told = Get-EpsAlertToldText -ConnectionString $ConnectionString -Alert $a -NowUtc $NowUtc } }
    foreach ($p in @($Failed.Keys)) { Write-Host "  [alerts] WARNING: the $p could not be read ($($Failed[$p])) - their alerts stay as they were" }
    @($out)
}

function Resolve-EpsReportMailRecipient {
    # The person behind one recipient: his role in Entra Policy Suite (eps.WebAccess by UPN) and object id; $null = nobody
    # with a role there - a report or an alert is never mailed to an address that has no role in the app
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Upn)
    $u = "$Upn".Trim().ToLowerInvariant()
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ u = $u } -Query 'SELECT Principal, CONVERT(NVARCHAR(36), ObjectId) AS ObjectId FROM eps.WebAccess WHERE LOWER(Principal) = @u')[0]
    if (-not $r) { return $null }
    $oid = if ($r.ObjectId -is [DBNull] -or $null -eq $r.ObjectId) { '' } else { "$($r.ObjectId)" }
    @{ Upn = $u; ObjectId = $oid; Role = (Get-EpsWebRole -ConnectionString $ConnectionString -Identity $u -ObjectId $oid) }
}

function New-EpsReportMailContext {
    # the request context the grid's export route runs with - AS THE RECIPIENT (his role; the route checks his package roles)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Person, [string]$Source, $Filter)
    @{ Ctx = @{ ConnectionString = $ConnectionString }; Caller = @{ identity = $Person.Upn; objectId = $Person.ObjectId }; Role = $Person.Role
       Body = [pscustomobject]@{ source = $Source; filter = $Filter }; Correlation = [guid]::NewGuid(); Headers = @{}; Via = 'reportmail' }
}

function Test-EpsReportMailRuleStart {
    <# PURE. 2.1.160: a mail "when its rows change" of an identity list was last compared with a list made by OLDER rules of Entra Policy
       Suite: the rows differ because the rule changed, not because the tenant did. $true = take the new list as the start, no mail. A
       subscription that never mailed (no hash) mails as always. -State: the subscription's State text ({ "identityRules": n }, none = 1). #>
    param([string]$Source, [string]$Frequency, [AllowNull()][string]$LastHash, [AllowNull()][string]$State, [int]$Rules)
    if ($Source -ne '/api/identity/export' -or $Frequency -ne 'changes' -or -not "$LastHash".Trim()) { return $false }
    $was = try { [int](("$State" | ConvertFrom-Json -ErrorAction Stop).identityRules) } catch { 0 }
    [math]::Max(1, $was) -lt $Rules
}

function Invoke-EpsReportMailReport {
    <#
      One report subscription (Kind report): per recipient the grid's export AS HIM (CSV for the summary and the change
      check, then Excel for the attachment), ONE mail each - his rows only. "when it changes": mailed only when the rows
      differ from the last mail (a hash of every recipient's rows). Returns @{ Sent; Hash; Unchanged; Text; State; Start }: State =
      the identity report's rule number the hash belongs to; Start = only the hash is new, nothing was mailed (Test-EpsReportMailRuleStart).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Row, [string]$Version, [datetime]$NowUtc = [datetime]::UtcNow)
    $filter = @{}; try { $f = "$($Row.Filter)" | ConvertFrom-Json -AsHashtable; if ($f -is [System.Collections.IDictionary]) { $filter = $f } } catch { }
    $rcpt = @(@(try { "$($Row.Recipients)" | ConvertFrom-Json } catch { @() }) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $domains = @(Get-EpsTenantVerifiedDomains)
    $skip = [System.Collections.Generic.List[string]]::new(); $built = [System.Collections.Generic.List[object]]::new()
    # 2.1.119 MAIL-2 point 2: a recipient who switched reports off on the Notifications page is left out (said), before any
    # file is built for him; his audience decides the button (no settings = as before)
    $cfg0 = Get-EpsMailConfig -ConnectionString $ConnectionString
    foreach ($to in $rcpt) {
        $np = Split-EpsMailRecipients -To @($to) -Prefs $cfg0.RecipientPrefs -Type 'report'
        if (@($np.Dropped).Count) { $skip.Add("$($to): switched off on the Notifications page"); continue }
        if (-not (Test-EpsMailAddressInDomains -Address $to -Domains $domains)) { $skip.Add("$($to): $(if ($domains.Count) { 'not in one of the tenant''s verified domains' } else { 'the tenant''s verified domains could not be read' })"); continue }
        $pp = Resolve-EpsReportMailRecipient -ConnectionString $ConnectionString -Upn $to
        if (-not $pp) { $skip.Add("$($to): $script:EpsReportMailNoRole (not mailed: a report carries data)"); continue }
        $f1 = @{}; foreach ($fk in @($filter.Keys)) { $f1["$fk"] = $filter[$fk] }; $f1['format'] = 'csv'
        $x = Invoke-EpsWebExportJob -Context (New-EpsReportMailContext -ConnectionString $ConnectionString -Person $pp -Source "$($Row.Source)" -Filter $f1)
        if ($x.Refusal) { $skip.Add("$($to): $(if ($x.Refusal.Body.error) { $x.Refusal.Body.error } else { "refused ($($x.Refusal.Status))" })"); continue }
        $built.Add(@{ To = $to; Person = $pp; Csv = "$($x.Csv)"; Rows = [int]$x.Rows; FileName = "$($x.FileName)"; Audience = "$(@($np.Groups)[0].Audience)" })
    }
    if (-not $built.Count) { return @{ Sent = 0; Text = "nobody to mail$(if ($skip.Count) { ": $($skip -join '; ')" })" } }
    $sha = [Security.Cryptography.SHA256]::Create()
    $hash = [Convert]::ToHexString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes((@($built | Sort-Object { $_.To } | ForEach-Object { "$($_.To)`n$($_.Csv)" }) -join "`n--`n"))))
    $sha.Dispose()
    $state = $null
    if ("$($Row.Source)" -eq '/api/identity/export' -and (Get-Command Get-EpsIdentityRuleNumber -ErrorAction SilentlyContinue)) {
        $rules = Get-EpsIdentityRuleNumber -ConfigJson (Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT TOP (1) ConfigJson FROM eps.IdentitySnapshot ORDER BY CreatedAtUtc DESC')
        $state = "{`"identityRules`":$rules}"
        if ("$($Row.LastHash)" -ne $hash -and (Test-EpsReportMailRuleStart -Source "$($Row.Source)" -Frequency "$($Row.Frequency)" -LastHash "$($Row.LastHash)" -State "$($Row.State)" -Rules $rules)) {
            return @{ Sent = 0; Hash = $hash; State = $state; Start = $true; Text = 'no mail: this list is made with new rules since the last mail. It is the start for the next comparison' }
        }
    }
    if ("$($Row.Frequency)" -eq 'changes' -and "$($Row.LastHash)" -eq $hash) { return @{ Sent = 0; Hash = $hash; Unchanged = $true; State = $state; Text = 'no change since the last mail' } }
    $sent = 0
    foreach ($b in $built) {
        $f2 = @{}; foreach ($fk in @($filter.Keys)) { $f2["$fk"] = $filter[$fk] }; $f2['format'] = 'xlsx'
        $x2 = Invoke-EpsWebExportJob -Context (New-EpsReportMailContext -ConnectionString $ConnectionString -Person $b.Person -Source "$($Row.Source)" -Filter $f2)
        $att = @()
        if (-not $x2.Refusal -and "$($x2.Format)" -eq 'xlsx') { $att = @(@{ Name = (($b.FileName -replace '\.(csv|xlsx)$', '') + "-$($NowUtc.ToString('yyyyMMdd')).xlsx"); Bytes = [Convert]::FromBase64String("$($x2.Csv)"); ContentType = $script:EpsXlsxContentType }) }
        $top = @(try { @($b.Csv -split "`r`n" | Select-Object -First 11) | ConvertFrom-Csv } catch { @() })
        $cols = @(if ($top.Count) { @($top[0].PSObject.Properties.Name) | Select-Object -First 6 })
        $cfg = $cfg0.PSObject.Copy(); $cfg.Recipients = @($b.To)
        $what = switch ("$($Row.Frequency)") { 'daily' { 'every day' } 'weekly' { 'every Monday' } default { 'when its rows change' } }
        # MAIL-2 point 1: the recipient's audience page on the button (none = Alerts & reports, as before)
        $abtn = Get-EpsMailAudienceButton -Audience "$($b.Audience)"
        # BRAND-2.10: the time in the install's zone, named (UTC when the install's zone is UTC)
        $html = New-EpsMailBody -Summary "$($Row.Name): $($b.Rows) row(s) as of $(Format-EpsMailTime -Utc $NowUtc -TimeZone "$($cfg0.TimeZone)"). $(if ($top.Count) { "The first $([math]::Min(10, $top.Count)) rows are below; " } else { '' })every row is in the attached Excel file$(if (-not $att.Count) { ' (not attached this time - export it from the page)' }). You see only what your role in Entra Policy Suite may see." `
            -Rows @($top | Select-Object -First 10) -Columns $cols -WhatToDo "This report is mailed $what. An Admin changes or stops it in Administration > Alerts & reports." `
            -ButtonText $(if ($abtn) { $abtn.Text } else { 'Open Alerts & reports' }) -ButtonPage $(if ($abtn) { $abtn.Page } else { 'mailreports' }) -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; Version = $Version }
        $r = Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $cfg.Environment -What "Report: $($Row.Name) - $($b.Rows) row(s)") -Html $html -Attachments $att
        if ($r.Sent) { $sent++ } else { $skip.Add("$($b.To): $($r.Reason)") }
    }
    @{ Sent = $sent; Hash = $(if ($sent) { $hash }); State = $(if ($sent) { $state }); Text = "$sent of $($rcpt.Count) recipient(s) mailed$(if ($skip.Count) { "; not mailed: $($skip -join '; ')" })" }
}

function Invoke-EpsReportMailAlerts {
    <#
      One alert subscription (Kind alerts): the open alerts of its kinds at its level -> the mails of its plan
      (Get-EpsReportMailAlertPlan: new / reminder / resolved, one mail per problem) to each recipient who may see that kind
      (a Conditional Access finding only to a person with a role in the Conditional Access package, a targeting one only to
      a person with a package role). A NEW problem that reached nobody is tried again at the next check. Returns @{ Sent;
      State; Text }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Row, [object[]]$Alerts = @(), [string]$Version, [datetime]$NowUtc = [datetime]::UtcNow, [string[]]$Failed = @(), [string]$InstallLevel = '')
    $kinds = @(@(try { "$($Row.AlertKinds)" | ConvertFrom-Json } catch { @() }) | ForEach-Object { "$_" } | Where-Object { $script:EpsAlertKinds.Contains($_) })
    # 2.1.142 ALERT-MAIL-1 pt 3: the install's saved alert level (Mail.AlertLevel, read once per check by the schedule) wins
    $level = Resolve-EpsAlertLevel -Install $InstallLevel -Subscription "$($Row.AlertLevel)"
    $open = @($Alerts | Where-Object { $_ -and (Get-EpsAlertKindOf "$($_.AlertId)") -in $kinds -and (Test-EpsAlertLevel -Severity "$($_.Severity)" -Level $level) })
    $state = ConvertFrom-EpsReportMailState -Text $(if ($null -eq $Row.State -or $Row.State -is [DBNull]) { '' } else { "$($Row.State)" })
    # 2.1.110 mail rate limit FAIL CLOSED: the state IS the limit (one mail per problem, one reminder a day) - a state that
    # cannot be read would mail every open problem as new at every hourly check; no mail instead, said (the state is kept)
    if ($null -eq $state) { throw 'the mail limit of this subscription (what it mailed before) could not be read - NO mail is sent (fail closed); an Admin removes the subscription and adds it again to start it fresh' }
    # 2.1.160: what was mailed and is not in the list now - hidden by the level (still open), of a kind that is not ticked any more (dropped
    # silently: nobody asked for it), or over: then it is looked up whether it was SEEN solved
    $all = @($Alerts | Where-Object { $_ } | ForEach-Object { if ("$($_.Key)") { "$($_.Key)" } else { "$($_.AlertId)" } })
    foreach ($k in @($state.Keys)) { if ((Get-EpsAlertKindOf (("$k" -split '\|', 2)[0])) -notin $kinds) { $state.Remove($k) } }
    $openK = @($open | ForEach-Object { if ("$($_.Key)") { "$($_.Key)" } else { "$($_.AlertId)" } })
    $hidden = @($state.Keys | Where-Object { $openK -notcontains "$_" -and $all -contains "$_" })
    $ends = @{}; foreach ($k in @($state.Keys | Where-Object { $openK -notcontains "$_" -and $hidden -notcontains "$_" })) { $ends["$k"] = Get-EpsAlertEnd -ConnectionString $ConnectionString -Key "$k" -Text "$($state[$k].text)" }
    $plan = Get-EpsReportMailAlertPlan -Open $open -State $state -NowUtc $NowUtc -Failed $Failed -Hidden $hidden -Ends $ends
    if (-not $plan.Mails.Count) { return @{ Sent = 0; State = $plan.State; Text = "$($open.Count) open, nothing new to mail$(if (@($Failed).Count) { " (not read this time, nothing of it counts as resolved: $(@($Failed) -join ', '))" })" } }
    # WIZARD-1 v2 option A: a NOTIFICATION-ONLY subscription (only Notice kinds - no tenant or report data in its mails) also goes
    # to an address with no EPS role (a mail-enabled group, an address outside the tenant): $plain. Any other stays role-holders
    # in the tenant's verified domains, each refused one said in the run text (shown as the subscription's Last check).
    $notice = Test-EpsReportMailNoticeOnly -Kind 'alerts' -AlertKinds $kinds
    $plain = [System.Collections.Generic.List[string]]::new()
    $domains = @(if (-not $notice) { Get-EpsTenantVerifiedDomains })
    $people = [System.Collections.Generic.List[object]]::new(); $skip = [System.Collections.Generic.List[string]]::new()
    foreach ($to in @(@(try { "$($Row.Recipients)" | ConvertFrom-Json } catch { @() }) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })) {
        if ($notice) {
            if ("$to" -notmatch '^[^@\s<>,;"'']+@[^@\s<>,;"'']+\.[^@\s<>,;"'']+$') { $skip.Add("$($to): not a mail address"); continue }
            $pp = Resolve-EpsReportMailRecipient -ConnectionString $ConnectionString -Upn $to
            if (-not $pp) { if (-not $plain.Contains($to.ToLowerInvariant())) { $plain.Add($to.ToLowerInvariant()) }; continue }
        } else {
            if (-not (Test-EpsMailAddressInDomains -Address $to -Domains $domains)) { $skip.Add("$($to): not in the tenant's verified domains"); continue }
            $pp = Resolve-EpsReportMailRecipient -ConnectionString $ConnectionString -Upn $to
            if (-not $pp) { $skip.Add("$($to): $script:EpsReportMailNoRole (not mailed: these alerts tell about the tenant)"); continue }
        }
        $ctx = New-EpsReportMailContext -ConnectionString $ConnectionString -Person $pp
        $pp.CA = [bool](Get-EpsWebAreaRole -Context $ctx -Area 'CA'); $pp.Intune = [bool](Get-EpsWebAreaRole -Context $ctx -Area 'Intune')
        $people.Add($pp)
    }
    $cfg0 = Get-EpsMailConfig -ConnectionString $ConnectionString
    $sent = 0; $nobody = [System.Collections.Generic.List[string]]::new(); $again = [System.Collections.Generic.List[string]]::new()
    foreach ($ml in $plan.Mails) {
        $a = $ml.Alert; $aKey = if ("$($a.Key)") { "$($a.Key)" } else { "$($a.AlertId)" }; $k = Get-EpsAlertKindOf "$($a.AlertId)"; $area = "$($script:EpsAlertKinds[$k].Area)"; $label = "$($script:EpsAlertKinds[$k].Label)"
        $to = @($people | Where-Object { -not $area -or ($area -eq 'CA' -and $_.CA) -or ($area -eq 'any' -and ($_.CA -or $_.Intune)) } | ForEach-Object { $_.Upn })
        # the plain addresses of a notification-only subscription: only a kind that is a Notice kind (never an area-bound one).
        # They get their OWN mail whose footer carries no tenant id (Invardia 2026-12-10 "take the safer side"); role-holders'
        # mail is unchanged. 2.1.117 (review C M1): never a data alert inside a Notice kind (eps.trust.*: the certificate's subject)
        $toPlain = @(if ($plain.Count -and (Test-EpsAlertNoticeOnly -AlertId "$($a.AlertId)")) { $plain })
        if (-not $to.Count -and -not $toPlain.Count) { if ($ml.Kind -eq 'new') { $nobody.Add($aKey) }; continue }
        $sev = switch ("$($a.Severity)") { 'critical' { 'Action needed' } 'warning' { 'Warning' } default { '' } }
        # ALERT-MAIL-1 pt 1: what happened, what the product does itself, ONE next step with its link
        $first = "$($a.ActionText)" -replace '\s+', ' '
        # (2.1.114: an alert with a shared Title - CT-MAIL-5 - takes it as the subject of its first mail, byte for byte)
        $subj = switch ($ml.Kind) { 'new' { if ("$($a.Title)") { "$($a.Title)" } else { "$label - $first" } } 'reminder' { "Still happening ($($ml.Count) checks): $label" } 'ended' { "No longer reported: $label" } default { "Resolved: $label" } }
        # BRAND-2.10: "since" in the install's time zone, named (never a bare UTC time in a mail)
        $sinceTxt = Format-EpsMailTime -Utc $ml.Since -TimeZone "$($cfg0.TimeZone)"; if (-not $sinceTxt) { $sinceTxt = "$($ml.Since)" }
        $told = if ("$($a.Told)") { " $($a.Told)" } else { '' }; $seenEnd = if ("$($ml.End)") { " $($ml.End)" } else { '' }
        $summary = switch ($ml.Kind) {
            'new' { "$first$told" }
            'reminder' { "Still open since $sinceTxt ($($ml.Count) hourly checks): $first$told" }
            'ended' { "This is not reported any more, but Entra Policy Suite has not seen it solved.$seenEnd It was open since ${sinceTxt}: $first" }
            default { "Resolved - this problem is gone (it was open since $sinceTxt).$seenEnd The mail said: $first" }
        }
        $did = if ($ml.Kind -eq 'resolved') { 'Entra Policy Suite checked it again and it is no longer open. Nothing more to do.' } elseif ($ml.Kind -eq 'ended') { 'Open the page and look at the last run. If the job is switched off on purpose, there is nothing to do.' } else { 'Entra Policy Suite checks this every hour. It mails you once per problem, at most one reminder a day while it lasts, and once when it is resolved.' }
        $anySent = $false; $tried = $false; $offBy = 0
        foreach ($grp in @(@{ To = $to; Tid = "$($cfg0.TenantId)" }, @{ To = $toPlain; Tid = '' })) {
            if (-not @($grp.To).Count) { continue }
            # 2.1.119 MAIL-2 points 1 + 2: each recipient's Notifications settings - this alert kind switched off or below his
            # severity floor = left out (a pinned security alert never is); the rest grouped by the page their button opens.
            # No settings = ONE group, every recipient, the alert's own page - the mail exactly as before.
            $sp = Split-EpsMailRecipients -To @($grp.To) -Prefs $cfg0.RecipientPrefs -Type $k -Severity "$($a.Severity)" -AlertId "$($a.AlertId)"
            $offBy += @($sp.Dropped).Count
            foreach ($sg in @($sp.Groups)) {
                $abtn = Get-EpsMailAudienceButton -Audience "$($sg.Audience)"
                $cfg = $cfg0.PSObject.Copy(); $cfg.Recipients = @($sg.To)
                $html = New-EpsMailBody -Summary $summary -WhatToDo $did -ButtonText $(if ($abtn) { $abtn.Text } elseif ($ml.Kind -eq 'resolved') { 'Open Entra Policy Suite' } else { 'Open the page' }) -ButtonPage $(if ($abtn) { $abtn.Page } elseif ("$($a.Page)" -match '^[a-z]+(/[A-Za-z0-9._-]+)?$') { "$($a.Page)" } else { 'overview' }) `
                    -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $grp.Tid; Version = $Version; PortalEnvironmentId = "$($cfg0.InvardiaEnvironmentId)" }
                $tried = $true
                $r = Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $cfg.Environment -What $subj -Severity $(if ($ml.Kind -in 'resolved', 'ended') { '' } else { $sev })) -Html $html -Importance $(if ("$($a.Severity)" -eq 'critical' -and $ml.Kind -ne 'resolved') { 'high' } else { 'normal' })
                if ($r.Sent) { $anySent = $true } else { $skip.Add("$($a.AlertId) to $(@($sg.To) -join ', '): $($r.Reason)") }
            }
        }
        if ($offBy -and -not $tried) { $skip.Add("$($a.AlertId): switched off on the Notifications page by every recipient") }
        # a problem every recipient switched off is handled (not tried again each hour); a send that failed is tried again
        # 2.1.160: "it is over" that could not be sent is tried again too (the problem stays in the state until the mail went)
        if ($anySent) { $sent++ } elseif ($ml.Kind -eq 'new' -and $tried) { $nobody.Add($aKey) } elseif ($ml.Kind -in 'resolved', 'ended' -and $tried) { $again.Add("$($ml.Key)") }
    }
    $st = $plan.State; foreach ($id in $nobody) { if ($st.Contains($id)) { $st.Remove($id) } }   # a new problem nobody got: tried again next check
    foreach ($id in $again) { if ($state.Contains($id)) { $st[$id] = $state[$id] } }
    @{ Sent = $sent; State = $st; Text = "$($open.Count) open; $sent mail(s)$(if ($skip.Count) { "; not mailed: $($skip -join '; ')" })" }
}

function Invoke-EpsReportMailSchedule {
    <#
      THE ENGINE (the hourly TargetingReports job): every enabled subscription - an alert one at each check, a report when
      it is due (Test-EpsReportMailDue) - sent, its state kept (LastCheckUtc, LastSentUtc, LastHash, State, LastResult) and a
      sent mail audited (report.mail.send). One subscription failing never stops the others; never throws. Returns one
      row per subscription that was checked: @{ Id; Name; Kind; Sent; Text }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version, [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Log = { param($l, $m) })
    $rows = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Id, Name, Kind, Source, Filter, Frequency, Recipients, AlertKinds, AlertLevel, LastSentUtc, LastHash, State FROM eps.ReportMail WHERE Enabled = 1 ORDER BY Id' } catch { & $Log 'Warning' "alerts & reports: the subscriptions could not be read: $($_.Exception.Message)"; @() })
    if (-not $rows.Count) { return @() }
    $alerts = $null; $alertsAt = [datetime]::MinValue; $notRead = [ordered]@{}
    $instLevel = Get-EpsInstallAlertLevel -ConnectionString $ConnectionString   # 2.1.142 ALERT-MAIL-1 pt 3 ('' = never saved)
    foreach ($r in $rows) {
        $id = [int]$r.Id
        try {
            if ("$($r.Kind)" -eq 'alerts') {
                # 2.1.160: read again right before the send when other mails took more than a minute since the last read
                if ($null -eq $alerts -or ([datetime]::UtcNow - $alertsAt).TotalSeconds -gt 60) {
                    $notRead = [ordered]@{}; $alertsAt = [datetime]::UtcNow
                    $alerts = @(Get-EpsReportMailAlerts -ConnectionString $ConnectionString -NowUtc $NowUtc -Failed $notRead -PerJob)
                    foreach ($p in @($notRead.Keys)) { & $Log 'Warning' "alerts & reports: the $p could not be read ($($notRead[$p])) - no resolved and no reminder mail for their alerts in this check" }   # 2.1.138
                }
                $x = Invoke-EpsReportMailAlerts -ConnectionString $ConnectionString -Row $r -Alerts $alerts -Version $Version -NowUtc $NowUtc -Failed @($notRead.Keys) -InstallLevel $instLevel
                Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = $id; s = (ConvertTo-Json -InputObject $x.State -Compress -Depth 4); t = "$($x.Text)".Substring(0, [math]::Min(1000, "$($x.Text)".Length)); n = [int]$x.Sent } `
                    -Query 'UPDATE eps.ReportMail SET State = @s, LastCheckUtc = SYSUTCDATETIME(), LastResult = @t, LastSentUtc = CASE WHEN @n > 0 THEN SYSUTCDATETIME() ELSE LastSentUtc END WHERE Id = @i' | Out-Null
            } else {
                if (-not (Test-EpsReportMailDue -Frequency "$($r.Frequency)" -LastSentUtc $r.LastSentUtc -NowUtc $NowUtc)) { continue }
                $x = Invoke-EpsReportMailReport -ConnectionString $ConnectionString -Row $r -Version $Version -NowUtc $NowUtc
                Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = $id; t = "$($x.Text)".Substring(0, [math]::Min(1000, "$($x.Text)".Length)); n = [int]$x.Sent; h = $(if ($x.Hash) { "$($x.Hash)" } else { [DBNull]::Value }); st = $(if ($x.State) { "$($x.State)" } else { [DBNull]::Value }); b = [int][bool]$x.Start } `
                    -Query 'UPDATE eps.ReportMail SET LastCheckUtc = SYSUTCDATETIME(), LastResult = @t, LastSentUtc = CASE WHEN @n > 0 THEN SYSUTCDATETIME() ELSE LastSentUtc END, LastHash = CASE WHEN @n > 0 OR @b = 1 THEN @h ELSE LastHash END, State = COALESCE(@st, State) WHERE Id = @i' | Out-Null
            }
            if ([int]$x.Sent -gt 0) { [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'report.mail.send' -Actor 'engine' -ActorSource 'job' -Target "ReportMail|$id" -After @{ name = "$($r.Name)"; kind = "$($r.Kind)"; mails = [int]$x.Sent; result = "$($x.Text)" }) }
            & $Log 'Info' "alerts & reports: $($r.Kind) '$($r.Name)': $($x.Text)"
            [pscustomobject]@{ Id = $id; Name = "$($r.Name)"; Kind = "$($r.Kind)"; Sent = [int]$x.Sent; Text = "$($x.Text)" }
        } catch {
            $e = "$($_.Exception.Message)"
            & $Log 'Warning' "alerts & reports: '$($r.Name)' not sent: $e"
            try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = $id; t = "error: $e".Substring(0, [math]::Min(1000, "error: $e".Length)) } -Query 'UPDATE eps.ReportMail SET LastCheckUtc = SYSUTCDATETIME(), LastResult = @t WHERE Id = @i' | Out-Null } catch { }
            [pscustomobject]@{ Id = $id; Name = "$($r.Name)"; Kind = "$($r.Kind)"; Sent = 0; Text = "error: $e" }
        }
    }
}
