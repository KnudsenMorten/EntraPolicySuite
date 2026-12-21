# EntraPolicySuite -- Exposure Clean-up: the FACTS (EXPOSURE-CLEANUP-1, owner decision 411ad035, 2026-12-19).
#
# Community (free, owner: "the facts are free"): per account of the identity report's last run, its persona, the facts in plain
# sentences ("Has not signed in for 214 days") and the recommendation(s) with how sure EPS is. READ ONLY: no Graph, no write -
# the report's stored rows (eps.IdentityRow), the break-glass list and the stored Log Analytics exposure lists are all it reads.
# The sign-off, the disable / delete buttons, the service-account page, the audit report and the change log are Pro
# (the Pro package); every change in the tenant starts with an operator's click (OPERATOR-CONTROLLED).
# Design: internal/design/exposure-cleanup.md (branch eps-design-exposure). Graph is never called here.

Set-StrictMode -Off

$script:EpsExposurePersonas = [ordered]@{ people = 'People'; guests = 'Guests'; admins = 'Admins'; service = 'Service accounts'; shared = 'Shared devices'; mailbox = 'Shared mailboxes' }
# what EPS can do about a recommendation: disable (the button, Pro) | block (= disable the sign-in of a mailbox) | protect | ad | licence | move
$script:EpsExposureRecs = [ordered]@{
    notSignedIn      = @{ Text = 'Not signed in for a long time'; Action = 'disable' }
    neverSignedIn    = @{ Text = 'Never signed in'; Action = 'disable' }
    onlyFailed       = @{ Text = 'Only failed sign-ins'; Action = 'disable' }
    adClosedCloudOpen = @{ Text = 'Closed in AD, open in Entra'; Action = 'ad' }
    disabledLicensed = @{ Text = 'Disabled, still licensed'; Action = 'licence' }
    mailboxSignIn    = @{ Text = 'Shared mailbox can sign in'; Action = 'block' }
    adminWeakMethod  = @{ Text = 'Admin without a phishing-resistant method'; Action = 'protect' }
    sharedOutside    = @{ Text = 'Signs in from outside your trusted locations'; Action = 'protect' }
    sharedPasswordOnly = @{ Text = 'Password only'; Action = 'protect' }
    svcNoCloud       = @{ Text = 'a) Not used in the cloud'; Action = 'ad' }
    svcUnused        = @{ Text = 'b) Not used at all'; Action = 'disable' }
    svcToApp         = @{ Text = 'c) Can be an app registration'; Action = 'move' }
    svcStrongMethod  = @{ Text = 'd) A security key instead of a password'; Action = 'protect' }
    svcLocations     = @{ Text = 'e) Signs in from outside your trusted locations'; Action = 'protect' }
}
$script:EpsExposureDeleteDays = @{ default = 30; service = 90 }   # owner decision 411ad035: delete only after 30 days disabled (service accounts 90)
$script:EpsExposureMinAgeDays = 30                                # an account younger than this is never proposed (design §2)

function ConvertTo-EpsExposureDate {
    # PURE. A stored value -> a UTC [datetime] or $null
    param($Value)
    if ($null -eq $Value -or $Value -is [DBNull] -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) { if ($Value.Kind -eq 'Unspecified') { return [datetime]::SpecifyKind($Value, 'Utc') }; return $Value.ToUniversalTime() }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    try { [datetime]::Parse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $null }
}

function Test-EpsExposureTrue { param($Value) "$Value" -in 'true', 'True', '1' }

function Get-EpsExposurePersona {
    <# PURE. The persona of one report row: mailbox | service | shared | guests | admins | people (the tags first, then the facts) #>
    param([Parameter(Mandatory)]$Row)
    $cls = "$($Row.UserClassification)"; $amt = "$($Row.UserAuthMethodType)"
    if ("$($Row.MailType)" -in 'SharedMailbox', 'RoomMailbox', 'EquipmentMailbox' -or $cls -like '*SharedMailbox*') { return 'mailbox' }
    if ($cls -like 'Service_Account*' -or $amt -like 'Service_Account*') { return 'service' }
    if ($cls -like 'Shared_Device_User*' -or $amt -like 'Shared_Device_User*') { return 'shared' }
    if ("$($Row.UserType)" -eq 'Guest' -or $cls -like '*Guest*') { return 'guests' }
    if (Test-EpsExposureTrue $Row.IsAdmin) { return 'admins' }
    'people'
}

function Format-EpsExposureDays {
    param([int]$Days) if ($Days -eq 1) { '1 day' } else { "$Days days" }
}

function Get-EpsExposureFacts {
    <#
      PURE. One report row -> @{ Persona; Excluded; Facts (sentences); Recs (@{ Code; Text; Action; Sure; Why }); Offered (the Pro
      disable button may act on it); Synced; Enabled; LastSignIn; DaysSince; NotEnoughData }.
      -Location: this account's sign-in places from the stored Log Analytics lists (@{ Trusted; NonTrusted; Count; IPs; Apps }), or $null
      when they are not known. Break-glass accounts are never proposed; an account younger than 30 days is never proposed.
    #>
    # -HasSuccessDates (review B3, scale review): does this RUN hold any successful sign-in date at all? The row always has the field (the
    # report stores every column, null included) - so it is read ONCE per run; without it only a row with a real date counts.
    # -LocationCut: a Log Analytics list was cut (5,000 rows) - "only trusted" is then never said. Detail = the addresses and programs
    # (shown to Admins only, review L1), kept apart from Facts.
    param([Parameter(Mandatory)]$Row, [datetime]$NowUtc = [datetime]::UtcNow, [int]$InactiveDays = 90, [int]$NeverDays = 30, [string[]]$BreakGlassUpns = @(), $Location, [bool]$LocationKnown = $false,
          [object]$HasSuccessDates = $null, [bool]$LocationCut = $false)
    $persona = Get-EpsExposurePersona -Row $Row
    $enabled = Test-EpsExposureTrue $Row.AccountEnabled
    $synced = Test-EpsExposureTrue $Row.AD_OnPremisesSyncEnabled
    $cI = ConvertTo-EpsExposureDate $Row.Cloud_LastSignInDateTime
    $cN = ConvertTo-EpsExposureDate $Row.Cloud_LastNonInteractiveSignInDateTime
    $hasOk = if ($null -ne $HasSuccessDates) { [bool]$HasSuccessDates } else { $null -ne $Row.PSObject.Properties['Cloud_LastSuccessfulSignInDateTime'] -and $null -ne (ConvertTo-EpsExposureDate $Row.Cloud_LastSuccessfulSignInDateTime) }
    $cS = if ($hasOk) { ConvertTo-EpsExposureDate $Row.Cloud_LastSuccessfulSignInDateTime }
    $ad = ConvertTo-EpsExposureDate $Row.AD_LastSignInDateTime
    $made = ConvertTo-EpsExposureDate $Row.CreatedDateTime
    $last = @($cI, $cN, $ad, $(if (-not $cI -and -not $cN -and -not $ad) { ConvertTo-EpsExposureDate $Row.LastSignInAny }) | Where-Object { $_ } | Sort-Object -Descending)[0]
    $cloudLast = @($cI, $cN | Where-Object { $_ } | Sort-Object -Descending)[0]
    $cut = $NowUtc.AddDays(-$InactiveDays)
    $days = { param($d) [int][math]::Floor(($NowUtc - $d).TotalDays) }
    $facts = [System.Collections.Generic.List[string]]::new(); $detail = [System.Collections.Generic.List[string]]::new()
    $recs = [System.Collections.Generic.List[object]]::new()
    $add = { param($code, $sure, $why) $d = $script:EpsExposureRecs[$code]; $recs.Add([ordered]@{ code = $code; text = $d.Text; action = $d.Action; sure = $sure; why = $why }) }
    $out = { param($ex, $nd) @{ Persona = $persona; Excluded = $ex; Facts = @($facts); Detail = @($detail); Recs = @($recs); Offered = $false; Synced = $synced; Enabled = $enabled; LastSignIn = $last; DaysSince = $(if ($last) { & $days $last }); NotEnoughData = [bool]$nd } }

    # never proposed: a break-glass account
    if (@($BreakGlassUpns | Where-Object { "$_" -and "$_" -ieq "$($Row.UserPrincipalName)" }).Count) { return (& $out 'a break-glass account - never proposed' $false) }

    # ---- the facts, in plain sentences --------------------------------------------------------------------------------------
    if (-not $enabled) { $facts.Add('The account is disabled.') }
    if ($last) { $facts.Add("Has not signed in for $(Format-EpsExposureDays (& $days $last)) (last: $($last.ToString('yyyy-MM-dd'))).") } else { $facts.Add('Has never signed in (no sign-in in Entra or AD that Microsoft still records).') }
    if ($hasOk) { $facts.Add($(if ($cS) { "Last successful sign-in in the cloud: $($cS.ToString('yyyy-MM-dd'))." } else { 'No successful sign-in in the cloud is recorded.' })) }
    if ($cI -and $cN) { $facts.Add("Last sign-in with a person there: $($cI.ToString('yyyy-MM-dd')); last sign-in by a program: $($cN.ToString('yyyy-MM-dd')).") }
    elseif ($cN -and -not $cI) { $facts.Add("Signs in only through a program, never with a person there (last: $($cN.ToString('yyyy-MM-dd'))).") }
    if ($made) { $facts.Add("Created $(Format-EpsExposureDays (& $days $made)) ago.") }
    if ($synced) { $facts.Add($(if ($ad) { "Synced from AD; last used in AD $(Format-EpsExposureDays (& $days $ad)) ago." } elseif ($null -ne $Row.AD_Enabled) { 'Synced from AD; no sign-in seen in AD.' } else { 'Synced from AD (AD is not read: no hybrid worker yet).' })) }
    if ($synced -and $null -ne $Row.AD_Enabled -and -not (Test-EpsExposureTrue $Row.AD_Enabled)) { $facts.Add('Disabled in AD.') }
    $lic = @("$($Row.UserLicenseList)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($lic.Count) { $facts.Add("Holds $($lic.Count) licence(s): $($lic -join ', ').") }
    if (Test-EpsExposureTrue $Row.IsAdmin) { $facts.Add('Has an admin role in Entra.') }
    if ("$($Row.MfaStrength)") { $facts.Add("Strongest sign-in method: $($Row.MfaStrength).") }
    if ("$($Row.Cloud_PasswordPolicies)" -match 'DisablePasswordExpiration' -or (Test-EpsExposureTrue $Row.AD_PasswordNeverExpires)) { $facts.Add('The password never expires.') }
    if (Test-EpsExposureTrue $Row.Device_SmartPhoneActive) { $facts.Add('Has a phone that checked in recently.') }
    if ($persona -in 'service', 'shared') {
        if ($Location) {
            if ([int]$Location.NonTrusted -gt 0) { $facts.Add("Signed in from outside your trusted locations in the last 90 days$(if ([int]$Location.Count) { " ($([int]$Location.Count) sign-in(s))" }).") }
            elseif ([int]$Location.Trusted -gt 0 -and -not [int]$Location.Unknown -and -not $LocationCut) { $facts.Add('Signs in only from your trusted locations (last 90 days).') }
            elseif ([int]$Location.Trusted -gt 0) { $facts.Add('Signs in from your trusted locations (last 90 days); whether it also signs in from elsewhere is not fully known.') }
            if ([int]$Location.Unknown -gt 0) { $facts.Add('Some of its sign-ins have no location in the log: trusted or not is not known for those.') }
            if (@($Location.IPs).Count) { $detail.Add("Addresses outside your trusted locations: $(@($Location.IPs | Select-Object -First 5) -join ', ').") }
            if (@($Location.Apps).Count) { $detail.Add("Programs used: $(@($Location.Apps | Select-Object -First 5) -join ', ').") }
        } elseif ($LocationKnown -and -not $LocationCut) { $facts.Add('No sign-in found in Log Analytics in the last 90 days.') }
        elseif ($LocationKnown) { $facts.Add('No sign-in of it was found in Log Analytics, but the lists were cut at 5,000 rows: this is not certain.') }
        else { $facts.Add('Where it signs in from is not known: the sign-in logs are not read (Identity report > Log Analytics).') }
    }

    # ---- never proposed: younger than 30 days; not enough data ----------------------------------------------------------------
    if ($made -and $made -gt $NowUtc.AddDays(-$script:EpsExposureMinAgeDays)) { return (& $out "created $(Format-EpsExposureDays (& $days $made)) ago - too new to propose" $false) }
    $noDates = -not $last -and -not $made
    if ($noDates -and $enabled) { return (& $out $null $true) }

    # ---- the recommendations, per persona ------------------------------------------------------------------------------------
    $quietLong = $enabled -and $last -and $last -lt $cut
    $never = $enabled -and -not $last -and $made -and $made -lt $NowUtc.AddDays(-$NeverDays)
    $onlyFailed = $enabled -and $hasOk -and $cloudLast -and $cloudLast -ge $cut -and (-not $cS -or $cS -lt $cut) -and (-not $ad -or $ad -lt $cut)
    if ($persona -eq 'service') {
        $noCloud = $synced -and -not $cI -and -not $cN -and $made -and $made -lt $NowUtc.AddDays(-$script:EpsExposureMinAgeDays)
        $extra = $lic.Count -or (Test-EpsExposureTrue $Row.IsAdmin) -or "$($Row.MailType)"
        if ($enabled -and $noCloud) { & $add 'svcNoCloud' $(if ($extra) { 'low' } else { 'high' }) $(if ($ad -and $ad -ge $cut) { "Used in AD $(Format-EpsExposureDays (& $days $ad)) ago, never in the cloud: it does not need to be in the cloud. Taking it out of the sync deletes the cloud account (it comes back if it is synced again)." } else { 'Never used in the cloud. Taking it out of the sync deletes the cloud account (it comes back if it is synced again).' }) }
        if ($quietLong -or $never -or $onlyFailed) { & $add 'svcUnused' 'medium' "$(if ($onlyFailed) { 'Sign-ins were tried, none came in.' } elseif ($never) { 'Never used.' } else { "Not used for $(Format-EpsExposureDays (& $days $last))." }) EPS sees 90 days of detail: a job that runs once a year would not show." }
        if ($enabled -and $cN -and $cN -ge $cut -and (-not $cI -or $cI -lt $cut)) { & $add 'svcToApp' 'medium' 'A program signs in as this user, nobody is there. A managed identity (in Azure) or an app registration with a certificate can do this work without a user and a password.' }
        if ($enabled -and $cI -and $cI -ge $cut -and ("$($Row.UserAuthMethodType)" -like '*_Pwd' -or "$($Row.MfaStrength)" -ne 'Phishing-resistant')) { & $add 'svcStrongMethod' 'high' 'A person signs in to this account. It can use a security key (FIDO2) or a passkey instead of a password; then change its authentication tag.' }
        if ($enabled -and $Location -and [int]$Location.NonTrusted -gt 0) { & $add 'svcLocations' 'high' 'Allow it only from the places it needs: policy CA600 blocks service accounts outside all trusted locations.' }
    } else {
        if ($persona -eq 'mailbox') { if ($enabled) { & $add 'mailboxSignIn' 'high' 'Nobody should sign in to a shared mailbox. Blocking the sign-in keeps the mailbox working.' } }
        elseif ($quietLong) { & $add 'notSignedIn' $(if (Test-EpsExposureTrue $Row.Device_SmartPhoneActive) { 'low' } else { 'high' }) $(if (Test-EpsExposureTrue $Row.Device_SmartPhoneActive) { 'Look first: a phone of this person checked in recently.' } elseif ($persona -eq 'guests') { 'A guest can still open files shared with a link without signing in.' } else { '' }) }
        elseif ($never) { & $add 'neverSignedIn' 'high' $(if ("$($Row.HireDate)") { "Hire date: $($Row.HireDate)." } else { '' }) }
        elseif ($onlyFailed) { & $add 'onlyFailed' 'medium' 'Somebody tried to sign in, nothing came in. An app with an old password does this too.' }
        if ($enabled -and $synced -and $null -ne $Row.AD_Enabled -and -not (Test-EpsExposureTrue $Row.AD_Enabled)) { & $add 'adClosedCloudOpen' 'high' 'Closed in AD, still open in Entra: the sync closes it, or close it in AD again.' }
        if (-not $enabled -and $lic.Count) { & $add 'disabledLicensed' 'high' 'A disabled account keeps its licence: the company pays until the licence is removed.' }
        if ($persona -eq 'admins' -and $enabled -and "$($Row.MfaStrength)" -notin 'Phishing-resistant', 'Unknown', '') { & $add 'adminWeakMethod' 'high' 'An admin should use a passkey, a security key or Windows Hello for Business.' }
        if ($persona -eq 'shared' -and $enabled -and $Location -and [int]$Location.NonTrusted -gt 0) { & $add 'sharedOutside' 'medium' 'A shared account should be used on your own premises: policy CA500 does that. A delivery phone on mobile data is a false alarm: keep it.' }
        if ($persona -eq 'shared' -and $enabled -and "$($Row.UserAuthMethodType)" -like '*_Pwd') { & $add 'sharedPasswordOnly' 'high' 'A security key or a phone passkey instead of the password.' }
    }
    $r = & $out $null $false
    # the Pro button may act on it: the first recommendation is a disable (or a mailbox's blocked sign-in), the account is enabled,
    # not synced (Entra cannot close a synced account: it is closed in AD) and not an admin (closed in Entra: Microsoft asks for a higher role)
    $first = @($recs)[0]
    $r.Offered = [bool]($first -and $first.action -in 'disable', 'block' -and $enabled -and -not $synced -and $persona -ne 'admins')
    $r
}

function Get-EpsExposureLocations {
    <# SQL READ. The stored Log Analytics exposure lists of the newest report run -> @{ Known; Cut (a list was cut at its 5,000 rows or failed:
       never "only trusted" then); Map (upn lower -> @{ Trusted; NonTrusted; Unknown (sign-ins with no location: *_LocationNotKnown); Count; IPs; Apps }) } #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $map = @{}
    $x = try { if (Get-Command Read-EpsIdentityExposure -ErrorAction SilentlyContinue) { Read-EpsIdentityExposure -ConnectionString $ConnectionString } } catch { $null }
    if (-not $x -or $x.ExposureJson -is [DBNull] -or -not "$($x.ExposureJson)") { return @{ Known = $false; Cut = $false; Map = $map } }
    $cut = $false
    $lists = @(try { "$($x.ExposureJson)" | ConvertFrom-Json } catch { @() })
    $get = { param($u) $k = "$u".ToLowerInvariant(); if (-not $map.ContainsKey($k)) { $map[$k] = @{ Trusted = 0; NonTrusted = 0; Unknown = 0; Count = 0; IPs = [System.Collections.Generic.List[string]]::new(); Apps = [System.Collections.Generic.List[string]]::new() } }; $map[$k] }
    foreach ($e in $lists) {
        $n = "$($e.name)"
        if ($e.truncated -eq $true -or "$($e.error)") { $cut = $true }
        foreach ($r in @($e.rows | Where-Object { $_ -and "$($_.UserPrincipalName)" })) {
            $m = & $get $r.UserPrincipalName
            if ($n -like '*_NonTrusted_Show') { $m.Count++; if ("$($r.IP)" -and -not $m.IPs.Contains("$($r.IP)")) { $m.IPs.Add("$($r.IP)") }; if ("$($r.AppDisplayName)" -and -not $m.Apps.Contains("$($r.AppDisplayName)")) { $m.Apps.Add("$($r.AppDisplayName)") } }
            elseif ($n -like '*_LocationNotKnown') { $m.Unknown = 1 }
            elseif ($n -like '*_NonTrusted') { $m.NonTrusted = 1 }
            elseif ($n -like '*_Trusted') { $m.Trusted = 1 }
        }
    }
    @{ Known = $true; Cut = $cut; Map = $map }
}


# ---- the facts per report run, STORED (owner 2026-12-19 "Scale without limits": never a tenant in memory, no caps) ----------------
# The identity report's run ends with Update-EpsExposureFacts (the ENGINE): the run's user rows are read page by page (keyset on
# ObjectId), each page's facts are worked out and written with ONE statement (OPENJSON), and the page is let go - memory stays one
# page whatever the tenant's size. Every read of the pages and the exports is then a SQL query on eps.ExposureFact /
# eps.ExposureFactRec: filters, persona, recommendation, sort and OFFSET / FETCH in the query, the cards are GROUP BY counts.
$script:EpsExposurePageSize = 2000
$script:EpsExposureSorts = [ordered]@{ days = 'f.DaysSince'; name = 'f.Name'; upn = 'f.Upn'; persona = 'f.Persona'; rec = 'f.Rec' }

function ConvertTo-EpsExposureFactRow {
    <# PURE. One report row and its facts -> @{ Fact (the stored columns); Recs (one row per recommendation) } #>
    param([Parameter(Mandatory)][string]$ObjectId, [Parameter(Mandatory)]$Row, [Parameter(Mandatory)]$Facts)
    $first = @($Facts.Recs)[0]
    $cut = { param($s, $n) if ($null -eq $s) { $null } elseif ("$s".Length -gt $n) { "$s".Substring(0, $n) } else { "$s" } }
    @{ Fact = [ordered]@{ ObjectId = $ObjectId; Upn = (& $cut "$($Row.UserPrincipalName)" 320); Name = (& $cut "$($Row.DisplayName)" 400); Persona = $Facts.Persona
            Rec = $(if ($first) { $first.code }); Sure = $(if ($first) { $first.sure }); Why = $(if ($first) { & $cut "$($first.why)" 1000 })
            Offered = [int][bool]$Facts.Offered; Synced = [int][bool]$Facts.Synced; Enabled = [int][bool]$Facts.Enabled; Excluded = $(if ($Facts.Excluded) { & $cut "$($Facts.Excluded)" 200 })
            NotEnoughData = [int][bool]$Facts.NotEnoughData; DaysSince = $Facts.DaysSince; LastSignInUtc = $(if ($Facts.LastSignIn) { $Facts.LastSignIn.ToString("yyyy-MM-dd'T'HH:mm:ss") })
            Licences = (& $cut "$($Row.UserLicenseList)" 1000); Department = (& $cut "$($Row.Department)" 200)
            FactsJson = (ConvertTo-Json -InputObject @($Facts.Facts) -Compress); DetailJson = $(if (@($Facts.Detail).Count) { ConvertTo-Json -InputObject @($Facts.Detail) -Compress }); RecsJson = (ConvertTo-Json -InputObject @($Facts.Recs) -Compress -Depth 4) }
       Recs = @(foreach ($x in @($Facts.Recs)) { [ordered]@{ ObjectId = $ObjectId; Persona = $Facts.Persona; Code = $x.code; Sure = $x.sure; Why = (& $cut "$($x.why)" 1000) } }) }
}

function Update-EpsExposureFacts {
    <#
      ENGINE (SQL only, no Graph). The facts of every user of one identity report run, page by page (-PageSize rows in memory at a time),
      stored in eps.ExposureFact / eps.ExposureFactRec; the run is marked done in eps.ExposureFactRun only when every page is written.
      Older runs' facts are removed in portions. Returns @{ Accounts; Pages; MaxPage }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [datetime]$NowUtc = [datetime]::UtcNow, [int]$PageSize = $script:EpsExposurePageSize, [scriptblock]$Log = { param($l, $m) })
    $inact = [int]"0$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'ProStale.InactiveDays' -Default '90')"; if ($inact -lt 30) { $inact = 90 }
    $never = [int]"0$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'ProStale.NeverSignedInDays' -Default '30')"; if ($never -lt 7) { $never = 30 }
    $bg = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT UserPrincipalName FROM eps.BreakGlassAccount' | ForEach-Object { "$($_.UserPrincipalName)" })
    $loc = Get-EpsExposureLocations -ConnectionString $ConnectionString
    # review B3 (scale review): ONE read per run - does any row of this run hold a successful sign-in date? (Microsoft may give none:
    # then "only failed sign-ins" is never concluded from an empty field)
    $hasOk = [bool]@(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = $RunId } -Query "SELECT TOP (1) 1 AS X FROM eps.IdentityRow WHERE RunId = @r AND Kind = 'User' AND JSON_VALUE(Data, '$.Cloud_LastSuccessfulSignInDateTime') IS NOT NULL").Count
    # removed in portions of 20,000 rows (never one huge statement): first this run's rows (a second build of the same run); the older
    # runs only AFTER this one is complete, so the pages keep showing the last complete run while this one is worked out
    $drop = { param([string]$Op)
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $RunId } -Query "DELETE FROM eps.ExposureFactRun WHERE RunId $Op @r")
        do { $gone = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ r = $RunId } -Query "DELETE TOP (20000) FROM eps.ExposureFactRec WHERE RunId $Op @r; SELECT @@ROWCOUNT") } while ($gone -gt 0)
        do { $gone = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ r = $RunId } -Query "DELETE TOP (20000) FROM eps.ExposureFact WHERE RunId $Op @r; SELECT @@ROWCOUNT") } while ($gone -gt 0) }
    & $drop '='
    $last = ''; $n = 0; $pages = 0; $max = 0
    while ($true) {
        $page = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = $RunId; l = $last; n = $PageSize } -Query "SELECT TOP (@n) ObjectId, Data FROM eps.IdentityRow WHERE RunId = @r AND Kind = 'User' AND ObjectId > @l ORDER BY ObjectId")
        if (-not $page.Count) { break }
        $facts = [System.Collections.Generic.List[object]]::new(); $recs = [System.Collections.Generic.List[object]]::new()
        foreach ($r in $page) {
            $o = try { "$($r.Data)" | ConvertFrom-Json } catch { $null }
            if (-not $o) { continue }
            $f = Get-EpsExposureFacts -Row $o -NowUtc $NowUtc -InactiveDays $inact -NeverDays $never -BreakGlassUpns $bg -Location $loc.Map["$($o.UserPrincipalName)".ToLowerInvariant()] -LocationKnown $loc.Known -LocationCut ([bool]$loc.Cut) -HasSuccessDates $hasOk
            $x = ConvertTo-EpsExposureFactRow -ObjectId "$($r.ObjectId)" -Row $o -Facts $f
            $facts.Add($x.Fact); foreach ($y in $x.Recs) { $recs.Add($y) }
        }
        if ($facts.Count) {
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $RunId; j = (ConvertTo-Json -InputObject @($facts) -Compress -Depth 3) } -Query @'
INSERT INTO eps.ExposureFact (RunId, ObjectId, Upn, Name, Persona, Rec, Sure, Why, Offered, Synced, Enabled, Excluded, NotEnoughData, DaysSince, LastSignInUtc, Licences, Department, FactsJson, RecsJson, DetailJson)
SELECT @r, ObjectId, Upn, Name, Persona, Rec, Sure, Why, Offered, Synced, Enabled, Excluded, NotEnoughData, DaysSince, TRY_CONVERT(DATETIME2, LastSignInUtc, 126), Licences, Department, FactsJson, RecsJson, DetailJson
FROM OPENJSON(@j) WITH (ObjectId NVARCHAR(64), Upn NVARCHAR(320), Name NVARCHAR(400), Persona NVARCHAR(20), Rec NVARCHAR(40), Sure NVARCHAR(10), Why NVARCHAR(1000), Offered BIT, Synced BIT, Enabled BIT,
    Excluded NVARCHAR(200), NotEnoughData BIT, DaysSince INT, LastSignInUtc NVARCHAR(30), Licences NVARCHAR(1000), Department NVARCHAR(200), FactsJson NVARCHAR(MAX), RecsJson NVARCHAR(MAX), DetailJson NVARCHAR(MAX));
'@)
        }
        if ($recs.Count) {
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $RunId; j = (ConvertTo-Json -InputObject @($recs) -Compress -Depth 3) } -Query @'
INSERT INTO eps.ExposureFactRec (RunId, ObjectId, Persona, Code, Sure, Why)
SELECT @r, ObjectId, Persona, Code, Sure, Why FROM OPENJSON(@j) WITH (ObjectId NVARCHAR(64), Persona NVARCHAR(20), Code NVARCHAR(40), Sure NVARCHAR(10), Why NVARCHAR(1000));
'@)
        }
        $n += $page.Count; $pages++; if ($page.Count -gt $max) { $max = $page.Count }
        $last = "$($page[-1].ObjectId)"
        $page = $null; $facts = $null; $recs = $null
        if ($n -and $pages % 50 -eq 0) { & $Log 'Info' "Exposure Clean-up: $n accounts worked out" }
    }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $RunId; a = $n; k = [bool]$loc.Known; i = $inact; v = $never; t = $NowUtc } -Query 'INSERT INTO eps.ExposureFactRun (RunId, BuiltAtUtc, Accounts, LocationsKnown, InactiveDays, NeverDays) VALUES (@r, @t, @a, @k, @i, @v)')
    & $drop '<>'
    @{ Accounts = $n; Pages = $pages; MaxPage = $max }
}

function Get-EpsExposureRun {
    # SQL READ. The newest run whose facts are worked out: @{ RunId; FactsAtUtc; InactiveDays; NeverDays; LocationsKnown; Accounts; Newer (a newer report run is still being worked out) } or $null
    param([Parameter(Mandatory)][string]$ConnectionString)
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TOP (1) f.RunId, s.CreatedAtUtc, f.InactiveDays, f.NeverDays, f.LocationsKnown, f.Accounts, (SELECT TOP (1) x.RunId FROM eps.IdentitySnapshot x ORDER BY x.CreatedAtUtc DESC) AS Newest FROM eps.ExposureFactRun f JOIN eps.IdentitySnapshot s ON s.RunId = f.RunId ORDER BY s.CreatedAtUtc DESC')[0]
    if (-not $r) { return $null }
    @{ RunId = [guid]"$($r.RunId)"; FactsAtUtc = (ConvertTo-EpsExposureDate $r.CreatedAtUtc); InactiveDays = [int]$r.InactiveDays; NeverDays = [int]$r.NeverDays; LocationsKnown = [bool]$r.LocationsKnown; Accounts = [int]$r.Accounts
       Newer = [bool]("$($r.Newest)" -and "$($r.Newest)" -ne "$($r.RunId)") }
}

function Select-EpsExposureQuery {
    # PURE. The list's filter from the query: persona and rec from the closed lists, q = a part of the name or sign-in name, the sort from
    # its closed list, the page and its size (at most 500 rows on a page)
    param($Query)
    $p = "$($Query.persona)".Trim().ToLowerInvariant(); if ($p -and -not $script:EpsExposurePersonas.Contains($p)) { $p = $null }
    $rc = "$($Query.rec)".Trim(); if ($rc -and -not $script:EpsExposureRecs.Contains($rc)) { $rc = $null }
    $s = "$($Query.sort)".Trim().ToLowerInvariant(); if (-not $script:EpsExposureSorts.Contains($s)) { $s = 'days' }
    $d = if ("$($Query.dir)" -eq 'asc') { 'ASC' } else { 'DESC' }
    $pg = [Math]::Max(1, [int]("0$("$($Query.page)" -replace '\D', '')")); $sz = [int]("0$("$($Query.pageSize)" -replace '\D', '')"); if ($sz -lt 1) { $sz = 100 }; if ($sz -gt 500) { $sz = 500 }
    @{ Persona = $p; Rec = $rc; Q = "$($Query.q)".Trim(); Sort = $s; Dir = $d; Page = $pg; Size = $sz; Skip = ($pg - 1) * $sz; Offered = ("$($Query.offered)" -in 'true', '1') }
}

function Get-EpsExposureWhere {
    # PURE. The SQL WHERE of the list for a run and a filter (Select-EpsExposureQuery) - every value a parameter
    param([Parameter(Mandatory)]$RunId, [Parameter(Mandatory)]$Filter, [switch]$All)
    $w = [System.Collections.Generic.List[string]]::new(); $p = @{ r = $RunId }
    $w.Add('f.RunId = @r')
    if (-not $All) { $w.Add('f.Rec IS NOT NULL'); $w.Add('f.Excluded IS NULL') }
    if ($Filter.Persona) { $p.pe = $Filter.Persona; $w.Add('f.Persona = @pe') }
    if ($Filter.Rec) { $p.rc = $Filter.Rec; $w.Add('EXISTS (SELECT 1 FROM eps.ExposureFactRec x WHERE x.RunId = f.RunId AND x.ObjectId = f.ObjectId AND x.Code = @rc)') }
    if ($Filter.Q) { $p.q = '%' + ($Filter.Q -replace '([\[\]%_])', '[$1]') + '%'; $w.Add('(f.Name LIKE @q OR f.Upn LIKE @q)') }
    if ($Filter.Offered) { $w.Add('f.Offered = 1') }
    @{ Where = 'WHERE ' + ($w -join ' AND '); P = $p }
}

$script:EpsExposureListCols = 'f.ObjectId, f.Upn, f.Name, f.Persona, f.Rec, f.Sure, f.Why, f.Offered, f.Synced, f.Enabled, f.Excluded, f.NotEnoughData, f.DaysSince, f.LastSignInUtc, f.Licences, f.Department, f.FactsJson, f.RecsJson, f.DetailJson'
function ConvertFrom-EpsExposureFactRow {
    # PURE. One stored row -> the page's row (facts as sentences, the recommendations, in plain words). -WithDetail (an Admin, review L1):
    # the addresses and programs of a service or shared account are added to the facts; anybody else never sees them
    param([Parameter(Mandatory)]$Row, [switch]$WithDetail)
    $v = { param($x) if ($null -eq $x -or $x -is [DBNull]) { $null } else { $x } }
    $facts = @(try { ConvertFrom-Json -InputObject "$($Row.FactsJson)" } catch { @() })
    $recs = @(try { ConvertFrom-Json -InputObject "$(if (& $v $Row.RecsJson) { $Row.RecsJson } else { '[]' })" } catch { @() })
    if ($WithDetail -and (& $v $Row.DetailJson)) { $facts = @($facts) + @(try { ConvertFrom-Json -InputObject "$($Row.DetailJson)" } catch { @() }) }
    $rec = "$(& $v $Row.Rec)"
    [ordered]@{ objectId = "$($Row.ObjectId)"; upn = "$(& $v $Row.Upn)"; name = "$(& $v $Row.Name)"; persona = "$($Row.Persona)"; personaText = $script:EpsExposurePersonas["$($Row.Persona)"]
        rec = $(if ($rec) { $rec }); recText = $(if ($rec) { $script:EpsExposureRecs[$rec].Text }); action = $(if ($rec) { $script:EpsExposureRecs[$rec].Action }); sure = (& $v $Row.Sure); why = (& $v $Row.Why)
        recs = @($recs); offered = [bool](& $v $Row.Offered); synced = [bool](& $v $Row.Synced); enabled = [bool](& $v $Row.Enabled); excluded = (& $v $Row.Excluded); notEnoughData = [bool](& $v $Row.NotEnoughData)
        daysSince = (& $v $Row.DaysSince); lastSignIn = $(if ($Row.LastSignInUtc -is [datetime]) { [datetime]::SpecifyKind($Row.LastSignInUtc, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") })
        facts = @($facts); factsText = (@($facts) -join ' '); licences = "$(& $v $Row.Licences)"; department = "$(& $v $Row.Department)" }
}

function Get-EpsExposurePage {
    <# SQL READ. ONE page of the list (OFFSET / FETCH in the query) and the total: @{ Run; Total; Rows }. -All also lists accounts with no recommendation #>
    param([Parameter(Mandatory)][string]$ConnectionString, $Query = @{}, [switch]$All, [string]$ExtraCols = '', [switch]$WithDetail)
    $run = Get-EpsExposureRun -ConnectionString $ConnectionString
    if (-not $run) { return @{ Run = $null; Total = 0; Rows = @() } }
    $f = Select-EpsExposureQuery $Query
    $w = Get-EpsExposureWhere -RunId $run.RunId -Filter $f -All:$All
    $total = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $w.P -Query "SELECT COUNT(*) FROM eps.ExposureFact f $($w.Where)")
    $p = $w.P + @{ k = $f.Skip; n = $f.Size }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query "SELECT $script:EpsExposureListCols$ExtraCols FROM eps.ExposureFact f $($w.Where) ORDER BY $($script:EpsExposureSorts[$f.Sort]) $($f.Dir), f.ObjectId OFFSET @k ROWS FETCH NEXT @n ROWS ONLY")
    @{ Run = $run; Total = $total; Page = $f.Page; Size = $f.Size; Rows = @($rows | ForEach-Object { $x = ConvertFrom-EpsExposureFactRow $_ -WithDetail:$WithDetail; foreach ($c in @($_.PSObject.Properties.Name | Where-Object { $_ -like 'svc*' })) { $x[$c] = "$(if ($_.$c -isnot [DBNull]) { $_.$c })" }; $x }) }
}

function Get-EpsExposureByIds {
    # SQL READ. The stored facts of the given accounts (at most 500) of the newest worked-out run -> objectId (lower case) -> row
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Ids = @(), [switch]$WithDetail)
    $run = Get-EpsExposureRun -ConnectionString $ConnectionString
    $h = @{}
    if (-not $run -or -not $Ids.Count) { return @{ Run = $run; ById = $h } }
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = $run.RunId; j = (ConvertTo-Json -InputObject @($Ids | Select-Object -First 500) -Compress) } -Query "SELECT $script:EpsExposureListCols FROM eps.ExposureFact f WHERE f.RunId = @r AND f.ObjectId IN (SELECT CONVERT(NVARCHAR(64), value) FROM OPENJSON(@j))")) {
        $x = ConvertFrom-EpsExposureFactRow $r -WithDetail:$WithDetail; $h[$x.objectId.ToLowerInvariant()] = $x }
    @{ Run = $run; ById = $h }
}

function Get-EpsExposureOverview {
    <# SQL READ. The cards: GROUP BY counts per persona and recommendation on the stored facts - nothing per account in memory #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $run = Get-EpsExposureRun -ConnectionString $ConnectionString
    $newest = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT COUNT(*) FROM eps.IdentitySnapshot'
    if (-not $run) { return [ordered]@{ runId = $null; factsAtUtc = $null; waiting = [bool][int]$newest; total = 0; cards = @(); recTexts = $script:EpsExposureRecs } }
    $p = @{ r = $run.RunId }
    $t = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query @'
SELECT SUM(CASE WHEN Rec IS NOT NULL AND Excluded IS NULL THEN 1 ELSE 0 END) AS Total, SUM(CASE WHEN Offered = 1 THEN 1 ELSE 0 END) AS CanDisable,
       SUM(CASE WHEN Excluded IS NOT NULL THEN 1 ELSE 0 END) AS Excluded, SUM(CASE WHEN NotEnoughData = 1 THEN 1 ELSE 0 END) AS NotEnoughData,
       (SELECT COUNT(*) FROM eps.ExposureFact g WHERE g.RunId = @r AND g.Excluded IS NULL AND ISNULL(g.Licences, N'') <> N'' AND EXISTS (SELECT 1 FROM eps.ExposureFactRec x WHERE x.RunId = g.RunId AND x.ObjectId = g.ObjectId AND x.Code IN (N'notSignedIn', N'neverSignedIn', N'onlyFailed', N'disabledLicensed', N'svcUnused'))) AS LicencesFree
FROM eps.ExposureFact f WHERE f.RunId = @r
'@)[0]
    $acc = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query 'SELECT Persona, COUNT(*) AS N FROM eps.ExposureFact WHERE RunId = @r AND Rec IS NOT NULL AND Excluded IS NULL GROUP BY Persona')) { $acc["$($r.Persona)"] = [int]$r.N }
    $by = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query 'SELECT x.Persona, x.Code, COUNT(*) AS N FROM eps.ExposureFactRec x WHERE x.RunId = @r GROUP BY x.Persona, x.Code')) { if (-not $by["$($r.Persona)"]) { $by["$($r.Persona)"] = @{} }; $by["$($r.Persona)"]["$($r.Code)"] = [int]$r.N }
    $nz = { param($x) if ($null -eq $x -or $x -is [DBNull]) { 0 } else { [int]$x } }
    $cards = foreach ($pp in $script:EpsExposurePersonas.Keys) {
        $m = $by[$pp]
        [ordered]@{ persona = $pp; label = $script:EpsExposurePersonas[$pp]; accounts = [int]$acc[$pp]; recs = @(foreach ($k in $script:EpsExposureRecs.Keys) { if ($m -and $m[$k]) { [ordered]@{ code = $k; text = $script:EpsExposureRecs[$k].Text; count = [int]$m[$k] } } }) }
    }
    [ordered]@{ runId = "$($run.RunId)"; factsAtUtc = $run.FactsAtUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"); newerRunWaiting = $run.Newer; inactiveDays = $run.InactiveDays; neverDays = $run.NeverDays
        total = (& $nz $t.Total); canDisable = (& $nz $t.CanDisable); excluded = (& $nz $t.Excluded); notEnoughData = (& $nz $t.NotEnoughData); locationsKnown = $run.LocationsKnown
        licencesFree = (& $nz $t.LicencesFree); cards = @($cards); recTexts = $script:EpsExposureRecs }
}

$script:EpsExposureExportColumns = @('ObjectId', 'Upn', 'Name', 'Persona', 'Recommendation', 'Sure', 'CanDisable', 'SyncedFromAD', 'DaysSinceSignIn', 'LastSignIn', 'Facts', 'Why', 'AllRecommendations', 'Licences')
function ConvertTo-EpsExposureExportRows {
    # PURE. The list rows -> the export's flat rows (one column per fact field; every recommendation in one cell)
    param([object[]]$Rows = @())
    @(foreach ($r in $Rows) {
        [pscustomobject][ordered]@{ ObjectId = $r.objectId; Upn = $r.upn; Name = $r.name; Persona = $r.personaText; Recommendation = $r.recText; Sure = $r.sure; CanDisable = $(if ($r.offered) { 'yes' } else { 'no' })
            SyncedFromAD = $(if ($r.synced) { 'yes' } else { 'no' }); DaysSinceSignIn = $r.daysSince; LastSignIn = $r.lastSignIn; Facts = $r.factsText; Why = $r.why
            AllRecommendations = (@($r.recs | ForEach-Object { $_.text }) -join '; '); Licences = $r.licences }
    })
}

function Get-EpsExposureExportRows {
    <# SQL READ, the large-export way of the identity report: COUNT first, refused over the cap (in the request 20,000; the engine's export
       job 200,000 - New-EpsWebExportTooBig), then ONE query in the list's order. -> @{ TooBig; Count; Rows } #>
    param([Parameter(Mandatory)]$Context, [string]$ExtraCols = '', [string]$Persona)
    # (the addresses and programs are never in an export: the file can be mailed to anybody with a role - review L1)
    $cs = $Context.Ctx.ConnectionString
    $run = Get-EpsExposureRun -ConnectionString $cs
    if (-not $run) { return @{ Count = 0; Rows = @() } }
    $f = Select-EpsExposureQuery $Context.Query
    if ($Persona) { $f.Persona = $Persona }
    $w = Get-EpsExposureWhere -RunId $run.RunId -Filter $f -All:([bool]$Persona)
    $cap = Get-EpsWebExportCap $Context
    $n = [int](Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters ($w.P + @{ c1 = $cap + 1 }) -Query "SELECT COUNT(*) FROM (SELECT TOP (@c1) f.ObjectId FROM eps.ExposureFact f $($w.Where)) t")
    if ($n -gt $cap) { return @{ TooBig = $true; Count = $n } }
    # review M3 (scale review): the file's size is checked BEFORE the rows are read - the stored text of these rows, counted in SQL, against
    # the export's 25 MB (streaming the file in parts comes in 2.1.161)
    $bytes = [long]"0$(Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters $w.P -Query "SELECT SUM(CAST(ISNULL(DATALENGTH(f.FactsJson), 0) + ISNULL(DATALENGTH(f.RecsJson), 0) + ISNULL(DATALENGTH(f.Upn), 0) + ISNULL(DATALENGTH(f.Name), 0) + ISNULL(DATALENGTH(f.Why), 0) + ISNULL(DATALENGTH(f.Licences), 0) AS BIGINT)) FROM eps.ExposureFact f $($w.Where)")"
    $max = if ($script:EpsWebExportFileMax) { [long]$script:EpsWebExportFileMax } else { 25MB }
    if ($bytes / 2 -gt $max) { return @{ TooLarge = $true; Count = $n; Bytes = $bytes } }
    $rows = @(Invoke-EpsSql -ConnectionString $cs -Parameters ($w.P + @{ c1 = $cap + 1 }) -Query "SELECT TOP (@c1) $script:EpsExposureListCols$ExtraCols FROM eps.ExposureFact f $($w.Where) ORDER BY $($script:EpsExposureSorts[$f.Sort]) $($f.Dir), f.ObjectId")
    if ($rows.Count -gt $cap) { return @{ TooBig = $true; Count = $rows.Count } }
    @{ Count = $rows.Count; Rows = $rows; Filter = $f }
}

# ---- the audit of Exposure Clean-up (CORE-SECURITY-SAME-1: an audit control lives in the core, both editions; the Pro routes only call it) ----
function Get-EpsExposureAudit {
    <# SQL READ. The audit rows of Exposure Clean-up (every step: the facts shown, the answers, the comments, the clicks and their result) - the
       audit trail itself (eps.AuditEvent, never edited). -ObjectId: one account (Target Exposure|<id>) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$From = [datetime]'2000-01-01', [datetime]$To = [datetime]'2100-01-01', [string]$ObjectId, [string]$By, [int]$Top = 500)
    $p = @{ f = $From; t = $To; n = $Top }; $w = ''
    if ($ObjectId) { $p.k = "Exposure|$ObjectId"; $w += ' AND Target = @k' }
    if ($By) { $p.b = $By; $w += ' AND Actor = @b' }
    @(foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query "SELECT TOP (@n) Id, TsUtc, Action, Actor, ActorSource, Target, Outcome, OutcomeText, BeforeJson, AfterJson, CorrelationId FROM eps.AuditEvent WHERE Action LIKE 'exposure.%' AND TsUtc >= @f AND TsUtc < @t$w ORDER BY Id DESC")) {
        [pscustomobject][ordered]@{ Id = [long]$r.Id; AtUtc = (ConvertTo-EpsExposureUtc $r.TsUtc); Action = "$($r.Action)"; By = "$($r.Actor)"; Target = "$($r.Target)"; Outcome = "$($r.Outcome)"; Text = "$($r.OutcomeText)"
            Before = "$($r.BeforeJson)"; After = "$($r.AfterJson)"; RequestId = $(if ($r.CorrelationId -is [DBNull]) { '' } else { "$($r.CorrelationId)" }) }
    })
}

function Write-EpsExposureAccountAudit {
    # one audit row per account and step (Target Exposure|<object id>): the timeline of the account reads these
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Action, [Parameter(Mandatory)][string]$Actor, [Parameter(Mandatory)][string]$ObjectId, $Before, $After, [string]$Outcome = 'ok', [string]$Text, $CorrelationId, [string]$Source = 'web')
    [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action $Action -Actor $Actor -ActorSource $Source -Target "Exposure|$ObjectId" -Outcome $Outcome -OutcomeText $Text -Before $Before -After $After -CorrelationId $CorrelationId)
}

function Get-EpsExposureWebRoutes {
    # the Community routes (READ ONLY, Reader): the overview, one page of the list, one account, the export (CSV / Excel, mailable through Alerts & reports)
    @(
        @{ Method = 'GET'; Pattern = '^/api/exposure$'; Summary = 'Exposure Clean-up: per persona, how many accounts could be closed or better protected, from the identity report''s last run.'; Public = $false
           Role = 'Reader'; Mark = 'exposure.view'; Handler = { param($c, $m) New-EpsWebResponse -Body (Get-EpsExposureOverview -ConnectionString $c.Ctx.ConnectionString) } }
        @{ Method = 'GET'; Pattern = '^/api/exposure/accounts$'; Summary = 'Exposure Clean-up: one page of the accounts with their facts in plain words and the recommendation.'; Body = 'persona, rec, q, sort (days | name | upn | persona | rec), dir, page, pageSize (at most 500)'; Public = $false
           Role = 'Reader'; Mark = 'exposure.view'; Handler = { param($c, $m)
            $x = Get-EpsExposurePage -ConnectionString $c.Ctx.ConnectionString -Query $c.Query -WithDetail:(Test-EpsWebRole -Have "$($c.Role)" -Need 'Admin')
            New-EpsWebResponse -Body @{ runId = $(if ($x.Run) { "$($x.Run.RunId)" }); factsAtUtc = $(if ($x.Run) { $x.Run.FactsAtUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }); inactiveDays = $(if ($x.Run) { $x.Run.InactiveDays }); total = $x.Total; page = $x.Page; pageSize = $x.Size; rows = @($x.Rows) } } }
        @{ Method = 'GET'; Pattern = '^/api/exposure/accounts/export$'; Summary = 'Exposure Clean-up: the accounts with their facts as a CSV or Excel file.'; Body = 'persona, rec, q, sort, dir, format (csv | xlsx)'; Public = $false
           Role = 'Reader'; Action = 'exposure.export'; Handler = { param($c, $m)
            $x = Get-EpsExposureExportRows -Context $c
            if ($x.TooBig) { return New-EpsWebExportTooBig -Context $c -Rows $x.Count -Target 'Exposure' }
            if ($x.TooLarge) { return New-EpsWebResponse -Status 413 -Body @{ error = "the file would be about $([Math]::Ceiling($x.Bytes / 2 / 1MB)) MB - too large; narrow the filter (persona, recommendation)" } -Audit @{ Target = 'Exposure|export'; Outcome = 'refused'; OutcomeText = 'too large' } }
            New-EpsWebTableFile -Context $c -Rows (ConvertTo-EpsExposureExportRows @($x.Rows | ForEach-Object { ConvertFrom-EpsExposureFactRow $_ })) -Columns $script:EpsExposureExportColumns -FileName "eps-exposure-cleanup-$(if ($x.Filter -and $x.Filter.Persona) { $x.Filter.Persona } else { 'all' })" -Sheet 'Exposure Clean-up' `
                -Audit @{ Target = 'Exposure|export'; After = @{ rows = [int]$x.Count; persona = $(if ($x.Filter) { $x.Filter.Persona }); rec = $(if ($x.Filter) { $x.Filter.Rec }) } } } }
        @{ Method = 'GET'; Pattern = '^/api/exposure/account/(?<id>[0-9a-fA-F-]{36})$'; Summary = 'Exposure Clean-up: one account''s facts and recommendations.'; Public = $false
           Role = 'Reader'; Mark = 'exposure.view'; Handler = { param($c, $m)
            $x = Get-EpsExposureByIds -ConnectionString $c.Ctx.ConnectionString -Ids @("$($m.id)".ToLowerInvariant()) -WithDetail:(Test-EpsWebRole -Have "$($c.Role)" -Need 'Admin')
            $r = $x.ById["$($m.id)".ToLowerInvariant()]
            if (-not $r) { return New-EpsWebError 404 'this account is not in the identity report''s last run' }
            New-EpsWebResponse -Body @{ account = $r; factsAtUtc = $x.Run.FactsAtUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"); deleteNote = 'A deleted user can be restored in Microsoft Entra (Deleted users) for 30 days.' } } }
    )
}
