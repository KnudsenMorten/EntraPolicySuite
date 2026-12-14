# EntraPolicySuite -- CONFIG-IO-1 (framework §12.13): the client side of the configuration export / import SCRIPTS
# (tools\setup\Export-EpsConfig.ps1, tools\setup\Import-EpsConfig.ps1).
#
# GUI and script share ONE implementation: a script calls the SAME web app routes the Settings page calls - the export
# (Get-EpsConfigExport behind it), the import check (Read-EpsConfigImportFile + Get-EpsConfigRestorePlan -Import behind it)
# and then each planned change through its OWN route (its checks, journal and audit; the commit queue stages what it
# stages) - as the signed-in PERSON: their own access token for the web app's API scope (the install pre-authorises the
# public sign-in client for it), so the person's role in the app decides (SuperAdmin), exactly as on the page. Nothing here
# reads or writes the database, and no secret value is ever in a file (the export leaves secrets out; the import refuses one).
# The pure parts - the selection (-Section / -Item), the version check, the sign-in address, a route's answer - are tested
# offline (tests\Test-EpsConfigIoScripts.ps1).

Set-StrictMode -Off
$script:EpsWebApiScope = 'user_impersonation'
$script:EpsConfigProduct = 'entrapolicysuite'
$script:EpsWebApiConn = $null

function Select-EpsConfigItems {
    <#
      PURE. The configuration file (parsed JSON or an ordered dictionary) with only the items of -Section (entity names:
      Rules, TagType, TagValue, ConditionType, Scope, Setting, Persona, Monitor) and -Item (wildcards on an item's key, e.g.
      'User', 'Mail.*', 'User:Department'). Empty = all. The header is kept; counts and sections are those of the selection.
      -> @{ Ok; Error; File; Selected; Total }
    #>
    param([Parameter(Mandatory)]$File, [string[]]$Section = @(), [string[]]$Item = @())
    $known = @($script:EpsConfigEntities)
    $bad = @($Section | Where-Object { $_ -and $known -notcontains $_ })
    if ($bad.Count) { return @{ Ok = $false; Error = "unknown section(s): $($bad -join ', ') - one of $($known -join ', ')"; File = $null; Selected = 0; Total = 0 } }
    $all = @($File.items)
    $sel = @($all | Where-Object {
        $e = "$($_.entity)"; $k = "$($_.key)"
        (-not @($Section | Where-Object { $_ }).Count -or @($Section) -contains $e) -and
        (-not @($Item | Where-Object { $_ }).Count -or @($Item | Where-Object { $_ -and $k -like $_ }).Count)
    })
    $out = [ordered]@{}
    $names = if ($File -is [System.Collections.IDictionary]) { @($File.Keys) } else { @($File.PSObject.Properties.Name) }
    foreach ($n in $names) { if ($n -notin 'items', 'counts', 'sections', 'selection') { $out[$n] = $File.$n } }
    $counts = [ordered]@{}; foreach ($g in @($sel | Group-Object { "$($_.entity)" })) { $counts[$g.Name] = $g.Count }
    $out.counts = $counts
    $out.sections = @($sel | ForEach-Object { "$($_.entity)" } | Select-Object -Unique)
    if (@($Section | Where-Object { $_ }).Count -or @($Item | Where-Object { $_ }).Count) {
        $out.selection = [ordered]@{ sections = @($Section | Where-Object { $_ }); items = @($Item | Where-Object { $_ }) }
    }
    $out.items = @($sel)
    @{ Ok = $true; Error = ''; File = $out; Selected = $sel.Count; Total = $all.Count }
}

function Test-EpsConfigFileVersion {
    <#
      PURE. CONFIG-IO-1's version check of an import: a file made by a NEWER version than the install is refused (it may
      carry what this version does not understand); an older one is taken - its items are checked against THIS version's
      catalog by the import check, and what it no longer knows is refused per item with the reason (the migration).
      -> @{ Ok; Reason; Note }
    #>
    param([string]$FileVersion, [string]$InstallVersion)
    $fv = $null; $iv = $null
    $fOk = [version]::TryParse(("$FileVersion" -replace '[^0-9.].*$', ''), [ref]$fv)
    $iOk = [version]::TryParse(("$InstallVersion" -replace '[^0-9.].*$', ''), [ref]$iv)
    if (-not $iOk) { return @{ Ok = $false; Reason = "the install's version could not be read ('$InstallVersion') - the file's version cannot be checked"; Note = '' } }
    if (-not $fOk) { return @{ Ok = $false; Reason = "the file names no product version ('$FileVersion') - export it again from the web app or with Export-EpsConfig.ps1"; Note = '' } }
    if ($fv -gt $iv) { return @{ Ok = $false; Reason = "the file was exported by version $fv, newer than this install ($iv) - update the install first, or export from an install of version $iv or older"; Note = '' } }
    $note = if ($fv -lt $iv) { "the file is from version $fv (this install: $iv) - each item is checked against this version; what it no longer knows is refused with the reason" } else { '' }
    @{ Ok = $true; Reason = ''; Note = $note }
}

function Get-EpsClientIdFromLocation {
    # PURE. The web app's sign-in redirect -> its app registration's client id ('' when the address names none)
    param([string]$Location)
    if ("$Location" -match '(?i)[?&]client_id=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(&|$)') { return $Matches[1].ToLowerInvariant() }
    ''
}

function ConvertFrom-EpsWebAnswer {
    <# PURE. A route's answer (HTTP status + parsed body) -> @{ Ok; Queued; RequestId; Text; Error } #>
    param([int]$Status, $Body)
    $err = if ($Body -and $Body.PSObject.Properties.Name -contains 'error') { "$($Body.error)" } else { '' }
    if ($Status -lt 200 -or $Status -ge 300) {
        $why = if ($err) { $err } elseif ($Status -eq 401) { 'not signed in (the token was refused)' } elseif ($Status -eq 403) { 'your role in the web app does not allow this' } else { "HTTP $Status" }
        return @{ Ok = $false; Queued = $false; RequestId = ''; Text = ''; Error = $why }
    }
    $rid = if ($Body -and "$($Body.requestId)" -match '^[0-9a-fA-F-]{36}$') { "$($Body.requestId)" } else { '' }
    @{ Ok = $true; Queued = [bool]($rid -or ($Body -and $Body.queued -eq $true)); RequestId = $rid; Text = $(if ($Body) { "$($Body.text)" } else { '' }); Error = '' }
}

function Resolve-EpsWebClientId {
    # The web app's sign-in registration, read from its own sign-in redirect (no right needed); '' when it names none
    param([Parameter(Mandatory)][string]$EpsUrl)
    $base = $EpsUrl.TrimEnd('/')
    foreach ($p in '/.auth/login/aad', '/') {
        try {
            $r = Invoke-WebRequest -Uri "$base$p" -Method GET -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction Stop -TimeoutSec 30
            $id = Get-EpsClientIdFromLocation -Location "$(@($r.Headers['Location'])[0])"
            if ($id) { return $id }
        } catch { Write-Verbose "sign-in address $p`: $($_.Exception.Message)" }
    }
    ''
}

function Connect-EpsWebApi {
    <#
      Signs the PERSON in (browser, authorization code + PKCE - EPS-SignIn; never device code) for the web app's own API
      scope and reads who they are in the app (role, version, environment). -> the /api/me answer.
    #>
    param([Parameter(Mandatory)][ValidatePattern('^https://')][string]$EpsUrl, [Parameter(Mandatory)][string]$TenantId, [string]$WebClientId = '')
    $cid = if ($WebClientId) { $WebClientId } else { Resolve-EpsWebClientId -EpsUrl $EpsUrl }
    if ($cid -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
        throw "the web app at $EpsUrl did not name its sign-in registration - give -WebClientId (the application id of the web app's sign-in registration in Entra ID)"
    }
    $script:EpsWebApiConn = @{ Base = $EpsUrl.TrimEnd('/'); Resource = "api://$cid"; TenantId = "$TenantId" }
    $me = Invoke-EpsWebApi -Method GET -Path '/api/me'
    if ($me.Status -ne 200 -or -not $me.Body) { throw "the web app did not accept the sign-in ($((ConvertFrom-EpsWebAnswer -Status $me.Status -Body $me.Body).Error))" }
    $me.Body | Add-Member -NotePropertyName installVersion -NotePropertyValue $(if ($me.Version) { $me.Version } else { "$($me.Body.version)" }) -Force
    $me.Body
}

function Invoke-EpsWebApi {
    <#
      One call to the web app as the signed-in person: their own bearer token (never logged), JSON in and out; a changing
      call carries X-EPS-Request: 1 (the app's anti-forgery rule). -> @{ Status; Body; Text; Version }
    #>
    param([Parameter(Mandatory)][ValidateSet('GET', 'POST', 'PUT', 'DELETE')][string]$Method, [Parameter(Mandatory)][ValidatePattern('^/api/')][string]$Path, $Body)
    if (-not $script:EpsWebApiConn) { throw 'not connected - Connect-EpsWebApi first' }
    $tok = Get-EpsInteractiveToken -Resource $script:EpsWebApiConn.Resource -TenantId $script:EpsWebApiConn.TenantId -Scope $script:EpsWebApiScope
    $h = @{ Authorization = "Bearer $tok"; Accept = 'application/json' }
    # 2.1.115 SIGNED-EVIDENCE-1: a change carries the person's ID token from the same sign-in - the proof the engine verifies
    # 2.1.116 (SECURITY-BASELINE-1 v3, one ID token per request): a FRESH one for every change (-Fresh: never one sent before)
    if ($Method -ne 'GET') { $idt = Get-EpsInteractiveIdToken -Resource $script:EpsWebApiConn.Resource -TenantId $script:EpsWebApiConn.TenantId -Scope $script:EpsWebApiScope -Fresh; if ($idt) { $h['X-EPS-ID-TOKEN'] = $idt } }
    $a = @{ Uri = "$($script:EpsWebApiConn.Base)$Path"; Method = $Method; Headers = $h; SkipHttpErrorCheck = $true; MaximumRedirection = 0; TimeoutSec = 120; ErrorAction = 'Stop' }
    if ($Method -ne 'GET') { $h['X-EPS-Request'] = '1'; $a.ContentType = 'application/json; charset=utf-8'; $a.Body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $(if ($null -ne $Body) { $Body } else { @{} }) -Depth 30 -Compress)) }
    $r = Invoke-WebRequest @a
    $text = if ($r.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($r.Content) } else { "$($r.Content)" }
    $parsed = $null; if ($text.Trim()) { try { $parsed = $text | ConvertFrom-Json -Depth 40 } catch { $parsed = $null } }
    @{ Status = [int]$r.StatusCode; Body = $parsed; Text = $text; Version = "$(@($r.Headers['X-EPS-Version'])[0])" }
}

function Wait-EpsWebRequests {
    <#
      Follows queued changes until the engine applied them (or -Minutes passed): GET of each request's state - read only.
      -> one row per request: @{ RequestId; Status; StatusText }
    #>
    param([string[]]$RequestId = @(), [int]$Minutes = 10, [int]$PollSeconds = 20)
    $open = [System.Collections.Generic.List[string]]::new(); foreach ($i in @($RequestId | Where-Object { $_ })) { $open.Add($i) }
    $done = @{}; $until = [datetime]::UtcNow.AddMinutes([math]::Max(0, $Minutes))
    while ($open.Count) {
        foreach ($i in @($open)) {
            $s = Invoke-EpsWebApi -Method GET -Path "/api/requests/$i"
            $st = if ($s.Body) { "$($s.Body.Status)" } else { '' }
            if ($st -and $st -notin 'Pending', 'Queued', 'Dispatched', 'Running', 'Claimed') { $done[$i] = @{ RequestId = $i; Status = $st; StatusText = "$($s.Body.StatusText)" }; [void]$open.Remove($i) }
        }
        if (-not $open.Count -or [datetime]::UtcNow -ge $until) { break }
        Write-Host "  waiting for the engine: $($open.Count) change(s) not applied yet ..." -ForegroundColor DarkGray
        Start-Sleep -Seconds $PollSeconds
    }
    foreach ($i in $open) { $done[$i] = @{ RequestId = $i; Status = 'not applied yet'; StatusText = 'still waiting - see Jobs > Requests in the web app' } }
    @($RequestId | Where-Object { $_ } | ForEach-Object { $done[$_] })
}
