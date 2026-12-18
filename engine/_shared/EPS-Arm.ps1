# EntraPolicySuite -- Azure Resource Manager over REST (framework NO-AZ: no Az module, no az CLI), and the image build in
# the customer's own registry (ACR tasks: upload the source, schedule a docker build, wait for it - PIM-AcrBuild.ps1's
# four calls). Uses Get-EpsToken / $script:EpsHttp from EPS-Graph.ps1, so a test stubs one hook for everything.

Set-StrictMode -Off
$script:EpsArmRoot = 'https://management.azure.com'
. (Join-Path $PSScriptRoot 'EPS-ArmList.ps1')   # 2.1.125: Get-EpsArmList - every page of an ARM list

# UPDATE-NOW-FORCE-1 review round 5 S L3: a forced update run is alive by its PROGRESS - every long wait (an ARM operation, the
# image build, the database setup job, the roll) gives a beat here; a forced run sets $script:EpsWaitBeat (throttled to one
# write per 2 min) and nothing else does, so for every other caller this is a no-op
# (round 8 X1 (c) + round 9 AE L2: an UPDATE run's long ARM waits are progress for its watchdog in every mode - only the update
# job sets $script:EpsWaitStepWatch (job-entry), so no other job's waits change; only the progress counter moves, which the
# watchdog writes as ProgressAtUtc; the stall watch never stops an update run, so nothing else an update run does changes)
function Invoke-EpsWaitBeat { if ($script:EpsWatchOn -and $script:EpsWaitStepWatch) { try { [EpsRunWatchdog]::Step() } catch { } }; if ($script:EpsWaitBeat) { try { & $script:EpsWaitBeat } catch { } }
    if ($script:EpsIuMark) { try { [void](Update-EpsIuUpdaterMark) } catch { } } }   # 2.1.138: an update's rolling mark stays fresh through every long wait
function Get-EpsHeader($r, [string]$name) {
    if (-not $r.Headers) { return $null }
    foreach ($k in @($r.Headers.Keys)) { if ([string]::Equals([string]$k, $name, [StringComparison]::OrdinalIgnoreCase)) { return [string](@($r.Headers[$k])[0]) } }
    $null
}

function Test-EpsHttpTimeout {
    <# PURE. Is this error a request that never answered (the HttpClient timeout, a cancelled task, a socket timeout)? It
       is not an HTTP status: those come back as a status and are handled by the caller. #>
    param($ErrorRecord)
    $e = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord }
    for ($x = $e; $x; $x = $x.InnerException) {
        if ($x -is [System.TimeoutException] -or $x -is [System.Threading.Tasks.TaskCanceledException]) { return $true }
        if ("$($x.Message)" -match 'HttpClient\.Timeout|request was canceled|operation was canceled|timed out') { return $true }
        if ($x -isnot [Exception]) { break }
    }
    $false
}

# ACA-WRITE-API-1 (owner 2026-12-06 "fix that for the future", 2.1.103): a PUT / PATCH of a Container Apps job or app below
# 2025-01-01 drops a scale rule's identity with no error (2024-03-01 neither returns nor keeps it). The minimum, and a PURE check
# Invoke-EpsArm runs BEFORE any call; a POST action (start / stop / listSecrets) is not a write of the resource.
$script:EpsAcaWriteMinApi = '2025-01-01'
function Test-EpsAcaWriteApi {
    <# PURE. $null = allowed; otherwise the reason the write is refused. #>
    param([string]$Method, [string]$Path, [string]$ApiVersion)
    if ("$Method".ToUpperInvariant() -notin 'PUT', 'PATCH') { return $null }
    $p = ("$Path" -replace '\?.*$', '')
    if ($p -notmatch '(?i)/providers/Microsoft\.App/(jobs|containerApps)/[^/]+/?$') { return $null }
    $kind = if ("$($Matches[1])" -match '(?i)^jobs$') { 'job' } else { 'app' }
    $min = if ("$script:EpsAcaWriteMinApi") { "$script:EpsAcaWriteMinApi" } else { '2025-01-01' }
    $v = ("$ApiVersion" -replace '(?i)-preview$', '')
    if ($v -match '^\d{4}-\d{2}-\d{2}$' -and [string]::CompareOrdinal($v, $min) -ge 0) { return $null }
    "ACA-WRITE-API-1: a $($Method.ToUpperInvariant()) of a Container Apps $kind must use api-version $min or newer (asked '$ApiVersion') - an older version drops a scale rule's identity"
}

function Invoke-EpsArm {
    <#
    .SYNOPSIS
        One ARM call. 429 / 5xx are retried after Retry-After; a long-running PUT / POST / DELETE (201 / 202 with an
        Azure-AsyncOperation or Location header) is waited for. -AllowNotFound returns $null on 404. Any other error
        throws with ARM's own code and message.
    #>
    param([string]$Method = 'GET', [Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ApiVersion, $Body,
          [switch]$AllowNotFound, [int]$MaxRetry = 6, [int]$WaitSeconds = 900, [int]$PollSeconds = 5,
          # 2.1.17: -TimeoutRetry 1 = a call that never answers is sent once more (idempotent methods only). Only the callers
          # that ask (the update roll) - a DELETE / PUT elsewhere re-sent after it took effect would read as a false 404 / 409
          [int]$TimeoutRetry = 0, [int]$ConflictWaitSeconds = 300)
    $acaRefused = Test-EpsAcaWriteApi -Method $Method -Path $Path -ApiVersion $ApiVersion
    if ($acaRefused) { throw $acaRefused }   # ACA-WRITE-API-1 point 2: refused before the call, the reason and the minimum named
    $uri = if ($Path -match '^https://') { $Path } else { "$script:EpsArmRoot/$($Path.TrimStart('/'))" }
    $uri += $(if ($uri -match '\?') { '&' } else { '?' }) + "api-version=$ApiVersion"
    $json = if ($null -ne $Body -and $Body -isnot [string]) { $Body | ConvertTo-Json -Depth 30 -Compress } else { $Body }
    # 2.1.17 (Invardia 2026-11-13, found live at internal 2026-11-12 19:31Z + 2026-11-13 00:01Z): with -TimeoutRetry a call that
    # never answers (HttpClient 120 s) is sent once more when it is idempotent - GET, PUT, PATCH, DELETE with the same body, and the poll of
    # a long-running one. A POST (start a job, schedule a build) is never sent twice.
    # backlog b (review H): the MAIN call's re-send budget is ONE for the whole Invoke-EpsArm - a 429 / 5xx retry no longer
    # starts a new one (a PUT / DELETE could otherwise go out up to 1 + 2x MaxRetry times). A poll / read-back GET ($own) keeps
    # its own once-per-read (harmless, and bounded by -WaitSeconds / -ConflictWaitSeconds)
    $epsArmMainResends = @{ Left = $TimeoutRetry }   # a long name: the HTTP hook runs in a CHILD scope and sees it
    $send = {
        param($m, $u, $b, [switch]$own)
        $epsArmResent = 0   # a long name: the HTTP hook runs in a CHILD scope and sees this (a short $n hid a test's own $n)
        while ($true) {
            try { return (& $script:EpsHttp $m $u @{ Authorization = "Bearer $(Get-EpsToken -Resource 'https://management.azure.com/')" } $b) }
            catch {
                $canResend = if ($own) { $epsArmResent -lt $TimeoutRetry } else { $epsArmMainResends.Left -gt 0 }
                if ($m -ne 'POST' -and $canResend -and (Test-EpsHttpTimeout $_)) { $epsArmResent++; if (-not $own) { $epsArmMainResends.Left-- }; $script:EpsArmResentNow = $script:EpsArmResentNow -or -not $own; $line = "ARM $m $($u -replace '\?.*$', '') did not answer ($((("$($_.Exception.Message)") -split "`n")[0])) - sent once more (the same call)"; if ($script:EpsArmNotice) { try { & $script:EpsArmNotice $line } catch { Write-Warning $line } } else { Write-Warning $line }; continue }
                if (-not (Test-EpsTransportError $_)) { throw }
                throw (New-EpsNoAnswerError -What "ARM $m $($u -replace '\?.*$', '')" -ErrorRecord $_)   # THROTTLE-IS-NORMAL v2: say whose call it was
            }
        }
    }
    $try = 0
    $script:EpsArmResentNow = $false
    while ($true) {
        $r = & $send $Method $uri $json
        if (($r.Status -eq 429 -or $r.Status -ge 500) -and $try -lt $MaxRetry) {
            $try++; $wait = 0
            if (-not [int]::TryParse([string](Get-EpsHeader $r 'Retry-After'), [ref]$wait)) { $wait = [math]::Min(60, [math]::Pow(2, $try)) }
            # $script:EpsRetrySeconds: a test against a fake waits no real time (as Invoke-EpsWithRetry) - 2+4+8+16+32+60 s
            # per refused call made one suite take 2 minutes on the runner (framework 12.1 rule 10)
            Start-Sleep -Seconds $(if ($null -ne $script:EpsRetrySeconds) { $script:EpsRetrySeconds } else { [math]::Max(1, $wait) }); continue
        }
        break
    }
    if ($r.Status -eq 404 -and $AllowNotFound) { return $null }
    # 2.1.18 (Invardia 2026-11-13 (2)): the re-sent PUT / PATCH answers 409 because the FIRST one reached ARM and still
    # provisions - "in progress", not a stop: wait for the resource to leave provisioning (at most -ConflictWaitSeconds),
    # then it reads back like a finished call. A 409 that outlasts the wait (or a 409 without a resend) is a stop as before.
    if ($r.Status -eq 409 -and $script:EpsArmResentNow -and $Method -in 'PUT', 'PATCH') {
        $sw = [Diagnostics.Stopwatch]::StartNew(); $st = ''
        while ($sw.Elapsed.TotalSeconds -lt $ConflictWaitSeconds) {
            $g = & $send 'GET' $uri $null -own
            $st = if ($g.Status -eq 200) { "$(try { ($g.Body | ConvertFrom-Json).properties.provisioningState } catch { '' })" } else { "HTTP $($g.Status)" }
            if ($st -in 'Succeeded', 'Failed', 'Canceled') { break }
            Start-Sleep -Seconds $(if ($null -ne $script:EpsRetrySeconds) { $script:EpsRetrySeconds } else { [math]::Max(1, $PollSeconds) }); Invoke-EpsWaitBeat
        }
        if ($st -eq 'Succeeded') { $line = "ARM $Method $($uri -replace '\?.*$', ''): the re-sent call answered 409 (the first one was still provisioning) - it finished, read back"; if ($script:EpsArmNotice) { try { & $script:EpsArmNotice $line } catch { Write-Warning $line } } else { Write-Warning $line }; return ($g.Body | ConvertFrom-Json -Depth 30) }
        $e = try { ($r.Body | ConvertFrom-Json).error } catch { $null }
        throw "ARM $Method $($uri -replace '\?.*$', '') -> 409 after a re-send: $(if ($e) { "$($e.code): $($e.message)" } else { $r.Body }) - $(if ($st -in 'Failed', 'Canceled') { "it ended '$st'" } else { "still '$st' after $ConflictWaitSeconds s" })"
    }
    if ($r.Status -ge 400) {
        $e = try { ($r.Body | ConvertFrom-Json).error } catch { $null }
        # INSTALL-PROVIDERS-1 point 3 (2.1.92): a create refused because the subscription is not registered for the resource
        # provider (409 MissingSubscriptionRegistration) - register it, wait until Registered, then the SAME call once more
        # (never a bare warning followed by a failing step). Only once per call; a second refusal throws as before.
        if (-not $script:EpsArmProviderRetrying -and $Method -in 'PUT', 'PATCH', 'POST' -and "$($e.code)" -match '^MissingSubscriptionRegistration$' -and $uri -match '/subscriptions/(?<s>[0-9a-fA-F-]{36})/') {
            $sid = $Matches.s; $ns = Get-EpsProviderNamespaceFromError -Text "$($e.message)"
            if ($ns) {
                $script:EpsArmProviderRetrying = $true
                try {
                    $w = Wait-EpsProvidersRegistered -SubscriptionId $sid -Providers @($ns) -Log { param($l) if ($script:EpsArmNotice) { try { & $script:EpsArmNotice $l } catch { Write-Warning $l } } else { Write-Warning $l } }
                    if ($w.Ok) { return (Invoke-EpsArm -Method $Method -Path $Path -ApiVersion $ApiVersion -Body $Body -AllowNotFound:$AllowNotFound -MaxRetry $MaxRetry -WaitSeconds $WaitSeconds -PollSeconds $PollSeconds -TimeoutRetry $TimeoutRetry -ConflictWaitSeconds $ConflictWaitSeconds) }
                    throw "ARM $Method $($uri -replace '\?.*$', '') -> $($r.Status): $($e.code): $($e.message) - $($w.Why)"
                } finally { $script:EpsArmProviderRetrying = $false }
            }
        }
        throw "ARM $Method $($uri -replace '\?.*$', '') -> $($r.Status): $(if ($e) { "$($e.code): $($e.message)" } else { $r.Body })"
    }
    $async = Get-EpsHeader $r 'Azure-AsyncOperation'; $loc = Get-EpsHeader $r 'Location'
    foreach ($v in 'async', 'loc') { $x = Get-Variable -Name $v -ValueOnly; if ($x -and $x -notmatch '^https://') { Set-Variable -Name $v -Value "$script:EpsArmRoot/$($x.TrimStart('/'))" } }
    # ARM's convention (found live 2026-10-30): a 201 Created's Location is the new RESOURCE, not an operation to poll -
    # poll a 201 only with Azure-AsyncOperation, a 202 with either
    if (($r.Status -eq 201 -and $async) -or ($r.Status -eq 202 -and ($async -or $loc))) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.Elapsed.TotalSeconds -lt $WaitSeconds) {
            Start-Sleep -Seconds $PollSeconds; Invoke-EpsWaitBeat
            $p = & $send 'GET' $(if ($async) { $async } else { $loc }) $null -own
            if ($loc -and -not $async) { if ($p.Status -eq 202) { continue }; if ($p.Status -ge 400) { throw "ARM $Method $($uri -replace '\?.*$', '') failed: $($p.Body)" }; break }
            $st = try { ($p.Body | ConvertFrom-Json).status } catch { '' }
            if ($st -in 'Succeeded') { break }
            if ($st -in 'Failed', 'Canceled') { throw "ARM $Method $($uri -replace '\?.*$', '') ended $st`: $(try { ($p.Body | ConvertFrom-Json).error.message } catch { $p.Body })" }
        }
        if ($sw.Elapsed.TotalSeconds -ge $WaitSeconds) { throw "ARM $Method $($uri -replace '\?.*$', '') still running after $WaitSeconds s" }
        if ($Method -in 'PUT', 'PATCH') { return (Invoke-EpsArm -Path $Path -ApiVersion $ApiVersion -AllowNotFound) }
        return $null
    }
    if ($r.Body) { $r.Body | ConvertFrom-Json -Depth 30 }
}

# ---- INSTALL-PROVIDERS-1 (framework, 2026-11-29; EPS 2.1.92): the resource providers, registered and WAITED for -------------
$script:EpsProviderApi = '2021-04-01'
$script:EpsProviderWait = @{ TimeoutSeconds = 900; PollSeconds = 10; LogEverySeconds = 60 }

# ---------------------------------------------------------------------------------------- OWN-RESOURCE-1: is this ours?
# Framework installer rule 11 (corrected 2026-12-15): Entra Policy Suite writes a resource's network, access, endpoint or DNS,
# or deletes it, only when it can PROVE the resource is its own. A name is no proof, "the first one in the group" is none.
# Proof = the calculated name in the install's own resource group AND the product's mark (the tags below, written when Entra
# Policy Suite makes it) AND one of: made in this very run, used by the install's own jobs, or in the install's own setup record.
# Anything else is only REPORTED. These functions read; the one write (a person's confirmed mark) is Confirm-EpsOwnResource's.
$script:EpsOwnProduct = 'EntraPolicySuite'
$script:EpsOwnInstallTag = 'eps-install'          # the install the mark names (Get-EpsInstallNames' Suffix)
$script:EpsOwnStopText = 'is not proven to be Entra Policy Suite''s own'

function Get-EpsResourceTag {
    # PURE. One tag of an ARM resource (object or dictionary); '' when it has none
    param([AllowNull()]$Resource, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Resource) { return '' }
    $t = if ($Resource -is [System.Collections.IDictionary]) { $Resource['tags'] } else { $Resource.tags }
    if ($null -eq $t) { return '' }
    $isD = $t -is [System.Collections.IDictionary]
    foreach ($k in @(if ($isD) { $t.Keys } else { $t.PSObject.Properties.Name })) { if ("$k" -eq $Name) { return "$(if ($isD) { $t[$k] } else { $t.$k })" } }
    ''
}

function Get-EpsMergedTags {
    # PURE. A resource's own tags kept, Entra Policy Suite's set on top (a customer's cost tags are never lost)
    param([AllowNull()]$Resource, [System.Collections.IDictionary]$Set = @{})
    $o = [ordered]@{}
    $t = if ($null -eq $Resource) { $null } elseif ($Resource -is [System.Collections.IDictionary]) { $Resource['tags'] } else { $Resource.tags }
    if ($null -ne $t) { $isD = $t -is [System.Collections.IDictionary]; foreach ($k in @(if ($isD) { $t.Keys } else { $t.PSObject.Properties.Name })) { if ("$k") { $o["$k"] = "$(if ($isD) { $t[$k] } else { $t.$k })" } } }
    foreach ($k in @($Set.Keys)) { $o["$k"] = "$($Set[$k])" }
    $o
}

function Get-EpsOwnProof {
    <# PURE. Is this resource this install's own? -UsedBy: the install's own jobs that use it; -Made: the resource ids the
       install's setup record says it MADE (a name or an id stored for a resource it only found is no proof); -MadeNow: made in this very run. -> @{ Own; Case; Why } - Case: made | used |
       record (own) or missing | other-id | other-install | no-mark | unread | unused (not proven: nothing is written). #>
    param([AllowNull()]$Resource, [string]$ExpectedId = '', [string]$InstallKey = '', [string[]]$UsedBy = @(), [string[]]$Made = @(), [switch]$MadeNow,
          # 2.1.145: the install's jobs could NOT be read (-UsedBy is then empty for that reason, not because none uses it)
          [switch]$UsedByUnread)
    $no = { param($c, $w) @{ Own = $false; Case = $c; Why = $w } }; $yes = { param($c, $w) @{ Own = $true; Case = $c; Why = $w } }
    if ($null -eq $Resource) { return (& $no 'missing' 'it was not found') }
    $id = "$($Resource.id)".Trim().TrimEnd('/'); $want = $ExpectedId.Trim().TrimEnd('/')
    if ($want -and $id -and $id -ne $want) { return (& $no 'other-id' 'it is not the resource this install calculates') }
    if (-not $id) { $id = $want }
    if ($MadeNow) { return (& $yes 'made' 'made in this run') }
    $key = Get-EpsResourceTag $Resource $script:EpsOwnInstallTag
    if ($key -and $InstallKey -and $key -ne $InstallKey) { return (& $no 'other-install' "its mark names another Entra Policy Suite install ($key)") }
    if ((Get-EpsResourceTag $Resource 'product') -ne $script:EpsOwnProduct) { return (& $no 'no-mark' 'it does not carry the mark Entra Policy Suite sets when it makes one') }
    $u = @($UsedBy | Where-Object { "$_" })
    if ($u.Count) { return (& $yes 'used' "marked, and used by $($u -join ', ')") }
    if ($id -and @($Made | Where-Object { "$_".Trim().TrimEnd('/') -eq $id }).Count) { return (& $yes 'record' 'marked, and in this install''s setup record') }
    if ($UsedByUnread) { return (& $no 'unread' 'it carries Entra Policy Suite''s mark, but this install''s jobs could not be read just now, so setup cannot tell whether they use it') }
    & $no 'unused' 'it carries Entra Policy Suite''s mark, but neither this install''s jobs nor its setup record show that it is this install''s'
}

function Test-EpsOwnApp {
    # PURE. A container app or job that is Entra Policy Suite's: the product tag (on every one it makes), or - an app from before
    # the tag - the install's own web app name with the product's container 'eps' in it
    param([AllowNull()]$App, [string]$WebApp = 'ca-eps-web')
    if ($null -eq $App) { return $false }
    if ((Get-EpsResourceTag $App 'product') -eq $script:EpsOwnProduct) { return $true }
    "$($App.name)" -eq $WebApp -and @(@($App.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' }).Count -gt 0
}

function Get-EpsVaultUsers {
    # PURE. The install's own jobs (product tag) that use the vault: EPS_KEY_VAULT names it, or a secret points into it
    param([object[]]$Jobs = @(), [Parameter(Mandatory)][string]$VaultName)
    @(foreach ($j in @($Jobs)) {
        if ($null -eq $j -or (Get-EpsResourceTag $j 'product') -ne $script:EpsOwnProduct) { continue }
        $byName = @(foreach ($c in @($j.properties.template.containers)) { foreach ($v in @($c.env)) { if ($v -and "$($v.name)" -eq 'EPS_KEY_VAULT' -and "$($v.value)" -eq $VaultName) { 1 } } }).Count
        $bySecret = @(foreach ($s in @($j.properties.configuration.secrets)) { if ($s -and "$($s.keyVaultUrl)" -match '^https://([^./]+)\.' -and $Matches[1] -eq $VaultName) { 1 } }).Count
        if ($byName + $bySecret) { "$($j.name)" }
    })
}

function Get-EpsVaultUnknownRules {
    # PURE. The IP and network rules on a vault / storage account: Entra Policy Suite never sets one, so each is the customer's
    param([AllowNull()]$Resource)
    $a = if ($null -ne $Resource) { $Resource.properties.networkAcls } else { $null }
    @(@(@($a.ipRules) | Where-Object { $_ } | ForEach-Object { "$($_.value)" }) + @(@($a.virtualNetworkRules) | Where-Object { $_ } | ForEach-Object { "$($_.id)" }) + @(@($a.resourceAccessRules) | Where-Object { $_ } | ForEach-Object { "$($_.resourceId)" }) | Where-Object { "$_" })
}

function Get-EpsPrivateNetworkPatch {
    <# PURE. Rule 11's private setting for a vault (or, -Storage, a storage account): public access off, deny, Azure services
       allowed - and every IP / network rule that is already there KEPT as read (ARM replaces networkAcls as a whole, so they are
       sent back). A rule Entra Policy Suite does not know is reported, never deleted. #>
    param([AllowNull()]$Resource, [switch]$Storage)
    $a = if ($null -ne $Resource) { $Resource.properties.networkAcls } else { $null }
    $ip = @(foreach ($r in @($a.ipRules)) { if ($r) { $x = @{ value = "$($r.value)" }; if ($Storage -and "$($r.action)") { $x.action = "$($r.action)" }; $x } })
    $vn = @(foreach ($r in @($a.virtualNetworkRules)) { if ($r) { $x = @{ id = "$($r.id)" }; if ($Storage) { if ("$($r.action)") { $x.action = "$($r.action)" } } elseif ($null -ne $r.ignoreMissingVnetServiceEndpoint) { $x.ignoreMissingVnetServiceEndpoint = [bool]$r.ignoreMissingVnetServiceEndpoint }; $x } })
    $acl = @{ defaultAction = 'Deny'; bypass = 'AzureServices'; ipRules = $ip; virtualNetworkRules = $vn }
    # a storage account may also name Azure resources that are let in: sent back as well
    $ra = @(if ($Storage) { foreach ($r in @($a.resourceAccessRules)) { if ($r) { @{ tenantId = "$($r.tenantId)"; resourceId = "$($r.resourceId)" } } } }); if ($ra.Count) { $acl.resourceAccessRules = $ra }
    @{ properties = @{ publicNetworkAccess = 'Disabled'; networkAcls = $acl } }
}

function Add-EpsMade {
    # the install's setup record: setup MADE this id (kept in the state file's 'made' through $Ctx.OnMade, at once). Called only
    # after Azure accepted the making call - never for a resource that was found, confirmed by a person, or brought back
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Id)
    if (@($Ctx.Made) -notcontains $Id) { $Ctx.Made = @(@($Ctx.Made) + $Id | Where-Object { "$_" }) }
    if ($Ctx.OnMade) { & $Ctx.OnMade }
}

function Add-EpsConfirmed {
    # who confirmed a found resource, and when: in the setup log ($Ctx.OnConfirm writes it; a log that cannot be written stops
    # setup BEFORE the resource is touched). It is a log line, never a proof: a later run needs the mark and our own jobs' use
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][string]$Kind, [string]$Why = '', [string]$Changes = '')
    $e = [ordered]@{ utc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); action = 'confirmed-own'; by = "$($Ctx.Person.Upn)"; byObjectId = "$($Ctx.Person.ObjectId)"; kind = $Kind; id = $Id; why = $Why; changes = $Changes }
    if ($Ctx.OnConfirm) { & $Ctx.OnConfirm $e }
    $Ctx.Confirmed = @(@($Ctx.Confirmed | Where-Object { $_ }) + $e)
    Write-Host "  confirmed  the $Kind '$(($Id -split '/')[-1])' by $($e.by) at $($e.utc)" -ForegroundColor Cyan
}

function Set-EpsOwnMark {
    # SETUP only (the person's own rights): the mark on a resource, merged - every other tag stays
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Id)
    [void](Invoke-EpsArm -Method PATCH -Path "$Id/providers/Microsoft.Resources/tags/default" -ApiVersion '2021-04-01' -Body @{ operation = 'Merge'; properties = @{ tags = @{ product = $script:EpsOwnProduct; ($script:EpsOwnInstallTag) = "$($Ctx.Names.Suffix)" } } })
}

function Confirm-EpsOwnResource {
    <#
      SETUP only: before it writes a resource's network, access or DNS. Proven own = go on. Without proof setup never guesses: it
      names the resource, says what it would change, and the PERSON types its name once ($Ctx.AskTyped, set by the setup script for
      a person at the keyboard); who and when goes into the setup log, then the mark is set. An unattended run has no AskTyped:
      it stops, with nothing written to the resource. A resource marked for ANOTHER install is never confirmed.
    #>
    param([Parameter(Mandatory)]$Ctx, [AllowNull()]$Resource, [Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Changes, [string[]]$UsedBy = @(), [switch]$MadeNow, [string]$Way = '',
          # the resource is a deleted one that is brought back after this: the caller sets the mark when it is there again
          [switch]$Deleted,
          # 2.1.145 DELIVERY-CONTRACT-1 rule 11 (Invardia ruling 2026-12-17): a name a person types is NO proof for a Key Vault -
          # only the calculated id, the product's mark and the install's own jobs (or its record that setup made it). An unproven
          # vault is 'unproven': nothing is written to it, and setup says so
          [switch]$NoTyped, [switch]$UsedByUnread)
    if ($Ctx.OwnOk -and $Ctx.OwnOk[$Id]) { return $Ctx.OwnOk[$Id] }
    $p = Get-EpsOwnProof -Resource $Resource -ExpectedId $Id -InstallKey "$($Ctx.Names.Suffix)" -UsedBy $UsedBy -Made @($Ctx.Made) -MadeNow:$MadeNow -UsedByUnread:$UsedByUnread
    $name = ($Id -split '/')[-1]
    if ($NoTyped -and -not $p.Own) {
        # 2.1.145 review: what the person can do next, per reason (a first install that was interrupted and lost its setup record lands in 'unused')
        $way = if ($p.Case -eq 'other-install') { 'Use another resource group for this install.' }
               elseif ($p.Case -eq 'unread') { "Run setup again in a few minutes. If it stops here again, check that your account may read the jobs in the resource group $($Ctx.Names.ResourceGroup)." }
               elseif ($p.Case -eq 'unused') { "Typing its name is no proof for a $Kind. If an earlier setup was interrupted, run setup again on the same computer, as the same user: its setup record there shows that setup made it. If that record is gone, use another resource group, or ask Invardia support to look at it with you." }
               else { "Typing its name is no proof for a $Kind. If it is not Entra Policy Suite's, $(if ($Way) { $Way } else { 'use another resource group' }); if it is, Invardia support looks at it with you." }
        throw "the $Kind '$name' is unproven - it $($script:EpsOwnStopText): $($p.Why). Nothing was changed on it (setup would $Changes). $way"
    }
    if (-not $p.Own -and $p.Case -in 'no-mark', 'unused' -and $Ctx.AskTyped) {
        $ans = & $Ctx.AskTyped "The $Kind '$name' is already in the resource group $($Ctx.Names.ResourceGroup), and $($p.Why).`nIf it is Entra Policy Suite's, setup will $Changes." $name
        if ("$ans".Trim() -ceq $name) {
            Add-EpsConfirmed -Ctx $Ctx -Id $Id -Kind $Kind -Why $p.Why -Changes $Changes
            if (-not $Deleted) { Set-EpsOwnMark -Ctx $Ctx -Id $Id }
            $p = @{ Own = $true; Case = 'confirmed'; Why = 'confirmed by the person who runs setup' }
        }
    }
    if (-not $p.Own) {
        $way = if ($p.Case -eq 'other-install') { 'Use another resource group for this install.' } else { "Run setup yourself at a prompt (without -Quiet): it names the $Kind and asks you to confirm it once by typing its name. If it is not Entra Policy Suite's, $(if ($Way) { $Way } else { 'use another resource group' })." }
        throw "the $Kind '$name' $($script:EpsOwnStopText): $($p.Why). Nothing was changed on it (setup would $Changes). $way"
    }
    if (-not $Ctx.OwnOk) { $Ctx.OwnOk = @{} }
    $Ctx.OwnOk[$Id] = $p
    $p
}

function Get-EpsRequiredProviders {
    # PURE. Point 1: the ONE list of every resource provider EPS creates resources with (its own code's truth - the install
    # steps in EPS-Install.ps1 / EPS-InstallWeb.ps1 / EPS-InstallNetwork.ps1). -Private adds the network (endpoints, zones).
    param([switch]$Private)
    $p = @('Microsoft.App', 'Microsoft.ContainerRegistry', 'Microsoft.Sql', 'Microsoft.OperationalInsights', 'Microsoft.ManagedIdentity', 'Microsoft.KeyVault', 'Microsoft.Storage')
    if ($Private) { $p += 'Microsoft.Network' }
    $p
}

function Get-EpsProviderNamespaceFromError {
    # PURE. The provider namespace a MissingSubscriptionRegistration names ("... not registered to use namespace
    # 'Microsoft.Storage'"); '' when none is named.
    param([AllowEmptyString()][string]$Text)
    if ("$Text" -match "(?i)namespace\s+'(?<n>[A-Za-z0-9]+(\.[A-Za-z0-9]+)+)'") { return $Matches.n }
    ''
}

function Wait-EpsProvidersRegistered {
    <#
      INSTALL-PROVIDERS-1 point 2: read each provider's state in -SubscriptionId; register the missing ones (POST
      /providers/<ns>/register) and WAIT until each is Registered - a progress line at least every minute (-Log), a time
      limit. -> @{ Ok; Missing (not Registered at the end); Denied (this account may not register them); Unknown (the state
      could not be read - the caller decides); Registered (the ones this call registered); Why }. Never throws for a provider:
      a refusal is returned, so the caller can stop BEFORE any write with the exact names.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string[]]$Providers, [scriptblock]$Log = { param($l) },
          [int]$TimeoutSeconds = $script:EpsProviderWait.TimeoutSeconds, [int]$PollSeconds = $script:EpsProviderWait.PollSeconds)
    $state = { param($p) try { $x = Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/providers/$p" -ApiVersion $script:EpsProviderApi; "$($x.registrationState)" } catch { if ("$_" -match '-> (401|403):|AuthorizationFailed') { '?denied' } else { "?$((("$($_.Exception.Message)") -split "`n")[0])" } } }
    $unknown = [System.Collections.Generic.List[string]]::new(); $denied = [System.Collections.Generic.List[string]]::new(); $reg = [System.Collections.Generic.List[string]]::new()
    $wait = [System.Collections.Generic.List[string]]::new()
    foreach ($p in @($Providers | Where-Object { "$_".Trim() } | Select-Object -Unique)) {
        $s = & $state $p
        if ($s -eq 'Registered') { continue }
        if ($s.StartsWith('?')) { $unknown.Add($p); continue }
        if ($s -ne 'Registering') {
            try { [void](Invoke-EpsArm -Method POST -Path "/subscriptions/$SubscriptionId/providers/$p/register" -ApiVersion $script:EpsProviderApi -Body @{}); $reg.Add($p); & $Log "registering the resource provider $p in subscription $SubscriptionId" }
            catch { if ("$_" -match '-> (401|403):|AuthorizationFailed') { $denied.Add($p); continue }; $unknown.Add($p); & $Log "the resource provider $p could not be registered: $((("$($_.Exception.Message)") -split "`n")[0])"; continue }
        }
        $wait.Add($p)
    }
    if ($denied.Count) {
        return @{ Ok = $false; Missing = @($denied) + @($wait); Denied = @($denied); Unknown = @($unknown); Registered = @($reg)
                  Why = "this account may not register the resource provider(s) $(@($denied) -join ', ') in subscription $SubscriptionId - a subscription Owner or Contributor registers them (Azure portal > Subscriptions > Resource providers > Register), then run the same command again" }
    }
    $sw = [Diagnostics.Stopwatch]::StartNew(); $lastLog = -[double]$script:EpsProviderWait.LogEverySeconds
    while ($wait.Count) {
        $still = @(foreach ($p in $wait) { if ((& $state $p) -ne 'Registered') { $p } })
        $wait.Clear(); foreach ($p in $still) { $wait.Add($p) }
        if (-not $wait.Count) { break }
        if ($sw.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
            return @{ Ok = $false; Missing = @($wait); Denied = @(); Unknown = @($unknown); Registered = @($reg)
                      Why = "the resource provider(s) $(@($wait) -join ', ') are still not Registered after $([int]($TimeoutSeconds / 60)) min in subscription $SubscriptionId - Azure is slow to register; run the same command again later (finished steps are kept)" }
        }
        if ($sw.Elapsed.TotalSeconds - $lastLog -ge $script:EpsProviderWait.LogEverySeconds) { & $Log "waiting for the resource provider(s) $(@($wait) -join ', ') to be Registered ($([int]$sw.Elapsed.TotalSeconds) s of at most $TimeoutSeconds s)"; $lastLog = $sw.Elapsed.TotalSeconds }
        Start-Sleep -Seconds $(if ($null -ne $script:EpsRetrySeconds) { $script:EpsRetrySeconds } else { [math]::Max(1, $PollSeconds) }); Invoke-EpsWaitBeat
    }
    if ($reg.Count) { & $Log "the resource provider(s) $(@($reg) -join ', ') are Registered" }
    @{ Ok = $true; Missing = @(); Denied = @(); Unknown = @($unknown); Registered = @($reg); Why = '' }
}

# ---- the image, built in the customer's registry (no docker, no az) ----------------------------------------------
$script:EpsAcrTasksApi = '2019-06-01-preview'

function Invoke-EpsAcrBuild {
    <#
    .SYNOPSIS
        Builds -ImageName from a .tar.gz build context in the registry: upload URL, PUT the context (a blob SAS: no
        bearer token), schedule a docker build, wait for a terminal status. Returns @{ RunId; Status; Digest; Log }.
        A failed build throws with the registry's error and the end of the build log.
    #>
    param([Parameter(Mandatory)][string]$RegistryId, [Parameter(Mandatory)][string]$ContextPath, [Parameter(Mandatory)][string]$DockerFile,
          [Parameter(Mandatory)][string]$ImageName, [hashtable]$BuildArgs = @{}, [int]$TimeoutSeconds = 3600, [int]$PollSeconds = 10,
          # NET-1: the registry's build pool inside the network (a private registry cannot be reached by ACR Tasks from outside)
          [string]$AgentPoolName = '')
    $up = Invoke-EpsArm -Method POST -Path "$RegistryId/listBuildSourceUploadUrl" -ApiVersion $script:EpsAcrTasksApi -Body @{}
    $put = & $script:EpsHttp 'PUT' $up.uploadUrl @{ 'x-ms-blob-type' = 'BlockBlob' } ([IO.File]::ReadAllBytes($ContextPath))
    if ($put.Status -ge 300) { throw "uploading the build context failed: $($put.Status) $($put.Body)" }
    $body = @{ type = 'DockerBuildRequest'; isPushEnabled = $true; noCache = $false; dockerFilePath = $DockerFile; imageNames = @($ImageName)
               sourceLocation = $up.relativePath; platform = @{ os = 'Linux'; architecture = 'amd64' }; timeout = $TimeoutSeconds
               arguments = @(foreach ($k in $BuildArgs.Keys) { @{ name = $k; value = [string]$BuildArgs[$k]; isSecret = $false } }) }
    $poolPath = ''
    if ($AgentPoolName) {
        $body.agentPoolName = $AgentPoolName
        # framework rule 11g (owner 2026-11-05): the pool runs ONLY while it builds; a build on the pool may take up to 90
        # minutes before it is given up. POOL-SHARED (shared image-update 0.2.21 rule, Invardia 2026-12-15): the pool is SHARED
        # with the image update job - EPS raises it only from 0 (recorded on the pool), and lowers it in the finally below only
        # when it still reads what EPS set and no run on it is queued or running (Invoke-EpsBuildPoolUp / -Down)
        $poolPath = "$RegistryId/agentPools/$AgentPoolName"
        if ($TimeoutSeconds -lt $script:EpsBuildPool.MinTimeoutSeconds) { $TimeoutSeconds = $script:EpsBuildPool.MinTimeoutSeconds; $body.timeout = $TimeoutSeconds }
    }
    $poolDown = $null; $poolUp = $null
    try {
        if ($poolPath) { $poolUp = Invoke-EpsBuildPoolUp -PoolPath $poolPath -Count $script:EpsBuildPool.BuildCount -PollSeconds $PollSeconds }
        $run = Invoke-EpsArm -Method POST -Path "$RegistryId/scheduleRun" -ApiVersion $script:EpsAcrTasksApi -Body $body
        $runId = if ($run.properties.runId) { $run.properties.runId } elseif ($run.runId) { $run.runId } else { $run.name }
        if (-not $runId) { throw 'the registry returned no build run id' }
        $sw = [Diagnostics.Stopwatch]::StartNew(); $st = ''
        do {
            Start-Sleep -Seconds $PollSeconds; Invoke-EpsWaitBeat
            $r = Invoke-EpsArm -Path "$RegistryId/runs/$runId" -ApiVersion $script:EpsAcrTasksApi
            $st = [string]$r.properties.status
            # 2.1.138 POOL-SHARED: the image update job can lower ITS raise between this build's read of the pool and its queued run - a
            # run queued on a pool at 0 never starts. While this run is queued a pool at 0 is raised again, by the same rule
            if ($poolPath -and $st -eq 'Queued') { try { $pu2 = Invoke-EpsBuildPoolUp -PoolPath $poolPath -Count $script:EpsBuildPool.BuildCount -PollSeconds $PollSeconds; if ($pu2.Raised) { $poolUp = $pu2 } } catch { } }
        } while ($st -notin 'Succeeded', 'Failed', 'Canceled', 'Error', 'Timeout' -and $sw.Elapsed.TotalSeconds -lt ($TimeoutSeconds + 300))
        $log = try { $l = Invoke-EpsArm -Method POST -Path "$RegistryId/runs/$runId/listLogSasUrl" -ApiVersion $script:EpsAcrTasksApi -Body @{}; (& $script:EpsHttp 'GET' $l.logLink @{} $null).Body } catch { '' }
        if ($st -ne 'Succeeded') { throw "the image build $runId ended '$st': $($r.properties.runErrorMessage)`n$(([string]$log).Split("`n") | Select-Object -Last 25 | Out-String)" }
        $digest = @($r.properties.outputImages | Where-Object { $_ }).digest | Select-Object -First 1
    } finally {
        if ($poolPath) {
            # never throws from here (it would hide the build's own result). POOL-SHARED: lowered only when EPS raised it (this
            # build, or an earlier EPS run's marker), it still reads that count and no run on it is queued or running; a pool
            # EPS raised and left up is said loudly (the marker stays: the next EPS build, install step or update run retries)
            $poolDown = Invoke-EpsBuildPoolDown -PoolPath $poolPath -SetCount $(if ($poolUp -and $poolUp.Raised) { [int]$poolUp.Count } else { 0 }) -PollSeconds $PollSeconds
            if (-not $poolDown.Ok) { Write-Warning "the build pool $AgentPoolName was NOT set back to 0 instances: $($poolDown.Reason)" }
        }
    }
    [pscustomobject]@{ RunId = $runId; Status = $st; Digest = $digest; Log = $log; PoolDown = $poolDown; PoolUp = $poolUp }
}

# 2.1.146 ACA-WRITE-API-1 point 3: how long a trigger change waits to see a waiting message start a run; and the mark (a tag with
# the UTC time of the change) a job carries while its changed trigger is NOT proven - every update check looks at a marked job
# again (Invoke-EpsTriggerFollowUp) and takes the mark off only when a run was seen to start
$script:EpsTriggerProofSeconds = 90
$script:EpsTriggerMark = @{ Tag = 'eps-trigger-unproven'; TagApi = '2021-04-01' }

function Get-EpsTriggerShape {
    <# PURE. What starts a job, as one comparable text: the trigger type and, for an Event job, the polling interval, the execution
       limits and every queue scale rule (type, identity, account, queue, length, strategy). Two jobs with the same text start the
       same way; a setting Azure leaves out in one of them counts as a difference (then the trigger is proven once too often). #>
    param($Job)
    $c = $Job.properties.configuration; if (-not $c) { return '' }
    if ("$($c.triggerType)" -ne 'Event') { return "$($c.triggerType)" }
    $s = $c.eventTriggerConfig.scale
    $rules = @(@($s.rules) | Where-Object { $_ } | ForEach-Object { (@("$($_.type)", "$($_.identity)", "$($_.metadata.accountName)", "$($_.metadata.queueName)", "$($_.metadata.queueLength)", "$($_.metadata.queueLengthStrategy)") -join ',').ToLowerInvariant() } | Sort-Object)
    "Event|$([int]"0$($s.pollingInterval)")|$([int]"0$($s.minExecutions)")|$([int]"0$($s.maxExecutions)")|$($rules -join ';')"
}

function Get-EpsTriggerIdentityGap {
    <# PURE. The queue scale rules of an Event job whose identity is missing or is not -IdentityId (empty = any identity) -> their
       names; an Event job without a queue scale rule is a gap too. Empty = every rule carries its identity (or no Event job). #>
    param($Job, [AllowEmptyString()][string]$IdentityId = '')
    $cfg = $Job.properties.configuration
    if ("$($cfg.triggerType)" -ne 'Event') { return @() }
    $rules = @(@($cfg.eventTriggerConfig.scale.rules) | Where-Object { $_ -and "$($_.type)" -eq 'azure-queue' })
    if (-not $rules.Count) { return @('(no queue scale rule)') }
    @($rules | Where-Object { $id = "$($_.identity)"; -not $id -or ($IdentityId -and -not [string]::Equals($id, $IdentityId, [StringComparison]::OrdinalIgnoreCase)) } | ForEach-Object { "$($_.name)" })
}

function Test-EpsTriggerChangeProof {
    <# ACA-WRITE-API-1 point 3 (2.1.142): after a live change of a job's trigger or scale rule - (a) every queue scale rule's
       identity READ BACK with a GET at 2025-01-01 or newer (-IdentityId: the one it must be; empty = any identity), and (b) an
       execution seen to START (or the queue seen to drain), within -WaitSeconds while a message waits. A run a person or a script
       started by hand with its own variables is no proof. Reads only; never throws.
       2.1.146: no message waiting and no run since the change = NOT proven (Ok $false, Started $null) - never called done.
       -> @{ Ok (identity read back AND a start seen); IdentityOk; Started ($true | $false | $null = nothing to see yet); Text } #>
    param([Parameter(Mandatory)][string]$JobPath, [string]$IdentityId = '', [datetime]$ChangedUtc = [datetime]::UtcNow, [int]$WaitSeconds = 90, [int]$PollSeconds = 10)
    try {
        $api = "$($script:EpsApi.acajob)"; if (-not $api -or [string]::CompareOrdinal($api, '2025-01-01') -lt 0) { $api = '2025-01-01' }
        $name = ($JobPath -split '/')[-1]
        $j = Invoke-EpsArm -Path $JobPath -ApiVersion $api -TimeoutRetry 1
        $cfg = $j.properties.configuration
        if ("$($cfg.triggerType)" -ne 'Event') { return @{ Ok = $true; IdentityOk = $true; Started = $null; Text = "$name`: trigger $($cfg.triggerType) - no queue scale rule to read back" } }
        $bad = @(Get-EpsTriggerIdentityGap -Job $j -IdentityId $IdentityId)
        $idOk = -not $bad.Count
        $idText = if ($idOk) { "the scale rule identity reads back ($api)" } else { "WARNING the scale rule identity does NOT read back on: $($bad -join ', ')" }
        # (b) a start: the job's executions since the change, and while a message waits the queue's own count (ARM, Reader)
        $r0 = @(@($cfg.eventTriggerConfig.scale.rules) | Where-Object { $_ -and "$($_.type)" -eq 'azure-queue' }) | Select-Object -First 1
        $rgId = ($JobPath -split '/providers/Microsoft\.App/')[0]
        $qp = if ($r0 -and "$($r0.metadata.accountName)" -and "$($r0.metadata.queueName)") { "$rgId/providers/Microsoft.Storage/storageAccounts/$($r0.metadata.accountName)/queueServices/default/queues/$($r0.metadata.queueName)" } else { '' }
        $count = { if (-not $qp) { return $null }; $q = try { Invoke-EpsArm -Path $qp -ApiVersion $script:EpsApi.st -AllowNotFound -TimeoutRetry 1 } catch { $null }; if ($q -and $null -ne $q.properties.approximateMessageCount) { [int]$q.properties.approximateMessageCount } else { $null } }
        $own = @(@($j.properties.template.containers) | Where-Object { $_ } | ForEach-Object { $_.env } | Where-Object { $_ } | ForEach-Object { "$($_.name)" })
        $seen = {
            $ex = try { @(Get-EpsArmList -Path "$JobPath/executions" -ApiVersion $api -AllowNotFound) } catch { @() }
            foreach ($x in $ex) {
                $st = [datetime]::MinValue
                if (-not [datetime]::TryParse("$($x.properties.startTime)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$st) -or $st -lt $ChangedUtc.ToUniversalTime().AddSeconds(-5)) { continue }
                if (@(@($x.properties.template.containers) | Where-Object { $_ } | ForEach-Object { $_.env } | Where-Object { $_ -and $own -notcontains "$($_.name)" }).Count) { continue }   # started by hand with its own variables
                return $true
            }
            $false
        }
        $c0 = & $count
        $started = [bool](& $seen)
        if (-not $started -and -not $c0) { return @{ Ok = $false; IdentityOk = $idOk; Started = $null; Text = "$name`: $idText; NOT PROVEN YET: $(if ($null -eq $c0) { 'its queue could not be read' } else { 'no message waits' }) and no run has started since the change" } }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while (-not $started) {
            if ((& $count) -eq 0) { $started = $true; break }
            if ($sw.Elapsed.TotalSeconds -ge $WaitSeconds) { break }
            Start-Sleep -Seconds ([Math]::Max(1, $PollSeconds)); if (Get-Command Invoke-EpsWaitBeat -ErrorAction SilentlyContinue) { Invoke-EpsWaitBeat }
            $started = [bool](& $seen)
        }
        @{ Ok = ($idOk -and $started); IdentityOk = $idOk; Started = $started; Text = "$name`: $idText; $(if ($started) { "$(if ($c0) { "$c0 waiting message(s): " })an execution started (or the queue drained)" } else { "WARNING $c0 message(s) wait and no execution started within $WaitSeconds s" })" }
    } catch { @{ Ok = $false; IdentityOk = $false; Started = $null; Text = "$(($JobPath -split '/')[-1]): WARNING the trigger change could not be read back ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
}

function Get-EpsTriggerMark {
    # PURE. The unproven-trigger mark of a job as ARM read it ('changed|<UTC time>': never a bare time, which ConvertFrom-Json would turn
    # into a date) -> @{ Value; Since (UTC) } or $null (no mark, or not one)
    param($Job)
    $t = $Job.tags; $k = $script:EpsTriggerMark.Tag
    $v = if ($t -is [System.Collections.IDictionary]) { "$($t[$k])" } elseif ($t) { "$($t.$k)" } else { '' }
    $at = [datetime]::MinValue
    if ($v -notmatch '^changed\|(?<t>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)$' -or -not [datetime]::TryParse($Matches.t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$at)) { return $null }
    @{ Value = $v; Since = $at }
}
function New-EpsTriggerMarkValue { param([datetime]$AtUtc = [datetime]::UtcNow) "changed|$($AtUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture))Z" }

function Set-EpsTriggerMark {
    # The mark on a job (a tag MERGE; -Clear = a DELETE of that name and value only - every other tag stays). Never throws -> $true written
    param([Parameter(Mandatory)][string]$JobPath, [Parameter(Mandatory)][string]$Value, [switch]$Clear)
    try { [void](Invoke-EpsArm -Method PATCH -Path "$JobPath/providers/Microsoft.Resources/tags/default" -ApiVersion $script:EpsTriggerMark.TagApi -Body @{ operation = $(if ($Clear) { 'Delete' } else { 'Merge' }); properties = @{ tags = @{ $script:EpsTriggerMark.Tag = $Value } } }); $true } catch { $false }
}

function Confirm-EpsTriggerChange {
    <# 2.1.146 ACA-WRITE-API-1 point 3: the proof of ONE trigger change AND its record. Proven = the mark (-MarkValue, when the job
       carries one) is taken off; not proven = the job carries the mark, so the next update check looks again. Never throws.
       -> Test-EpsTriggerChangeProof's answer; its Text says when a later look follows. #>
    param([Parameter(Mandatory)][string]$JobPath, [string]$IdentityId = '', [datetime]$ChangedUtc = [datetime]::UtcNow, [int]$WaitSeconds = $script:EpsTriggerProofSeconds, [int]$PollSeconds = 10, [string]$MarkValue = '')
    $p = Test-EpsTriggerChangeProof -JobPath $JobPath -IdentityId $IdentityId -ChangedUtc $ChangedUtc -WaitSeconds $WaitSeconds -PollSeconds $PollSeconds
    if ($p.Ok) { if ($MarkValue -and -not (Set-EpsTriggerMark -JobPath $JobPath -Value $MarkValue -Clear)) { $p.Text += ' (its mark could not be taken off - the next update check does)' }; return $p }
    $kept = [bool]$MarkValue -or (Set-EpsTriggerMark -JobPath $JobPath -Value (New-EpsTriggerMarkValue $ChangedUtc))
    $p.Text += if ($kept) { ' - not done: the next update check looks again' } else { ' - not done, and the mark for a later look could not be written' }
    $p
}

function Invoke-EpsTriggerFollowUp {
    <# 2.1.146 ACA-WRITE-API-1 point 3 ("a change is not done until both are seen"): every job that still carries the unproven-trigger
       mark is looked at once more, against the time of its change - without waiting. Never throws. -> the lines (none = no mark) #>
    param([object[]]$Jobs = @(), [Parameter(Mandatory)][string]$JobsPath)
    @(foreach ($j in @($Jobs | Where-Object { $_ })) {
        $m = Get-EpsTriggerMark -Job $j; if (-not $m) { continue }
        $p = Confirm-EpsTriggerChange -JobPath "$JobsPath/$($j.name)" -ChangedUtc $m.Since -WaitSeconds 0 -MarkValue $m.Value
        "$(if ($p.Started -eq $false -or -not $p.IdentityOk) { 'WARNING ' })work job trigger changed $($m.Since.ToString('u')) (ACA-WRITE-API-1): $(if ($p.Ok) { 'PROVEN now - ' })$($p.Text)"
    })
}

# framework rule 11g (owner 2026-11-05): a private install's registry build pool - tier S2, 0 instances between builds,
# 2 while one builds; a build on it waits at least 90 minutes. POOL-SHARED (shared image-update 0.2.21 rule, Invardia
# 2026-12-15): MarkerTag is the pool tag EPS writes when IT raised the pool ("<count>|<UTC time>"; '' = none)
$script:EpsBuildPool = @{ Tier = 'S2'; IdleCount = 0; CreateCount = 1; BuildCount = 2; MinTimeoutSeconds = 5400; ApiVersion = '2019-06-01-preview'; WaitMinutes = 20
    CreateWaitMinutes = 45   # HWLAB-1 (live 2026-11-29): Azure took more than 25 min to CREATE a pool in a private network
    MarkerTag = 'eps-pool-raised' }

function Set-EpsBuildPoolCount {
    <#
      Sets the build pool's instance count (PATCH properties.count; -Tags: the pool's tags in the same PATCH), waits until the
      pool is Succeeded again and READS BACK the count. @{ Ok = $true; Count } or throws with the state it found. -PollSeconds
      0 in tests. POOL-SHARED: callers decide WHETHER to write (Invoke-EpsBuildPoolUp / -Down); this only writes.
    #>
    param([Parameter(Mandatory)][string]$PoolPath, [Parameter(Mandatory)][int]$Count, [int]$PollSeconds = 10, [System.Collections.IDictionary]$Tags)
    $api = $script:EpsBuildPool.ApiVersion
    $b = @{ properties = @{ count = $Count } }; if ($Tags) { $b.tags = $Tags }
    [void](Invoke-EpsArm -Method PATCH -Path $PoolPath -ApiVersion $api -Body $b)
    Wait-EpsBuildPoolCount -PoolPath $PoolPath -Count $Count -PollSeconds $PollSeconds
}

function Wait-EpsBuildPoolCount {
    # waits until the pool is Succeeded again and READS BACK -Count. @{ Ok = $true; Count } or throws with the state it found.
    param([Parameter(Mandatory)][string]$PoolPath, [Parameter(Mandatory)][int]$Count, [int]$PollSeconds = 10)
    $api = $script:EpsBuildPool.ApiVersion
    $max = [math]::Max(1, [int](($script:EpsBuildPool.WaitMinutes * 60) / [math]::Max(1, $PollSeconds)))
    $p = Invoke-EpsArm -Path $PoolPath -ApiVersion $api
    for ($i = 0; "$($p.properties.provisioningState)" -notin 'Succeeded', 'Failed', 'Canceled' -and $i -lt $max; $i++) { Start-Sleep -Seconds $PollSeconds; Invoke-EpsWaitBeat; $p = Invoke-EpsArm -Path $PoolPath -ApiVersion $api }
    if ("$($p.properties.provisioningState)" -ne 'Succeeded' -or [int]$p.properties.count -ne $Count) { throw "the build pool reads back '$($p.properties.provisioningState)', $($p.properties.count) instance(s) - not $Count" }
    @{ Ok = $true; Count = $Count }
}

# ---- POOL-SHARED (shared image-update 0.2.21 rule, Invardia 2026-12-15) ---------------------------------------------------
# The registry's agent pool is SHARED: EPS's own image builds AND Invardia's image update job (0.2.21) run on it. The same rule
# for both: raise ONLY from 0 and record it; lower ONLY what you raised, while it still reads that count and no run on it is
# Queued / Running / Started; a count or a run list that cannot be read = nothing lowered.

function Get-EpsBuildPoolMarker {
    <# PURE. EPS's raise marker on a pool object (tag MarkerTag = "<count>|<yyyy-MM-ddTHH:mm:ssZ>") -> @{ Count; At } or $null
       (no tag, '' = cleared, or malformed). #>
    param($Pool)
    $k = $script:EpsBuildPool.MarkerTag; $t = if ($Pool) { $Pool.tags } else { $null }
    $v = if ($t -is [System.Collections.IDictionary]) { "$($t[$k])" } elseif ($t -and $t.PSObject.Properties[$k]) { "$($t.$k)" } else { '' }
    if ($v -notmatch '^(?<c>[1-9]\d{0,2})\|(?<t>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)$') { return $null }
    @{ Count = [int]$Matches.c; At = $Matches.t }
}

function Get-EpsBuildPoolTags {
    <# PURE. The pool's own tags as they are, with EPS's marker set to -Marker ('' = cleared) - a PATCH of tags replaces them
       all, so every other tag is carried. #>
    param($Pool, [AllowEmptyString()][string]$Marker)
    $h = [ordered]@{}; $t = if ($Pool) { $Pool.tags } else { $null }
    if ($t -is [System.Collections.IDictionary]) { foreach ($k in @($t.Keys)) { $h["$k"] = "$($t[$k])" } }
    elseif ($t) { foreach ($pp in $t.PSObject.Properties) { $h[$pp.Name] = "$($pp.Value)" } }
    $h[$script:EpsBuildPool.MarkerTag] = $Marker
    $h
}

function Get-EpsBuildPoolActiveRuns {
    <# The registry's ACR runs that are Queued / Running / Started on -PoolName (a run that names no pool counts too - fail
       safe) -> their run ids (an EMPTY list = none active), or $null when the list cannot be read. The list is asked FILTERED
       on those states (ACR runs API: GET <registry>/runs?$filter=...&$top=100, every page) and filtered again here. #>
    param([Parameter(Mandatory)][string]$RegistryId, [Parameter(Mandatory)][string]$PoolName)
    $flt = [uri]::EscapeDataString("Status eq 'Queued' or Status eq 'Running' or Status eq 'Started'")
    $all = try { @(Get-EpsArmList -Path "$RegistryId/runs?`$filter=$flt&`$top=100" -ApiVersion $script:EpsAcrTasksApi) } catch { return $null }
    # (the comma keeps an EMPTY list a list - an empty answer is "none active", never "not readable")
    , @(foreach ($r in $all) {
            $pr = if ($r.PSObject.Properties['properties']) { $r.properties } elseif ($r -is [System.Collections.IDictionary] -and $r['properties']) { $r['properties'] } else { $r }
            if ("$($pr.status)" -in 'Queued', 'Running', 'Started' -and (-not "$($pr.agentPoolName)" -or "$($pr.agentPoolName)" -ieq $PoolName)) { "$($pr.runId)" } })
}

function Invoke-EpsBuildPoolUp {
    <# POOL-SHARED: raise the pool to -Count ONLY when it reads EXACTLY 0, with EPS's marker ("<count>|<UTC time>") in the SAME
       PATCH (read back). A pool above 0 is someone else's raise (the image update job) - used as it is, never touched. A
       count that cannot be read THROWS (the build is not started; nothing was written). -> @{ Raised; Count; Marker; Reason } #>
    param([Parameter(Mandatory)][string]$PoolPath, [int]$Count = $script:EpsBuildPool.BuildCount, [int]$PollSeconds = 10, [datetime]$NowUtc = [datetime]::UtcNow)
    $name = ($PoolPath -split '/')[-1]
    $p = try { Invoke-EpsArm -Path $PoolPath -ApiVersion $script:EpsBuildPool.ApiVersion } catch { throw "the build pool $name's count could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - the build is not started, nothing changed" }
    $n = 0
    if (-not $p -or -not $p.properties -or -not [int]::TryParse("$($p.properties.count)", [ref]$n)) { throw "the build pool $name's count could not be read - the build is not started, nothing changed" }
    if ($n -ne 0) { return @{ Raised = $false; Count = $n; Marker = ''; Reason = "the build pool $name is already at $n (raised by another build): used as it is, not raised by EPS" } }
    $marker = "$Count|$($NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture))Z"
    [void](Set-EpsBuildPoolCount -PoolPath $PoolPath -Count $Count -PollSeconds $PollSeconds -Tags (Get-EpsBuildPoolTags -Pool $p -Marker $marker))
    @{ Raised = $true; Count = $Count; Marker = $marker; Reason = "the build pool $name raised 0 -> $Count by EPS (recorded: $marker)" }
}

function Invoke-EpsBuildPoolDown {
    <# POOL-SHARED: the pool back to 0 ONLY when EPS raised it (-SetCount from this run's raise, else the marker on the pool)
       AND (a) it still reads exactly that count AND (b) no ACR run on it is Queued / Running / Started. A count or a run list
       that cannot be read = left as it is (the marker kept, the next EPS build / install step / update run tries again). A
       count someone else changed = left, the marker dropped (no longer EPS's). After the write the runs are listed AGAIN: a
       run that appeared in between (or a list that cannot be read) = raised back to the count EPS set, the marker kept. Read
       back. NEVER throws. -> @{ Ok (nothing of EPS's left up); Down (EPS lowered it now); Reason } #>
    param([Parameter(Mandatory)][string]$PoolPath, [int]$SetCount = 0, [int]$PollSeconds = 10)
    $api = $script:EpsBuildPool.ApiVersion; $name = ($PoolPath -split '/')[-1]
    $regId = $PoolPath -replace '/agentPools/[^/]+$', ''
    $left = { param($why) @{ Ok = $false; Down = $false; Reason = "the build pool $name was raised by EPS and is left as it is: $why (it is tried again by the next EPS build, install step or update run)" } }
    try {
        $p = try { Invoke-EpsArm -Path $PoolPath -ApiVersion $api -AllowNotFound } catch { return (& $left "its count could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))") }
        if (-not $p) { return @{ Ok = $true; Down = $false; Reason = "no build pool $name" } }
        $n = 0
        if (-not $p.properties -or -not [int]::TryParse("$($p.properties.count)", [ref]$n)) { return (& $left 'its count could not be read') }
        $m = Get-EpsBuildPoolMarker -Pool $p
        $set = if ($SetCount -gt 0) { $SetCount } elseif ($m) { [int]$m.Count } else { 0 }
        if ($set -lt 1) { return @{ Ok = $true; Down = $false; Reason = "the build pool $name is at $n and EPS did not raise it: left as it is" } }
        $clear = { try { [void](Invoke-EpsArm -Method PATCH -Path $PoolPath -ApiVersion $api -Body @{ tags = (Get-EpsBuildPoolTags -Pool $p -Marker '') }) } catch { } }
        if ($n -eq 0) { if ($m) { & $clear }; return @{ Ok = $true; Down = $false; Reason = "the build pool $name is at 0" } }
        if ($n -ne $set) { if ($m) { & $clear }; return @{ Ok = $true; Down = $false; Reason = "the build pool $name is at $n, not the $set EPS set - someone else changed it: left as it is" } }
        $act = Get-EpsBuildPoolActiveRuns -RegistryId $regId -PoolName $name
        if ($null -eq $act) { return (& $left "the registry's runs could not be read") }
        if (@($act).Count) { return (& $left "$(@($act).Count) run(s) still queued or running on it ($(@($act | Select-Object -First 3) -join ', '))") }
        $keep = if ($m) { "$set|$($m.At)" } else { "$set|$([datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture))Z" }
        [void](Invoke-EpsArm -Method PATCH -Path $PoolPath -ApiVersion $api -Body @{ properties = @{ count = 0 }; tags = (Get-EpsBuildPoolTags -Pool $p -Marker '') })
        # a run queued between the list and the write would never start on a pool at 0 - list again
        $again = Get-EpsBuildPoolActiveRuns -RegistryId $regId -PoolName $name
        if ($null -eq $again -or @($again).Count) {
            $why = if ($null -eq $again) { 'the runs could not be listed again right after the scale-down' } else { "a run appeared on it right after the scale-down ($(@($again | Select-Object -First 3) -join ', '))" }
            try { [void](Invoke-EpsArm -Method PATCH -Path $PoolPath -ApiVersion $api -Body @{ properties = @{ count = $set }; tags = (Get-EpsBuildPoolTags -Pool $p -Marker $keep) }) }
            catch { return (& $left "$why, and raising it back to $set failed ($((("$($_.Exception.Message)") -split "`n")[0]))") }
            return (& $left "$why - raised back to $set")
        }
        try { [void](Wait-EpsBuildPoolCount -PoolPath $PoolPath -Count 0 -PollSeconds $PollSeconds) } catch { return (& $left "it does not read back at 0: $((("$($_.Exception.Message)") -split "`n")[0])") }
        @{ Ok = $true; Down = $true; Reason = "the build pool $name set back $set -> 0 by EPS (no run on it; read back)" }
    } catch { & $left "$((("$($_.Exception.Message)") -split "`n")[0])" }
}

function New-EpsBuildContext {
    # The build context: the repo root's SOLUTIONS/EntraPolicySuite (the Dockerfile copies it from there), as .tar.gz.
    # Uses the in-box tar (Windows 10+, Linux, Cloud Shell) - no module.
    param([Parameter(Mandatory)][string]$SolutionRoot, [string]$OutFile = (Join-Path ([IO.Path]::GetTempPath()) "eps-context-$([guid]::NewGuid().ToString('N')).tar.gz"))
    $stage = Join-Path ([IO.Path]::GetTempPath()) "eps-ctx-$([guid]::NewGuid().ToString('N'))"
    $dst = Join-Path $stage 'SOLUTIONS\EntraPolicySuite'
    New-Item -ItemType Directory -Force -Path $dst | Out-Null
    foreach ($d in Get-ChildItem -LiteralPath $SolutionRoot -Force | Where-Object { $_.Name -notin 'output', '.git' }) { Copy-Item -LiteralPath $d.FullName -Destination $dst -Recurse -Force }
    # Windows: the in-box bsdtar by its full path - a GNU tar earlier on PATH (Git's) reads 'C:\...' as a remote host
    # ("Cannot connect to C: resolve failed", found live 2026-10-30)
    $tar = if ($IsWindows -and (Test-Path (Join-Path $env:SystemRoot 'System32\tar.exe'))) { Join-Path $env:SystemRoot 'System32\tar.exe' } else { 'tar' }
    & $tar -czf $OutFile -C $stage SOLUTIONS
    if ($LASTEXITCODE) { throw "tar failed ($LASTEXITCODE)" }
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    $OutFile
}

function Get-EpsSourceCommit {
    <# PURE (reads one file). 2.1.131 HEARTBEAT-FIELDS v10: the build commit the release package names in its
       changed-components.json (`commit`, written by the release tool) - passed to the image build as EPS_SOURCE_COMMIT, so the
       image carries the OCI label org.opencontainers.image.revision. Only a full lower-case SHA of the SAME version; anything
       else (no file, an older package, another version) = '' (the label stays empty, the heartbeat leaves commit out). #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Version)
    try {
        $p = Join-Path $Root 'changed-components.json'
        if (-not (Test-Path -LiteralPath $p)) { return '' }
        $j = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json -ErrorAction Stop
        if ("$($j.version)" -cne $Version) { return '' }
        $c = "$($j.commit)".Trim()
        if ($c -cmatch '^[0-9a-f]{40}$') { $c } else { '' }
    } catch { '' }
}

function Get-EpsImageBuildArgs {
    # PURE. The image build's arguments: EPS_CONTENT_HASH = the version (as before) + EPS_SOURCE_COMMIT when the package names it
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Version)
    $a = @{ EPS_CONTENT_HASH = $Version }
    $c = Get-EpsSourceCommit -Root $Root -Version $Version
    if ($c) { $a.EPS_SOURCE_COMMIT = $c }
    $a
}
