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
function Invoke-EpsWaitBeat { if ($script:EpsWatchOn -and $script:EpsWaitStepWatch) { try { [EpsRunWatchdog]::Step() } catch { } }; if ($script:EpsWaitBeat) { try { & $script:EpsWaitBeat } catch { } } }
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
                throw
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
        # framework rule 11g (owner 2026-11-05): the pool runs ONLY while it builds - 2 instances for this build, back to 0
        # in the finally below, both read back; a build on the pool may take up to 90 minutes before it is given up
        $poolPath = "$RegistryId/agentPools/$AgentPoolName"
        if ($TimeoutSeconds -lt $script:EpsBuildPool.MinTimeoutSeconds) { $TimeoutSeconds = $script:EpsBuildPool.MinTimeoutSeconds; $body.timeout = $TimeoutSeconds }
        [void](Set-EpsBuildPoolCount -PoolPath $poolPath -Count $script:EpsBuildPool.BuildCount -PollSeconds $PollSeconds)
    }
    $poolDown = $null
    try {
        $run = Invoke-EpsArm -Method POST -Path "$RegistryId/scheduleRun" -ApiVersion $script:EpsAcrTasksApi -Body $body
        $runId = if ($run.properties.runId) { $run.properties.runId } elseif ($run.runId) { $run.runId } else { $run.name }
        if (-not $runId) { throw 'the registry returned no build run id' }
        $sw = [Diagnostics.Stopwatch]::StartNew(); $st = ''
        do {
            Start-Sleep -Seconds $PollSeconds; Invoke-EpsWaitBeat
            $r = Invoke-EpsArm -Path "$RegistryId/runs/$runId" -ApiVersion $script:EpsAcrTasksApi
            $st = [string]$r.properties.status
        } while ($st -notin 'Succeeded', 'Failed', 'Canceled', 'Error', 'Timeout' -and $sw.Elapsed.TotalSeconds -lt ($TimeoutSeconds + 300))
        $log = try { $l = Invoke-EpsArm -Method POST -Path "$RegistryId/runs/$runId/listLogSasUrl" -ApiVersion $script:EpsAcrTasksApi -Body @{}; (& $script:EpsHttp 'GET' $l.logLink @{} $null).Body } catch { '' }
        if ($st -ne 'Succeeded') { throw "the image build $runId ended '$st': $($r.properties.runErrorMessage)`n$(([string]$log).Split("`n") | Select-Object -Last 25 | Out-String)" }
        $digest = @($r.properties.outputImages | Where-Object { $_ }).digest | Select-Object -First 1
    } finally {
        if ($poolPath) {
            # never throws from here (it would hide the build's own result) - a pool left running is said loudly
            $poolDown = try { Set-EpsBuildPoolCount -PoolPath $poolPath -Count 0 -PollSeconds $PollSeconds } catch { @{ Ok = $false; Reason = "$($_.Exception.Message)" } }
            if (-not $poolDown.Ok) { Write-Warning "the build pool $AgentPoolName could NOT be set back to 0 instances: $($poolDown.Reason) - it costs while it runs; set its count to 0" }
        }
    }
    [pscustomobject]@{ RunId = $runId; Status = $st; Digest = $digest; Log = $log; PoolDown = $poolDown }
}

# framework rule 11g (owner 2026-11-05): a private install's registry build pool - tier S2, 0 instances between builds,
# 2 while one builds; a build on it waits at least 90 minutes
$script:EpsBuildPool = @{ Tier = 'S2'; IdleCount = 0; CreateCount = 1; BuildCount = 2; MinTimeoutSeconds = 5400; ApiVersion = '2019-06-01-preview'; WaitMinutes = 20
    CreateWaitMinutes = 45 }   # HWLAB-1 (live 2026-11-29): Azure took more than 25 min to CREATE a pool in a private network

function Set-EpsBuildPoolCount {
    <#
      Sets the build pool's instance count (PATCH properties.count), waits until the pool is Succeeded again and READS BACK
      the count. @{ Ok = $true; Count } or throws with the state it found. -PollSeconds 0 in tests.
    #>
    param([Parameter(Mandatory)][string]$PoolPath, [Parameter(Mandatory)][int]$Count, [int]$PollSeconds = 10)
    $api = $script:EpsBuildPool.ApiVersion
    [void](Invoke-EpsArm -Method PATCH -Path $PoolPath -ApiVersion $api -Body @{ properties = @{ count = $Count } })
    $max = [math]::Max(1, [int](($script:EpsBuildPool.WaitMinutes * 60) / [math]::Max(1, $PollSeconds)))
    $p = Invoke-EpsArm -Path $PoolPath -ApiVersion $api
    for ($i = 0; "$($p.properties.provisioningState)" -notin 'Succeeded', 'Failed', 'Canceled' -and $i -lt $max; $i++) { Start-Sleep -Seconds $PollSeconds; Invoke-EpsWaitBeat; $p = Invoke-EpsArm -Path $PoolPath -ApiVersion $api }
    if ("$($p.properties.provisioningState)" -ne 'Succeeded' -or [int]$p.properties.count -ne $Count) { throw "the build pool reads back '$($p.properties.provisioningState)', $($p.properties.count) instance(s) - not $Count" }
    @{ Ok = $true; Count = $Count }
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
