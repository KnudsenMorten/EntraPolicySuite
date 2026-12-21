# EntraPolicySuite -- the SQL store (DESIGN §3). Raw ADO.NET, no PowerShell module (framework NO-AZ).
# Auth, in this order:
#   1. a connection string with its own auth (Integrated Security / User ID) - the test VM's SQL Server, a dev box;
#   2. $global:EPS_SqlAccessToken - a token the caller minted (the v1 import from the operator's browser sign-in);
#   3. the managed identity (Container Apps: IDENTITY_ENDPOINT + IDENTITY_HEADER) - the product itself.
# Lessons copied from PIM (PIM-SqlStore.ps1): the token is cached and the SAME string instance is assigned to every
# connection (ADO.NET pools per token object - a new string per connection = a new pool, and Azure SQL's session limit),
# and an explicitly given token is never silently replaced by a different identity.

Set-StrictMode -Off

# ---- 2.1.150 (2026-12-17: a customer's web app stood at its 1 GiB, 14 users) - read-only content held ONCE per web process -----
# The web app answers in 4 workers (Start-EpsWeb.ps1), each its own runspace; each kept its own copy of the same shipped content
# (the Targeting definitions, the CA templates, the settings catalog, the group defaults), of the Targeting content read from SQL
# and of the built Targeting lists - measured about 33 MiB a worker. In the web process these are kept in ONE table all workers
# share ($global:EpsWebShared['ReadOnly'], made by Start-EpsWeb.ps1): one worker builds, the others take the same object. A value
# kept here is never changed by a reader - and never piped through Select-Object, which writes a type name into each object (2.1.150: "Collection was modified") (the content is shared per process and never changed - EPS-TgtModel.ps1). Outside the
# web process there is no such table: the caller keeps its own copy as before (Test-EpsSharedRead says which; a caller that may run without this file loaded checks $global:EpsWebShared itself).
$script:EpsSharedReadMax = 32   # entries; more = the table is emptied first (a key per kind of content, a stamp per version)
function Test-EpsSharedRead { $global:EpsWebShared -is [System.Collections.IDictionary] -and $global:EpsWebShared['ReadOnly'] -is [System.Collections.IDictionary] }
function Get-EpsSharedRead {
    # the value kept under -SharedKey while its stamp is -SharedStamp; $null = none. With -SharedBuild: built when missing - by ONE
    # worker at a time (the others wait for it and take its copy), kept when not $null. Names are long on purpose: the build block
    # runs in the caller's scope and sees the caller's variables
    param([Parameter(Mandatory)][string]$SharedKey, [string]$SharedStamp = '', [scriptblock]$SharedBuild)
    $esrTable = if ($global:EpsWebShared -is [System.Collections.IDictionary]) { $global:EpsWebShared['ReadOnly'] }
    if ($esrTable -isnot [System.Collections.IDictionary]) { if ($SharedBuild) { return (& $SharedBuild) }; return $null }   # not the web app
    $esrHit = $esrTable[$SharedKey]
    if ($esrHit -and $esrHit.Stamp -ceq $SharedStamp) { return $esrHit.Value }
    if (-not $SharedBuild) { return $null }
    [System.Threading.Monitor]::Enter($esrTable.SyncRoot)
    try {
        $esrHit = $esrTable[$SharedKey]
        if ($esrHit -and $esrHit.Stamp -ceq $SharedStamp) { return $esrHit.Value }
        $esrValue = & $SharedBuild
        if ($null -ne $esrValue) { Set-EpsSharedRead -SharedKey $SharedKey -SharedStamp $SharedStamp -Value $esrValue }
        return $esrValue
    } finally { [System.Threading.Monitor]::Exit($esrTable.SyncRoot) }
}
function Set-EpsSharedRead {
    param([Parameter(Mandatory)][string]$SharedKey, [string]$SharedStamp = '', $Value)
    $esrTable = if ($global:EpsWebShared -is [System.Collections.IDictionary]) { $global:EpsWebShared['ReadOnly'] }
    if ($esrTable -isnot [System.Collections.IDictionary]) { return }
    [System.Threading.Monitor]::Enter($esrTable.SyncRoot)
    try {
        if (-not $esrTable.ContainsKey($SharedKey) -and $esrTable.Count -ge $script:EpsSharedReadMax) { $esrTable.Clear() }
        $esrTable[$SharedKey] = @{ Stamp = $SharedStamp; Value = $Value }
    } finally { [System.Threading.Monitor]::Exit($esrTable.SyncRoot) }
}

# ---- 2.1.90 UX-C (owner 2026-12-05 "messages is not customer fiendly"): a switched-off feature in plain words ----------------
# Every refusal "X is off" names the feature and where to switch it on - never the setting key (UserTagging.Enabled). The
# names come from the shipped settings catalog (engine/settings/catalog.json, read once; without it the key's own words).
# Here because every context (the tick, the jobs, the web app, the tests) loads this file. The web app's featureLinkOf
# turns "switch it on in Settings > <Group>" into a link to that group.
$script:EpsOffNames = $null
function Get-EpsSwitchedOffText {
    param([Parameter(Mandatory)][string]$Key)
    if (-not $script:EpsOffNames) {
        $m = @{ Settings = @{}; Groups = @{} }
        try {
            $c = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'settings\catalog.json') -Raw -ErrorAction Stop | ConvertFrom-Json
            foreach ($g in @($c.groups)) { $m.Groups["$($g.id)"] = "$($g.label)" }
            foreach ($s in @($c.settings)) { $m.Settings["$($s.key)"] = @{ Label = "$($s.label)"; Group = "$($s.group)" } }
        } catch { }   # the key's own words below
        $script:EpsOffNames = $m
    }
    $n = $script:EpsOffNames
    $words = { param($k) $w = (($k -replace '\.Enabled$', '').Split('.')[0]) -creplace '([a-z])([A-Z])', '$1 $2'; $w.Substring(0, 1) + $w.Substring(1).ToLowerInvariant() }
    if ($Key -eq 'Platform.JobsEnabled') { return "all jobs are switched off - switch them on in Settings > $(if ($n.Groups['Platform']) { $n.Groups['Platform'] } else { 'General' })" }
    $first = $Key.Split('.')[0]
    $e = $n.Settings[$Key]
    $grp = if ($e -and $n.Groups[$e.Group]) { $n.Groups[$e.Group] } elseif ($n.Groups[$first]) { $n.Groups[$first] } else { & $words $Key }
    # <Feature>.Enabled: the feature's name is its settings group (User tagging, Backups); another switch: its own label
    $name = if ($Key -ceq "$first.Enabled" -and $n.Groups[$first]) { $n.Groups[$first] } elseif ($e) { $e.Label } else { & $words $Key }
    $plural = $name -match '[^s]s$'
    "$name $(if ($plural) { 'are' } else { 'is' }) switched off - switch $(if ($plural) { 'them' } else { 'it' }) on in Settings > $grp"
}
# a job's name as people read it - the same words as the web app's JOB_NAMES (app.js)
function Get-EpsJobDisplayName {
    param([Parameter(Mandatory)][string]$Job)
    $names = @{ UserTagging = 'User tagging'; DeviceTagging = 'Device tagging'; IdentityReport = 'Identity report'; NamedLocations = 'Named locations (Azure service tags)'
        TamperMonitor = 'Tamper monitor'; PolicyDeploy = 'Policy deploy'; CAPolicyAnalyzer = 'CA Policy Analyzer'; Config = 'Configuration changes'; Uplink = 'Invardia support link'
        Update = 'Update check'; Backup = 'Backup'; CaOptions = 'Conditional Access options'; SignInMethods = 'Sign-in methods'; Wake = 'Start waiting work'
        TargetingSync = 'Read the groups'; TargetingMembership = 'Fill the groups'; TargetingReports = 'Group reports'; TargetingSwitch = 'Switch policies to other groups'
        Tick = 'Engine'; SupportAccess = 'Invardia support access'; DbInit = 'Database setup'; SignInWatch = 'Watch sign-ins' }
    if ($names.ContainsKey($Job)) { return $names[$Job] }
    $Job -creplace '([a-z])([A-Z])', '$1 $2'
}

# ---- deterministic-failure gap (4) (Invardia 2026-11-08: "next release, not later") ---------------------------------------
# A job whose previous runs did not complete N times in a row runs with SMALLER batches and pages: halved per failed run, at
# most 8 times smaller, never below a floor - a size that times out or is throttled is not retried unchanged for ever. The job
# entry sets the factor once at the start from the job's streak (Set-EpsSizeShrink); every bulk copy and Graph page reads it.
$script:EpsSizeShrink = 1
function Get-EpsShrinkFactor {
    # PURE. The streak (runs in a row not complete) -> 1, 2, 4, 8.
    param([int]$Streak)
    if ($Streak -le 0) { return 1 }
    [int][math]::Pow(2, [math]::Min($Streak, 3))
}
function Set-EpsSizeShrink { param([int]$Streak) $script:EpsSizeShrink = Get-EpsShrinkFactor -Streak $Streak; $script:EpsSizeShrink }
function Get-EpsShrunkSize {
    # PURE given the factor. -Base at factor 1; never below -Min.
    param([Parameter(Mandatory)][int]$Base, [int]$Min = 50)
    $f = [math]::Max(1, [int]$script:EpsSizeShrink)
    [int][math]::Max([math]::Min($Min, $Base), [math]::Floor($Base / $f))
}

# ---- SCALE-OUT-1 (owner 2026-12-19: "no limits" / "you cannot have 1000000 users in memory"): the new road ----------------------
# OFF in the product until it is proven at a real installation (Invardia security decision 2026-12-19). Everything new asks Test-EpsScaleOut
$script:EpsScaleOutLive = $false
$script:EpsScaleOutSetting = 'ScaleOut.Jobs'   # this installation's own switch: the jobs that use the new road, comma separated
$script:EpsScaleOutPrivate = $null             # kept per process: is this a private installation?

function Test-EpsPrivateInstall {
    # $true = the database answers on a private address only (its private endpoint). Such an installation has no blob endpoint, so it keeps the old road
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Resolve)
    if (-not $Resolve -and $null -ne $script:EpsScaleOutPrivate) { return $script:EpsScaleOutPrivate }
    $h = if ($ConnectionString -match '(?i)(?:^|;)\s*(?:Server|Data Source)\s*=\s*(?:tcp:)?([A-Za-z0-9.-]+)') { $Matches[1] } else { '' }
    if ($h -notmatch '(?i)\.database\.windows\.net$') { return $false }
    $a = @(if ($Resolve) { & $Resolve $h } else { [System.Net.Dns]::GetHostAddresses($h) | ForEach-Object { "$_" } })   # no answer throws: the caller keeps the old road
    $p = $a.Count -gt 0 -and -not @($a | Where-Object { $_ -notmatch '^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)' }).Count
    if (-not $Resolve) { $script:EpsScaleOutPrivate = $p }
    $p
}

function Test-EpsScaleOut {
    # Does -Job use the new road here? Off = today's way, unchanged. A question that cannot be answered = off
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Job)
    try {
        $on = [bool]$script:EpsScaleOutLive
        if (-not $on) { $v = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsScaleOutSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')"; $on = @($v.Trim('"') -split ',' | ForEach-Object { $_.Trim() }) -contains $Job }
        $on -and -not (Test-EpsPrivateInstall -ConnectionString $ConnectionString)
    } catch { $false }
}

function Get-EpsScaleOutNote {
    # What a page says at a private installation whose other installations follow each change: '' everywhere else. Never throws
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Job)
    try {
        $on = [bool]$script:EpsScaleOutLive; if (-not $on) { $on = @("$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsScaleOutSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')".Trim('"') -split ',' | ForEach-Object { $_.Trim() }) -contains $Job }
        if ($on -and (Test-EpsPrivateInstall -ConnectionString $ConnectionString)) { return $(if ($Job -eq 'Registration') { 'This is a private installation: everybody''s passkeys are read again at fixed times instead of following each change, so a change can take an hour to show here.' } else { 'This is a private installation: the groups are compared with Microsoft Entra every hour instead of following each change, so a change can take an hour.' }) }
    } catch { }
    ''
}

function Resolve-EpsSqlClientType {
    if ($script:EpsSqlClientType) { return $script:EpsSqlClientType }
    $t = ('Microsoft.Data.SqlClient.SqlConnection' -as [type])
    if (-not $t) { $t = ('System.Data.SqlClient.SqlConnection' -as [type]) }
    if (-not $t -and $env:EPS_SQLCLIENT_DLL -and (Test-Path -LiteralPath $env:EPS_SQLCLIENT_DLL)) {
        # the driver's dependencies (Microsoft.Identity.Client, Azure.Core, ...) load on demand from its own folder (PIM's
        # resolver): without it the first connection fails with "Could not load file or assembly" inside the container
        $script:EpsSqlDllDir = Split-Path -Parent $env:EPS_SQLCLIENT_DLL
        [System.AppDomain]::CurrentDomain.add_AssemblyResolve([System.ResolveEventHandler]{
            param($s, $e)
            $cand = Join-Path $script:EpsSqlDllDir ((($e.Name -split ',')[0]) + '.dll')
            if (Test-Path -LiteralPath $cand) { return [System.Reflection.Assembly]::LoadFrom($cand) }
            $null
        })
        Add-Type -Path $env:EPS_SQLCLIENT_DLL
        $t = ('Microsoft.Data.SqlClient.SqlConnection' -as [type])
    }
    if (-not $t) { throw 'No SQL client: Windows has System.Data.SqlClient in-box; the container image sets EPS_SQLCLIENT_DLL to its bundled Microsoft.Data.SqlClient.dll.' }
    $script:EpsSqlClientType = $t
    $t
}

function Get-EpsManagedIdentityToken {
    # A token for a resource from the managed identity. Container Apps / App Service form first, then IMDS (an Azure VM,
    # the hybrid worker). $env:EPS_ManagedIdentityClientId picks a user-assigned identity.
    # -ClientId: another user-assigned identity of the same job (the update job's id-eps-updater, UPDATER-1 phase 2)
    param([Parameter(Mandatory)][string]$Resource, [string]$ClientId)
    $cid = if ($ClientId) { $ClientId } else { $env:EPS_ManagedIdentityClientId }
    if ($env:IDENTITY_ENDPOINT -and $env:IDENTITY_HEADER) {
        $u = "$($env:IDENTITY_ENDPOINT)?api-version=2019-08-01&resource=$([uri]::EscapeDataString($Resource))"
        if ($cid) { $u += "&client_id=$cid" }
        return (Invoke-RestMethod -Uri $u -Headers @{ 'X-IDENTITY-HEADER' = $env:IDENTITY_HEADER } -TimeoutSec 30).access_token
    }
    if ($env:IDENTITY_ENDPOINT) {
        # an Azure Arc-enabled server (the on-premises hybrid worker): the agent answers 401 with the path of a key file
        # only local Administrators / 'Hybrid agent extension applications' may read; the second call sends its content
        $u = "$($env:IDENTITY_ENDPOINT)?api-version=2020-06-01&resource=$([uri]::EscapeDataString($Resource))"
        $r = Invoke-WebRequest -Uri $u -Headers @{ Metadata = 'true' } -SkipHttpErrorCheck -TimeoutSec 30
        if ([int]$r.StatusCode -eq 200) { return ($r.Content | ConvertFrom-Json).access_token }
        $challenge = [string](@($r.Headers['WWW-Authenticate'])[0])
        if ($challenge -notmatch 'Basic realm=(.+)$') { throw "the Arc identity endpoint answered $($r.StatusCode) without a key challenge" }
        $key = Get-Content -LiteralPath $Matches[1].Trim() -Raw
        return (Invoke-RestMethod -Uri $u -Headers @{ Metadata = 'true'; Authorization = "Basic $key" } -TimeoutSec 30).access_token
    }
    $u = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=$([uri]::EscapeDataString($Resource))"
    if ($cid) { $u += "&client_id=$cid" }
    (Invoke-RestMethod -Uri $u -Headers @{ Metadata = 'true' } -TimeoutSec 10).access_token
}

function New-EpsSqlConnection {
    param([Parameter(Mandatory)][string]$ConnectionString)
    $type = Resolve-EpsSqlClientType
    $c = $type::new($ConnectionString)
    if ($ConnectionString -match '(?i)Integrated\s*Security|Trusted_Connection|User\s*ID|UID\s*=|Authentication\s*=') { return $c }
    if ($global:EPS_SqlAccessToken) { $c.AccessToken = $global:EPS_SqlAccessToken; return $c }
    if (-not ($script:EpsSqlToken -and $script:EpsSqlToken.Expires -gt [datetime]::UtcNow)) {
        $script:EpsSqlToken = @{ Token = (Get-EpsManagedIdentityToken -Resource 'https://database.windows.net/'); Expires = [datetime]::UtcNow.AddMinutes(45) }
    }
    $c.AccessToken = $script:EpsSqlToken.Token    # the cached instance itself - never "$token"
    $c
}

function Open-EpsSqlConnection {
    # Opens a connection. TESTS ONLY: $global:EPS_TestRunAs = a database user makes every connection the product opens run
    # as that user (EXECUTE AS USER), so the suite runs each component's real SQL - bulk copies too - under its own
    # least-privilege role (found live 2026-10-31: the VM's tests run as sysadmin and missed a missing right). Never set in
    # the product; it would need IMPERSONATE, which no product identity has.
    param([Parameter(Mandatory)]$Connection)
    $Connection.Open()
    if ($global:EPS_TestRunAs) {
        $c = $Connection.CreateCommand(); $c.CommandText = 'EXECUTE AS USER = @u'
        [void]$c.Parameters.AddWithValue('@u', [string]$global:EPS_TestRunAs); [void]$c.ExecuteNonQuery()
    }
}

$script:EpsSqlAmbientTx = $null   # @{ ConnectionString; Tx } - set only by Invoke-EpsSupportChangeApply (EPS-SupportChange.ps1)
function Invoke-EpsSql {
    # One statement with named parameters (@Name). -Scalar returns the first column of the first row; otherwise the
    # rows as objects. -Transaction runs it on an open transaction's connection.
    param([string]$ConnectionString, [Parameter(Mandatory)][string]$Query, [hashtable]$Parameters = @{}, [switch]$Scalar, [switch]$NonQuery, $Transaction, [int]$Timeout = 120)
    # 2.1.121 SUPPORT-CHANGE-SIGNED-1 point 6(d): while the engine applies a signed support change, every statement on the SAME
    # database joins that change's ONE transaction (Invoke-EpsSupportChangeApply sets it; the one-use row is in it). Rows are read
    # to the end before they are handed on, so a caller that runs a statement per row never needs a second reader on it.
    $amb = $false
    if (-not $Transaction -and $script:EpsSqlAmbientTx -and "$ConnectionString" -ceq "$($script:EpsSqlAmbientTx.ConnectionString)") { $Transaction = $script:EpsSqlAmbientTx.Tx; $amb = $true }
    $own = -not $Transaction
    $conn = if ($own) { New-EpsSqlConnection -ConnectionString $ConnectionString } else { $Transaction.Connection }
    try {
        if ($own) { Open-EpsSqlConnection $conn }
        $cmd = $conn.CreateCommand(); $cmd.CommandText = $Query; $cmd.CommandTimeout = $Timeout
        if ($Transaction) { $cmd.Transaction = $Transaction }
        foreach ($k in $Parameters.Keys) {
            $v = $Parameters[$k]
            $prm = $cmd.Parameters.AddWithValue("@$k", $(if ($null -eq $v) { [DBNull]::Value } else { $v }))
            # a DateTime goes as datetime2: AddWithValue picks datetime (1/300 s), and an equality check on a datetime2
            # column (the scheduler's claim) would then never match the value it just read
            if ($v -is [datetime]) { $prm.SqlDbType = [System.Data.SqlDbType]::DateTime2 }
        }
        # STALL-1: every finished statement is progress for this run's watchdog (EPS-Watchdog.ps1)
        if ($NonQuery) { $n = $cmd.ExecuteNonQuery(); if ($script:EpsWatchOn) { [EpsRunWatchdog]::Step() }; return $n }
        if ($Scalar) { $r = $cmd.ExecuteScalar(); if ($script:EpsWatchOn) { [EpsRunWatchdog]::Step() }; if ($r -is [DBNull]) { return $null }; return $r }
        $rd = $cmd.ExecuteReader()
        # 2.1.140: assigned directly - an EMPTY list returned from an if-block unrolls to $null (the first row read in a support
        # change's transaction then failed with "You cannot call a method on a null-valued expression")
        $buf = $null; if ($amb) { $buf = [System.Collections.Generic.List[object]]::new() }
        try {
            while ($rd.Read()) {
                $row = [ordered]@{}
                for ($i = 0; $i -lt $rd.FieldCount; $i++) { $row[$rd.GetName($i)] = if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) } }
                if ($amb) { $buf.Add([pscustomobject]$row) } else { [pscustomobject]$row }
            }
        } finally { $rd.Dispose() }
        if ($amb) { foreach ($o in $buf) { $o } }
        if ($script:EpsWatchOn) { [EpsRunWatchdog]::Step() }
    } finally { if ($own) { $conn.Dispose() } }
}

# ---- V1-PARITY P16: the log level per feature (Off / Normal / Verbose) and how long run logs are kept -----------------
# v1 had a Verbose / Debug switch in every script and a transcript per run; EPS keeps every run's log in SQL. Per feature
# (setting Log.Level.<Feature>): Off keeps only warnings and errors, Normal (the default) also the information lines,
# Verbose also the detail lines (level 'Verbose'). The run record itself is always kept. Log.KeepDays: older log lines
# are removed (the engine, at most once an hour). The audit trail is not a run log and is never removed.
$script:EpsLogLevelSettings = [ordered]@{ UserTagging = 'Log.Level.UserTagging'; DeviceTagging = 'Log.Level.DeviceTagging'; IdentityReport = 'Log.Level.IdentityReport'
    CAPolicyAnalyzer = 'Log.Level.CAPolicyAnalyzer'; NamedLocations = 'Log.Level.NamedLocations'; Uplink = 'Log.Level.Uplink'; Update = 'Log.Level.Update'; Backup = 'Log.Level.Backup' }
$script:EpsLogFeatures = @($script:EpsLogLevelSettings.Keys)

function Test-EpsLogLine {
    # pure: is a line of -Line level ('Info', 'Warning', 'Error', 'Verbose', ...) kept at log level -Level?
    param([string]$Level = 'Normal', [string]$Line = 'Info')
    # Notice (2.1.12, framework IMAGE-PRUNE CONTRACT point 5): a line the run MUST keep at every level (what the image
    # clean-up does, as it does it) - like a warning, never dropped
    if ($Line -match '^(?i)(Error|Warn|Warning|Notice)$') { return $true }
    switch -Regex ($Level) {
        '^(?i)Off$' { return $false }
        '^(?i)Verbose$' { return $true }
        default { return $Line -notmatch '^(?i)(Verbose|Debug)$' }
    }
}

function Get-EpsLogLevel {
    # the log level of one feature (Log.Level.<Feature>); Normal when unset or unreadable. Never throws.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Feature)
    $name = $script:EpsLogLevelSettings[$Feature]; if (-not $name) { return 'Normal' }
    try {
        $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $name } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n'
        if ("$v" -in 'Off', 'Normal', 'Verbose') { return "$v" }
    } catch { }
    'Normal'
}

function Remove-EpsExpiredRunLogs {
    # run log lines older than Log.KeepDays (default 90, at least 7) - at most 20,000 lines per call (a bounded batch: the
    # next hour takes the rest). The run records (eps.Run) stay. Returns the number of lines removed; never throws (-1 =
    # it could not). The analyzer's analyses are Remove-EpsExpiredCaAnalyses (2.1.75 review L4: its own call and log line).
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $d = Get-EpsLogKeepDays -ConnectionString $ConnectionString
        [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ c = $NowUtc.AddDays(-$d) } -Query 'DELETE TOP (20000) FROM eps.RunLog WHERE AtUtc < @c')
    } catch { -1 }
}

function Get-EpsLogKeepDays {
    # Log.KeepDays (default 90, at least 7)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $d = 90; $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.Setting WHERE Name = 'Log.KeepDays'"
    if ("$v" -match '^\d{1,4}$') { $d = [math]::Max(7, [int]"$v") }
    $d
}

function Remove-EpsExpiredCaAnalyses {
    <#
      2.1.74 (EPS full review sql-flow-1 #1): the Conditional Access analyzer's analyses older than Log.KeepDays go, with
      their per-user rows (eps.CaAnalysisResult: names, sign-in times, IP addresses, places = personal data).
      2.1.75 review L4: in SMALL statements, so the first run after an upgrade (a large backlog) never times out every hour
      without progress - up to 20 analyses at a time: their per-user rows first, 5,000 rows per DELETE,
      then the analyses themselves (nothing left to cascade); repeated until none is left or -MaxSeconds (60) is used up.
      The next hour goes on where this one stopped. Returns the analyses removed; never throws (-1 = it could not).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxSeconds = 60)
    $sw = [Diagnostics.Stopwatch]::StartNew(); $gone = 0
    try {
        $cut = $NowUtc.AddDays(-(Get-EpsLogKeepDays -ConnectionString $ConnectionString))
        while ($sw.Elapsed.TotalSeconds -lt $MaxSeconds) {
            $ids = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ c = $cut } -Query 'SELECT TOP (20) AnalysisId FROM eps.CaAnalysis WHERE CreatedAtUtc < @c ORDER BY CreatedAtUtc' | ForEach-Object { [guid]$_.AnalysisId })
            if (-not $ids.Count) { break }
            $in = (@($ids | ForEach-Object { "'$($_.ToString())'" }) -join ', ')   # [guid] values from the database: no text from outside
            $left = $true
            while ($sw.Elapsed.TotalSeconds -lt $MaxSeconds) {
                $k = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout ([int][math]::Max(15, $MaxSeconds)) -Query "DELETE TOP (5000) FROM eps.CaAnalysisResult WHERE AnalysisId IN ($in)")
                if ($k -lt 5000) { $left = $false; break }
            }
            if ($left) { break }   # the time ran out between the per-user rows: the analyses stay for the next hour
            $gone += [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query "DELETE FROM eps.CaAnalysis WHERE AnalysisId IN ($in)")
        }
        $gone
    } catch { if ($gone) { $gone } else { -1 } }
}

function Invoke-EpsStatsRefresh {
    <#
      framework §12.27 SQL-STATS: after a bulk write the ENGINE refreshes the statistics that write made stale, so the
      next page read does not rebuild them inside a person's request. Calls eps.RefreshChangedStats (EXECUTE AS OWNER:
      the engine holds EXECUTE on it, never ALTER on a table; sampled, bounded, no data changed). Warn-only: it never
      throws and never fails the job. Logs ONE line through -Log. Returns @{ Ok; Updated; Failed; Text }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($m) Write-Host $m }, [int]$MaxStats = 40, [int]$MaxSeconds = 120)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Timeout ($MaxSeconds + 60) -Parameters @{ n = $MaxStats; s = $MaxSeconds } -Query 'EXEC eps.RefreshChangedStats @MaxStats = @n, @MaxSeconds = @s')
        $ok = @($rows | Where-Object { "$($_.Result)" -eq 'updated' })
        $bad = @($rows | Where-Object { "$($_.Result)" -ne 'updated' })
        $text = if (-not $rows.Count) { 'statistics: none stale' } else {
            "statistics: refreshed $($ok.Count) of $($rows.Count) stale ($(@($ok | ForEach-Object { "$($_.TableName)" } | Select-Object -Unique) -join ', ')) in $([math]::Round($sw.Elapsed.TotalSeconds, 1)) s" +
            $(if ($bad.Count) { "; $($bad.Count) not refreshed: $("$($bad[0].Result)")" }) }
        try { & $Log $text } catch { }
        # SQL-STATS-PROOF (framework §12.27 point 5): the heartbeat's statsRefreshedUtc = the last refresh that finished clean
        if (-not $bad.Count) { try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') } -Query "MERGE eps.UplinkState AS d USING (SELECT N'stats.refreshed' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'stats.refreshed', @v);" | Out-Null } catch { } }
        @{ Ok = -not $bad.Count; Updated = $ok.Count; Failed = $bad.Count; Text = $text }
    } catch {
        $text = "statistics: not refreshed (warning only, the run is not affected): $((("$($_.Exception.Message)") -split "`n")[0])"
        try { & $Log $text } catch { }
        @{ Ok = $false; Updated = 0; Failed = 0; Text = $text }
    }
}

function Install-EpsSchema {
    # Applies sql/eps-schema.sql (idempotent, additive). Batches are split on GO lines, should the file ever get them.
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$SchemaPath = (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'sql\eps-schema.sql'))
    $sql = Get-Content -LiteralPath $SchemaPath -Raw
    foreach ($batch in ($sql -split '(?im)^\s*GO\s*$')) {
        if ($batch.Trim()) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -Query $batch -NonQuery) }
    }
    Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT MAX(Version) FROM eps.SchemaVersion' -Scalar
}

function Write-EpsV1Import {
    <#
    .SYNOPSIS
        Writes a Read-EpsV1Data model to SQL in ONE transaction. A re-import replaces the previous import's rules
        (Source = 'v1-import') and leaves rules made in the GUI alone; tag types, settings and the CA inputs are upserted.
        Every entity written is journaled in eps.ConfigChange (Action = Import), so the import can be seen and undone.
    #>
    # -TaggingOff (V1-PARITY-1, 2.1.88; the Import v1 page's apply passes it): UserTagging.Enabled and DeviceTagging.Enabled
    # are set to 'false' in the same transaction and journaled, so nothing is written until a Preview has been checked
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Model, [string]$Actor = 'v1-import', [switch]$TaggingOff)
    $conn = New-EpsSqlConnection -ConnectionString $ConnectionString
    Open-EpsSqlConnection $conn
    $tx = $conn.BeginTransaction()
    $n = @{}
    # 2.1.142 CONFIG-1 part (b): the import is ONE commit - every journal row it writes carries this one commit id
    $cid = [guid]::NewGuid().ToString()
    $q = { param($sql, $p) Invoke-EpsSql -Transaction $tx -Query $sql -Parameters $p -NonQuery }
    try {
        # V1-PARITY-1: a SHIPPED tag type no v1 rule names (Read-EpsV1Data marks it V1Unused, Enabled = false) is written,
        # or left, switched OFF - v1 never wrote it, so EPS does not either until someone switches it on
        # review A/B: a type a rule MADE IN THE APP uses (Source <> 'v1-import') counts as used; and a type that already has its
        # row is left as the customer has it (switched on after an earlier import = stays on) - only a NEW row is created off
        $n.TagTypesOff = [System.Collections.Generic.List[string]]::new()
        foreach ($t in $Model.TagTypes) {
            $off = $false
            if ([bool]$t.V1Unused) {
                $exists = [int](Invoke-EpsSql -Transaction $tx -Scalar -Parameters @{ o = $t.ObjectType; n = $t.Name } -Query 'SELECT COUNT(*) FROM eps.TagType WHERE ObjectType = @o AND Name = @n')
                $appRules = [int](Invoke-EpsSql -Transaction $tx -Scalar -Parameters @{ o = $t.ObjectType; n = $t.Name } -Query "SELECT CASE WHEN @o = 'User' THEN (SELECT COUNT(*) FROM eps.UserTagRule WHERE TagType = @n AND ISNULL(Source, '') <> 'v1-import') ELSE (SELECT COUNT(*) FROM eps.DeviceTagRule WHERE TagType = @n AND ISNULL(Source, '') <> 'v1-import') END")
                $off = -not $exists -and -not $appRules
                if ($off) {
                    $n.TagTypesOff.Add("$($t.ObjectType)/$($t.Name)")
                    & $q 'INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, BeforeJson, AfterJson, Source, CommitId) VALUES (@a, ''TagType'', @k, ''Create'', NULL, @j, ''v1-import'', @cid)' @{ cid = $cid; a = $Actor; k = "$($t.ObjectType):$($t.Name)"; j = (@{ enabled = $false; why = 'a shipped tag type the older scripts did not use' } | ConvertTo-Json -Compress) } | Out-Null
                }
            }
            & $q @'
MERGE eps.TagType AS d USING (SELECT @ObjectType AS ObjectType, @Name AS Name) AS s ON d.ObjectType = s.ObjectType AND d.Name = s.Name
WHEN MATCHED THEN UPDATE SET Attribute = @Attribute, ValueMode = @ValueMode, AllowMultiple = @AllowMultiple, FallbackAD = @FallbackAD,
     FallbackCloud = @FallbackCloud, FallbackFromProperty = @FallbackFromProperty, Description = @Description,
     Enabled = CASE WHEN @Off = 1 THEN 0 ELSE d.Enabled END, UpdatedAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (Name, ObjectType, Description, Attribute, ValueMode, AllowMultiple, FallbackAD, FallbackCloud, FallbackFromProperty, Enabled, Shipped)
     VALUES (@Name, @ObjectType, @Description, @Attribute, @ValueMode, @AllowMultiple, @FallbackAD, @FallbackCloud, @FallbackFromProperty, CASE WHEN @Off = 1 THEN 0 ELSE 1 END, @Shipped);
'@ @{ Name = $t.Name; ObjectType = $t.ObjectType; Description = $t.Description; Attribute = $t.Attribute; ValueMode = $t.ValueMode
     AllowMultiple = [bool]$t.AllowMultiple; FallbackAD = $t.FallbackAD; FallbackCloud = $t.FallbackCloud; FallbackFromProperty = $t.FallbackFromProperty; Shipped = [bool]$t.Shipped; Off = $off } | Out-Null
        }
        $n.TagTypes = @($Model.TagTypes).Count
        $n.TaggingSwitchedOff = $false
        if ($TaggingOff) {
            foreach ($k in 'UserTagging.Enabled', 'DeviceTagging.Enabled') {
                $was = Invoke-EpsSql -Transaction $tx -Scalar -Parameters @{ n = $k } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n'
                & $q "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = N'false', UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = @a WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, @f, N'false', @a);" @{ n = $k; f = $k.Split('.')[0]; a = $Actor } | Out-Null
                & $q 'INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, BeforeJson, AfterJson, Source, CommitId) VALUES (@a, ''Setting'', @k, ''Update'', @b, @j, ''v1-import'', @cid)' @{ cid = $cid; a = $Actor; k = $k; b = $(if ($null -eq $was -or $was -is [DBNull]) { $null } else { (@{ value = "$was" } | ConvertTo-Json -Compress) }); j = (@{ value = 'false'; why = 'switched off by the import from the older scripts until a Preview is checked' } | ConvertTo-Json -Compress) } | Out-Null
            }
            $n.TaggingSwitchedOff = $true
        }
        foreach ($v in $Model.TagValues) {
            & $q "IF NOT EXISTS (SELECT 1 FROM eps.TagValue WHERE ObjectType = @o AND TagType = @t AND Value = @v) INSERT INTO eps.TagValue (ObjectType, TagType, Value, IsPattern) VALUES (@o, @t, @v, @p)" @{ o = $v.ObjectType; t = $v.TagType; v = $v.Value; p = [bool]$v.IsPattern } | Out-Null
        }
        $n.TagValues = @($Model.TagValues).Count

        # TRUST-1 / Invardia 2026-11-12 Q3: a rule that names a condition type that does not exist is REFUSED here (not
        # written) and named - the import page and a save refuse it too; rules already stored keep the UNKNOWN behaviour
        $known = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        if (Get-Command Import-EpsConditionCatalog -ErrorAction SilentlyContinue) { foreach ($k in (Import-EpsConditionCatalog).Keys) { [void]$known.Add("$k") } }
        foreach ($c in @(Invoke-EpsSql -Transaction $tx -Query "SELECT ObjectType, Id FROM eps.ConditionType")) { [void]$known.Add("$($c.ObjectType):$($c.Id)") }
        $n.Refused = [System.Collections.Generic.List[string]]::new()
        $okRule = { param($r, $ot) if (-not $known.Count) { return $true }; $bad = @(@($r.Conditions) | Where-Object { -not $known.Contains("${ot}:$($_.ConditionType)") } | ForEach-Object { "$($_.ConditionType)" }); if ($bad.Count) { $n.Refused.Add("rule $($r.Persona) / $($r.TagType)$(if (@($r.V1Rows).Count) { " (file row(s) $(@($r.V1Rows) -join ', '))" }): condition type '$($bad -join "', '")' does not exist - NOT imported"); return $false }; $true }
        # review 2026-11-12: the refusals are known BEFORE the old import is replaced - a stored v1 rule that names a refused
        # (unknown) condition type is KEPT (it keeps its UNKNOWN behaviour); removing it would let the next rule or the
        # fallback decide for its users, i.e. re-tag them
        $badTypes = @(foreach ($pair in @(@('User', @($Model.UserRules)), @('Device', @($Model.DeviceRules)))) { foreach ($r in $pair[1]) { foreach ($k in @($r.Conditions)) { if ($known.Count -and -not $known.Contains("$($pair[0]):$($k.ConditionType)")) { "$($k.ConditionType)" } } } }) | Select-Object -Unique
        $keepJ = ConvertTo-Json -Compress -InputObject @($badTypes | ForEach-Object { "$_" })
        & $q "DELETE r FROM eps.UserTagRule r WHERE r.Source = 'v1-import' AND NOT EXISTS (SELECT 1 FROM eps.UserTagRuleCondition c WHERE c.RuleId = r.RuleId AND c.ConditionType IN (SELECT value FROM OPENJSON(@k)))" @{ k = $keepJ } | Out-Null
        & $q "DELETE r FROM eps.DeviceTagRule r WHERE r.Source = 'v1-import' AND NOT EXISTS (SELECT 1 FROM eps.DeviceTagRuleCondition c WHERE c.RuleId = r.RuleId AND c.ConditionType IN (SELECT value FROM OPENJSON(@k)))" @{ k = $keepJ } | Out-Null
        if (@($badTypes).Count) { $n.KeptStored = [int](Invoke-EpsSql -Transaction $tx -Scalar -Parameters @{ k = $keepJ } -Query "SELECT (SELECT COUNT(*) FROM eps.UserTagRule r WHERE r.Source = 'v1-import' AND EXISTS (SELECT 1 FROM eps.UserTagRuleCondition c WHERE c.RuleId = r.RuleId AND c.ConditionType IN (SELECT value FROM OPENJSON(@k)))) + (SELECT COUNT(*) FROM eps.DeviceTagRule r WHERE r.Source = 'v1-import' AND EXISTS (SELECT 1 FROM eps.DeviceTagRuleCondition c WHERE c.RuleId = r.RuleId AND c.ConditionType IN (SELECT value FROM OPENJSON(@k))))") }
        $wu = 0; $wd = 0
        foreach ($r in @($Model.UserRules | Where-Object { & $okRule $_ 'User' })) {
            $wu++
            $id = Invoke-EpsSql -Transaction $tx -Scalar -Query "INSERT INTO eps.UserTagRule ([Order], Persona, TagType, TagValueAD, TagValueCloud, Source, V1ConditionGroup, Notes) OUTPUT INSERTED.RuleId VALUES (@o, @p, @t, @ad, @c, 'v1-import', @g, @n)" -Parameters @{ o = $r.Order; p = $r.Persona; t = $r.TagType; ad = $r.TagValueAD; c = $r.TagValueCloud; g = $r.V1ConditionGroup; n = "v1: $(@($r.V1Rows) -join ', ')" }
            $s = 0; foreach ($k in $r.Conditions) { $s++; & $q "INSERT INTO eps.UserTagRuleCondition (RuleId, Seq, ConditionType, Target) VALUES (@r, @s, @c, @t)" @{ r = $id; s = $s; c = $k.ConditionType; t = $k.Target } | Out-Null }
        }
        foreach ($r in @($Model.DeviceRules | Where-Object { & $okRule $_ 'Device' })) {
            $wd++
            $id = Invoke-EpsSql -Transaction $tx -Scalar -Query "INSERT INTO eps.DeviceTagRule ([Order], TagType, TagValue, Source, V1ConditionGroup, Notes) OUTPUT INSERTED.RuleId VALUES (@o, @t, @v, 'v1-import', @g, @n)" -Parameters @{ o = $r.Order; t = $r.TagType; v = $r.TagValueCloud; g = $r.V1ConditionGroup; n = "v1: $(@($r.V1Rows) -join ', ')" }
            $s = 0; foreach ($k in $r.Conditions) { $s++; & $q "INSERT INTO eps.DeviceTagRuleCondition (RuleId, Seq, ConditionType, Target) VALUES (@r, @s, @c, @t)" @{ r = $id; s = $s; c = $k.ConditionType; t = $k.Target } | Out-Null }
        }
        $n.UserRules = $wu; $n.DeviceRules = $wd   # the rules WRITTEN; Refused names each rule left out

        foreach ($k in $Model.Settings.Keys) {
            & $q "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = @a WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, @f, @v, @a);" @{ n = $k; f = $k.Split('.')[0]; v = [string]$Model.Settings[$k]; a = $Actor } | Out-Null
        }
        foreach ($b in $Model.BreakGlassAccounts) {
            & $q "MERGE eps.BreakGlassAccount AS d USING (SELECT @u AS UserPrincipalName) AS s ON d.UserPrincipalName = s.UserPrincipalName WHEN MATCHED THEN UPDATE SET DisplayName = @d, AuthenticationMethod = @m, ClassificationTagValue = @c, AuthenticationTagValue = @t, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (UserPrincipalName, DisplayName, AuthenticationMethod, ClassificationTagValue, AuthenticationTagValue) VALUES (@u, @d, @m, @c, @t);" @{ u = $b.UserPrincipalName; d = $b.DisplayName; m = $b.AuthenticationMethod; c = $b.ClassificationTagValue; t = $b.AuthenticationTagValue } | Out-Null
        }
        foreach ($a in $Model.AdminUnits) {
            & $q "MERGE eps.AdminUnit AS d USING (SELECT @n AS DisplayName) AS s ON d.DisplayName = s.DisplayName WHEN MATCHED THEN UPDATE SET Purpose = @p, Description = @x WHEN NOT MATCHED THEN INSERT (DisplayName, Purpose, Description) VALUES (@n, @p, @x);" @{ n = $a.DisplayName; p = $a.Purpose; x = $a.Description } | Out-Null
        }
        foreach ($g in $Model.TargetGroups) {
            & $q "MERGE eps.TargetGroup AS d USING (SELECT @n AS DisplayName) AS s ON d.DisplayName = s.DisplayName WHEN MATCHED THEN UPDATE SET VariableName = @v, Assignment = @a, Description = @x, GroupQuery = @q WHEN NOT MATCHED THEN INSERT (DisplayName, VariableName, Assignment, Description, GroupQuery) VALUES (@n, @v, @a, @x, @q);" @{ n = $g.DisplayName; v = $g.VariableName; a = $g.Assignment; x = $g.Description; q = $g.GroupQuery } | Out-Null
        }
        foreach ($t in $Model.ServiceTags) {
            & $q "IF NOT EXISTS (SELECT 1 FROM eps.ServiceTagLocation WHERE Tag = @t) INSERT INTO eps.ServiceTagLocation (Tag) VALUES (@t)" @{ t = $t.Tag } | Out-Null
        }
        $n.Settings = @($Model.Settings.Keys).Count; $n.BreakGlassAccounts = @($Model.BreakGlassAccounts).Count
        $n.AdminUnits = @($Model.AdminUnits).Count; $n.TargetGroups = @($Model.TargetGroups).Count; $n.ServiceTags = @($Model.ServiceTags).Count

        & $q "INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, AfterJson, Source, CommitId) VALUES (@a, 'V1Import', @k, 'Import', @j, 'v1-import', @cid)" @{ cid = $cid; a = $Actor; k = [string]$Model.Source; j = ($n | ConvertTo-Json -Compress) } | Out-Null
        $tx.Commit()
    } catch {
        try { $tx.Rollback() } catch { }
        throw
    } finally { $conn.Dispose() }
    [pscustomobject]$n
}

function Get-EpsServiceFaultKind {
    <# PURE. THROTTLE-IS-NORMAL v2 (framework 2026-12-15: "the words must be true"): what kind of "it did not go through" this error text is -
       the ONE rule of the uplink (Get-EpsUplinkErrorClass), the web app (Test-EpsWebThrottledRun) and the stuck alert.
         throttled     Microsoft said slow down: a 429 / rate limit                          -> amber, "Microsoft throttled this run"
         no-answer     a MICROSOFT SERVICE the product calls (Graph, ARM, Exchange, Entra ...) answered 5xx, timed out or did not answer
                                                                                            -> amber, in its own words
         own-database  Entra Policy Suite's OWN database timed out, was busy or unreachable  -> a failure with its real text
         own-storage   its OWN storage (the job queue, a blob) did the same                  -> a failure with its real text
         ''            anything else, also a timeout whose text does not say whose: never called Microsoft's #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $t = "$Text"; if (-not $t.Trim()) { return '' }
    $is429 = $t -match '(?i)\b429\b|TooManyRequests|too many requests'
    if ($t -match '(?i)execution timeout expired|connection timeout expired|timeout period elapsed|obtaining a connection from the pool|connection to SQL Server|transport-level error|\.database\.windows\.net|\b(40501|40613)\b|(sql|error|database)[^.]{0,40}\b(40197|49918|49919|49920|10928|10929)\b|settings database') { return 'own-database' }
    if (-not $is429 -and $t -match '(?i)\.(queue|blob|table|file)\.core\.windows\.net|\bqueue eps-[a-z0-9-]+' -and $t -match '(?i)time(d)? ?out|no answer|did not answer|\b5\d\d\b|server ?busy|unavailable') { return 'own-storage' }
    if ($is429 -or $t -match '(?i)throttl|rate limit') { return 'throttled' }
    $fault = '(?i)time(d)? ?out|no answer|did not answer|\b(500|502|503|504)\b|service ?unavailable|bad ?gateway|gateway ?time|forcibly closed|error occurred while sending the request|No such host|SSL connection could not be established|connection (was )?reset'
    if ($t -match $fault -and $t -match '(?i)\bGraph\b|\bARM\b|\bExchange\b|\bEntra ID\b|\bIntune\b|\bDefender\b|\bLog Analytics\b|\bKey Vault\b|\bMicrosoft\b|microsoft(online)?\.com|management\.azure\.com|office365\.com|azurecr\.io|vault\.azure\.net|azure\.com') { return 'no-answer' }
    ''
}

function Get-EpsFailedRunReason {
    <# PURE. The HeldReason of a run that FAILED - never empty (internal 2026-11-13 01:01Z: an identity report failed with
       the error only in its log and HeldReason NULL, so the run list and the uplink said "Failed" and nothing more). The
       error's first line, cut to the column's 1000 characters; -Fallback when the run failed without an error. #>
    param([AllowEmptyString()][AllowNull()][string]$Message, [string]$Fallback = 'the run failed - see its log')
    $t = "$(@(("$Message") -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })[0])"   # the first line with text
    if (-not $t) { $t = $Fallback }
    if ($t.Length -gt 1000) { $t = $t.Substring(0, 997) + '...' }
    $t
}

# ---- 2.1.116 RUN-ITEMS-1 (owner 2026-12-09, internal's config run with 199 groups: "the kpi is wrong" / "why not have other
# controls"): a run carries the ITEMS it handled - a count per kind and the names, capped - so a long run is read against its
# work (time per item), not against its usual minutes. Kept on the run (eps.Run.SummaryJson.Items); the run record sends the
# counts (Counts.items + one key per kind). The full set of controls waits on Invardia's answer.
$script:EpsRunItemsMaxNames = 50      # names kept per run (the rest counted in More)
$script:EpsRunItemsMaxKinds = 10      # kinds kept per run
$script:EpsRunItems = $null

function Reset-EpsRunItems {
    # a new run's item list (the job's start)
    $script:EpsRunItems = [ordered]@{ Total = 0; Kinds = [ordered]@{}; Names = [System.Collections.Generic.List[string]]::new(); More = 0 }
}

# ---- 2.1.148 (owner 2026-12-17: "no progress" / "improve the gui"): how far ONE person's request is ---------------------------------
# The Config job starts it per request; the code that works through a list says its step and its count. It stands in the request's own
# StatusText while the request runs ("Creating groups: 80 of 215"), which the web app reads anyway; the answer replaces it at the end.
$script:EpsRequestProgress = $null
function Start-EpsRequestProgress { param([string]$ConnectionString, [string]$RequestId) $script:EpsRequestProgress = @{ Cs = $ConnectionString; Id = $RequestId; At = [datetime]::MinValue; Step = '' } }
function Stop-EpsRequestProgress { $script:EpsRequestProgress = $null }
function Write-EpsRequestProgress {
    # at most one write per 3 seconds, but every new step and the last count at once. Never throws, and does nothing outside a request
    param([Parameter(Mandatory)][string]$Step, [int]$Done = 0, [int]$Total = 0)
    $p = $script:EpsRequestProgress; if (-not $p -or -not $p.Id -or $Total -lt 1) { return }
    $now = [datetime]::UtcNow
    if ($p.Step -ceq $Step -and $Done -lt $Total -and ($now - $p.At).TotalSeconds -lt 3) { return }
    $p.At = $now; $p.Step = $Step
    try { [void](Invoke-EpsSql -ConnectionString $p.Cs -NonQuery -Parameters @{ id = [guid]$p.Id; t = "$($Step): $([math]::Min($Done, $Total)) of $Total" } -Query "UPDATE eps.JobRequest SET StatusText = @t, UpdatedAtUtc = SYSUTCDATETIME() WHERE RequestId = @id AND Status = N'Running'") } catch { }
}

function Add-EpsRunItem {
    # one or more items handled by this run: -Kind (camelCase: groupCreated, groupFailed, request ...), -Name the object's name
    # or id (kept up to $script:EpsRunItemsMaxNames, 120 characters each). Never throws; no list started = started here.
    param([Parameter(Mandatory)][string]$Kind, [string[]]$Name = @(), [int]$Count = 0)
    try {
        if (-not $script:EpsRunItems) { Reset-EpsRunItems }
        if ($Kind -cnotmatch '^[a-z][A-Za-z0-9]{0,25}$') { return }
        $ns = @($Name | Where-Object { "$_".Trim() })
        $n = if ($Count -gt 0) { $Count } elseif ($ns.Count) { $ns.Count } else { 1 }
        $k = $script:EpsRunItems.Kinds
        if (-not $k.Contains($Kind)) { if ($k.Count -ge $script:EpsRunItemsMaxKinds) { $Kind = 'other' }; if (-not $k.Contains($Kind)) { $k[$Kind] = 0 } }
        $k[$Kind] = [int]$k[$Kind] + $n; $script:EpsRunItems.Total += $n
        foreach ($x in $ns) {
            if ($script:EpsRunItems.Names.Count -ge $script:EpsRunItemsMaxNames) { $script:EpsRunItems.More++; continue }
            $t = "$x".Trim(); if ($t.Length -gt 120) { $t = $t.Substring(0, 117) + '...' }
            $script:EpsRunItems.Names.Add("${Kind}: $t")
        }
    } catch { }
}

function Get-EpsRunItemsJson {
    # the run's items as JSON for eps.Run.SummaryJson.Items { total; kinds; names; more } - $null when the run handled none
    param($Items = $script:EpsRunItems)
    if (-not $Items -or -not [int]$Items.Total) { return $null }
    ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ total = [int]$Items.Total; kinds = $Items.Kinds; names = @($Items.Names); more = [int]$Items.More })
}

function Get-EpsRunItemsSetSql {
    # the SET part that puts @it (the items JSON, or NULL = leave it) into eps.Run.SummaryJson.Items, keeping what is there
    'SummaryJson = CASE WHEN @it IS NULL THEN SummaryJson WHEN SummaryJson IS NULL THEN JSON_MODIFY(N''{}'', ''$.Items'', JSON_QUERY(@it)) WHEN ISJSON(SummaryJson) = 1 THEN JSON_MODIFY(SummaryJson, ''$.Items'', JSON_QUERY(@it)) ELSE SummaryJson END'
}
