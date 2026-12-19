# EntraPolicySuite -- Invardia's SHARED image-update job at each install (framework SHARED-METHOD-1 pick 1 "image-job",
# IMAGE-NO-VERSION-1, SEC-LANE-1; Invardia docs/REQUIREMENTS.md SHARED-IMAGE-JOB-MERGE-1; the vendored tool's version: vendor/image-update/VERSION). EPS supplies DATA only:
# its image map, the job's body, the tags the job reads, and the heartbeat merge. The job's logic is Invardia's, vendored byte
# for byte in vendor/image-update (SHA256SUMS.txt, tests/Test-EpsImageUpdate.ps1) - never edited here.
#   - the job caj-eps-image-patch runs every 15 min AS THE UPDATER IDENTITY id-eps-updater (IU_CLIENT_ID; Contributor on the
#     install's resource group + AcrPull - its existing rights); the install key reaches it ONLY as a Container Apps Key Vault
#     REFERENCE to the existing secret uplink-key, resolved with the engine identity's EXISTING read grant on that one secret.
#     No new identity, no new role assignment.
#   - made by the install (its webapp step) AND by every updater run that installs nothing (Invoke-EpsImageUpdateConverge),
#     which also keeps IU_STAGE on the updater's effective ring (RING-AUTHORITY-1) and the tags invardia-image /
#     invardia-code-version on every mapped job and the web app.
#   - a Community install that did not say yes to Invardia gets no job (it sends nothing to Invardia).
# Dot-sourced by EPS-Install.ps1 (the install, the updater). Pure functions unless named.

Set-StrictMode -Off
$script:EpsIu = @{
    Job = 'caj-eps-image-patch'; Component = 'eps'; Product = 'entrapolicysuite'; Schema = 'invardia.image-map/1'
    Cron = '*/15 * * * *'; SecretName = 'iu-install-key'; KeySecret = 'uplink-key'; Dockerfile = 'tools/eps-engine/Dockerfile'
    Script = '/app/EntraPolicySuite/engine/_shared/vendor/image-update/Invoke-SharedImageUpdate.ps1'
    TagApi = '2021-04-01'
    # 2.1.159: the job's start - it reads the customer's switch at every run, then runs the script above as it is
    Start = '/app/EntraPolicySuite/tools/eps-engine/image-update-start.ps1'
}
$script:EpsIuTag = @{ Image = 'invardia-image'; Code = 'invardia-code-version'; Phase = 'invardia-updater-phase' }
# the job's own settings (Invardia's names) - every one a plain value except the install key (a Key Vault reference)
$script:EpsIuEnvNames = @('IU_IMAGE_MAP', 'IU_STAGE', 'IU_CHANNEL', 'IU_SUBSCRIPTION', 'IU_RESOURCE_GROUP', 'IU_SELF_JOB', 'IU_REGISTRY', 'IU_CLIENT_ID', 'IU_ACR_AGENT_POOL', 'IU_REPORT', 'IU_REPORT_HOOK', 'EPS_SQL_CONNECTION')

# 2.1.156 IU-REPORT: the tool can post the job's own status to Invardia, and does so ONLY while IU_REPORT = on. EPS always writes off on the job.
# (Following the customer's support link through the update job was not safe: while updates, the jobs or a roll are stopped, a switch-off would
# not have reached the job - both reviews of 2.1.156.)
# 2.1.159 IMAGE-STATUS-15MIN-1 (Invardia 2026-12-19): the tool asks a script of ours at every run (IU_REPORT_HOOK, from its 1.2.5) and sends only when
# the answer is "on": tools/eps-engine/image-update-report-switch.ps1, the customer's own switch. The job's start script names it for that one run.
# On the job itself IU_REPORT stays off and IU_REPORT_HOOK stays empty (one put there by hand is taken away): a start without our script sends nothing.

function Get-EpsIuCommand {
    # PURE. The job's command: the start script, or - on an image from before 2.1.159 (a roll back) - Invardia's script itself, so the job
    # never points at a file its image does not have. It ends with the script: a staff start adds its own argument after it.
    @('pwsh', '-NoProfile', '-NonInteractive', '-Command', "`$s = '$($script:EpsIu.Start)'; if (-not (Test-Path -LiteralPath `$s)) { `$s = '$($script:EpsIu.Script)' }; & `$s")
}

function Get-EpsImageUpdateToolVersion {
    # PURE (reads one file). The vendored tool's VERSION - the map pins it (tool.version)
    $f = Join-Path $PSScriptRoot 'vendor/image-update/VERSION'
    if (Test-Path -LiteralPath $f) { (Get-Content -LiteralPath $f -Raw).Trim() } else { '' }
}

function Get-EpsImageMapResources {
    <# PURE. Every job and app that runs the EPS image, by the install's names -> @(@{ name; kind }): the scheduler, the
       update job, every implemented work job, the database setup job, the support jobs and the web app. -Present: names
       the install has (an older install's caj-eps-supportread is listed only where it is still there). 1.1.0 (IMAGE-JOB-SELF-SWAP-1,
       IMAGE-NO-VERSION-1 pt 5; Invardia DESIGN-NOTE §4 item 13): the image-update job caj-eps-image-patch IS listed - BY NAME,
       kind job, never a proof job, never by pattern - in the entry whose image it runs (the tool swaps it LAST); never the one-time
       inside check. #>
    param([Parameter(Mandatory)]$Names, [string[]]$Present = @())
    $out = [System.Collections.Generic.List[object]]::new(); $seen = @{}
    $add = { param($nm, $kind) $k = "$nm".ToLowerInvariant(); if ($k -and -not $seen.ContainsKey($k)) { $seen[$k] = $true; $out.Add([ordered]@{ name = $k; kind = $kind }) } }
    & $add $Names.TickJob 'job'
    & $add $Names.UpdateJob 'job'
    foreach ($d in @(Get-EpsDefaultJobSchedule | Where-Object { $_.Implemented -and "$($_.Job)" -ne 'Update' })) { & $add (Get-EpsAcaJobResourceName -Names $Names -Key "$($d.AcaJobName)") 'job' }
    & $add $Names.DbInitJob 'job'
    & $add $Names.SupportJob 'job'
    & $add $Names.SupportReadJob 'job'
    $pres = @($Present | ForEach-Object { "$_".ToLowerInvariant() })
    if ($Names.LegacySupportReadJob -and $pres -contains "$($Names.LegacySupportReadJob)".ToLowerInvariant()) { & $add $Names.LegacySupportReadJob 'job' }
    & $add $script:EpsIu.Job 'job'   # 1.1.0: the job itself, by name (its tags: invardia-image / invardia-code-version, as every mapped job)
    & $add $Names.WebApp 'app'
    # 2.1.138: the health check belongs to the web app itself (the tool takes it per resource since 0.2.20), not to the component every job shares
    foreach ($r in $out) { if ($r.kind -eq 'app') { $r.health = [ordered]@{ path = '/healthz'; ok = @(200, 302, 401) } } }
    @($out)
}

function Get-EpsImageMap {
    <# PURE. EPS's image map (schema invardia.image-map/1) for -Names: ONE image (tools/eps-engine/Dockerfile, every stage
       mcr.microsoft.com/dotnet/sdk:10.0-noble pinned by digest) run by every job and the web app. The web app's OWN health check is
       auth-aware (/healthz is behind Microsoft's built-in sign-in through the ingress: 302 / 401 by design). runLimits names
       ONLY replicaRetryLimit 0: the job run limits stay EPS's own per job (JOB-RUN-LIMIT - the support jobs' short limits must
       never be set to another value by a swap). pruneLocked true (2.1.138): the clean-up also takes an old image whose tag is locked -
       what runs, what is younger than 24 h and what has signatures is never taken, locked or not. pruneUntagged false; no old tag names. -> [ordered] #>
    param([Parameter(Mandatory)]$Names, [string[]]$Present = @(), [string]$ToolVersion = (Get-EpsImageUpdateToolVersion))
    [ordered]@{
        schema = $script:EpsIu.Schema; product = $script:EpsIu.Product
        job = [ordered]@{ name = $script:EpsIu.Job; identity = "$($Names.UpdaterIdentity)" }
        tool = [ordered]@{ version = $ToolVersion }
        archive = [ordered]@{ name = 'EntraPolicySuite-{version}.zip' }
        components = @([ordered]@{ component = $script:EpsIu.Component; kind = 'mixed'; dockerfile = $script:EpsIu.Dockerfile; context = '.'
                resources = @(Get-EpsImageMapResources -Names $Names -Present $Present) })
        proofJob = $script:EpsIu.Component; proofJobMayStart = $false; proofMaxMinutes = 25
        updaterComponent = $script:EpsIu.Component
        runLimits = [ordered]@{ replicaRetryLimit = 0 }
        pruneUntagged = $false; pruneLocked = $true
        legacyTags = [ordered]@{}
    }
}

function ConvertTo-EpsIuStage {
    # PURE. The install's ring (0-10, EPS_RING / Invardia's record) -> ring0..ring3; anything above 3 or unreadable = ring3 (the
    # most stable ring: Invardia serves a key its own ring or a more stable one)
    param([AllowNull()][AllowEmptyString()][string]$Ring)
    $n = 0
    if ([int]::TryParse("$Ring".Trim(), [ref]$n) -and $n -ge 0 -and $n -le 3) { return "ring$n" }
    'ring3'
}

function Test-EpsImageUpdateWanted {
    # PURE. Pro and trial installs run the job; a Community install only when its user said yes to Invardia at install
    # (EPS_CONNECT_INVARDIA = yes, owner 2026-11-11 opt-in) - otherwise it would send the install key to Invardia every 15 min
    param([AllowNull()][AllowEmptyString()][string]$Edition, [AllowNull()][AllowEmptyString()][string]$ConnectInvardia)
    $e = ConvertTo-EpsInstallEdition $Edition
    ($e -in 'pro', 'trial') -or "$ConnectInvardia".Trim() -eq 'yes'
}

function Get-EpsIuChannel {
    # PURE. The signed base set's channel: pro (pro / trial) or community
    param([AllowNull()][AllowEmptyString()][string]$Edition)
    if ((ConvertTo-EpsInstallEdition $Edition) -in 'pro', 'trial') { 'pro' } else { 'community' }
}

function ConvertTo-EpsIuMapValue {
    # PURE. The map -> IU_IMAGE_MAP (base64 of its UTF-8 JSON, as Initialize-IuConfig reads it)
    param([Parameter(Mandatory)]$Map)
    [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Map -Depth 12 -Compress)))
}

function Get-EpsImageUpdateJobBody {
    <# PURE. The job caj-eps-image-patch (Invardia's shared job, run from the EPS image: the vendored script) - Schedule every 15
       min, one replica, no retry; the run limit EPS gives every job (above the tool's 55-min hard stop); identity = the update
       identity (IU_CLIENT_ID: every token the tool asks is for it) + the engine identity ONLY as the Key Vault reference's
       identity (its existing read grant on uplink-key); the registry pulled as the update identity (its AcrPull); the install key
       ONLY as a Key Vault REFERENCE secret bound to IU_INSTALL_KEY (never a value); a private registry builds on the install's
       build pool (IU_ACR_AGENT_POOL). -> @{ Name; Body } #>
    param([Parameter(Mandatory)]$Names, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$Location,
          [Parameter(Mandatory)][string]$EnvironmentId, [Parameter(Mandatory)][string]$Image, [Parameter(Mandatory)][string]$EngineIdentityId,
          [Parameter(Mandatory)][string]$UpdaterIdentityId, [Parameter(Mandatory)][string]$UpdaterClientId, [Parameter(Mandatory)][string]$Stage,
          [Parameter(Mandatory)][ValidateSet('pro', 'community')][string]$Channel, [switch]$PrivateRegistry, [string[]]$Present = @())
    $map = Get-EpsImageMap -Names $Names -Present $Present
    $timeout = if (Get-Command Get-EpsJobRunLimitSeconds -ErrorAction SilentlyContinue) { [int](Get-EpsJobRunLimitSeconds -Key $script:EpsIu.Job) } else { 604800 }
    $iuEnv = [System.Collections.Generic.List[object]]::new()
    foreach ($p in @(
            @('IU_IMAGE_MAP', (ConvertTo-EpsIuMapValue -Map $map)), @('IU_STAGE', $Stage), @('IU_CHANNEL', $Channel), @('IU_SUBSCRIPTION', $SubscriptionId),
            @('IU_RESOURCE_GROUP', "$($Names.ResourceGroup)"), @('IU_SELF_JOB', $script:EpsIu.Job), @('IU_REGISTRY', "$($Names.Registry)"), @('IU_CLIENT_ID', $UpdaterClientId), @('IU_REPORT', 'off'),
            @('EPS_SQL_CONNECTION', "Server=tcp:$($Names.SqlServer).database.windows.net,1433;Database=$($Names.Database);Encrypt=True;TrustServerCertificate=False;Connection Timeout=30"))) {
        $iuEnv.Add([ordered]@{ name = $p[0]; value = "$($p[1])" })
    }
    if ($PrivateRegistry) { $iuEnv.Add([ordered]@{ name = 'IU_ACR_AGENT_POOL'; value = "$($Names.AgentPool)" }) }
    $iuEnv.Add([ordered]@{ name = 'IU_INSTALL_KEY'; secretRef = $script:EpsIu.SecretName })
    @{ Name = $script:EpsIu.Job
       Body = [ordered]@{
           location = $Location; tags = [ordered]@{ product = 'EntraPolicySuite'; job = 'ImagePatch' }
           identity = @{ type = 'UserAssigned'; userAssignedIdentities = @{ $UpdaterIdentityId = @{}; $EngineIdentityId = @{} } }
           properties = [ordered]@{ environmentId = $EnvironmentId; workloadProfileName = 'Consumption'
               configuration = [ordered]@{ triggerType = 'Schedule'; replicaTimeout = $timeout; replicaRetryLimit = 0
                   scheduleTriggerConfig = [ordered]@{ cronExpression = $script:EpsIu.Cron; parallelism = 1; replicaCompletionCount = 1 }
                   # 2.1.122 review Q2: the engine identity is on this job ONLY for the Key Vault reference to uplink-key - lifecycle None
                   # (Container Apps jobs, API 2025-01-01: not given to the container's code, only to the platform's Key Vault read)
                   identitySettings = @([ordered]@{ identity = $EngineIdentityId; lifecycle = 'None' })
                   registries = @([ordered]@{ server = "$($Names.Registry).azurecr.io"; identity = $UpdaterIdentityId })
                   secrets = @([ordered]@{ name = $script:EpsIu.SecretName; keyVaultUrl = "https://$($Names.KeyVault).vault.azure.net/secrets/$($script:EpsIu.KeySecret)"; identity = $EngineIdentityId }) }
               template = [ordered]@{ containers = @([ordered]@{ name = 'eps'; image = $Image
                   command = @(Get-EpsIuCommand)
                   resources = [ordered]@{ cpu = 0.5; memory = '1Gi' }; env = @($iuEnv) }) } } } }
}

function Get-EpsIuJobEnv {
    # PURE. A job (a body or the job as ARM read it) -> @{ <name> = <plain value> } of its container 'eps' (secretRef entries: '@<secret>')
    param($Job)
    $h = @{}
    $c = @(@($Job.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0]
    foreach ($e in @($c.env)) { if (-not $e -or -not "$($e.name)") { continue }; $h["$($e.name)"] = $(if ("$($e.secretRef)") { "@$($e.secretRef)" } else { "$($e.value)" }) }
    $h
}

function Update-EpsIuDigestEnv {
    <# PURE. 2.1.125 fix round 4 (UPDATE-NOTICE-1 pt 2): EPS's OWN image writes keep env IU_IMAGE_DIGEST true to the image they
       put on - the shared image-update job (0.2.17+) writes it with every swap and rollback. -Image named by its digest
       (<repo>@sha256:<hex>) = IU_IMAGE_DIGEST set to that digest (an entry already there replaced in place, a duplicate dropped);
       any other image (a tag, eps-engine:<version>) = IU_IMAGE_DIGEST REMOVED - never a stale one. Every other env entry stays
       exactly as read, in order. -Container (a hashtable) is changed in place and returned. #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Container, [AllowEmptyString()][string]$Image = '')
    $dg = if ("$Image" -cmatch '@(sha256:[0-9a-f]{64})$') { $Matches[1] } else { '' }
    $out = [System.Collections.Generic.List[object]]::new(); $done = $false
    foreach ($e in @($Container['env'] | Where-Object { $null -ne $_ })) {
        $nm = if ($e -is [System.Collections.IDictionary]) { "$($e['name'])" } else { "$($e.name)" }
        if ($nm -ceq 'IU_IMAGE_DIGEST') { if ($dg -and -not $done) { $out.Add([ordered]@{ name = 'IU_IMAGE_DIGEST'; value = $dg }); $done = $true }; continue }
        $out.Add($e)
    }
    if ($dg -and -not $done) { $out.Add([ordered]@{ name = 'IU_IMAGE_DIGEST'; value = $dg }) }
    $Container['env'] = @($out)
    $Container
}

function Get-EpsImageUpdateEnvPatch {
    <# PURE. The job as read + the wanted body -> @{ Template; Changed (names) } with the container 'eps' env set to the wanted
       IU_* settings (every other env entry and everything else of the template - its image included - as read), or $null when
       they are equal. A template PATCH only: the configuration (the Key Vault reference) is never sent.
       2.1.124 (found live on internal 2026-12-13: the job kept the image it was CREATED with - eps-engine:2.1.122 under a 2.1.123
       install - and failed every 15 min): -WithImage also sets the container 'eps' image to the wanted body's image EXACTLY as
       the caller read it (the update job's own image string, tag or digest - never a built name) when it differs (case-sensitive),
       with 'image' in Changed; an empty wanted image never moves it. Equal env and image = $null (no write). #>
    param([Parameter(Mandatory)]$Job, [Parameter(Mandatory)]$Want, [switch]$WithImage)
    $haveEnv = Get-EpsIuJobEnv -Job $Job; $wantEnv = Get-EpsIuJobEnv -Job $Want   # (never $want: PowerShell names are case-insensitive)
    $names = @($script:EpsIuEnvNames + 'IU_INSTALL_KEY')
    $changed = @($names | Where-Object { "$($haveEnv[$_])" -cne "$($wantEnv[$_])" })
    $wc = @(@($Want.properties.template.containers) | Where-Object { "$($_.name)" -eq 'eps' })[0]
    $wantImage = "$($wc.image)"
    $haveImage = "$(@(@($Job.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0].image)"
    $moveImage = [bool]($WithImage -and $wantImage -and $haveImage -cne $wantImage)
    # 2.1.159: the job's command too (an installation from before has the old one)
    $haveCmd = @(@(@($Job.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0].command | Where-Object { $_ }); $wantCmd = @($wc.command | Where-Object { $_ })
    $moveCmd = [bool]($wantCmd.Count -and ($haveCmd -join "`n") -cne ($wantCmd -join "`n"))
    if ($moveCmd) { $changed = @($changed) + 'command' }
    if ($moveImage) { $changed = @($changed) + 'image' }
    if (-not $changed.Count) { return $null }
    $t = $Job.properties.template | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30 -AsHashtable
    $c = @($t.containers | Where-Object { "$($_.name)" -eq 'eps' })[0]
    if (-not $c) { return $null }
    $keep = @(@($c.env) | Where-Object { $_ -and "$($_.name)" -notin $names })
    $c.env = @($keep) + @(@($wc.env) | ForEach-Object { $x = [ordered]@{}; foreach ($k in $_.Keys) { $x[$k] = $_[$k] }; $x })
    if ($moveCmd) { $c.command = @($wantCmd) }
    if ($moveImage) { $c.image = $wantImage; [void](Update-EpsIuDigestEnv -Container $c -Image $wantImage) }   # (fix round 4: IU_IMAGE_DIGEST with the image)
    @{ Template = $t; Changed = $changed; Image = $(if ($moveImage) { $wantImage } else { '' }) }
}

function Get-EpsIuImageText {
    # PURE. An image reference -> its last path part (eps-engine:2.1.124, eps-engine@sha256:...) for a log line
    param([AllowEmptyString()][string]$Image)
    "$Image" -replace '^.*/', ''
}

function Test-EpsIuJobBusy {
    <# PURE. 2.1.124: the image-update job's executions as ARM read them -> the name of one that is running now (Running /
       Processing, no end time, started within -Hours (2: the tool stops itself at 55 min) or with no start time), else ''.
       The converge never moves the job's image under a running execution. #>
    param([object[]]$Executions = @(), [datetime]$NowUtc = [datetime]::UtcNow, [int]$Hours = 2)
    foreach ($x in @($Executions | Where-Object { $_ })) {
        if ("$($x.properties.status)" -notin 'Running', 'Processing' -or "$($x.properties.endTime)".Trim()) { continue }
        $st = [datetime]::MinValue
        $has = [datetime]::TryParse("$($x.properties.startTime)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$st)
        if (-not $has -or ($NowUtc.ToUniversalTime() - $st).TotalHours -lt $Hours) { return "$(if ("$($x.name)") { $x.name } else { 'an execution' })" }
    }
    ''
}

function Test-EpsIuEngineLifecycleNone {
    <# PURE. 2.1.123 (2.1.122 security review L1): does the job (a body or as ARM read it) carry the engine identity in
       configuration.identitySettings with lifecycle None (the identity only for the platform's Key Vault reference, never
       handed to the container's code)? Identity ids compared case-insensitively (ARM may lower-case the resource group). #>
    param($Job, [Parameter(Mandatory)][string]$EngineIdentityId)
    (@(@($Job.properties.configuration.identitySettings) | Where-Object { $_ -and "$($_.identity)" -ieq $EngineIdentityId -and "$($_.lifecycle)" -ieq 'None' }).Count -gt 0)
}

function Get-EpsImageUpdateIdentityPatch {
    <# PURE. 2.1.123 (2.1.122 security review L1): the job as read -> $null when the engine identity's lifecycle is None already;
       else @{ Configuration } = the configuration AS READ with identitySettings = every other entry as read + the engine
       identity with lifecycle None - a job made before 2.1.122 (or changed by hand) gets it on the next converge. Every other
       configuration value (trigger, registries, the Key Vault REFERENCE secret) is sent back unchanged; a secret that is a value
       (not a Key Vault reference) is never read back by ARM - then @{ Refused } and nothing is sent. #>
    # 2.1.143 review B (5): -SecretValues (name -> value, from the job's listSecrets; never logged) - a secret that is a VALUE (the
    # customer trust layer's customer-trust-ca, CUSTOMER-TRUST-LAYER-1 v6 point 10) is carried over with its value, the way
    # Set-EpsCustomerTrustOnTarget does; a value secret whose value is not given = @{ Refused } as before (nothing sent)
    param([Parameter(Mandatory)]$Job, [Parameter(Mandatory)][string]$EngineIdentityId, [hashtable]$SecretValues = @{})
    if (Test-EpsIuEngineLifecycleNone -Job $Job -EngineIdentityId $EngineIdentityId) { return $null }
    $cfg = if ($Job.properties.configuration) { $Job.properties.configuration | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30 -AsHashtable } else { $null }
    if (-not $cfg) { return @{ Refused = 'its configuration could not be read' } }
    $valueSecrets = @(@($cfg.secrets) | Where-Object { $_ -and -not "$($_.keyVaultUrl)" } | ForEach-Object { "$($_.name)" })
    $unknown = @($valueSecrets | Where-Object { -not $SecretValues.ContainsKey($_) -or $null -eq $SecretValues[$_] })
    if ($unknown.Count) { return @{ Refused = "it holds a secret that is not a Key Vault reference ($($unknown -join ', ')) and its value could not be read - a configuration write would lose it" } }
    foreach ($s in @($cfg.secrets)) { if ($s -and -not "$($s.keyVaultUrl)") { $s['value'] = "$($SecretValues["$($s.name)"])" } }
    $keep = @(@($cfg.identitySettings) | Where-Object { $_ -and "$($_.identity)" -ine $EngineIdentityId })
    $cfg.identitySettings = @($keep) + @([ordered]@{ identity = $EngineIdentityId; lifecycle = 'None' })
    @{ Configuration = $cfg }
}

function Get-EpsIuRunLimitPatch {
    <# PURE. 2.1.158: the job's run limit (replicaTimeout) is not the one this version installs it with (-Want = the body it would be made with) ->
       @{ Configuration; From; To }: the configuration as read with that limit, without 'secrets' (a PATCH keeps what is there; ARM never reads a value
       back). $null = right, or not readable. The update's roll wrote it while it still moved this job (Get-EpsJobTimeoutPatch) #>
    param($Job, [Parameter(Mandatory)]$Want)
    $to = [int]"0$($Want.properties.configuration.replicaTimeout)"
    if (-not $Job -or -not $Job.properties.configuration -or $to -lt 1) { return $null }
    $from = [int]"0$($Job.properties.configuration.replicaTimeout)"; if ($from -eq $to) { return $null }
    $c = $Job.properties.configuration | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30 -AsHashtable
    $c.Remove('secrets'); $c.replicaTimeout = $to
    @{ Configuration = $c; From = $from; To = $to }
}

function Compare-EpsIuJobConfigKept {
    <# PURE. 2.1.123 review (correctness MEDIUM): the lifecycle-None PATCH sends the configuration AS READ - after it, the job as
       read back must still carry the same secrets (name, keyVaultUrl, identity), the same registries (server, identity,
       username, passwordSecretRef) and the same triggerType as before. -> the parts that differ (empty = kept). Order of the
       secrets / registries does not matter; names and URLs are compared case-insensitively. #>
    param($Before, $After)
    $cfgOf = { param($j) if ($j -and $j.properties) { $j.properties.configuration } else { $null } }
    $b = & $cfgOf $Before; $a = & $cfgOf $After
    $sec = { param($c) (@(@($c.secrets) | Where-Object { $_ } | ForEach-Object { "$($_.name)|$($_.keyVaultUrl)|$($_.identity)".ToLowerInvariant() }) | Sort-Object) -join ';' }
    $reg = { param($c) (@(@($c.registries) | Where-Object { $_ } | ForEach-Object { "$($_.server)|$($_.identity)|$($_.username)|$($_.passwordSecretRef)".ToLowerInvariant() }) | Sort-Object) -join ';' }
    $diff = [System.Collections.Generic.List[string]]::new()
    if (-not $a) { $diff.Add('configuration'); return @($diff) }
    if ((& $sec $b) -ne (& $sec $a)) { $diff.Add('secrets') }
    if ((& $reg $b) -ne (& $reg $a)) { $diff.Add('registries') }
    if ("$($b.triggerType)" -ne "$($a.triggerType)") { $diff.Add('triggerType') }
    @($diff)
}

function Get-EpsIuCodeFromImage {
    # PURE. The code version an image reference names: <repo>:<version> (the install's / updater's build) or <repo>:<version>-iu<n>
    # (the shared job's build); a digest reference or anything else = '' (the resource keeps the tag it has)
    param([AllowEmptyString()][string]$Image)
    if ("$Image" -match '@sha256:' -or "$Image" -notmatch ':([A-Za-z0-9_][A-Za-z0-9._-]{0,127})$') { return '' }
    $t = $Matches[1]
    if ($t -match '^(\d+\.\d+\.\d+(\.\d+)?)(-iu\d+)?$') { return $Matches[1] }
    ''
}

function Get-EpsIuTagPlan {
    <# PURE. Mapped resources as read (@{ Path; Name; Image; Tags }) -> @(@{ Path; Name; Tags (what to MERGE) }) - invardia-image
       = eps and invardia-code-version = the code the resource runs (from its image tag; a digest-pinned image keeps its tag;
       -Code = what a roll just put on it; a resource's own Code = what was just written to it). Only resources whose tags differ. #>
    param([object[]]$Resources = @(), [string]$Code = '')
    @(foreach ($r in @($Resources | Where-Object { $_ })) {
        $tags = @{}; if ($r.Tags) { if ($r.Tags -is [System.Collections.IDictionary]) { foreach ($k in $r.Tags.Keys) { $tags["$k"] = "$($r.Tags[$k])" } } else { foreach ($p in $r.Tags.PSObject.Properties) { $tags[$p.Name] = "$($p.Value)" } } }
        $runCode = if ($Code) { $Code } elseif ("$($r.Code)") { "$($r.Code)" } else { Get-EpsIuCodeFromImage -Image "$($r.Image)" }   # (never $code: it is -Code)
        if (-not $runCode) { $runCode = "$($tags[$script:EpsIuTag.Code])" }
        $want = [ordered]@{ $script:EpsIuTag.Image = $script:EpsIu.Component }
        if ($runCode) { $want[$script:EpsIuTag.Code] = $runCode }
        if (@($want.Keys | Where-Object { "$($tags[$_])" -cne "$($want[$_])" }).Count) { [ordered]@{ Path = "$($r.Path)"; Name = "$($r.Name)"; Tags = $want } }
    })
}

function Set-EpsIuTags {
    # One ARM tag MERGE on a resource (Microsoft.Resources/tags/default, operation Merge: only these tags change, every other
    # tag stays); the updater identity's Contributor covers it (tags/write) - no new right
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][System.Collections.IDictionary]$Tags)
    if ($script:EpsImageUpdateOff) { return }   # the test seam of the update-flow suites (their own asserts: tests\Test-EpsImageUpdate.ps1)
    [void](Invoke-EpsArm -Method PATCH -Path "$Path/providers/Microsoft.Resources/tags/default" -ApiVersion $script:EpsIu.TagApi -Body @{ operation = 'Merge'; properties = @{ tags = $Tags } } -TimeoutRetry 1)
}

function Get-EpsIuRollTags {
    <# PURE. 2.1.125 (internal's first 0.2.15 run 2026-12-13 02:00Z saw caj-eps-dbinit mid-roll on the new image with the old
       invardia-code-version -> "not-listed"): the FULL tag set a roll writes in the SAME write as the image - every tag the
       resource has now (-Existing = its tags as read just before the write: the customer's own, the sizing pin, the roll marker)
       + invardia-image = eps + invardia-code-version = -Code. -> @{ Tags; Changed } (Changed = the two tags differ from what it
       has) or $null when the image update is off (the update-flow suites' seam) or -Code is not a release version. #>
    param($Existing, [AllowEmptyString()][string]$Code)
    if ($script:EpsImageUpdateOff -or "$Code" -notmatch '^\d+\.\d+\.\d+(\.\d+)?$') { return $null }
    $tags = [ordered]@{}
    if ($Existing) { foreach ($p in @(if ($Existing -is [System.Collections.IDictionary]) { $Existing.Keys } else { $Existing.PSObject.Properties.Name })) { $tags["$p"] = "$(if ($Existing -is [System.Collections.IDictionary]) { $Existing[$p] } else { $Existing.$p })" } }
    $changed = ("$($tags[$script:EpsIuTag.Image])" -cne $script:EpsIu.Component) -or ("$($tags[$script:EpsIuTag.Code])" -cne "$Code")
    $tags[$script:EpsIuTag.Image] = $script:EpsIu.Component; $tags[$script:EpsIuTag.Code] = "$Code"
    @{ Tags = $tags; Changed = $changed }
}

function Test-EpsIuRollTagsRead {
    <# PURE. 2.1.125: the resource as read back carries invardia-image = eps and invardia-code-version = -Code (the roll's read
       back of both together with the image). #>
    param($Resource, [Parameter(Mandatory)][string]$Code)
    $t = if ($Resource) { $Resource.tags } else { $null }
    if (-not $t) { return $false }
    $g = { param($k) if ($t -is [System.Collections.IDictionary]) { "$($t[$k])" } else { "$($t.$k)" } }
    ((& $g $script:EpsIuTag.Image) -ceq $script:EpsIu.Component) -and ((& $g $script:EpsIuTag.Code) -ceq $Code)
}

function Set-EpsIuUpdaterPhase {
    <# The updater's mid-roll marker for the shared job (invardia-updater-phase on the update job: rolling while a code update
       moves images, idle after) - the shared job never builds or swaps while it says rolling. Never throws: @{ Ok; Line }
       2.1.138 (the tool's 0.2.21 contract; SI's Set-SIImageUpdatePhase): rolling carries its time, 'rolling|<UTC time>' - the tool counts a
       mark older than 6 hours as left behind by a dead update and goes ahead, so a long update writes it again (Update-EpsIuUpdaterMark).
       'rolling' is READ BACK: Ok only when the mark is really there. Written ONCE, with one time; a busy resource (409) or any other failed
       write is waited out (10, 20, 30 s), and the SAME value is read back several times - Azure can show a tag some seconds late (as PIM's
       Set-PimIuResourceTags). Written = the write was accepted, also when it did not read back. #>
    param([Parameter(Mandatory)][string]$JobPath, [Parameter(Mandatory)][ValidateSet('rolling', 'idle')][string]$Phase, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($script:EpsImageUpdateOff) { return @{ Ok = $true; Line = '' } }   # the test seam (as $script:EpsRingEnvConvergeOff)
    $script:EpsIuMark = $null; $written = $false
    $val = if ($Phase -eq 'rolling') { "rolling|$($NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture))Z" } else { $Phase }
    try {
        $waits = @(10, 20, 30); $at = 0
        while (-not $written) {
            try { Set-EpsIuTags -Path $JobPath -Tags @{ $script:EpsIuTag.Phase = $val }; $written = $true }
            catch { if ($at -ge $waits.Count) { throw }; & $script:EpsIuMarkSleep $waits[$at]; $at++ }
        }
        if ($Phase -eq 'rolling') {
            $back = ''
            foreach ($rb in 0, 2, 3, 5, 10) {
                if ($rb) { & $script:EpsIuMarkSleep $rb }
                $back = try { "$((Invoke-EpsArm -Path $JobPath -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1).tags.$($script:EpsIuTag.Phase))" } catch { '(not read)' }
                if ($back -ceq $val) { break }
            }
            if ($back -cne $val) { return @{ Ok = $false; Written = $true; Line = "WARNING image update: the update job's marker 'rolling' does not read back ('$back')" } }
            $script:EpsIuMark = @{ Path = $JobPath; AtUtc = $NowUtc }
        }
        @{ Ok = $true; Line = "image update: the update job says '$Phase' to the shared image-update job" }
    }
    catch { @{ Ok = $false; Written = $written; Line = "WARNING image update: the update job's marker '$Phase' could not be written ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
}

$script:EpsIuMark = $null   # the rolling mark this run holds: @{ Path; AtUtc } (Set-EpsIuUpdaterPhase), $null = none
$script:EpsIuMarkSleep = { param($s) Start-Sleep -Seconds $s }   # between the tries and the read-backs of the mark (a seam)

function Update-EpsIuUpdaterMark {
    <# 2.1.138: the rolling mark this run holds, written again with the time of now - at most every -MinMinutes, from every step of the roll
       and every long wait (Invoke-EpsWaitBeat), so a long update never looks left behind. A write that fails changes nothing (the next one
       tries again). $true = written. Never throws. #>
    param([int]$MinMinutes = 10, [datetime]$NowUtc = [datetime]::UtcNow)
    $h = $script:EpsIuMark
    if (-not $h -or ($NowUtc - [datetime]$h.AtUtc).TotalMinutes -lt $MinMinutes) { return $false }
    if ($h.TriedUtc -and [Math]::Abs(($NowUtc - [datetime]$h.TriedUtc).TotalSeconds) -lt 60) { return $false }   # a failed try: at most once a minute
    $was = $h.AtUtc; $h.AtUtc = $NowUtc   # first: the write below may itself wait (Invoke-EpsWaitBeat) - never a second write inside it
    try { Set-EpsIuTags -Path $h.Path -Tags @{ $script:EpsIuTag.Phase = "rolling|$($NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture))Z" }; $true } catch { $h.AtUtc = $was; $h.TriedUtc = [datetime]::UtcNow; $false }   # the time this try ENDED
}

function Enter-EpsIuRoll {
    <# 2.1.138 (SI's Enter-SIUpdaterImageWrites): the rolling mark before a code update moves any image. @{ Ok; Line }.
       The mark is there = Ok. It cannot be set or read back = what is TRUE decides, so an update is never held for good by it (the same
       updater must be able to bring the fix): an image-update run is running now = not Ok, the caller moves NOTHING and the next try goes on
       once that run has ended (the tool ends itself at 55 min); none is running, the job is not at this install, or that cannot be read =
       Ok with a WARNING (the final read-back of the update rolls anything that is not on its version again). Never throws. #>
    # -RunSeenHours (New-EpsRollGuard): run name -> hours since it was first seen here. A run Azure names without a start time counts as
    # running for at most 2 hours (as one with a start time, Test-EpsIuJobBusy), so it never holds an update for good either
    param([Parameter(Mandatory)][string]$JobPath, [Parameter(Mandatory)][string]$ImageJobPath, [scriptblock]$RunSeenHours)
    $r = Set-EpsIuUpdaterPhase -JobPath $JobPath -Phase 'rolling'
    if ($r.Ok) { return $r }
    $there = $true; try { $there = [bool](Invoke-EpsArm -Path $ImageJobPath -ApiVersion $script:EpsApi.acajob -AllowNotFound -TimeoutRetry 1) } catch { }
    if (-not $there) { return @{ Ok = $true; Line = 'image update: the shared image-update job is not at this install - no marker needed' } }
    $busy = $null
    foreach ($w in 0, 5, 10) {
        if ($w) { & $script:EpsIuMarkSleep $w }
        try { $runs = @(Get-EpsIuArmAll -Path "$ImageJobPath/executions" -ApiVersion $script:EpsApi.acajob); $busy = "$(Test-EpsIuJobBusy -Executions $runs)"; break } catch { $busy = $null }
    }
    while ($busy -and $RunSeenHours) {
        $x = @($runs | Where-Object { "$($_.name)" -eq $busy })[0]
        if (-not $x -or "$($x.properties.startTime)".Trim()) { break }
        $h = try { [double](& $RunSeenHours $busy) } catch { 0 }
        if ($h -lt 2) { break }
        $runs = @($runs | Where-Object { "$($_.name)" -ne $busy }); $busy = "$(Test-EpsIuJobBusy -Executions $runs)"
    }
    if ($busy) { return @{ Ok = $false; Line = "$($r.Line) - and an image update runs now ($busy)" } }
    # accepted by Azure, only not shown yet: kept fresh as usual; never accepted: tried again at the next refresh
    $script:EpsIuMark = @{ Path = $JobPath; AtUtc = $(if ($r.Written) { [datetime]::UtcNow } else { [datetime]::UtcNow.AddDays(-1) }) }
    @{ Ok = $true; Line = "$($r.Line) - $(if ($null -eq $busy) { 'whether an image update runs now could not be read' } else { 'no image update runs now' }), so the update goes on without it" }
}

function Get-EpsIuArmAll {
    # Every item of an ARM list, following nextLink - a local copy of EPS-UpdateApply's Get-EpsArmAll (the installer does not load
    # that file). 2.1.123 LIVE BUG (internal 2026-12-12): ARM pages Container Apps jobs; the one-page read missed caj-eps-tgtreports
    # (no invardia-image tags, not in the image map) and the shared job failed every run. Throws when a page fails or the list does
    # not end - an incomplete list never drives the converge.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ApiVersion)
    $out = [System.Collections.Generic.List[object]]::new(); $p = $Path; $pages = 0
    while ($p) {
        if (++$pages -gt 50) { throw "the list $Path did not end after 50 pages" }
        $b = Invoke-EpsArm -Path $p -ApiVersion $ApiVersion -TimeoutRetry 1
        foreach ($x in @($b.value)) { if ($x) { $out.Add($x) } }
        $nl = "$($b.nextLink)".Trim()   # 2.1.123 review: only ARM itself - a nextLink to any other host THROWS (never followed, never read as the end)
        $p = if (-not $nl) { $null } elseif ($nl -match '^https://management\.azure\.com/') { [regex]::Replace($nl, '([?&])api-version=[^&]*&?', '$1').TrimEnd('?', '&') } else { throw "the list $($Path) gave a next page on another host - refused" }
    }
    @($out)
}

function Get-EpsIuFacts {
    <# What the converge reads (the install and the updater alike - EPS-UpdateApply is not loaded by the installer): the names,
       the update job, the engine identity, the registry's network setting, every job of the product and the web app. Reads only. #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SelfKey)
    $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
    $selfName = Get-EpsAcaJobResourceName -Names $n -Key $SelfKey
    $self = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$selfName" -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1
    $m = Invoke-EpsArm -Path "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n.EngineIdentity)" -ApiVersion $script:EpsApi.mi -AllowNotFound -TimeoutRetry 1
    $acr = Invoke-EpsArm -Path "$rg/providers/Microsoft.ContainerRegistry/registries/$($n.Registry)" -ApiVersion $script:EpsApi.acr -TimeoutRetry 1
    $jobs = @(@(Get-EpsIuArmAll -Path "$rg/providers/Microsoft.App/jobs" -ApiVersion $script:EpsApi.acajob) | Where-Object {   # every page (2.1.123)
        $_ -and "$($_.tags.product)" -eq 'EntraPolicySuite' -and @($_.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' }).Count })
    $web = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/containerApps/$($n.WebApp)" -ApiVersion $script:EpsApi.aca -AllowNotFound -TimeoutRetry 1
    @{ Names = $n; Self = $self; SelfName = $selfName; Location = "$($self.location)"; Identities = @{ EngineIdentity = $(if ($m) { @{ Id = "$($m.id)"; ClientId = "$($m.properties.clientId)" } }) }
       PrivateRegistry = ("$($acr.properties.publicNetworkAccess)" -eq 'Disabled'); Jobs = $jobs; Web = $web }
}

$script:EpsIuFallbackTag = 'eps-iu-fallback'   # 2.1.155 review A: the updater's record of its own fallbacks "<count>|<digest written>|<released image>"
function Get-EpsIuFallbackMark {
    # PURE. 2.1.155 review A: the job's eps-iu-fallback tag -> @{ Count; Digest; Released } (an absent or odd tag = all empty, Count 0)
    param($Job)
    $tv = if ($Job.tags -is [System.Collections.IDictionary]) { "$($Job.tags[$script:EpsIuFallbackTag])" } elseif ($Job.tags) { "$($Job.tags.$($script:EpsIuFallbackTag))" } else { '' }
    if ($tv -match '^(\d{1,3})\|([^|]+)\|([^|]+)$') { return @{ Count = [int]$Matches[1]; Digest = $Matches[2]; Released = $Matches[3] } }
    @{ Count = 0; Digest = ''; Released = '' }
}
$script:EpsIuSelfTag = 'invardia-iu-self'   # 1.1.0: the job's own swap record "<seq>|<state>|<time>[|<base repo>|<build time>]"
function Test-EpsIuSelfFallback {
    <# PURE. 1.1.0 (IMAGE-JOB-SELF-SWAP-1; DESIGN-NOTE §4 item 13 "the fallback is the product's updater"): must the updater put the
       image-update job back on the released image? Only when its template image is NOT the released one AND (its invardia-iu-self
       record says 'broken', OR its last 3 executions since the change all failed - Failed / Degraded). The change = the record's
       time, else the job's last modification. -Job = the job as read; -Executions = its executions; -Released = the released image
       (the running code: the update job's image). -> @{ Due; Why } #>
    param($Job, [object[]]$Executions = @(), [AllowEmptyString()][string]$Released = '')
    $img = "$(@(@($Job.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0].image)"
    if (-not "$Released" -or -not $img -or $img -ceq "$Released") { return @{ Due = $false; Why = 'on the released image' } }
    $ru = "$Released" -replace '@sha256:[0-9a-f]{64}$', '' -replace ':[^:/]+$', ''; $iu = $img -replace '@sha256:[0-9a-f]{64}$', '' -replace ':[^:/]+$', ''
    $rd = if ("$Released" -match '@(sha256:[0-9a-f]{64})$') { $Matches[1] } else { '' }; $id = if ($img -match '@(sha256:[0-9a-f]{64})$') { $Matches[1] } else { '' }
    if ($rd -and $rd -ceq $id -and $ru -ceq $iu) { return @{ Due = $false; Why = 'on the released image' } }
    $tv = if ($Job.tags -is [System.Collections.IDictionary]) { "$($Job.tags[$script:EpsIuSelfTag])" } elseif ($Job.tags) { "$($Job.tags.$($script:EpsIuSelfTag))" } else { '' }
    $st = ''; $at = [datetime]::MinValue; $atOk = $false
    if ($tv -match '^(\d{1,18})\|([a-z]+)\|([^|]+)') { $st = $Matches[2]; $atOk = [datetime]::TryParse($Matches[3], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$at) }
    if ($st -eq 'broken') { return @{ Due = $true; Why = "its own image update marked it broken ($($script:EpsIuSelfTag) $tv)" } }
    if (-not $atOk) { $atOk = [datetime]::TryParse("$($Job.systemData.lastModifiedAt)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$at) }
    if (-not $atOk) { return @{ Due = $false; Why = 'the time of its last change could not be read' } }
    $since = @($(foreach ($x in @($Executions | Where-Object { $_ })) {
        $t0 = [datetime]::MinValue
        if ([datetime]::TryParse("$($x.properties.startTime)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$t0) -and $t0 -ge $at) { [pscustomobject]@{ At = $t0; Status = "$($x.properties.status)" } }
    }) | Sort-Object At -Descending | Select-Object -First 3)
    if ($since.Count -eq 3 -and -not @($since | Where-Object { $_.Status -notin 'Failed', 'Degraded' }).Count) { return @{ Due = $true; Why = "its last 3 executions since its image changed ($($at.ToString('u'))) all failed" } }
    @{ Due = $false; Why = 'not broken, and not 3 failed executions in a row since its image changed' }
}

function Test-EpsIuJobBehind {
    <# PURE. 2.1.157 (Invardia 2026-12-19): does the image-update job run OLDER code than this install? After it swapped itself its image is a
       digest, which names no version: its invardia-code-version tag counts then. -Job = the image-update job, -SelfJob = the update job (the
       running code), both as read. Only a clearly older version is behind: the same, a newer or an unknown one never is, so the job is
       never put back. -> @{ Behind; JobCode; Code } #>
    param($Job, $SelfJob)
    $codeOf = { param($j) if (-not $j) { return '' }
        $c = Get-EpsIuCodeFromImage -Image "$(@(@($j.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0].image)"
        if (-not $c -and $j.tags) { $c = if ($j.tags -is [System.Collections.IDictionary]) { "$($j.tags[$script:EpsIuTag.Code])" } else { "$($j.tags.$($script:EpsIuTag.Code))" } }
        if ("$c" -match '^\d+\.\d+\.\d+(\.\d+)?$') { "$c" } else { '' } }
    $jobCode = & $codeOf $Job; $runs = & $codeOf $SelfJob
    @{ Behind = [bool]($jobCode -and $runs -and [version]$jobCode -lt [version]$runs); JobCode = $jobCode; Code = $runs }
}

function Get-EpsIuStuckPhase {
    <# PURE. 2.1.158 (Invardia 2026-12-19): the image-update job's tag invardia-iu-phase says which step of its own image update it is in. The
       same step and the same sequence (invardia-iu-seq) for more than 24 hours = the tool never finished: one WARNING line per run of the
       updater - no mail, no repair. 2.1.159: the step "proving" has no upper limit of its own (tool 1.2.5: one group can wait while another starts its
       own 30 hours), so its age says nothing. While it waits the job ends a run every 15 minutes; it is stuck when none has ended well for more
       than 2 hours (-AnsweredUtc = the last one that did, or that runs now). Only where that time is not known its age counts, from 72 hours. -Seen = the stored first-seen mark (JSON { phase; seq; sinceUtc }) or empty.
       -> @{ Mark (the JSON to store, '' = none); Line (the warning, '' = none) } #>
    param([AllowEmptyString()][AllowNull()][string]$Phase, [AllowEmptyString()][AllowNull()][string]$Seq, [AllowEmptyString()][AllowNull()][string]$Seen, [datetime]$NowUtc = [datetime]::UtcNow, $AnsweredUtc = $null)
    $ph = "$Phase".Trim(); $sq = "$Seq".Trim()
    if ($ph -in '', 'done') { return @{ Mark = ''; Line = '' } }
    $now = $NowUtc.ToUniversalTime(); $since = $null
    try {
        # (the text as written: ConvertFrom-Json would turn the time into a local one; assigned directly: an if statement's value is unrolled)
        $m = $null; if ("$Seen".Trim()) { $m = [System.Text.Json.Nodes.JsonNode]::Parse("$Seen") }
        if ($null -ne $m -and "$($m['phase'])" -ceq $ph -and "$($m['seq'])" -ceq $sq) {
            $t0 = [datetime]::ParseExact("$($m['sinceUtc'])", "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')
            if ($t0 -le $now) { $since = $t0 }
        }
    } catch { $since = $null }
    if (-not $since) { $since = $now }
    $line = ''
    $most = if ($ph -eq 'proving') { 72 } else { 24 }
    if ($ph -eq 'proving' -and $AnsweredUtc -is [datetime]) {
        $an = ([datetime]$AnsweredUtc).ToUniversalTime()
        if (($now - $an).TotalHours -gt 2) { $line = "WARNING image update: $($script:EpsIu.Job) has not answered since $($an.ToString('yyyy-MM-dd HH:mm'))Z. It is checking a new image and should run every 15 minutes until it is done. Nothing is changed by this check; look at the job's last runs." }
    }
    elseif (($now - $since).TotalHours -gt $most) { $line = "WARNING image update: $($script:EpsIu.Job) has been at the same step ('$ph'$(if ($sq) { ", update $sq" })) since $($since.ToString('yyyy-MM-dd HH:mm'))Z, more than $most hours. Its own image update did not finish. Nothing is changed by this check; look at the job's last runs." }
    @{ Mark = ([ordered]@{ phase = $ph; seq = $sq; sinceUtc = $since.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } | ConvertTo-Json -Compress); Line = $line }
}

$script:EpsIuPhaseSeenName = 'image-update.phase-seen'   # eps.UplinkState: not a tag on the job - the tool writes its own tags and expects to be alone there
function Invoke-EpsIuStuckPhaseCheck {
    # 2.1.158: Get-EpsIuStuckPhase with the stored mark (read, and written only when it changed). -Converge = Invoke-EpsImageUpdateConverge's
    # answer; one that did not read the job says nothing and leaves the mark. -> the warning line or ''. Never throws
    param([Parameter(Mandatory)][string]$ConnectionString, $Converge, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $Converge -or $null -eq $Converge.Phase) { return '' }
    try {
        $seen = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsIuPhaseSeenName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')"
        $d = Get-EpsIuStuckPhase -Phase "$($Converge.Phase)" -Seq "$($Converge.Seq)" -Seen $seen -NowUtc $NowUtc -AnsweredUtc $Converge.AnsweredUtc
        if ("$($d.Mark)" -cne $seen) { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsIuPhaseSeenName; v = "$($d.Mark)" } -Query 'MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);' | Out-Null }
        "$($d.Line)"
    } catch { "WARNING image update: how long $($script:EpsIu.Job) has been at its step could not be checked ($((("$($_.Exception.Message)") -split "`n")[0]))" }
}

function Resolve-EpsIuImageDigest {
    <# 1.1.0 fallback: the image reference BY DIGEST (<login server>/<repo>@sha256:<hex>). A digest reference is returned as it is; a
       tag is resolved through the registry's data plane (the manifest's Docker-Content-Digest), as the caller's identity (the
       updater's AcrPull / Contributor - no new right). '' when it cannot be resolved. Never throws. #>
    param([AllowEmptyString()][string]$Image, [string]$TenantId)
    if ("$Image" -cmatch '^[a-z0-9.-]+/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$') { return "$Image" }
    if ("$Image" -notmatch '^([a-z0-9.-]+)/([a-z0-9._/-]+):([A-Za-z0-9_][A-Za-z0-9._-]{0,127})$') { return '' }
    $ls = $Matches[1]; $repo = $Matches[2]; $tag = $Matches[3]
    try {
        if (-not (Get-Command Get-EpsAcrDataToken -ErrorAction SilentlyContinue)) { return '' }
        $tok = Get-EpsAcrDataToken -LoginServer $ls -TenantId $TenantId -Repo $repo -Actions 'pull'
        $acc = if ($script:EpsManifestAccept) { $script:EpsManifestAccept } else { 'application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' }
        $r = & $script:EpsHttp 'GET' "https://$ls/v2/$repo/manifests/$tag" @{ Authorization = "Bearer $tok"; Accept = $acc } $null
        if ([int]$r.Status -ne 200 -or -not $r.Headers) { return '' }
        $d = ''; foreach ($k in @($r.Headers.Keys)) { if ([string]::Equals("$k", 'Docker-Content-Digest', [StringComparison]::OrdinalIgnoreCase)) { $d = "$(@($r.Headers[$k])[0])".Trim() } }
        if ($d -cnotmatch '^sha256:[0-9a-f]{64}$') { return '' }
        "$ls/$repo@$d"
    } catch { '' }
}

function Invoke-EpsImageUpdateConverge {
    <#
      SHARED-IMAGE-JOB-MERGE-1 (c) + (b): as the caller's token provider (the install: the person; the updater: its own identity -
      Contributor on the resource group, the right it already holds). Makes the job caj-eps-image-patch when it is missing (PUT
      at 2025-01-01, read back), keeps its IU_* settings (IU_STAGE = -Stage, the updater's effective ring; the map of the jobs the
      install has) - a template PATCH of the env only -, sets invardia-image / invardia-code-version on every mapped job and the
      web app, and the update job's marker idle. A Community install without its user's yes gets no job (one there is removed).
      2.1.124: the same template PATCH moves the job's container 'eps' image to the update job's image as read (the running
      code), read back (equal = no write; a running execution of the job = left for the next run). Called also at the end of a
      successful update (Invoke-EpsUpdateApply), so the job never waits for the next run that installs nothing.
      Never throws: @{ State (ok | converged | off | busy | error); Lines; ImageOk }. 2.1.145: busy = an execution of the job runs, so
      its image was NOT moved (never 'ok'); ImageOk = the job, as last read, is on the wanted image - or is not at this install
      (an error beside it, e.g. a tag, leaves ImageOk true): what the roll waits for before the update job moves itself.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [AllowEmptyString()][string]$Stage = '', [string]$SelfKey = 'caj-eps-update', [switch]$NoPhase, [string]$Image = '')
    if ($script:EpsImageUpdateOff) { return @{ State = 'ok'; Lines = @() } }   # the test seam (as $script:EpsRingEnvConvergeOff)
    $lines = [System.Collections.Generic.List[string]]::new(); $state = 'ok'; $back = $null; $jp = ''; $bh = @{ Behind = $false }
    $imageArg = "$Image"   # 2.1.155: the -Image the CALLER gave - $image below is the SAME variable (PowerShell names are case-insensitive) and is always set
    try {
        $f = Get-EpsIuFacts -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SelfKey $SelfKey
        $n = $f.Names; $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        $selfEnv = Get-EpsIuJobEnv -Job $f.Self
        $jp = "$rg/providers/Microsoft.App/jobs/$($script:EpsIu.Job)"
        $cur = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -AllowNotFound -TimeoutRetry 1
        if (-not (Test-EpsImageUpdateWanted -Edition $selfEnv['EPS_INSTALL_EDITION'] -ConnectInvardia $selfEnv['EPS_CONNECT_INVARDIA'])) {
            if ($cur) { [void](Invoke-EpsArm -Method DELETE -Path $jp -ApiVersion $script:EpsApi.acajob -AllowNotFound); $lines.Add("image update: $($script:EpsIu.Job) removed - this Community install did not say yes to Invardia (it sends nothing to Invardia)") }
            else { $lines.Add('image update: not set up - this Community install did not say yes to Invardia; it takes Microsoft''s newest image with its next code update') }
            return @{ State = 'off'; Lines = @($lines); ImageOk = $true }
        }
        $stg = if ($Stage -in 'ring0', 'ring1', 'ring2', 'ring3') { $Stage } elseif ($cur) { "$((Get-EpsIuJobEnv -Job $cur)['IU_STAGE'])" } else { '' }
        if ($stg -notin 'ring0', 'ring1', 'ring2', 'ring3') { $stg = ConvertTo-EpsIuStage $selfEnv['EPS_RING'] }
        $upd = Invoke-EpsArm -Path "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n.UpdaterIdentity)" -ApiVersion $script:EpsApi.mi -AllowNotFound -TimeoutRetry 1
        $eng = $f.Identities.EngineIdentity
        if (-not $upd -or -not "$($eng.Id)") { return @{ State = 'error'; Lines = @("WARNING image update: $(if (-not $upd) { $n.UpdaterIdentity } else { $n.EngineIdentity }) could not be read - $($script:EpsIu.Job) is left as it is") } }
        # 2.1.145 (DEPLOY-3, Invardia 2026-12-17): the update's roll calls this BEFORE the update job moves itself and passes the
        # release image (-Image); without it the job follows the update job's image as read (the running code)
        $image = if ("$Image") { "$Image" } else { "$(@(@($f.Self.properties.template.containers) | Where-Object { "$($_.name)" -eq 'eps' })[0].image)" }
        $present =@(@($f.Jobs) | ForEach-Object { "$($_.name)" }) + @(if ($f.Web) { "$($n.WebApp)" })
        $want = Get-EpsImageUpdateJobBody -Names $n -SubscriptionId $SubscriptionId -Location "$($f.Location)" -EnvironmentId "$($f.Self.properties.environmentId)" -Image $image `
            -EngineIdentityId "$($eng.Id)" -UpdaterIdentityId "$($upd.id)" -UpdaterClientId "$($upd.properties.clientId)" -Stage $stg -Channel (Get-EpsIuChannel $selfEnv['EPS_INSTALL_EDITION']) `
            -PrivateRegistry:([bool]$f.PrivateRegistry) -Present $present
        if (-not $cur) {
            [void](Invoke-EpsArm -Method PUT -Path $jp -ApiVersion $script:EpsApi.acajob -Body $want.Body -TimeoutRetry 1)
            $back = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -AllowNotFound -TimeoutRetry 1
            $be = if ($back) { Get-EpsIuJobEnv -Job $back } else { @{} }
            # 2.1.123 (2.1.122 security review L1): the read back includes the engine identity's lifecycle None
            if (-not $back -or "$($be['IU_STAGE'])" -ne $stg -or "$($be['IU_REPORT'])" -cne 'off' -or "$($be['IU_INSTALL_KEY'])" -ne "@$($script:EpsIu.SecretName)" -or -not (Test-EpsIuEngineLifecycleNone -Job $back -EngineIdentityId "$($eng.Id)")) { $state = 'error'; $lines.Add("WARNING image update: $($script:EpsIu.Job) was made but does not read back as written - the next run tries again") }
            else { $state = 'converged'; $lines.Add("image update: $($script:EpsIu.Job) made (Invardia's shared image-update job $(Get-EpsImageUpdateToolVersion), every 15 min, $stg, as $($n.UpdaterIdentity)) - read back") }
        } else {
            # 2.1.124 (found live on internal 2026-12-13): the job also runs the code the install runs - its container 'eps' image
            # goes to the update job's image EXACTLY as read ($image), in the SAME template PATCH as the env (the configuration
            # with the Key Vault reference is never sent). Equal = no write. Never under a running execution of the job.
            # 1.1.0 (IMAGE-JOB-SELF-SWAP-1, DESIGN-NOTE §4 item 13): the shared job now moves its OWN image (swapped last, its catch-up,
            # its self-rollback). The updater points it at an image only (a) at a code update's roll (-Image: the released image,
            # IMAGE-NO-VERSION-1 pt 7), or (b) as the FALLBACK: its image is not the released one AND (invardia-iu-self says broken OR
            # its last 3 executions since the change failed) - then the released image is written back BY DIGEST, read back, logged.
            # Otherwise its image is left to the tool (only its settings are kept). Never under a running execution.
            $fb = $null; $fbImage = ''; $fbStop = ''; $fbRel = "$image"; $fbCount = 0
            $curImg = "$(@(@($cur.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0].image)"
            # 2.1.155 review A: the updater's own record of its fallbacks on the job (tag eps-iu-fallback "<count>|<digest>|<released image>")
            $fbMark = Get-EpsIuFallbackMark -Job $cur
            # review A (1): the job already runs the released image by the digest the last fallback resolved = nothing to check (no line, no registry call)
            $fbSame = [bool]($fbMark.Released -and $fbMark.Released -ceq $fbRel -and $fbMark.Digest -and $fbMark.Digest -ceq $curImg)
            if (-not $imageArg -and $curImg -cne $image -and -not $fbSame) {
                # 2.1.155: assigned INSIDE the try - "$x = try { @() }" leaves $x $null (an empty list unrolls to nothing), which read as "could not be read"
                $fbEx = $null; try { $fbEx = @(Get-EpsIuArmAll -Path "$jp/executions" -ApiVersion $script:EpsApi.acajob) } catch { $fbEx = $null }
                $fb = if ($null -ne $fbEx) { Test-EpsIuSelfFallback -Job $cur -Executions $fbEx -Released $image } else { @{ Due = $false; Why = 'its executions could not be read' } }
                $fbCount = if ($fbMark.Released -ceq $fbRel) { [int]$fbMark.Count } else { 0 }
                if ($fb.Due -and $fbCount -ge 2) {
                    # review A (2): 2 fallbacks to the same released image did not hold - stop (no third write) and say it once (the caller alerts)
                    $state = 'error'
                    $fbStop = "The image update job keeps failing on its own newer image although the released image was put back twice. It is left as it is and not put back again for this version. Invardia support checks it."
                    $lines.Add("WARNING image update: FALLBACK stopped - $fbStop ($($fb.Why); $($script:EpsIuFallbackTag) $($fbMark.Count))")
                } elseif ($fb.Due) {
                    $fbImage = Resolve-EpsIuImageDigest -Image $image -TenantId $TenantId
                    if ($fbImage -and $fbImage -ceq $curImg) {
                        # review A (1): the released image resolves to the digest the job already runs - no fallback, no line; remembered (no registry call next run)
                        $fbImage = ''; $fb = @{ Due = $false; Why = 'on the released image (by digest)' }
                        try { Set-EpsIuTags -Path $jp -Tags @{ $script:EpsIuFallbackTag = "$($fbCount)|$curImg|$fbRel" } } catch { }
                    } elseif ($fbImage) {
                        $want = Get-EpsImageUpdateJobBody -Names $n -SubscriptionId $SubscriptionId -Location "$($f.Location)" -EnvironmentId "$($f.Self.properties.environmentId)" -Image $fbImage `
                            -EngineIdentityId "$($eng.Id)" -UpdaterIdentityId "$($upd.id)" -UpdaterClientId "$($upd.properties.clientId)" -Stage $stg -Channel (Get-EpsIuChannel $selfEnv['EPS_INSTALL_EDITION']) `
                            -PrivateRegistry:([bool]$f.PrivateRegistry) -Present $present
                        $lines.Add("image update: FALLBACK - $($script:EpsIu.Job) is not on the released image and $($fb.Why) - the released image $(Get-EpsIuImageText $fbImage) is written back by digest")
                        $image = $fbImage
                    } else { $state = 'error'; $lines.Add("WARNING image update: FALLBACK due for $($script:EpsIu.Job) ($($fb.Why)), but the released image $(Get-EpsIuImageText $image) could not be resolved to its digest - left as it is; the next run tries again") }
                }
            }
            # 2.1.157: outside a roll the job's image is the tool's own - but not when it runs OLDER code than this install (it swapped itself while
            # its version tag was still the old one): then the released image is written, as a roll does. The limits are the put-back's: never
            # under a running execution (below), never to an older version, never after the put-back was stopped
            $bh = @{ Behind = $false; JobCode = ''; Code = '' }
            if (-not $imageArg -and -not $fbImage -and -not $fbStop) { $bh = Test-EpsIuJobBehind -Job $cur -SelfJob $f.Self }
            # never while the tool is in the middle of a swap, its proof or its roll back: it would put the job on an image that is not proven yet
            $iuPh = if (-not $cur.tags) { '' } elseif ($cur.tags -is [System.Collections.IDictionary]) { "$($cur.tags['invardia-iu-phase'])" } else { "$($cur.tags.'invardia-iu-phase')" }
            if ($bh.Behind -and $iuPh -notin '', 'done') { $bh.Behind = $false; $lines.Add("image update: $($script:EpsIu.Job) runs older code ($($bh.JobCode)) than this install ($($bh.Code)), but it is in the middle of its own image update ($iuPh) - the next run moves it") }
            if ($bh.Behind) { $lines.Add("image update: $($script:EpsIu.Job) runs older code ($($bh.JobCode)) than this install ($($bh.Code)) - the released image $(Get-EpsIuImageText $image) goes to it") }
            $moveImage = [bool]$imageArg -or [bool]$fbImage -or [bool]$bh.Behind
            $p = if ($moveImage) { Get-EpsImageUpdateEnvPatch -Job $cur -Want $want.Body -WithImage } else { Get-EpsImageUpdateEnvPatch -Job $cur -Want $want.Body }
            if ($p -and $p.Image) {
                $busy = try { Test-EpsIuJobBusy -Executions @(Get-EpsIuArmAll -Path "$jp/executions" -ApiVersion $script:EpsApi.acajob) } catch { $null }
                if ($null -eq $busy -or "$busy") {
                    if ($null -eq $busy) { $state = 'error'; $lines.Add("WARNING image update: $($script:EpsIu.Job)'s executions could not be read - its image is left on $(Get-EpsIuImageText "$(@(@($cur.properties.template.containers) | Where-Object { "$($_.name)" -eq 'eps' })[0].image)"); the next run moves it") }
                    else { $state = 'busy'; $lines.Add("image update: the image-update job is running ($busy) - the next run moves its image") }
                    $p = Get-EpsImageUpdateEnvPatch -Job $cur -Want $want.Body   # the env only (as before 2.1.124)
                }
            }
            if ($p) {
                [void](Invoke-EpsArm -Method PATCH -Path $jp -ApiVersion $script:EpsApi.acajob -Body @{ properties = @{ template = $p.Template } } -TimeoutRetry 1)
                $back = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1
                $envNames = @($p.Changed | Where-Object { $_ -ne 'image' })
                $backImage = "$(@(@($back.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0].image)"
                if ($envNames.Count) {
                    if (Get-EpsImageUpdateEnvPatch -Job $back -Want $want.Body) { $state = 'error'; $lines.Add("WARNING image update: $($script:EpsIu.Job)'s settings ($($envNames -join ', ')) were written but do not read back - the next run tries again") }
                    else { if ($state -notin 'error', 'busy') { $state = 'converged' }; $lines.Add("image update: $($script:EpsIu.Job)'s settings $($envNames -join ', ') put right ($stg) - read back") }   # 2.1.125 review: never hides an earlier error (an unreadable executions list)
                }
                if ($p.Image) {
                    # the read back: the job's image EQUALS the running code's image (the update job's, as read) - nothing else counts
                    if ($backImage -cne $image) { $state = 'error'; $lines.Add("WARNING image update: $($script:EpsIu.Job)'s image was written but reads back $(if ($backImage) { Get-EpsIuImageText $backImage } else { 'nothing' }), not $(Get-EpsIuImageText $image) - the next run tries again") }
                    else {
                        if ($state -ne 'error') { $state = 'converged' }; $lines.Add("image update: $($script:EpsIu.Job)'s image moved to $(Get-EpsIuImageText $image) ($(if ($fbImage) { 'FALLBACK: the released image, by digest' } else { 'the running code' })) - read back")
                        # 2.1.155 review A (2): count the fallbacks to this released image (a third one is never written - see $fbStop)
                        if ($fbImage) { try { Set-EpsIuTags -Path $jp -Tags @{ $script:EpsIuFallbackTag = "$($fbCount + 1)|$fbImage|$fbRel" } } catch { $lines.Add("WARNING image update: the fallback record on $($script:EpsIu.Job) could not be written ($((("$($_.Exception.Message)") -split "`n")[0]))") } }
                    }
                }
            } else { $lines.Add("image update: $($script:EpsIu.Job) as set ($stg)") }
            # 2.1.123 (2.1.122 security review L1): the engine identity is on the job ONLY for the Key Vault reference - lifecycle
            # None. A job made without it gets it by ONE configuration PATCH (the configuration as read, identitySettings put
            # right), read back. No new right: the job write the converge already makes.
            $cfgNow = if ($p) { $back } else { $cur }   # the job as last read (after the env PATCH: its read back)
            # 2.1.143 review B (5): a job that holds a VALUE secret (the customer trust layer) gets its values from listSecrets first
            $ivals = @{}
            if (-not (Test-EpsIuEngineLifecycleNone -Job $cfgNow -EngineIdentityId "$($eng.Id)") -and @(@($cfgNow.properties.configuration.secrets) | Where-Object { $_ -and -not "$($_.keyVaultUrl)" }).Count) {
                try { foreach ($sv in @((Invoke-EpsArm -Method POST -Path "$jp/listSecrets" -ApiVersion $script:EpsApi.acajob -Body @{} -TimeoutRetry 1).value)) { if ($sv -and $null -ne $sv.value) { $ivals["$($sv.name)"] = "$($sv.value)" } } } catch { $ivals = @{} }
            }
            $ip = Get-EpsImageUpdateIdentityPatch -Job $cfgNow -EngineIdentityId "$($eng.Id)" -SecretValues $ivals
            if ($ip -and $ip.Refused) { $state = 'error'; $lines.Add("WARNING image update: $($script:EpsIu.Job)'s engine identity is not set to lifecycle None and is left as it is: $($ip.Refused)") }
            elseif ($ip) {
                $beforeJob = $cfgNow | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30   # a copy: what was read, compared after the read back
                [void](Invoke-EpsArm -Method PATCH -Path $jp -ApiVersion $script:EpsApi.acajob -Body @{ properties = @{ configuration = $ip.Configuration } } -TimeoutRetry 1)
                $back = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1
                $kept = @(Compare-EpsIuJobConfigKept -Before $beforeJob -After $back)   # 2.1.123 review: the rest of the configuration came back as sent
                if (-not (Test-EpsIuEngineLifecycleNone -Job $back -EngineIdentityId "$($eng.Id)") -or (Get-EpsIuJobEnv -Job $back)['IU_INSTALL_KEY'] -ne "@$($script:EpsIu.SecretName)") { $state = 'error'; $lines.Add("WARNING image update: $($script:EpsIu.Job)'s engine identity lifecycle None was written but does not read back - the next run tries again") }
                elseif ($kept.Count) { $state = 'error'; $lines.Add("WARNING image update: $($script:EpsIu.Job)'s engine identity lifecycle None was written, but its $($kept -join ', ') no longer read back as they were before - check the job; the next run tries again") }
                else { if ($state -eq 'ok') { $state = 'converged' }; $lines.Add("image update: $($script:EpsIu.Job)'s engine identity set to lifecycle None (only the Key Vault reference uses it) - read back") }
            }
            # 2.1.158: the job's run limit, also when only that differs (the roll does not move this job any more). One configuration write, read back;
            # a running execution goes on as it is
            $rlNow = if ($back) { $back } else { $cur }; $rlp = Get-EpsIuRunLimitPatch -Job $rlNow -Want $want.Body
            if ($rlp) {
                $rlBefore = $rlNow | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30
                [void](Invoke-EpsArm -Method PATCH -Path $jp -ApiVersion $script:EpsApi.acajob -Body @{ properties = @{ configuration = $rlp.Configuration } } -TimeoutRetry 1)
                $back = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1
                $rlKept = @(Compare-EpsIuJobConfigKept -Before $rlBefore -After $back)
                if ([int]"0$($back.properties.configuration.replicaTimeout)" -ne $rlp.To) { $state = 'error'; $lines.Add("WARNING image update: $($script:EpsIu.Job)'s run limit $($rlp.To) s was written but does not read back - the next run tries again") }
                elseif ($rlKept.Count) { $state = 'error'; $lines.Add("WARNING image update: $($script:EpsIu.Job)'s run limit was written, but its $($rlKept -join ', ') no longer read back as they were before - check the job; the next run tries again") }
                else { if ($state -eq 'ok') { $state = 'converged' }; $lines.Add("image update: $($script:EpsIu.Job)'s run limit $($rlp.From) -> $($rlp.To) s - read back") }
            }
        }
        # (b) the tags the shared job groups by: every mapped resource the install has
        $mapped = @(Get-EpsImageMapResources -Names $n -Present $present | ForEach-Object { "$($_.name)" })
        # 2.1.157: the image-update job as last read (after a move: its read back), so that its version tag is the code of the image JUST written,
        # never of the one it had before. The tool groups by that tag: an old one makes it build the old code for itself
        $lastJob = if ($back) { $back } else { $cur }; $jobImg = "$(@(@($lastJob.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0].image)"
        $jobCodeNow = if ($jobImg -and $jobImg -ceq $image) { $(if ($imageArg) { Get-EpsIuCodeFromImage -Image $image } else { (Test-EpsIuJobBehind -Job $f.Self -SelfJob $f.Self).Code }) } else { '' }
        $jobRow = $false
        $rows = @(foreach ($j in @($f.Jobs) + @(if ($f.Web) { $f.Web })) {
            if (-not $j -or $mapped -notcontains "$($j.name)".ToLowerInvariant()) { continue }
            $kind = if ("$($j.type)" -match '(?i)containerApps' -or "$($j.name)" -eq "$($n.WebApp)") { 'containerApps' } else { 'jobs' }
            if ("$($j.name)" -eq $script:EpsIu.Job -and $jobImg) { $jobRow = $true; @{ Path = $jp; Name = "$($j.name)"; Image = $jobImg; Code = $jobCodeNow; Tags = $lastJob.tags }; continue }
            @{ Path = "$rg/providers/Microsoft.App/$kind/$($j.name)"; Name = "$($j.name)"; Image = "$(@(@($j.properties.template.containers) | Where-Object { "$($_.name)" -eq 'eps' })[0].image)"; Tags = $j.tags } })
        $plan = @(Get-EpsIuTagPlan -Resources $rows)
        foreach ($t in $plan) {
            try { Set-EpsIuTags -Path $t.Path -Tags $t.Tags; $lines.Add("image update: $($t.Name) tagged $(@($t.Tags.Keys | ForEach-Object { "$_=$($t.Tags[$_])" }) -join ', ')") }
            catch { $state = 'error'; $lines.Add("WARNING image update: $($t.Name)'s tags could not be written ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again") }
        }
        # 2.1.157: the image and its version tag are read back TOGETHER - a tag that did not take is said now, and the next run writes it again
        if ($jobRow -and $jobCodeNow) {
            # Azure can show a tag some seconds late: read again after 2, 3 and 5 s before it is called wrong (as the roll mark)
            $tj = $null; $tagNow = ''
            foreach ($rb in 0, 2, 3, 5) {
                if ($rb) { & $script:EpsIuMarkSleep $rb }
                $tj = try { Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1 } catch { $null }
                $tagNow = if (-not $tj -or -not $tj.tags) { '' } elseif ($tj.tags -is [System.Collections.IDictionary]) { "$($tj.tags[$script:EpsIuTag.Code])" } else { "$($tj.tags.$($script:EpsIuTag.Code))" }
                if ($tagNow -ceq $jobCodeNow) { break }
            }
            $imgBack = "$(@(@($tj.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0].image)"
            if ($tj -and $imgBack -ceq $jobImg -and $tagNow -cne $jobCodeNow) { $state = 'error'; $lines.Add("WARNING image update: $($script:EpsIu.Job) runs $(Get-EpsIuImageText $jobImg), but its version tag reads back $(if ($tagNow) { $tagNow } else { 'nothing' }), not $jobCodeNow - the next run writes it again") }
        }
        # the marker: this run installs nothing, so no roll is running (a crashed roll's 'rolling' never holds the job for good)
        if (-not $NoPhase -and "$($f.Self.tags.$($script:EpsIuTag.Phase))" -notin '', 'idle') {
            $ph = Set-EpsIuUpdaterPhase -JobPath "$rg/providers/Microsoft.App/jobs/$($f.SelfName)" -Phase 'idle'; $lines.Add($ph.Line); if (-not $ph.Ok) { $state = 'error' }
        }
        $last = if ($back) { $back } else { $cur }   # the image-update job as last read (after the last write: its read back)
        $lastImg = "$(@(@($last.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0].image)"
        # (1.1.0: on a run without -Image the tool owns its image - ImageOk then means "no fallback is due")
        # 2.1.158: Phase / Seq = the tool's own step on the job as it was read ('' = none) - Invoke-EpsIuStuckPhaseCheck
        $tagOf = { param($k) if (-not $cur -or -not $cur.tags) { '' } elseif ($cur.tags -is [System.Collections.IDictionary]) { "$($cur.tags[$k])" } else { "$($cur.tags.$k)" } }
        # 2.1.159: while the tool proves a new image: when the job last answered (a run that ended well, or one that runs now); not readable = not known
        $answered = $null
        if ((& $tagOf 'invardia-iu-phase') -ceq 'proving') {
            try { foreach ($x in @(Get-EpsIuArmAll -Path "$jp/executions" -ApiVersion $script:EpsApi.acajob)) {
                if ("$($x.properties.status)" -notin 'Succeeded', 'Running') { continue }
                foreach ($tv in "$($x.properties.startTime)", "$($x.properties.endTime)") { $t1 = [datetime]::MinValue; if ([datetime]::TryParse($tv, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$t1) -and ($null -eq $answered -or $t1 -gt $answered)) { $answered = $t1 } } } } catch { $answered = $null }
        }
        @{ State = $state; AnsweredUtc = $answered; Phase = (& $tagOf 'invardia-iu-phase'); Seq = (& $tagOf 'invardia-iu-seq'); Lines = @($lines); ImageOk = $(if ($imageArg -or $fbImage -or $bh.Behind -or -not $cur) { $lastImg -ceq $image } else { -not ($fb -and $fb.Due) }); Fallback = [bool]$fbImage; FallbackStopped = $fbStop; FallbackImage = $(if ($fbStop) { $fbRel } else { '' }) }
    } catch {
        $lines.Add("WARNING image update: $($script:EpsIu.Job) could not be read or written ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again")
        # 2.1.145 review B: a refused write beside the image (the identity setting) must not hold the update job back when the image IS
        # right - the job is read again; not readable, or not there = not right
        $imgNow = ''
        if ($jp -and "$image") { try { $jobNow = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -AllowNotFound -TimeoutRetry 1; $imgNow = "$(@(@($jobNow.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0].image)" } catch { $imgNow = '' } }
        @{ State = 'error'; Lines = @($lines); ImageOk = [bool]($imgNow -and $imgNow -ceq "$image") }
    }
}

function Get-EpsImageUpdateHeartbeat {
    <#
      SHARED-IMAGE-JOB-MERGE-1 (d): the shared job's heartbeat fields, read by the UPDATE job (it holds the same identity as the
      image-update job and the install key): the vendored tool dot-sourced with -Library under the job's OWN IU_* settings (read
      from its definition), the set read with the same install key (Get-IuBaseSet), then Get-IuHeartbeat -Set -Existing (EPS's
      own runningImages entries MERGED - never replaced). Only inside an Azure job (the platform's identity endpoint); offline
      nothing is read. Never throws: the tool's answer (runningImages, imageUpdate*) or $null.
    #>
    param([AllowEmptyCollection()][object[]]$Existing = @(), [AllowEmptyString()][string]$InstallKey = '', $Job = $null,
          # 2.1.145 IMAGE-PRUNE CONTRACT point 5: the updater's OWN last clean-up (its atUtc) - the tool leaves its own out when this is as new or newer
          $ExistingPrune = $null)
    if (-not "$env:IDENTITY_ENDPOINT" -or -not $Job) { return $null }
    $je = Get-EpsIuJobEnv -Job $Job
    $names = @($script:EpsIuEnvNames + 'IU_INSTALL_KEY' + 'IU_ARCHIVE_HOOK' + 'IU_STEP_HOOK' + 'IU_INSTALL_KEY_SECRET' + 'IU_INVARDIA_URL')
    $saved = @{}; foreach ($k in $names) { $saved[$k] = [Environment]::GetEnvironmentVariable($k) }
    try {
        foreach ($k in $names) { [Environment]::SetEnvironmentVariable($k, $null) }
        foreach ($k in $script:EpsIuEnvNames) { if ("$($je[$k])" -and -not "$($je[$k])".StartsWith('@')) { [Environment]::SetEnvironmentVariable($k, "$($je[$k])") } }
        if ("$InstallKey".Trim()) { [Environment]::SetEnvironmentVariable('IU_INSTALL_KEY', "$InstallKey".Trim()) }
        # (the update job's image carries the tool; a standalone setup file never needs it - it is not followed into one)
        $iuTool = Join-Path $PSScriptRoot 'vendor/image-update/Invoke-SharedImageUpdate.ps1'
        . $iuTool -Library
        Initialize-IuConfig
        $bs = try { Get-IuBaseSet } catch { $null }
        $hb = Get-IuHeartbeat -Set $(if ($bs -and $bs.Ok) { $bs.Set }) -Existing @($Existing) -ExistingPrune $ExistingPrune
        # 2.1.138: a running image without its base - WHICH read failed (the tool leaves the base out without a word); '' = every
        # read worked, the image simply stands on no base the set names
        if ($hb -and -not $hb.Contains('epsBaseWhy')) { $hb.epsBaseWhy = Get-EpsIuBaseReadWhy -BaseSet $bs -Entries @($hb.runningImages) -LoginServer (Get-IuLoginServer) }
        $hb
    } catch { $null }
    finally { foreach ($k in $names) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) } }
}

function Get-EpsIuBaseReadWhy {
    <# 2.1.138 (Invardia 2026-12-15, task 4dd96447: an install's report named no base after one failed read): why a running image
       has no base in the tool's answer - the first read that fails: the signed set, Microsoft's base images, the running image in
       the install's registry. '' = no entry lacks its base, or every read works. Uses the tool's own readers (the caller has
       dot-sourced it). Never throws. #>
    param($BaseSet, [AllowEmptyCollection()][object[]]$Entries = @(), [Parameter(Mandatory)][string]$LoginServer)
    $miss = @($Entries | Where-Object { $_ -and "$($_['digest'])" -and -not "$($_['baseDigest'])" })
    if (-not $miss.Count) { return '' }
    if (-not $BaseSet -or -not $BaseSet.Ok) { return "the signed base set could not be read$(if ($BaseSet -and "$($BaseSet.Why)") { ": $($BaseSet.Why)" })" }
    try {
        $cs = Get-IuBaseCandidates -Set $BaseSet.Set
        if ($cs.ReadFailed) { return "Microsoft's registry (mcr.microsoft.com) did not give every base image the set names" }
        $cp = Get-IuCandidateProblem @($cs.List); if ($cp) { return $cp }
    } catch { return "Microsoft's base images could not be read: $((("$($_.Exception.Message)") -split "`n")[0])" }
    foreach ($d in @($miss | ForEach-Object { "$($_['repo'])@$($_['digest'])" } | Select-Object -Unique)) {
        try {
            $info = & $script:IuImageInfo "$LoginServer/$d"
            $ip = Get-IuImageProblem $info; if ($ip) { return "${d}: $ip" }
            # read now, and it stands on a base the set names: the tool's own read a moment ago failed
            if (Select-IuImageBase -ImageDiffIds @((Get-IuIdList $info.DiffIds).Ids) -Candidates @($cs.List)) { return "a registry read failed a moment ago (it works again now): $d" }
        } catch { return "the running image $d could not be read in the install's registry: $((("$($_.Exception.Message)") -split "`n")[0])" }
    }
    ''
}

function Merge-EpsImageBases {
    <# PURE. 2.1.138 (Invardia 2026-12-15): -State (ConvertTo-EpsImageUpdateState, or $null = its read failed) + the stored one
       (-PreviousText) -> @{ State; Kept (the image digests whose base was kept) }. Every base read NOW is stamped a = -NowUtc.
       Only when a base READ FAILED (-Failed) the last known base is kept, and only for the SAME image digest that still runs
       (-Existing), with the time it was really read (a) and k = 1; a new digest never takes an old base. #>
    param($State, [AllowEmptyString()][string]$PreviousText = '', [AllowEmptyCollection()][object[]]$Existing = @(), [bool]$Failed = $false, [datetime]$NowUtc = [datetime]::UtcNow, [AllowEmptyString()][string]$PreviousAtUtc = '')
    $kept = [System.Collections.Generic.List[string]]::new()
    $now = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    if ($State) { foreach ($d in @($State.bases.Keys)) { $State.bases[$d].a = $now } }
    if ($Failed) {
        # -AsHashtable + DateKind String: the time stays the text it is
        $prev = try { "$PreviousText" | ConvertFrom-Json -AsHashtable -Depth 6 -DateKind String } catch { $null }
        $old = if ($prev -is [System.Collections.IDictionary] -and $prev['bases'] -is [System.Collections.IDictionary]) { $prev['bases'] } else { @{} }
        foreach ($d in @(@($Existing) | Where-Object { $_ } | ForEach-Object { "$($_['digest'])" } | Where-Object { $_ -cmatch '^sha256:[0-9a-f]{64}$' } | Select-Object -Unique)) {
            if (($State -and $State.bases.Contains($d)) -or -not $old.Contains($d)) { continue }
            $b = $old[$d]
            if ($b -isnot [System.Collections.IDictionary] -or "$($b['r'])" -cnotmatch '^mcr\.microsoft\.com/[a-z0-9][a-z0-9._/-]{0,79}$' -or "$($b['d'])" -cnotmatch '^sha256:[0-9a-f]{64}$') { continue }
            # a state stored before 2.1.138 has no read time of its own: the time it was stored (-PreviousAtUtc); none = not kept
            $at = if ("$($b['a'])") { "$($b['a'])" } else { "$PreviousAtUtc" }
            if ($at -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { continue }
            if (-not $State) { $State = [ordered]@{ bases = [ordered]@{} } }
            $State.bases[$d] = [ordered]@{ r = "$($b['r'])"; d = "$($b['d'])"; a = $at; k = 1 }
            $kept.Add($d)
        }
    }
    if ($State) { while ((ConvertTo-Json -InputObject $State -Depth 5 -Compress).Length -gt 4000 -and $State.bases.Count) { $State.bases.RemoveAt($State.bases.Count - 1) } }
    @{ State = $State; Kept = @($kept | Where-Object { $State.bases.Contains($_) }) }
}

function ConvertTo-EpsImageUpdateState {
    <# PURE. Get-IuHeartbeat's answer -> what eps.UplinkState 'update.imageUpdate' holds (4000 characters): the base of each
       running image by its digest (EPS's runningImages are stored on their own; the support link adds baseRepo / baseDigest to
       the entry of the same digest - never replacing a value) and the imageUpdate* fields. -> [ordered] or $null #>
    param($Heartbeat)
    if (-not $Heartbeat) { return $null }
    $get = { param($x, $k) if ($x -is [System.Collections.IDictionary]) { if ($x.Contains($k)) { $x[$k] } } elseif ($x.PSObject.Properties[$k]) { $x.$k } }
    $bases = [ordered]@{}
    foreach ($e in @(& $get $Heartbeat 'runningImages')) {
        if (-not $e) { continue }
        $d = "$(& $get $e 'digest')"; $bd = "$(& $get $e 'baseDigest')"; $br = "$(& $get $e 'baseRepo')"
        if ($d -cmatch '^sha256:[0-9a-f]{64}$' -and $bd -cmatch '^sha256:[0-9a-f]{64}$' -and $br -cmatch '^mcr\.microsoft\.com/[a-z0-9][a-z0-9._/-]{0,79}$' -and -not $bases.Contains($d)) { $bases[$d] = [ordered]@{ r = $br; d = $bd } }
    }
    $o = [ordered]@{ bases = $bases }
    foreach ($k in 'imageUpdatePhase', 'imageUpdateResult', 'imageUpdateSequence', 'imageUpdateError', 'imageUpdateWarning', 'imageUpdateTool') { $v = & $get $Heartbeat $k; if ($null -ne $v -and "$v" -ne '') { $o[$k] = $v } }
    # 2.1.145 IMAGE-PRUNE CONTRACT point 5 (SHARED-METHOD-1 1.0.0): the tool's own last clean-up (Get-IuHeartbeat's imagePrune, with
    # swapUtc - the applied swap it follows) is kept too; the support link sends it as Update.imagePrune unless the updater's own
    # clean-up record is newer. The tool already left it out when the updater's record was as new or newer (-ExistingPrune)
    $ip = & $get $Heartbeat 'imagePrune'
    if ($ip) { $o.imagePrune = $ip }
    # the 4000-character store: the bases go first when it would not fit, then the clean-up (never a cut-off JSON)
    while ((ConvertTo-Json -InputObject $o -Depth 5 -Compress).Length -gt 4000 -and $o.bases.Count) { $o.bases.RemoveAt($o.bases.Count - 1) }
    if ($o.Contains('imagePrune') -and (ConvertTo-Json -InputObject $o -Depth 5 -Compress).Length -gt 4000) { $o.Remove('imagePrune') }
    $o
}

function Add-EpsIuStateKept {
    <# PURE. 2.1.149 IU-STATE-HOURLY (owner 2026-12-17: security visible at once): -State (Merge-EpsImageBases' State, or $null)
       + the stored one (-PreviousText, its row time -PreviousAtUtc) -> @{ State; Kept }. The job's state READ NOW (a phase, result
       or set sequence in it) = stamped stateUtc = -NowUtc. Not read now (the image-update job's tags could not be read) = the
       last stored imageUpdate* fields are KEPT with the time they were really read (their stateUtc; a state stored before 2.1.149:
       its row time) - never dropped, never made to look new; Kept = that time ('' = nothing kept). #>
    param($State, [AllowEmptyString()][string]$PreviousText = '', [AllowEmptyString()][string]$PreviousAtUtc = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $keys = @('imageUpdatePhase', 'imageUpdateResult', 'imageUpdateSequence', 'imageUpdateError', 'imageUpdateWarning', 'imageUpdateTool')
    $iso = '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$'
    if ($State -and @('imageUpdatePhase', 'imageUpdateResult', 'imageUpdateSequence' | Where-Object { $State.Contains($_) }).Count) {
        $State.stateUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        return @{ State = $State; Kept = '' }
    }
    $prev = try { "$PreviousText" | ConvertFrom-Json -AsHashtable -Depth 6 -DateKind String } catch { $null }
    if ($prev -isnot [System.Collections.IDictionary] -or -not @('imageUpdatePhase', 'imageUpdateResult', 'imageUpdateSequence' | Where-Object { $prev.Contains($_) }).Count) { return @{ State = $State; Kept = '' } }
    $at = if ("$($prev['stateUtc'])" -cmatch $iso) { "$($prev['stateUtc'])" } elseif ("$PreviousAtUtc" -cmatch $iso) { "$PreviousAtUtc" } else { '' }
    if (-not $at) { return @{ State = $State; Kept = '' } }
    if (-not $State) { $State = [ordered]@{ bases = [ordered]@{} } }
    foreach ($k in $keys) { if ($prev.Contains($k) -and -not $State.Contains($k)) { $State[$k] = $prev[$k] } }
    $State.stateUtc = $at
    while ((ConvertTo-Json -InputObject $State -Depth 5 -Compress).Length -gt 4000 -and $State.bases.Count) { $State.bases.RemoveAt($State.bases.Count - 1) }
    @{ State = $State; Kept = $at }
}

function Save-EpsImageUpdateState {
    <# The update job (its identity: -TokenProvider): the image-update job read, its heartbeat fields merged over EPS's own
       running images (-Existing) and stored as eps.UplinkState 'update.imageUpdate' - the support link sends them. No job (a
       Community install without its yes) = the value cleared. Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$TokenProvider, [AllowEmptyCollection()][object[]]$Existing = @(),
          [AllowEmptyString()][string]$InstallKey = '', [scriptblock]$Log = { param($l, $m) })
    if (-not "$env:IDENTITY_ENDPOINT") { return }
    try {
        $s = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $TokenProvider
        try { $job = Invoke-EpsArm -Path "/subscriptions/$env:EPS_SUBSCRIPTION_ID/resourceGroups/$env:EPS_RESOURCE_GROUP/providers/Microsoft.App/jobs/$($script:EpsIu.Job)" -ApiVersion $script:EpsApi.acajob -AllowNotFound -TimeoutRetry 1 }
        finally { $global:EPS_TokenProvider = $s }
        $st = $null
        if ($job) {
            # 2.1.145 IMAGE-PRUNE CONTRACT point 5: the updater's own last clean-up (eps.UplinkState 'update.imagePrune') -> -ExistingPrune
            $ownPrune = try { $pv = "$(@(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'update.imagePrune'")[0].Value)"; if ($pv.Trim().StartsWith('{')) { $pv | ConvertFrom-Json -AsHashtable -DateKind String } } catch { $null }
            $hb = Get-EpsImageUpdateHeartbeat -Existing @($Existing) -InstallKey $InstallKey -Job $job -ExistingPrune $ownPrune
            $why = if ($hb) { "$($hb.epsBaseWhy)" } else { "the shared job's state could not be read" }
            # (2.1.149: the stored state is read on every run - a failed read of the job's state keeps its imageUpdate* fields too)
            $old = try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Value, CONVERT(varchar(19), UpdatedAtUtc, 126) + 'Z' AS AtUtc FROM eps.UplinkState WHERE Name = N'update.imageUpdate'")[0] } catch { $null }
            $mb = Merge-EpsImageBases -State (ConvertTo-EpsImageUpdateState -Heartbeat $hb) -PreviousText "$($old.Value)" -PreviousAtUtc "$($old.AtUtc)" -Existing @($Existing) -Failed ([bool]$why)
            # 2.1.149 IU-STATE-HOURLY: the job's state not read now = the last one kept with the time it was read (the support link says its age)
            $kp = Add-EpsIuStateKept -State $mb.State -PreviousText "$($old.Value)" -PreviousAtUtc "$($old.AtUtc)"
            $st = $kp.State
            if ($kp.Kept) { & $Log 'Warning' "image update (shared job): its state could not be read now - the state read $($kp.Kept) is kept and sent with its time" }
            if ($why) { & $Log 'Warning' "image update (shared job): the Microsoft base of a running image could not be read - $why; $(if ($mb.Kept.Count) { "the last known base is kept for $($mb.Kept.Count) unchanged image(s)" } else { 'no earlier base of the same image is known - the report names none' })" }
        }
        $js = if ($st) { ConvertTo-Json -InputObject $st -Depth 5 -Compress } else { '' }
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $js } -Query "MERGE eps.UplinkState AS d USING (SELECT N'update.imageUpdate' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'update.imageUpdate', @v);" | Out-Null
        $rw = Get-EpsIuResultText -Result "$(if ($st) { $st.imageUpdateResult })" -Tool "$(if ($st) { $st.imageUpdateTool })"
        & $Log $(if ($job -and $st) { $rw.Level } else { 'Info' }) "image update (shared job): $(if (-not $job) { 'no job at this install' } elseif (-not $st) { 'its state could not be read' } else { "$($st.imageUpdateResult) $(if ($st.imageUpdateSequence) { "(set $($st.imageUpdateSequence))" }), $($st.bases.Count) base(s) read$(if ($rw.Text) { " - $($rw.Text)" })" })"
    } catch { & $Log 'Warning' "image update (shared job): its state was not stored ($((("$($_.Exception.Message)") -split "`n")[0]))" }
}

function Get-EpsIuResultText {
    <# PURE. What the image-update job's result asks of a person -> @{ Level = Info | Warning; Text ('' = nothing to add) }. From the tool's 1.2.5 "retry" =
       it tries again by itself, nobody has to do anything; "failed" = it has given up and somebody has to look. An older tool (a result stored
       before the update, or after a put-back) also said "failed" for a try it repeats: then that is what is said. -Tool = the version that wrote it #>
    param([AllowEmptyString()][string]$Result, [AllowEmptyString()][string]$Tool)
    $new = [bool]("$Tool" -match '^(\d+\.\d+\.\d+)' -and [version]$Matches[1] -ge [version]'1.2.5')
    switch -CaseSensitive ("$Result") {
        'retry' { return @{ Level = 'Info'; Text = 'the job tries again by itself, nothing to do' } }
        'failed' { return $(if ($new) { @{ Level = 'Warning'; Text = 'the job has given up on this image: somebody has to look at its last runs' } } else { @{ Level = 'Info'; Text = 'the last try failed; this version of the job may still try again' } }) }
    }
    @{ Level = 'Info'; Text = '' }
}
function Test-EpsUpdaterPrunes {
    <# The IMAGE-PRUNE owner (SHARED-IMAGE-JOB-MERGE-1 (e): "the updater stops pruning"): the shared job prunes the registry
       only after a successful swap, so the updater hands its own clean-up over only when the job is PROVEN to work here
       (2.1.122 review Q5): its last result (the job's tag invardia-iu-result) is a HEALTHY one - 'applied', 'nothing-new' (its
       usual result), 'nothing-to-move', 'building' or 'waiting' - AND it has a Succeeded execution started within the last
       -Days (7). No job, a last result that has no swap behind it ('retry' - it tries again by itself -, 'failed', 'auth-failed', 'not-listed',
       'rolled-back', 'dropped') or none, or no such execution = the updater prunes as before. A read that fails = no prune (fail closed: images only accumulate until the next run).
       As the caller's token provider. -> bool (true = the updater prunes) #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [datetime]$NowUtc = [datetime]::UtcNow, [int]$Days = 7)
    if ($script:EpsImageUpdateOff) { return $true }   # the test seam: the update-flow suites keep the updater's own clean-up
    try {
        $jp = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$($script:EpsIu.Job)"
        $job = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -AllowNotFound -TimeoutRetry 1
        if (-not $job) { return $true }
        $res = if ($job.tags -is [System.Collections.IDictionary]) { "$($job.tags['invardia-iu-result'])" } elseif ($job.tags -and $job.tags.PSObject.Properties['invardia-iu-result']) { "$($job.tags.'invardia-iu-result')" } else { '' }
        if ($res -notin 'applied', 'nothing-new', 'nothing-to-move', 'building', 'waiting') { return $true }
        $since = $NowUtc.ToUniversalTime().AddDays(-$Days)
        $ex = @(@(Get-EpsIuArmAll -Path "$jp/executions" -ApiVersion $script:EpsApi.acajob) | Where-Object {   # every page (2.1.123)
            $st = [datetime]::MinValue
            $_ -and "$($_.properties.status)" -eq 'Succeeded' -and [datetime]::TryParse("$($_.properties.startTime)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$st) -and $st -ge $since })
        -not $ex.Count
    } catch { $false }
}