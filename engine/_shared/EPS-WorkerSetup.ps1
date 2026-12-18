# EntraPolicySuite -- the guided hybrid worker setup (framework §12.19 SCRIPT-PLUS-PREFILLED-COMMAND; 2.1.147): ONE command, run on
# the worker server: Install-EpsHybridWorker.ps1 -Setup. Plan first; -Apply does it. Three steps, each checked before the next:
#   1 ad        the gMSA is there and its group may write the tag attributes (read only - an AD admin gives the right)
#   2 database  this server's managed identity has the worker role in the database (read only - an Azure admin gives it)
#   3 worker    the worker is installed (Install-EpsHybridWorker.ps1 itself)
# Where another team must act it STOPS: exit code 10, what is done is saved, and the exact next command is printed with every
# value filled in. -Resume goes on from there: each step is checked again, nothing is taken from memory but the values given.
# Loaded by Install-EpsHybridWorker.ps1 only. No module; the state file holds no secret.

Set-StrictMode -Off
$script:EpsWorkerSetupStop = 10
$script:EpsWorkerSetupKeys = @('GmsaName', 'Attributes', 'SqlServer', 'Database', 'TenantId', 'SubscriptionId', 'ResourceGroup', 'WorkerName', 'AdServer', 'ManagedIdentityClientId', 'HostType', 'Network', 'Root', 'Environment')

function Get-EpsWorkerSetupStatePath {
    # in the profile of the person who runs it (only they and administrators can write there), beside the script logs
    $base = [Environment]::GetFolderPath('LocalApplicationData'); if (-not $base) { $base = [IO.Path]::GetTempPath() }
    Join-Path (Join-Path $base 'Entra Policy Suite') 'hybrid-worker-setup.json'
}

function Test-EpsWorkerSetupValues {
    # PURE. The values, before anything is read or written: they also go into commands a person copies. -> the problems, in words
    param([hashtable]$Values)
    $v = $Values; $guid = '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$'
    if ("$($v.GmsaName)" -notmatch '^([A-Za-z0-9._-]{1,15}\\)?[A-Za-z0-9._-]{1,15}\$?$') { '-GmsaName: the name of the gMSA the worker runs as' }
    if (-not @($v.Attributes | Where-Object { $_ }).Count -or @($v.Attributes | Where-Object { "$_" -notmatch '^extensionAttribute([1-9]|1[0-5])$' }).Count) { '-Attributes: the tag attributes the worker writes (extensionAttribute1 to 15)' }
    if ("$($v.SqlServer)" -notmatch '^[a-z0-9-]{1,63}\.database\.windows\.net$') { '-SqlServer: <name>.database.windows.net' }
    if ("$($v.Database)" -and "$($v.Database)" -notmatch '^[A-Za-z0-9_-]{1,128}$') { '-Database: the name of the database' }
    foreach ($k in 'TenantId', 'SubscriptionId', 'ManagedIdentityClientId') { if ("$($v[$k])" -and "$($v[$k])" -notmatch $guid) { "-$k`: an id" } }
    if ("$($v.ResourceGroup)" -and "$($v.ResourceGroup)" -notmatch '^[A-Za-z0-9._-]{1,90}$') { '-ResourceGroup: the name of the resource group' }
    if ("$($v.WorkerName)" -and "$($v.WorkerName)" -notmatch '^[A-Za-z0-9._-]{1,64}$') { '-WorkerName: the name of the server' }
}

function Read-EpsWorkerSetupState {
    # -> the saved values (hashtable) or $null (no interrupted setup)
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try { $j = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json } catch { return $null }
    if (-not $j.values) { return $null }
    $o = @{}; foreach ($k in $script:EpsWorkerSetupKeys) { $x = $j.values.PSObject.Properties[$k]; if ($x -and "$($x.Value)") { $o[$k] = $(if ($k -eq 'Attributes') { , @($x.Value | ForEach-Object { "$_" }) } else { "$($x.Value)" }) } }
    $o
}

function Save-EpsWorkerSetupState {
    param([Parameter(Mandatory)][string]$Path, [hashtable]$Values, [System.Collections.IDictionary]$Steps)
    $keep = [ordered]@{}; foreach ($k in $script:EpsWorkerSetupKeys) { if ("$($Values[$k])") { $keep[$k] = $Values[$k] } }
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $Path))
    [IO.File]::WriteAllText($Path, ([ordered]@{ savedUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); steps = $Steps; values = $keep } | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
}

function Get-EpsWorkerSetupCommand {
    # PURE. The two lines another team runs: the download, then the script with every value filled in
    param([Parameter(Mandatory)][ValidateSet('ad', 'database')][string]$Step, [hashtable]$Values, [hashtable]$Found = @{})
    $v = $Values
    if ($Step -eq 'ad') { $n = 'Initialize-EpsHybridWorkerAd'; $a = "-Gmsa $("$($v.GmsaName)".Split('\')[-1].TrimEnd('$')) -Attributes $(@($v.Attributes) -join ',') -Apply" }
    else {
        $n = 'Grant-EpsHybridWorkerAccess'; $t = if ($v.TenantId) { $v.TenantId } elseif ($Found.TenantId) { $Found.TenantId } else { '<tenant id>' }
        $a = "-TenantId $t -SubscriptionId $(if ($v.SubscriptionId) { $v.SubscriptionId } else { '<subscription id>' }) -WorkerClientId $($Found.ClientId)$(if ($v.ResourceGroup) { " -ResourceGroup $($v.ResourceGroup)" })"
        if ($Found.PublicIp) { $a += " -SqlAllowedPublicIp $($Found.PublicIp) -WorkerName $($v.WorkerName)" }
    }
    "Invoke-WebRequest https://invardia.com/support/eps/$n.ps1 -OutFile .\$n.ps1"
    ".\$n.ps1 $a"
}

function Test-EpsWorkerSetupAd {
    <# READ ONLY. Step 1: -> @{ State = ok | stop | failed; Account = DOMAIN\name$; Say = the lines }. stop = an AD admin must act. #>
    param([Parameter(Mandatory)]$Directory, [hashtable]$Values, [scriptblock]$AccountOf = { param($Sid) ([Security.Principal.SecurityIdentifier]::new($Sid)).Translate([Security.Principal.NTAccount]).Value })
    $short = "$($Values.GmsaName)".Split('\')[-1].TrimEnd('$')
    try {
        $sid = $Directory.GetSid($short)
        if (-not $sid) { return @{ State = 'stop'; Account = ''; Say = @("There is no gMSA $short in this domain yet. The domain admin creates it as you create every gMSA, and lets this server use it. Then the domain admin runs:") } }
        $todo = @(Get-EpsAdDelegationPlan -Directory $Directory -Gmsa $short -Attributes @($Values.Attributes) | Where-Object { $_.Action -in 'creategroup', 'addmember', 'add' })
        $acct = if ("$($Values.GmsaName)".Contains('\')) { "$($Values.GmsaName)".TrimEnd('$') + '$' } else { "$(& $AccountOf $sid)" }
        if ($todo.Count) { return @{ State = 'stop'; Account = $acct; Say = @("The gMSA $short may not write $(@($Values.Attributes) -join ', ') in Active Directory yet ($($todo.Count) change$(if ($todo.Count -ne 1) { 's' }) to make). The domain admin runs, on any domain machine:") } }
        @{ State = 'ok'; Account = $acct; Say = @("The gMSA $acct may write $(@($Values.Attributes) -join ', ').") }
    } catch {
        $m = ("$($_.Exception.Message)" -split "`n")[0].Trim()
        if ($m -match '^(Exception calling .+?: ")?refused: ') { return @{ State = 'stop'; Account = ''; Say = @("$($m -replace '^(Exception calling .+?: ")?refused: ', '' -replace '"$', '')", 'When that is solved, the domain admin runs:') } }
        @{ State = 'failed'; Account = ''; Say = @("Active Directory could not be read from here: $m. Sign in to this server with a domain account and run this again.") }
    }
}

function Get-EpsWorkerSetupIdentity {
    # This server's managed identity, from its own token for the database (the token stays here): @{ ClientId; TenantId; Reason }
    param([string]$ClientId = '', [scriptblock]$Token = { param($Cid) Get-EpsManagedIdentityToken -Resource 'https://database.windows.net/' -ClientId $Cid })
    try {
        $p = "$(& $Token $ClientId)".Split('.')[1].Replace('-', '+').Replace('_', '/'); $p += '=' * ((4 - $p.Length % 4) % 4)
        $c = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json
        if (-not "$($c.appid)") { return @{ ClientId = ''; TenantId = ''; Reason = 'its token names no identity' } }
        @{ ClientId = "$($c.appid)"; TenantId = "$($c.tid)"; Reason = '' }
    } catch { @{ ClientId = ''; TenantId = ''; Reason = ("$($_.Exception.Message)" -split "`n")[0].Trim() } }
}

function Test-EpsWorkerSetupDatabase {
    <# READ ONLY. Step 2: does this server's identity have the worker role -> @{ State = ok | stop | skip; Say; Found = @{ ClientId; TenantId; PublicIp } }.
       skip = a worker is installed here already and the server's identity is closed to people (its metadata-service block): nothing to ask. #>
    param([hashtable]$Values, [bool]$Installed, [scriptblock]$Identity = { param($Cid) Get-EpsWorkerSetupIdentity -ClientId $Cid },
          [scriptblock]$InRole = { param($Cs) Invoke-EpsSql -ConnectionString $Cs -Scalar -Query "SELECT IS_ROLEMEMBER(N'eps_worker')" })
    $id = & $Identity "$($Values.ManagedIdentityClientId)"; $f = @{ ClientId = "$($id.ClientId)"; TenantId = "$($id.TenantId)"; PublicIp = '' }
    if (-not $f.ClientId) {
        if ($Installed) { return @{ State = 'skip'; Found = $f; Say = @('A worker is installed here already, and only the worker can use this server''s identity. Its access is checked when it runs.') } }
        return @{ State = 'stop'; Found = $f; Say = @("This server has no managed identity that can be read ($($id.Reason)). Switch it on (an Azure VM: Security > Identity > On; a server outside Azure: connect it to Azure Arc).") }
    }
    $keep = $env:EPS_ManagedIdentityClientId; $why = ''
    try {
        if ($Values.ManagedIdentityClientId) { $env:EPS_ManagedIdentityClientId = "$($Values.ManagedIdentityClientId)" }
        $r = & $InRole "Server=tcp:$($Values.SqlServer),1433;Database=$($Values.Database);Encrypt=True;TrustServerCertificate=False;Connection Timeout=30"
        if ("$r" -eq '1') { return @{ State = 'ok'; Found = $f; Say = @("This server's identity ($($f.ClientId)) has the worker role in the database.") } }
        $why = 'it has no worker role'
    } catch { $why = ("$($_.Exception.Message)" -split "`n")[0].Trim() } finally { $env:EPS_ManagedIdentityClientId = $keep }
    if ($why -match "IP address '(\d{1,3}(\.\d{1,3}){3})'") { $f.PublicIp = $Matches[1] }
    @{ State = 'stop'; Found = $f; Say = @("This server's identity ($($f.ClientId)) has no access to the database yet: $($why.TrimEnd('.')). Someone who may start jobs in the installation's resource group runs:") }
}

function Invoke-EpsWorkerSetup {
    <# The three steps in order -> the exit code: 0 done (or the plan shown), 10 another team must act, 2 a value is missing or wrong, 1 failed.
       -Given: the values of this call; -Resume adds the saved ones. -Install: { param($Parameters, $WhatIf) } installs the worker. #>
    param([hashtable]$Given = @{}, [switch]$Apply, [switch]$Resume, [Parameter(Mandatory)][scriptblock]$Install, [bool]$Installed, [string]$StatePath = (Get-EpsWorkerSetupStatePath),
          [scriptblock]$Directory = { param($Server) New-EpsAdDelegationDirectory -Server $Server }, [scriptblock]$AdCheck = { param($Dir, $V) Test-EpsWorkerSetupAd -Directory $Dir -Values $V },
          [scriptblock]$DbCheck = { param($V, $Inst) Test-EpsWorkerSetupDatabase -Values $V -Installed $Inst })
    $v = @{}; $next = '.\Install-EpsHybridWorker.ps1 -Resume'
    if ($Resume) {
        $v = Read-EpsWorkerSetupState -Path $StatePath
        if (-not $v) { Write-Host "Nothing to resume: no setup of yours is waiting on this server ($StatePath). Run it with -Setup first." -ForegroundColor Red; return 2 }
    }
    foreach ($k in $script:EpsWorkerSetupKeys) { if ($Given.ContainsKey($k) -and "$($Given[$k])") { $v[$k] = $Given[$k] } }
    if (-not $v.Database) { $v.Database = 'eps' }; if (-not $v.WorkerName) { $v.WorkerName = "$([Environment]::MachineName)" }
    $bad = @(Test-EpsWorkerSetupValues -Values $v)
    if ($bad.Count) { Write-Host "Not started - a value is missing or not right:`n  $($bad -join "`n  ")" -ForegroundColor Red; return 2 }
    Write-Host "Hybrid worker setup on $($v.WorkerName)$(if (-not $Apply) { ' - the plan, nothing is changed' })" -ForegroundColor Cyan
    $steps = [ordered]@{ ad = 'open'; database = 'open'; worker = 'open' }; $waits = 0
    if ($Apply) { Save-EpsWorkerSetupState -Path $StatePath -Values $v -Steps $steps }
    $titles = @{ ad = '1. Active Directory'; database = '2. Database access'; worker = '3. The worker' }
    # a step another team does: the plan says it, the run stops there (10)
    $stop = { param($Step, $Who, $Say, $Cmd)
        foreach ($l in @($Say)) { Write-Host "  $l" -ForegroundColor Yellow }
        foreach ($l in @($Cmd)) { Write-Host "    $l" }
        if (-not $Apply) { return }
        $steps[$Step] = 'waiting'; Save-EpsWorkerSetupState -Path $StatePath -Values $v -Steps $steps
        Write-Host "`nStopped for $Who; nothing went wrong. When that is done, go on here with:`n    $next`n(exit code 10)" -ForegroundColor Yellow }
    Write-Host "`n$($titles.ad)"
    $ad = try { & $AdCheck (& $Directory "$($v.AdServer)") $v } catch { @{ State = 'failed'; Say = @(("$($_.Exception.Message)" -split "`n")[0]) } }
    if ($ad.State -eq 'failed') { foreach ($l in @($ad.Say)) { Write-Host "  $l" -ForegroundColor Red }; if ($Apply) { Write-Host "Go on with: $next" }; return 1 }
    if ($ad.State -eq 'stop') { & $stop 'ad' 'the domain admin' $ad.Say @(Get-EpsWorkerSetupCommand -Step ad -Values $v); if ($Apply) { return $script:EpsWorkerSetupStop }; $waits++ }
    else { $steps.ad = 'done'; foreach ($l in @($ad.Say)) { Write-Host "  $l" -ForegroundColor Green } }
    Write-Host "`n$($titles.database)"
    $db = & $DbCheck $v $Installed
    if ($db.State -eq 'stop') { & $stop 'database' 'the database access' $db.Say @(if ($db.Found.ClientId) { Get-EpsWorkerSetupCommand -Step database -Values $v -Found $db.Found }); if ($Apply) { return $script:EpsWorkerSetupStop }; $waits++ }
    else { $steps.database = 'done'; foreach ($l in @($db.Say)) { Write-Host "  $l" -ForegroundColor Green } }
    Write-Host "`n$($titles.worker)"
    if (-not $Apply -and -not $ad.Account) { Write-Host '  Copies the worker to this server and starts it every 5 minutes as the gMSA. Its own steps are shown when the gMSA is there.' }
    else {
        if ($Apply) { Save-EpsWorkerSetupState -Path $StatePath -Values $v -Steps $steps }
        $p = @{ GmsaName = $ad.Account }; foreach ($k in 'SqlServer', 'Database', 'WorkerName', 'AdServer', 'ManagedIdentityClientId', 'HostType', 'Network', 'Root', 'Environment') { if ("$($v[$k])") { $p[$k] = $v[$k] } }
        try { & $Install $p (-not $Apply) | Out-Host } catch { Write-Host "FAILED: $(("$($_.Exception.Message)" -split "`n")[0])$(if ($Apply) { "`nWhen that is solved, go on with: $next" })" -ForegroundColor Red; return 1 }
    }
    if (-not $Apply) { Write-Host "`nNothing was changed$(if ($waits) { "; $waits step$(if ($waits -ne 1) { 's' }) for another team" }). Run the same command with -Apply to do it: it stops where another team must act, and -Resume goes on." -ForegroundColor Cyan; return 0 }
    Remove-Item -LiteralPath $StatePath -Force -ErrorAction SilentlyContinue
    Write-Host "`nDone. The worker shows on the Hybrid worker page within a few minutes." -ForegroundColor Green
    0
}
