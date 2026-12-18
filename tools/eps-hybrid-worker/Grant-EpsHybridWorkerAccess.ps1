<#
.SYNOPSIS
    Gives the hybrid worker's MANAGED IDENTITY access to the Entra Policy Suite database (or takes it away with -Remove).
.DESCRIPTION
    The worker signs in to SQL as its machine's managed identity (an Azure VM's, or an Azure Arc-enabled server's). This
    adds that identity to the database as the contained user 'eps-hybrid-worker' (WITH SID = its client id, never FROM
    EXTERNAL PROVIDER), in the role eps_worker only (sql/eps-grants.json: the work packages, its heartbeat, the AD group
    snapshots - framework §12.23, never db_datareader / db_datawriter). You sign in in a browser (no module). An install
    made since 2.0.59 does it through its database setup job: you need the right to start a job in the install's resource
    group, no database right; an older install needs you to be the SQL server's Entra admin. -WhatIf shows the T-SQL and
    runs nothing.
    The client id: Azure VM -> the VM's identity (portal: the VM > Identity); Arc -> the machine's enterprise application
    (Entra: Enterprise applications, the server's name) - its Application ID.
    THE WAY TO THE DATABASE (HYBRID-WORKER-1, the same parameters as PIM's hybrid worker scripts):
    -SqlAllowedPublicIp <ip>[,<ip>] -WorkerName <server>: a PUBLIC database and a worker OUTSIDE Azure (Azure Arc /
      on-premises) - one SQL firewall rule per egress IP, epshybridwrk-arc-<server>-<n> (an Azure VM needs none: the
      install allows Azure services). Run again with other IPs: the worker's rules become exactly those. With -Remove: the
      worker's rules go.
    -PrivateDnsLinkVnetId <vnet id>[,...] [-PrivateSqlDnsZoneId <zone id>]: a PRIVATE database - the standard zone
      privatelink.database.windows.net (the install's own, or the central one you name) linked to the worker's VNet (and
      the DCs' or the DNS resolver's). With -Remove the links STAY (another worker or the DCs on that network use them too);
      -Remove -RemoveDnsLink deletes only the links this script made (link-epshw-...).
    -DnsForwarderIp <ip> -HostType AzureVm|Arc: printed for the DNS administrator - the DCs' conditional forwarder (EPS
      never writes AD DNS). Install-EpsHybridWorker.ps1 then reads back name resolution and TCP 1433 from the worker.
.EXAMPLE
    .\Grant-EpsHybridWorkerAccess.ps1 -TenantId <tenant> -SubscriptionId <sub> -WorkerClientId <client id> -WhatIf
.LINK
    https://invardia.com/docs/eps/scripts/Grant-EpsHybridWorkerAccess
.NOTES
    Requirements (HOST-2):
      - PowerShell 7.2 or later (Windows Server, PowerShell 7 in Program Files); Windows PowerShell 5.1 is not supported. No PowerShell module to install.
      - Rights of the person running it: Contributor (or any role that may start a Container Apps job) (the install's resource group).
      - Rights of the person running it: the SQL server's Entra admin - only for an install made before 2.0.59 (the Entra Policy Suite database).
      - Rights of the person running it: write access to the SQL server's firewall rules (e.g. SQL Server Contributor) (the Entra Policy Suite SQL server).
      - Rights of the person running it: write access to the private DNS zone's network links (e.g. Private DNS Zone Contributor), and the right to join the linked network (e.g. Network Contributor on it) (the private DNS zone (the install's, or the central one given with -PrivateSqlDnsZoneId) and the network being linked).
      - Hosts it calls: login.microsoftonline.com, <server>.database.windows.net, management.azure.com.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][guid]$TenantId,
    [Parameter(Mandatory)][guid]$SubscriptionId,
    [Parameter(Mandatory)][guid]$WorkerClientId,
    [string]$ResourceGroup = '',
    # HYBRID-WORKER-1 G2 / G3 (names as PIM's New-PimHybridWorkerInfra.ps1, so a customer sees one way)
    [string[]]$SqlAllowedPublicIp = @(),
    [string]$WorkerName = '',
    [string[]]$PrivateDnsLinkVnetId = @(),
    [string]$PrivateSqlDnsZoneId = '',
    [string]$DnsForwarderIp = '',
    [ValidateSet('AzureVm', 'Arc')][string]$HostType = 'AzureVm',
    # review N 3: a zone link serves EVERY worker on that VNet (and the DCs) - -Remove keeps it unless this is given
    [switch]$RemoveDnsLink,
    [switch]$Remove
)
#Requires -Version 7.2

$ErrorActionPreference = 'Stop'
Write-Host 'Documentation: https://invardia.com/docs/eps/scripts/Grant-EpsHybridWorkerAccess'   # SCRIPT-DOC-1: its documentation page (the docUrl of its .doc.json)
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\EPS-ScriptLog.ps1'); [void](Start-EpsScriptLog -Name 'Grant-EpsHybridWorkerAccess' -Parameters $PSBoundParameters)   # SECURITY-PACK-1 (2.1.142): a local log of this run, its path printed
$sol = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
foreach ($f in 'EPS-SqlStore', 'EPS-Graph', 'EPS-Arm', 'EPS-SignIn', 'EPS-Scheduler', 'EPS-Install', 'EPS-InstallNetwork') { . (Join-Path $sol "engine\_shared\$f.ps1") }
$what = [bool]$WhatIfPreference; $WhatIfPreference = $false
$user = 'eps-hybrid-worker'
$sql = if ($Remove) { Get-EpsSqlDropUserScript -Name $user -ClientId "$WorkerClientId" } else { ((Get-EpsGrantScript -GrantList (Get-EpsGrantList -SolutionRoot $sol)), (Get-EpsSqlUserScript -Name $user -ClientId "$WorkerClientId" -Role 'eps_worker')) -join "`n" }
$person = Connect-EpsSetupSignIn -TenantId "$TenantId"   # INSTALL-HANDOFF check 2 (2.1.89): a handed-over APP token only from the recorded Invardia Support app
# framework §5.5 (OPEN-30): rg-eps for an install made since 2.0.55, rg-entrapolicysuite for an older one; the names as the install made them
if (-not $ResourceGroup) { $rgPick = Resolve-EpsResourceGroup -SubscriptionId "$SubscriptionId"; if (-not $rgPick.Ok) { throw $rgPick.Reason }; $ResourceGroup = $rgPick.Name }
$names = Resolve-EpsInstallNames -TenantId "$TenantId" -SubscriptionId "$SubscriptionId" -ResourceGroup $ResourceGroup
# SQLADMIN-SUPPORT-NEVER-1 (2.1.147): signed in as the Invardia Support app the worker's user is made only by the database setup job -
# an install without that job stops here, before any write
if ((Test-EpsSignedInApp $person) -and -not (Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$($names.DbInitJob)" -ApiVersion $script:EpsApi.acajob -AllowNotFound)) { throw "$(Get-EpsDbStepsAppLine -Job $names.DbInitJob -Identity $names.DbInitIdentity) Then run this script again." }
Write-Host "Database: $($names.SqlServer).database.windows.net / $($names.Database)" -ForegroundColor Cyan
Write-Host $sql -ForegroundColor DarkGray
# ------------------------------------------------------------------ HYBRID-WORKER-1 G2: the SQL firewall rules of the worker
$rgPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
$srvPath = "$rgPath/providers/Microsoft.Sql/servers/$($names.SqlServer)"
if (@($SqlAllowedPublicIp | Where-Object { "$_".Trim() }).Count -or ($Remove -and $WorkerName)) {
    if (-not $WorkerName) { throw '-SqlAllowedPublicIp needs -WorkerName <the worker server''s name> (the rules are named after it)' }
    $srv = Invoke-EpsArm -Path $srvPath -ApiVersion $script:EpsApi.sql
    if ("$($srv.properties.publicNetworkAccess)" -eq 'Disabled' -and -not $Remove) { Write-Warning "$($names.SqlServer) has public network access OFF (a private install): a firewall rule does not apply - use -PrivateDnsLinkVnetId and a VPN / ExpressRoute path instead" }
    $have = @(@(Get-EpsArmList -Path "$srvPath/firewallRules" -ApiVersion $script:EpsApi.sql))
    $fp = Get-EpsWorkerSqlRulePlan -WorkerName $WorkerName -Ip $SqlAllowedPublicIp -Existing $have -Remove:$Remove
    foreach ($k in $fp.Keep) { Write-Host "  SQL firewall $k (already)" }
    foreach ($p in $fp.Put) { if ($what) { Write-Host "  WhatIf: SQL firewall rule $($p.Name) = $($p.Ip)" } else { [void](Invoke-EpsArm -Method PUT -Path "$srvPath/firewallRules/$($p.Name)" -ApiVersion $script:EpsApi.sql -Body @{ properties = @{ startIpAddress = $p.Ip; endIpAddress = $p.Ip } }); Write-Host "  SQL firewall rule $($p.Name) = $($p.Ip)" } }
    foreach ($d in $fp.Delete) { if ($what) { Write-Host "  WhatIf: delete the SQL firewall rule $d" } else { [void](Invoke-EpsArm -Method DELETE -Path "$srvPath/firewallRules/$d" -ApiVersion $script:EpsApi.sql -AllowNotFound); Write-Host "  deleted the SQL firewall rule $d" } }
    if (-not $what) {
        # read back: the worker's rules are exactly the plan
        $after = @(@(Get-EpsArmList -Path "$srvPath/firewallRules" -ApiVersion $script:EpsApi.sql))
        $chk = Get-EpsWorkerSqlRulePlan -WorkerName $WorkerName -Ip $SqlAllowedPublicIp -Existing $after -Remove:$Remove
        if (@($chk.Put).Count -or @($chk.Delete).Count) { throw "the SQL firewall rules of $WorkerName did not read back as planned (still to set: $(@($chk.Put | ForEach-Object { $_.Name }) -join ', '); still there: $(@($chk.Delete) -join ', '))" }
        Write-Host "  read back: the SQL firewall rules of $WorkerName are $(if (@($chk.Keep).Count) { @($chk.Keep) -join ', ' } else { 'none' })" -ForegroundColor Green
    }
}
if ($Remove -and -not $RemoveDnsLink -and @($PrivateDnsLinkVnetId | Where-Object { "$_".Trim() }).Count) { Write-Host "  the zone links STAY (add -RemoveDnsLink to delete the ones this script made)" }
if ($Remove -and -not $WorkerName) { Write-Host "  (an outside-Azure worker's SQL firewall rules stay - give -WorkerName <server> to remove them too)" }
# ---------------------------------------------- HYBRID-WORKER-1 G3: a private database - the privatelink zone linked to the worker
if (@($PrivateDnsLinkVnetId | Where-Object { "$_".Trim() }).Count -and -not ($Remove -and -not $RemoveDnsLink)) {
    $zoneId = Get-EpsWorkerSqlZoneId -ZoneId $PrivateSqlDnsZoneId -SubscriptionId "$SubscriptionId" -ResourceGroup $ResourceGroup
    $zone = Invoke-EpsArm -Path $zoneId -ApiVersion $script:EpsNetApi.dns -AllowNotFound
    if (-not $zone) { throw "the private DNS zone $zoneId does not exist - a private install with central zones: give the zone it uses (-PrivateSqlDnsZoneId)" }
    $links = @(@(Get-EpsArmList -Path "$zoneId/virtualNetworkLinks" -ApiVersion $script:EpsNetApi.dns))
    foreach ($v in @($PrivateDnsLinkVnetId | ForEach-Object { "$_".Trim().TrimEnd('/') } | Where-Object { $_ } | Select-Object -Unique)) {
        if ($v -notmatch '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Network/virtualNetworks/[^/]+$') { throw "-PrivateDnsLinkVnetId is not a virtual network id: '$v'" }
        $ln = Get-EpsWorkerZoneLinkName -VnetId $v
        $other = @($links | Where-Object { "$($_.properties.virtualNetwork.id)" -ieq $v -and "$($_.name)" -ne $ln })
        if ($Remove) {
            if (-not $RemoveDnsLink) { Write-Host "  the zone link to $(($v -split '/')[-1]) STAYS - every worker on that network (and the DCs) resolves the database through it; add -RemoveDnsLink to delete it when none needs it"; continue }
            if (-not @($links | Where-Object { "$($_.name)" -eq $ln }).Count) { Write-Host "  no link $ln of this script to $(($v -split '/')[-1]) (a link of another name is never removed here)"; continue }
            if ($what) { Write-Host "  WhatIf: delete the zone link $ln"; continue }
            [void](Invoke-EpsArm -Method DELETE -Path "$zoneId/virtualNetworkLinks/$ln" -ApiVersion $script:EpsNetApi.dns -AllowNotFound)
            if (Invoke-EpsArm -Path "$zoneId/virtualNetworkLinks/$ln" -ApiVersion $script:EpsNetApi.dns -AllowNotFound) { throw "the zone link $ln is still there after the delete" }
            Write-Host "  deleted the zone link $ln (read back)"; continue
        }
        if ($other.Count) { Write-Host "  privatelink.database.windows.net is linked to $(($v -split '/')[-1]) already ($($other[0].name))"; continue }
        if ($what) { Write-Host "  WhatIf: link privatelink.database.windows.net to $(($v -split '/')[-1]) ($ln, no auto-registration)"; continue }
        [void](Invoke-EpsArm -Method PUT -Path "$zoneId/virtualNetworkLinks/$ln" -ApiVersion $script:EpsNetApi.dns -Body @{ location = 'global'; tags = @{ product = 'entrapolicysuite'; purpose = 'hybrid-worker' }; properties = @{ virtualNetwork = @{ id = $v }; registrationEnabled = $false } })
        $ok = $false
        for ($i = 0; $i -lt 60 -and -not $ok; $i++) { $l = Invoke-EpsArm -Path "$zoneId/virtualNetworkLinks/$ln" -ApiVersion $script:EpsNetApi.dns -AllowNotFound; $ok = "$($l.properties.provisioningState)" -eq 'Succeeded' -and "$($l.properties.virtualNetworkLinkState)" -eq 'Completed'; if (-not $ok) { Start-Sleep -Seconds 5 } }
        if (-not $ok) { throw "the zone link $ln did not finish within 5 minutes" }
        Write-Host "  linked privatelink.database.windows.net to $(($v -split '/')[-1]) ($ln, read back)" -ForegroundColor Green
    }
}
if ($Remove -and $RemoveDnsLink -and @($PrivateDnsLinkVnetId | Where-Object { "$_".Trim() }).Count) { Write-Host "  the DCs' conditional forwarder for privatelink.database.windows.net stays: EPS never writes DNS - your DNS administrator removes it when no worker or product needs it" -ForegroundColor Yellow }
if (-not $Remove -and (@($PrivateDnsLinkVnetId | Where-Object { "$_".Trim() }).Count -or "$PrivateSqlDnsZoneId".Trim() -or "$DnsForwarderIp".Trim())) {
    Write-Host ''; Get-EpsWorkerDnsForwarderNote -HostType $HostType -ForwarderIp $DnsForwarderIp -SqlServer "$($names.SqlServer).database.windows.net" | ForEach-Object { Write-Host $_ -ForegroundColor Yellow }
}
if ($what) { Write-Host "`nWhatIf: nothing was run." -ForegroundColor Cyan; return }
# SEC-08 row 7 (no person needs database admin rights): an install with the database setup job makes / removes the
# worker's user through it - you only start the job (an Azure right on the resource group), no SQL right.
# DBINIT-GRANTS-ONLY (framework §8.18): adding the worker is only a user + role membership, so it may run beside a
# pipeline run (-Steps grants); removing a user waits for the full setup between runs
$dbJob = Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$($names.DbInitJob)" -ApiVersion $script:EpsApi.acajob -AllowNotFound
if ($dbJob) {
    $r = Invoke-EpsDbInitJob -Ctx @{ TenantId = "$TenantId"; SubscriptionId = "$SubscriptionId"; Names = $names; SolutionRoot = $sol } -Worker $(if ($Remove) { "remove:$WorkerClientId" } else { "$WorkerClientId" }) -UseExisting -Steps $(if ($Remove) { '' } else { 'grants' })
    Write-Host "`n$(if ($Remove) { "Removed the database user $user" } else { "The worker's identity ($WorkerClientId) is the database user $user (role eps_worker) - or, when a database user with its identity already existed under another name, that existing user (role eps_worker; the setup job's log names it)" }) - done by the database setup job ($($r.Execution)), read back." -ForegroundColor Green
    return
}
Invoke-EpsSetupSql -Ctx @{ TenantId = "$TenantId"; SubscriptionId = "$SubscriptionId"; Names = $names; SolutionRoot = $sol } -Script $sql
Write-Host "`n$(if ($Remove) { "Removed the database user $user." } else { "The worker's identity ($WorkerClientId) is the database user $user (role eps_worker)." })" -ForegroundColor Green
