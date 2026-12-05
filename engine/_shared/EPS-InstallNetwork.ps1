# EntraPolicySuite -- the PRIVATE network install (NET-1, DESIGN §2b, owner 2026-11-02: "do you support both public +
# privte network install like pim and si does"): the spoke network and its two subnets, the privatelink DNS zones,
# one private endpoint per data resource (Azure SQL, Key Vault, the job queues, the registry), the Container Apps
# environment inside the network (internal, its own DNS zone), the optional hub peering / zone links, the network
# hand-off for the network team, the DNS check from the install machine, the registry's build pool, the inside check
# and the final read-back that public access is off. Parameter names are SecurityInsight's, so the products read the same.
# PIM's model (New-PimHostingPrerequisites, Convert-PimToPrivate, New-PimHubPrepareScript), copied, not shared.
# Dot-sourced by EPS-Install.ps1. Everything here runs only when $Ctx.Network.Private is set - the public install never
# calls it.

Set-StrictMode -Off
$script:EpsNetApi = @{ net = '2023-09-01'; dns = '2020-06-01'; graph = '2021-03-01'; perm = '2022-04-01'; acrPool = '2019-06-01-preview'; acaexec = '2024-03-01' }
# the privatelink zones a private install needs, by the public DNS suffix of the name it answers for. The job queues
# are the only storage service EPS uses (EPS-Scheduler: <account>.queue.core.windows.net) - no blob, table or file
# endpoint is made.
$script:EpsPrivateZones = [ordered]@{
    'database.windows.net'   = 'privatelink.database.windows.net'
    'vault.azure.net'        = 'privatelink.vaultcore.azure.net'
    'queue.core.windows.net' = 'privatelink.queue.core.windows.net'
    'azurecr.io'             = 'privatelink.azurecr.io'
}
$script:EpsVnetIdRx = '(?i)^/subscriptions/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/resourceGroups/([^/]+)/providers/Microsoft\.Network/virtualNetworks/([^/]+)$'
$script:EpsRgIdRx = '(?i)^/subscriptions/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/resourceGroups/([^/]+?)/?$'
$script:EpsSubnetNameRx = '^[A-Za-z0-9][A-Za-z0-9_.-]{0,78}[A-Za-z0-9_]$'
# the hosts a private install reaches OUTBOUND (the customer's firewall decides; the installer's help lists them)
$script:EpsOutboundHosts = @('graph.microsoft.com', 'login.microsoftonline.com', 'outlook.office365.com', 'management.azure.com', 'invardia.com', 'mcr.microsoft.com (the base images of the build)', 'archive.ubuntu.com and security.ubuntu.com (the OS security updates of the build)')

# ---------------------------------------------------------------- addresses (PURE) ----------------------------------
function ConvertFrom-EpsCidr {
    # 'a.b.c.d/n' -> @{ Start; End; Length; Text } (IPv4, the network address itself - host bits set is refused); $null when not
    param([string]$Cidr)
    if ("$Cidr" -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})$') { return $null }
    $m = $Matches; $o = @([int]$m[1], [int]$m[2], [int]$m[3], [int]$m[4]); $len = [int]$m[5]
    if (@($o | Where-Object { $_ -gt 255 }).Count -or $len -lt 8 -or $len -gt 29) { return $null }
    [uint64]$ip = ([uint64]$o[0] -shl 24) + ([uint64]$o[1] -shl 16) + ([uint64]$o[2] -shl 8) + [uint64]$o[3]
    [uint64]$size = [uint64][math]::Pow(2, 32 - $len)
    if ($ip % $size) { return $null }
    @{ Start = $ip; End = $ip + $size - 1; Length = $len; Text = "$Cidr" }
}
function ConvertTo-EpsCidrText([uint64]$Start, [int]$Length) {
    '{0}.{1}.{2}.{3}/{4}' -f (($Start -shr 24) -band 255), (($Start -shr 16) -band 255), (($Start -shr 8) -band 255), ($Start -band 255), $Length
}
function Test-EpsCidrOverlap($A, $B) { $A -and $B -and $A.Start -le $B.End -and $B.Start -le $A.End }
function Test-EpsCidrInside($Inner, $Outer) { $Inner -and $Outer -and $Inner.Start -ge $Outer.Start -and $Inner.End -le $Outer.End }

# ---------------------------------------------------------------- the plan (PURE) -----------------------------------
function Get-EpsNetworkPlan {
    <#
      PURE. Checks every network parameter of the installer and returns the plan, or @{ Ok = $false; Reason }. -Bound:
      the names the caller GAVE (its $PSBoundParameters.Keys) - a network parameter without -PrivateNetwork is refused,
      never silently ignored. Public (no -PrivateNetwork): @{ Ok; Private = $false } and nothing else.
    #>
    param([Parameter(Mandatory)][hashtable]$P, [string[]]$Bound = @())
    $no = { param($why) @{ Ok = $false; Reason = $why } }
    $netParams = 'VnetId', 'VnetAddressPrefix', 'VnetName', 'AppsSubnetName', 'AppsSubnetPrefix', 'EndpointsSubnetName', 'EndpointsSubnetPrefix', 'PrivateDnsZonesResourceGroupId', 'HubVnetId', 'PeerToHub', 'LinkZonesToHub', 'ConfirmedFromInside', 'InternalRanges', 'FirewallIp'
    if (-not $P.PrivateNetwork) {
        $given = @($netParams | Where-Object { $Bound -contains $_ })
        if ($given) { return (& $no "-$($given -join ', -') belong to a private install: add -PrivateNetwork (or leave them out for the public install)") }
        if ("$($P.WebAppAccess)" -eq 'internal') { return (& $no '-WebAppAccess internal needs -PrivateNetwork (the web app is then reachable from your network only)') }
        return @{ Ok = $true; Private = $false }
    }
    if ($Bound -contains 'WebAppAccess' -and "$($P.WebAppAccess)" -ne 'internal') { return (& $no '-PrivateNetwork means -WebAppAccess internal (no public address); leave -WebAppAccess out or say internal') }
    $plan = [ordered]@{ Ok = $true; Private = $true; WebAppAccess = 'internal'; ConfirmedFromInside = [bool]$P.ConfirmedFromInside
        AppsSubnetName = "$($P.AppsSubnetName)"; EndpointsSubnetName = "$($P.EndpointsSubnetName)"; PeerToHub = [bool]$P.PeerToHub; LinkZonesToHub = [bool]$P.LinkZonesToHub }
    foreach ($k in 'AppsSubnetName', 'EndpointsSubnetName') { if ($plan[$k] -notmatch $script:EpsSubnetNameRx) { return (& $no "-$k '$($plan[$k])' is not a subnet name") } }
    if ($plan.AppsSubnetName -eq $plan.EndpointsSubnetName) { return (& $no '-AppsSubnetName and -EndpointsSubnetName must be two different subnets') }
    if ("$($P.VnetId)") {
        if ("$($P.VnetId)" -notmatch $script:EpsVnetIdRx) { return (& $no "-VnetId '$($P.VnetId)' is not a virtual network resource id (/subscriptions/<id>/resourceGroups/<rg>/providers/Microsoft.Network/virtualNetworks/<name>)") }
        $plan.VnetId = "$($P.VnetId)"; $plan.VnetSubscription = $Matches[1].ToLowerInvariant(); $plan.VnetResourceGroup = $Matches[2]; $plan.VnetName = $Matches[3]; $plan.CreateVnet = $false
        if ($Bound -contains 'VnetAddressPrefix') { return (& $no '-VnetAddressPrefix is only for a network Entra Policy Suite makes - not with -VnetId (your network keeps its own range)') }
        if ($Bound -contains 'VnetName') { return (& $no '-VnetName is only for a network Entra Policy Suite makes - with -VnetId the name is in the id') }
    } else {
        $v = ConvertFrom-EpsCidr "$($P.VnetAddressPrefix)"
        if (-not $v) { return (& $no "-VnetAddressPrefix '$($P.VnetAddressPrefix)' is not an IPv4 network range (a.b.c.d/n, the network address itself)") }
        if ($v.Length -gt 25) { return (& $no "-VnetAddressPrefix $($v.Text) is too small: at least a /25 (two /26 subnets); a /24 is the usual size") }
        if ("$($P.VnetName)" -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}[A-Za-z0-9_]$') { return (& $no "-VnetName '$($P.VnetName)' is not a virtual network name") }
        $plan.CreateVnet = $true; $plan.VnetName = "$($P.VnetName)"; $plan.VnetAddressPrefix = $v.Text
        # default subnets: the first /26 (the environment), the second /26 (the endpoints)
        if (-not "$($P.AppsSubnetPrefix)") { $plan.AppsSubnetPrefix = ConvertTo-EpsCidrText $v.Start 26 }
        if (-not "$($P.EndpointsSubnetPrefix)") { $plan.EndpointsSubnetPrefix = ConvertTo-EpsCidrText ($v.Start + 64) 26 }
    }
    if ("$($P.AppsSubnetPrefix)") { $plan.AppsSubnetPrefix = "$($P.AppsSubnetPrefix)" }
    if ("$($P.EndpointsSubnetPrefix)") { $plan.EndpointsSubnetPrefix = "$($P.EndpointsSubnetPrefix)" }
    $a = if ($plan.AppsSubnetPrefix) { ConvertFrom-EpsCidr $plan.AppsSubnetPrefix }; $e = if ($plan.EndpointsSubnetPrefix) { ConvertFrom-EpsCidr $plan.EndpointsSubnetPrefix }
    if ($plan.AppsSubnetPrefix -and -not $a) { return (& $no "-AppsSubnetPrefix '$($plan.AppsSubnetPrefix)' is not an IPv4 network range") }
    if ($plan.EndpointsSubnetPrefix -and -not $e) { return (& $no "-EndpointsSubnetPrefix '$($plan.EndpointsSubnetPrefix)' is not an IPv4 network range") }
    if ($a -and $a.Length -gt 27) { return (& $no "-AppsSubnetPrefix $($a.Text) is too small for a Container Apps environment: at least a /27") }
    if ($e -and $e.Length -gt 28) { return (& $no "-EndpointsSubnetPrefix $($e.Text) is too small: at least a /28") }
    if ($a -and $e -and (Test-EpsCidrOverlap $a $e)) { return (& $no "-AppsSubnetPrefix $($a.Text) and -EndpointsSubnetPrefix $($e.Text) overlap") }
    if ($plan.CreateVnet) {
        $v = ConvertFrom-EpsCidr $plan.VnetAddressPrefix
        foreach ($s in @($a, $e)) { if ($s -and -not (Test-EpsCidrInside $s $v)) { return (& $no "the subnet range $($s.Text) is not inside -VnetAddressPrefix $($v.Text)") } }
    }
    if ("$($P.PrivateDnsZonesResourceGroupId)") {
        if ("$($P.PrivateDnsZonesResourceGroupId)" -notmatch $script:EpsRgIdRx) { return (& $no "-PrivateDnsZonesResourceGroupId '$($P.PrivateDnsZonesResourceGroupId)' is not a resource group id (/subscriptions/<id>/resourceGroups/<name>)") }
        $plan.ZonesRgId = "$($P.PrivateDnsZonesResourceGroupId)".TrimEnd('/')
    }
    if ("$($P.HubVnetId)") {
        if ("$($P.HubVnetId)" -notmatch $script:EpsVnetIdRx) { return (& $no "-HubVnetId '$($P.HubVnetId)' is not a virtual network resource id") }
        $plan.HubVnetId = "$($P.HubVnetId)"; $plan.HubName = $Matches[3]
        if ($plan.VnetId -and $plan.VnetId -eq $plan.HubVnetId) { return (& $no '-HubVnetId is the same network as -VnetId - the hub is the network your clients resolve through, Entra Policy Suite runs in a spoke') }
    } elseif ($plan.PeerToHub -or $plan.LinkZonesToHub) { return (& $no '-PeerToHub and -LinkZonesToHub need -HubVnetId') }
    # framework rule 11d: the return route for the customer's internal ranges -> the hub firewall (both answers, or none)
    $ranges = @(@($P.InternalRanges) | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    foreach ($r in $ranges) { if (-not (ConvertFrom-EpsCidr $r)) { return (& $no "-InternalRanges '$r' is not an IPv4 network range (a.b.c.d/n, the network address itself)") } }
    $fw = "$($P.FirewallIp)".Trim()
    if ($fw -and ($fw -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$' -or @($Matches[1..4] | Where-Object { [int]$_ -gt 255 }).Count)) { return (& $no "-FirewallIp '$fw' is not an IPv4 address") }
    if ([bool]$ranges.Count -ne [bool]$fw) { return (& $no '-InternalRanges and -FirewallIp go together (the ranges, and the firewall they go back through)') }
    $plan.InternalRanges = $ranges; $plan.FirewallIp = $fw
    $plan
}

function Test-EpsNetworkPrerequisites {
    <#
      Installer rule 8 (framework §0, from a real install 2026-11-03: the central DNS group lacked two zones, found only
      AFTER resources were made): EVERY prerequisite of the chosen network options, checked BEFORE anything is created -
      the spoke network (-VnetId) and its two subnets (each there, or a range given to make it), the hub (-HubVnetId),
      the central zones' resource group and EVERY privatelink zone EPS needs in it (-PrivateDnsZonesResourceGroupId).
      Reads only (ARM GETs). Returns the missing ones as plain sentences, ALL at once (empty = ready).
    #>
    param([Parameter(Mandatory)]$Ctx)
    $net = $Ctx.Network; $miss = [System.Collections.Generic.List[string]]::new()
    if (-not $net -or -not $net.Private) { return @() }
    $read = { param($id, $api) try { @{ Ok = $true; Value = (Invoke-EpsArm -Path $id -ApiVersion $api -AllowNotFound) } } catch { @{ Ok = $false; Error = (("$($_.Exception.Message)" -split '->')[-1]).Trim() } } }
    if ($net.VnetId) {
        $v = & $read $net.VnetId $script:EpsNetApi.net
        if (-not $v.Ok) { $miss.Add("the network $($net.VnetName) (-VnetId) cannot be read with your sign-in: $($v.Error)") }
        elseif (-not $v.Value) { $miss.Add("the network -VnetId $($net.VnetId) does not exist") }
        else {
            foreach ($s in @(@{ Name = $net.AppsSubnetName; Prefix = $net.AppsSubnetPrefix; Param = 'AppsSubnetPrefix'; For = 'the Container Apps environment' }, @{ Name = $net.EndpointsSubnetName; Prefix = $net.EndpointsSubnetPrefix; Param = 'EndpointsSubnetPrefix'; For = 'the private endpoints' })) {
                if ($s.Prefix) { continue }   # a range given: the install makes the subnet
                $sr = & $read "$($net.VnetId)/subnets/$($s.Name)" $script:EpsNetApi.net
                if ($sr.Ok -and -not $sr.Value) { $miss.Add("the subnet $($s.Name) (for $($s.For)) is not in $($net.VnetName) - create it, or give -$($s.Param) so the install makes it") }
                elseif (-not $sr.Ok) { $miss.Add("the subnet $($s.Name) in $($net.VnetName) cannot be read with your sign-in: $($sr.Error)") }
                elseif ($s.Param -eq 'EndpointsSubnetPrefix') {
                    # framework rule 11b: your subnet hosts the registry's build pool - its way out, read before anything is made
                    $o = Get-EpsSubnetOutbound -Subnet $sr.Value
                    if (-not $o.Ok) { $miss.Add((Get-EpsOutboundCustomerStep -Subnet $s.Name -Reason $o.Reason)) }
                }
            }
        }
    }
    # framework rule 16: a 401 / 403 on a scope OUTSIDE the install's resource group that the install only reads (the hub,
    # the central zones) is a customer task with a warning, never a stop. The spoke network is where the install builds,
    # so without rights there it cannot go on (that one stays on the list).
    $denied = { param($r) -not $r.Ok -and "$($r.Error)" -match '^(401|403)\b' }
    $task = { param($t) $net.Notes += $t; if ($null -eq $net.Warnings) { $net.Warnings = @() }; $net.Warnings += $t }
    if ($net.HubVnetId) {
        $h = & $read $net.HubVnetId $script:EpsNetApi.net
        if (& $denied $h) { & $task "the hub network $($net.HubName) cannot be read with your sign-in ($(("$($h.Error)" -split ':')[0])): the overlap check with the hub was skipped, and the peering and the hub links are for your network team (on the hand-off list)" }
        elseif (-not $h.Ok) { $miss.Add("the hub network $($net.HubName) (-HubVnetId) cannot be read with your sign-in: $($h.Error)") }
        elseif (-not $h.Value) { $miss.Add("the hub network -HubVnetId $($net.HubVnetId) does not exist") }
    }
    if ($net.ZonesRgId) {
        # every zone EPS needs, each read (a missing resource group shows as every zone missing)
        foreach ($z in $script:EpsPrivateZones.Values) {
            $zr = & $read "$($net.ZonesRgId)/providers/Microsoft.Network/privateDnsZones/$z" $script:EpsNetApi.dns
            if (& $denied $zr) { & $task "the private DNS zone $z in $(($net.ZonesRgId -split '/')[-1]) cannot be read with your sign-in ($(("$($zr.Error)" -split ':')[0])): your network team adds the records for it (the hand-off list has them) and links it to the spoke"; $net.ZonesDenied = $true }
            elseif (-not $zr.Ok) { $miss.Add("the private DNS zone $z cannot be read in $(($net.ZonesRgId -split '/')[-1]): $($zr.Error)") }
            elseif (-not $zr.Value) { $miss.Add("the private DNS zone $z is not in $(($net.ZonesRgId -split '/')[-1]) - create it there (Entra Policy Suite needs it for $(@($script:EpsPrivateZones.Keys | Where-Object { $script:EpsPrivateZones[$_] -eq $z })[0]))") }
        }
    }
    @($miss)
}

function Get-EpsPrivateEndpointAddresses {
    <#
      NET1-PE-ADDRESS (the NET-1 live proof 2026-11-03; framework installer rule 10): a private endpoint's fqdn -> address
      map. Azure leaves properties.customDnsConfigs EMPTY when the endpoint has a private DNS zone group (EPS always
      attaches one), so the addresses are read, in order, from: (1) the endpoint's network interface - each
      ipConfiguration's privateLinkConnectionProperties.fqdns + privateIPAddress; (2) the zone group's recordSets
      (fqdn + ipAddresses); (3) customDnsConfigs. Reads only. -Pe: the endpoint as ARM returned it.
    #>
    param([Parameter(Mandatory)]$Pe, [string]$PePath)
    $map = @{}
    $add = { param($fqdn, $ip) $k = "$fqdn".Trim().TrimEnd('.').ToLowerInvariant(); if ($k -and "$ip" -and -not $map.ContainsKey($k)) { $map[$k] = "$ip" } }
    foreach ($nic in @($Pe.properties.networkInterfaces)) {
        if (-not "$($nic.id)") { continue }
        $n = Invoke-EpsArm -Path "$($nic.id)" -ApiVersion $script:EpsNetApi.net -AllowNotFound
        foreach ($ic in @($n.properties.ipConfigurations)) {
            foreach ($q in @($ic.properties.privateLinkConnectionProperties.fqdns)) { & $add $q $ic.properties.privateIPAddress }
        }
    }
    if ($PePath) {
        $zg = Invoke-EpsArm -Path "$PePath/privateDnsZoneGroups" -ApiVersion $script:EpsNetApi.net -AllowNotFound
        foreach ($g in @($zg.value)) { foreach ($zc in @($g.properties.privateDnsZoneConfigs)) { foreach ($rs in @($zc.properties.recordSets)) { if (@($rs.ipAddresses).Count) { & $add $rs.fqdn @($rs.ipAddresses)[0] } } } }
    }
    foreach ($c in @($Pe.properties.customDnsConfigs)) { if ($c.fqdn -and @($c.ipAddresses).Count) { & $add $c.fqdn @($c.ipAddresses)[0] } }
    $map
}

function Get-EpsZoneLinkName {
    # the name of a zone's link to a network: the network's name + a hash of its full id (two networks of the same name
    # in two resource groups get two links); at most 80 characters
    param([Parameter(Mandatory)][string]$VnetId)
    $h = -join ([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($VnetId.ToLowerInvariant()))[0..3] | ForEach-Object { $_.ToString('x2') })
    $n = ($VnetId -split '/')[-1]
    "link-$($n.Substring(0, [math]::Min(60, $n.Length)))-$h"
}

function Confirm-EpsZoneLink {
    # framework rule 13: a zone's link to a network counts only when READ BACK - it is there, it points at that network,
    # and Azure says it is done (provisioningState Succeeded, virtualNetworkLinkState Completed). Waits up to ~5 minutes.
    param([Parameter(Mandatory)][string]$ZoneId, [Parameter(Mandatory)][string]$VnetId, $Ctx)
    $zone = ($ZoneId -split '/')[-1]; $net = ($VnetId -split '/')[-1]
    $p = "$ZoneId/virtualNetworkLinks/$(Get-EpsZoneLinkName -VnetId $VnetId)"
    for ($i = 0; $i -lt 30; $i++) {
        $l = Invoke-EpsArm -Path $p -ApiVersion $script:EpsNetApi.dns -AllowNotFound
        if (-not $l) { throw "the private DNS zone $zone has no link to $net after it was made" }
        if ("$($l.properties.virtualNetwork.id)" -ne $VnetId) { throw "the link of the private DNS zone $zone points at $($l.properties.virtualNetwork.id), not $net" }
        $st = "$($l.properties.provisioningState)"; $ls = "$($l.properties.virtualNetworkLinkState)"
        if ($st -in 'Failed', 'Canceled') { throw "the link of the private DNS zone $zone to $net is '$st'" }
        if ($st -in '', 'Succeeded' -and $ls -in '', 'Completed') { return }
        Start-Sleep -Seconds ($Ctx.PollSeconds ?? 10)
    }
    throw "the link of the private DNS zone $zone to $net is still '$st' / '$ls' after 5 minutes"
}

function Get-EpsPeeringNames {
    param([Parameter(Mandatory)][string]$SpokeVnetId, [Parameter(Mandatory)][string]$HubVnetId)
    $s = ($SpokeVnetId -split '/')[-1]; $h = ($HubVnetId -split '/')[-1]
    @{ Spoke = "peer-$s-to-$h"; Hub = "peer-$h-to-$s" }
}

function Get-EpsPrivateEndpointSpecs {
    # PURE. One private endpoint per data resource: what it points at, its group, its zone, the names it answers for.
    # The registry answers for TWO names (the login server and the data endpoint where the layers move) - both need an A
    # record or a pull logs in and then hangs (PIM's trap).
    param([Parameter(Mandatory)]$Ctx)
    $n = $Ctx.Names; $rg = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)"
    @(
        [ordered]@{ Key = 'registry'; Step = 'registryendpoint'; Target = "$rg/providers/Microsoft.ContainerRegistry/registries/$($n.Registry)"; GroupId = 'registry'; Zone = 'privatelink.azurecr.io'
                    Fqdns = @("$($n.Registry).azurecr.io", "$($n.Registry).$($Ctx.Location).data.azurecr.io"); Name = "pe-$($n.Registry)-registry" }
        [ordered]@{ Key = 'sql'; Step = 'sqlendpoint'; Target = "$rg/providers/Microsoft.Sql/servers/$($n.SqlServer)"; GroupId = 'sqlServer'; Zone = 'privatelink.database.windows.net'
                    Fqdns = @("$($n.SqlServer).database.windows.net"); Name = "pe-$($n.SqlServer)-sql" }
        [ordered]@{ Key = 'queue'; Step = 'queueendpoint'; Target = "$rg/providers/Microsoft.Storage/storageAccounts/$($n.Storage)"; GroupId = 'queue'; Zone = 'privatelink.queue.core.windows.net'
                    Fqdns = @("$($n.Storage).queue.core.windows.net"); Name = "pe-$($n.Storage)-queue" }
        [ordered]@{ Key = 'vault'; Step = 'keyvaultendpoint'; Target = "$rg/providers/Microsoft.KeyVault/vaults/$($n.KeyVault)"; GroupId = 'vault'; Zone = 'privatelink.vaultcore.azure.net'
                    Fqdns = @("$($n.KeyVault).vault.azure.net"); Name = "pe-$($n.KeyVault)-vault" }
    )
}

function Get-EpsARecordFor {
    # PURE. 'example.database.windows.net' -> @{ Zone = 'privatelink.database.windows.net'; Record = 'example' }
    param([Parameter(Mandatory)][string]$Fqdn)
    foreach ($suffix in $script:EpsPrivateZones.Keys) {
        if ($Fqdn.ToLowerInvariant().EndsWith(".$suffix")) { return @{ Zone = $script:EpsPrivateZones[$suffix]; Record = $Fqdn.Substring(0, $Fqdn.Length - $suffix.Length - 1).ToLowerInvariant() } }
    }
    $null
}

function Test-EpsPrivateIp([string]$Ip) { $Ip -match '^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)' }

# ---------------------------------------------------------------- rights (ARM, read only) --------------------------
function Test-EpsArmActions {
    # may the signed-in person do -Actions at -Scope? Azure's own answer (Microsoft.Authorization/permissions), read
    # BEFORE any change (a hub change is never tried and then half undone). @{ Ok; Missing; Reason }
    param([Parameter(Mandatory)][string]$Scope, [Parameter(Mandatory)][string[]]$Actions)
    $perms = try { @((Invoke-EpsArm -Path "$Scope/providers/Microsoft.Authorization/permissions" -ApiVersion $script:EpsNetApi.perm).value) } catch { return @{ Ok = $false; Missing = $Actions; Reason = "your rights on $Scope cannot be read: $($_.Exception.Message)" } }
    $missing = @(foreach ($a in $Actions) {
        $allowed = @($perms | Where-Object { $p = $_; @($p.actions | Where-Object { $a -like $_ }).Count -and -not @($p.notActions | Where-Object { $a -like $_ }).Count }).Count
        if (-not $allowed) { $a }
    })
    @{ Ok = -not $missing.Count; Missing = $missing; Reason = $(if ($missing.Count) { "you may not $($missing -join ', ') on $Scope" } else { 'ok' }) }
}

# ---------------------------------------------------------------- the steps -----------------------------------------
function Get-EpsSpokeVnetId([Parameter(Mandatory)]$Ctx) {
    $net = $Ctx.Network
    if ($net.VnetId) { return $net.VnetId }
    "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($Ctx.Names.ResourceGroup)/providers/Microsoft.Network/virtualNetworks/$($net.VnetName)"
}

function Read-EpsNetworkFacts {
    # what a resumed install no longer has in memory: the subnet ids, the endpoint addresses, the environment's domain
    param([Parameter(Mandatory)]$Ctx)
    $net = $Ctx.Network; $vid = Get-EpsSpokeVnetId $Ctx
    if (-not $net.AppsSubnetId) { $net.AppsSubnetId = "$vid/subnets/$($net.AppsSubnetName)"; $net.EndpointsSubnetId = "$vid/subnets/$($net.EndpointsSubnetName)" }
    if (-not $net.EndpointIps) { $net.EndpointIps = @{} }
    if (-not $net.ZoneIds) {
        # which zones are EPS's own and which the customer's (the hub links and the hand-off need it)
        $net.ZoneIds = @{}; $net.ZoneSource = @{}
        foreach ($z in $script:EpsPrivateZones.Values) {
            $own = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($Ctx.Names.ResourceGroup)/providers/Microsoft.Network/privateDnsZones/$z"
            if ($net.ZonesRgId) { $net.ZoneIds[$z] = "$($net.ZonesRgId)/providers/Microsoft.Network/privateDnsZones/$z"; $net.ZoneSource[$z] = 'customer' }
            elseif (Invoke-EpsArm -Path $own -ApiVersion $script:EpsNetApi.dns -AllowNotFound) { $net.ZoneIds[$z] = $own; $net.ZoneSource[$z] = 'eps' }
        }
    }
    if (-not $net.ZoneSource) { $net.ZoneSource = @{} }
    foreach ($s in Get-EpsPrivateEndpointSpecs -Ctx $Ctx) {
        if (@($s.Fqdns | Where-Object { $net.EndpointIps[$_] }).Count -eq $s.Fqdns.Count) { continue }
        $pePath = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($Ctx.Names.ResourceGroup)/providers/Microsoft.Network/privateEndpoints/$($s.Name)"
        $pe = Invoke-EpsArm -Path $pePath -ApiVersion $script:EpsNetApi.net -AllowNotFound
        if ($pe) { $a = Get-EpsPrivateEndpointAddresses -Pe $pe -PePath $pePath; foreach ($k in $a.Keys) { $net.EndpointIps[$k] = $a[$k] } }
    }
    if (-not $net.EnvDomain) {
        $ce = Invoke-EpsArm -Path "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($Ctx.Names.ResourceGroup)/providers/Microsoft.App/managedEnvironments/$($Ctx.Names.Environment)" -ApiVersion $script:EpsApi.aca -AllowNotFound
        if ($ce) { $net.EnvDomain = "$($ce.properties.defaultDomain)".ToLowerInvariant(); $net.EnvStaticIp = "$($ce.properties.staticIp)" }
    }
    if ($net.EnvDomain -and -not $net.EnvZoneId) {
        $ez = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($Ctx.Names.ResourceGroup)/providers/Microsoft.Network/privateDnsZones/$($net.EnvDomain)"
        if (Invoke-EpsArm -Path $ez -ApiVersion $script:EpsNetApi.dns -AllowNotFound) { $net.EnvZoneId = $ez }
    }
}

function Invoke-EpsNetworkStep {
    <#
      The spoke and its two subnets. A network EPS makes (-VnetAddressPrefix): vnet-eps with snet-eps-apps (delegated to
      Container Apps) and snet-eps-endpoints (no delegation; private endpoint network policies Enabled, so NSG and
      route tables apply). Your network (-VnetId): only a MISSING subnet is created, and an existing EMPTY apps subnet is
      delegated - nothing else on it changes (never its private endpoint policies). A range that overlaps is refused.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $net = $Ctx.Network; $vid = Get-EpsSpokeVnetId $Ctx; $api = $script:EpsNetApi.net
    $vnet = Invoke-EpsArm -Path $vid -ApiVersion $api -AllowNotFound
    if (-not $vnet) {
        if (-not $net.CreateVnet) { throw "the network $vid does not exist (or you cannot read it)" }
        $vnet = Invoke-EpsArm -Method PUT -Path $vid -ApiVersion $api -Body @{ location = $Ctx.Location; tags = @{ product = 'EntraPolicySuite' }; properties = @{ addressSpace = @{ addressPrefixes = @($net.VnetAddressPrefix) } } }
    }
    if ("$($vnet.location)" -and "$($vnet.location)".Replace(' ', '').ToLowerInvariant() -ne $Ctx.Location) { throw "the network $($vnet.name) is in '$($vnet.location)', the install in '$($Ctx.Location)' - a private install needs its network in the same region" }
    $space = @(@($vnet.properties.addressSpace.addressPrefixes) | ForEach-Object { ConvertFrom-EpsCidr $_ } | Where-Object { $_ })
    # overlap with the hub is refused (a peering of overlapping ranges cannot be made) - when the hub can be read
    if ($net.HubVnetId) {
        $hub = try { Invoke-EpsArm -Path $net.HubVnetId -ApiVersion $api -AllowNotFound } catch { $null }
        foreach ($h in @($hub.properties.addressSpace.addressPrefixes)) { foreach ($s in $space) { if (Test-EpsCidrOverlap (ConvertFrom-EpsCidr $h) $s) { throw "the spoke range $($s.Text) overlaps the hub's $h - refused (they cannot be peered)" } } }
    }
    foreach ($role in 'Apps', 'Endpoints') {
        $name = $net["$($role)SubnetName"]; $sid = "$vid/subnets/$name"
        $sub = Invoke-EpsArm -Path $sid -ApiVersion $api -AllowNotFound
        if (-not $sub) {
            $pfx = $net["$($role)SubnetPrefix"]
            if (-not $pfx) { throw "the subnet $name does not exist in $($vnet.name): give -$($role)SubnetPrefix (a free range inside the network) to create it" }
            $c = ConvertFrom-EpsCidr $pfx
            if (-not @($space | Where-Object { Test-EpsCidrInside $c $_ }).Count) { throw "-$($role)SubnetPrefix $pfx is not inside the network's range ($(@($vnet.properties.addressSpace.addressPrefixes) -join ', '))" }
            foreach ($o in @(Invoke-EpsArm -Path "$vid/subnets" -ApiVersion $api -AllowNotFound).value) {
                foreach ($op in @($o.properties.addressPrefix) + @($o.properties.addressPrefixes) | Where-Object { $_ }) { if (Test-EpsCidrOverlap $c (ConvertFrom-EpsCidr $op)) { throw "-$($role)SubnetPrefix $pfx overlaps the subnet $($o.name) ($op) - refused" } }
            }
            $props = @{ addressPrefix = $pfx; privateEndpointNetworkPolicies = 'Enabled' }
            if ($role -eq 'Apps') { $props.delegations = @(@{ name = 'aca'; properties = @{ serviceName = 'Microsoft.App/environments' } }) }
            # framework rule 11b: Azure makes new subnets PRIVATE; the registry's build pool runs here and needs a way out
            else { $props.defaultOutboundAccess = $true }
            $sub = Invoke-EpsArm -Method PUT -Path $sid -ApiVersion $api -Body @{ properties = $props }
        } elseif ($role -eq 'Endpoints' -and $net.CreateVnet -and -not (Get-EpsSubnetOutbound -Subnet $sub).Ok) {
            # EPS's own subnet (an earlier run, made private by Azure): default outbound access on - nothing else changes
            if (@($sub.properties.delegations | Where-Object { $_ }).Count) { throw "the subnet $name is delegated to $(@($sub.properties.delegations | ForEach-Object { $_.properties.serviceName }) -join ', ') - private endpoints need a subnet without a delegation" }
            $p2 = @{}; foreach ($k in $sub.properties.PSObject.Properties.Name) { if ($k -notin 'provisioningState', 'etag', 'purpose', 'ipConfigurations', 'privateEndpoints') { $p2[$k] = $sub.properties.$k } }
            $p2.defaultOutboundAccess = $true
            $sub = Invoke-EpsArm -Method PUT -Path $sid -ApiVersion $api -Body @{ properties = $p2 }
        } else {
            $dl = @(@($sub.properties.delegations) | ForEach-Object { "$($_.properties.serviceName)" } | Where-Object { $_ })
            $len = (ConvertFrom-EpsCidr "$(@($sub.properties.addressPrefix) + @($sub.properties.addressPrefixes) | Where-Object { $_ } | Select-Object -First 1)").Length
            if ($role -eq 'Apps') {
                if ($len -gt 27) { throw "the subnet $name is a /$len - a Container Apps environment needs at least a /27" }
                if ($dl -and $dl -notcontains 'Microsoft.App/environments') { throw "the subnet $name is delegated to $($dl -join ', ') - the environment needs a subnet delegated to Microsoft.App/environments (or an empty one)" }
                if (-not $dl) {
                    if (@($sub.properties.ipConfigurations | Where-Object { $_ }).Count -or @($sub.properties.privateEndpoints | Where-Object { $_ }).Count -or @($sub.properties.serviceAssociationLinks | Where-Object { $_ }).Count) { throw "the subnet $name is in use - the environment needs an empty subnet" }
                    # the subnet as it is, plus the delegation - nothing else changes
                    $p2 = @{}; foreach ($k in $sub.properties.PSObject.Properties.Name) { if ($k -notin 'provisioningState', 'etag', 'purpose') { $p2[$k] = $sub.properties.$k } }
                    $p2.delegations = @(@{ name = 'aca'; properties = @{ serviceName = 'Microsoft.App/environments' } })
                    $sub = Invoke-EpsArm -Method PUT -Path $sid -ApiVersion $api -Body @{ properties = $p2 }
                }
            } elseif ($dl) { throw "the subnet $name is delegated to $($dl -join ', ') - private endpoints need a subnet without a delegation" }
        }
        $net["$($role)SubnetId"] = $sid
    }
    $net.ResolvedVnetId = $vid
    # framework rule 11d: on a spoke EPS makes, with the customer's internal ranges and firewall, the return route
    if ($net.CreateVnet -and @($net.InternalRanges).Count -and $net.FirewallIp) { Invoke-EpsReturnRouteStep -Ctx $Ctx }
}

function Get-EpsReturnRouteBody {
    # PURE. rt-eps: one route per internal range -> the hub firewall (VirtualAppliance), BGP propagation off (a learned
    # route must never take the replies another way)
    param([Parameter(Mandatory)]$Ctx)
    $net = $Ctx.Network
    @{ location = $Ctx.Location; tags = @{ product = 'EntraPolicySuite' }
       properties = @{ disableBgpRoutePropagation = $true
           routes = @(foreach ($r in @($net.InternalRanges)) { @{ name = "to-$($r -replace '[./]', '-')"; properties = @{ addressPrefix = $r; nextHopType = 'VirtualAppliance'; nextHopIpAddress = $net.FirewallIp } } }) } }
}

function Invoke-EpsReturnRouteStep {
    <#
      Framework rule 11d (SI at a customer: the private web app timed out from the LAN - DNS right, peering Connected, but
      the replies to the on-prem range took Azure's default route): rt-eps in the install's resource group, attached to the
      apps subnet, both READ BACK. Only on a spoke EPS makes; on the customer's network it is on the hand-off list.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $net = $Ctx.Network; $api = $script:EpsNetApi.net
    $rtId = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($Ctx.Names.ResourceGroup)/providers/Microsoft.Network/routeTables/rt-eps"
    [void](Invoke-EpsArm -Method PUT -Path $rtId -ApiVersion $api -Body (Get-EpsReturnRouteBody -Ctx $Ctx))
    $sid = $net.AppsSubnetId
    $sub = Invoke-EpsArm -Path $sid -ApiVersion $api
    if ("$($sub.properties.routeTable.id)" -ne $rtId) {
        # the subnet as it is, plus the route table - nothing else changes (read-only lists left out)
        $p2 = @{}; foreach ($k in $sub.properties.PSObject.Properties.Name) { if ($k -notin 'provisioningState', 'etag', 'purpose', 'ipConfigurations', 'privateEndpoints', 'serviceAssociationLinks', 'resourceNavigationLinks', 'ipConfigurationProfiles') { $p2[$k] = $sub.properties.$k } }
        $p2.routeTable = @{ id = $rtId }
        [void](Invoke-EpsArm -Method PUT -Path $sid -ApiVersion $api -Body @{ properties = $p2 })
    }
    # read back: the table (every range -> the firewall, BGP off) and the subnet's link to it
    $rt = Invoke-EpsArm -Path $rtId -ApiVersion $api
    $miss = @(foreach ($r in @($net.InternalRanges)) { if (-not @(@($rt.properties.routes) | Where-Object { "$($_.properties.addressPrefix)" -eq $r -and "$($_.properties.nextHopType)" -eq 'VirtualAppliance' -and "$($_.properties.nextHopIpAddress)" -eq $net.FirewallIp }).Count) { $r } })
    if ($miss.Count -or $rt.properties.disableBgpRoutePropagation -ne $true) { throw "the route table rt-eps does not read back as made (missing: $($miss -join ', '); BGP propagation off: $($rt.properties.disableBgpRoutePropagation))" }
    if ("$((Invoke-EpsArm -Path $sid -ApiVersion $api).properties.routeTable.id)" -ne $rtId) { throw "the apps subnet $($net.AppsSubnetName) does not read back with rt-eps attached" }
    $net.ReturnRoute = "rt-eps on $($net.AppsSubnetName): $(@($net.InternalRanges) -join ', ') -> $($net.FirewallIp) (VirtualAppliance, BGP propagation off), read back"
}

function Get-EpsLinkedZones {
    # the privatelink zones that ALREADY answer in the spoke (a zone of the same name linked to it from anywhere): zone
    # name -> zone id. Azure Resource Graph, read only. Only for a network the customer brought (-VnetId).
    param([Parameter(Mandatory)][string]$VnetId)
    $q = "resources | where type =~ 'microsoft.network/privatednszones/virtualnetworklinks' | where tolower(tostring(properties.virtualNetwork.id)) == '$($VnetId.ToLowerInvariant())' | project id"
    $r = Invoke-EpsArm -Method POST -Path '/providers/Microsoft.ResourceGraph/resources' -ApiVersion $script:EpsNetApi.graph -Body @{ query = $q }
    $out = @{}
    foreach ($row in @($r.data)) { $zid = "$($row.id)" -replace '(?i)/virtualNetworkLinks/[^/]+$', ''; $out[($zid -split '/')[-1].ToLowerInvariant()] = $zid }
    $out
}

function Invoke-EpsDnsZonesStep {
    <#
      The privatelink zones. With -PrivateDnsZonesResourceGroupId: the customer's central zones are USED and nothing is
      written there (a missing zone or a missing link to the spoke goes on the hand-off list); no spoke-local zone of the
      same name is made. Without it: a zone the spoke already links is reused, any other is made in EPS's resource group
      and linked to the spoke. Ambiguous (the spoke links a same-name zone from elsewhere AND central zones are given):
      refused - the names would resolve from two places.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $net = $Ctx.Network; $rg = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($Ctx.Names.ResourceGroup)"; $vid = Get-EpsSpokeVnetId $Ctx; $api = $script:EpsNetApi.dns
    $linked = if ($net.VnetId) { try { Get-EpsLinkedZones -VnetId $vid } catch { $net.Notes += "the zones already linked to $($net.VnetName) could not be read ($($_.Exception.Message)) - check that no same-name zone answers there"; @{} } } else { @{} }
    $net.ZoneIds = @{}; $net.ZoneSource = @{}; $net.MissingZones = @(); $net.MissingLinks = @()
    foreach ($z in $script:EpsPrivateZones.Values) {
        $other = $linked[$z]
        if ($net.ZonesRgId) {
            if ($other -and -not $other.StartsWith("$($net.ZonesRgId)/", [StringComparison]::OrdinalIgnoreCase)) { throw "ambiguous DNS: the network already links '$z' from $other, and -PrivateDnsZonesResourceGroupId names other zones - refused, nothing changed. Run again without -PrivateDnsZonesResourceGroupId to use the zone the network already links" }
            $zid = "$($net.ZonesRgId)/providers/Microsoft.Network/privateDnsZones/$z"
            # framework rule 16: the customer's zones cannot be read (401 / 403) - a customer task (the preflight warned), not a stop
            $zr = try { Invoke-EpsArm -Path $zid -ApiVersion $api -AllowNotFound } catch { if ("$_" -match '-> (401|403):') { 'denied' } else { throw } }
            if ($zr -eq 'denied') { $net.ZoneIds[$z] = $zid; $net.ZoneSource[$z] = 'customer'; $net.MissingLinks += $z; continue }
            if ($zr) {
                $net.ZoneIds[$z] = $zid; $net.ZoneSource[$z] = 'customer'
                if (-not $other) { $net.MissingLinks += $z }
            } else { throw "the private DNS zone $z is not in $(($net.ZonesRgId -split '/')[-1]) - the preflight checks every zone before anything is made; create it and run the install again" }
            continue
        }
        if ($other) { $net.ZoneIds[$z] = $other; $net.ZoneSource[$z] = 'reused'; continue }
        $zid = "$rg/providers/Microsoft.Network/privateDnsZones/$z"
        [void](Invoke-EpsArm -Method PUT -Path $zid -ApiVersion $api -Body @{ location = 'global'; tags = @{ product = 'EntraPolicySuite' } })
        [void](Invoke-EpsArm -Method PUT -Path "$zid/virtualNetworkLinks/$(Get-EpsZoneLinkName -VnetId $vid)" -ApiVersion $api -Body @{ location = 'global'; properties = @{ virtualNetwork = @{ id = $vid }; registrationEnabled = $false } })
        Confirm-EpsZoneLink -ZoneId $zid -VnetId $vid -Ctx $Ctx
        $net.ZoneIds[$z] = $zid; $net.ZoneSource[$z] = 'eps'
    }
}

function Invoke-EpsPrivateEndpointStep {
    # one data resource's private endpoint in the endpoints subnet + its record in the zone (the endpoint's zone group
    # writes the A record(s) - for the registry both names). Reads back the addresses it got.
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Key)
    $net = $Ctx.Network; Read-EpsNetworkFacts -Ctx $Ctx
    $s = @(Get-EpsPrivateEndpointSpecs -Ctx $Ctx | Where-Object { $_.Key -eq $Key })[0]
    $pe = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($Ctx.Names.ResourceGroup)/providers/Microsoft.Network/privateEndpoints/$($s.Name)"
    [void](Invoke-EpsArm -Method PUT -Path $pe -ApiVersion $script:EpsNetApi.net -Body @{ location = $Ctx.Location; tags = @{ product = 'EntraPolicySuite' }
        properties = @{ subnet = @{ id = $net.EndpointsSubnetId }; privateLinkServiceConnections = @(@{ name = $s.Name; properties = @{ privateLinkServiceId = $s.Target; groupIds = @($s.GroupId) } }) } })
    if (-not $net.ZoneIds) { $net.ZoneIds = @{} }
    if (-not $net.ZoneIds[$s.Zone]) {
        # resumed: the zone's id is read again (EPS's own, or the customer's)
        $cand = if ($net.ZonesRgId) { "$($net.ZonesRgId)/providers/Microsoft.Network/privateDnsZones/$($s.Zone)" } else { "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($Ctx.Names.ResourceGroup)/providers/Microsoft.Network/privateDnsZones/$($s.Zone)" }
        if (Invoke-EpsArm -Path $cand -ApiVersion $script:EpsNetApi.dns -AllowNotFound) { $net.ZoneIds[$s.Zone] = $cand }
    }
    if ($net.ZoneIds[$s.Zone]) {
        try { [void](Invoke-EpsArm -Method PUT -Path "$pe/privateDnsZoneGroups/default" -ApiVersion $script:EpsNetApi.net -Body @{ properties = @{ privateDnsZoneConfigs = @(@{ name = $s.Zone.Replace('.', '-'); properties = @{ privateDnsZoneId = $net.ZoneIds[$s.Zone] } }) } }) }
        catch {
            # framework rule 16: no right to write records in the customer's zone (401 / 403) - a customer task, not a stop;
            # the DNS check then waits for the records (the hand-off list has them)
            if ("$_" -notmatch '-> (401|403):' -or $net.ZoneSource[$s.Zone] -ne 'customer') { throw }
            $net.Notes += "the records of $($s.Name) could not be written in your zone $($s.Zone) with your sign-in: your network team adds them (the hand-off list has them)"
        }
    }
    $r = Invoke-EpsArm -Path $pe -ApiVersion $script:EpsNetApi.net
    $st = "$(@($r.properties.privateLinkServiceConnections)[0].properties.privateLinkServiceConnectionState.status)"
    if ($st -and $st -ne 'Approved') { throw "the private endpoint $($s.Name) is '$st', not Approved" }
    $a = Get-EpsPrivateEndpointAddresses -Pe $r -PePath $pe; foreach ($k in $a.Keys) { $net.EndpointIps[$k] = $a[$k] }   # NET1-PE-ADDRESS: the NIC first, never customDnsConfigs alone
    $miss = @($s.Fqdns | Where-Object { -not $net.EndpointIps[$_.ToLowerInvariant()] })
    if ($miss) { throw "the private endpoint $($s.Name) gives no address for $($miss -join ', ')" }
}

function New-EpsPrivateEnvironmentBody {
    # PURE. The environment inside the spoke: the apps subnet, internal (no public address), workload profiles
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$LawCustomerId, [Parameter(Mandatory)][string]$LawKey)
    @{ location = $Ctx.Location; tags = @{ product = 'EntraPolicySuite'; version = $Ctx.Version }
       properties = @{ workloadProfiles = @(@{ name = 'Consumption'; workloadProfileType = 'Consumption' })
           vnetConfiguration = @{ infrastructureSubnetId = $Ctx.Network.AppsSubnetId; internal = $true }
           appLogsConfiguration = @{ destination = 'log-analytics'; logAnalyticsConfiguration = @{ customerId = $LawCustomerId; sharedKey = $LawKey } } } }
}

function Invoke-EpsEnvironmentDnsStep {
    # the environment's own zone (its default domain) in EPS's resource group, always: '@', '*' and '*.internal' to its
    # static address; linked to the spoke
    param([Parameter(Mandatory)]$Ctx)
    $net = $Ctx.Network; $net.EnvDomain = $null; Read-EpsNetworkFacts -Ctx $Ctx
    if (-not $net.EnvDomain -or -not $net.EnvStaticIp) { throw "the environment $($Ctx.Names.Environment) reports no default domain / static address yet" }
    $api = $script:EpsNetApi.dns
    $zid = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($Ctx.Names.ResourceGroup)/providers/Microsoft.Network/privateDnsZones/$($net.EnvDomain)"
    [void](Invoke-EpsArm -Method PUT -Path $zid -ApiVersion $api -Body @{ location = 'global'; tags = @{ product = 'EntraPolicySuite' } })
    foreach ($r in '@', '*', '*.internal') { [void](Invoke-EpsArm -Method PUT -Path "$zid/A/$r" -ApiVersion $api -Body @{ properties = @{ ttl = 300; aRecords = @(@{ ipv4Address = $net.EnvStaticIp }) } }) }
    $vid = Get-EpsSpokeVnetId $Ctx
    [void](Invoke-EpsArm -Method PUT -Path "$zid/virtualNetworkLinks/$(Get-EpsZoneLinkName -VnetId $vid)" -ApiVersion $api -Body @{ location = 'global'; properties = @{ virtualNetwork = @{ id = $vid }; registrationEnabled = $false } })
    Confirm-EpsZoneLink -ZoneId $zid -VnetId $vid -Ctx $Ctx
    $net.EnvZoneId = $zid
}

function Find-EpsHubPeering {
    <# PURE. The spoke's peering whose remote network IS the hub (any name; ids compared case-insensitive, no trailing '/') ->
       @{ Name; State } or $null. #>
    param([object[]]$Peerings = @(), [Parameter(Mandatory)][string]$HubVnetId)
    $want = "$HubVnetId".Trim().TrimEnd('/').ToLowerInvariant()
    foreach ($p in @($Peerings)) {
        if (-not $p) { continue }
        $rid = "$($p.properties.remoteVirtualNetwork.id)".Trim().TrimEnd('/').ToLowerInvariant()
        if ($rid -and $rid -eq $want) { return @{ Name = "$($p.name)"; State = "$($p.properties.peeringState)" } }
    }
    $null
}

function Invoke-EpsHubStep {
    <#
      Optional, both off by default (the hub owner does them, or runs the generated prepare-hub script). -PeerToHub: both
      sides of the peering, only when Azure says you may write both (read BEFORE any change); never half a peering - when
      the second side fails, the first is deleted again. -LinkZonesToHub: EPS's own zones linked to the hub (the
      customer's central zones are never touched). Whatever is not done goes on the hand-off list. @{ Peering; Links }
    #>
    param([Parameter(Mandatory)]$Ctx)
    $net = $Ctx.Network; $out = @{ Peering = 'not asked'; Links = 'not asked' }
    if (-not $net.HubVnetId) { $net.Hub = $out; return $out }
    Read-EpsNetworkFacts -Ctx $Ctx
    $api = $script:EpsNetApi.net; $spoke = Get-EpsSpokeVnetId $Ctx; $hub = $net.HubVnetId
    $pn = Get-EpsPeeringNames -SpokeVnetId $spoke -HubVnetId $hub
    $body = { param($remote) @{ properties = @{ remoteVirtualNetwork = @{ id = $remote }; allowVirtualNetworkAccess = $true; allowForwardedTraffic = $true; allowGatewayTransit = $false; useRemoteGateways = $false } } }
    # 2.1.83 (a customer report, 2026-11-30): a spoke already peered with the hub under ANOTHER name (the customer's own peering) is done -
    # the hand-off list says so, and -PeerToHub makes no second one (Azure allows one peering per remote network). A list
    # that cannot be read changes nothing (the step goes on as before).
    $ex = $null
    try { $ex = Find-EpsHubPeering -Peerings @((Invoke-EpsArm -Path "$spoke/virtualNetworkPeerings" -ApiVersion $api -AllowNotFound).value) -HubVnetId $hub } catch { $ex = $null }
    if ($ex -and $ex.State -eq 'Connected') { $out.Peering = "Connected (the existing peering '$($ex.Name)')" }
    # (EPS's OWN peering name that is not Connected - e.g. the hub side deleted - is repaired by -PeerToHub as before)
    elseif ($net.PeerToHub -and $ex -and $ex.Name -ne $pn.Spoke) { $out.Peering = "not made - the spoke already has the peering '$($ex.Name)' to the hub, state $($ex.State) (on the hand-off list)" }
    elseif ($net.PeerToHub) {
        $need = @('Microsoft.Network/virtualNetworks/virtualNetworkPeerings/write', 'Microsoft.Network/virtualNetworks/peer/action')
        $rs = Test-EpsArmActions -Scope $spoke -Actions $need; $rh = Test-EpsArmActions -Scope $hub -Actions $need
        if (-not $rs.Ok -or -not $rh.Ok) { $out.Peering = "not made - $(@($rs, $rh | Where-Object { -not $_.Ok } | ForEach-Object Reason) -join '; ') (on the hand-off list)" }
        else {
            $sp = "$spoke/virtualNetworkPeerings/$($pn.Spoke)"; $hp = "$hub/virtualNetworkPeerings/$($pn.Hub)"
            $hadSpoke = [bool](Invoke-EpsArm -Path $sp -ApiVersion $api -AllowNotFound)
            [void](Invoke-EpsArm -Method PUT -Path $sp -ApiVersion $api -Body (& $body $hub))
            try { [void](Invoke-EpsArm -Method PUT -Path $hp -ApiVersion $api -Body (& $body $spoke)) }
            catch {
                if (-not $hadSpoke) { try { [void](Invoke-EpsArm -Method DELETE -Path $sp -ApiVersion $api -AllowNotFound) } catch { } }
                throw "the hub side of the peering could not be made ($($_.Exception.Message)) - the spoke side was removed again (never half a peering)"
            }
            $state = ''
            for ($i = 0; $i -lt 12; $i++) {
                $a = Invoke-EpsArm -Path $sp -ApiVersion $api; $b = Invoke-EpsArm -Path $hp -ApiVersion $api
                $state = "$($a.properties.peeringState)/$($b.properties.peeringState)"
                if ($state -eq 'Connected/Connected') { break }
                Start-Sleep -Seconds ($Ctx.PollSeconds ?? 10)
            }
            if ($state -ne 'Connected/Connected') { throw "the peering is $state, not Connected on both sides" }
            $out.Peering = "Connected ($($pn.Spoke) / $($pn.Hub))"
        }
    }
    if ($net.LinkZonesToHub) {
        $r = Test-EpsArmActions -Scope $hub -Actions @('Microsoft.Network/virtualNetworks/join/action')
        if (-not $r.Ok) { $out.Links = "not made - $($r.Reason) (on the hand-off list)" }
        else {
            $own = @(@($net.ZoneIds.Keys | Where-Object { $net.ZoneSource[$_] -eq 'eps' } | ForEach-Object { $net.ZoneIds[$_] }) + @($net.EnvZoneId) | Where-Object { $_ })
            foreach ($zid in $own) { [void](Invoke-EpsArm -Method PUT -Path "$zid/virtualNetworkLinks/$(Get-EpsZoneLinkName -VnetId $hub)" -ApiVersion $script:EpsNetApi.dns -Body @{ location = 'global'; properties = @{ virtualNetwork = @{ id = $hub }; registrationEnabled = $false } }); Confirm-EpsZoneLink -ZoneId $zid -VnetId $hub -Ctx $Ctx }
            $out.Links = "$($own.Count) zone(s) linked to the hub (each read back)"
        }
    }
    $net.Hub = $out; $out
}

function Get-EpsNetworkHandoff {
    <#
      PURE (from what the steps found). The network team's list: the peering, the zones and their exact A records, the
      outbound hosts, and the check to run. Lines of text.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $net = $Ctx.Network; $spoke = Get-EpsSpokeVnetId $Ctx
    $L = [System.Collections.Generic.List[string]]::new()
    $L.Add("Entra Policy Suite $($Ctx.Version) - network hand-off for $($Ctx.Names.ResourceGroup) ($($Ctx.Location))")
    $L.Add("Spoke network: $spoke$(if ($net.VnetAddressPrefix) { " ($($net.VnetAddressPrefix))" })")
    $L.Add("  apps subnet $($net.AppsSubnetName) (delegated to Microsoft.App/environments), endpoints subnet $($net.EndpointsSubnetName)")
    $L.Add('')
    $L.Add('1. Peering with your hub')
    if (-not $net.HubVnetId) { $L.Add('   No -HubVnetId was given: peer the spoke above with the network your clients and your DNS resolver use (both directions, allow virtual network access and forwarded traffic, no gateway transit).') }
    elseif ("$($net.Hub.Peering)" -like 'Connected*') { $L.Add("   Done: $($net.Hub.Peering)") }
    else {
        $pn = Get-EpsPeeringNames -SpokeVnetId $spoke -HubVnetId $net.HubVnetId
        $L.Add("   To do ($($net.Hub.Peering)): '$($pn.Hub)' on $($net.HubVnetId) -> the spoke, and '$($pn.Spoke)' on the spoke -> the hub;")
        $L.Add('   allow virtual network access and forwarded traffic, no gateway transit, no remote gateways. prepare-hub-entrapolicysuite.ps1 does it.')
    }
    $L.Add('')
    $L.Add('2. DNS: these names must resolve to these addresses wherever the install, the hybrid worker or your browser resolves them')
    $L.Add('   (link the zones to your hub, or add the records to your DNS):')
    foreach ($s in Get-EpsPrivateEndpointSpecs -Ctx $Ctx) {
        foreach ($f in $s.Fqdns) {
            $rec = Get-EpsARecordFor -Fqdn $f
            $L.Add(("   {0,-58} A {1,-15}  zone {2}, record '{3}'" -f $f, $(if ($net.EndpointIps -and $net.EndpointIps[$f.ToLowerInvariant()]) { $net.EndpointIps[$f.ToLowerInvariant()] } else { '(the endpoint''s address)' }), $rec.Zone, $rec.Record))
        }
    }
    if ($net.EnvDomain) { foreach ($r in '@', '*', '*.internal') { $L.Add(("   {0,-58} A {1,-15}  zone {2}, record '{3}' (the web app)" -f $(if ($r -eq '@') { $net.EnvDomain } else { "$r.$($net.EnvDomain)" }), $net.EnvStaticIp, $net.EnvDomain, $r)) } }
    foreach ($z in @($net.MissingZones | Where-Object { $_ })) { $L.Add("   MISSING in your zones resource group $($net.ZonesRgId): the zone $z - create it there and link it to the spoke (Entra Policy Suite writes nothing there)") }
    foreach ($z in @($net.MissingLinks | Where-Object { $_ })) { $L.Add("   Your zone $z is not linked to the spoke: link it ($($net.ZonesRgId))") }
    if ($net.HubVnetId) { $L.Add("   Zone links to the hub: $($net.Hub.Links)") }
    $L.Add('')
    $L.Add('3. Outbound HTTPS from the apps subnet (default outbound, or allow them on your firewall):')
    foreach ($h in $script:EpsOutboundHosts) { $L.Add("   $h") }
    $L.Add('')
    # framework rule 11d: the return route - made and read back on a spoke EPS makes with the answers, else named here
    $L.Add('3b. The return route on the apps subnet (when your clients reach the spoke through a hub firewall):')
    if ($net.ReturnRoute) { $L.Add("   Done: $($net.ReturnRoute)") }
    else {
        $rr = if (@($net.InternalRanges).Count) { "$(@($net.InternalRanges) -join ', ') -> $($net.FirewallIp)" } else { '<your internal ranges> -> <your firewall''s private address>' }
        $L.Add("   To do: a route table on $($net.AppsSubnetName) with $rr (next hop type VirtualAppliance), BGP route propagation OFF.")
        $L.Add('   Replies time out without it: they leave by Azure''s default route instead of back through the firewall.')
    }
    $L.Add('')
    $L.Add('4. The check, from a machine in your network: each name above answers with its private address, e.g.')
    $L.Add("   Resolve-DnsName $($Ctx.Names.SqlServer).database.windows.net   (expect $(if ($net.EndpointIps) { $net.EndpointIps["$($Ctx.Names.SqlServer).database.windows.net"] } else { 'the private address' }))")
    $L.Add('   Then run the install again from that machine - it resumes.')
    foreach ($x in @($net.Notes)) { if ($x) { $L.Add("Note: $x") } }
    @($L)
}

function New-EpsHubPrepareScript {
    <#
      The script the hub owner runs (PIM's New-PimHubPrepareScript, copied): ONE self-contained file, PowerShell 7, a
      browser sign-in as the hub owner, no module, no other file. Without -Apply it prints its plan. With -Apply: the hub
      side of the peering (and the spoke side when that account may write it), EPS's zones linked to the hub, and - when
      the installing person's object id is baked in - Network Contributor for them on the hub (so a re-run of the
      install with -PeerToHub / -LinkZonesToHub can finish). It never deletes anything; running it twice is safe.
      Returns @{ FileName; Text }.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $net = $Ctx.Network; $spoke = Get-EpsSpokeVnetId $Ctx; $hub = $net.HubVnetId
    if (-not $hub) { throw 'no -HubVnetId: there is no hub to prepare' }
    $pn = Get-EpsPeeringNames -SpokeVnetId $spoke -HubVnetId $hub
    $zones = @(@($net.ZoneIds.Keys | Where-Object { $net.ZoneSource[$_] -eq 'eps' } | ForEach-Object { $net.ZoneIds[$_] }) + @($net.EnvZoneId) | Where-Object { $_ })
    foreach ($v in @($spoke, $hub) + $zones) { if ("$v" -match "['`"``\r\n]") { throw "a value contains a quote or a line break: '$v'" } }
    $oid = if ("$($Ctx.Person.PrincipalType)" -in '', 'User' -and "$($Ctx.Person.ObjectId)" -match '^[0-9a-fA-F-]{36}$') { "$($Ctx.Person.ObjectId)" } else { '' }
    # the browser sign-in, exactly as the loaded EPS-SignIn.ps1 defines it (one source; the file carries a copy)
    $fns = foreach ($f in 'Test-EpsCloudShell', 'ConvertFrom-EpsJwt', 'Save-EpsToken', 'Get-EpsInteractiveToken') {
        $c = Get-Command -Name $f -CommandType Function -ErrorAction SilentlyContinue
        if (-not $c) { throw "the sign-in helper $f is not loaded - the hub script would not be complete" }
        $fd = $c.ScriptBlock.Ast; if ($fd -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $fd = $fd.Parent }
        ($fd.Extent.Text -replace "`r`n", "`n")
    }
    $L = [System.Collections.Generic.List[string]]::new()
    $L.Add('<#'); $L.Add('.SYNOPSIS')
    $L.Add("    Entra Policy Suite - PREPARE THE HUB NETWORK for the spoke $(($spoke -split '/')[-1]). Generated $([datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm')) UTC by the Entra Policy Suite install.")
    $L.Add('.DESCRIPTION')
    $L.Add('    Run it as the owner of the hub network: PowerShell 7 on any machine, a browser sign-in, no Azure CLI, no module, no')
    $L.Add('    other file. Without -Apply it only shows what it would do. It never deletes anything; running it twice is safe.')
    $L.Add("      1. the peering '$($pn.Hub)' on the hub -> the spoke (and '$($pn.Spoke)' on the spoke -> the hub when you may write the spoke)")
    foreach ($z in $zones) { $L.Add("      -  links the private DNS zone $(($z -split '/')[-1]) to the hub") }
    if ($oid) { $L.Add("      2. Network Contributor on the hub for the person who installs Entra Policy Suite ($oid), so the install can finish its side") }
    $L.Add('      3. shows the state of both sides of the peering.')
    $L.Add('.PARAMETER Apply'); $L.Add('    Make the changes. Without it the script prints its plan and changes nothing.')
    $L.Add('.NOTES')
    $L.Add('    Needs: Network Contributor (or Owner) on the hub network; Private DNS Zone Contributor on the zones above to link them;')
    $L.Add('    Owner or User Access Administrator on the hub network for step 2. Reaches login.microsoftonline.com and management.azure.com.')
    $L.Add('#>')
    $L.Add('#Requires -Version 7.0')
    $L.Add('[CmdletBinding()] param([switch]$Apply)')
    $L.Add('$ErrorActionPreference = ''Stop''')
    $L.Add("`$HubId = '$hub'"); $L.Add("`$SpokeId = '$spoke'"); $L.Add("`$HubPeering = '$($pn.Hub)'"); $L.Add("`$SpokePeering = '$($pn.Spoke)'")
    $L.Add("`$Zones = @($(($zones | ForEach-Object { "'$_'" }) -join ', '))"); $L.Add("`$Who = '$oid'"); $L.Add("`$TenantId = '$($Ctx.TenantId)'")
    $L.Add("`$LinkName = '$(Get-EpsZoneLinkName -VnetId $hub)'")
    $L.Add('$script:EpsCliClientId = ''04b07795-8ddb-461a-bbee-02f9e1bf7b46''   # Microsoft Azure CLI public client, over REST (the CLI itself is not used)')
    foreach ($f in $fns) { $L.Add($f) }
    $L.Add(@'
function Arm([string]$Method, [string]$Path, [string]$Api, $Body) {
    $h = @{ Authorization = "Bearer $(Get-EpsInteractiveToken -Resource 'https://management.azure.com' -TenantId $TenantId)" }
    $a = @{ Method = $Method; Uri = "https://management.azure.com$($Path)?api-version=$Api"; Headers = $h; SkipHttpErrorCheck = $true; StatusCodeVariable = 'sc' }
    if ($null -ne $Body) { $a.Body = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 20)); $a.ContentType = 'application/json; charset=utf-8' }   # MAIL-UTF8-1: UTF-8 bytes, charset=utf-8
    $r = Invoke-RestMethod @a
    if ($sc -eq 404 -and $Method -eq 'GET') { return $null }
    if ($sc -ge 400) { throw "$Method $Path -> $sc $($r | ConvertTo-Json -Depth 5 -Compress)" }
    $r
}
$peer = { param($remote) @{ properties = @{ remoteVirtualNetwork = @{ id = $remote }; allowVirtualNetworkAccess = $true; allowForwardedTraffic = $true; allowGatewayTransit = $false; useRemoteGateways = $false } } }
Write-Host "Hub:   $HubId"; Write-Host "Spoke: $SpokeId"
Write-Host "Plan:  peering $HubPeering on the hub; $SpokePeering on the spoke if you may; $($Zones.Count) zone link(s) to the hub$(if ($Who) { "; Network Contributor on the hub for $Who" })"
if (-not $Apply) { Write-Host 'Nothing changed. Run again with -Apply.' -ForegroundColor Yellow; return }
[void](Arm PUT "$HubId/virtualNetworkPeerings/$HubPeering" '2023-09-01' (& $peer $SpokeId))
try { [void](Arm PUT "$SpokeId/virtualNetworkPeerings/$SpokePeering" '2023-09-01' (& $peer $HubId)) } catch { Write-Host "The spoke side is left to the Entra Policy Suite install (-PeerToHub): $($_.Exception.Message)" -ForegroundColor Yellow }
foreach ($z in $Zones) { [void](Arm PUT "$z/virtualNetworkLinks/$LinkName" '2020-06-01' @{ location = 'global'; properties = @{ virtualNetwork = @{ id = $HubId }; registrationEnabled = $false } }) }
if ($Who) {
    $role = "/subscriptions/$(($HubId -split '/')[2])/providers/Microsoft.Authorization/roleDefinitions/4d97b98b-1d4f-4787-a291-c67834d212e7"
    $name = [guid]::new([Security.Cryptography.MD5]::HashData([Text.Encoding]::UTF8.GetBytes("$HubId|$Who".ToLowerInvariant())))
    try { [void](Arm PUT "$HubId/providers/Microsoft.Authorization/roleAssignments/$name" '2022-04-01' @{ properties = @{ roleDefinitionId = $role; principalId = $Who; principalType = 'User' } }) } catch { if ("$_" -notmatch 'RoleAssignmentExists|409') { throw } }
}
$a = Arm GET "$HubId/virtualNetworkPeerings/$HubPeering" '2023-09-01'; $b = Arm GET "$SpokeId/virtualNetworkPeerings/$SpokePeering" '2023-09-01'
Write-Host "Hub side: $($a.properties.peeringState); spoke side: $(if ($b) { $b.properties.peeringState } else { 'not made yet (the install makes it)' })" -ForegroundColor Cyan
'@)
    @{ FileName = 'prepare-hub-entrapolicysuite.ps1'; Text = (($L -join "`n").TrimEnd("`n") + "`n") }
}

function Invoke-EpsHandoffStep {
    # the hand-off list on screen and in <state folder>/network-hand-off.txt; with a hub, the hub owner's script next to it
    param([Parameter(Mandatory)]$Ctx)
    $net = $Ctx.Network; Read-EpsNetworkFacts -Ctx $Ctx
    $lines = Get-EpsNetworkHandoff -Ctx $Ctx
    $net.HandoffText = $lines -join "`n"
    if ($Ctx.StatePath) {
        New-Item -ItemType Directory -Force -Path $Ctx.StatePath | Out-Null
        $net.HandoffPath = Join-Path $Ctx.StatePath 'network-hand-off.txt'
        Set-Content -LiteralPath $net.HandoffPath -Value $net.HandoffText -Encoding utf8
        if ($net.HubVnetId) {
            $h = New-EpsHubPrepareScript -Ctx $Ctx
            $net.HubScriptPath = Join-Path $Ctx.StatePath $h.FileName
            [IO.File]::WriteAllText($net.HubScriptPath, $h.Text, [Text.UTF8Encoding]::new($false))
        }
    }
}

function Invoke-EpsDnsCheckStep {
    <#
      From THIS machine, before any read or write of a data plane (the image upload, SQL): every private name resolves
      to its endpoint's address - the registry's TWO names included. When one does not, the install STOPS (exit 1, it
      resumes) and prints the exact A records the hub (or your DNS) needs. The database steps run from this machine, so a
      private install runs from a machine inside your network.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $net = $Ctx.Network; Read-EpsNetworkFacts -Ctx $Ctx
    $resolve = if ($global:EPS_DnsResolveOverride) { $global:EPS_DnsResolveOverride } else { { param($h) try { @([System.Net.Dns]::GetHostAddresses($h) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.IPAddressToString }) } catch { @() } } }
    $bad = [System.Collections.Generic.List[string]]::new()
    foreach ($s in Get-EpsPrivateEndpointSpecs -Ctx $Ctx) {
        foreach ($f in $s.Fqdns) {
            $want = $net.EndpointIps[$f.ToLowerInvariant()]
            $got = @(& $resolve $f)
            if (-not $want -or $got -notcontains $want) {
                $rec = Get-EpsARecordFor -Fqdn $f
                $bad.Add(("  {0,-58} A {1,-15}  (zone {2}, record '{3}') - this machine got: {4}" -f $f, $(if ($want) { $want } else { '?' }), $rec.Zone, $rec.Record, $(if ($got) { $got -join ' ' } else { 'no answer' })))
            }
        }
    }
    if ($bad.Count) {
        throw ("EPS-WAITING: DNS check from this machine: $($bad.Count) private name(s) do not resolve to their private endpoint. Add these A records (or link the zones to your hub), then run the same command again from a machine in your network - it resumes:`n" +
               ($bad -join "`n") + $(if ($net.HandoffPath) { "`nThe full network hand-off: $($net.HandoffPath)" }))
    }
    @{ Resolved = @(Get-EpsPrivateEndpointSpecs -Ctx $Ctx | ForEach-Object { $_.Fqdns }).Count }
}

function Get-EpsSubnetOutbound {
    <#
      Framework rule 11b (SI at a customer, twice: a build pool in a private subnet with no way out fails): the subnet's
      outbound path, read only. In order: a NAT gateway; the subnet's route table (0.0.0.0/0 to a firewall / the
      internet / a gateway = a path, 0.0.0.0/0 to None = blocked); Azure's default outbound access (false = a PRIVATE
      subnet with no way out; not set = an older subnet, where Azure's default outbound still applies).
      @{ Ok; Path; Reason }
    #>
    param([Parameter(Mandatory)]$Subnet)
    $p = $Subnet.properties; $name = "$($Subnet.name)"
    if ("$($p.natGateway.id)") { return @{ Ok = $true; Path = "the NAT gateway $(("$($p.natGateway.id)" -split '/')[-1])" } }
    if ("$($p.routeTable.id)") {
        $rt = try { Invoke-EpsArm -Path "$($p.routeTable.id)" -ApiVersion $script:EpsNetApi.net -AllowNotFound } catch { $null }
        if (-not $rt) { return @{ Ok = $false; Reason = "the route table of the subnet $name ($(("$($p.routeTable.id)" -split '/')[-1])) cannot be read with your sign-in, so its way out cannot be checked" } }
        $def = @(@($rt.properties.routes) | Where-Object { $_ -and "$($_.properties.addressPrefix)" -eq '0.0.0.0/0' })[0]
        if ($def) {
            $hop = "$($def.properties.nextHopType)"
            if ($hop -eq 'None') { return @{ Ok = $false; Reason = "the route table $($rt.name) on the subnet $name sends 0.0.0.0/0 to None (no way out)" } }
            return @{ Ok = $true; Path = "the route 0.0.0.0/0 -> $hop$(if ("$($def.properties.nextHopIpAddress)") { " $($def.properties.nextHopIpAddress)" }) in $($rt.name)" }
        }
    }
    if ($p.defaultOutboundAccess -eq $false) { return @{ Ok = $false; Reason = "the subnet $name is private (default outbound access off) and has no NAT gateway and no 0.0.0.0/0 route" } }
    @{ Ok = $true; Path = $(if ($p.defaultOutboundAccess -eq $true) { 'default outbound access (on)' } else { "Azure's default outbound access (not set on this older subnet)" }) }
}

function Get-EpsOutboundCustomerStep([string]$Subnet, [string]$Reason) {
    "the registry's build pool runs in the subnet $Subnet and must reach the internet (the base images, Azure): $Reason. " +
    "Give it a way out - attach a NAT gateway, or a route 0.0.0.0/0 to your firewall (allow: $($script:EpsOutboundHosts -join ', ')), or turn default outbound access on - then run the install again"
}

function Invoke-EpsAgentPoolStep {
    # the registry's build pool INSIDE the spoke (endpoints subnet): with public access off, ACR Tasks can reach the
    # registry only from there (PIM: New-PimHostingPrerequisites -AcrAgentPoolName). Premium only. Framework rule 11b:
    # the subnet's way out is read BEFORE the pool is made - a pool in a subnet with none fails.
    param([Parameter(Mandatory)]$Ctx)
    Read-EpsNetworkFacts -Ctx $Ctx
    $sub = Invoke-EpsArm -Path $Ctx.Network.EndpointsSubnetId -ApiVersion $script:EpsNetApi.net -AllowNotFound
    if (-not $sub) { throw "the subnet $($Ctx.Network.EndpointsSubnetName) for the registry's build pool does not exist" }
    $out = Get-EpsSubnetOutbound -Subnet $sub
    if (-not $out.Ok) { throw (Get-EpsOutboundCustomerStep -Subnet $Ctx.Network.EndpointsSubnetName -Reason $out.Reason) }
    $Ctx.Network.PoolOutbound = $out.Path
    $p ="/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($Ctx.Names.ResourceGroup)/providers/Microsoft.ContainerRegistry/registries/$($Ctx.Names.Registry)/agentPools/$($Ctx.Names.AgentPool)"
    $have = Invoke-EpsArm -Path $p -ApiVersion $script:EpsNetApi.acrPool -AllowNotFound
    # framework rule 15: a pool left Failed / Canceled (an earlier run) is made again, never waited on
    # framework rule 11g (owner 2026-11-05): tier S2, 0 instances - it runs only while it builds (Invoke-EpsAcrBuild scales
    # it to 2 and back to 0); a pool of another tier (made before 11g) is made again, as the tier cannot be changed in place
    # framework 11g update (Invardia d3adfdd2, 2026-11-05): the recreate is ONE intent across runs - a delete can take ~14
    # min, longer than one run's wait. A pool found 'Deleting' (an earlier run's delete) is waited for, never deleted
    # again; a pool missing is made (the recreate finished). The delete itself waits WaitMinutes.
    if ($have -and "$($have.properties.provisioningState)" -eq 'Deleting') {
        $poll = [math]::Max(0, [int]($Ctx.PollSeconds ?? 10)); $sw = [Diagnostics.Stopwatch]::StartNew(); $n = 0
        while ($have -and "$($have.properties.provisioningState)" -eq 'Deleting' -and $sw.Elapsed.TotalMinutes -lt $script:EpsBuildPool.WaitMinutes -and $n++ -lt 1000) {
            Start-Sleep -Seconds $poll; $have = Invoke-EpsArm -Path $p -ApiVersion $script:EpsNetApi.acrPool -AllowNotFound }
        if ($have -and "$($have.properties.provisioningState)" -eq 'Deleting') { throw "the registry's build pool $($Ctx.Names.AgentPool) is still being deleted after $($script:EpsBuildPool.WaitMinutes) min - run the install again; it finishes making the pool again" } }
    $tierWrong = $have -and "$($have.properties.tier)" -ne $script:EpsBuildPool.Tier; $sw = $null
    if ($tierWrong -and "$($have.properties.provisioningState)" -notin 'Failed', 'Canceled') { [void](Invoke-EpsArm -Method DELETE -Path $p -ApiVersion $script:EpsNetApi.acrPool -PollSeconds ($Ctx.PollSeconds ?? 10) -WaitSeconds ($script:EpsBuildPool.WaitMinutes * 60)) }
    if (-not $have -or $tierWrong -or "$($have.properties.virtualNetworkSubnetResourceId)" -ne $Ctx.Network.EndpointsSubnetId -or "$($have.properties.provisioningState)" -in 'Failed', 'Canceled') {
        # framework 11g update: Azure refuses to CREATE a pool at count 0 (AgentPoolInvalidCount) - made at 1, then set to
        # 0 below (PATCH, read back) once it is Succeeded
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try { $have = Invoke-EpsArm -Method PUT -Path $p -ApiVersion $script:EpsNetApi.acrPool -Body @{ location = $Ctx.Location; tags = @{ product = 'EntraPolicySuite' }; properties = @{ count = $script:EpsBuildPool.CreateCount; tier = $script:EpsBuildPool.Tier; os = 'Linux'; virtualNetworkSubnetResourceId = $Ctx.Network.EndpointsSubnetId } } -WaitSeconds ([int]$script:EpsBuildPool.CreateWaitMinutes * 60) -PollSeconds ($Ctx.PollSeconds ?? 10) }
        catch {
            if ("$($_.Exception.Message)" -notmatch 'still running after') { throw }
            throw "the registry's build pool $($Ctx.Names.AgentPool) is still being made by Azure (after $([int]$sw.Elapsed.TotalMinutes) min; it can take more than 30 minutes) - run the install again later, it resumes here"
        }
    }
    # HWLAB-1 (found live 2026-11-29): creating a pool can take more than 30 minutes - a pool still being made (this run's PUT
    # or an earlier run's) is waited for up to CreateWaitMinutes IN ALL (one clock with the PUT's own wait), then the run
    # stops with "run again, it resumes"
    if (-not $sw) { $sw = [Diagnostics.Stopwatch]::StartNew() }; $n = 0
    while ("$($have.properties.provisioningState)" -notin 'Succeeded', 'Failed', 'Canceled' -and $sw.Elapsed.TotalMinutes -lt [int]$script:EpsBuildPool.CreateWaitMinutes -and $n++ -lt 1000) { Start-Sleep -Seconds ($Ctx.PollSeconds ?? 10); $have = Invoke-EpsArm -Path $p -ApiVersion $script:EpsNetApi.acrPool }
    if ("$($have.properties.provisioningState)" -notin 'Succeeded', 'Failed', 'Canceled') { throw "the registry's build pool $($Ctx.Names.AgentPool) is still being made by Azure ('$($have.properties.provisioningState)' after $([int]$sw.Elapsed.TotalMinutes) min; it can take more than 30 minutes) - run the install again later, it resumes here" }
    if ("$($have.properties.provisioningState)" -ne 'Succeeded') { throw "the registry's build pool $($Ctx.Names.AgentPool) is '$($have.properties.provisioningState)' - without it the image cannot be built in a private registry" }
    # idle between builds: a pool found running (an earlier run stopped part way) is set back to 0, read back
    if ([int]$have.properties.count -ne $script:EpsBuildPool.IdleCount) { [void](Set-EpsBuildPoolCount -PoolPath $p -Count $script:EpsBuildPool.IdleCount -PollSeconds ($Ctx.PollSeconds ?? 10)) }
    @{ Note = "the build pool $($Ctx.Names.AgentPool) ($($script:EpsBuildPool.Tier), 0 instances between builds) in $($Ctx.Network.EndpointsSubnetName); its way out: $($out.Path)" }
}

function Get-EpsInsideCheckScript {
    # PURE. What the one-time job runs INSIDE the environment, as the engine identity: every private name resolves to a
    # private address, the web app answers (Microsoft's sign-in: an API call without a token 401, a browser page without a session -> the Entra sign-in), and each work
    # job's queue is readable through the queue's private endpoint (the path the queue trigger - KEDA, managed identity -
    # takes for every job type). Exit 0 = proven, 1 = what failed is printed.
    @'
$bad = @()
foreach ($h in ($env:EPS_CHECK_HOSTS -split ',' | Where-Object { $_ })) {
    $a = try { @([Net.Dns]::GetHostAddresses($h) | ForEach-Object { $_.IPAddressToString }) } catch { @() }
    if (-not @($a | Where-Object { $_ -match '^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)' }).Count) { $bad += "dns $h -> $($a -join ' ')" }
}
# HWLAB-1 (live 2026-11-29): the web app scales from zero - the FIRST request waits for a replica to start (well over
# 20 s), so the first call gets 90 s and one more try (also after a 5xx while it starts) before it counts as failed
$hc = [Net.Http.HttpClient]::new([Net.Http.HttpClientHandler]@{ AllowAutoRedirect = $false }); $hc.Timeout = [TimeSpan]::FromSeconds(90)
# 2.1.35: Microsoft's built-in sign-in stands in front of every path - an API call without a token = 401 (the sign-in answered)
$meErr = ''
foreach ($try in 1, 2) { try { $r = $hc.GetAsync("https://$env:EPS_CHECK_WEB/api/me").GetAwaiter().GetResult(); $meErr = $(if ([int]$r.StatusCode -ne 401) { "web /api/me without a token $([int]$r.StatusCode) (expected 401)" } else { '' }); if ([int]$r.StatusCode -ge 500 -and $try -eq 1) { continue }; break } catch { $meErr = "web /api/me $($_.Exception.GetBaseException().Message)" } }
if ($meErr) { $bad += $meErr }
$hc.DefaultRequestHeaders.TryAddWithoutValidation('Accept', 'text/html') | Out-Null; $hc.DefaultRequestHeaders.TryAddWithoutValidation('User-Agent', 'Mozilla/5.0 (Entra Policy Suite inside check)') | Out-Null
try { $r = $hc.GetAsync("https://$env:EPS_CHECK_WEB/").GetAwaiter().GetResult(); if ([int]$r.StatusCode -ne 302 -or "$($r.Headers.Location)" -notmatch '^https://login\.microsoftonline\.com/') { $bad += "web / $([int]$r.StatusCode) $($r.Headers.Location)" } } catch { $bad += "web / $($_.Exception.GetBaseException().Message)" }
$tok = try { (Invoke-RestMethod -Uri "$($env:IDENTITY_ENDPOINT)?api-version=2019-08-01&resource=https://storage.azure.com/&client_id=$($env:EPS_ManagedIdentityClientId)" -Headers @{ 'X-IDENTITY-HEADER' = $env:IDENTITY_HEADER }).access_token } catch { $bad += "token $($_.Exception.Message)"; '' }
foreach ($q in ($env:EPS_CHECK_QUEUES -split ',' | Where-Object { $_ })) {
    try { [void](Invoke-WebRequest -Uri "https://$env:EPS_STORAGE_ACCOUNT.queue.core.windows.net/$q/messages?peekonly=true&numofmessages=1" -Headers @{ Authorization = "Bearer $tok"; 'x-ms-version' = '2021-08-06' } -UseBasicParsing) } catch { $bad += "queue $q $($_.Exception.Message)" }
}
if ($bad) { $bad | ForEach-Object { Write-Host "INSIDE-CHECK FAIL $_" }; exit 1 }
Write-Host 'INSIDE-CHECK OK'; exit 0
'@
}

function New-EpsInsideCheckJobBody {
    # PURE. The one-time job: manual trigger, the engine image and identity, the check script as its command
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$WebFqdn)
    $n = $Ctx.Names; $mi = $Ctx.Identities.EngineIdentity
    $hosts = @(Get-EpsPrivateEndpointSpecs -Ctx $Ctx | ForEach-Object { $_.Fqdns }) + @($WebFqdn)
    $queues = @(Get-EpsDefaultJobSchedule | Where-Object Implemented | ForEach-Object { Get-EpsJobQueueName $_.AcaJobName })
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes((Get-EpsInsideCheckScript)))
    [ordered]@{ location = $Ctx.Location; tags = @{ product = 'EntraPolicySuite'; job = 'InsideCheck' }
        identity = @{ type = 'UserAssigned'; userAssignedIdentities = @{ $mi.Id = @{} } }
        properties = [ordered]@{ environmentId = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.App/managedEnvironments/$($n.Environment)"; workloadProfileName = 'Consumption'
            configuration = [ordered]@{ triggerType = 'Manual'; replicaTimeout = 604800; replicaRetryLimit = 0; manualTriggerConfig = @{ parallelism = 1; replicaCompletionCount = 1 }
                registries = @(@{ server = "$($n.Registry).azurecr.io"; identity = $mi.Id }) }
            template = @{ containers = @(@{ name = 'insidecheck'; image = "$($n.Registry).azurecr.io/$($n.Image):$($Ctx.Version)"; resources = @{ cpu = 0.25; memory = '0.5Gi' }
                command = @('pwsh'); args = @('-NoProfile', '-NonInteractive', '-EncodedCommand', $enc)
                env = @(@{ name = 'EPS_CHECK_HOSTS'; value = ($hosts -join ',') }, @{ name = 'EPS_CHECK_WEB'; value = $WebFqdn }, @{ name = 'EPS_STORAGE_ACCOUNT'; value = $n.Storage }
                        @{ name = 'EPS_CHECK_QUEUES'; value = ($queues -join ',') }, @{ name = 'EPS_ManagedIdentityClientId'; value = $mi.ClientId }) }) } } }
}

function Invoke-EpsInsideCheckStep {
    <#
      Success of a private install is proven from INSIDE the network: the one-time job caj-eps-insidecheck (always tried;
      ARM starts it from anywhere) - a job that ran and FAILED stops the install; else this machine reaching the web app;
      else -ConfirmedFromInside (you checked it yourself). The job is deleted again. @{ Ok; How }
    #>
    param([Parameter(Mandatory)]$Ctx)
    $n = $Ctx.Names; $rg = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)"; $jp = "$rg/providers/Microsoft.App/jobs/$($n.InsideCheckJob)"
    $fqdn = $Ctx.Web.Fqdn
    # HWLAB-1 finding 8: a RESUMED install skips the done web step, so the web app's revision is made to run HERE, before
    # the check that needs it (restarted once when it reads failed) - else a failed revision fails this check for ever
    # (a failure here is said and the check goes on with its own fallbacks: the inside job judges)
    if (Get-Command Wait-EpsWebRevisionReady -ErrorAction SilentlyContinue) {
        try { [void](Wait-EpsWebRevisionReady -AppPath "$rg/providers/Microsoft.App/containerApps/$($n.WebApp)" -PollSeconds ($Ctx.PollSeconds ?? 15)) }
        catch { Write-Host "  WARNING  the web app: $($_.Exception.Message) - the inside check judges it" -ForegroundColor Yellow }
    }
    $job = @{ Ran = $false; Status = ''; Reason = '' }
    try {
        [void](Invoke-EpsArm -Method PUT -Path $jp -ApiVersion $script:EpsApi.acajob -Body (New-EpsInsideCheckJobBody -Ctx $Ctx -WebFqdn $fqdn))
        $s = Invoke-EpsArm -Method POST -Path "$jp/start" -ApiVersion $script:EpsApi.acajob -Body @{}
        $ex = "$($s.name)"; if (-not $ex) { $ex = "$($s.id)" -replace '^.*/', '' }
        if (-not $ex) { throw 'no execution name' }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.Elapsed.TotalSeconds -lt ($Ctx.InsideCheckWaitSeconds ?? 900)) {
            $e = Invoke-EpsArm -Path "$jp/executions/$ex" -ApiVersion $script:EpsNetApi.acaexec -AllowNotFound
            $st = "$($e.properties.status)"
            if ($st -in 'Succeeded', 'Failed', 'Stopped', 'Degraded') { $job = @{ Ran = $true; Status = $st; Reason = "execution $ex" }; break }
            Start-Sleep -Seconds ($Ctx.PollSeconds ?? 15)
        }
        if (-not $job.Ran) { $job.Reason = "execution $ex did not finish in time" }
    } catch { $job.Reason = "$($_.Exception.Message)" }
    finally { try { [void](Invoke-EpsArm -Method DELETE -Path $jp -ApiVersion $script:EpsApi.acajob -AllowNotFound) } catch { } }
    if ($job.Ran -and $job.Status -ne 'Succeeded') { throw "the inside check ($($n.InsideCheckJob), $($job.Reason)) ran INSIDE the network and ended '$($job.Status)': a private name, the web app or a job queue cannot be reached from there - see its log in $($n.Logs) (lines 'INSIDE-CHECK FAIL')" }
    $r = if ($job.Ran) { @{ Ok = $true; How = "inside the environment ($($n.InsideCheckJob)): private DNS, the web app and every job queue through its endpoint" } }
         elseif ((Test-EpsBuiltInSigninAnswers -Fqdn $fqdn -WaitSeconds ($Ctx.InsideMachineWaitSeconds ?? 60) -PollSeconds ($Ctx.PollSeconds ?? 10)).Ok) { @{ Ok = $true; How = "from this machine: the web app answers at https://$fqdn/ (the inside job did not run: $($job.Reason))" } }
         elseif ($Ctx.Network.ConfirmedFromInside) { @{ Ok = $true; How = "-ConfirmedFromInside (the inside job did not run: $($job.Reason); this machine cannot reach the web app)" } }
         else { throw "EPS-WAITING: the private install is not proven from inside the network: the inside job did not run ($($job.Reason)) and this machine cannot reach https://$fqdn/. Run the install again from a machine in your network, or check the web app from one and run again with -ConfirmedFromInside" }
    $Ctx.Network.InsideCheck = $r; $r
}

function Invoke-EpsRetireOldEnvStep {
    <#
      Public -> private: the old public environment goes ONLY after the inside check passed. First everything that named
      its address is moved: the web sign-in registration's redirect URIs / logout URL of the old domain are removed (the
      new address was added by the web app step); no job or app may still live in it. Then it is deleted.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $n = $Ctx.Names; $rg = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)"
    if ($n.PublicEnvironment -eq $n.Environment) { return @{ Retired = $false } }
    if (-not (@($Ctx.Completed) -contains 'insidecheck') -and -not $Ctx.Network.InsideCheck.Ok) { throw 'the old environment is removed only after the inside check passed' }
    $old = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/managedEnvironments/$($n.PublicEnvironment)" -ApiVersion $script:EpsApi.aca -AllowNotFound
    if (-not $old) { return @{ Retired = $false } }
    $oldId = "$($old.id)"; if (-not $oldId) { $oldId = "$rg/providers/Microsoft.App/managedEnvironments/$($n.PublicEnvironment)" }
    $still = @(foreach ($j in @(Get-EpsJobBodies -Ctx $Ctx -Image 'x' | ForEach-Object { "jobs/$($_.Name)" }) + @("containerApps/$($n.WebApp)")) {
        $r = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/$j" -ApiVersion $script:EpsApi.aca -AllowNotFound
        if ($r -and "$($r.properties.environmentId)" -eq $oldId) { $j }
    })
    if ($still) { throw "still in the old environment $($n.PublicEnvironment): $($still -join ', ') - not removed" }
    $dom = "$($old.properties.defaultDomain)".ToLowerInvariant()
    if ($dom -and $Ctx.Web.AppObjectId) {
        $reg = Invoke-EpsGraph -Path "v1.0/applications/$($Ctx.Web.AppObjectId)?`$select=web"
        $keep = @(@($reg.web.redirectUris) | Where-Object { $_ -and "$_".ToLowerInvariant() -notlike "*.$dom/*" })
        $logout = if ("$($reg.web.logoutUrl)".ToLowerInvariant() -like "*.$dom/*") { "https://$($Ctx.Web.Fqdn)/.auth/logout" } else { "$($reg.web.logoutUrl)" }   # 2.1.35: Microsoft's built-in sign-in signs out at /.auth/logout
        if ($keep.Count -ne @($reg.web.redirectUris | Where-Object { $_ }).Count -or $logout -ne "$($reg.web.logoutUrl)") {
            [void](Invoke-EpsGraph -Method PATCH -Path "v1.0/applications/$($Ctx.Web.AppObjectId)" -Body @{ web = @{ redirectUris = $keep; logoutUrl = $logout; implicitGrantSettings = @{ enableIdTokenIssuance = $false; enableAccessTokenIssuance = $false } } })
        }
    }
    [void](Invoke-EpsArm -Method DELETE -Path $oldId -ApiVersion $script:EpsApi.aca -AllowNotFound)
    @{ Retired = $true; Domain = $dom }
}

function Remove-EpsAppInOtherEnvironment {
    # public -> private: a job or an app cannot move to another environment - one that lives in another environment is
    # deleted, so the step re-creates it (same name) in the new one. Nothing happens when it is already where it belongs.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$EnvironmentId)
    $api = if ($Path -like '*/jobs/*') { $script:EpsApi.acajob } else { $script:EpsApi.aca }
    $r = Invoke-EpsArm -Path $Path -ApiVersion $api -AllowNotFound
    if ($r -and "$($r.properties.environmentId)" -and "$($r.properties.environmentId)" -ne $EnvironmentId) { [void](Invoke-EpsArm -Method DELETE -Path $Path -ApiVersion $api -AllowNotFound); return $true }
    $false
}

function Test-EpsPrivateInstallStep {
    # READ-ONLY: the plan of a private install's step (as Test-EpsInstallStep); $null = the public step's plan applies
    param([Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)]$Ctx)
    $n = $Ctx.Names; $net = $Ctx.Network; $rg = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)"
    $has = { param($path, $api) [bool](Invoke-EpsArm -Path $path -ApiVersion $api -AllowNotFound) }
    $vid = Get-EpsSpokeVnetId $Ctx
    switch ($Id) {
        'network' {
            if ($net.CreateVnet -and -not (& $has $vid $script:EpsNetApi.net)) { return @{ Action = 'create'; Detail = "$($net.VnetName) $($net.VnetAddressPrefix): $($net.AppsSubnetName) $($net.AppsSubnetPrefix) (delegated to Microsoft.App/environments), $($net.EndpointsSubnetName) $($net.EndpointsSubnetPrefix)" } }
            return @{ Action = 'update'; Detail = "$vid - a missing subnet is created, an empty apps subnet delegated; nothing else changes" }
        }
        'dnszones' { return @{ Action = 'run'; Detail = $(if ($net.ZonesRgId) { "use the zones in $($net.ZonesRgId) (nothing is written there): $($script:EpsPrivateZones.Values -join ', ')" } else { "$($script:EpsPrivateZones.Values -join ', ') in $($n.ResourceGroup), linked to the spoke (a zone the spoke already links is reused)" }) } }
        'registry' { if (& $has "$rg/providers/Microsoft.ContainerRegistry/registries/$($n.Registry)" $script:EpsApi.acr) { return @{ Action = 'update'; Detail = "$($n.Registry) -> Premium (AcrPull checked; public access closed by the lockdown step)" } }; return @{ Action = 'create'; Detail = "$($n.Registry) (Premium, public access off, no exception)" } }
        'sql' { if (& $has "$rg/providers/Microsoft.Sql/servers/$($n.SqlServer)/databases/$($n.Database)" $script:EpsApi.sql) { return @{ Action = 'exists'; Detail = "$($n.SqlServer)/$($n.Database) (public access closed by the lockdown step)" } }; return @{ Action = 'create'; Detail = "$($n.SqlServer) (Entra-only, public access off, no firewall rule) + $($n.Database) (S0)" } }
        'queues' { if (& $has "$rg/providers/Microsoft.Storage/storageAccounts/$($n.Storage)" $script:EpsApi.st) { return @{ Action = 'update'; Detail = "$($n.Storage) (queues + who may send / read checked; public access closed by the lockdown step)" } }; return @{ Action = 'create'; Detail = "$($n.Storage) (no shared key, public access off) + one queue per work job" } }
        'keyvault' { if (& $has "$rg/providers/Microsoft.KeyVault/vaults/$($n.KeyVault)" $script:EpsWeb.KvApi) { return @{ Action = 'exists'; Detail = "$($n.KeyVault) (key checked; public access closed by the lockdown step)" } }; return @{ Action = 'create'; Detail = "$($n.KeyVault) (Standard, RBAC, purge protection, public access off) + RSA key $($script:EpsWeb.KeyName)" } }
        { $_ -in 'registryendpoint', 'sqlendpoint', 'queueendpoint', 'keyvaultendpoint' } {
            $s = @(Get-EpsPrivateEndpointSpecs -Ctx $Ctx | Where-Object { $_.Step -eq $Id })[0]
            return @{ Action = $(if (& $has "$rg/providers/Microsoft.Network/privateEndpoints/$($s.Name)" $script:EpsNetApi.net) { 'update' } else { 'create' }); Detail = "$($s.Name) in $($net.EndpointsSubnetName) -> $($s.GroupId); records in $($s.Zone): $($s.Fqdns -join ', ')" }
        }
        'environment' {
            if (& $has "$rg/providers/Microsoft.App/managedEnvironments/$($n.Environment)" $script:EpsApi.aca) { return @{ Action = 'exists'; Detail = $n.Environment } }
            $conv = & $has "$rg/providers/Microsoft.App/managedEnvironments/$($n.PublicEnvironment)" $script:EpsApi.aca
            return @{ Action = 'create'; Detail = "$($n.Environment) in $($net.AppsSubnetName), internal (no public address), workload profile Consumption$(if ($conv) { " - REPLACES the public $($n.PublicEnvironment): the jobs and the web app are re-created in it (same identities, database and queues), and $($n.PublicEnvironment) is removed after the inside check" })" }
        }
        'environmentdns' { return @{ Action = 'run'; Detail = "the environment's default domain as a zone in $($n.ResourceGroup): @, *, *.internal -> its static address; linked to the spoke" } }
        'hub' { return @{ Action = 'run'; Detail = $(if (-not $net.HubVnetId) { 'no -HubVnetId: nothing (the peering is on the hand-off list)' } else { "peering: $(if ($net.PeerToHub) { 'both sides, after a check of your rights (never half a peering)' } else { 'not asked (hand-off list)' }); zone links to the hub: $(if ($net.LinkZonesToHub) { 'EPS''s zones, after a check of your rights' } else { 'not asked (hand-off list)' })" }) } }
        'handoff' { return @{ Action = 'run'; Detail = "network-hand-off.txt in the state folder$(if ($net.HubVnetId) { ' + prepare-hub-entrapolicysuite.ps1 for the hub owner' })" } }
        'dnscheck' { return @{ Action = 'run'; Detail = "from this machine: $(@(Get-EpsPrivateEndpointSpecs -Ctx $Ctx | ForEach-Object { $_.Fqdns }) -join ', ') must resolve to their endpoints - stops with the A records when not" } }
        'agentpool' { return @{ Action = 'run'; Detail = "$($n.AgentPool) (S1 x 1) in $($net.EndpointsSubnetName): the image builds run inside the network (the subnet's way out - NAT gateway, route or default outbound access - is read first)" } }
        'insidecheck' { return @{ Action = 'run'; Detail = "one-time job $($n.InsideCheckJob) inside the environment (private DNS, the web app, every job queue through its endpoint), else this machine, else -ConfirmedFromInside" } }
        'retireoldenv' { if (& $has "$rg/providers/Microsoft.App/managedEnvironments/$($n.PublicEnvironment)" $script:EpsApi.aca) { return @{ Action = 'run'; Detail = "remove the old public $($n.PublicEnvironment) (its redirect URIs first) - after the inside check" } }; return @{ Action = 'exists'; Detail = 'no public environment to remove' } }
        'lockdown' { return @{ Action = 'run'; Detail = "public network access Disabled, read back: $($n.SqlServer) (public firewall rules removed), $($n.KeyVault), $($n.Storage), $($n.Registry) - only after the inside check" } }
    }
    $null
}

function Invoke-EpsLockdownStep {
    <#
      The LAST step, only after the inside check passed: public network access Disabled on Azure SQL (its public firewall
      rules removed), Key Vault, the storage account and the registry, then read back - each must say Disabled. A new
      private install created them Disabled (this only proves it); a converted public install is closed here, after its
      endpoints and DNS were proven from inside.
    #>
    param([Parameter(Mandatory)]$Ctx)
    if (-not (@($Ctx.Completed) -contains 'insidecheck') -and -not $Ctx.Network.InsideCheck.Ok) { throw 'public access goes off only after the inside check passed' }
    $n = $Ctx.Names; $rg = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)"
    $targets = @(
        @{ Path = "$rg/providers/Microsoft.Sql/servers/$($n.SqlServer)"; Api = $script:EpsApi.sql; Patch = @{ properties = @{ publicNetworkAccess = 'Disabled' } } }
        @{ Path = "$rg/providers/Microsoft.KeyVault/vaults/$($n.KeyVault)"; Api = $script:EpsWeb.KvApi; Patch = @{ properties = @{ publicNetworkAccess = 'Disabled'; networkAcls = @{ defaultAction = 'Deny'; bypass = 'AzureServices'; ipRules = @(); virtualNetworkRules = @() } } } }   # rule 11: lockdown keeps the bypass
        @{ Path = "$rg/providers/Microsoft.Storage/storageAccounts/$($n.Storage)"; Api = $script:EpsApi.st; Patch = @{ properties = @{ publicNetworkAccess = 'Disabled'; networkAcls = @{ defaultAction = 'Deny'; bypass = 'AzureServices'; ipRules = @(); virtualNetworkRules = @() } } } }   # rule 11: lockdown keeps the bypass
        @{ Path = "$rg/providers/Microsoft.ContainerRegistry/registries/$($n.Registry)"; Api = $script:EpsApi.acr; Patch = @{ properties = @{ publicNetworkAccess = 'Disabled'; networkRuleBypassOptions = 'None' } } }
    )
    foreach ($fw in 'AllowAllWindowsAzureIps', 'AllowSetupHost') { [void](Invoke-EpsArm -Method DELETE -Path "$($targets[0].Path)/firewallRules/$fw" -ApiVersion $script:EpsApi.sql -AllowNotFound) }
    $open = @()
    foreach ($t in $targets) {
        $r = Invoke-EpsArm -Path $t.Path -ApiVersion $t.Api
        if ("$($r.properties.publicNetworkAccess)" -ne 'Disabled') { [void](Invoke-EpsArm -Method PATCH -Path $t.Path -ApiVersion $t.Api -Body $t.Patch); $r = Invoke-EpsArm -Path $t.Path -ApiVersion $t.Api }
        if ("$($r.properties.publicNetworkAccess)" -ne 'Disabled') { $open += ($t.Path -split '/')[-1] }
    }
    if ($open) { throw "public network access is still on for $($open -join ', ') after the change" }
    @{ Closed = 4 }
}

# --------------------------------------------------------- HYBRID-WORKER-1 G2 + G3: the hybrid worker's way to the database
# G2 (public SQL, an Arc / on-premises worker): Azure's "allow Azure services" rule does not cover a server outside Azure -
# one SQL firewall rule per egress IP, named as PIM names its own (epshybridwrk-arc-<worker>-<n>; PIM: pimhybridwrk-arc-...),
# parameter -SqlAllowedPublicIp as PIM's, so a customer sees one way. G3 (private SQL): the standard privatelink zone linked
# to the worker's VNet (or the DCs' / the DNS resolver's), and the DCs' conditional forwarder PRINTED - EPS never writes AD DNS.
function Get-EpsWorkerSqlRuleName {
    # PURE. The rule's name: epshybridwrk-arc-<worker, lower case, only a-z 0-9 ->-<n> (an Azure SQL rule name has no \ / : * ?)
    param([Parameter(Mandatory)][string]$WorkerName, [Parameter(Mandatory)][int]$Index)
    # reviews M/N: the server's computer name as it is - letters, digits, hyphens, at most 60 - never changed, so two names never share rules
    if ($WorkerName -notmatch '^[A-Za-z0-9][A-Za-z0-9-]{0,59}$') { throw "-WorkerName '$WorkerName': give the worker server's computer name (letters, digits and hyphens, at most 60 characters)" }
    "epshybridwrk-arc-$($WorkerName.ToLowerInvariant())-$Index"
}
function Get-EpsWorkerSqlRulePlan {
    <# PURE. -> @{ Put = @(@{ Name; Ip }); Delete = @(names); Keep = @(names) }. The worker's rules are exactly one per -Ip
       (a single address each, IPv4 only - Azure SQL firewall rules are IPv4); a rule of this worker no longer wanted is
       deleted; -Remove deletes every rule of this worker. Rules of other workers and other names are never touched. #>
    param([Parameter(Mandatory)][string]$WorkerName, [string[]]$Ip = @(), $Existing = @(), [switch]$Remove)
    $prefix = (Get-EpsWorkerSqlRuleName -WorkerName $WorkerName -Index 0) -replace '-0$', '-'
    $mine = @(@($Existing) | Where-Object { "$($_.name)" -match "^$([regex]::Escape($prefix))\d+$" })
    $want = [System.Collections.Generic.List[object]]::new()
    if (-not $Remove) {
        $i = 0
        foreach ($x in @($Ip | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)) {
            $a = $null
            # four dotted octets only, normalised (reviews M/N: 010.1.2.3, 1.2.3 and 3232235777 parse too, and slipped past the range check)
            if ($x -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or -not [System.Net.IPAddress]::TryParse($x, [ref]$a) -or $a.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { throw "-SqlAllowedPublicIp '$x' is not an IPv4 address a.b.c.d (an Azure SQL firewall rule takes IPv4)" }
            $n4 = $a.ToString()
            if ($n4 -ne $x) { throw "-SqlAllowedPublicIp '$x' is not written as '$n4' - give it without leading zeros" }
            if ($n4 -match '^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|169\.254\.|0\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|2[3-5]\d\.|198\.1[89]\.|192\.0\.[02]\.|198\.51\.100\.|203\.0\.113\.)') { throw "-SqlAllowedPublicIp '$x' is a private, local, shared or multicast address - give the PUBLIC address the worker's traffic leaves from (its NAT / proxy)" }
            $i++; $want.Add(@{ Name = (Get-EpsWorkerSqlRuleName -WorkerName $WorkerName -Index $i); Ip = $n4 })
        }
    }
    $put = @(foreach ($w in $want) { $have = @($mine | Where-Object { "$($_.name)" -eq $w.Name }); if (-not $have.Count -or "$($have[0].properties.startIpAddress)" -ne $w.Ip -or "$($have[0].properties.endIpAddress)" -ne $w.Ip) { $w } })
    $wantNames = @($want | ForEach-Object { $_.Name })
    @{ Put = $put; Delete = @($mine | Where-Object { "$($_.name)" -notin $wantNames } | ForEach-Object { "$($_.name)" }); Keep = @($wantNames | Where-Object { $_ -notin @($put | ForEach-Object { $_.Name }) }) }
}
function Get-EpsWorkerSqlZoneId {
    # PURE. The zone to link: -PrivateSqlDnsZoneId (only the standard privatelink.database.windows.net), else the install's own
    param([string]$ZoneId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup)
    $ZoneId = "$ZoneId".Trim().TrimEnd('/')
    if ($ZoneId) {
        if ($ZoneId -notmatch '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Network/privateDnsZones/([^/]+)$') { throw "-PrivateSqlDnsZoneId is not a private DNS zone resource id: '$ZoneId'" }
        if ($Matches[1] -ne 'privatelink.database.windows.net') { throw "-PrivateSqlDnsZoneId names zone '$($Matches[1])' - only the standard 'privatelink.database.windows.net' is accepted" }
        return $ZoneId
    }
    "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Network/privateDnsZones/privatelink.database.windows.net"
}
function Get-EpsWorkerZoneLinkName {
    # PURE. A WORKER link's name: link-epshw-<network>-<hash of its id> - never the name of the install's own links
    # (Get-EpsZoneLinkName, link-<network>-<hash>), so -Remove can never delete the install's own link
    param([Parameter(Mandatory)][string]$VnetId)
    $h = -join ([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($VnetId.ToLowerInvariant()))[0..3] | ForEach-Object { $_.ToString('x2') })
    $vn = ($VnetId -split '/')[-1]
    "link-epshw-$($vn.Substring(0, [math]::Min(55, $vn.Length)))-$h"
}
function Get-EpsWorkerDnsForwarderNote {
    <# PURE. The lines to PRINT for the DNS administrator (EPS never writes AD or on-premises DNS): ONE conditional forwarder
       for privatelink.database.windows.net on the DCs. Azure VM DCs: 168.63.129.16 (Azure DNS; the zone linked to the DCs'
       VNet). DCs or a worker on-premises: an Azure DNS Private Resolver INBOUND endpoint (-DnsForwarderIp). #>
    param([Parameter(Mandatory)][ValidateSet('AzureVm', 'Arc')][string]$HostType, [string]$ForwarderIp = '', [Parameter(Mandatory)][string]$SqlServer)
    $z = 'privatelink.database.windows.net'
    $ip = if ("$ForwarderIp".Trim()) { "$ForwarderIp".Trim() } elseif ($HostType -eq 'AzureVm') { '168.63.129.16' } else { '<the Private Resolver inbound endpoint IP>' }
    @(
        "PRIVATE SQL - DNS. The worker asks its DNS servers (normally the DCs). EPS never writes your DNS: the DNS administrator adds ONE conditional forwarder:"
        # review N 4: stored only where every DNS server can reach that address - 168.63.129.16 answers only inside Azure
        $(if ($HostType -eq 'AzureVm' -and -not "$ForwarderIp".Trim()) { "  on each DC that is an Azure VM (not replicated - 168.63.129.16 does not answer on-premises): Add-DnsServerConditionalForwarderZone -Name '$z' -MasterServers $ip" } else { "  Add-DnsServerConditionalForwarderZone -Name '$z' -MasterServers $ip -ReplicationScope Forest   (Forest only when every DNS server in it reaches $ip; else per server, without -ReplicationScope)" })
        $(if ($HostType -eq 'AzureVm') { "  168.63.129.16 answers only inside Azure, from the zones linked to the VNet of the DNS server that ASKS - link the zone to the DCs' VNet too (-PrivateDnsLinkVnetId <dc-vnet-id>)." } else { "  168.63.129.16 does NOT answer on-premises: forward to an Azure DNS Private Resolver INBOUND endpoint reachable over your VPN / ExpressRoute, in a VNet the zone is linked to (-PrivateDnsLinkVnetId <resolver-vnet-id>; -DnsForwarderIp <its ip>)." })
        "  Check on the worker: Resolve-DnsName $SqlServer -> CNAME $(($SqlServer -split '\.')[0]).$z -> a PRIVATE address. Install-EpsHybridWorker.ps1 reads it back (name + TCP 1433)."
    )
}