# EntraPolicySuite -- the PRIVATE network install (NET-1, DESIGN §2b, owner 2026-11-02: "do you support both public +
# privte network install like pim and si does"): the spoke network and its two subnets, the privatelink DNS zones,
# one private endpoint per data resource (Azure SQL, Key Vault, the job queues, the registry), the Container Apps
# environment inside the network (internal, its own DNS zone), the optional hub peering / zone links, the network
# hand-off for the network team, the DNS check INSIDE the network (IN-VNET-1: a one-time job, through ARM - never from the
# install machine), the registry's build pool, the inside check
# and the final read-back that public access is off. Parameter names are SecurityInsight's, so the products read the same.
# PIM's model (New-PimHostingPrerequisites, Convert-PimToPrivate, New-PimHubPrepareScript), copied, not shared.
# Dot-sourced by EPS-Install.ps1. Everything here runs only when $Ctx.Network.Private is set - the public install never
# calls it.

Set-StrictMode -Off
. (Join-Path $PSScriptRoot 'EPS-ArmList.ps1')   # 2.1.125: Get-EpsArmList - every page of an ARM list
$script:EpsNetApi = @{ net = '2023-09-01'; dns = '2020-06-01'; graph = '2021-03-01'; perm = '2022-04-01'; acrPool = '2019-06-01-preview'; acaexec = '2025-01-01' }
# 2.1.122 PRIVATE-NO-TLS-INSPECT-1 point 1: the privatelink zones ($script:EpsPrivateZones), the TLS-exempt hosts
# ($script:EpsTlsExemptHosts), the build pool's service tags and Get-EpsTlsExemptPlanLines live in ONE file the web app's
# Get Started page loads too (EPS-Wizard.ps1) - the same list in the installer, the hand-off and the page
. (Join-Path $PSScriptRoot 'EPS-TlsExempt.ps1')
$script:EpsVnetIdRx = '(?i)^/subscriptions/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/resourceGroups/([^/]+)/providers/Microsoft\.Network/virtualNetworks/([^/]+)$'
$script:EpsRgIdRx = '(?i)^/subscriptions/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/resourceGroups/([^/]+?)/?$'
$script:EpsSubnetNameRx = '^[A-Za-z0-9][A-Za-z0-9_.-]{0,78}[A-Za-z0-9_]$'
# the hosts a private install reaches OUTBOUND (the customer's firewall decides; the installer's help lists them) - 2.1.122
# walk-through S2: built from the ONE list in EPS-TlsExempt.ps1 (the TLS-exempt hosts, the build's nuget and Ubuntu hosts), never a second list
$script:EpsOutboundHosts = @($script:EpsTlsExemptHosts) + @('api.nuget.org (the image build)', "$($script:EpsBuildHttpHosts -join ' and ') on TCP 80 (the OS security updates of the image build)", "$(@($script:EpsOptionalTlsHosts.Keys) -join ' and ') (optional: an hourly check by the image update job; updates still work if blocked)")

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

function Find-EpsZoneLinkToVnet {
    <#
      ZONE-LINK-REUSE-1 (a private install, 2026-12-09): Azure allows ONE link per network per zone, so a zone already linked
      to the network under another name (an older install, the customer's own) refuses EPS's standard name. -> the zone's
      link to THIS network under any name (the link object), or $null. Ids compared in full, case-insensitive, no trailing
      '/'. Every page is read; a list that cannot be read throws.
    #>
    param([Parameter(Mandatory)][string]$ZoneId, [Parameter(Mandatory)][string]$VnetId)
    $want = "$VnetId".Trim().TrimEnd('/'); $p = "$ZoneId/virtualNetworkLinks"; $pages = 0
    while ($p) {
        if (++$pages -gt 50) { throw "the links of the private DNS zone $(($ZoneId -split '/')[-1]) did not end after 50 pages" }
        $b = Invoke-EpsArm -Path $p -ApiVersion $script:EpsNetApi.dns -AllowNotFound
        foreach ($l in @($b.value)) { if ($l -and "$($l.properties.virtualNetwork.id)".Trim().TrimEnd('/') -ieq $want) { return $l } }
        $nl = "$($b.nextLink)".Trim()   # 2.1.123 review: only ARM itself - a nextLink to any other host THROWS (never followed, never read as the end)
        $p = if (-not $nl) { $null } elseif ($nl -match '^https://management\.azure\.com/') { [regex]::Replace($nl, '([?&])api-version=[^&]*&?', '$1').TrimEnd('?', '&') } else { throw "the links of the private DNS zone $(($ZoneId -split '/')[-1]) gave a next page on another host - refused" }
    }
    $null
}

function Set-EpsZoneLink {
    <#
      ZONE-LINK-REUSE-1: links a zone to a network. A link to the SAME network under ANOTHER name is reused - no PUT (Azure
      refuses a second link), read back, the name said. Otherwise the standard name (Get-EpsZoneLinkName) is PUT, as before
      (a link of the standard name is PUT again, so a Failed one is made again). A list that cannot be read changes nothing
      (the standard name is PUT). Read back either way (Confirm-EpsZoneLink). -> @{ Name; Reused }
    #>
    param([Parameter(Mandatory)][string]$ZoneId, [Parameter(Mandatory)][string]$VnetId, $Ctx)
    $std = Get-EpsZoneLinkName -VnetId $VnetId
    $ex = try { Find-EpsZoneLinkToVnet -ZoneId $ZoneId -VnetId $VnetId } catch { $null }
    if ($ex -and "$($ex.name)" -and "$($ex.name)" -ne $std) {
        $name = "$($ex.name)"
        Confirm-EpsZoneLink -ZoneId $ZoneId -VnetId $VnetId -Ctx $Ctx -LinkName $name
        $msg = "the private DNS zone $(($ZoneId -split '/')[-1]) already had a link to $(($VnetId -split '/')[-1]) under the name '$name' - reused (read back), no second link made"
        Write-Host "  NOTE  $msg" -ForegroundColor DarkYellow
        if ($Ctx -and $Ctx.Network) { $Ctx.Network.Notes = @($Ctx.Network.Notes) + @($msg); $Ctx.Network.ReusedLinks = @($Ctx.Network.ReusedLinks | Where-Object { $_ }) + @("$ZoneId/virtualNetworkLinks/$name") }
        return @{ Name = $name; Reused = $true }
    }
    [void](Invoke-EpsArm -Method PUT -Path "$ZoneId/virtualNetworkLinks/$std" -ApiVersion $script:EpsNetApi.dns -Body @{ location = 'global'; properties = @{ virtualNetwork = @{ id = $VnetId }; registrationEnabled = $false } })
    Confirm-EpsZoneLink -ZoneId $ZoneId -VnetId $VnetId -Ctx $Ctx -LinkName $std
    @{ Name = $std; Reused = $false }
}

function Confirm-EpsZoneLink {
    # framework rule 13: a zone's link to a network counts only when READ BACK - it is there, it points at that network,
    # and Azure says it is done (provisioningState Succeeded, virtualNetworkLinkState Completed). Waits up to ~5 minutes.
    # -LinkName: the link to read (ZONE-LINK-REUSE-1: a reused link has another name); none = the zone's link to the network
    # under any name, else the standard name.
    param([Parameter(Mandatory)][string]$ZoneId, [Parameter(Mandatory)][string]$VnetId, $Ctx, [string]$LinkName)
    $zone = ($ZoneId -split '/')[-1]; $net = ($VnetId -split '/')[-1]
    if (-not $LinkName) { $f = try { Find-EpsZoneLinkToVnet -ZoneId $ZoneId -VnetId $VnetId } catch { $null }; $LinkName = if ($f -and "$($f.name)") { "$($f.name)" } else { Get-EpsZoneLinkName -VnetId $VnetId } }
    $p = "$ZoneId/virtualNetworkLinks/$LinkName"
    for ($i = 0; $i -lt 30; $i++) {
        $l = Invoke-EpsArm -Path $p -ApiVersion $script:EpsNetApi.dns -AllowNotFound
        if (-not $l) { throw "the private DNS zone $zone has no link to $net after it was made" }
        if ("$($l.properties.virtualNetwork.id)".Trim().TrimEnd('/') -ne "$VnetId".Trim().TrimEnd('/')) { throw "the link of the private DNS zone $zone points at $($l.properties.virtualNetwork.id), not $net" }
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
    $perms = try { @(@(Get-EpsArmList -Path "$Scope/providers/Microsoft.Authorization/permissions" -ApiVersion $script:EpsNetApi.perm)) } catch { return @{ Ok = $false; Missing = $Actions; Reason = "your rights on $Scope cannot be read: $($_.Exception.Message)" } }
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
        Add-EpsMade -Ctx $Ctx -Id $vid
        if (-not $Ctx.OwnOk) { $Ctx.OwnOk = @{} }; $Ctx.OwnOk[$vid] = @{ Own = $true; Case = 'made'; Why = 'made in this run' }
    } elseif ($net.CreateVnet) {
        # OWN-RESOURCE-1 (2.1.139): you asked for a network Entra Policy Suite MAKES, and one of that name is there: it is proven
        # ours (the mark + the install's own environment in it, or the setup record) before a subnet of it is touched
        $envN = Invoke-EpsArm -Path "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($Ctx.Names.ResourceGroup)/providers/Microsoft.App/managedEnvironments/$($Ctx.Names.Environment)" -ApiVersion $script:EpsApi.aca -AllowNotFound
        $used = if ($envN -and "$($envN.properties.vnetConfiguration.infrastructureSubnetId)" -like "$vid/subnets/*") { $Ctx.Names.Environment } else { '' }
        [void](Confirm-EpsOwnResource -Ctx $Ctx -Resource $vnet -Id $vid -Kind 'network' -UsedBy @($used | Where-Object { $_ }) -Changes "add the subnets $($net.AppsSubnetName) and $($net.EndpointsSubnetName) to it, or change them" -Way 'use your own network with -VnetId, or another name with -VnetName')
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
            foreach ($o in @(Get-EpsArmList -Path "$vid/subnets" -ApiVersion $api -AllowNotFound)) {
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

function Set-EpsOwnZone {
    # OWN-RESOURCE-1 (2.1.139): a private DNS zone in the install's resource group - MADE when it is not there. One that is there
    # is never written itself (its tags and settings stay as they are); Entra Policy Suite only adds its own link and records to
    # it. Returns the note for the hand-off list when the zone is not marked as ours, else nothing.
    param([Parameter(Mandatory)][string]$ZoneId, [Parameter(Mandatory)]$Ctx)
    $z = Invoke-EpsArm -Path $ZoneId -ApiVersion $script:EpsNetApi.dns -AllowNotFound
    if ($z -and "$($z.properties.provisioningState)" -notin 'Failed', 'Canceled') {
        if ((Get-EpsResourceTag $z 'product') -ne $script:EpsOwnProduct) { return "the private DNS zone $(($ZoneId -split '/')[-1]) was already in $($Ctx.Names.ResourceGroup) and was not made by Entra Policy Suite: the zone is left as it is, only Entra Policy Suite's own link and records are added" }
        return
    }
    $tg = if ($z) { Get-EpsMergedTags -Resource $z -Set @{ product = $script:EpsOwnProduct } } else { @{ product = $script:EpsOwnProduct } }
    [void](Invoke-EpsArm -Method PUT -Path $ZoneId -ApiVersion $script:EpsNetApi.dns -Body @{ location = 'global'; tags = $tg })
}

function Invoke-EpsDnsZonesStep {
    <#
      The privatelink zones. With -PrivateDnsZonesResourceGroupId: the customer's central zones are USED, never made, changed
      or linked by this step (the private endpoints' zone groups add their own A records there later; a missing zone or a missing link to the spoke goes on the hand-off list); no spoke-local zone of the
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
        $net.Notes += @(Set-EpsOwnZone -ZoneId $zid -Ctx $Ctx)
        [void](Set-EpsZoneLink -ZoneId $zid -VnetId $vid -Ctx $Ctx)   # ZONE-LINK-REUSE-1: a link to the spoke under another name is reused
        $net.ZoneIds[$z] = $zid; $net.ZoneSource[$z] = 'eps'
    }
}

function Invoke-EpsPrivateEndpointStep {
    # one data resource's private endpoint in the endpoints subnet + its record in the zone (the endpoint's zone group
    # writes the A record(s) - for the registry both names). Reads back the addresses it got.
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Key)
    $net = $Ctx.Network; Read-EpsNetworkFacts -Ctx $Ctx
    $s = @(Get-EpsPrivateEndpointSpecs -Ctx $Ctx | Where-Object { $_.Key -eq $Key })[0]
    if ("$($s.Target)" -like '*/Microsoft.KeyVault/vaults/*') { [void](Confirm-EpsOwnVault -Ctx $Ctx) }   # OWN-RESOURCE-1: endpoint and DNS only for our own vault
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
    $net.Notes += @(Set-EpsOwnZone -ZoneId $zid -Ctx $Ctx)
    foreach ($r in '@', '*', '*.internal') {
        $cur = Invoke-EpsArm -Path "$zid/A/$r" -ApiVersion $api -AllowNotFound
        $ips = @(@($cur.properties.aRecords) | Where-Object { $_ } | ForEach-Object { "$($_.ipv4Address)" })
        if (($ips -join ',') -eq "$($net.EnvStaticIp)") { continue }
        [void](Invoke-EpsArm -Method PUT -Path "$zid/A/$r" -ApiVersion $api -Body @{ properties = @{ ttl = 300; aRecords = @(@{ ipv4Address = $net.EnvStaticIp }) } })
    }
    $vid = Get-EpsSpokeVnetId $Ctx
    # ZONE-LINK-REUSE-1 (a private install, 2026-12-09): this zone already linked to the spoke under an older name is reused
    [void](Set-EpsZoneLink -ZoneId $zid -VnetId $vid -Ctx $Ctx)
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
      Optional, both off by default (the hub owner does them, or runs the published hub script the hand-off names, values filled in). -PeerToHub: both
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
    try { $ex = Find-EpsHubPeering -Peerings @(@(Get-EpsArmList -Path "$spoke/virtualNetworkPeerings" -ApiVersion $api -AllowNotFound)) -HubVnetId $hub } catch { $ex = $null }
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
            foreach ($zid in $own) { [void](Set-EpsZoneLink -ZoneId $zid -VnetId $hub -Ctx $Ctx) }   # ZONE-LINK-REUSE-1: an existing hub link of any name is reused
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
        $L.Add('   allow virtual network access and forwarded traffic, no gateway transit, no remote gateways. The hub owner runs (the plan first; the same line with -Apply makes it):')
        foreach ($hl in @(Get-EpsHubCommandLines -Ctx $Ctx)) { $L.Add("     $hl") }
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
    # 2.1.122 walk-through S2: ONE list - section 3c below (the installer's own per-subnet list), never a second one here
    $L.Add('3. Outbound: allow what 3c below lists, from the subnet it names (default outbound, or your firewall).')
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
    # 2.1.122 PRIVATE-NO-TLS-INSPECT-1 point 1: the SAME per-subnet list the installer printed first (one source)
    # 2.1.122 walk-through N1: indented under its heading like sections 1-4 (the lines themselves unchanged)
    $tlN = 0; foreach ($tl in @(Get-EpsTlsExemptPlanLines -Ctx $Ctx -Heading '3c. No TLS inspection - the hosts each subnet reaches, and the DNS the install needs:')) { $L.Add($(if ($tlN++) { "   $tl" } else { $tl })) }
    $L.Add('')
    $L.Add('4. The check, from a machine in your network: each name above answers with its private address, e.g.')
    $L.Add("   Resolve-DnsName $($Ctx.Names.SqlServer).database.windows.net   (expect $(if ($net.EndpointIps) { $net.EndpointIps["$($Ctx.Names.SqlServer).database.windows.net"] } else { 'the private address' }))")
    $L.Add('   The install checks the same from INSIDE the network itself (a one-time job, through Azure Resource Manager) - run the')
    $L.Add('   install again from any machine that reaches Azure Resource Manager; it resumes.')
    # IN-VNET-1 (owner 2026-12-07): what the in-network jobs found blocked, source -> destination:port
    if (@($net.Blocked).Count) { $L.Add(''); foreach ($b in @(Format-EpsBlockedList -Blocked $net.Blocked)) { $L.Add($b) } }
    foreach ($x in @($net.Notes)) { if ($x) { $L.Add("Note: $x") } }
    @($L)
}

# 2.1.142 SCRIPT-PLUS-PREFILLED-COMMAND (framework §12.19): the hub owner's step is ONE published script, the same file for every
# customer (tools/setup/<name>.ps1, at invardia.com/support/eps/<name>.ps1) - the install no longer writes a per-customer
# script with the ids baked in (New-EpsHubPrepareScript, retired). The install prints the command with the values filled in.
# THE NAME IS HERE ONLY (the owner decides it; a switch is this line + the file's name - Test-EpsCommandWizard keeps them equal):
$script:EpsHubScriptName = 'Initialize-EpsHubNetwork'

function Get-EpsHubNetworkPlan {
    <# PURE. The hub owner's plan from the script's parameters (the same names the install uses): @{ Ok; Reason; Spoke; Hub;
       HubPeering; SpokePeering; Zones; LinkName; Who; Lines }. A value that is not a resource id of the right kind = not Ok. #>
    param([string]$SpokeVnetId, [string]$HubVnetId, [string[]]$ZoneId = @(), [string]$InstallerObjectId = '')
    $spoke = "$SpokeVnetId".Trim().TrimEnd('/'); $hub = "$HubVnetId".Trim().TrimEnd('/')
    $zoneRx = '(?i)^/subscriptions/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/resourceGroups/[^/]+/providers/Microsoft\.Network/privateDnsZones/[^/]+$'
    if ($spoke -notmatch $script:EpsVnetIdRx) { return @{ Ok = $false; Reason = "-SpokeVnetId is not a virtual network's resource id ('$spoke')" } }
    if ($hub -notmatch $script:EpsVnetIdRx) { return @{ Ok = $false; Reason = "-HubVnetId is not a virtual network's resource id ('$hub')" } }
    if ($spoke -ieq $hub) { return @{ Ok = $false; Reason = 'the spoke and the hub are the same network' } }
    $zones = @($ZoneId | ForEach-Object { "$_".Trim().TrimEnd('/') } | Where-Object { $_ } | Sort-Object -Unique)
    $bad = @($zones | Where-Object { $_ -notmatch $zoneRx }); if ($bad.Count) { return @{ Ok = $false; Reason = "-ZoneId is not a private DNS zone's resource id ('$($bad[0])')" } }
    $who = "$InstallerObjectId".Trim(); if ($who -and $who -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { return @{ Ok = $false; Reason = "-InstallerObjectId is not an object id ('$who')" } }
    $pn = Get-EpsPeeringNames -SpokeVnetId $spoke -HubVnetId $hub
    $lines = @("peering '$($pn.Hub)' on the hub to the spoke, and '$($pn.Spoke)' on the spoke to the hub if you may write the spoke")
    $lines += @(foreach ($z in $zones) { "link the private DNS zone $(($z -split '/')[-1]) to the hub (kept when it is already linked)" })
    if ($who) { $lines += "Network Contributor on the hub for the person who installs Entra Policy Suite ($who)" }
    @{ Ok = $true; Reason = ''; Spoke = $spoke; Hub = $hub; HubPeering = $pn.Hub; SpokePeering = $pn.Spoke; Zones = $zones; LinkName = (Get-EpsZoneLinkName -VnetId $hub); Who = $who; Lines = @($lines) }
}

function Get-EpsHubCommandLines {
    <# The hub owner's command with THIS install's values filled in (framework §12.19 / SECURITY-PACK-1's two lines): line 1
       downloads the published script, line 2 runs it (the plan; the same line with -Apply makes the changes). @(line1, line2) #>
    param([Parameter(Mandatory)]$Ctx)
    $net = $Ctx.Network; $spoke = Get-EpsSpokeVnetId $Ctx
    $zones = @(@($net.ZoneIds.Keys | Where-Object { $net.ZoneSource[$_] -eq 'eps' } | ForEach-Object { $net.ZoneIds[$_] }) + @($net.EnvZoneId) | Where-Object { $_ })
    $who = if ("$($Ctx.Person.PrincipalType)" -in '', 'User' -and "$($Ctx.Person.ObjectId)" -match '^[0-9a-fA-F-]{36}$') { "$($Ctx.Person.ObjectId)" } else { '' }
    $n = $script:EpsHubScriptName
    $run = ".\$n.ps1 -SpokeVnetId $spoke -HubVnetId $($net.HubVnetId)$(if ($zones.Count) { " -ZoneId $($zones -join ',')" })$(if ($who) { " -InstallerObjectId $who" }) -TenantId $($Ctx.TenantId)"
    @("Invoke-WebRequest https://invardia.com/support/eps/$n.ps1 -OutFile $n.ps1", $run)
}
function Invoke-EpsHandoffStep {
    # the hand-off list on screen and in <state folder>/network-hand-off.txt; with a hub it names the hub owner's command (2.1.142: no per-customer script)
    param([Parameter(Mandatory)]$Ctx)
    $net = $Ctx.Network; Read-EpsNetworkFacts -Ctx $Ctx
    $lines = Get-EpsNetworkHandoff -Ctx $Ctx
    $net.HandoffText = $lines -join "`n"
    if ($Ctx.StatePath) {
        New-Item -ItemType Directory -Force -Path $Ctx.StatePath | Out-Null
        $net.HandoffPath = Join-Path $Ctx.StatePath 'network-hand-off.txt'
        Set-Content -LiteralPath $net.HandoffPath -Value $net.HandoffText -Encoding utf8

    }
}

# ================================================================ IN-VNET-1 (owner 2026-12-07, relayed by Invardia: "but you
# have access via arm, i have said this 100000000x now, why and where is it that having a private install blocks your
# thinking") - a private install NEVER needs line of sight from the machine that runs it. The DNS check and the database
# steps run INSIDE the network as one-time Container Apps jobs in the install's own environment, started and read back
# through Azure Resource Manager (the execution's status; its lines from the install's Log Analytics workspace through the
# workspace's ARM query endpoint). The machine running the install talks to ARM, Entra and Graph only - never a private
# name, never SQL. What the network blocks (source subnet / address -> destination host : port) is collected from the
# jobs' own lines and printed at the end for the customer's network admin.
$script:EpsLawQueryApi = '2020-08-01'   # POST <workspace>/api/query through management.azure.com (the workspace's ARM query endpoint)
# what the jobs in the apps subnet reach OUTBOUND (host:port) - checked by the in-network DNS check, reported when blocked
$script:EpsJobEgress = @('login.microsoftonline.com:443', 'management.azure.com:443', 'graph.microsoft.com:443', 'outlook.office365.com:443', 'invardia.com:443')
$script:EpsPrivatePort = @{ registry = 443; sql = 1433; queue = 443; vault = 443 }
$script:EpsAcrImportApi = '2023-07-01'

function Get-EpsNetCheckImage {
    <#
      PURE (reads the Dockerfile). The image the in-network DNS check runs: the SAME pinned base image the engine image is
      built from (the first 'FROM mcr.microsoft.com/<repo>@sha256:<digest>' of tools/eps-engine/Dockerfile - it ships
      PowerShell). IN-VNET-1 (found live 2026-12-07: a VNet on custom DNS servers could not resolve mcr.microsoft.com, the
      job failed to provision and its start said "No such host is known"): NO in-network job ever pulls from MCR. The image is
      IMPORTED into the install's own registry through ARM (importImage - Azure copies it on its side, no network path of
      the customer's, also with the registry's public access off) and the job pulls it from the private registry, through
      its private endpoint, as an identity holding AcrPull. -> @{ SourceRegistry; SourceImage (repo@sha256:...); Target
      (netprobe/<repo>:<12 hex of the digest>) }
    #>
    param([Parameter(Mandatory)][string]$SolutionRoot)
    $df = Join-Path $SolutionRoot 'tools/eps-engine/Dockerfile'
    $m = [regex]::Match((Get-Content -LiteralPath $df -Raw), '(?m)^FROM\s+mcr\.microsoft\.com/([^\s@:]+)(?::[^\s@]+)?@sha256:([0-9a-f]{64})')
    if (-not $m.Success) { throw "no pinned mcr.microsoft.com base image in $df" }
    $repo = $m.Groups[1].Value; $dg = $m.Groups[2].Value
    @{ SourceRegistry = 'mcr.microsoft.com'; SourceImage = "$repo@sha256:$dg"; Target = "netprobe/$($repo -replace '/', '-'):$($dg.Substring(0, 12))" }
}

function Import-EpsNetCheckImage {
    <#
      IN-VNET-1: the check's pinned base image copied INTO the install's own registry through ARM (POST <registry>/importImage,
      mode Force - the same image again is a no-op). Azure imports on its side: neither this machine nor the customer's network
      needs a path to mcr.microsoft.com. Returns the private image reference (<registry>.azurecr.io/<target>); a refused
      import throws, said plainly (it is not the customer's network).
      IMPORT-PRIVATE-1 (a private install, 2026-12-09; Invardia's framework call): Azure imports from Microsoft's side, so a
      registry with public access off and no trusted-services exception refuses it. For such a registry the exception is
      TIME-BOXED: opened (networkRuleBypassOptions AzureServices, read back) right before the import and closed again in a
      `finally` (None, READ BACK) whatever the import did; a close that is not read back throws, naming the registry and
      that the exception is still open. A public registry, or one that already has the exception, is not touched. An image
      this machine already imported into this same registry (the state folder's record, the registry's creation date
      matching) is not imported again - no exception opened at all. No build pool.
    #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)]$Image)
    $n = $Ctx.Names
    $regId = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.ContainerRegistry/registries/$($n.Registry)"
    $ref = "$($n.Registry).azurecr.io/$($Image.Target)"
    $say = { param($t) Write-Host "  $t" -ForegroundColor DarkCyan; if ($Ctx.Network) { $Ctx.Network.ImportLog = @(@($Ctx.Network.ImportLog | Where-Object { $_ }) + @($t)) } }
    $reg = try { Invoke-EpsArm -Path $regId -ApiVersion $script:EpsApi.acr -AllowNotFound } catch { $null }
    $made = "$($reg.properties.creationDate)"
    $mark = if ($Ctx.StatePath) { Join-Path $Ctx.StatePath 'netcheck-image.json' }
    if ($mark -and $made -and (Test-Path -LiteralPath $mark)) {
        $m = try { Get-Content -LiteralPath $mark -Raw | ConvertFrom-Json } catch { $null }
        if ($m -and "$($m.registryId)" -ieq $regId -and "$($m.created)" -eq $made -and "$($m.target)" -eq $Image.Target) {
            # 2.1.116 (2.1.115 review): the record alone is never trusted - the registry's tag must point to the pinned digest
            # NOW (read in the registry); a tag that cannot be read, is missing or points elsewhere is imported again
            $want = if ("$($Image.SourceImage)" -match '@(sha256:[0-9a-f]{64})$') { $Matches[1] } else { '' }
            $have = Get-EpsNetCheckTagDigest -Ctx $Ctx -Registry $reg -Target $Image.Target
            if ($want -and $have -eq $want) {
                & $say "the DNS check's image $($Image.Target) is already in the registry $($n.Registry) (imported by an earlier run; its tag read back: $want) - not imported again, the registry's network rules not touched"
                return $ref
            }
            & $say "the DNS check's image $($Image.Target): $(if ($have) { "the registry's tag points to $have, not $want" } else { 'its tag could not be confirmed in the registry' }) - imported again"
        }
    }
    # only a PRIVATE registry (public access off) without the exception gets the time-boxed one
    $open = $reg -and "$($reg.properties.publicNetworkAccess)" -eq 'Disabled' -and "$($reg.properties.networkRuleBypassOptions)" -ne 'AzureServices'
    $opened = $false; $fail = $null
    try {
        if ($open) {
            $opened = $true   # set first: a half-done open is closed again too
            try { Set-EpsRegistryBypass -Ctx $Ctx -RegistryId $regId -Value 'AzureServices' }
            catch { throw "EPS-OPEN: the registry $($n.Registry)'s trusted-services exception for the import could not be opened: $((("$($_.Exception.Message)") -split "`n")[0])" }
            & $say "the registry $($n.Registry): trusted Azure services allowed for the image import (time-boxed, read back) - closed again right after it"
        }
        [void](Invoke-EpsArm -Method POST -Path "$regId/importImage" -ApiVersion $script:EpsAcrImportApi -Body @{ source = @{ registryUri = $Image.SourceRegistry; sourceImage = $Image.SourceImage }; targetTags = @($Image.Target); mode = 'Force' } -PollSeconds ($Ctx.PollSeconds ?? 5))
    }
    catch { $fail = "$($_.Exception.Message)" }
    finally {
        if ($opened) {
            $cl = try { Set-EpsRegistryBypass -Ctx $Ctx -RegistryId $regId -Value 'None'; '' } catch { "$((("$($_.Exception.Message)") -split "`n")[0])" }
            if ($cl) { throw "the registry $($n.Registry): the time-boxed trusted-services exception for the image import could NOT be closed - the exception is STILL OPEN (networkRuleBypassOptions is not None): $cl. Close it now (the registry > Networking > untick 'Allow trusted Microsoft services to access this container registry'), then run the same command again$(if ($fail) { ". The import itself: $((($fail) -split "`n")[0])" })" }
            & $say "the registry $($n.Registry): trusted Azure services exception closed again (networkRuleBypassOptions None, read back)"
        }
    }
    if ($fail) {
        if ($fail.StartsWith('EPS-OPEN: ')) { throw $fail.Substring(10) }
        throw "the DNS check's image $($Image.SourceRegistry)/$($Image.SourceImage) could not be imported into the registry $($n.Registry) through Azure Resource Manager (importImage): $((($fail) -split "`n")[0]). Azure imports on its own side - this is not your network; check that the registry exists and that you may import into it (Owner / Contributor on it), then run the same command again - it resumes here"
    }
    if ($mark -and $made) { try { New-Item -ItemType Directory -Force -Path $Ctx.StatePath | Out-Null; [ordered]@{ registryId = $regId; created = $made; target = $Image.Target } | ConvertTo-Json | Set-Content -LiteralPath $mark -Encoding utf8 } catch { } }
    $ref
}

function Get-EpsNetCheckTagDigest {
    <#
      2.1.116 (2.1.115 review): the digest the registry's tag of the DNS check's image (-Target 'repo:tag') points to NOW, read
      in the registry (the token exchange with this person's ARM token, then GET /v2/<repo>/manifests/<tag> ->
      Docker-Content-Digest). A PRIVATE registry (public access off) is never called from this machine (IN-VNET-1: ARM, Entra
      and Graph only) - '' then, and the caller imports again (time-boxed, IMPORT-PRIVATE-1). Never throws: '' = not confirmed.
    #>
    param([Parameter(Mandatory)]$Ctx, $Registry, [Parameter(Mandatory)][string]$Target)
    try {
        if (-not $Registry -or "$($Registry.properties.publicNetworkAccess)" -eq 'Disabled') { return '' }
        $login = "$($Registry.properties.loginServer)"; if (-not $login) { $login = "$($Registry.name).azurecr.io" }
        $i = $Target.LastIndexOf(':'); if ($i -lt 1) { return '' }
        $repo = $Target.Substring(0, $i); $tag = $Target.Substring($i + 1)
        $form = @{ 'Content-Type' = 'application/x-www-form-urlencoded' }
        $aad = Get-EpsToken -Resource 'https://management.azure.com'
        $e = & $script:EpsHttp 'POST' "https://$login/oauth2/exchange" $form ("grant_type=access_token&service=$login$(if ($Ctx.TenantId) { "&tenant=$($Ctx.TenantId)" })&access_token=$([uri]::EscapeDataString("$aad"))")
        if ([int]$e.Status -ne 200) { return '' }
        $rt = ("$($e.Body)" | ConvertFrom-Json).refresh_token
        $k = & $script:EpsHttp 'POST' "https://$login/oauth2/token" $form ("grant_type=refresh_token&service=$login&scope=$([uri]::EscapeDataString("repository:$($repo):pull"))&refresh_token=$([uri]::EscapeDataString("$rt"))")
        if ([int]$k.Status -ne 200) { return '' }
        $at = ("$($k.Body)" | ConvertFrom-Json).access_token
        $accept = 'application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'
        $r = & $script:EpsHttp 'HEAD' "https://$login/v2/$repo/manifests/$tag" @{ Authorization = "Bearer $at"; Accept = $accept } $null
        if ([int]$r.Status -ne 200) { return '' }
        $dg = "$(@($r.Headers['Docker-Content-Digest'])[0])".Trim().ToLowerInvariant()
        if ($dg -match '^sha256:[0-9a-f]{64}$') { $dg } else { '' }
    } catch { '' }
}

function Set-EpsRegistryBypass {
    # IMPORT-PRIVATE-1: the registry's trusted-services exception set (PATCH) and READ BACK - throws when the read does not
    # show it within ~6 reads
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$RegistryId, [Parameter(Mandatory)][ValidateSet('AzureServices', 'None')][string]$Value)
    [void](Invoke-EpsArm -Method PATCH -Path $RegistryId -ApiVersion $script:EpsApi.acr -Body @{ properties = @{ networkRuleBypassOptions = $Value } })
    $got = ''
    for ($i = 0; $i -lt 6; $i++) {
        $r = Invoke-EpsArm -Path $RegistryId -ApiVersion $script:EpsApi.acr -AllowNotFound
        $got = "$($r.properties.networkRuleBypassOptions)"
        if ($got -eq $Value) { return }
        Start-Sleep -Seconds ($Ctx.PollSeconds ?? 5)
    }
    throw "networkRuleBypassOptions reads '$got', not '$Value'"
}

function Get-EpsVnetDnsServers {
    # the DNS servers the network gives its resources (ARM: the network's dhcpOptions.dnsServers); none set = Azure-provided DNS
    param([Parameter(Mandatory)]$Ctx)
    $v = try { Invoke-EpsArm -Path (Get-EpsSpokeVnetId $Ctx) -ApiVersion $script:EpsNetApi.net -AllowNotFound } catch { $null }
    $s = @(@($v.properties.dhcpOptions.dnsServers) | Where-Object { $_ })
    if ($s.Count) { "your network's DNS servers $($s -join ', ')" } else { 'Azure-provided DNS (168.63.129.16)' }
}

function Get-EpsNetCheckScript {
    # PURE. What the one-time job runs inside the network. EPS_NET_DNS = host=ip=port,... (each private name, the address its
    # endpoint has, the port its service answers on); EPS_NET_EGRESS = host:port,... (outbound). One line per finding:
    #   EPS-NET SOURCE ip=<the job's own address>
    #   EPS-NET DNS-FAIL host=<name> want=<ip> got=<what resolved>
    #   EPS-NET BLOCKED src=<ip> dst=<host> port=<port> why=<reason>             (resolves, but TCP does not answer)
    #   EPS-NET DNS-PUBLIC host=<host> port=<port> servers=<the DNS servers>     (a public name the DNS cannot resolve)
    # Exit 0 = every name resolves to its endpoint and answers, every outbound host answers; else 1.
    @'
$src = try { @([Net.Dns]::GetHostAddresses([Net.Dns]::GetHostName()) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.IPAddressToString })[0] } catch { '' }
if (-not $src) { $src = 'unknown' }
Write-Host "EPS-NET SOURCE ip=$src"
$bad = 0
$tcp = { param($h, [int]$p) $c = [Net.Sockets.TcpClient]::new(); try { if (-not $c.ConnectAsync($h, $p).Wait(8000)) { 'no answer within 8 s' } elseif ($c.Connected) { '' } else { 'refused' } } catch { "$($_.Exception.GetBaseException().Message)" } finally { $c.Dispose() } }
foreach ($e in ("$env:EPS_NET_DNS" -split ',' | Where-Object { $_ })) {
    $h, $want, $port = $e -split '='
    $got = try { @([Net.Dns]::GetHostAddresses($h) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.IPAddressToString }) } catch { @() }
    if ($got -notcontains $want) { Write-Host "EPS-NET DNS-FAIL host=$h want=$want got=$(if ($got) { $got -join ' ' } else { 'none' })"; $bad++; continue }
    $why = & $tcp $want ([int]$port)
    if ($why) { Write-Host "EPS-NET BLOCKED src=$src dst=$h port=$port why=$why"; $bad++ }
}
$servers = "$env:EPS_NET_DNS_SERVERS"
$ns = try { @(Get-Content -LiteralPath '/etc/resolv.conf' -ErrorAction Stop | Where-Object { $_ -match '^\s*nameserver\s+(\S+)' } | ForEach-Object { ($_ -split '\s+')[1] }) -join ' ' } catch { '' }
if ($ns) { $servers = "$servers (this job asks $ns)".Trim() }
if (-not $servers) { $servers = 'the network''s DNS servers' }
foreach ($e in ("$env:EPS_NET_EGRESS" -split ',' | Where-Object { $_ })) {
    $h, $port = $e -split ':'
    $a = try { @([Net.Dns]::GetHostAddresses($h)) } catch { @() }
    # a public name the network's DNS servers cannot resolve (custom DNS without forwarding) is NOT a TCP block - said apart
    if (-not $a.Count) { Write-Host "EPS-NET DNS-PUBLIC host=$h port=$port servers=$servers"; $bad++; continue }
    $why = & $tcp $h ([int]$port)
    if ($why) { Write-Host "EPS-NET BLOCKED src=$src dst=$h port=$port why=$why"; $bad++ }
}
if ($bad) { exit 1 }
Write-Host 'EPS-NET OK'; exit 0
'@
}

function Get-EpsNetCheckTargets {
    # PURE. The private names the check proves: @(@{ Fqdn; Ip; Port }) from the endpoints' read addresses (ARM)
    param([Parameter(Mandatory)]$Ctx)
    @(foreach ($s in Get-EpsPrivateEndpointSpecs -Ctx $Ctx) { foreach ($f in $s.Fqdns) { @{ Fqdn = $f.ToLowerInvariant(); Ip = "$($Ctx.Network.EndpointIps[$f.ToLowerInvariant()])"; Port = [int]$script:EpsPrivatePort[$s.Key] } } })
}

function New-EpsNetCheckJobBody {
    # PURE. The one-time DNS check job: manual trigger, in the install's environment (the apps subnet). IN-VNET-1: its image
    # comes from the install's OWN registry (imported there first, Import-EpsNetCheckImage) and is pulled through the
    # registry's private endpoint as the engine identity (AcrPull on the registry, eps-rights.json - no new right); it signs
    # in to nothing else. Never an image from mcr.microsoft.com.
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Image, [string]$DnsServers = '')
    $n = $Ctx.Names; $mi = $Ctx.Identities.EngineIdentity
    if ($Image -notlike "$($n.Registry).azurecr.io/*") { throw "the DNS check's image must come from the install's own registry $($n.Registry).azurecr.io, not $Image" }
    if (-not $mi.Id) { throw "the engine identity $($n.EngineIdentity) is not known - run the identities step" }
    $dns = @(Get-EpsNetCheckTargets -Ctx $Ctx | ForEach-Object { "$($_.Fqdn)=$($_.Ip)=$($_.Port)" }) -join ','
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes((Get-EpsNetCheckScript)))
    [ordered]@{ location = $Ctx.Location; tags = @{ product = 'EntraPolicySuite'; job = 'NetCheck' }
        identity = @{ type = 'UserAssigned'; userAssignedIdentities = @{ $mi.Id = @{} } }
        properties = [ordered]@{ environmentId = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.App/managedEnvironments/$($n.Environment)"; workloadProfileName = 'Consumption'
            configuration = [ordered]@{ triggerType = 'Manual'; replicaTimeout = 604800; replicaRetryLimit = 0; manualTriggerConfig = @{ parallelism = 1; replicaCompletionCount = 1 }
                registries = @(@{ server = "$($n.Registry).azurecr.io"; identity = $mi.Id }) }
            template = @{ containers = @(@{ name = 'netcheck'; image = $Image; resources = @{ cpu = 0.25; memory = '0.5Gi' }
                command = @('pwsh'); args = @('-NoProfile', '-NonInteractive', '-EncodedCommand', $enc)
                env = @(@{ name = 'EPS_NET_DNS'; value = $dns }, @{ name = 'EPS_NET_EGRESS'; value = ($script:EpsJobEgress -join ',') }, @{ name = 'EPS_NET_DNS_SERVERS'; value = $DnsServers }) }) } } }
}

function Invoke-EpsInVnetJob {
    <#
      One one-time job INSIDE the network, all through ARM: PUT the job, POST start, poll the execution until it ends (or
      -WaitSeconds), DELETE the job (always). @{ Started; Ran; Status; Execution; Reason } - never throws.
    #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Body, [int]$WaitSeconds = 900)
    # Phase: where it stopped - 'put' (the job was not made / provisioned), 'start', 'run' (started, did not end), 'done'
    $r = @{ Started = $false; Ran = $false; Status = ''; Execution = ''; Reason = ''; Phase = 'put' }
    try {
        [void](Invoke-EpsArm -Method PUT -Path $Path -ApiVersion $script:EpsApi.acajob -Body $Body)
        $r.Phase = 'start'
        $s = Invoke-EpsArm -Method POST -Path "$Path/start" -ApiVersion $script:EpsApi.acajob -Body @{}
        $ex = "$($s.name)"; if (-not $ex) { $ex = "$($s.id)" -replace '^.*/', '' }
        if (-not $ex) { throw 'Azure returned no execution name' }
        $r.Started = $true; $r.Execution = $ex; $r.Phase = 'run'
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($true) {
            $e = Invoke-EpsArm -Path "$Path/executions/$ex" -ApiVersion $script:EpsNetApi.acaexec -AllowNotFound
            $st = "$($e.properties.status)"
            if ($st -in 'Succeeded', 'Failed', 'Stopped', 'Degraded') { $r.Ran = $true; $r.Status = $st; $r.Phase = 'done'; break }
            if ($sw.Elapsed.TotalSeconds -ge $WaitSeconds) { $r.Status = $(if ($st) { $st } else { 'no status' }); $r.Reason = "execution $ex did not end within $WaitSeconds s ('$($r.Status)')"; break }
            Start-Sleep -Seconds ($Ctx.PollSeconds ?? 15)
        }
    } catch { $r.Reason = (("$($_.Exception.Message)") -split "`n")[0] }
    finally { try { [void](Invoke-EpsArm -Method DELETE -Path $Path -ApiVersion $script:EpsApi.acajob -AllowNotFound) } catch { } }
    $r
}

function Read-EpsJobLogLines {
    <#
      An in-network job's own console lines, read through ARM: the install's Log Analytics workspace, its ARM query endpoint
      (POST <workspace>/api/query - no data-plane host, no private name). Lines take a few minutes to arrive, so it asks
      again until some arrive or -WaitSeconds pass. -Match: only lines that contain it. Returns the lines (oldest first);
      none = @(). Never throws.
    #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][string]$Execution, [string]$Match = '', [int]$WaitSeconds = 300)
    if ($Job -notmatch '^[A-Za-z0-9-]{1,64}$' -or $Execution -notmatch '^[A-Za-z0-9-]{1,100}$' -or $Match -notmatch '^[A-Za-z0-9 -]{0,60}$') { return @() }
    $n = $Ctx.Names
    $ws = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.OperationalInsights/workspaces/$($n.Logs)"
    $q = "ContainerAppConsoleLogs_CL | where ContainerJobName_s == '$Job' and ContainerGroupName_s startswith '$Execution'$(if ($Match) { " and Log_s contains '$Match'" }) | order by TimeGenerated asc | project TimeGenerated, Log_s"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $lines = @()
        try {
            $r = Invoke-EpsArm -Method POST -Path "$ws/api/query" -ApiVersion $script:EpsLawQueryApi -Body @{ query = $q; timespan = 'PT12H' }
            $t = @($r.tables)[0]
            $ix = [array]::IndexOf([string[]]@(@($t.columns) | ForEach-Object { "$($_.name)" }), 'Log_s')
            if ($ix -ge 0) { $lines = @(@($t.rows) | ForEach-Object { "$(@($_)[$ix])" } | Where-Object { $_ }) }
        } catch { $lines = @() }
        if ($lines.Count -or $sw.Elapsed.TotalSeconds -ge $WaitSeconds) { return @($lines) }
        Start-Sleep -Seconds ($Ctx.PollSeconds ?? 15)
    }
}

function ConvertFrom-EpsNetCheckLines {
    # PURE. The DNS check job's lines -> @{ Source; DnsFail = @(@{ Host; Want; Got }); Blocked = @(@{ Src; Host; Port; Why });
    # DnsPublic = @(@{ Host; Port; Servers }) - a public name the network's DNS cannot resolve, kept apart from a TCP block }
    param([string[]]$Lines = @())
    $o = @{ Source = ''; DnsFail = [System.Collections.Generic.List[object]]::new(); Blocked = [System.Collections.Generic.List[object]]::new(); DnsPublic = [System.Collections.Generic.List[object]]::new() }
    foreach ($l in @($Lines)) {
        if ("$l" -match 'EPS-NET SOURCE ip=(\S+)') { $o.Source = $Matches[1] }
        elseif ("$l" -match 'EPS-NET DNS-PUBLIC host=(\S+) port=(\d+) servers=(.*)$') { $o.DnsPublic.Add(@{ Host = $Matches[1].ToLowerInvariant(); Port = [int]$Matches[2]; Servers = $Matches[3].Trim() }) }
        elseif ("$l" -match 'EPS-NET DNS-FAIL host=(\S+) want=(\S*) got=(.*)$') { $o.DnsFail.Add(@{ Host = $Matches[1].ToLowerInvariant(); Want = $Matches[2]; Got = $Matches[3].Trim() }) }
        elseif ("$l" -match 'EPS-NET BLOCKED src=(\S+) dst=(\S+) port=(\d+) why=(.*)$') { $o.Blocked.Add(@{ Src = $Matches[1]; Host = $Matches[2].ToLowerInvariant(); Port = [int]$Matches[3]; Why = $Matches[4].Trim() }) }
    }
    $o
}

function Get-EpsBlockedFromText {
    <#
      PURE. Destinations a job / build could not reach, from its own text (a build log, a job's lines): @(@{ Host; Port; Why }).
      Recognised: "Temporary failure resolving 'h'" (apt, port 80), "Could not resolve host: h", "Failed to fetch http(s)://h",
      "h:port ... i/o timeout | connection refused | timed out | no route to host | network is unreachable". -DefaultHost /
      -DefaultPort: a line matching -DefaultWhen names no host (a SQL client error) - it is taken as that destination.
    #>
    param([string]$Text, [string]$DefaultHost = '', [int]$DefaultPort = 0, [string]$DefaultWhen = '')
    $out = [System.Collections.Generic.List[object]]::new(); $seen = @{}
    $add = { param($h, [int]$p, $w) $k = "$("$h".ToLowerInvariant())|$p"; if ($h -and $p -and -not $seen.ContainsKey($k)) { $seen[$k] = 1; $out.Add(@{ Host = "$h".ToLowerInvariant().TrimEnd('.'); Port = $p; Why = $w }) } }
    foreach ($l in ("$Text" -split "`r?`n")) {
        if ($l -match "(?i)Temporary failure resolving '([^']+)'") { & $add $Matches[1] 80 'no DNS answer'; continue }
        if ($l -match '(?i)Could not resolve host:?\s*''?([a-z0-9][a-z0-9.-]*\.[a-z]{2,})') { & $add $Matches[1] 443 'no DNS answer'; continue }
        if ($l -match '(?i)https?://([a-z0-9][a-z0-9.-]*\.[a-z]{2,})[^\s"]*"?:?\s*dial tcp [0-9a-f.:\[\]]+:(\d{2,5}):?\s*(i/o timeout|connection refused|connection timed out|no route to host|network is unreachable)') { & $add $Matches[1] ([int]$Matches[2]) $Matches[3]; continue }
        if ($l -match '(?i)Failed to fetch (https?)://([a-z0-9][a-z0-9.-]*\.[a-z]{2,})(?::(\d+))?') { & $add $Matches[2] $(if ($Matches[3]) { [int]$Matches[3] } elseif ($Matches[1] -ieq 'http') { 80 } else { 443 }) 'the download failed'; continue }
        if ($l -match '(?i)([a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+\.[a-z]{2,}):(\d{2,5})\b.{0,120}?(i/o timeout|connection refused|connection timed out|timed out|no route to host|network is unreachable)') { & $add $Matches[1] ([int]$Matches[2]) $Matches[3]; continue }
        if ($DefaultHost -and $DefaultWhen -and $l -match $DefaultWhen) { & $add $DefaultHost $DefaultPort ((("$l".Trim()) -replace '\s+', ' ').Substring(0, [math]::Min(160, ("$l".Trim() -replace '\s+', ' ').Length))) }
    }
    @($out)
}

# TLS-INSPECTION-1 (owner 2026-12-07: "it is due to tls inspection"): the public hosts the install and its jobs reach over
# HTTPS from inside the network = $script:EpsTlsExemptHosts (EPS-TlsExempt.ps1, dot-sourced at the top of this file)
$script:EpsTlsWhy = 'TLS inspection or a dropped HTTPS connection (exempt it from inspection)'

function Get-EpsTlsInspectionMatch {
    <#
      PURE. TLS-INSPECTION-1: does an error text look like a firewall that breaks or inspects HTTPS? -> $null or
      @{ Host (the host of the first https://<host>/ in the text, '' when none); Evidence (the matched words) }.
      Recognised: an HTTPS request that ends in EOF (Azure's image check: Get "https://mcr.microsoft.com/v2/": EOF),
      "x509: certificate signed by unknown authority" / any x509 certificate error, "tls: failed to verify certificate",
      "remote error: tls", "connection reset by peer" on an https / :443 line, .NET's "The SSL connection could not be
      established", "The remote certificate is invalid", "UntrustedRoot", "unexpected EOF or 0 bytes from the transport
      stream", "the remote party has closed the transport stream". Anything else (a refused right, a timeout) = $null.
    #>
    param([string]$Text)
    if (-not "$Text") { return $null }
    $ev = $null; $hostName = ''
    foreach ($l in ("$Text" -split "`r?`n")) {
        $hit = $null
        if ($l -match '(?i)https://[a-z0-9][a-z0-9.-]*\.[a-z]{2,}(?::\d+)?[^\s"]*"?\s*:\s*((?:unexpected )?EOF)\b') { $hit = $Matches[1] }
        elseif ($l -match '(?i)(x509: [a-z][^"\r\n]{0,80})') { $hit = $Matches[1] }
        elseif ($l -match '(?i)(tls: failed to verify certificate|remote error: tls[^"\r\n]{0,40}|tls: handshake failure)') { $hit = $Matches[1] }
        elseif ($l -match '(?i)(The SSL connection could not be established|The remote certificate is invalid[^"\r\n]{0,60}|UntrustedRoot|unexpected EOF or 0 bytes from the transport stream|the remote party has closed the transport stream)') { $hit = $Matches[1] }
        elseif ($l -match '(?i)(https://|:443\b)' -and $l -match '(?i)(connection reset by peer)') { $hit = $Matches[1] }
        if (-not $hit) { continue }
        if (-not $ev) { $ev = "$hit".Trim() }
        if (-not $hostName -and $l -match '(?i)https://([a-z0-9][a-z0-9.-]*\.[a-z]{2,})') { $hostName = $Matches[1].ToLowerInvariant().TrimEnd('.') }
        if (-not $hostName -and $l -match '(?i)\b([a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+\.[a-z]{2,}):443\b') { $hostName = $Matches[1].ToLowerInvariant() }
    }
    if (-not $ev) { return $null }
    if (-not $hostName -and "$Text" -match '(?i)https://([a-z0-9][a-z0-9.-]*\.[a-z]{2,})') { $hostName = $Matches[1].ToLowerInvariant().TrimEnd('.') }
    @{ Host = $hostName; Evidence = $ev }
}

. (Join-Path $PSScriptRoot 'EPS-CustomerTrustText.ps1')   # 2.1.115: CUSTOMER-TRUST-LAYER-1 CT-NET texts (word for word)

function Get-EpsCtNetLines {
    <#
      PURE. 2.1.115 CUSTOMER-TRUST-LAYER-1 point 8 + its Text set: with the customer's CA certificate set up, the network ask is the
      shared CT-NET wording - the handshake line (CT-NET-HANDSHAKE, the no-decrypt list), then the printed exempt list (CT-NET-INTRO:
      the no-decrypt hosts; CT-NET-OTHER: every other host, which may be inspected). -> the lines, in that order.
    #>
    param([string]$TlsHost = '', [string]$Source = '')
    $from = if ($Source) { $Source } else { 'the Container Apps subnet and the endpoints (build) subnet' }
    $nd = @($script:EpsCtNoDecryptHosts)
    $other = @($script:EpsTlsExemptHosts | Where-Object { $nd -notcontains $_ })
    @(
        (Get-EpsCtText -Id 'CT-NET-HANDSHAKE' -Values @{ host = $(if ($TlsHost) { $TlsHost } else { 'the hosts below' }); source = $from; hosts = ($nd -join ', ') })
        (Get-EpsCtText -Id 'CT-NET-INTRO') + ' ' + ($nd -join ', ')
        (Get-EpsCtText -Id 'CT-NET-OTHER' -Values @{ source = $from; hosts = ($other -join ', ') })
    )
}

function Get-EpsTlsInspectionHint {
    <#
      PURE. TLS-INSPECTION-1: the plain-language ask for the customer's network admin when an error text looks like TLS
      inspection (Get-EpsTlsInspectionMatch), else $null. -Source: the subnet the connection came from (the Container Apps
      subnet, the build pool's subnet); none = "the Container Apps and endpoints subnets". -TrustLayerOn (2.1.115): the
      customer's CA certificate is set up - the shared CT-NET wording instead (Get-EpsCtNetLines).
    #>
    param([string]$Text, [string]$Source = '', [bool]$TrustLayerOn = $false)
    $m = Get-EpsTlsInspectionMatch -Text $Text
    if (-not $m) { return $null }
    if ($TrustLayerOn) { return ((@(Get-EpsCtNetLines -TlsHost "$($m.Host)" -Source $Source) -join "`n") + "`nThen run the same command again - it resumes.") }
    $to = if ($m.Host) { $m.Host } else { 'the hosts below' }
    $from = if ($Source) { $Source } else { 'the Container Apps subnet and the endpoints (build) subnet' }
    "Your firewall breaks or inspects HTTPS to $to (TLS/SSL inspection; seen: $($m.Evidence)). Allow TCP 443 from $from to the hosts below and exclude them from TLS inspection (no decrypt): $($script:EpsTlsExemptHosts -join ', '). Then run the same command again - it resumes."
}

# PRIVATE-NO-TLS-INSPECT-1 point 1: $script:EpsBuildPoolServiceTags and Get-EpsTlsExemptPlanLines are in EPS-TlsExempt.ps1 (2.1.122)

function Get-EpsSubnetSource {
    # the SOURCE of a blocked connection, as the network admin needs it: the subnet, its range, its way out (and a NAT
    # gateway's public address). ARM reads only, kept per run. -Role Apps (the jobs) | Endpoints (the registry's build pool)
    param([Parameter(Mandatory)]$Ctx, [ValidateSet('Apps', 'Endpoints')][string]$Role = 'Apps')
    $net = $Ctx.Network; if (-not $net.SourceText) { $net.SourceText = @{} }
    if ($net.SourceText[$Role]) { return $net.SourceText[$Role] }
    Read-EpsNetworkFacts -Ctx $Ctx
    $name = $net["$($Role)SubnetName"]; $t = "the subnet $name"
    try {
        $sub = Invoke-EpsArm -Path $net["$($Role)SubnetId"] -ApiVersion $script:EpsNetApi.net -AllowNotFound
        if ($sub) {
            $pfx = @(@($sub.properties.addressPrefix) + @($sub.properties.addressPrefixes) | Where-Object { $_ })[0]
            if ($pfx) { $t += " ($pfx)" }
            $o = Get-EpsSubnetOutbound -Subnet $sub
            $t += $(if ($o.Ok) { ", out via $($o.Path)" } else { ", no way out: $($o.Reason)" })
            if ("$($sub.properties.natGateway.id)") {
                $ng = Invoke-EpsArm -Path "$($sub.properties.natGateway.id)" -ApiVersion $script:EpsNetApi.net -AllowNotFound
                $ips = @(foreach ($p in @($ng.properties.publicIpAddresses)) { if ("$($p.id)") { "$((Invoke-EpsArm -Path "$($p.id)" -ApiVersion $script:EpsNetApi.net -AllowNotFound).properties.ipAddress)" } }) | Where-Object { $_ }
                if ($ips) { $t += " (public address $($ips -join ', '))" }
            }
        }
    } catch { }
    $net.SourceText[$Role] = $t; $t
}

function Add-EpsBlocked {
    # one blocked connection for the end-of-run list (deduplicated by source subnet, destination and port)
    # -Servers: a name the network's DNS servers cannot resolve (Kind dns) - not a TCP block, said apart
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Destination, [int]$Port, [string]$Step, [string]$Why, [string]$Servers = '')
    if (-not $Ctx.Network) { return }
    if (-not $Ctx.Network.Blocked) { $Ctx.Network.Blocked = [System.Collections.Generic.List[object]]::new() }
    $kind = if ($Servers) { 'dns' } else { 'tcp' }
    if (@($Ctx.Network.Blocked | Where-Object { $_.Source -eq $Source -and $_.Destination -eq $Destination.ToLowerInvariant() -and $_.Port -eq $Port -and $_.Kind -eq $kind }).Count) { return }
    $Ctx.Network.Blocked.Add([ordered]@{ Kind = $kind; Source = $Source; Destination = $Destination.ToLowerInvariant(); Port = $Port; Step = $Step; Why = $Why; Servers = $Servers })
}

function Format-EpsBlockedList {
    # PURE. The list printed at the end of a run (and in the network hand-off) for the customer's network admin: first the
    # names the network's DNS cannot resolve ("DNS cannot resolve <host> via <servers>"), then the TCP blocks
    param($Blocked)
    $b = @($Blocked | Where-Object { $_ })
    if (-not $b.Count) { return @() }
    $d = @($b | Where-Object { $_.Kind -eq 'dns' }); $t = @($b | Where-Object { $_.Kind -ne 'dns' })
    @("Blocked by the network: $($b.Count) connection(s) - for your network admin (source -> destination:port):") +
    @($d | ForEach-Object { "  DNS cannot resolve $($_.Destination) via $($_.Servers) - from $($_.Source), needed on port $($_.Port)$(if ($_.Step) { "  ($($_.Step))" })" }) +
    @($t | ForEach-Object { "  $($_.Source) -> $($_.Destination):$($_.Port)$(if ($_.Step -or $_.Why) { "  ($(@($_.Step, $_.Why | Where-Object { $_ }) -join ': '))" })" }) +
    @('  Allow these on your firewall / NSG / route (a "DNS cannot resolve" line: let those DNS servers resolve or forward public names), then run the same command again - it resumes.')
}

function Get-EpsDnsRecordLines {
    # PURE. The exact A records for names that did not resolve inside the network (one line each)
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)]$Names, [hashtable]$Got = @{})
    @(foreach ($f in @($Names)) {
        $want = $Ctx.Network.EndpointIps["$f".ToLowerInvariant()]; $rec = Get-EpsARecordFor -Fqdn "$f"
        ("  {0,-58} A {1,-15}  (zone {2}, record '{3}') - inside the network: {4}" -f $f, $(if ($want) { $want } else { '?' }), $rec.Zone, $rec.Record, $(if ($Got["$f".ToLowerInvariant()]) { $Got["$f".ToLowerInvariant()] } else { 'no answer read yet' }))
    })
}

function Invoke-EpsDnsCheckStep {
    <#
      IN-VNET-1 (owner 2026-12-07): the DNS check runs INSIDE the network, never from the machine that runs the install. A
      one-time job in the install's environment (the apps subnet - where every job of the install runs) resolves every
      private name - the registry's TWO names included - checks it is its endpoint's address and that the endpoint answers
      on its port, and checks the outbound hosts. Started and read back through ARM only.
        - Succeeded: proven, the install goes on.
        - a name does not resolve to its endpoint (or the endpoint does not answer on its port): the install WAITS (exit 10,
          resumable) with the exact A records / the blocked connections, source -> destination:port.
        - only an OUTBOUND host is blocked: said, kept for the end-of-run list; the install goes on (a later step that needs
          it fails with it named).
        - its image is first IMPORTED into the install's own registry through ARM (a refused import fails the step, said
          plainly); the job pulls it through the registry's private endpoint as the engine identity (AcrPull) - never from
          mcr.microsoft.com inside the network (live 2026-12-07: a VNet on custom DNS could not resolve MCR).
        - the job is not provisioned, does not start or never runs: it could not pull from the private registry - WAITS,
          naming the registry's private endpoint / private DNS (with its two A records), not internet egress.
        - a public name the network's DNS servers cannot resolve: "DNS cannot resolve <host> via <servers>", apart from a
          TCP block.
      The job is deleted again. Nothing here resolves a name or opens a connection from this machine.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $net = $Ctx.Network; Read-EpsNetworkFacts -Ctx $Ctx
    $n = $Ctx.Names; $jp = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.App/jobs/$($n.InsideCheckJob)"
    $targets = @(Get-EpsNetCheckTargets -Ctx $Ctx)
    $noIp = @($targets | Where-Object { -not $_.Ip } | ForEach-Object Fqdn)
    if ($noIp.Count) { throw "the private endpoints give no address for $($noIp -join ', ') - run the endpoint steps again (the install resumes from them)" }
    # IN-VNET-1 (live 2026-12-07): the image is IMPORTED into the install's own registry through ARM first, and pulled from
    # there through its private endpoint - never from mcr.microsoft.com inside the network. A refused import throws, plainly.
    & { if (-not $Ctx.Identities.EngineIdentity) { $m = Invoke-EpsArm -Path "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n.EngineIdentity)" -ApiVersion $script:EpsApi.mi; $Ctx.Identities.EngineIdentity = @{ Id = $m.id; ClientId = $m.properties.clientId; PrincipalId = $m.properties.principalId } } }
    $net.ImportLog = @()
    $img = Import-EpsNetCheckImage -Ctx $Ctx -Image (Get-EpsNetCheckImage -SolutionRoot $Ctx.SolutionRoot)
    $imp = $(if (@($net.ImportLog).Count) { " - $(@($net.ImportLog) -join '; ')" })   # IMPORT-PRIVATE-1: both registry changes in the step's line
    $servers = Get-EpsVnetDnsServers -Ctx $Ctx
    $run = Invoke-EpsInVnetJob -Ctx $Ctx -Path $jp -Body (New-EpsNetCheckJobBody -Ctx $Ctx -Image $img -DnsServers $servers) -WaitSeconds ($Ctx.NetCheckWaitSeconds ?? 900)
    $where = "inside your network (the job $($n.InsideCheckJob) in $($n.Environment), subnet $($net.AppsSubnetName))"
    $hand = $(if ($net.HandoffPath) { "`nThe full network hand-off: $($net.HandoffPath)" })
    $src = Get-EpsSubnetSource -Ctx $Ctx -Role Apps
    if (-not $run.Ran) {
        # the image was imported (Azure's side), so a job that is not provisioned, not started or never runs could not PULL it
        # from the private registry: the registry's private endpoint or its private DNS inside the network - not internet egress
        $regNames = @(@(Get-EpsPrivateEndpointSpecs -Ctx $Ctx | Where-Object Key -eq 'registry')[0].Fqdns)
        foreach ($f in $regNames) { Add-EpsBlocked -Ctx $Ctx -Source $src -Destination $f -Port 443 -Step 'dnscheck' -Why "the check's image $img was not pulled through the registry's private endpoint ($($run.Phase): $($run.Reason))" }
        throw ("EPS-WAITING: the DNS check $where could not pull its image $img from the install's own registry ($(switch ($run.Phase) { 'put' { 'the job was not provisioned' } 'start' { 'the job did not start' } default { 'the job did not run' } }): $($run.Reason)). The image IS in the registry (imported through Azure Resource Manager), so this points at the registry's private endpoint or its private DNS inside your network ($servers) - NOT at internet egress. Both registry names must resolve to the registry's private endpoint inside the network:`n" +
               (@(Get-EpsDnsRecordLines -Ctx $Ctx -Names $regNames) -join "`n") + "`nRun the same command again from any machine - it resumes here.$hand")
    }
    $count = $targets.Count
    if ($run.Status -eq 'Succeeded') { return @{ Resolved = $count; Note = "$where ($($run.Execution)): $count private names resolve to their endpoints and answer, the outbound hosts answer - no lookup or connection from this machine$imp" } }
    $lines = @(Read-EpsJobLogLines -Ctx $Ctx -Job $n.InsideCheckJob -Execution $run.Execution -Match 'EPS-NET' -WaitSeconds ($Ctx.JobLogWaitSeconds ?? 300))
    $p = ConvertFrom-EpsNetCheckLines -Lines $lines
    $srcIp = { param($ip) "$src$(if ($ip -and $ip -ne 'unknown') { ", address $ip" })" }
    foreach ($b in $p.Blocked) { Add-EpsBlocked -Ctx $Ctx -Source (& $srcIp $b.Src) -Destination $b.Host -Port $b.Port -Step 'dnscheck' -Why $b.Why }
    # a public name the network's DNS servers cannot resolve (custom DNS without forwarding): "DNS cannot resolve <host> via
    # <servers>" - apart from the TCP blocks
    foreach ($d in $p.DnsPublic) { Add-EpsBlocked -Ctx $Ctx -Source (& $srcIp $p.Source) -Destination $d.Host -Port $d.Port -Step 'dnscheck' -Why 'no DNS answer' -Servers $(if ($d.Servers) { $d.Servers } else { $servers }) }
    if (-not $lines.Count) {
        throw ("EPS-WAITING: the DNS check ran $where ($($run.Execution)) and ended '$($run.Status)', but its lines could not be read from $($n.Logs) within $($Ctx.JobLogWaitSeconds ?? 300) s. Its lines are in $($n.Logs) (ContainerAppConsoleLogs_CL, ContainerJobName_s = '$($n.InsideCheckJob)', lines 'EPS-NET'). The names it checks, each must resolve to its private address inside the network:`n" +
               (@(Get-EpsDnsRecordLines -Ctx $Ctx -Names @($targets | ForEach-Object Fqdn)) -join "`n") + "`nRun the same command again - it resumes here.$hand")
    }
    $privNames = @($targets | ForEach-Object Fqdn)
    $privBlocked = @($p.Blocked | Where-Object { $privNames -contains $_.Host })
    if ($p.DnsFail.Count -or $privBlocked.Count) {
        $got = @{}; foreach ($d in $p.DnsFail) { $got[$d.Host] = $(if ($d.Got -and $d.Got -ne 'none') { $d.Got } else { 'no answer' }) }
        $msg = "EPS-WAITING: DNS check $where ($($run.Execution)):"
        if ($p.DnsFail.Count) { $msg += " $($p.DnsFail.Count) private name(s) do not resolve to their private endpoint via $servers. Add these A records (or link the zones to your hub / your DNS servers), then run the same command again from any machine - it resumes:`n" + (@(Get-EpsDnsRecordLines -Ctx $Ctx -Names @($p.DnsFail | ForEach-Object Host) -Got $got) -join "`n") }
        if ($privBlocked.Count) { $msg += "`n$($privBlocked.Count) private endpoint(s) resolve but do not answer from $src - an NSG or a route blocks them:`n" + (@($privBlocked | ForEach-Object { "  -> $($_.Host):$($_.Port) ($($_.Why))" }) -join "`n") }
        $other = @(Format-EpsBlockedList -Blocked $Ctx.Network.Blocked); if ($other.Count) { $msg += "`n" + ($other -join "`n") }
        throw ($msg + $hand)
    }
    # only outbound hosts blocked / not resolvable: said now, printed again at the end; the install goes on
    foreach ($d in $p.DnsPublic) { Write-Host "  WARNING  DNS cannot resolve $($d.Host) via $(if ($d.Servers) { $d.Servers } else { $servers }) (from $src) - the jobs need it on port $($d.Port)" -ForegroundColor Yellow }
    foreach ($b in $p.Blocked) { Write-Host "  WARNING  blocked by the network: $(& $srcIp $b.Src) -> $($b.Host):$($b.Port) ($($b.Why)) - the jobs need it" -ForegroundColor Yellow }
    @{ Resolved = $count; Note = "$where ($($run.Execution)): $count private names resolve to their endpoints and answer; outbound not reachable: $(@(@($p.DnsPublic | ForEach-Object { "$($_.Host) (DNS)" }) + @($p.Blocked | ForEach-Object { "$($_.Host):$($_.Port)" })) -join ', ') (listed at the end)$imp" }
}

function Test-EpsPrivateStepInAzure {
    <#
      IN-VNET-1 point 3 (resume): a private-network step whose result Azure already shows in full - read back through ARM -
      is SKIPPED, never made again, also when this machine has no journal of it (another machine, a newer version, the
      Invardia Support app). Only the steps whose whole result is visible in ARM and that leave nothing in memory the
      later steps need (Read-EpsNetworkFacts reads it again): the four private endpoints (Approved, their zone group, an
      address for every name), the environment (internal, in the apps subnet, Succeeded) and its own zone (@, *, *.internal
      to its address, linked to the spoke). Reads only; any doubt = $false (the step runs; it is idempotent).
    #>
    param([Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)]$Ctx)
    if (-not $Ctx.Network.Private) { return $false }
    $n = $Ctx.Names; $net = $Ctx.Network; $rg = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)"
    try {
        switch ($Id) {
            { $_ -in 'registryendpoint', 'sqlendpoint', 'queueendpoint', 'keyvaultendpoint' } {
                $s = @(Get-EpsPrivateEndpointSpecs -Ctx $Ctx | Where-Object { $_.Step -eq $Id })[0]
                $pePath = "$rg/providers/Microsoft.Network/privateEndpoints/$($s.Name)"
                $pe = Invoke-EpsArm -Path $pePath -ApiVersion $script:EpsNetApi.net -AllowNotFound
                if (-not $pe -or "$($pe.properties.provisioningState)" -ne 'Succeeded') { return $false }
                $c = @($pe.properties.privateLinkServiceConnections)[0].properties
                if ("$($c.privateLinkServiceId)" -ne $s.Target -or "$($c.privateLinkServiceConnectionState.status)" -ne 'Approved') { return $false }
                if (-not (Invoke-EpsArm -Path "$pePath/privateDnsZoneGroups/default" -ApiVersion $script:EpsNetApi.net -AllowNotFound)) { return $false }
                $a = Get-EpsPrivateEndpointAddresses -Pe $pe -PePath $pePath
                if (@($s.Fqdns | Where-Object { -not $a[$_.ToLowerInvariant()] }).Count) { return $false }
                if (-not $net.EndpointIps) { $net.EndpointIps = @{} }
                foreach ($k in $a.Keys) { $net.EndpointIps[$k] = $a[$k] }
                return $true
            }
            'environment' {
                $e = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/managedEnvironments/$($n.Environment)" -ApiVersion $script:EpsApi.aca -AllowNotFound
                $vid = Get-EpsSpokeVnetId $Ctx
                return [bool]($e -and "$($e.properties.provisioningState)" -eq 'Succeeded' -and $e.properties.vnetConfiguration.internal -eq $true -and "$($e.properties.vnetConfiguration.infrastructureSubnetId)" -ieq "$vid/subnets/$($net.AppsSubnetName)")
            }
            'environmentdns' {
                $e = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/managedEnvironments/$($n.Environment)" -ApiVersion $script:EpsApi.aca -AllowNotFound
                $dom = "$($e.properties.defaultDomain)".ToLowerInvariant(); $ip = "$($e.properties.staticIp)"
                if (-not $dom -or -not $ip) { return $false }
                $zid = "$rg/providers/Microsoft.Network/privateDnsZones/$dom"
                if (-not (Invoke-EpsArm -Path $zid -ApiVersion $script:EpsNetApi.dns -AllowNotFound)) { return $false }
                foreach ($r in '@', '*', '*.internal') { $a = Invoke-EpsArm -Path "$zid/A/$r" -ApiVersion $script:EpsNetApi.dns -AllowNotFound; if (-not @(@($a.properties.aRecords) | Where-Object { "$($_.ipv4Address)" -eq $ip }).Count) { return $false } }
                $l = Find-EpsZoneLinkToVnet -ZoneId $zid -VnetId (Get-EpsSpokeVnetId $Ctx)   # ZONE-LINK-REUSE-1: the spoke's link under any name
                if (-not $l -or "$($l.properties.provisioningState)" -notin '', 'Succeeded' -or "$($l.properties.virtualNetworkLinkState)" -notin '', 'Completed') { return $false }
                $net.EnvDomain = $dom; $net.EnvStaticIp = $ip; $net.EnvZoneId = $zid
                return $true
            }
        }
    } catch { return $false }
    $false
}

function Find-EpsAcrBuiltImage {
    <#
      IN-VNET-1 point 3 (resume): a build of THIS image (repository:tag) that already SUCCEEDED in the registry - read from the
      registry's own run records through ARM (its data plane is closed) - is not built again: @{ RunId; Digest } or $null.
      Any doubt (the read refused, no digest) = $null: the image is built.
    #>
    param([Parameter(Mandatory)][string]$RegistryId, [Parameter(Mandatory)][string]$ImageName)
    $repo, $tag = $ImageName -split ':', 2
    $f = [uri]::EscapeDataString("contains(OutputImageManifests, '$ImageName') and Status eq 'Succeeded'")
    $r = try { Invoke-EpsArm -Path "$RegistryId/runs?`$filter=$f&`$top=10" -ApiVersion $script:EpsAcrTasksApi -AllowNotFound } catch { $null }
    foreach ($x in @($r.value)) {
        if ("$($x.properties.status)" -ne 'Succeeded') { continue }
        $img = @(@($x.properties.outputImages) | Where-Object { "$($_.repository)" -eq $repo -and "$($_.tag)" -eq $tag -and "$($_.digest)" })[0]
        if ($img) { return @{ RunId = "$($x.properties.runId)"; Digest = "$($img.digest)" } }
    }
    $null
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
    # POOL-SHARED (shared image-update 0.2.21 rule, Invardia 2026-12-15): a WORKING pool (not Failed / Canceled) is deleted or
    # made again (both drop its count) only when no ACR run on it is queued or running - the image update job builds on it
    # too; a run list that cannot be read = nothing changed, the run stops with "run again later, it resumes"
    $subnetWrong = $have -and "$($have.properties.virtualNetworkSubnetResourceId)" -ne $Ctx.Network.EndpointsSubnetId
    if (($tierWrong -or $subnetWrong) -and "$($have.properties.provisioningState)" -notin 'Failed', 'Canceled') {
        $regIdP = $p -replace '/agentPools/[^/]+$', ''
        $act = Get-EpsBuildPoolActiveRuns -RegistryId $regIdP -PoolName $Ctx.Names.AgentPool
        if ($null -eq $act) { throw "the registry's build pool $($Ctx.Names.AgentPool) must be made again, but the registry's build runs could not be read - nothing changed; run the install again later, it resumes here" }
        if (@($act).Count) { throw "the registry's build pool $($Ctx.Names.AgentPool) must be made again, but $(@($act).Count) build run(s) are queued or running on it ($(@($act | Select-Object -First 3) -join ', ')) - nothing changed; run the install again when they are done, it resumes here" }
    }
    if ($tierWrong -and "$($have.properties.provisioningState)" -notin 'Failed', 'Canceled') { [void](Invoke-EpsArm -Method DELETE -Path $p -ApiVersion $script:EpsNetApi.acrPool -PollSeconds ($Ctx.PollSeconds ?? 10) -WaitSeconds ($script:EpsBuildPool.WaitMinutes * 60)) }
    if (-not $have -or $tierWrong -or "$($have.properties.virtualNetworkSubnetResourceId)" -ne $Ctx.Network.EndpointsSubnetId -or "$($have.properties.provisioningState)" -in 'Failed', 'Canceled') {
        # framework 11g update: Azure refuses to CREATE a pool at count 0 (AgentPoolInvalidCount) - made at 1, then set to
        # 0 below (PATCH, read back) once it is Succeeded. POOL-SHARED: the 1 is EPS's own raise - recorded on the pool (MarkerTag)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $mk = "$($script:EpsBuildPool.CreateCount)|$([datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture))Z"
        try { $have = Invoke-EpsArm -Method PUT -Path $p -ApiVersion $script:EpsNetApi.acrPool -Body @{ location = $Ctx.Location; tags = @{ product = 'EntraPolicySuite'; ($script:EpsBuildPool.MarkerTag) = $mk }; properties = @{ count = $script:EpsBuildPool.CreateCount; tier = $script:EpsBuildPool.Tier; os = 'Linux'; virtualNetworkSubnetResourceId = $Ctx.Network.EndpointsSubnetId } } -WaitSeconds ([int]$script:EpsBuildPool.CreateWaitMinutes * 60) -PollSeconds ($Ctx.PollSeconds ?? 10) }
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
    # idle between builds: a pool EPS raised (made at 1 above, or an earlier EPS run stopped part way - its marker) is set back
    # to 0, read back - POOL-SHARED: only while it still reads what EPS set and no run on it is queued or running; a pool
    # someone else raised (the image update job) is left as it is
    $down = Invoke-EpsBuildPoolDown -PoolPath $p -PollSeconds ($Ctx.PollSeconds ?? 10)
    if (-not $down.Ok) { Write-Warning $down.Reason }
    @{ Note = "the build pool $($Ctx.Names.AgentPool) ($($script:EpsBuildPool.Tier), 0 instances between builds) in $($Ctx.Network.EndpointsSubnetName); its way out: $($out.Path)$(if (-not $down.Ok -or "$($down.Reason)" -match 'left as it is') { " ($($down.Reason))" })" }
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
# TLS-INSPECTION-1 (owner 2026-12-07): each public host the jobs need, a TLS handshake with the NORMAL validation - the
# callback only RECORDS who issued the certificate and accepts exactly what the default would (no policy error). A
# validation failure (a certificate from the firewall's own CA) or a handshake cut off (EOF / reset) = the firewall
# inspects TLS. A synchronous SslStream: its callback runs on this thread (a PowerShell callback needs this runspace).
foreach ($h in ($env:EPS_CHECK_TLS -split ',' | Where-Object { $_ })) {
    $rec = @{ Issuer = ''; Errors = '' }; $c = [Net.Sockets.TcpClient]::new(); $ssl = $null
    try {
        if (-not $c.ConnectAsync($h, 443).Wait(10000)) { $bad += "egress $h no answer on 443 within 10 s"; continue }
        $cb = [Net.Security.RemoteCertificateValidationCallback]{ param($s, $cert, $chain, $errs)
            $rec.Errors = "$errs"
            $rec.Issuer = $(if ($chain -and $chain.ChainElements.Count) { "$($chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Subject)" } elseif ($cert) { "$($cert.Issuer)" } else { '' })
            $errs -eq [Net.Security.SslPolicyErrors]::None }
        $ssl = [Net.Security.SslStream]::new($c.GetStream(), $false, $cb)
        $c.ReceiveTimeout = 10000; $c.SendTimeout = 10000
        $ssl.AuthenticateAsClient($h)
    } catch {
        $m = "$($_.Exception.GetBaseException().Message)" -replace '\s+', ' '
        $bad += "tls $h $(if ($rec.Errors -and $rec.Errors -ne 'None') { "certificate not trusted ($($rec.Errors)), issued under '$($rec.Issuer)'" } else { $m })"
    } finally { if ($ssl) { $ssl.Dispose() }; $c.Dispose() }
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
    # (2.1.120, owner decision d9d532f5: the engine identity this check runs as holds only Sender on the update job's queue -
    # that queue is read by id-eps-updater, so it is not peeked here)
    $queues = @(Get-EpsDefaultJobSchedule | Where-Object { $_.Implemented -and "$($_.Job)" -ne 'Update' } | ForEach-Object { Get-EpsJobQueueName $_.AcaJobName })
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes((Get-EpsInsideCheckScript)))
    [ordered]@{ location = $Ctx.Location; tags = @{ product = 'EntraPolicySuite'; job = 'InsideCheck' }
        identity = @{ type = 'UserAssigned'; userAssignedIdentities = @{ $mi.Id = @{} } }
        properties = [ordered]@{ environmentId = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.App/managedEnvironments/$($n.Environment)"; workloadProfileName = 'Consumption'
            configuration = [ordered]@{ triggerType = 'Manual'; replicaTimeout = 604800; replicaRetryLimit = 0; manualTriggerConfig = @{ parallelism = 1; replicaCompletionCount = 1 }
                registries = @(@{ server = "$($n.Registry).azurecr.io"; identity = $mi.Id }) }
            template = @{ containers = @(@{ name = 'insidecheck'; image = "$($n.Registry).azurecr.io/$($n.Image):$($Ctx.Version)"; resources = @{ cpu = 0.25; memory = '0.5Gi' }
                command = @('pwsh'); args = @('-NoProfile', '-NonInteractive', '-EncodedCommand', $enc)
                env = @(@{ name = 'EPS_CHECK_HOSTS'; value = ($hosts -join ',') }, @{ name = 'EPS_CHECK_WEB'; value = $WebFqdn }, @{ name = 'EPS_STORAGE_ACCOUNT'; value = $n.Storage }
                        @{ name = 'EPS_CHECK_QUEUES'; value = ($queues -join ',') }, @{ name = 'EPS_ManagedIdentityClientId'; value = $mi.ClientId }
                        @{ name = 'EPS_CHECK_TLS'; value = (@($script:EpsTlsExemptHosts | Where-Object { $_ -notlike '*`**' -and $_ -notlike '*mcr.microsoft.com' }) -join ',') }) }) } } }
}

function ConvertFrom-EpsInsideCheckLines {
    <#
      PURE. The inside check's 'INSIDE-CHECK FAIL ...' lines -> the blocked destinations for Add-EpsBlocked:
      @(@{ Destination; Port; Why }). dns <host> / web </path> <why> / queue <name> <why> (as before), and
      TLS-INSPECTION-1: tls <host> <issuer or error> (Why = TLS inspection, exempt it) and egress <host> <why>.
    #>
    param([string[]]$Lines = @(), [string]$WebFqdn = '', [string]$Storage = '')
    @(foreach ($l in @($Lines)) {
        if ("$l" -match 'INSIDE-CHECK FAIL dns (\S+)') { @{ Destination = $Matches[1]; Port = 443; Why = 'does not resolve to a private address inside the network' } }
        elseif ("$l" -match 'INSIDE-CHECK FAIL web (/\S*) (.*)$') { @{ Destination = $WebFqdn; Port = 443; Why = "the web app $($Matches[1]): $($Matches[2])" } }
        elseif ("$l" -match 'INSIDE-CHECK FAIL queue (\S+) (.*)$') { @{ Destination = "$Storage.queue.core.windows.net"; Port = 443; Why = "queue $($Matches[1]): $($Matches[2])" } }
        elseif ("$l" -match 'INSIDE-CHECK FAIL tls (\S+) ?(.*)$') { @{ Destination = $Matches[1].ToLowerInvariant(); Port = 443; Why = "$($script:EpsTlsWhy)$(if ($Matches[2].Trim()) { ': ' + $Matches[2].Trim() })" } }
        elseif ("$l" -match 'INSIDE-CHECK FAIL egress (\S+) ?(.*)$') { @{ Destination = $Matches[1].ToLowerInvariant(); Port = 443; Why = $Matches[2].Trim() } }
    })
}

function Invoke-EpsInsideCheckStep {
    <#
      Success of a private install is proven from INSIDE the network: the one-time job caj-eps-insidecheck (always tried;
      ARM starts it from anywhere) - a job that ran and FAILED stops the install with its own lines (read through ARM) and
      the blocked destinations; a job that could not run = WAITING, unless -ConfirmedFromInside (you checked it yourself).
      IN-VNET-1: this machine never probes the web app's private address. The job is deleted again. @{ Ok; How }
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
    if ($job.Ran -and $job.Status -ne 'Succeeded') {
        # IN-VNET-1 point 4: what failed, from the job's own lines (read through ARM) - each unreachable destination named
        # with its source for the end-of-run list
        $ex = ("$($job.Reason)" -replace '^execution ', '')
        $lines = @(Read-EpsJobLogLines -Ctx $Ctx -Job $n.InsideCheckJob -Execution $ex -Match 'INSIDE-CHECK FAIL' -WaitSeconds ($Ctx.JobLogWaitSeconds ?? 300))
        $src = Get-EpsSubnetSource -Ctx $Ctx -Role Apps
        foreach ($b in @(ConvertFrom-EpsInsideCheckLines -Lines $lines -WebFqdn "$fqdn" -Storage "$($n.Storage)")) { Add-EpsBlocked -Ctx $Ctx -Source $src -Destination $b.Destination -Port $b.Port -Step 'insidecheck' -Why $b.Why }
        # TLS-INSPECTION-1: a handshake broken or a certificate not trusted = the exact ask (exempt the hosts from inspection)
        $tlsLines = @($lines | Where-Object { "$_" -match 'INSIDE-CHECK FAIL tls ' })
        $tlsHosts = @($tlsLines | ForEach-Object { if ("$_" -match 'INSIDE-CHECK FAIL tls (\S+)') { $Matches[1] } }) -join ', '
        # (2.1.115: with the customer's CA certificate set up = the shared CT-NET wording, word for word)
        $tlsAsk = if ($tlsLines.Count -and "$($Ctx.CustomerTrustSwitch)" -ceq 'on') { "`n" + (@(Get-EpsCtNetLines -TlsHost $tlsHosts -Source $src) -join "`n") }
                  elseif ($tlsLines.Count) { "`n" + "Your firewall breaks or inspects HTTPS to $(@($tlsLines | ForEach-Object { if ("$_" -match 'INSIDE-CHECK FAIL tls (\S+)') { $Matches[1] } }) -join ', ') (TLS/SSL inspection). Allow TCP 443 from $src to the hosts below and exclude them from TLS inspection (no decrypt): $($script:EpsTlsExemptHosts -join ', ')." }
        $said = if ($lines.Count) { "`n" + (@($lines | ForEach-Object { "  $_" }) -join "`n") + $tlsAsk + $(if (@($Ctx.Network.Blocked).Count) { "`n" + (@(Format-EpsBlockedList -Blocked $Ctx.Network.Blocked) -join "`n") }) } else { " - its lines were not readable yet; they are in $($n.Logs) (lines 'INSIDE-CHECK FAIL')" }
        throw "the inside check ($($n.InsideCheckJob), $($job.Reason)) ran INSIDE the network and ended '$($job.Status)': a private name, the web app, a job queue or a public host over HTTPS cannot be reached from there$said"
    }
    # IN-VNET-1 (owner 2026-12-07): proven from INSIDE only - this machine never probes the web app's private address
    $r = if ($job.Ran) { @{ Ok = $true; How = "inside the environment ($($n.InsideCheckJob)): private DNS, the web app and every job queue through its endpoint" } }
         elseif ($Ctx.Network.ConfirmedFromInside) { @{ Ok = $true; How = "-ConfirmedFromInside (the inside job did not run: $($job.Reason))" } }
         else { throw "EPS-WAITING: the private install is not proven from inside the network: the inside job did not run ($($job.Reason)). Run the same command again (from any machine that reaches Azure Resource Manager), or check the web app from a machine in your network and run again with -ConfirmedFromInside" }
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
    if ((Get-EpsResourceTag $old 'product') -ne $script:EpsOwnProduct) {
        # OWN-RESOURCE-1 (2.1.139): left and said - an environment that is not marked as ours is never deleted
        Write-Host "  note     the environment $($n.PublicEnvironment) does not carry Entra Policy Suite's mark: it is left as it is (nothing of Entra Policy Suite runs in it any more)" -ForegroundColor Yellow
        return @{ Retired = $false; Left = $true }
    }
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
    if ($r -and "$($r.properties.environmentId)" -and "$($r.properties.environmentId)" -ne $EnvironmentId) {
        # OWN-RESOURCE-1 (2.1.139): only our own is ever deleted
        if (-not (Test-EpsOwnApp -App $r)) { throw "$(($Path -split '/')[-1]) $($script:EpsOwnStopText) (no product tag), and it runs in another environment: it is not deleted. Rename or remove it, or use another resource group, then run setup again." }
        [void](Invoke-EpsArm -Method DELETE -Path $Path -ApiVersion $api -AllowNotFound); return $true }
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
            return @{ Action = 'update'; Detail = "$vid - a missing subnet is created, an empty apps subnet delegated; nothing else changes$(if ($net.CreateVnet) { "; if it is not proven to be Entra Policy Suite's own, you type its name once (an unattended run stops)" })" }
        }
        'dnszones' { return @{ Action = 'run'; Detail = $(if ($net.ZonesRgId) { "use the zones in $($net.ZonesRgId) (no zone or link is made there; the private endpoints add their own address records when your sign-in may): $($script:EpsPrivateZones.Values -join ', ')" } else { "$($script:EpsPrivateZones.Values -join ', ') in $($n.ResourceGroup), linked to the spoke (a zone the spoke already links is reused)" }) } }
        'registry' { if (& $has "$rg/providers/Microsoft.ContainerRegistry/registries/$($n.Registry)" $script:EpsApi.acr) { return @{ Action = 'update'; Detail = "$($n.Registry) -> Premium (AcrPull checked; public access closed by the lockdown step)" } }; return @{ Action = 'create'; Detail = "$($n.Registry) (Premium, public access off, no exception)" } }
        'sql' { if (& $has "$rg/providers/Microsoft.Sql/servers/$($n.SqlServer)/databases/$($n.Database)" $script:EpsApi.sql) { return @{ Action = 'exists'; Detail = "$($n.SqlServer)/$($n.Database) (public access closed by the lockdown step)" } }; return @{ Action = 'create'; Detail = "$($n.SqlServer) (Entra-only, public access off, no firewall rule) + $($n.Database) (S0)" } }
        'queues' { if (& $has "$rg/providers/Microsoft.Storage/storageAccounts/$($n.Storage)" $script:EpsApi.st) { return @{ Action = 'update'; Detail = "$($n.Storage) (queues + who may send / read checked; public access closed by the lockdown step)" } }; return @{ Action = 'create'; Detail = "$($n.Storage) (no shared key, public access off) + one queue per work job" } }
        'keyvault' { if (& $has "$rg/providers/Microsoft.KeyVault/vaults/$($n.KeyVault)" $script:EpsWeb.KvApi) { return @{ Action = 'exists'; Detail = "$($n.KeyVault) (key checked; public access closed by the lockdown step)$(Get-EpsVaultPlanText -Ctx $Ctx)" } }; return @{ Action = 'create'; Detail = "$($n.KeyVault) (Standard, RBAC, purge protection, public access off) + RSA key $($script:EpsWeb.KeyName)" } }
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
        'handoff' { return @{ Action = 'run'; Detail = "network-hand-off.txt in the state folder$(if ($net.HubVnetId) { " (with the hub owner's $($script:EpsHubScriptName).ps1 command, values filled in)" })" } }
        'dnscheck' {
            return @{ Action = 'run'; Detail = "INSIDE the network: a one-time job $($n.InsideCheckJob) in $($n.Environment) ($($net.AppsSubnetName)), its pinned base image imported into $($n.Registry) through Azure Resource Manager (importImage; a private registry allows trusted Azure services only for the import, closed again and read back) and pulled from there as $($n.EngineIdentity) - never from mcr.microsoft.com inside the network; started and read back through Azure Resource Manager -$(@(Get-EpsPrivateEndpointSpecs -Ctx $Ctx | ForEach-Object { $_.Fqdns }) -join ', ') must resolve to their endpoints and answer, the outbound hosts ($($script:EpsJobEgress -join ', ')) must answer; waits with the A records / the blocked source -> destination:port when not. This machine makes no lookup and no connection to them" }
        }
        'database' { return @{ Action = 'run'; Detail = "INSIDE the network: the job $($n.DbInitJob) as $($n.DbInitIdentity) (schema, roles, grants, users, read back), started and read back through Azure Resource Manager - never SQL from this machine" } }
        'agentpool' { return @{ Action = 'run'; Detail = "$($n.AgentPool) (S1 x 1) in $($net.EndpointsSubnetName): the image builds run inside the network (the subnet's way out - NAT gateway, route or default outbound access - is read first)" } }
        'insidecheck' { return @{ Action = 'run'; Detail = "one-time job $($n.InsideCheckJob) inside the environment (private DNS, the web app, every job queue through its endpoint), started and read back through Azure Resource Manager; else -ConfirmedFromInside - never a probe from this machine" } }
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
        @{ Path = "$rg/providers/Microsoft.KeyVault/vaults/$($n.KeyVault)"; Api = $script:EpsWeb.KvApi; Keep = 'vault' }   # rule 11: lockdown keeps the bypass; OWN-RESOURCE-1: and every rule already there (Get-EpsPrivateNetworkPatch)
        @{ Path = "$rg/providers/Microsoft.Storage/storageAccounts/$($n.Storage)"; Api = $script:EpsApi.st; Keep = 'storage' }
        @{ Path = "$rg/providers/Microsoft.ContainerRegistry/registries/$($n.Registry)"; Api = $script:EpsApi.acr; Patch = @{ properties = @{ publicNetworkAccess = 'Disabled'; networkRuleBypassOptions = 'None' } } }
    )
    # OWN-RESOURCE-1 (2.1.139): the vault is proven ours BEFORE the first door is closed - a stop then leaves everything as it was
    $va = Invoke-EpsArm -Path $targets[1].Path -ApiVersion $targets[1].Api
    if ("$($va.properties.publicNetworkAccess)" -ne 'Disabled') { [void](Confirm-EpsOwnVault -Ctx $Ctx) }
    # the public firewall rules of a converted install: read first, removed only when there (IN-VNET-1: a re-run sends no DELETE for what is not there)
    foreach ($fw in 'AllowAllWindowsAzureIps', 'AllowSetupHost') { $fwp = "$($targets[0].Path)/firewallRules/$fw"; if (Invoke-EpsArm -Path $fwp -ApiVersion $script:EpsApi.sql -AllowNotFound) { [void](Invoke-EpsArm -Method DELETE -Path $fwp -ApiVersion $script:EpsApi.sql -AllowNotFound) } }
    $open = @()
    foreach ($t in $targets) {
        $r = Invoke-EpsArm -Path $t.Path -ApiVersion $t.Api
        if ("$($r.properties.publicNetworkAccess)" -ne 'Disabled') {
            $patch = if ($t.Keep) { Get-EpsPrivateNetworkPatch -Resource $r -Storage:($t.Keep -eq 'storage') } else { $t.Patch }
            if ($t.Keep) { $kr = @(Get-EpsVaultUnknownRules -Resource $r); if ($kr.Count) { Write-Host "  note     $(($t.Path -split '/')[-1]): $($kr.Count) network rule(s) that Entra Policy Suite did not set are kept: $($kr -join ', ')" -ForegroundColor Yellow } }
            [void](Invoke-EpsArm -Method PATCH -Path $t.Path -ApiVersion $t.Api -Body $patch); $r = Invoke-EpsArm -Path $t.Path -ApiVersion $t.Api
        }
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