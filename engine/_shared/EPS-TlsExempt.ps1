# EntraPolicySuite -- the ONE list of what a private install must reach without TLS inspection, and the DNS it needs
# (PRIVATE-NO-TLS-INSPECT-1 point 1, owner 2026-12-07). PURE data + one PURE function, no Azure, no SQL, no network.
# Dot-sourced by EPS-InstallNetwork.ps1 (the installer's first print and the network team's hand-off list) and by
# EPS-Wizard.ps1 (the web app's Get Started page) - the same lines everywhere; docs/public/docs/install.md carries them too.

Set-StrictMode -Off

# the privatelink zones a private install needs, by the public DNS suffix of the name it answers for. The job queues
# are the only storage service EPS uses (EPS-Scheduler: <account>.queue.core.windows.net) - no blob, table or file
# endpoint is made.
$script:EpsPrivateZones = [ordered]@{
    'database.windows.net'   = 'privatelink.database.windows.net'
    'vault.azure.net'        = 'privatelink.vaultcore.azure.net'
    'queue.core.windows.net' = 'privatelink.queue.core.windows.net'
    'azurecr.io'             = 'privatelink.azurecr.io'
}

# TLS-INSPECTION-1 (owner 2026-12-07: "it is due to tls inspection"): the public hosts the install and its jobs reach over
# HTTPS from inside the network. A firewall that decrypts (inspects) TLS to them breaks Azure's own image check, the
# builds and the jobs - they must be allowed on TCP 443 AND left out of TLS inspection (no decrypt).
$script:EpsTlsExemptHosts = @('login.microsoftonline.com', 'management.azure.com', 'graph.microsoft.com', 'outlook.office365.com', 'mcr.microsoft.com', '*.data.mcr.microsoft.com', 'invardia.com')

# 2.1.138 (review A of 2.1.137): OPTIONAL hosts - the shared image update tool (0.2.21, job caj-eps-image-patch in the Container Apps
# subnet) asks them anonymously, at most once an hour, whether this install could take the tool's own image straight from Invardia's
# public registry on GitHub (Test-IuGhcrReachable). Only the answer is recorded (yes / no / not judged): nothing in the tool decides on
# it, so updates work the same when the hosts are blocked. Kept apart from the list above: the install's inside check asks that list
# and names a blocked host as a fault; a blocked optional host is none. host -> why (shown to the network team)
$script:EpsOptionalTlsHosts = [ordered]@{
    'ghcr.io'                             = 'GitHub''s public image registry'
    'pkg-containers.githubusercontent.com' = 'where that registry serves its files from'
}
$script:EpsOptionalTlsWhy = 'Optional: about once an hour the image update job checks, without signing in, whether it can reach Invardia''s public image on GitHub. Updates still work if you block these'

# PRIVATE-NO-TLS-INSPECT-1 point 1 (framework, owner 2026-12-07; EPS 2.1.121): the registry build pool's Azure service tags
# (the endpoints subnet), on TCP 443 and 12000 - the same list as docs/public/docs/install.md
$script:EpsBuildPoolServiceTags = @('AzureKeyVault', 'Storage', 'EventHub', 'AzureActiveDirectory', 'AzureMonitor')

# 2.1.122 walk-through S2: the image build's OS security updates (tools/eps-engine/Dockerfile: apt-get update + upgrade in the
# final stage) come from Ubuntu's mirrors over plain HTTP, TCP 80 - the base image (mcr.microsoft.com/dotnet/sdk:10.0-noble, Ubuntu
# 24.04) keeps Ubuntu's own apt sources, http://archive.ubuntu.com/ubuntu and http://security.ubuntu.com/ubuntu (the Dockerfile
# does not change them; a build log's 'Err:1 http://archive.ubuntu.com/ubuntu noble InRelease' shows the same). The build runs
# on the registry's build pool in the ENDPOINTS subnet - never from the Container Apps subnet. apt checks each package's signature.
$script:EpsBuildHttpHosts = @('archive.ubuntu.com', 'security.ubuntu.com')

$script:EpsTlsExemptPlanHeading = 'Before you install - give this to your network team (firewall and DNS). Nothing has been created yet.'

function Get-EpsTlsExemptPlanLines {
    <#
      PURE. PRIVATE-NO-TLS-INSPECT-1 point 1 (2.1.121): what the private install prints BEFORE anything is created - per SOURCE
      subnet (the Container Apps subnet, the endpoints / build subnet) the hosts and Azure service tags to allow outbound on
      TCP 443 and leave out of TLS inspection (no decrypt), the build's Ubuntu hosts on TCP 80, then the DNS the install needs (the privatelink zones, the
      environment's zone, public names). Built from $script:EpsTlsExemptHosts, $script:EpsPrivateZones and
      $script:EpsBuildPoolServiceTags - the same lists the in-network check and the public install page (install.md) use.
      2.1.122: the SAME lines in the network team's hand-off list (Get-EpsNetworkHandoff) and on the Get Started page of a
      private install (Get-EpsGetStartedNetwork) - only -Heading (the first line) differs. A subnet name, its range, the
      registry or the region that is not known is left out or named in words, never guessed. -> lines.
    #>
    param([Parameter(Mandatory)]$Ctx, [string]$Heading = $script:EpsTlsExemptPlanHeading)
    $net = if ($Ctx.Network) { $Ctx.Network } else { @{} }
    $loc = if ("$($Ctx.Location)") { "$($Ctx.Location)" } else { '<region>' }
    $sub = { param($name, $prefix, $what) "$what$(if ($name) { " '$name'" })$(if ($prefix) { " ($prefix)" })$(if ($net.VnetName) { " in $($net.VnetName)" })" }
    $reg = if ($Ctx.Names -and $Ctx.Names.Registry) { "$($Ctx.Names.Registry).azurecr.io and $($Ctx.Names.Registry).$loc.data.azurecr.io" } else { '<registry>.azurecr.io and its data endpoint' }
    $L = [System.Collections.Generic.List[string]]::new()
    $L.Add($Heading)
    $L.Add("Outbound TCP 443, and NOT inspected (no TLS/SSL decrypt), per source subnet:")
    $L.Add("  From $(& $sub $net.AppsSubnetName $net.AppsSubnetPrefix 'the Container Apps subnet'):")
    foreach ($h in $script:EpsTlsExemptHosts) { $L.Add("    $h") }
    $L.Add("    $($script:EpsOptionalTlsWhy):")
    foreach ($h in $script:EpsOptionalTlsHosts.Keys) { $L.Add("      $h ($($script:EpsOptionalTlsHosts[$h]))") }
    $L.Add("  From $(& $sub $net.EndpointsSubnetName $net.EndpointsSubnetPrefix 'the endpoints (build) subnet'):")
    foreach ($h in @($script:EpsTlsExemptHosts) + @($reg, 'api.nuget.org')) { $L.Add("    $h") }
    $L.Add("    Azure service tags $($script:EpsBuildPoolServiceTags -join ', ') on TCP 443 and 12000 (the registry's build pool)")
    $L.Add("  Also from the endpoints (build) subnet, outbound TCP 80 (HTTP): $($script:EpsBuildHttpHosts -join ', ') (the OS security updates of the image build)")
    $L.Add('DNS the install needs:')
    $L.Add("  These private zones resolve to the private endpoints: $(@($script:EpsPrivateZones.Values) -join ', '), and $loc.azurecontainerapps.io (the web app) -")
    $L.Add('  forward them to Azure DNS (168.63.129.16) from DNS servers inside Azure, or to an Azure DNS Private Resolver inbound endpoint from DNS servers on-premises.')
    $L.Add('  The public names above resolve from both subnets through your DNS servers.')
    $L.ToArray()
}
