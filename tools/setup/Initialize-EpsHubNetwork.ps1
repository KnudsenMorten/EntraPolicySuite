<#
.SYNOPSIS
    Prepares your hub network for a private Entra Policy Suite install: the hub side of the peering with the spoke, the
    private DNS zones of the install linked to the hub and, if you name the installing person, the right they need on the
    hub so the install can finish its side. Run by the owner of the hub network.
.DESCRIPTION
    One file for every customer (framework SCRIPT-PLUS-PREFILLED-COMMAND): the values are parameters, never written into
    the file. The private install prints this command with your values filled in (network-hand-off.txt in its state folder).
    Without -Apply it only shows its plan and changes nothing. With -Apply, signed in as you in a browser (no module, no
    Azure CLI, never device code) to the tenant you name - a sign-in to another tenant is refused:
      1. the peering on the hub to the spoke (and on the spoke to the hub when you may write the spoke; else the install
         makes that side with -PeerToHub), with the names the install looks for: virtual network access and forwarded
         traffic allowed, no gateway transit, no remote gateways;
      2. each private DNS zone you name linked to the hub - a zone already linked to the hub under any name is kept;
      3. with -InstallerObjectId: Network Contributor on the hub network for that person, so a re-run of the install with
         -PeerToHub / -LinkZonesToHub can finish;
      4. shows the state of both sides of the peering.
    It never deletes anything; running it twice is safe. Exit code: 0 done (or the plan shown), 1 a step failed, 2 a value
    is not a resource id of the right kind.
.PARAMETER SpokeVnetId
    The Entra Policy Suite network (its resource id), as the install's hand-off names it.
.PARAMETER HubVnetId
    Your hub network (its resource id).
.PARAMETER ZoneId
    The private DNS zones of the install to link to the hub (resource ids), as the hand-off names them. Empty: no link.
.PARAMETER InstallerObjectId
    The object id of the person who installs Entra Policy Suite: Network Contributor on the hub for them. Empty: no right is given.
.PARAMETER TenantId
    The tenant of the hub network.
.PARAMETER Apply
    Make the changes. Without it the script prints its plan and changes nothing.
.EXAMPLE
    ./Initialize-EpsHubNetwork.ps1 -SpokeVnetId <vnet-id> -HubVnetId <hub-vnet-id> -TenantId <tenant id>
.LINK
    https://invardia.com/docs/eps/scripts/Initialize-EpsHubNetwork
.NOTES
    Requirements (HOST-2):
      - PowerShell 7.2 or later (Windows, macOS, Linux or Azure Cloud Shell); Windows PowerShell 5.1 is not supported. No PowerShell module to install.
      - Rights of the person running it: Network Contributor (or Owner) (the hub network; and the spoke network for its side, else the install makes it).
      - Rights of the person running it: Private DNS Zone Contributor (the zones named in -ZoneId).
      - Rights of the person running it: Owner or User Access Administrator (the hub network, only with -InstallerObjectId).
      - Hosts it calls: login.microsoftonline.com, management.azure.com.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SpokeVnetId,
    [Parameter(Mandatory)][string]$HubVnetId,
    [string[]]$ZoneId = @(),
    [string]$InstallerObjectId = '',
    [Parameter(Mandatory)][guid]$TenantId,
    [switch]$Apply
)
#Requires -Version 7.2

$ErrorActionPreference = 'Stop'
Write-Host 'Documentation: https://invardia.com/docs/eps/scripts/Initialize-EpsHubNetwork'   # SCRIPT-DOC-1: its documentation page (the docUrl of its .doc.json)
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\EPS-ScriptLog.ps1'); [void](Start-EpsScriptLog -Name 'Initialize-EpsHubNetwork' -Parameters $PSBoundParameters)   # SECURITY-PACK-1 (2.1.142): a local log of this run, its path printed
$sol = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
# the browser sign-in, and the peering / link names the install looks for (one source with the install)
foreach ($f in 'EPS-SignIn', 'EPS-InstallNetwork') { . (Join-Path $sol "engine\_shared\$f.ps1") }

$plan = Get-EpsHubNetworkPlan -SpokeVnetId $SpokeVnetId -HubVnetId $HubVnetId -ZoneId $ZoneId -InstallerObjectId $InstallerObjectId
if (-not $plan.Ok) { Write-Host "Nothing changed: $($plan.Reason)" -ForegroundColor Red; exit 2 }
Write-Host "Hub:   $($plan.Hub)"; Write-Host "Spoke: $($plan.Spoke)"
foreach ($l in $plan.Lines) { Write-Host "Plan:  $l" }
if (-not $Apply) { Write-Host 'Nothing changed. Run the same command with -Apply to make these changes.' -ForegroundColor Yellow; exit 0 }

function Invoke-EpsHubArm([string]$Method, [string]$Path, [string]$Api, $Body) {
    $h = @{ Authorization = "Bearer $(Get-EpsInteractiveToken -Resource 'https://management.azure.com' -TenantId "$TenantId")" }
    $a = @{ Method = $Method; Uri = "https://management.azure.com$($Path)?api-version=$Api"; Headers = $h; SkipHttpErrorCheck = $true; StatusCodeVariable = 'sc' }
    if ($null -ne $Body) { $a.Body = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 20)); $a.ContentType = 'application/json; charset=utf-8' }
    $r = Invoke-RestMethod @a
    if ($sc -eq 404 -and $Method -eq 'GET') { return $null }
    if ($sc -ge 400) { throw "$Method $Path -> $sc $($r | ConvertTo-Json -Depth 5 -Compress)" }
    $r
}
try {
    $peer = { param($remote) @{ properties = @{ remoteVirtualNetwork = @{ id = $remote }; allowVirtualNetworkAccess = $true; allowForwardedTraffic = $true; allowGatewayTransit = $false; useRemoteGateways = $false } } }
    [void](Invoke-EpsHubArm PUT "$($plan.Hub)/virtualNetworkPeerings/$($plan.HubPeering)" '2023-09-01' (& $peer $plan.Spoke))
    try { [void](Invoke-EpsHubArm PUT "$($plan.Spoke)/virtualNetworkPeerings/$($plan.SpokePeering)" '2023-09-01' (& $peer $plan.Hub)) }
    catch { Write-Host "The spoke side is left to the Entra Policy Suite install (-PeerToHub): $((("$($_.Exception.Message)") -split "`n")[0])" -ForegroundColor Yellow }
    foreach ($z in $plan.Zones) {
        # a zone already linked to the hub under any name is kept (Azure allows one link per network per zone)
        $have = @(@((Invoke-EpsHubArm GET "$z/virtualNetworkLinks" '2020-06-01').value) | Where-Object { $_ -and "$($_.properties.virtualNetwork.id)".TrimEnd('/') -ieq $plan.Hub.TrimEnd('/') })
        if ($have.Count) { Write-Host "Zone $(($z -split '/')[-1]) is already linked to the hub ($($have[0].name)) - kept"; continue }
        [void](Invoke-EpsHubArm PUT "$z/virtualNetworkLinks/$($plan.LinkName)" '2020-06-01' @{ location = 'global'; properties = @{ virtualNetwork = @{ id = $plan.Hub }; registrationEnabled = $false } })
        Write-Host "Zone $(($z -split '/')[-1]) linked to the hub ($($plan.LinkName))"
    }
    if ($plan.Who) {
        $role = "/subscriptions/$(($plan.Hub -split '/')[2])/providers/Microsoft.Authorization/roleDefinitions/4d97b98b-1d4f-4787-a291-c67834d212e7"
        $name = [guid]::new([Security.Cryptography.MD5]::HashData([Text.Encoding]::UTF8.GetBytes("$($plan.Hub)|$($plan.Who)".ToLowerInvariant())))
        try { [void](Invoke-EpsHubArm PUT "$($plan.Hub)/providers/Microsoft.Authorization/roleAssignments/$name" '2022-04-01' @{ properties = @{ roleDefinitionId = $role; principalId = $plan.Who; principalType = 'User' } }) }
        catch { if ("$_" -notmatch 'RoleAssignmentExists|409') { throw } }
        Write-Host "Network Contributor on the hub for $($plan.Who)"
    }
    $a = Invoke-EpsHubArm GET "$($plan.Hub)/virtualNetworkPeerings/$($plan.HubPeering)" '2023-09-01'; $b = Invoke-EpsHubArm GET "$($plan.Spoke)/virtualNetworkPeerings/$($plan.SpokePeering)" '2023-09-01'
    Write-Host "Hub side: $($a.properties.peeringState); spoke side: $(if ($b) { $b.properties.peeringState } else { 'not made yet (the install makes it with -PeerToHub)' })" -ForegroundColor Cyan
    exit 0
} catch {
    Write-Host "A step failed: $((("$($_.Exception.Message)") -split "`n")[0]) - what was made stays; run the same command again when it is fixed." -ForegroundColor Red
    exit 1
}
