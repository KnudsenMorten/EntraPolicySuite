<#
.SYNOPSIS
    Gives the Entra Policy Suite engine the one right that writing to users needs: User.ReadWrite.All. Nothing else.
.DESCRIPTION
    For user tagging, the tamper monitor's restore and the stale account clean-up's disable action. You sign in in a
    browser (no module). -WhatIf shows the plan and changes nothing. The grant is read back.
.EXAMPLE
    ./Enable-EpsUserTagging.ps1 -TenantId <tenant> -SubscriptionId <sub> -WhatIf
.LINK
    https://invardia.com/docs/eps/scripts/Enable-EpsUserTagging
.NOTES
    Requirements (HOST-2):
      - PowerShell 7.2 or later (Windows, macOS, Linux or Azure Cloud Shell); Windows PowerShell 5.1 is not supported. No PowerShell module to install.
      - Rights of the person running it: Privileged Role Administrator (or Global Administrator) (the tenant).
      - Rights of the person running it: Reader (the Entra Policy Suite resource group).
      - Hosts it calls: login.microsoftonline.com, management.azure.com, graph.microsoft.com.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][guid]$TenantId,
    [Parameter(Mandatory)][guid]$SubscriptionId,
    [string]$ResourceGroup = ''
)
#Requires -Version 7.2

$ErrorActionPreference = 'Stop'
Write-Host 'Documentation: https://invardia.com/docs/eps/scripts/Enable-EpsUserTagging'   # SCRIPT-DOC-1: its documentation page (the docUrl of its .doc.json)
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\EPS-ScriptLog.ps1'); [void](Start-EpsScriptLog -Name 'Enable-EpsUserTagging' -Parameters $PSBoundParameters)   # SECURITY-PACK-1 (2.1.142): a local log of this run, its path printed
& (Join-Path $PSScriptRoot 'Grant-EpsEnginePermissions.ps1') -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -GraphPermission 'User.ReadWrite.All' -WhatIf:$WhatIfPreference
exit $LASTEXITCODE
