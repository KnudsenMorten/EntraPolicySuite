<#
.SYNOPSIS
    Sets up, or removes, your company's CA certificate for Entra Policy Suite, for a firewall that inspects TLS. Only with Invardia support. -WhatIf shows the plan first.
.DESCRIPTION
    Off by default. Invardia support runs this together with you, during setup, when your firewall inspects TLS and Entra Policy Suite must trust your firewall's CA certificate. There is no switch for it in Entra Policy Suite. Every step is read back. Image updates keep the certificate: it lives outside the image.
.EXAMPLE
    ./Set-EpsCustomerTrustCa.ps1 -TenantId <tenant> -SubscriptionId <sub> -PemFile ./our-inspection-ca.pem -WhatIf

    Preview: reads everything and prints what it would do. Then the same command without -WhatIf.
.EXAMPLE
    ./Set-EpsCustomerTrustCa.ps1 -TenantId <tenant> -SubscriptionId <sub> -Remove

    Takes the certificate off every app and job, then disables the vault secret.
.LINK
    https://invardia.com/docs/eps/scripts/Set-EpsCustomerTrustCa
.NOTES
    Requirements (HOST-2):
      - PowerShell 7.2 or later (Windows, macOS, Linux or Azure Cloud Shell); Windows PowerShell 5.1 is not supported. No PowerShell module to install.
      - Rights of the person running it: Owner, or Contributor + User Access Administrator (the install's resource group) - Invardia runs it with you.
      - Hosts it calls: login.microsoftonline.com, management.azure.com.
    The texts this script prints are the shared wording of the framework rule CUSTOMER-TRUST-LAYER-1 (Text set, word for word);
    the step lines between them come from the engine. What it does, in order:
      Set: the file is checked BEFORE anything else (public CA certificates only, no key, nothing expired, 1 to 10); a secret
      customer-trust-ca still in the vault's deleted secrets (an older delete) stops the setup - nothing is written, it is never
      recovered or purged by this script (an admin of the subscription recovers it); the checked certificates are written to it
      through Azure Resource Manager (a new version, enabled again after a -Remove), read back; the removal marker eps-customer-trust-removed is taken off the vault; the
      job identities get Key Vault Secrets User on that ONE secret; the update job's setting is turned on; every job and the web
      app get the layer (the web app and the update job hold their own copy), each read back.
      -Remove: refused while an update run runs; the setting off first; the layer off every app and job, each read back (if one
      still carries it, the secret is kept); the read rights on the secret removed; the secret disabled through Azure Resource
      Manager (never deleted, never purged), read back; the removal marker written on the install's own vault, read back.
#>
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Set')]
param(
    [Parameter(Mandatory)][guid]$TenantId,
    [Parameter(Mandatory)][guid]$SubscriptionId,
    [Parameter(Mandatory, ParameterSetName = 'Set')][string]$PemFile,
    [Parameter(Mandatory, ParameterSetName = 'Remove')][switch]$Remove,
    [string]$ResourceGroup = ''
)
#Requires -Version 7.2

$ErrorActionPreference = 'Stop'
Write-Host 'Documentation: https://invardia.com/docs/eps/scripts/Set-EpsCustomerTrustCa'   # SCRIPT-DOC-1: its documentation page (the docUrl of its .doc.json)
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\EPS-ScriptLog.ps1'); [void](Start-EpsScriptLog -Name 'Set-EpsCustomerTrustCa' -Parameters $PSBoundParameters)   # SECURITY-PACK-1 (2.1.142): a local log of this run, its path printed
$sol = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
foreach ($f in 'EPS-SqlStore', 'EPS-Graph', 'EPS-Arm', 'EPS-SignIn', 'EPS-Scheduler', 'EPS-Install') { . (Join-Path $sol "engine\_shared\$f.ps1") }
$what = [bool]$WhatIfPreference; $WhatIfPreference = $false
# 2.1.115: every text below is CUSTOMER-TRUST-LAYER-1's shared Text set, word for word (Get-EpsCtText, EPS-CustomerTrustText.ps1)
$ct = { param($id, $vals = @{}) Get-EpsCtText -Id $id -Values $vals }
$bn = Get-EpsCtPart -Part Banner
$notDone = { Write-Host "`n$(& $ct 'CT-SCRIPT-RESULT-NOTDONE')" -ForegroundColor Red; exit 1 }
Write-Host "`n $(Format-EpsCtText -Text $bn.Text)$(if ($Remove) { "   $($bn.Remove)" })$(if ($what) { "   $($bn.Preview)" })" -ForegroundColor Cyan

# 1. the file, checked BEFORE any sign-in or write (the shared helper's Test-CustomerTrustPem); its text is never printed
$check = $null
if (-not $Remove) {
    if (-not (Test-Path -LiteralPath $PemFile -PathType Leaf)) { throw "no file $PemFile" }
    if ((Get-Item -LiteralPath $PemFile).Length -gt 262144) { throw "$PemFile is larger than 256 KB - it is not a CA bundle" }
    $check = Test-CustomerTrustPem -Pem ([IO.File]::ReadAllText((Resolve-Path -LiteralPath $PemFile).Path))
    if (-not $check.Ok) {
        foreach ($e in $check.Errors) { Write-Host "  $(& $ct 'CT-SCRIPT-REFUSED' @{ reason = $e })" -ForegroundColor Red }
        Write-Host "`n$(& $ct 'CT-SCRIPT-REFUSED-END')" -ForegroundColor Red
        & $notDone
    }
    Write-Host "`n$(@($check.Certs).Count) CA certificate(s):" -ForegroundColor Cyan
    foreach ($c in $check.Certs) { Write-Host "  $($c.Subject)  SHA-256 $($c.Thumbprint)  expires $($c.NotAfter)" }
    # 2.1.143 (CUSTOMER-TRUST-LAYER-1 v7 point 4, the shared helper 1.0.6): a self-signed root CA with an RSA key of 1024..2047 bits is
    # accepted WITH A WARNING, shown here to the customer and support (CT-SCRIPT-WEAK, word for word); the update job records it in the
    # audit trail as accepted-weak when it first reads the bundle
    foreach ($w in @($check.Warnings)) { if ("$w") { Write-Host "  $(& $ct 'CT-SCRIPT-WEAK' @{ warning = "$w" })" -ForegroundColor Yellow } }
}

# 2. the install (the Support app's sign-in, the install's own names)
$signedIn = Connect-EpsSetupSignIn -TenantId "$TenantId"   # INSTALL-HANDOFF check 2: a handed-over APP token only from the recorded Invardia Support app
if (-not $ResourceGroup) { $rgPick = Resolve-EpsResourceGroup -SubscriptionId "$SubscriptionId"; if (-not $rgPick.Ok) { throw $rgPick.Reason }; $ResourceGroup = $rgPick.Name }
$names = Resolve-EpsInstallNames -TenantId "$TenantId" -SubscriptionId "$SubscriptionId" -ResourceGroup $ResourceGroup
$targets = @(Get-EpsCustomerTrustTargets -SubscriptionId "$SubscriptionId" -ResourceGroup $ResourceGroup -Names $names)
if (-not $targets.Count) { Write-Host "`n$(& $ct 'CT-SCRIPT-NOTARGET')" -ForegroundColor Red; & $notDone }
$readers = @($targets | Where-Object { $_.Kind -eq 'job' } | ForEach-Object { Get-EpsCustomerTrustIdentity -Resource $_.Resource } | Where-Object { $_ } | Sort-Object -Unique)
Write-Host "`nInstall: $ResourceGroup (vault $($names.KeyVault))" -ForegroundColor Cyan

# -WhatIf: the plan in the shared wording, nothing changed
if ($what) {
    $hash = if ($check) { Get-EpsCustomerTrustPemHash -Pem $check.NormalizedPem } else { '' }
    if (-not $Remove) { Write-Host "  $(& $ct 'CT-SCRIPT-WHATIF-WRITE' @{ n = @($check.Certs).Count })" }
    foreach ($t in $targets) {
        $tp0 = $t.Resource['properties']
        # (2.1.115: the web app AND the update job hold the bundle as their own value - the update job must always start)
        $isVal = Test-EpsCustomerTrustValueTarget -Target $t
        $on = if ($isVal) { Test-EpsCustomerTrustWebMounted -Properties $tp0 -PemHash $hash } else { ($tp0 -is [System.Collections.IDictionary]) -and (Test-CustomerTrustMounted -Properties $tp0 -Route $script:EpsCustomerTrustRoute) }
        $vals = @{ kind = $t.Kind; name = $t.Name }
        if ($Remove) { if ($tp0 -is [System.Collections.IDictionary] -and (Test-EpsCustomerTrustAnyLayer -Properties $tp0)) { Write-Host "  $(& $ct 'CT-SCRIPT-WHATIF-REMOVE' $vals)" } }
        elseif (-not $on -and -not ($t.Kind -eq 'app' -and -not $script:EpsCustomerTrustWebApp)) { Write-Host "  $(& $ct 'CT-SCRIPT-WHATIF-ADD' $vals)" }
    }
    # (2.1.127: the disable is an Azure Resource Manager write - no data-plane step, so a private vault needs no probe)
    if ($Remove) { Write-Host "  $(& $ct 'CT-SCRIPT-WHATIF-DELETE')" }
    Write-Host "`n$(& $ct 'CT-SCRIPT-PREVIEW')" -ForegroundColor Cyan
    Write-Host "$(& $ct 'CT-SCRIPT-RESULT-PREVIEW')" -ForegroundColor Cyan
    return
}

$say = { param($l) Write-Host "  $l" -ForegroundColor $(if ("$l" -like 'WARNING*') { 'Yellow' } else { 'Green' }) }
if ($Remove) {
    # the order is the engine's (Invoke-EpsCustomerTrustRemove): no update run, the setting OFF first, the layer off, the rights
    # off, the secret disabled (never deleted, never purged), the removal marker - each read back
    try { foreach ($l in @(Invoke-EpsCustomerTrustRemove -TenantId "$TenantId" -SubscriptionId "$SubscriptionId" -ResourceGroup $ResourceGroup -Names $names)) { & $say $l } }
    catch { Write-Host "`n$($_.Exception.Message)" -ForegroundColor Red; & $notDone }
    Write-Host "`n$(& $ct 'CT-SCRIPT-RESULT-REMOVE')" -ForegroundColor Green
    return
}
try {
    # 2.1.127 (Invardia ruling 2026-12-11): the ARM write (a new version, enabled again after a -Remove); a secret still in the
    # vault's deleted secrets (the conflict ObjectIsDeletedButRecoverable) stops here with CT-SCRIPT-RECOVER - nothing written,
    # never a recover; then the removal marker is taken off
    & $say (Set-EpsCustomerTrustSecret -SubscriptionId "$SubscriptionId" -ResourceGroup $ResourceGroup -VaultName $names.KeyVault -Pem $check.NormalizedPem)
    # framework CUSTOMER-TRUST-LAYER-1 v5 point 16: setting the layer up again takes the removal marker off (read back)
    & $say (Set-EpsCustomerTrustRemovalMarker -SubscriptionId "$SubscriptionId" -ResourceGroup $ResourceGroup -VaultName $names.KeyVault -Action Clear)
    foreach ($l in @(Grant-EpsCustomerTrustReaders -SubscriptionId "$SubscriptionId" -ResourceGroup $ResourceGroup -VaultName $names.KeyVault -IdentityIds $readers -WebIdentityName "$($names.WebIdentity)")) { & $say $l }
    & $say (Set-EpsCustomerTrustSwitch -SubscriptionId "$SubscriptionId" -ResourceGroup $ResourceGroup -Names $names -On $true)
} catch { Write-Host "`n$($_.Exception.Message)" -ForegroundColor Red; & $notDone }
$r = Invoke-EpsCustomerTrustConverge -TenantId "$TenantId" -SubscriptionId "$SubscriptionId" -ResourceGroup $ResourceGroup -On $true -Names $names -Pem $check.NormalizedPem
foreach ($l in $r.Lines) { & $say $l }
$carry = @($r.Resources | Where-Object { $_ -and $_.Properties -is [System.Collections.IDictionary] -and (Test-CustomerTrustMounted -Properties $_.Properties -Route $script:EpsCustomerTrustRoute) } | ForEach-Object { "$($_.Name)" })
$notOn = @($r.Resources | Where-Object { $_ -and "$($_.Name)" -notin $carry } | ForEach-Object { "$($_.Name)" })
if ($r.State -eq 'error' -or $notOn.Count) {
    if ($notOn.Count) { Write-Host "`n$(& $ct 'CT-SCRIPT-RESULT-NOTON' @{ names = ($notOn -join ', ') })" -ForegroundColor Yellow }
    & $notDone
}
Write-Host "`n$(& $ct 'CT-SCRIPT-RESULT-ADD' @{ n = $carry.Count })" -ForegroundColor Green
if ($check -and $check.AcceptedWeak) { Write-Host "$(& $ct 'CT-SCRIPT-WEAK-END')" -ForegroundColor Yellow }   # 2.1.143 (v7 point 4)
Write-Host "$(& $ct 'CT-SCRIPT-RESULT-GUI')" -ForegroundColor Green
