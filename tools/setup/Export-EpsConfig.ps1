<#
.SYNOPSIS
    Exports the Entra Policy Suite configuration - all of it, or the sections and items you pick - to ONE versioned JSON file.
.DESCRIPTION
    The same export as Administration > Settings > Export / Import in the web app (one implementation): you sign in in a
    browser as yourself, and the web app writes the file with your SuperAdmin role - the tagging rules, tag types and
    values, condition types, saved scopes, the settings and the personas and monitors of the CA Policy Analyzer.
    A secret is NEVER in the file: settings that hold one are left out (their count is in the file's counts). Approvals,
    records, the journal and the audit trail are never exported.
    -Section / -Item keep only what you pick (the file's counts and sections then say what is in it). Import the file with
    Import-EpsConfig.ps1 or in the web app; every change is shown first.
    -WhatIf: signs in, reads the configuration and shows what the file would hold; no file is written.
.PARAMETER EpsUrl
    The web address of your Entra Policy Suite web app (https://...).
.PARAMETER TenantId
    Your Entra tenant.
.PARAMETER Section
    Only these sections: Rules, TagType, TagValue, ConditionType, Scope, Setting, Persona, Monitor. Default: all.
.PARAMETER Item
    Only items whose key matches one of these wildcards (e.g. 'User' for the user rules, 'Mail.*' for the mail settings).
.PARAMETER OutFile
    The file to write. Default: eps-configuration-<UTC time>.json in the current folder.
.PARAMETER WebClientId
    The application id of the web app's sign-in registration - only when the web app does not name it itself.
.NOTES
    Requirements (HOST-2):
      PowerShell 7.2 or later (Windows, macOS or Linux); no PowerShell module.
      Role: SuperAdmin in the Entra Policy Suite web app (Administration > Access). No Entra or Azure role is needed.
      Hosts it calls: login.microsoftonline.com (your browser sign-in) and your Entra Policy Suite web app's address.
.EXAMPLE
    ./Export-EpsConfig.ps1 -EpsUrl https://<your eps web address> -TenantId <tenant>
.EXAMPLE
    ./Export-EpsConfig.ps1 -EpsUrl https://<your eps web address> -TenantId <tenant> -Section Setting -Item 'Mail.*' -OutFile mail-settings.json
.LINK
    https://invardia.com/docs/eps/scripts/Export-EpsConfig
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidatePattern('^https://[A-Za-z0-9.-]+(:\d+)?/?$')][string]$EpsUrl,
    [Parameter(Mandatory)][guid]$TenantId,
    [ValidateSet('Rules', 'TagType', 'TagValue', 'ConditionType', 'Scope', 'Setting', 'Persona', 'Monitor')][string[]]$Section = @(),
    [string[]]$Item = @(),
    [string]$OutFile = '',
    [ValidatePattern('^$|^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')][string]$WebClientId = ''
)
#Requires -Version 7.2

$ErrorActionPreference = 'Stop'
Write-Host 'Documentation: https://invardia.com/docs/eps/scripts/Export-EpsConfig'   # SCRIPT-DOC-1: its documentation page (the docUrl of its .doc.json)
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\EPS-ScriptLog.ps1'); [void](Start-EpsScriptLog -Name 'Export-EpsConfig' -Parameters $PSBoundParameters)   # SECURITY-PACK-1 (2.1.142): a local log of this run, its path printed
$sol = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
foreach ($f in 'EPS-SignIn', 'EPS-Backup', 'EPS-ConfigIoClient', 'EPS-ScriptVersion') { . (Join-Path $sol "engine\_shared\$f.ps1") }
$own = Get-EpsScriptOwnVersion -Root $sol; Write-Host "Export-EpsConfig - Entra Policy Suite $own (works with installations from $($script:EpsScriptMinInstall) on)"
$what = [bool]$WhatIfPreference; $WhatIfPreference = $false

# CONFIG-IO-1: the person signs in; the web app decides by their role (the export is SuperAdmin only, as on the page)
$me = Connect-EpsWebApi -EpsUrl $EpsUrl -TenantId "$TenantId" -WebClientId $WebClientId
Write-Host "Signed in as $($me.identity) - $($me.role) in Entra Policy Suite $($me.installVersion)$(if ("$($me.environment)") { " ($($me.environment))" })" -ForegroundColor Cyan
$iv = Test-EpsScriptInstallVersion -Script 'Export-EpsConfig' -ScriptVersion $own -InstallVersion "$($me.installVersion)"; if (-not $iv.Ok) { throw "$($iv.Reason) - nothing was written" }; if ($iv.Note) { Write-Host "  $($iv.Note)" -ForegroundColor DarkGray }
if ("$($me.role)" -ne 'SuperAdmin') { throw "the export needs the SuperAdmin role in the web app (you are $($me.role)) - nothing was written" }

$r = Invoke-EpsWebApi -Method GET -Path '/api/config/export'
$a = ConvertFrom-EpsWebAnswer -Status $r.Status -Body $r.Body
if ($a.Ok -and "$($r.Body.format)" -eq $script:EpsConfigFormat -and "$($r.Body.formatVersion)" -ne '1') { throw "this installation ($($me.installVersion)) writes configuration format $($r.Body.formatVersion), which Export-EpsConfig $own does not know - get the newest script from https://invardia.com/support/eps/Export-EpsConfig.ps1; nothing was written" }
if (-not $a.Ok -or "$($r.Body.format)" -ne $script:EpsConfigFormat) { throw "the export failed: $(if ($a.Error) { $a.Error } else { 'the answer is not a configuration file' }) - nothing was written" }
$s = Select-EpsConfigItems -File $r.Body -Section $Section -Item $Item
if (-not $s.Ok) { throw $s.Error }
# the header CONFIG-IO-1 names: product, version, tenant, environment, exported when / by, sections (the web app's file
# carries the version, time and person; the rest is added here from who the web app says you are)
$file = [ordered]@{ product = $script:EpsConfigProduct; tenantId = "$TenantId"; environment = "$($me.environment)" }
foreach ($k in $s.File.Keys) { $file[$k] = $s.File[$k] }
# never a secret value: a setting that looks like one is dropped here too (the web app leaves them out already)
$file.items = @($file.items | Where-Object { "$($_.entity)" -ne 'Setting' -or -not (Test-EpsBackupSecret -Name "$($_.body.Name)" -Value "$($_.body.Value)") })

Write-Host "`n$($s.Selected) of $($s.Total) item(s):" -ForegroundColor Cyan
foreach ($k in $file.counts.Keys) { Write-Host ("  {0,-16} {1}" -f $k, $file.counts[$k]) }
if ($r.Body.counts.SecretsLeftOut) { Write-Host "  (settings holding a secret are never exported: $($r.Body.counts.SecretsLeftOut))" -ForegroundColor DarkGray }
if (-not $s.Selected) { Write-Warning 'the selection holds no item - check -Section / -Item' }

if (-not $OutFile) { $OutFile = Join-Path (Get-Location).Path "eps-configuration-$([datetime]::UtcNow.ToString('yyyyMMdd-HHmm')).json" }
$OutFile = [IO.Path]::GetFullPath($OutFile)
if ($what) { Write-Host "`nWhatIf: would write $OutFile - nothing was written." -ForegroundColor Cyan; return }
[IO.File]::WriteAllText($OutFile, (ConvertTo-Json -InputObject $file -Depth 40), [Text.UTF8Encoding]::new($false))
Write-Host "`nWritten: $OutFile ($([math]::Round((Get-Item -LiteralPath $OutFile).Length / 1KB)) KB). Import it with Import-EpsConfig.ps1 or in the web app (Administration > Settings > Export / Import)." -ForegroundColor Green
