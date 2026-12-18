<#
.SYNOPSIS
    Imports an Entra Policy Suite configuration file - all of it, or the sections and items you pick - through the web
    app's normal change path: every change is shown first, each goes through its own page's checks, and each is audited.
.DESCRIPTION
    The same import as Administration > Settings > Export / Import in the web app (one implementation): you sign in in a
    browser as yourself (SuperAdmin in the web app). The web app checks the file and answers the plan - per item new,
    changed, the same or refused, with the reason - and this script then sends each planned change through the route the
    page uses: its checks, its journal and its audit entry (your name and -Reason); with the commit queue on, rules and tag
    types are STAGED for a commit as on the page. Every change goes through the product's own checks, guards and approvals.
    Rules not in the file are deleted (the file's rules ARE the rule set of that object type); tag types, personas and
    monitors not in the file stay. Secrets, approvals and records are never imported; a setting that looks like a secret
    is refused. Saved scopes are listed but put back by hand (as in the web app).
    Version check: a file exported by a NEWER version than the install is refused; an older one is checked against this
    version, and what it no longer knows is refused per item with the reason.
    -Section / -Item import only what you pick. -WhatIf: signs in, has the web app check the file and shows every change it
    would make - nothing is changed.
.PARAMETER EpsUrl
    The web address of your Entra Policy Suite web app (https://...).
.PARAMETER TenantId
    Your Entra tenant.
.PARAMETER Path
    The configuration file (exported by Export-EpsConfig.ps1 or the web app).
.PARAMETER Section
    Only these sections: Rules, TagType, TagValue, ConditionType, Scope, Setting, Persona, Monitor. Default: all.
.PARAMETER Item
    Only items whose key matches one of these wildcards (e.g. 'User' for the user rules, 'Mail.*' for the mail settings).
.PARAMETER Reason
    Why - written with every change into the audit trail.
.PARAMETER WaitMinutes
    How long to follow the changes until the engine applied them (0 = do not wait).
.PARAMETER WebClientId
    The application id of the web app's sign-in registration - only when the web app does not name it itself.
.NOTES
    Requirements (HOST-2):
      PowerShell 7.2 or later (Windows, macOS or Linux); no PowerShell module.
      Role: SuperAdmin in the Entra Policy Suite web app (Administration > Access) for the check; each change needs the
      role its own page needs. No Entra or Azure role is needed.
      Hosts it calls: login.microsoftonline.com (your browser sign-in) and your Entra Policy Suite web app's address.
.EXAMPLE
    ./Import-EpsConfig.ps1 -EpsUrl https://<your eps web address> -TenantId <tenant> -Path eps-configuration.json -Reason 'copy from test' -WhatIf
.EXAMPLE
    ./Import-EpsConfig.ps1 -EpsUrl https://<your eps web address> -TenantId <tenant> -Path eps-configuration.json -Section Setting -Item 'Mail.*' -Reason 'mail settings from test'
.LINK
    https://invardia.com/docs/eps/scripts/Import-EpsConfig
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidatePattern('^https://[A-Za-z0-9.-]+(:\d+)?/?$')][string]$EpsUrl,
    [Parameter(Mandatory)][guid]$TenantId,
    [Parameter(Mandatory)][string]$Path,
    [ValidateSet('Rules', 'TagType', 'TagValue', 'ConditionType', 'Scope', 'Setting', 'Persona', 'Monitor')][string[]]$Section = @(),
    [string[]]$Item = @(),
    [Parameter(Mandatory)][string]$Reason,
    [ValidateRange(0, 120)][int]$WaitMinutes = 10,
    [ValidatePattern('^$|^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')][string]$WebClientId = ''
)
#Requires -Version 7.2

$ErrorActionPreference = 'Stop'
Write-Host 'Documentation: https://invardia.com/docs/eps/scripts/Import-EpsConfig'   # SCRIPT-DOC-1: its documentation page (the docUrl of its .doc.json)
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\EPS-ScriptLog.ps1'); [void](Start-EpsScriptLog -Name 'Import-EpsConfig' -Parameters $PSBoundParameters)   # SECURITY-PACK-1 (2.1.142): a local log of this run, its path printed
$sol = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
foreach ($f in 'EPS-SignIn', 'EPS-Backup', 'EPS-ConfigIoClient', 'EPS-ScriptVersion') { . (Join-Path $sol "engine\_shared\$f.ps1") }
$own = Get-EpsScriptOwnVersion -Root $sol; Write-Host "Import-EpsConfig - Entra Policy Suite $own (works with installations from $($script:EpsScriptMinInstall) on)"
$what = [bool]$WhatIfPreference; $WhatIfPreference = $false
if ($Reason.Trim().Length -lt 3) { throw 'give a reason (it goes into the audit trail with every change)' }
if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "no file $Path" }

# 1. the file, checked HERE first with the web app's own check (Read-EpsConfigImportFile: format, size, no secret)
$raw = Get-Content -LiteralPath $Path -Raw
$pre = Read-EpsConfigImportFile -File $raw
if (-not $pre.Ok) { throw "$Path`: $($pre.Error) - nothing was changed" }
$parsed = $raw | ConvertFrom-Json -Depth 40
$s = Select-EpsConfigItems -File $parsed -Section $Section -Item $Item
if (-not $s.Ok) { throw $s.Error }
if (-not $s.Selected) { throw "the selection holds no item of the file ($($s.Total) in it) - check -Section / -Item; nothing was changed" }
Write-Host "$Path`: $($s.Selected) of $($s.Total) item(s) selected (exported $($parsed.exportedAtUtc) by $($parsed.exportedBy), version $($parsed.productVersion))" -ForegroundColor Cyan

# 2. the person signs in; the version check against the install
$me = Connect-EpsWebApi -EpsUrl $EpsUrl -TenantId "$TenantId" -WebClientId $WebClientId
Write-Host "Signed in as $($me.identity) - $($me.role) in Entra Policy Suite $($me.installVersion)$(if ("$($me.environment)") { " ($($me.environment))" })" -ForegroundColor Cyan
$iv = Test-EpsScriptInstallVersion -Script 'Import-EpsConfig' -ScriptVersion $own -InstallVersion "$($me.installVersion)"; if (-not $iv.Ok) { throw "$($iv.Reason) - nothing was changed" }; if ($iv.Note) { Write-Host "  $($iv.Note)" -ForegroundColor DarkGray }
if ("$($parsed.tenantId)" -and "$($parsed.tenantId)" -ne "$TenantId") { Write-Warning "the file was exported from another tenant ($($parsed.tenantId)) - tenant-specific values (group and object ids, domains) are checked by each page; look at the plan below before you send it" }
$vc = Test-EpsConfigFileVersion -FileVersion "$($parsed.productVersion)" -InstallVersion "$($me.installVersion)"
if (-not $vc.Ok) { throw "$($vc.Reason) - nothing was changed" }
if ($vc.Note) { Write-Host "  $($vc.Note)" -ForegroundColor DarkGray }
if ("$($me.role)" -ne 'SuperAdmin') { throw "the import needs the SuperAdmin role in the web app (you are $($me.role)) - nothing was changed" }

# 3. the plan: the web app's import check (the same as the page's) - it changes nothing
$text = ConvertTo-Json -InputObject $s.File -Depth 40 -Compress
$r = Invoke-EpsWebApi -Method POST -Path '/api/config/import-plan' -Body @{ text = $text }
$a = ConvertFrom-EpsWebAnswer -Status $r.Status -Body $r.Body
if (-not $a.Ok) { throw "the web app refused the file: $($a.Error) - nothing was changed" }
$plan = $r.Body
Write-Host "`n$($plan.summary)" -ForegroundColor Cyan
$reqs = @($plan.requests | Where-Object { $_ })
foreach ($q in $reqs) { Write-Host ("  {0} {1}" -f $(if ($q.new) { 'NEW    ' } else { 'CHANGED' }), $q.summary) }
foreach ($n in @($plan.notes | Where-Object { $_ })) { Write-Host "  note: $n" -ForegroundColor DarkGray }
if (-not $reqs.Count) { Write-Host "`nNothing to change: $(if ($plan.reason) { $plan.reason } else { 'the configuration is as in the file already' })." -ForegroundColor Green; return }
if ($what) { Write-Host "`nWhatIf: $($reqs.Count) change(s) would be sent through their pages' checks - nothing was changed." -ForegroundColor Cyan; return }
if (-not $PSCmdlet.ShouldProcess("Entra Policy Suite at $EpsUrl", "send $($reqs.Count) change(s) from $(Split-Path -Leaf $Path)")) { return }

# 4. each change through its OWN route, one after the other (as the page's "Send the ticked changes"), with the reason
$title = "Import the configuration from $(Split-Path -Leaf $Path)"
$ids = [System.Collections.Generic.List[string]]::new(); $errs = [System.Collections.Generic.List[string]]::new(); $okN = 0
foreach ($q in $reqs) {
    $body = if ($q.body) { $q.body | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30 } else { [pscustomobject]@{} }
    $body | Add-Member -NotePropertyName reason -NotePropertyValue "$title`: $($Reason.Trim())" -Force
    $x = Invoke-EpsWebApi -Method "$($q.method)" -Path "$($q.path)" -Body $body
    $ans = ConvertFrom-EpsWebAnswer -Status $x.Status -Body $x.Body
    if ($ans.Ok) { $okN++; if ($ans.RequestId) { $ids.Add($ans.RequestId) }; Write-Host "  sent: $($q.summary)" -ForegroundColor Green }
    else { $errs.Add("$($q.summary) - $($ans.Error)"); Write-Host "  REFUSED: $($q.summary) - $($ans.Error)" -ForegroundColor Red }
}
Write-Host "`n$okN of $($reqs.Count) change(s) accepted$(if ($ids.Count) { ", $($ids.Count) of them applied by the engine - Jobs > Requests shows each one's result" })." -ForegroundColor $(if ($errs.Count) { 'Yellow' } else { 'Green' })
if ($ids.Count -and $WaitMinutes -gt 0) {
    foreach ($w in @(Wait-EpsWebRequests -RequestId @($ids) -Minutes $WaitMinutes)) { Write-Host "  $($w.Status): $($w.StatusText)" -ForegroundColor $(if ("$($w.Status)" -in 'Done', 'Succeeded') { 'Green' } elseif ("$($w.Status)" -eq 'not applied yet') { 'Yellow' } else { 'Red' }) }
}
if ($errs.Count) { Write-Host "`n$($errs.Count) change(s) were refused by their page's checks (above) - nothing else was changed for them." -ForegroundColor Yellow; exit 1 }
