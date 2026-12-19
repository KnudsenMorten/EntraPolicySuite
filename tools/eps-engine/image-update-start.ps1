<#
.SYNOPSIS
    The start of the image-update job caj-eps-image-patch (2.1.159, IMAGE-STATUS-15MIN-1): names the script that answers whether this run may report
    to Invardia, then runs Invardia's shared image-update job exactly as it is shipped.
.DESCRIPTION
    The shared job calls the script in IU_REPORT_HOOK once at the start of every run and sends its state only when the answer is "on". The answer is
    the customer's own switch for the Invardia support link, read at every run (tools/eps-engine/image-update-report-switch.ps1). So a customer who
    switches the support link off is followed at the next run (every 15 minutes), also while updates are off, held or stopped - the update job has no
    part in it. Nothing is decided here. The job's own settings always say off, and they name no script: a start without this one sends nothing.
    IU_REPORT stays off: a tool that knows the script (from 1.2.5) ignores that value and asks the script; an older one after a put-back knows no
    script, sees off and sends nothing.
#>
[CmdletBinding()]
param([string]$ResetFailed = '',
      [string]$Tool = (Join-Path $PSScriptRoot '..' '..' 'engine' '_shared' 'vendor' 'image-update' 'Invoke-SharedImageUpdate.ps1'))
#Requires -Version 7.2

$env:IU_REPORT = 'off'
$env:IU_REPORT_HOOK = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'image-update-report-switch.ps1'))

if ($ResetFailed) { & $Tool -ResetFailed $ResetFailed } else { & $Tool }
exit $LASTEXITCODE
