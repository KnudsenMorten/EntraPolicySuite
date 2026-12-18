# SUPPORT-DL-1 (2.1.146): which installed versions a support script works with. Export-EpsConfig, Import-EpsConfig and the hybrid
# worker are ONE self-contained file each and carry the files of their OWN version; invardia.com/support serves the newest one, so
# it also meets older installations. ONE rule for the three: the script says its version, works from -MinVersion on, and refuses an
# older installation in plain words that name both versions.
# 2.1.134 = the oldest version checked: the routes, the file format and the database procedures these scripts use are the same
# from there to 2.1.146 (compared against the build tags). Raise it when one of them changes in a way an older install lacks.
$script:EpsScriptMinInstall = '2.1.134'

function Get-EpsScriptOwnVersion {
    # the version of the files this script runs from (the VERSION beside them - carried in a self-contained file); '' = not readable
    param([Parameter(Mandatory)][string]$Root)
    try { "$(Get-Content -LiteralPath (Join-Path $Root 'VERSION') -Raw -ErrorAction Stop)".Trim() } catch { '' }
}

function Test-EpsScriptInstallVersion {
    <# PURE. -> @{ Ok; Reason; Note }. Refused: an installation older than -MinVersion, or one whose version cannot be read. A NEWER
       installation than the script goes on with a note (the web app does the work and checks every change itself). #>
    param([string]$Script, [string]$ScriptVersion, [string]$InstallVersion, [string]$MinVersion = $script:EpsScriptMinInstall)
    $iv = $null; $sv = $null
    $iOk = "$InstallVersion".Trim() -match '^(\d+\.\d+\.\d+)(\.\d+)?$' -and [version]::TryParse($Matches[1], [ref]$iv)
    $sOk = "$ScriptVersion".Trim() -match '^(\d+\.\d+\.\d+)(\.\d+)?$' -and [version]::TryParse($Matches[1], [ref]$sv)
    if (-not $iOk) { return @{ Ok = $false; Note = ''; Reason = "the version of your Entra Policy Suite installation could not be read ('$InstallVersion') - $Script $ScriptVersion needs Entra Policy Suite $MinVersion or newer" } }
    if ($iv -lt [version]$MinVersion) { return @{ Ok = $false; Note = ''; Reason = "this needs Entra Policy Suite $MinVersion or newer; this installation runs $InstallVersion ($Script is from version $ScriptVersion). Update the installation first, then run this again" } }
    @{ Ok = $true; Reason = ''; Note = $(if ($sOk -and $iv -gt $sv) { "your installation runs $InstallVersion, newer than this script ($ScriptVersion) - the newest one is at https://invardia.com/support/eps/$Script.ps1" } else { '' }) }
}
