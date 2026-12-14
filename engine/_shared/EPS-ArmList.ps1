# EntraPolicySuite -- 2.1.125: every page of an ARM list (role assignments, permissions, firewall rules and the other list reads),
# through Invoke-EpsArm (EPS-Arm.ps1, or a test's own stand-in). Its own file so every caller can load it without loading
# EPS-Arm.ps1 again (which would replace a stand-in Invoke-EpsArm). Defines ONE function and nothing else.

Set-StrictMode -Off

function Get-EpsArmList {
    <#
      2.1.125 (the one-page ARM reads found 2026-12-12 on internal): EVERY item of an ARM list - role assignments, permissions,
      firewall rules - following nextLink, through Invoke-EpsArm (its retries and token). Only ARM itself: a nextLink to any other
      host THROWS (never followed, never read as the end); a list that does not end after 50 pages throws. -AllowNotFound: a
      missing list (404 on its first page) = none; a 404 on a later page throws. Returns the items.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ApiVersion, [switch]$AllowNotFound, [int]$TimeoutRetry = 0)
    $out = [System.Collections.Generic.List[object]]::new(); $p = $Path; $pages = 0
    while ($p) {
        if (++$pages -gt 50) { throw "the list $Path did not end after 50 pages" }
        $la = @{ Path = $p; ApiVersion = $ApiVersion }; if ($AllowNotFound -and $pages -eq 1) { $la.AllowNotFound = $true };   # (2.1.125 review: a missing LIST = none - only on page 1; a 404 on a later page throws, never a list cut short)
        if ($TimeoutRetry) { $la.TimeoutRetry = $TimeoutRetry }   # only what the caller asked (a test's fake names few parameters)
        $b = Invoke-EpsArm @la
        foreach ($x in @($b.value)) { if ($null -ne $x) { $out.Add($x) } }
        $nl = "$($b.nextLink)".Trim()
        $p = if (-not $nl) { $null } elseif ($nl -match '^https://management\.azure\.com/') { [regex]::Replace($nl, '([?&])api-version=[^&]*&?', '$1').TrimEnd('?', '&') } else { throw "the list $($Path -replace '\?.*$', '') gave a next page on another host - refused" }
    }
    $out.ToArray()
}
