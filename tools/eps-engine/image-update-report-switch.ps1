<#
.SYNOPSIS
    Answers one question for Invardia's shared image-update job (2.1.159, IMAGE-STATUS-15MIN-1): may this run report its state to Invardia? One word on
    the output: on, off or unknown.
.DESCRIPTION
    The shared job calls this script once at the start of every run (its path is in IU_REPORT_HOOK). Only "on" sends something. The word comes from the
    view eps.ImageReportSwitch: the customer's own switch for the Invardia support link, worked out in the database:
      on       the setting says true, or it was never set (on is its default)
      off      the customer has switched it off
      unknown  the setting has a value nobody knows, or it could not be read: no answer within about 10 seconds for token, connection and query
               together, no row, more than one row, another word, no right, any fault
    off and unknown both send nothing, and the image update goes on. They are told apart so that nobody reads "switched off" where nobody switched.
    It is read as the job's own identity (id-eps-updater, the database role eps_imagereport: SELECT on this one view, nothing on a table).
    It runs in a runspace of its own INSIDE the shared job's process. So it loads no library of Entra Policy Suite, changes nothing that the process
    shares (environment, working directory, proxy, TLS, culture, connection pools), never ends the process, gives out nothing but the one word, and
    leaves no error behind. The connection is closed before it answers; no text of a connection, a token or a fault is ever given out.
#>
$answer = 'unknown'; $http = $null; $conn = $null; $cmd = $null; $read = $null; $reply = $null
try {
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $left = { param([int]$most) $l = 10 - [int][math]::Ceiling($clock.Elapsed.TotalSeconds); if ($l -lt 1) { throw [System.TimeoutException]::new() }; [math]::Min($most, $l) }
    $b = [System.Data.Common.DbConnectionStringBuilder]::new(); $b.set_ConnectionString([string]$env:EPS_SQL_CONNECTION)
    if (-not $b.Count) { throw [System.InvalidOperationException]::new() }
    foreach ($k in 'Connection Timeout', 'Connect Timeout', 'Pooling', 'ConnectRetryCount', 'Application Name') { if ($b.ContainsKey($k)) { [void]$b.Remove($k) } }
    $b['Pooling'] = 'false'; $b['Application Name'] = 'eps-image-report-switch'
    # (a database with its own sign-in in the connection text needs no token)
    $own = [bool](@('User ID', 'UID', 'User', 'Integrated Security', 'Trusted_Connection', 'Authentication') | Where-Object { $b.ContainsKey($_) })
    $token = $null
    if (-not $own) {
        $cid = [string]$env:IU_CLIENT_ID; if (-not $cid.Trim()) { throw [System.InvalidOperationException]::new() }
        $res = [uri]::EscapeDataString('https://database.windows.net/')
        $hd = [System.Net.Http.SocketsHttpHandler]::new(); $hd.UseProxy = $false
        $http = [System.Net.Http.HttpClient]::new($hd, $true); $http.Timeout = [timespan]::FromSeconds((& $left 4))
        if ($env:IDENTITY_ENDPOINT -and $env:IDENTITY_HEADER) {
            $uri = "$($env:IDENTITY_ENDPOINT)?api-version=2019-08-01&resource=$res&client_id=$([uri]::EscapeDataString($cid))"
            [void]$http.DefaultRequestHeaders.TryAddWithoutValidation('X-IDENTITY-HEADER', [string]$env:IDENTITY_HEADER)
        } else {
            $uri = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=$res&client_id=$([uri]::EscapeDataString($cid))"
            [void]$http.DefaultRequestHeaders.TryAddWithoutValidation('Metadata', 'true')
        }
        $reply = [System.Text.Json.JsonDocument]::Parse([string]$http.GetStringAsync($uri).GetAwaiter().GetResult())
        $token = $reply.RootElement.GetProperty('access_token').GetString()
        if (-not $token) { throw [System.InvalidOperationException]::new() }
    }
    # the driver of the engine: the one in PowerShell, else the one the image carries (its own folder gives its parts)
    $type = 'System.Data.SqlClient.SqlConnection' -as [type]
    if (-not $type) { $type = [System.Reflection.Assembly]::LoadFrom([string]$env:EPS_SQLCLIENT_DLL).GetType('Microsoft.Data.SqlClient.SqlConnection', $true) }
    $b['Connect Timeout'] = [string](& $left 5)
    $conn = [System.Activator]::CreateInstance($type, [object[]]@([string]$b.get_ConnectionString()))
    if ($token) { $conn.AccessToken = $token }
    $conn.Open()
    $cmd = $conn.CreateCommand(); $cmd.CommandText = 'SELECT Report FROM eps.ImageReportSwitch'; $cmd.CommandTimeout = & $left 5
    $read = $cmd.ExecuteReader(); $rows = 0; $word = ''
    while ($read.Read()) { $rows++; if ($rows -gt 1) { break }; $word = [string]$read.GetValue(0) }
    if ($rows -eq 1 -and $word -cin 'on', 'off') { $answer = $word }
} catch { $answer = 'unknown' }
finally {
    foreach ($x in @($read, $cmd, $conn, $reply, $http)) { if ($null -ne $x) { try { [void]$x.Dispose() } catch { $answer = 'unknown' } } }
    $token = $null; $global:Error.Clear()
}
$answer
