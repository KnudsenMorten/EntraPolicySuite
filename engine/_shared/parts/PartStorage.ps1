# The storage side of work done in parts: blobs and one queue, plain REST, no module. No product name in here: this folder can
# become a shared component as it is.
#
# Every call goes through ONE place, $script:PartHttp = { param($Method, $Uri, $Headers, $Body) -> @{ Status; Headers; Body (bytes) } }.
# A test replaces it with a storage account in memory, so a test runs the same REST calls as a live run.
# The sign-in is the caller's: New-PartAccount -Token { param($Resource) <token> }. An account key or a shared link is never used.

Set-StrictMode -Off

$script:PartStorageVersion = '2021-08-06'
$script:PartStorageTries = 6            # one request is sent at most this many times
$script:PartStorageWaitSeconds = 1      # the first wait between two tries; it doubles, at most 30 s (the service's own Retry-After wins)

function Send-PartHttp {
    # One HTTP request with the process' one HttpClient. Any HTTP answer is returned; no answer at all throws.
    param([string]$Method, [string]$Uri, [hashtable]$Headers, [byte[]]$Body)
    if (-not $script:PartHttpClient) { $script:PartHttpClient = [System.Net.Http.HttpClient]::new(); $script:PartHttpClient.Timeout = [timespan]::FromSeconds(100) }
    $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($Method), $Uri)
    $res = $null
    try {
        if ($Method -in 'PUT', 'POST') { if ($null -eq $Body) { $Body = [byte[]]::new(0) }; $req.Content = [System.Net.Http.ByteArrayContent]::new($Body) }
        foreach ($k in $Headers.Keys) {
            if ($k -eq 'Content-Type') { if ($req.Content) { [void]$req.Content.Headers.TryAddWithoutValidation($k, [string]$Headers[$k]) } }
            else { [void]$req.Headers.TryAddWithoutValidation($k, [string]$Headers[$k]) }
        }
        $res = $script:PartHttpClient.Send($req)
        $h = @{}
        foreach ($p in $res.Headers) { $h[$p.Key] = [string](@($p.Value)[0]) }
        foreach ($p in $res.Content.Headers) { $h[$p.Key] = [string](@($p.Value)[0]) }
        @{ Status = [int]$res.StatusCode; Headers = $h; Body = $res.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult() }
    } finally { if ($res) { $res.Dispose() }; $req.Dispose() }
}

$script:PartHttp = { param($Method, $Uri, $Headers, $Body) Send-PartHttp -Method $Method -Uri $Uri -Headers $Headers -Body $Body }

function New-PartAccount {
    <#
      Where the parts live: one storage account, ONE container, ONE queue, and how to sign in.
      -Token: { param($Resource) <access token> }. The heartbeat runs on a thread of its own that starts empty: the block is made again
      there from its text, after the files of -Libraries are loaded. So the block may use functions of those files and environment
      variables, never a variable of the caller.
    #>
    param([Parameter(Mandatory)][string]$Account, [Parameter(Mandatory)][string]$Container, [string]$Queue = '', [Parameter(Mandatory)][scriptblock]$Token,
          [string[]]$Libraries = @(), [string]$BlobEndpoint = '', [string]$QueueEndpoint = '')
    @{ Account = $Account; Container = $Container; Queue = $Queue; Token = $Token; Libraries = @($Libraries)
       Blob = $(if ($BlobEndpoint) { $BlobEndpoint.TrimEnd('/') } else { "https://$Account.blob.core.windows.net" })
       QueueHost = $(if ($QueueEndpoint) { $QueueEndpoint.TrimEnd('/') } else { "https://$Account.queue.core.windows.net" }) }
}

function Invoke-PartStorage {
    <#
      One storage request, tried again on 408 / 429 / 5xx and when there was no answer. Every request here may be sent twice: a block and a
      block list overwrite themselves, a queue message sent twice is handled by the workers. -Allow: statuses that are an answer, not an error.
    #>
    param([Parameter(Mandatory)]$Account, [ValidateSet('blob', 'queue')][string]$Service = 'blob', [string]$Method = 'GET', [Parameter(Mandatory)][string]$Path,
          [string]$Query = '', [hashtable]$Headers = @{}, [byte[]]$Body = $null, [int[]]$Allow = @(), [string]$What = 'storage', [int]$Tries = 0)
    if ($Tries -le 0) { $Tries = $script:PartStorageTries }
    $uri = "$(if ($Service -eq 'blob') { $Account.Blob } else { $Account.QueueHost })/$((($Path -split '/') | ForEach-Object { [uri]::EscapeDataString($_) }) -join '/')$(if ($Query) { "?$Query" })"
    for ($try = 1; ; $try++) {
        $h = @{ 'x-ms-version' = $script:PartStorageVersion; 'x-ms-date' = [datetime]::UtcNow.ToString('R'); Authorization = "Bearer $(& $Account.Token 'https://storage.azure.com/')" }
        foreach ($k in $Headers.Keys) { $h[$k] = $Headers[$k] }
        $r = $null; $why = ''
        try { $r = & $script:PartHttp $Method $uri $h $Body } catch { $why = "no answer: $((("$($_.Exception.Message)") -split "`n")[0])" }
        if ($r -and ($r.Status -lt 300 -or $r.Status -in $Allow)) { return $r }
        if ($r) { $why = "HTTP $($r.Status) $($r.Headers['x-ms-error-code'])".Trim() }
        if ($try -ge $Tries -or ($r -and $r.Status -notin 408, 429, 500, 502, 503, 504)) { throw "$What -> $why" }
        $wait = 0
        if (-not ($r -and [int]::TryParse([string]$r.Headers['Retry-After'], [ref]$wait))) { $wait = [math]::Min(30, $script:PartStorageWaitSeconds * [math]::Pow(2, $try - 1)) }
        if ($wait -gt 0) { Start-Sleep -Seconds $wait }
    }
}

function ConvertFrom-PartXml {
    # A listing as XML. A listing that cannot be read is said in one short line, never with its content.
    param([byte[]]$Body, [string]$What)
    $x = [System.Xml.XmlDocument]::new()
    try { $x.LoadXml([Text.Encoding]::UTF8.GetString($Body).TrimStart([char]0xFEFF)) } catch { throw "$What -> the answer is not readable XML" }
    , $x   # the comma: a document given back by itself would be unrolled into its nodes
}

# ---- blobs ------------------------------------------------------------------------------------------------------------
function Read-PartText {
    # A small blob as text, $null when it is not there
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Path)
    $r = Invoke-PartStorage -Account $Account -Path "$($Account.Container)/$Path" -Allow 404 -What "read $Path"
    if ($r.Status -eq 404) { return $null }
    [Text.Encoding]::UTF8.GetString($r.Body)
}

function Write-PartText {
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Path, [AllowEmptyString()][string]$Text)
    $null = Invoke-PartStorage -Account $Account -Method PUT -Path "$($Account.Container)/$Path" -Body ([Text.Encoding]::UTF8.GetBytes($Text)) -Headers @{ 'x-ms-blob-type' = 'BlockBlob'; 'Content-Type' = 'application/json' } -What "write $Path"
}

function New-PartText {
    # Create only: $true for the one writer that made it. The same text found there after a lost answer is our own write.
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Text)
    $r = Invoke-PartStorage -Account $Account -Method PUT -Path "$($Account.Container)/$Path" -Body ([Text.Encoding]::UTF8.GetBytes($Text)) -Headers @{ 'x-ms-blob-type' = 'BlockBlob'; 'Content-Type' = 'application/json'; 'If-None-Match' = '*' } -Allow 409, 412 -What "create $Path"
    if ($r.Status -lt 300) { return $true }
    (Read-PartText -Account $Account -Path $Path) -ceq $Text
}

function Get-PartBlobs {
    # Every blob under -Prefix: @{ Name; Length }. Length 0 also = blocks were sent but the blob was never finished.
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Prefix)
    $marker = ''
    do {
        $q = "restype=container&comp=list&maxresults=5000&include=uncommittedblobs&prefix=$([uri]::EscapeDataString($Prefix))$(if ($marker) { "&marker=$([uri]::EscapeDataString($marker))" })"
        $x = ConvertFrom-PartXml -Body (Invoke-PartStorage -Account $Account -Path $Account.Container -Query $q -What "list $Prefix").Body -What "list $Prefix"
        foreach ($b in $x.SelectNodes('/EnumerationResults/Blobs/Blob')) {
            $len = $b.SelectSingleNode('Properties/Content-Length')
            [pscustomobject]@{ Name = $b.SelectSingleNode('Name').InnerText; Length = $(if ($len -and $len.InnerText) { [long]$len.InnerText } else { 0L }) }
        }
        $n = $x.SelectSingleNode('/EnumerationResults/NextMarker'); $marker = if ($n) { $n.InnerText } else { '' }
    } while ($marker)
}

function Remove-PartBlob {
    # -Unfinished: a blob with blocks but no block list cannot be deleted; an empty blob takes its place first (that drops the blocks)
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Path, [switch]$Unfinished)
    if ($Unfinished) { Write-PartText -Account $Account -Path $Path -Text '' }
    $null = Invoke-PartStorage -Account $Account -Method DELETE -Path "$($Account.Container)/$Path" -Allow 404 -What "delete $Path"
}

function Get-PartBlockId { param([int]$Number) [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes(('{0:D8}' -f $Number))) }

function Write-PartBlock {
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][int]$Number, [Parameter(Mandatory)][byte[]]$Bytes)
    $null = Invoke-PartStorage -Account $Account -Method PUT -Path "$($Account.Container)/$Path" -Query "comp=block&blockid=$([uri]::EscapeDataString((Get-PartBlockId $Number)))" -Body $Bytes -What "write a block of $Path"
}

function Complete-PartBlob {
    # The blob becomes readable with all its blocks, in order, in one step
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Path, [int]$Blocks)
    $sb = [Text.StringBuilder]::new('<?xml version="1.0" encoding="utf-8"?><BlockList>')
    for ($i = 0; $i -lt $Blocks; $i++) { [void]$sb.Append("<Latest>$(Get-PartBlockId $i)</Latest>") }
    [void]$sb.Append('</BlockList>')
    $null = Invoke-PartStorage -Account $Account -Method PUT -Path "$($Account.Container)/$Path" -Query 'comp=blocklist' -Body ([Text.Encoding]::UTF8.GetBytes($sb.ToString())) -Headers @{ 'Content-Type' = 'application/xml'; 'x-ms-blob-content-type' = 'application/gzip' } -What "finish $Path"
}

function Get-PartBlockSizes {
    # The size of every block of a blob, in order
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Path)
    $x = ConvertFrom-PartXml -Body (Invoke-PartStorage -Account $Account -Path "$($Account.Container)/$Path" -Query 'comp=blocklist&blocklisttype=committed' -What "read the blocks of $Path").Body -What "read the blocks of $Path"
    foreach ($b in $x.SelectNodes('/BlockList/CommittedBlocks/Block/Size')) { [long]$b.InnerText }
}

function Read-PartRange {
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Path, [long]$Offset, [long]$Length)
    $r = Invoke-PartStorage -Account $Account -Path "$($Account.Container)/$Path" -Headers @{ 'x-ms-range' = "bytes=$Offset-$($Offset + $Length - 1)" } -What "read $Path"
    if ($r.Body.Length -ne $Length) { throw "read $Path -> $($r.Body.Length) of $Length bytes came back" }
    , $r.Body
}

# ---- the queue ---------------------------------------------------------------------------------------------------------
function ConvertTo-PartMessageBody { param([string]$Text) , [Text.Encoding]::UTF8.GetBytes("<QueueMessage><MessageText>$([System.Security.SecurityElement]::Escape($Text))</MessageText></QueueMessage>") }

function Send-PartMessage {
    # A message never expires by itself: a run that is over is dropped by the worker that reads it
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Text)
    $null = Invoke-PartStorage -Account $Account -Service queue -Method POST -Path "$($Account.Queue)/messages" -Query 'messagettl=-1' -Body (ConvertTo-PartMessageBody $Text) -Headers @{ 'Content-Type' = 'application/xml' } -What "send to queue $($Account.Queue)"
}

function Receive-PartMessage {
    # Takes one message for -Seconds: @{ Id; PopReceipt; Text; DequeueCount }, $null when the queue is empty
    param([Parameter(Mandatory)]$Account, [int]$Seconds = 600)
    $x = ConvertFrom-PartXml -Body (Invoke-PartStorage -Account $Account -Service queue -Path "$($Account.Queue)/messages" -Query "numofmessages=1&visibilitytimeout=$Seconds" -What "read queue $($Account.Queue)").Body -What "read queue $($Account.Queue)"
    $m = $x.SelectSingleNode('/QueueMessagesList/QueueMessage')
    if ($null -eq $m) { return $null }
    @{ Id = $m.SelectSingleNode('MessageId').InnerText; PopReceipt = $m.SelectSingleNode('PopReceipt').InnerText; Text = $m.SelectSingleNode('MessageText').InnerText; DequeueCount = [int]$m.SelectSingleNode('DequeueCount').InnerText }
}

function Update-PartMessage {
    <#
      The hold on a message: hidden for -Seconds from now. Never throws -> @{ Ok; Lost; PopReceipt; Why }. Ok: PopReceipt is the NEW receipt, the
      old one is dead. Lost: another worker holds the message, or it is gone. Neither: not known (network, sign-in), try again.
    #>
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][string]$PopReceipt, [AllowEmptyString()][string]$Text, [int]$Seconds = 600)
    $out = @{ Ok = $false; Lost = $false; PopReceipt = $PopReceipt; Why = '' }
    try {
        $r = Invoke-PartStorage -Account $Account -Service queue -Method PUT -Path "$($Account.Queue)/messages/$Id" -Query "popreceipt=$([uri]::EscapeDataString($PopReceipt))&visibilitytimeout=$Seconds" -Body (ConvertTo-PartMessageBody $Text) -Headers @{ 'Content-Type' = 'application/xml' } -Allow 400, 404 -Tries 2 -What "hold a message of queue $($Account.Queue)"
        if ($r.Status -lt 300) { $out.Ok = $true; $out.PopReceipt = [string]$r.Headers['x-ms-popreceipt'] }
        elseif ($r.Status -eq 404) { $out.Lost = $true; $out.Why = 'the message is no longer in the queue' }
        elseif ("$($r.Headers['x-ms-error-code'])" -match 'PopReceiptMismatch|MessageNotFound') { $out.Lost = $true; $out.Why = 'another worker holds the message now' }
        else { $out.Why = "HTTP $($r.Status) $($r.Headers['x-ms-error-code'])" }
    } catch { $out.Why = [string]$_.Exception.Message }
    $out
}

function Remove-PartMessage {
    # $true when this worker's receipt removed it; $false when another worker holds it or it is gone already
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][string]$PopReceipt)
    $r = Invoke-PartStorage -Account $Account -Service queue -Method DELETE -Path "$($Account.Queue)/messages/$Id" -Query "popreceipt=$([uri]::EscapeDataString($PopReceipt))" -Allow 400, 404 -What "delete from queue $($Account.Queue)"
    $r.Status -lt 300
}
