# Work done in parts, for any size: the part a row belongs to, the run and its records in storage, and the PRODUCER that writes
# rows into parts as a stream. Taken over from a sister product's collect stage: the same part hash, the same count from the measured
# size with no ceiling, the same manifest, part marker, closed mark and message fields.
#
#   collect/<step>/current.json                    the run that counts now: every other run is an older one
#   collect/<step>/<run>/run.json                  made once, create only: a run id is never used twice
#   collect/<step>/<run>/data/part-00000.jsonl.gz  one JSON row per line. Every block is a whole gzip file of whole lines, so a
#                                                  worker reads block after block, and the blob as a whole is a normal .gz
#   collect/<step>/<run>/manifest.json             written after the last part: the parts and the number of rows
#   collect/<step>/<run>/parts/part-00000.json     a worker's end of a part: done, or failed with the reason
#   collect/<step>/<run>/tries/part-00000.json     why the last try of a part did not work
#   collect/<step>/<run>/finish.json               the step ended: done, or failed with the reason. The rows are deleted then
#   collect/<step>/<run>/closed.json               the run was stopped: its messages are dropped
#
# Memory: one page of rows, and the rows that wait for their block (-BufferBytes), never the list.

Set-StrictMode -Off
. (Join-Path $PSScriptRoot 'PartStorage.ps1')

# a part holds 10,000 rows of 8 KB = about 80 MB of rows; smaller rows = more rows in a part. There is no ceiling on the number of parts
$script:PartSizes = @{ RowsPerPart = 10000; ReferenceBytesPerRow = 8KB; BlockBytes = 4MB; BufferBytes = 32MB }

if (-not ('Parts.RowBuffer' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Data;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Parts {
    // the rows that wait for their block, per part
    public sealed class RowBuffer {
        readonly List<MemoryStream> _buf = new List<MemoryStream>();
        readonly long _block, _max, _partBytes; readonly bool _hash; long _total; bool _drain;
        public readonly List<long> Rows = new List<long>(); public readonly List<long> Bytes = new List<long>(); public readonly List<int> Blocks = new List<int>();
        public int Parts { get { return _buf.Count; } }
        public long Waiting { get { return _total; } }
        // parts > 0: the part follows the row's key. parts = 0: rows go in the order they come, a new part when partBytes is reached
        public RowBuffer(int parts, long partBytes, long blockBytes, long maxBytes) {
            _hash = parts > 0; _partBytes = partBytes; _block = blockBytes; _max = maxBytes;
            for (int i = 0; i < Math.Max(1, parts); i++) New();
        }
        void New() { _buf.Add(null); Rows.Add(0); Bytes.Add(0); Blocks.Add(0); }
        public static int Index(string key, int parts) {
            if (parts <= 1) return 0;
            byte[] h = SHA256.HashData(Encoding.UTF8.GetBytes((key ?? "").ToLowerInvariant()));
            uint v = ((uint)h[0] << 24) | ((uint)h[1] << 16) | ((uint)h[2] << 8) | h[3];
            return (int)(v % (uint)parts);
        }
        public void Add(string key, string line) {
            int p = _hash ? Index(key, _buf.Count) : _buf.Count - 1;
            if (!_hash && Rows[p] > 0 && Bytes[p] >= _partBytes) { New(); p++; }
            byte[] b = Encoding.UTF8.GetBytes(line);
            if (_buf[p] == null) _buf[p] = new MemoryStream();
            _buf[p].Write(b, 0, b.Length); _buf[p].WriteByte(10);
            Rows[p]++; Bytes[p] += b.Length + 1; _total += b.Length + 1;
        }
        // the part to write out now, or -1: one with a full block, else the fullest ones until half the room is free again
        public int Due() {
            int big = -1; long len = 0;
            for (int i = 0; i < _buf.Count; i++) { long l = _buf[i] == null ? 0 : _buf[i].Length; if (l > len) { big = i; len = l; } }
            if (big < 0) { _drain = false; return -1; }
            if (len >= _block) return big;
            if (_total > _max) _drain = true;
            if (_drain && _total <= _max / 2) _drain = false;
            return _drain ? big : -1;
        }
        public int Left() { for (int i = 0; i < _buf.Count; i++) if (_buf[i] != null) return i; return -1; }
        public byte[] Take(int part) {
            MemoryStream m = _buf[part]; _buf[part] = null; _total -= m.Length;
            using (var o = new MemoryStream()) {
                using (var g = new GZipStream(o, CompressionLevel.Fastest, true)) { g.Write(m.GetBuffer(), 0, (int)m.Length); }
                return o.ToArray();
            }
        }
        // the lines of one block, one at a time
        public static IEnumerable<string> Lines(byte[] block) {
            using (var r = new StreamReader(new GZipStream(new MemoryStream(block), CompressionMode.Decompress), Encoding.UTF8)) {
                string l; while ((l = r.ReadLine()) != null) yield return l;
            }
        }
    }

    // JSON lines -> the rows of one batch for a bulk copy
    public sealed class RowTable {
        public readonly DataTable Table = new DataTable();
        readonly string _run; readonly int _part; readonly string[] _from; readonly Type[] _type; readonly string[] _name;
        public RowTable(string runColumn, string partColumn, string rowColumn, string run, int part, string[] names, string[] from, Type[] types) {
            _run = run; _part = part; _name = names; _from = from; _type = types;
            Table.Columns.Add(runColumn, typeof(string)); Table.Columns.Add(partColumn, typeof(int)); Table.Columns.Add(rowColumn, typeof(long));
            for (int i = 0; i < names.Length; i++) Table.Columns.Add(names[i], types[i]);
        }
        public void Add(string line, long row) {
            var v = new object[_from.Length + 3]; v[0] = _run; v[1] = _part; v[2] = row;
            using (JsonDocument d = JsonDocument.Parse(line)) {
                for (int i = 0; i < _from.Length; i++) {
                    JsonElement e;
                    try { v[i + 3] = Find(d.RootElement, _from[i], out e) ? Value(e, _type[i]) : DBNull.Value; }
                    catch (Exception) { throw new FormatException("row " + row + " of the part: '" + _name[i] + "' is not a valid " + _type[i].Name); }
                }
            }
            Table.Rows.Add(v);
        }
        static bool Prop(JsonElement o, string n, out JsonElement e) {
            e = default(JsonElement);
            if (o.ValueKind != JsonValueKind.Object) return false;
            if (o.TryGetProperty(n, out e)) return true;
            foreach (JsonProperty p in o.EnumerateObject()) if (string.Equals(p.Name, n, StringComparison.OrdinalIgnoreCase)) { e = p.Value; return true; }
            return false;
        }
        static bool Find(JsonElement o, string path, out JsonElement e) {
            if (Prop(o, path, out e)) return true;
            if (path.IndexOf('.') < 0) return false;
            JsonElement c = o;
            foreach (string s in path.Split('.')) { if (!Prop(c, s, out e)) return false; c = e; }
            return true;
        }
        static object Value(JsonElement e, Type t) {
            if (e.ValueKind == JsonValueKind.Null || e.ValueKind == JsonValueKind.Undefined) return DBNull.Value;
            string s = e.ValueKind == JsonValueKind.String ? e.GetString() : e.GetRawText();
            if (t == typeof(string)) return s;
            if (s.Length == 0) return DBNull.Value;
            if (t == typeof(Guid)) return Guid.Parse(s);
            if (t == typeof(bool)) return bool.Parse(s);
            if (t == typeof(DateTime)) return DateTimeOffset.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal).UtcDateTime;
            return Convert.ChangeType(s, t, CultureInfo.InvariantCulture);
        }
    }
}
'@
}

function Get-PartIndex {
    # PURE. The part a row belongs to: the first 8 hex digits of SHA-256(lower-case key) mod Parts. The same key is always in the same part
    param([AllowEmptyString()][string]$Key, [Parameter(Mandatory)][int]$Parts)
    [Parts.RowBuffer]::Index($Key, $Parts)
}

function Get-PartCount {
    # PURE. Parts for this run from what was measured: the rows, and the bytes of one row when known. At least 1, NO upper bound
    param([long]$Rows, [int]$RowsPerPart = 0, [double]$BytesPerRow = 0)
    if ($RowsPerPart -le 0) { $RowsPerPart = $script:PartSizes.RowsPerPart }
    if ($Rows -le 0) { return 1 }
    $per = [double]$RowsPerPart
    if ($BytesPerRow -gt 0) { $per = [math]::Max(1.0, [math]::Floor($RowsPerPart * $script:PartSizes.ReferenceBytesPerRow / $BytesPerRow)) }
    [int][math]::Min([int]::MaxValue, [math]::Max(1, [math]::Ceiling($Rows / $per)))
}

function Get-PartPath {
    # PURE. Where a record of a run lives. No -RunId: the step's own folder
    param([Parameter(Mandatory)][string]$Step, [string]$RunId = '', [ValidateSet('', 'current', 'run', 'manifest', 'closed', 'finish', 'data', 'marker', 'try')][string]$Kind = '', [int]$Part = 0)
    if ($Step -cnotmatch '^[a-z0-9][a-z0-9-]{0,49}$') { throw "'$Step' is not a step name (small letters, digits and -)" }
    if ($Kind -eq 'current') { return "collect/$Step/current.json" }
    if (-not $RunId) { return "collect/$Step/" }
    if ($RunId -notmatch '^[A-Za-z0-9-]{8,64}$') { throw 'this is not a run id' }
    $b = "collect/$Step/$RunId"; $p = 'part-{0:D5}' -f $Part
    switch ($Kind) { '' { "$b/" } 'data' { "$b/data/$p.jsonl.gz" } 'marker' { "$b/parts/$p.json" } 'try' { "$b/tries/$p.json" } default { "$b/$Kind.json" } }
}

function ConvertFrom-PartJson { param([AllowNull()][string]$Text) if ("$Text".Trim()) { $Text | ConvertFrom-Json } }
function ConvertTo-PartJson { param([Parameter(Mandatory)]$Value) ConvertTo-Json -InputObject $Value -Compress -Depth 6 }

# ---- the run ----------------------------------------------------------------------------------------------------------
function New-PartRun {
    <#
      Starts a run of a step: its id is claimed (create only), it becomes the step's current run - from now on no worker of an older run
      counts - and what older runs left is deleted.
      -Rows: how many rows are expected (a count read before). Known = rows are cut by their key, the number of parts follows the count and
      the size of the first page's rows. 0 = not known: rows go in the order they come and a new part starts when one is full.
    #>
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Step, [string]$RunId = '', [long]$Rows = 0, [int]$RowsPerPart = 0, [long]$BlockBytes = 0, [long]$BufferBytes = 0,
          [string]$Producer = '', [datetime]$CollectionTime = [datetime]::UtcNow)
    if (-not $RunId) { $RunId = "$([datetime]::UtcNow.ToString('yyyyMMddHHmmss'))-$([guid]::NewGuid().ToString('N'))" }
    if ($RowsPerPart -le 0) { $RowsPerPart = $script:PartSizes.RowsPerPart }
    $claim = ConvertTo-PartJson ([ordered]@{ RunId = $RunId; Claim = [guid]::NewGuid().ToString('N'); StartedUtc = [datetime]::UtcNow.ToString('o') })
    if (-not (New-PartText -Account $Account -Path (Get-PartPath -Step $Step -RunId $RunId -Kind run) -Text $claim)) { throw "run $RunId of $Step was started before - a run id is used once" }
    Write-PartText -Account $Account -Path (Get-PartPath -Step $Step -Kind current) -Text (ConvertTo-PartJson ([ordered]@{ RunId = $RunId; SetUtc = [datetime]::UtcNow.ToString('o') }))
    try { $null = Remove-PartLeftovers -Account $Account -Step $Step } catch { Write-Warning "${Step}: what older runs left could not be deleted ($($_.Exception.Message)) - the next run tries again" }
    @{ Account = $Account; Step = $Step; RunId = $RunId; Expected = $Rows; RowsPerPart = $RowsPerPart; Producer = $Producer; CollectionTime = $CollectionTime.ToUniversalTime()
       BlockBytes = $(if ($BlockBytes -gt 0) { $BlockBytes } else { $script:PartSizes.BlockBytes }); BufferBytes = $(if ($BufferBytes -gt 0) { $BufferBytes } else { $script:PartSizes.BufferBytes })
       Buffer = $null; Cut = ''; Manifest = $null }
}

function New-PartBuffer {
    param([Parameter(Mandatory)]$Run, [double]$BytesPerRow = 0)
    $n = if ($Run.Expected -gt 0) { Get-PartCount -Rows $Run.Expected -RowsPerPart $Run.RowsPerPart -BytesPerRow $BytesPerRow } else { 0 }
    $Run.Cut = if ($n) { 'key' } else { 'size' }
    $Run.Buffer = [Parts.RowBuffer]::new($n, [long]$Run.RowsPerPart * [long]$script:PartSizes.ReferenceBytesPerRow, $Run.BlockBytes, $Run.BufferBytes)
}

function Write-PartBuffered {
    # one part's waiting rows -> one block
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)][int]$Part)
    $bytes = $Run.Buffer.Take($Part)
    Write-PartBlock -Account $Run.Account -Path (Get-PartPath -Step $Run.Step -RunId $Run.RunId -Kind data -Part $Part) -Number $Run.Buffer.Blocks[$Part] -Bytes $bytes
    $Run.Buffer.Blocks[$Part] = $Run.Buffer.Blocks[$Part] + 1
}

function Add-PartPage {
    # One page of rows into their parts. -Key: the property that names a row. Nothing of the page is kept after its blocks are written
    param([Parameter(Mandatory)]$Run, [AllowEmptyCollection()][object[]]$Rows = @(), [string]$Key = 'id')
    if (-not $Rows.Count) { return }
    $cx = [Microsoft.PowerShell.Commands.JsonObject+ConvertToJsonContext]::new(90, $false, $true)
    $lines = [string[]]::new($Rows.Count); $len = 0L
    for ($i = 0; $i -lt $Rows.Count; $i++) { $lines[$i] = [Microsoft.PowerShell.Commands.JsonObject]::ConvertToJson($Rows[$i], [ref]$cx); $len += $lines[$i].Length }
    if (-not $Run.Buffer) { New-PartBuffer -Run $Run -BytesPerRow ($len / $Rows.Count) }
    for ($i = 0; $i -lt $Rows.Count; $i++) {
        $k = [string]$Rows[$i].$Key
        if (-not $k) { throw "a row without '$Key' came in - the list cannot be trusted, nothing of it is used" }
        $Run.Buffer.Add($k, $lines[$i])
    }
    while (($p = $Run.Buffer.Due()) -ge 0) { Write-PartBuffered -Run $Run -Part $p }
}

function Complete-PartRun {
    <#
      After the LAST page: the parts are finished, then the manifest, then one message per part. A failure here closes the run (its messages
      are dropped, nothing of it is used) and throws. Returns the manifest.
    #>
    param([Parameter(Mandatory)]$Run)
    try {
        if (-not $Run.Buffer) { New-PartBuffer -Run $Run }
        while (($p = $Run.Buffer.Left()) -ge 0) { Write-PartBuffered -Run $Run -Part $p }
        $n = $Run.Buffer.Parts; $sum = 0L
        for ($p = 0; $p -lt $n; $p++) { Complete-PartBlob -Account $Run.Account -Path (Get-PartPath -Step $Run.Step -RunId $Run.RunId -Kind data -Part $p) -Blocks $Run.Buffer.Blocks[$p]; $sum += $Run.Buffer.Rows[$p] }
        $st = Get-PartRunState -Account $Run.Account -Step $Run.Step -RunId $Run.RunId
        if ($st -ne 'current') { throw "this run is $st - another run of $($Run.Step) has taken over" }
        $m = [ordered]@{ Schema = 1; Engine = $Run.Step; RunId = $Run.RunId; CollectionTime = $Run.CollectionTime.ToString('o'); Parts = $n; Objects = $sum; WrittenUtc = [datetime]::UtcNow.ToString('o'); ProducerExecution = $Run.Producer; Cut = $Run.Cut }
        Write-PartText -Account $Run.Account -Path (Get-PartPath -Step $Run.Step -RunId $Run.RunId -Kind manifest) -Text (ConvertTo-PartJson $m)
        for ($p = 0; $p -lt $n; $p++) {
            Send-PartMessage -Account $Run.Account -Text (ConvertTo-PartJson ([ordered]@{ Engine = $Run.Step; RunId = $Run.RunId; ShardIndex = $p; ShardCount = $n; CollectionTime = $m.CollectionTime; Phase = 'parts'; Rows = $Run.Buffer.Rows[$p]; EnqueuedAt = [datetime]::UtcNow.ToString('o') }))
        }
        $Run.Manifest = [pscustomobject]$m
        $Run.Manifest
    } catch { Stop-PartRun -Run $Run -Why "the rows could not be handed to the workers: $($_.Exception.Message)"; throw }
}

function Stop-PartRun {
    # The producer gave up: the run is closed with the reason and its rows are deleted. Never throws
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)][string]$Why)
    try { Close-PartRun -Account $Run.Account -Step $Run.Step -RunId $Run.RunId -Why $Why } catch { Write-Warning "$($Run.Step): the stopped run could not be marked ($($_.Exception.Message))" }
    try { $null = Remove-PartRun -Account $Run.Account -Step $Run.Step -RunId $Run.RunId -DataOnly } catch { Write-Warning "$($Run.Step): the rows of the stopped run could not be deleted ($($_.Exception.Message)) - the next run deletes them" }
}

function Close-PartRun {
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Step, [Parameter(Mandatory)][string]$RunId, [string]$Why = 'the step was ended')
    Write-PartText -Account $Account -Path (Get-PartPath -Step $Step -RunId $RunId -Kind closed) -Text (ConvertTo-PartJson ([ordered]@{ ClosedUtc = [datetime]::UtcNow.ToString('o'); Why = $Why }))
}

function Get-PartRunState {
    # current | old (another run took over) | closed | finished
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Step, [Parameter(Mandatory)][string]$RunId)
    $c = ConvertFrom-PartJson (Read-PartText -Account $Account -Path (Get-PartPath -Step $Step -Kind current))
    if (-not $c -or $c.RunId -cne $RunId) { return 'old' }
    if (Read-PartText -Account $Account -Path (Get-PartPath -Step $Step -RunId $RunId -Kind finish)) { return 'finished' }
    if (Read-PartText -Account $Account -Path (Get-PartPath -Step $Step -RunId $RunId -Kind closed)) { return 'closed' }
    'current'
}

# ---- how far it is ---------------------------------------------------------------------------------------------------
function New-PartMarker {
    # PURE. The end of a part or of the step
    param([int]$Part = -1, [Parameter(Mandatory)][ValidateSet('done', 'failed')][string]$State, [long]$Rows = 0, [string]$Reason = '', [string]$Worker = '', $Result)
    $m = [ordered]@{}; if ($Part -ge 0) { $m.Part = $Part }
    $m.State = $State; $m.Rows = $Rows; $m.Reason = $Reason; $m.Worker = $Worker; $m.EndedUtc = [datetime]::UtcNow.ToString('o'); if ($null -ne $Result) { $m.Result = $Result }
    $m
}

function Write-PartMarker {
    # done replaces failed (a slow worker did finish the part after all); failed never replaces done
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Marker)
    $t = ConvertTo-PartJson $Marker
    if ($Marker.State -eq 'done') { Write-PartText -Account $Account -Path $Path -Text $t } else { $null = New-PartText -Account $Account -Path $Path -Text $t }
}

function Get-PartProgress {
    <#
      Where a step stands -> @{ State; Ended; Parts; Done; Rows; Failed (markers); Missing (part numbers from 0); Text; Result }.
        waiting    the producer still reads          running    parts are open
        succeeded  every part is done                failed     a part failed (named), or the run was stopped
        incomplete parts are open after -TimeoutMinutes (0 = never given up on time)
      Ended: the step itself is over (finish.json or closed.json); succeeded without Ended = every part is done, the last worker still finishes.
      The markers are opened only when every part has one, so a look at a big run is one listing.
    #>
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Step, [Parameter(Mandatory)][string]$RunId, [int]$TimeoutMinutes = 0)
    $o = [ordered]@{ State = 'waiting'; Ended = $false; Parts = 0; Done = 0; Rows = 0L; Failed = @(); Missing = @(); Text = 'reading - the parts are not written yet'; Result = $null }
    $m = ConvertFrom-PartJson (Read-PartText -Account $Account -Path (Get-PartPath -Step $Step -RunId $RunId -Kind manifest))
    if ($m) { $o.Parts = [int]$m.Parts }
    $f = ConvertFrom-PartJson (Read-PartText -Account $Account -Path (Get-PartPath -Step $Step -RunId $RunId -Kind finish))
    if ($f) {
        $o.Ended = $true; $o.Rows = [long]$f.Rows; $o.Result = $f.Result
        if ($f.State -eq 'done') { $o.State = 'succeeded'; $o.Done = $o.Parts; $o.Text = "all $($o.Parts) parts done, $($o.Rows) rows" } else { $o.State = 'failed'; $o.Text = [string]$f.Reason }
        return [pscustomobject]$o
    }
    $c = ConvertFrom-PartJson (Read-PartText -Account $Account -Path (Get-PartPath -Step $Step -RunId $RunId -Kind closed))
    if ($c) { $o.State = 'failed'; $o.Ended = $true; $o.Text = "the run was stopped: $($c.Why)"; return [pscustomobject]$o }
    if (-not $m) { return [pscustomobject]$o }
    $n = $o.Parts
    $seen = [System.Collections.Generic.HashSet[int]]::new()
    foreach ($b in (Get-PartBlobs -Account $Account -Prefix "$(Get-PartPath -Step $Step -RunId $RunId)parts/")) { if ($b.Name -match 'part-(\d+)\.json$' -and [int]$Matches[1] -lt $n) { [void]$seen.Add([int]$Matches[1]) } }
    if ($seen.Count -lt $n) {
        $o.Missing = @(for ($i = 0; $i -lt $n; $i++) { if (-not $seen.Contains($i)) { $i } }); $o.Done = $seen.Count; $o.State = 'running'; $o.Text = "$($seen.Count) of $n parts ended"
        if ($TimeoutMinutes -gt 0) {
            $w = if ($m.WrittenUtc -is [datetime]) { $m.WrittenUtc.ToUniversalTime() } else { [datetimeoffset]::Parse("$($m.WrittenUtc)", [Globalization.CultureInfo]::InvariantCulture).UtcDateTime }
            if (([datetime]::UtcNow - $w).TotalMinutes -gt $TimeoutMinutes) {
                $o.State = 'incomplete'; $o.Text = "$($seen.Count) of $n parts ended; part $((@($o.Missing | Select-Object -First 10 | ForEach-Object { $_ + 1 })) -join ', ')$(if ($o.Missing.Count -gt 10) { ' ...' }) did not end in $TimeoutMinutes minutes - the step is NOT complete"
            }
        }
        return [pscustomobject]$o
    }
    $bad = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $n; $i++) {
        $k = ConvertFrom-PartJson (Read-PartText -Account $Account -Path (Get-PartPath -Step $Step -RunId $RunId -Kind marker -Part $i))
        if ($k -and $k.State -eq 'done') { $o.Done++; $o.Rows += [long]$k.Rows } else { $bad.Add($(if ($k) { $k } else { [pscustomobject]@{ Part = $i; State = 'failed'; Reason = 'its end could not be read' } })) }
    }
    $o.Failed = $bad.ToArray()
    if ($bad.Count) {
        $o.State = 'failed'; $o.Text = "$($o.Done) of $n parts done, $($bad.Count) failed - $((@($o.Failed | Select-Object -First 10 | ForEach-Object { "part $([int]$_.Part + 1): $($_.Reason)" })) -join '; ')$(if ($bad.Count -gt 10) { ' ...' })"
    } elseif ($o.Rows -ne [long]$m.Objects) { $o.State = 'failed'; $o.Text = "the parts hold $($o.Rows) rows, $($m.Objects) were read - the step is NOT complete" }
    else { $o.State = 'succeeded'; $o.Text = "all $n parts done, $($o.Rows) rows" }
    [pscustomobject]$o
}

# ---- cleaning up --------------------------------------------------------------------------------------------------------
function Remove-PartRun {
    # Deletes a run. -DataOnly: the rows, the part markers and the tries; what says how the run ended stays (no row is in it)
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Step, [Parameter(Mandatory)][string]$RunId, [switch]$DataOnly)
    $root = Get-PartPath -Step $Step -RunId $RunId; $n = 0
    foreach ($sub in $(if ($DataOnly) { 'data/', 'tries/', 'parts/' } else { 'data/', 'tries/', 'parts/', '' })) {
        foreach ($b in @(Get-PartBlobs -Account $Account -Prefix "$root$sub")) { Remove-PartBlob -Account $Account -Path $b.Name -Unfinished:($b.Length -eq 0); $n++ }
    }
    $n
}

function Remove-PartLeftovers {
    # Deletes everything of every run of a step that is not its current run. Returns the run ids
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Step)
    $root = Get-PartPath -Step $Step; $ids = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($b in (Get-PartBlobs -Account $Account -Prefix $root)) { $rest = $b.Name.Substring($root.Length); if ($rest.Contains('/')) { [void]$ids.Add($rest.Substring(0, $rest.IndexOf('/'))) } }
    # read AFTER the listing: a run that started meanwhile is then the current one, or is not in the list
    $c = ConvertFrom-PartJson (Read-PartText -Account $Account -Path (Get-PartPath -Step $Step -Kind current))
    if (-not $c) { return }
    foreach ($id in $ids) { if ($id -cne $c.RunId) { $null = Remove-PartRun -Account $Account -Step $Step -RunId $id; $id } }
}
