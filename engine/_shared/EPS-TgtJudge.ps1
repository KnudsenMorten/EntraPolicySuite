# MEMBER-SCALE-1 (DESIGN 20.9, owner 2026-12-19: "no limits" / "you cannot have 1000000 users in memory"): who must be in which EPS-assigned group, for any
# number of people and devices. ENGINE only, used only where Test-EpsScaleOut -Job Membership says so.
#
#   the fingerprint   each person's or device's values that the rules read -> 16 bytes (eps.TgtJudge). People with the same values share one
#   the answer        a rule is judged once per fingerprint, by the SAME evaluator as everywhere (Test-EpsTgtMember) -> eps.TgtVerdict
#   the rest          is SQL: people x answers x stored members (EPS-TgtMembershipScale.ps1)
#
# WHEN A FINGERPRINT OR AN ANSWER IS OLD - a "does not match" that is no longer true is the worst fault here, so nothing is assumed:
#   a value of the person changed            TgtObject.ChangedAtUtc moved: the person gets a new fingerprint before every comparison
#   a rule, a setting, a pilot stage, a
#   named list, the content of a version     the rules are built again for every run from what is stored now; another rule has another FilterId, and
#                                            another set of rules (JudgedBy) has every fingerprint judged again
#   the evaluator changed with a version     the text of the evaluator's functions is part of JudgedBy, the text of the fingerprint's code part of the
#                                            fingerprint's own scheme
#   time                                     no comparison of a group rule reads the clock (Get-EpsTgtJudgePlace: the list of what can be placed). The 30 days of
#                                            a passkey are no group rule: 20.8 counts them in SQL at every check
#   something outside the person             member of another group, the manager, the owner of a device, the primary user: not among the stored values,
#                                            so the evaluator says "cannot be judged" and the person stays as he is - as today, and never "no"
#   anything that cannot be placed           is judged again for everybody in every run

Set-StrictMode -Off

$script:EpsJudgeCode = @'
using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace EpsJudge {
    // one comparison of a rule with a value that is different for nearly everybody: its ANSWER goes in the fingerprint, not the value
    public sealed class Atom { public string[] Names; public string Op; public string Expected; public string[] List; }

    // which values the rules read. Raw: the value itself goes in the fingerprint
    public sealed class Spec {
        public readonly List<string[]> Raw = new List<string[]>(); public readonly List<Atom> Atoms = new List<Atom>();
        public void AddRaw(string[] names) { Raw.Add(names); }
        public void AddAtom(string[] names, string op, string expected, string[] list) { Atoms.Add(new Atom { Names = names, Op = op.ToLowerInvariant(), Expected = expected, List = list }); }
    }

    public static class Finger {
        static readonly Regex Date = new Regex("^\\d{4}-\\d\\d-\\d\\dT", RegexOptions.CultureInvariant);
        static bool Same(string a, string b) { return string.Compare(a, b, CultureInfo.InvariantCulture, CompareOptions.IgnoreCase) == 0; }
        static string Str(JsonElement e) {
            switch (e.ValueKind) { case JsonValueKind.Null: case JsonValueKind.Undefined: return null; case JsonValueKind.True: return "True"; case JsonValueKind.False: return "False"; case JsonValueKind.String: return e.GetString(); default: return e.GetRawText(); }
        }
        // the plain comparisons, as Invoke-EpsTgtCompare does them
        static bool One(string v, string op, Atom a) {
            bool none = string.IsNullOrEmpty(v);
            switch (op) {
                case "-eq": if (a.Expected == null) return none; return !none && Same(v, a.Expected);
                case "-startswith": return !none && v.StartsWith(a.Expected ?? "", StringComparison.OrdinalIgnoreCase);
                case "-contains": return !none && v.IndexOf(a.Expected ?? "", StringComparison.OrdinalIgnoreCase) >= 0;
                case "-in": if (none) return false; foreach (string x in a.List) if (Same(v, x)) return true; return false;
            }
            throw new InvalidOperationException("the comparison " + op + " has no place in a fingerprint");
        }
        static bool Answer(JsonElement e, Atom a) {
            string op = a.Op; bool not = op == "-ne" || op.StartsWith("-not"); string pos = op == "-ne" ? "-eq" : not ? "-" + op.Substring(4) : op;
            if (e.ValueKind == JsonValueKind.Array) { foreach (var x in e.EnumerateArray()) if (One(Str(x), pos, a)) return !not; return not; }
            return One(Str(e), pos, a) != not;
        }
        // a value that PowerShell would read as something else than its text (a date), or that is no plain value
        static bool Odd(JsonElement e) {
            if (e.ValueKind == JsonValueKind.Array) { foreach (var x in e.EnumerateArray()) if (Odd(x)) return true; return false; }
            return e.ValueKind == JsonValueKind.Object || e.ValueKind == JsonValueKind.Number || (e.ValueKind == JsonValueKind.String && Date.IsMatch(e.GetString()));
        }
        static bool Find(Dictionary<string, JsonElement> d, string[] names, out JsonElement e) { foreach (string n in names) if (d.TryGetValue(n, out e)) return true; e = default(JsonElement); return false; }

        static Dictionary<string, JsonElement> Open(JsonDocument doc) {
            var d = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in doc.RootElement.EnumerateObject()) if (!d.ContainsKey(p.Name)) d[p.Name] = p.Value;
            return d;
        }
        static byte[] Hash(string s) { var r = new byte[16]; Array.Copy(SHA256.HashData(Encoding.UTF8.GetBytes(s)), r, 16); return r; }

        // the text behind a fingerprint
        static void Text(Dictionary<string, JsonElement> d, Spec s, StringBuilder b) {
            JsonElement e;
            foreach (var names in s.Raw) foreach (string n in names) { if (d.TryGetValue(n, out e)) { string t = e.GetRawText(); b.Append('=').Append(t.Length).Append(':').Append(t); } else b.Append('~'); }
            foreach (var a in s.Atoms) { if (!Find(d, a.Names, out e)) b.Append('~'); else if (Odd(e)) { string t = e.GetRawText(); b.Append('=').Append(t.Length).Append(':').Append(t); } else b.Append(Answer(e, a) ? '1' : '0'); }
        }
        public static byte[] Of(string scheme, string type, string json, Spec s) {
            var b = new StringBuilder(scheme).Append('|').Append(type).Append('|');
            JsonDocument doc = Parse(json); if (doc == null) return Hash(b.Append("no attributes").ToString());
            using (doc) { Text(Open(doc), s, b); return Hash(b.ToString()); }
        }
        // what one rule reads of a person, as text: two people with the same text get the same answer from it
        public static string Key(string json, Spec s) { JsonDocument doc = Parse(json); if (doc == null) return "!"; using (doc) { var b = new StringBuilder(); Text(Open(doc), s, b); return b.ToString(); } }
        internal static string KeyOf(Dictionary<string, JsonElement> d, Spec s) { var b = new StringBuilder(); Text(d, s, b); return b.ToString(); }
        internal static Dictionary<string, JsonElement> Values(JsonDocument doc) { return Open(doc); }
        public static JsonDocument Parse(string json) {
            if (string.IsNullOrEmpty(json)) return null;
            try { var doc = JsonDocument.Parse(json); if (doc.RootElement.ValueKind == JsonValueKind.Object) return doc; doc.Dispose(); } catch (JsonException) { }
            return null;
        }
        // only the values the rules read
        public static string Sample(string json, HashSet<string> keep) {
            JsonDocument doc = Parse(json); if (doc == null) return null;
            using (doc) { var b = new StringBuilder("{"); foreach (var p in doc.RootElement.EnumerateObject()) if (keep.Contains(p.Name)) { if (b.Length > 1) b.Append(','); b.Append(JsonSerializer.Serialize(p.Name)).Append(':').Append(p.Value.GetRawText()); } return b.Append('}').ToString(); }
        }
    }

    // the answers of a page of fingerprints: a rule that was asked with the same values before is answered from memory; what is new is asked once (Ask -> Answer)
    public sealed class Judge {
        public sealed class Question { public int Rule, Row; public string Key; internal List<int> Rows = new List<int>(); }
        readonly Spec[] _spec; readonly byte[][] _id; readonly string[] _types; readonly Dictionary<string, byte>[] _known; readonly int _max;
        public DataTable Rows = new DataTable(), Sigs = new DataTable(); public List<Question> Ask = new List<Question>(); byte[][] _sig;
        public Judge(Spec[] specs, string[] ids, string[] types, int max) {
            _spec = specs; _types = types; _max = max; _id = new byte[ids.Length][]; _known = new Dictionary<string, byte>[ids.Length]; for (int i = 0; i < ids.Length; i++) { _id[i] = Convert.FromHexString(ids[i]); _known[i] = new Dictionary<string, byte>(); }
            Rows.Columns.Add("FilterId", typeof(byte[])); Rows.Columns.Add("Sig", typeof(byte[])); Rows.Columns.Add("Verdict", typeof(byte)); Sigs.Columns.Add("Sig", typeof(byte[]));
        }
        public void Page(string[] sigs, string[] types, string[] json) {
            Rows.Clear(); Sigs.Clear(); Ask.Clear(); _sig = new byte[sigs.Length][]; var open = new Dictionary<string, Question>();
            for (int i = 0; i < sigs.Length; i++) {
                _sig[i] = Convert.FromHexString(sigs[i]); Sigs.Rows.Add(new object[] { _sig[i] });
                using (var doc = Finger.Parse(json[i])) {
                    var d = doc == null ? null : Finger.Values(doc);
                    for (int r = 0; r < _spec.Length; r++) {
                        if (("," + _types[r] + ",").IndexOf("," + types[i] + ",") < 0) continue;
                        string k = d == null ? "!" : Finger.KeyOf(d, _spec[r]); byte v;
                        if (_known[r].TryGetValue(k, out v)) { if (v != 0) Rows.Rows.Add(_id[r], _sig[i], v); continue; }
                        Question q; string ok = r + "|" + k; if (!open.TryGetValue(ok, out q)) { open[ok] = q = new Question { Rule = r, Row = i, Key = k }; Ask.Add(q); } q.Rows.Add(i);
                    }
                }
            }
        }
        public void Answer(Question q, byte v) { if (_known[q.Rule].Count >= _max) _known[q.Rule].Clear(); _known[q.Rule][q.Key] = v; if (v != 0) foreach (int i in q.Rows) Rows.Rows.Add(_id[q.Rule], _sig[i], v); }
    }

    // one page of eps.TgtObject (ObjectId, ObjectType, AttrJson) -> its fingerprints; nothing of the page is kept but a sample per new fingerprint
    public sealed class Reader {
        readonly string _scheme; readonly Spec _spec; readonly HashSet<string> _keep = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public DataTable Rows = new DataTable(); public Dictionary<string, string[]> Samples = new Dictionary<string, string[]>(); public Guid Last; public int Count;
        public Reader(string scheme, Spec spec) {
            _scheme = scheme; _spec = spec;
            foreach (var r in spec.Raw) foreach (string n in r) _keep.Add(n); foreach (var a in spec.Atoms) foreach (string n in a.Names) _keep.Add(n);
            Rows.Columns.Add("ObjectId", typeof(Guid)); Rows.Columns.Add("ObjectType", typeof(string)); Rows.Columns.Add("Sig", typeof(byte[])); Rows.Columns.Add("Upn", typeof(string));
        }
        public void Read(DbDataReader r) {
            Rows.Clear(); Samples.Clear(); Count = 0;
            while (r.Read()) {
                Last = r.GetGuid(0); string type = r.GetString(1), json = r.IsDBNull(2) ? null : r.GetString(2); byte[] sig = Finger.Of(_scheme, type, json, _spec);
                string upn = null; using (var d = Finger.Parse(json)) { JsonElement u; if (d != null && d.RootElement.TryGetProperty("userPrincipalName", out u) && u.ValueKind == JsonValueKind.String) upn = u.GetString(); }
                if (upn != null && upn.Length > 320) upn = null;
                Rows.Rows.Add(Last, type, sig, string.IsNullOrEmpty(upn) ? (object)DBNull.Value : upn); Count++;
                string k = Convert.ToHexString(sig); if (!Samples.ContainsKey(k)) Samples[k] = new[] { type, Finger.Sample(json, _keep) };
            }
        }
    }
}
'@
if (-not ('EpsJudge.Reader' -as [type])) { Add-Type -TypeDefinition $script:EpsJudgeCode }

$script:EpsJudgePage = 10000        # people read and fingerprinted at a time
$script:EpsJudgeEvalPage = 2000     # new fingerprints judged at a time
$script:EpsJudgeCacheMax = 20000    # answers of one rule kept in memory (one entry per different value it reads); full = started again
# values that few people share with nobody: the value itself goes in the fingerprint. Every other attribute goes in by the answers of the comparisons
$script:EpsJudgeRaw = '^(extensionAttribute([1-9]|1[0-5])|accountEnabled|userType|operatingSystem|trustType|managementType|profileType|mdmAppId|deviceOwnership|isCompliant|isManaged|onPremisesSyncEnabled|country|usageLocation)$'

function Get-EpsTgtJudgePlace {
    <# PURE. Where a comparison of a rule belongs: 'value' (the value is in the fingerprint), 'answer' (the comparison's answer is), 'again' = it cannot be
       placed: every run judges the rule again for everybody. The lists name what the evaluator can do with the stored values alone - no clock,
       nothing outside the person. An operator or a part of a rule that is not named here is 'again'. #>
    param([string]$Attribute, [string]$Op, [string]$Node = 'cmp')
    if ($Node -in 'any', 'all') { return 'value' }                       # one person's own list: the whole list goes in
    if ($Node -ne 'cmp') { return 'again' }
    $o = "$Op".ToLowerInvariant()
    if ($o -in '-match', '-notmatch', '-le', '-ge') { return 'value' }
    if ($o -notin '-eq', '-ne', '-startswith', '-notstartswith', '-contains', '-notcontains', '-in', '-notin') { return 'again' }
    $p = if ($Attribute -like 'eps.*') { $Attribute.Substring(4) } else { ($Attribute -split '\.', 2)[-1] }
    $g = $script:EpsTgtRuleToGraph["$p".ToLowerInvariant()]; if (-not $g) { $g = $p }
    if ($g -match $script:EpsJudgeRaw) { 'value' } else { 'answer' }
}

function Get-EpsTgtJudgeNames {
    # PURE. The stored names an attribute of a rule can have, in the order Get-EpsTgtObjectValue looks for them
    param([Parameter(Mandatory)][string]$Attribute)
    $p = if ($Attribute -like 'eps.*') { $Attribute.Substring(4) } else { ($Attribute -split '\.', 2)[-1] }
    $n = [System.Collections.Generic.List[string]]::new(); $n.Add($p)
    $g = $script:EpsTgtRuleToGraph["$p".ToLowerInvariant()]; if ($g -and $g -ine $p) { $n.Add($g) }
    if ($p -match '^(?i)extensionAttribute([1-9]|1[0-5])$') { $n.Add('onPremisesExtensionAttributes'); $n.Add('extensionAttributes') }
    if ($p -ieq 'objectId' -and $g -ine 'id') { $n.Add('id') }
    , $n.ToArray()
}

function Get-EpsTgtJudgeParts {
    # PURE. A rule's tree -> its comparisons: @(@{ Attr; Op; Value; Place })
    param($Node)
    if (-not $Node) { return @() }
    switch ("$($Node.t)") {
        'cmp' { return @(@{ Attr = "$($Node.attr)"; Op = "$($Node.op)"; Value = $Node.value; Place = (Get-EpsTgtJudgePlace -Attribute "$($Node.attr)" -Op "$($Node.op)") }) }
        'not' { return @(Get-EpsTgtJudgeParts $Node.item) }
        { $_ -in 'and', 'or' } { return @(foreach ($x in @($Node.items)) { Get-EpsTgtJudgeParts $x }) }
        { $_ -in 'any', 'all' } { return @(@{ Attr = "$($Node.attr)"; Op = "$($Node.inner.op)"; Value = $Node.inner.value; Place = 'value' }) }
        default { return @(@{ Attr = "$($Node.attr)"; Op = ''; Value = $null; Place = 'again' }) }
    }
}

function New-EpsTgtJudgeSpec {
    # PURE. What some comparisons read -> [EpsJudge.Spec]
    param([object[]]$Parts = @())
    $s = [EpsJudge.Spec]::new(); $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($x in @($Parts | Sort-Object { "$($_.Attr)" }, { "$($_.Op)" }, { "$(@($_.Value) -join [char]1)" })) {
        if (-not $x.Attr) { continue }
        $names = Get-EpsTgtJudgeNames -Attribute $x.Attr
        if ($x.Place -ne 'answer') { if ($seen.Add("raw|$($names -join ',')")) { $s.AddRaw([string[]]$names) }; continue }
        $isList = $x.Op -match '^(?i)-(not)?in$'
        $exp = if ($isList -or $null -eq $x.Value) { [NullString]::Value } else { "$($x.Value)" }
        $list = [string[]]@(if ($isList) { @($x.Value) | ForEach-Object { "$_" } })
        if ($seen.Add("atom|$($names -join ',')|$("$($x.Op)".ToLowerInvariant())|$(if ($null -eq $x.Value) { 'null' } else { "v:$(@($x.Value) -join [char]1)" })")) { $s.AddAtom([string[]]$names, $x.Op, $exp, $list) }
    }
    , $s
}

function Get-EpsTgtHash16 { param([string]$Text) , [byte[]]([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text))[0..15]) }

function Get-EpsTgtJudgeSet {
    <# PURE. The rules of a run as one set. -Rules: @(@{ Filter; Types = @('user', 'device') }) - the same rule given twice is one. ->
       @{ Rules = @{ <hex id> = @{ Id; Filter; Types; Parts; Again } }; Spec; Scheme; JudgedBy } #>
    param([object[]]$Rules = @())
    $by = [ordered]@{}; $all = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $Rules) {
        if (-not $r.Filter) { continue }
        $h = Get-EpsTgtHash16 "$(@($r.Types | Sort-Object) -join ',')|$(ConvertTo-Json -InputObject $r.Filter -Depth 60 -Compress)"; $k = [Convert]::ToHexString($h); $r.Key = $k
        if ($by.Contains($k)) { continue }
        $pa = @(Get-EpsTgtJudgeParts $r.Filter); foreach ($x in $pa) { $all.Add($x) }
        $by[$k] = @{ Id = $h; Filter = $r.Filter; Types = @($r.Types); Parts = $pa; Again = [bool]@($pa | Where-Object { $_.Place -eq 'again' }).Count }
    }
    $fn = { param([string[]]$n) @(foreach ($f in $n) { "$((Get-Command $f -CommandType Function -ErrorAction Stop).ScriptBlock)" }) -join "`n" }
    $map = "$(@($script:EpsTgtRuleToGraph.Keys | Sort-Object | ForEach-Object { "$_=$($script:EpsTgtRuleToGraph[$_])" }) -join ';')|$script:EpsJudgeRaw"
    $how = & $fn @('Test-EpsTgtMember', 'Invoke-EpsTgtEvaluate', 'Invoke-EpsTgtEval', 'Invoke-EpsTgtCompare', 'Get-EpsTgtObjectValue')
    $read = & $fn @('Get-EpsTgtJudgePlace', 'Get-EpsTgtJudgeNames', 'Get-EpsTgtJudgeParts', 'New-EpsTgtJudgeSpec')
    $spec = New-EpsTgtJudgeSpec -Parts $all.ToArray()
    $words = @(foreach ($x in $spec.Raw) { "r:$($x -join ',')" }) + @(foreach ($a in $spec.Atoms) { "a:$($a.Names -join ',')|$($a.Op)|$(if ($null -eq $a.Expected) { 'null' } else { "v:$($a.Expected)" })|$($a.List -join [char]1)" })
    $scheme = [Convert]::ToHexString((Get-EpsTgtHash16 "$($words -join "`n")|$map|$read|$script:EpsJudgeCode"))
    @{ Rules = $by; Spec = $spec; Scheme = $scheme; JudgedBy = [Convert]::ToHexString((Get-EpsTgtHash16 "$(@($by.Keys | Sort-Object) -join ',')|$scheme|$how")) }
}

$script:EpsJudgeState = 'tgtJudge.state'   # eps.MonitorState: { scheme; mark (the change time everybody is fingerprinted up to); at (how far a first pass has come) }
function Update-EpsTgtFingerprints {
    <# SQL. Everybody whose stored values changed since the last time gets a new fingerprint (a page in memory at a time); another scheme: everybody, and a
       pass that stopped goes on where it was. A person or device that is gone loses its fingerprint. Nobody is compared before this is whole:
       it throws when it is not. -> @{ People; Full } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Set)
    $sql = { param($q, $p = @{}) Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query $q -Timeout 1800 }
    $save = { param($v) [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsJudgeState; v = (ConvertTo-Json -InputObject $v -Compress) } -Query 'MERGE eps.MonitorState WITH (HOLDLOCK) AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);') }
    $st = try { "$(& $sql 'SELECT Value FROM eps.MonitorState WHERE Name = @n' @{ n = $script:EpsJudgeState })" | ConvertFrom-Json -AsHashtable -DateKind String } catch { $null }
    $mine = $st -and "$($st.scheme)" -ceq $Set.Scheme; $full = -not ($mine -and "$($st.mark)")
    # a minute back: a page another process is storing right now gets its time before it can be seen
    $now = "$(& $sql "SELECT CONVERT(NVARCHAR(33), DATEADD(second, -60, SYSUTCDATETIME()), 126)")"
    $from = if ($full) { if ($mine -and "$($st.start)") { $now = "$($st.start)" }; '1900-01-01' } else { "$($st.mark)" }
    $at = if ($full -and $mine -and "$($st.at)") { [guid]"$($st.at)" } else { [guid]::Empty }
    $read = [EpsJudge.Reader]::new($Set.Scheme, $Set.Spec); $n = 0
    $conn = New-EpsSqlConnection -ConnectionString $ConnectionString; Open-EpsSqlConnection $conn
    try {
        $cmd = { param($q, $p = @{}) $c = $conn.CreateCommand(); $c.CommandText = $q; $c.CommandTimeout = 1800; foreach ($k in $p.Keys) { [void]$c.Parameters.AddWithValue("@$k", $p[$k]) }; $c }
        # the changed ones are few: their ids first (the index of the change time); in a first pass the table is walked by id
        [void](& $cmd 'CREATE TABLE #page (ObjectId UNIQUEIDENTIFIER NOT NULL PRIMARY KEY, ObjectType NVARCHAR(10) NOT NULL, Sig BINARY(16) NOT NULL, Upn NVARCHAR(320) NULL); CREATE TABLE #todo (ObjectId UNIQUEIDENTIFIER NOT NULL PRIMARY KEY);').ExecuteNonQuery()
        if (-not $full) { [void](& $cmd "INSERT INTO #todo SELECT ObjectId FROM eps.TgtObject WHERE ObjectType IN (N'user', N'device') AND ChangedAtUtc >= CONVERT(DATETIME2, @f)" @{ f = $from }).ExecuteNonQuery() }
        $bt = ($conn.GetType().FullName -replace 'SqlConnection$', 'SqlBulkCopy') -as [type]
        while ($true) {
            $c = if ($full) { & $cmd 'SELECT TOP (@n) ObjectId, ObjectType, AttrJson FROM eps.TgtObject WHERE ObjectId > @a AND Deleted = 0 ORDER BY ObjectId' @{ n = $script:EpsJudgePage; a = $at } }
                 else { & $cmd 'SELECT TOP (@n) o.ObjectId, o.ObjectType, o.AttrJson FROM #todo t JOIN eps.TgtObject o ON o.ObjectId = t.ObjectId WHERE t.ObjectId > @a AND o.Deleted = 0 ORDER BY t.ObjectId' @{ n = $script:EpsJudgePage; a = $at } }
            $rd = $c.ExecuteReader(); try { $read.Read($rd) } finally { $rd.Dispose() }
            if (-not $read.Count) { break }
            $at = $read.Last; $n += $read.Count
            [void](& $cmd 'TRUNCATE TABLE #page').ExecuteNonQuery()
            $bulk = $bt::new($conn); $bulk.DestinationTableName = '#page'; $bulk.BulkCopyTimeout = 600; $bulk.WriteToServer($read.Rows); $bulk.Close()
            $new = @($read.Samples.Keys | ForEach-Object { $x = $read.Samples[$_]; [ordered]@{ s = $_; t = $x[0]; j = $x[1] } })
            for ($i = 0; $i -lt $new.Count; $i += 1000) {
                $part = @($new[$i..([math]::Min($new.Count, $i + 1000) - 1)])
                [void](& $cmd "INSERT INTO eps.TgtSig (Sig, ObjectType, SampleJson) SELECT CONVERT(BINARY(16), x.s, 2), x.t, x.j FROM OPENJSON(@j) WITH (s NVARCHAR(32), t NVARCHAR(10), j NVARCHAR(MAX)) x WHERE NOT EXISTS (SELECT 1 FROM eps.TgtSig g WHERE g.Sig = CONVERT(BINARY(16), x.s, 2))" @{ j = (ConvertTo-Json -InputObject $part -Compress) }).ExecuteNonQuery()
            }
            [void](& $cmd @'
UPDATE j SET ObjectType = p.ObjectType, Sig = p.Sig, Upn = p.Upn FROM eps.TgtJudge j JOIN #page p ON p.ObjectId = j.ObjectId WHERE j.Sig <> p.Sig OR ISNULL(j.Upn, N'') <> ISNULL(p.Upn, N'') OR j.ObjectType <> p.ObjectType;
INSERT INTO eps.TgtJudge (ObjectId, ObjectType, Sig, Upn) SELECT p.ObjectId, p.ObjectType, p.Sig, p.Upn FROM #page p WHERE NOT EXISTS (SELECT 1 FROM eps.TgtJudge j WHERE j.ObjectId = p.ObjectId);
'@).ExecuteNonQuery()
            if ($script:EpsWatchOn) { [EpsRunWatchdog]::Step() }
            if ($full) { & $save ([ordered]@{ scheme = $Set.Scheme; mark = $null; start = $now; at = "$at" }) }
        }
        [void](& $cmd $(if ($full) { 'DELETE j FROM eps.TgtJudge j WHERE NOT EXISTS (SELECT 1 FROM eps.TgtObject o WHERE o.ObjectId = j.ObjectId AND o.Deleted = 0)' } else { 'DELETE j FROM eps.TgtJudge j JOIN #todo t ON t.ObjectId = j.ObjectId JOIN eps.TgtObject o ON o.ObjectId = j.ObjectId WHERE o.Deleted = 1' })).ExecuteNonQuery()
    } finally { $conn.Dispose(); $read.Rows.Dispose() }
    & $save ([ordered]@{ scheme = $Set.Scheme; mark = $now; start = $null; at = $null })
    @{ People = $n; Full = $full }
}

function Update-EpsTgtVerdicts {
    <# SQL + the evaluator. Every fingerprint that was not judged by exactly these rules and this evaluator is judged now, a page at a time. A rule that cannot be
       placed (Again) is judged for all of them in every run. One rule's answers are kept in memory by the values it reads, at most
       EpsJudgeCacheMax of them, so a rule with a different value for everybody stays flat in memory too. -> @{ Judged; Asked } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Set)
    $again = @($Set.Rules.Keys | Where-Object { $Set.Rules[$_].Again }).Count -gt 0
    $mark = $Set.JudgedBy; if ($again) { $mark = [Convert]::ToHexString((Get-EpsTgtHash16 "$($Set.JudgedBy)|$([guid]::NewGuid())")) }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 1800 -Parameters @{ j = (ConvertTo-Json -InputObject @($Set.Rules.Keys) -Compress) } -Query 'DELETE v FROM eps.TgtVerdict v WHERE v.FilterId NOT IN (SELECT CONVERT(BINARY(16), value, 2) FROM OPENJSON(@j))')
    $keys = @($Set.Rules.Keys); if (-not $keys.Count) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 1800 -Parameters @{ by = $mark } -Query 'UPDATE eps.TgtSig SET JudgedBy = CONVERT(BINARY(16), @by, 2)'); return @{ Judged = 0; Asked = 0 } }
    $judge = [EpsJudge.Judge]::new([EpsJudge.Spec[]]@(foreach ($k in $keys) { New-EpsTgtJudgeSpec -Parts $Set.Rules[$k].Parts }), [string[]]$keys, [string[]]@(foreach ($k in $keys) { $Set.Rules[$k].Types -join ',' }), $script:EpsJudgeCacheMax)
    $n = 0; $asked = 0; $conn = New-EpsSqlConnection -ConnectionString $ConnectionString; Open-EpsSqlConnection $conn
    try {
        $bt = ($conn.GetType().FullName -replace 'SqlConnection$', 'SqlBulkCopy') -as [type]; $bo = [Enum]::ToObject((($bt.FullName + 'Options') -as [type]), 0)
        $c0 = $conn.CreateCommand(); $c0.CommandText = 'CREATE TABLE #s (Sig BINARY(16) NOT NULL PRIMARY KEY)'; [void]$c0.ExecuteNonQuery()
        while ($true) {
            $page = @(Invoke-EpsSql -ConnectionString $ConnectionString -Timeout 600 -Parameters @{ n = $script:EpsJudgeEvalPage; by = $mark } -Query 'SELECT TOP (@n) CONVERT(NVARCHAR(32), Sig, 2) AS S, ObjectType, SampleJson FROM eps.TgtSig WHERE JudgedBy IS NULL OR JudgedBy <> CONVERT(BINARY(16), @by, 2)' | Where-Object { $_ -and $_.S })
            if (-not $page.Count) { break }
            $judge.Page([string[]]@(foreach ($p in $page) { $p.S }), [string[]]@(foreach ($p in $page) { $p.ObjectType }), [string[]]@(foreach ($p in $page) { if ($p.SampleJson -is [string]) { $p.SampleJson } else { [NullString]::Value } }))
            $at = -1; $obj = $null
            foreach ($q in $judge.Ask.ToArray()) {
                if ($q.Row -ne $at) { $at = $q.Row; $js = $page[$at].SampleJson; $obj = @{ Id = ''; Type = "$($page[$at].ObjectType)"; Attr = $(if ($js -is [string]) { try { $js | ConvertFrom-Json -AsHashtable } catch { $null } }) } }
                $a = Invoke-EpsTgtEvaluate -Filter $Set.Rules[$keys[$q.Rule]].Filter -Object $obj; $asked++
                $judge.Answer($q, [byte]$(if ($null -eq $a) { 2 } elseif ($a) { 1 } else { 0 }))
            }
            $tx = $conn.BeginTransaction()
            try {
                $do = { param($sql) $c = $conn.CreateCommand(); $c.Transaction = $tx; $c.CommandTimeout = 600; $c.CommandText = $sql; [void]$c.Parameters.AddWithValue('@by', $mark); [void]$c.ExecuteNonQuery() }
                $put = { param($StagingTable, $Rows) $b = $bt::new($conn, $bo, $tx); $b.DestinationTableName = $StagingTable; $b.BulkCopyTimeout = 600; $b.WriteToServer($Rows); $b.Close() }
                & $do 'DELETE FROM #s'; & $put -StagingTable '#s' -Rows $judge.Sigs
                & $do 'IF EXISTS (SELECT 1 FROM #s s JOIN eps.TgtSig g ON g.Sig = s.Sig WHERE g.JudgedBy IS NOT NULL) DELETE v FROM eps.TgtVerdict v JOIN #s s ON s.Sig = v.Sig'
                if ($judge.Rows.Rows.Count) { & $put -StagingTable 'eps.TgtVerdict' -Rows $judge.Rows }
                & $do 'UPDATE g SET JudgedBy = CONVERT(BINARY(16), @by, 2) FROM eps.TgtSig g JOIN #s s ON s.Sig = g.Sig'
                $tx.Commit()
            } catch { try { $tx.Rollback() } catch { }; throw }
            if ($script:EpsWatchOn) { [EpsRunWatchdog]::Step() }
            $n += $page.Count
        }
    } finally { $conn.Dispose(); $judge.Rows.Dispose(); $judge.Sigs.Dispose() }
    @{ Judged = $n; Asked = $asked }
}

function Clear-EpsTgtUnusedFingerprints {
    # SQL, once a day: fingerprints nobody has any more, with their answers. -> how many
    param([Parameter(Mandatory)][string]$ConnectionString)
    [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Timeout 1800 -Query @'
SET NOCOUNT ON; SET XACT_ABORT ON;
SELECT g.Sig INTO #old FROM eps.TgtSig g WHERE NOT EXISTS (SELECT 1 FROM eps.TgtJudge j WHERE j.Sig = g.Sig);
BEGIN TRAN; DELETE v FROM eps.TgtVerdict v JOIN #old o ON o.Sig = v.Sig; DELETE g FROM eps.TgtSig g JOIN #old o ON o.Sig = g.Sig; COMMIT;
SELECT COUNT(*) FROM #old;
'@)
}
