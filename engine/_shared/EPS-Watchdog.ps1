# EntraPolicySuite -- STALL-1: a run that keeps going without progress is caught, stopped and started once more
# (framework 8.18; owner via Invardia 2026-11-10: a hanging job at a customer was not detected - STALLED is not
# died, and is caught too).
#
#   the job      every finished SQL statement and Graph page is progress (Step in Invoke-EpsSql / Invoke-EpsGraph). A
#                background thread (C#, IsBackground: it never keeps a finished job alive) writes the count to its run row
#                once a minute (eps.Run.Progress / ProgressAtUtc) and ENDS the execution when the engine marked the run
#                stalled - the scheduler holds no right to stop an execution (SEC-AUDIT-1 S4), so the run stops itself.
#   the tick     Get-EpsStallVerdict per running run: no progress for 60 min, or more than twice its usual length (at
#                least 30 min, and no progress for 15 min) = stalled. The run is marked (Failed, "stalled (stopping): ..."),
#                and 2 minutes later - its execution has ended - started once more through its own queue. A run that
#                stalls again within 24 h stays stopped, and the update job is never stopped (only reported).
#   the uplink   Pipeline.longRun.state = 'stalled' (EPS-Uplink.ps1 Get-EpsUplinkLongRun).

Set-StrictMode -Off
$script:EpsStallQuietMinutes = 60       # no progress this long = stalled
$script:EpsStallMinMinutes = 30         # the twice-its-usual rule never stops a run younger than this
$script:EpsStallSlowQuietMinutes = 15   # ... nor one whose progress moved in the last 15 min (slow, not stalled)
$script:EpsStallRestartAfterMinutes = 2 # the marked execution ends within a minute (its watchdog reads the mark)
$script:EpsStallNeverStop = @('Update') # an update is never stopped half-way: reported only
# 2.1.160: the time of the last line a run's own watchdog wrote (one a minute while the process lives). Set by job-entry.ps1, whose identity may read the
# run log; '' = not known, and a run without progress is then only "stalled", never "stopped from outside"
$script:EpsStallLastLookSql = ''
$script:EpsStallGoneMinutes = 10
$script:EpsLocalNeverStop = @('DbInit', 'Config')   # review I (7): reported after 60 min quiet, stopped only as a hang ($script:EpsLocalHangHours below)
$script:EpsLocalHangHours = 6   # review Q SF3 (JOB-RUN-LIMIT: a hang is detected and stopped): DbInit / Config are REPORTED after 60 min quiet and STOPPED only after 6 h with no progress at all (every SQL statement has a 120-600 s timeout - 6 h without one finishing is a hang)
$script:EpsNoRunRowWatchdogJobs = @('TamperRestore', 'Config', 'DbInit', 'SupportAccess', 'SupportRead', 'Wake', 'MailProbe') # review J S2: their runs carry no progress row - never closed by the tick's stall rule

if (-not ('EpsRunWatchdog' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Data.Common;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;

public static class EpsRunWatchdog {
    static long _progress;
    static long _written = -1;
    static Thread _thread;
    static volatile bool _stop;
    static Type _connType;
    static string _cs, _job, _token;
    static string _logSql = "";   // review C / gate 2: the run-log statement, given ONLY by a job whose role may write the run log
    static DateTime _startedUtc, _tokenExp;
    static bool _mayStop;
    static int _interval = 60;
    public static Guid RunId = Guid.Empty;
    public static string LastError = "";
    public static string LastResult = "";

    public static long Progress { get { return Interlocked.Read(ref _progress); } }
    public static void Step() { Interlocked.Increment(ref _progress); }
    public static void Pin(Guid runId) { RunId = runId; }
    public static bool Alive { get { return _thread != null && _thread.IsAlive; } }

    public static void Start(Type connType, string connectionString, string job, DateTime startedUtc, bool mayStop, int intervalSeconds) { Start(connType, connectionString, job, startedUtc, mayStop, intervalSeconds, ""); }
    public static void Start(Type connType, string connectionString, string job, DateTime startedUtc, bool mayStop, int intervalSeconds, string runLogSql) {
        _logSql = runLogSql ?? "";
        if (_thread != null) return;
        _connType = connType; _cs = connectionString; _job = job; _startedUtc = startedUtc; _mayStop = mayStop;
        _interval = Math.Max(5, intervalSeconds);
        _thread = new Thread(Loop);
        _thread.IsBackground = true;
        _thread.Name = "eps-watchdog";
        _thread.Start();
    }
    public static void Stop() { _stop = true; }

    // JOB-RUN-LIMIT (framework 12.24, owner 2026-10-15: every job 7 days, no run-time cap) + STALE-RUN-1 (2.1.89): a job WITHOUT
    // a running run row (the engine check, the wake check, the database setup, the support access / support read jobs, the
    // configuration job, the mail probe) has nothing the engine can mark stalled - its watchdog judges NO PROGRESS itself: no
    // SQL statement or Graph page for -quietMinutes = the execution ends (exit 3; DbInit / Config: reported then, ended only after
    // hangMinutes), said in its log. Never a time cap: a job
    // that keeps making progress runs as long as it needs (up to the platform's 7 days).
    static bool _local;
    static int _quietMinutes;
    // 2.1.160: what a job without a run row leaves behind when ITS OWN limit ends it - the statement and the row come from the job (job-entry.ps1), so the next
    // check can say "its own time limit" and not "stopped from outside". Best effort: the end never waits for it longer than its timeout
    static string _endSql = ""; static Guid _endRun = Guid.Empty;
    public static void OnHang(Type connType, string connectionString, string sql, Guid runId) { _connType = connType; _cs = connectionString; _endSql = sql ?? ""; _endRun = runId; }
    public static string MarkEnd() {
        if (_endSql == "" || _endRun == Guid.Empty) return "no row";
        try { using (var c = Open()) { var u = c.CreateCommand(); u.CommandTimeout = 15; u.CommandText = _endSql; Add(u, "@r", _endRun); u.ExecuteNonQuery(); } return "marked"; }
        catch (Exception e) { return "not marked: " + e.Message; }
    }
    static long _lastSeen = -1;
    static DateTime _movedUtc;
    public static void StartLocal(string job, int quietMinutes, int intervalSeconds) { StartLocal(job, quietMinutes, intervalSeconds, true); }
    // review I (7) + Q SF3: -mayStop false = REPORTED after quietMinutes (said in the log, once) and ended only after hangMinutes
    // with no progress at all - a hang (the database setup and the configuration job: a long migration statement, a long undo)
    static bool _reported;
    static int _hangMinutes;   // review Q SF3: report-only jobs end after this many minutes with no progress at all (0 = never)
    public static void StartLocal(string job, int quietMinutes, int intervalSeconds, bool mayStop) { StartLocal(job, quietMinutes, intervalSeconds, mayStop, 0); }
    public static void StartLocal(string job, int quietMinutes, int intervalSeconds, bool mayStop, int hangMinutes) {
        if (_thread != null) return;
        _job = job; _local = true; _mayStop = mayStop; _quietMinutes = Math.Max(5, quietMinutes); _movedUtc = DateTime.UtcNow; _hangMinutes = Math.Max(0, hangMinutes);
        _interval = Math.Max(5, intervalSeconds);
        _thread = new Thread(Loop);
        _thread.IsBackground = true;
        _thread.Name = "eps-watchdog";
        _thread.Start();
    }
    public static bool QuietTooLong(long progress, DateTime nowUtc) {
        if (progress != _lastSeen) { _lastSeen = progress; _movedUtc = nowUtc; _reported = false; return false; }
        double quietFor = (nowUtc - _movedUtc).TotalMinutes;
        bool quiet = _local && _quietMinutes > 0 && quietFor >= _quietMinutes;
        if (quiet && !_mayStop && !_reported) { _reported = true; Say("NO progress for " + _quietMinutes + " min (progress " + progress + ") - reported only: this " + _job + " execution is stopped only after " + _hangMinutes + " min with no progress at all"); }
        return MustEnd(_local, _mayStop, _quietMinutes, _hangMinutes, quietFor);
    }
    // PURE (review Q SF3): the local rule - a stoppable job ends after quietMinutes without progress; a report-only job (DbInit,
    // Config) is reported then, and ends only after hangMinutes with no progress at all (0 = never)
    public static bool MustEnd(bool local, bool mayStop, int quietMinutes, int hangMinutes, double quietFor) {
        bool quiet = local && quietMinutes > 0 && quietFor >= quietMinutes;
        if (quiet && !mayStop) return hangMinutes > 0 && quietFor >= hangMinutes;
        return quiet && mayStop;
    }

    static string Token() {
        if (_token != null && DateTime.UtcNow < _tokenExp) return _token;
        string ep = Environment.GetEnvironmentVariable("IDENTITY_ENDPOINT"), hdr = Environment.GetEnvironmentVariable("IDENTITY_HEADER");
        if (String.IsNullOrEmpty(ep) || String.IsNullOrEmpty(hdr)) throw new InvalidOperationException("no managed identity endpoint for SQL");
        string u = ep + "?api-version=2019-08-01&resource=" + Uri.EscapeDataString("https://database.windows.net/");
        string cid = Environment.GetEnvironmentVariable("EPS_ManagedIdentityClientId");
        if (!String.IsNullOrEmpty(cid)) u += "&client_id=" + cid;
        using (var h = new HttpClient()) {
            h.Timeout = TimeSpan.FromSeconds(30);
            var rq = new HttpRequestMessage(HttpMethod.Get, u);
            rq.Headers.Add("X-IDENTITY-HEADER", hdr);
            var rs = h.Send(rq);
            rs.EnsureSuccessStatusCode();
            string body = rs.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            using (var d = JsonDocument.Parse(body)) { _token = d.RootElement.GetProperty("access_token").GetString(); }
        }
        _tokenExp = DateTime.UtcNow.AddMinutes(45);
        return _token;
    }

    static DbConnection Open() {
        var c = (DbConnection)Activator.CreateInstance(_connType, _cs);
        if (!Regex.IsMatch(_cs, @"(?i)Integrated\s*Security|Trusted_Connection|User\s*ID|UID\s*=|Authentication\s*="))
            _connType.GetProperty("AccessToken").SetValue(c, Token());
        c.Open();
        return c;
    }
    static void Add(DbCommand c, string n, object v) { var p = c.CreateParameter(); p.ParameterName = n; p.Value = v ?? DBNull.Value; c.Parameters.Add(p); }

    // JOB-PROGRESS (2.1.88, owner via Invardia 2026-12-04: a CA Policy Analyzer run was silent for an hour although its
    // first line said "watchdog on (progress every 60 s)" - the progress went only to the run row): every look is ALSO
    // printed, so the job's own log shows it is alive, and says plainly when nothing moved since the last look
    static long _printed = -1;
    static int _looks;
    static void Say(string m) { try { Console.Out.WriteLine("[" + DateTime.UtcNow.ToString("u") + "] [eps watchdog] " + m); Console.Out.Flush(); } catch { } }
    static void Loop() {
        while (!_stop) {
            for (int i = 0; i < _interval * 10 && !_stop; i++) Thread.Sleep(100);
            if (_stop) break;
            LastError = "";
            if (_local) LastResult = "progress " + Progress;
            else { try { LastResult = Once(); } catch (Exception e) { LastError = e.Message; } }   // (review D: a run-log error Once() noted is kept)
            long p = Progress;
            if (QuietTooLong(p, DateTime.UtcNow)) {
                Say("NO progress for " + (int)(DateTime.UtcNow - _movedUtc).TotalMinutes + " min (progress " + p + ") - this " + _job + " execution is hung and ends now (STALE-RUN-1; the job's next start runs again)");
                Say("its row: " + MarkEnd());
                Environment.Exit(3);
            }
            if (LastError != "") Say("the run row could not be updated: " + LastError + " (progress " + p + ")");
            else Say(LastResult + (p == _printed ? " - NO progress since the last look (" + _interval + " s): the job waits on one step" : ""));
            _printed = p;
        }
    }

    // one look: find (once) and update this execution's run row; end the execution when the engine marked it stalled
    public static string Once() {
        using (var c = Open()) {
            if (RunId == Guid.Empty) {
                var q = c.CreateCommand();
                q.CommandText = "SELECT TOP (1) RunId FROM eps.Run WHERE Job = @j AND Status = 'Running' AND StartedAtUtc >= @s ORDER BY StartedAtUtc";
                Add(q, "@j", _job); Add(q, "@s", _startedUtc.AddMinutes(-2));
                object r = q.ExecuteScalar();
                if (r == null || r is DBNull) return "no run row yet";
                RunId = (Guid)r;
            }
            long p = Progress;
            // JOB-PROGRESS (review B): each look is ALSO a line of the run's own log (the Runs page), in a Seq range of its own
            // (1,000,000,000 + n) so it never collides with the job's numbering; a failed write never stops the watchdog. The
            // statement comes from the job (job-entry.ps1, the engine's role) - none = no run-log line (the scheduler's role)
            if (_logSql != "") try {
                var l = c.CreateCommand();
                l.CommandText = _logSql;
                Add(l, "@r", RunId); Add(l, "@s", 1000000000 + Interlocked.Increment(ref _looks));
                Add(l, "@m", "[watchdog] progress " + p + (p == _written ? " - NO progress since the last look (" + _interval + " s): the job waits on one step" : ""));
                l.ExecuteNonQuery();
            } catch (Exception e) { LastError = "run log: " + e.Message; }
            if (p != _written) {
                var u = c.CreateCommand();
                u.CommandText = "UPDATE eps.Run SET Progress = @p, ProgressAtUtc = SYSUTCDATETIME() WHERE RunId = @r AND Status = 'Running'";
                Add(u, "@p", p); Add(u, "@r", RunId);
                u.ExecuteNonQuery();
                _written = p;
            }
            var s = c.CreateCommand();
            s.CommandText = "SELECT Status, HeldReason FROM eps.Run WHERE RunId = @r";
            Add(s, "@r", RunId);
            string status = "", held = "";
            using (var rd = s.ExecuteReader()) { if (rd.Read()) { status = rd.IsDBNull(0) ? "" : rd.GetString(0); held = rd.IsDBNull(1) ? "" : rd.GetString(1); } }
            if (status == "Failed" && (held.StartsWith("stalled") || held.StartsWith("stopped from outside")) && _mayStop) {
                Console.Out.WriteLine("[" + DateTime.UtcNow.ToString("u") + "] [eps watchdog] the engine marked this run stalled - this execution ends so it can be started again: " + held);
                Console.Out.Flush();
                Environment.Exit(3);
            }
            return "progress " + p + ", run " + status;
        }
    }
}
'@
}

function Start-EpsRunWatchdog {
    # The job's side: the background thread for this execution. Never throws (a job runs without it - the tick then judges
    # it by its length only, as before STALL-1).
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][datetime]$StartedUtc,
          [switch]$MayStop, [int]$IntervalSeconds = 60,
          # review C / gate 2: the statement that writes one watchdog line to the run log (@r, @s, @m) - only from a job whose role holds
          # RunLog INSERT and whose log level is not Off; none = the watchdog prints its lines only
          [string]$RunLogSql = '')
    try {
        [EpsRunWatchdog]::Start((Resolve-EpsSqlClientType), $ConnectionString, $Job, $StartedUtc.ToUniversalTime(), [bool]$MayStop, $IntervalSeconds, $RunLogSql)
        $script:EpsWatchOn = $true
        "watchdog on (progress every $IntervalSeconds s$(if (-not $MayStop) { ', never stops this job' }))"
    } catch { "watchdog not started: $($_.Exception.Message)" }
}

function Start-EpsLocalWatchdog {
    # JOB-RUN-LIMIT + STALE-RUN-1 (2.1.89): the watchdog of a job WITHOUT a running run row - no SQL of its own; it counts the
    # job's SQL statements and Graph pages and ENDS the execution after -QuietMinutes without any (a hang; never a time cap).
    # Never throws.
    param([Parameter(Mandatory)][string]$Job, [int]$QuietMinutes = $script:EpsStallQuietMinutes, [int]$IntervalSeconds = 60, [switch]$ReportOnly)
    try {
        [EpsRunWatchdog]::StartLocal($Job, $QuietMinutes, $IntervalSeconds, (-not $ReportOnly), $(if ($ReportOnly) { 60 * $script:EpsLocalHangHours } else { 0 }))
        $script:EpsWatchOn = $true
        "watchdog on (no progress for $QuietMinutes min = $(if ($ReportOnly) { "reported; stopped only after $($script:EpsLocalHangHours) h with no progress at all (a hang)" } else { 'this execution ends' }))"
    } catch { "watchdog not started: $($_.Exception.Message)" }
}

function Set-EpsWatchEndMark {
    # 2.1.160: a job without a running run row names its own service run row and the statement that marks it when this watchdog ends the job. Never throws
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [Parameter(Mandatory)][string]$Sql)
    if ($script:EpsWatchOn) { try { [EpsRunWatchdog]::OnHang((Resolve-EpsSqlClientType), $ConnectionString, $Sql, $RunId) } catch { } }
}

function Set-EpsWatchRun {
    # a job that runs side by side with itself (the CA Policy Analyzer) names its own run row
    param([Parameter(Mandatory)][guid]$RunId)
    if ($script:EpsWatchOn) { [EpsRunWatchdog]::Pin($RunId) }
}

function Get-EpsStoppedOutsideText {
    <# PURE. 2.1.160: the words of a run whose process ended in the middle - no end and no error was written (the platform stopped it, or it was killed). The step
       it was in and its last sign of life are facts; the cause is not known here: most often it is memory, and it says "most often". #>
    param([Parameter(Mandatory)][datetime]$StartedUtc, $LastUtc, [string]$Step = '', $Done, $Total, [string]$More = '', [int]$LimitMinutes = 0)   # -LimitMinutes: its OWN watchdog ended it after that long without progress (known, so it is said)
    $f = { param($d) "$(([datetime]$d).ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)) UTC" }
    $cnt = if ($null -ne $Done -and $Done -isnot [DBNull] -and $null -ne $Total -and $Total -isnot [DBNull] -and [int]$Total -gt 0) { " ($([int]$Done) of $([int]$Total))" }
    "$(if ($LimitMinutes) { "ended by its own time limit (no progress for $LimitMinutes minutes)" } else { 'stopped from outside' }) before it was finished$(if ("$Step".Trim()) { ", while it was at: $("$Step".Trim())$cnt" }). It began at $(& $f $StartedUtc)$(if ($LastUtc -and $LastUtc -isnot [DBNull]) { " and gave its last sign at $(& $f $LastUtc)" }). $(if ($LimitMinutes) { 'It waited on one step that did not answer.' } else { 'It left no error, so the cause is not known; most often the memory ran out.' })$(if ($More) { " $More" })"
}

function Get-EpsRunGoneSince {
    # SQL READ. The last sign of a running run whose PROCESS is gone: its watchdog writes a line every minute, so a line older than -Minutes = gone.
    # $null = it still writes, or nothing is known (no log, no right): then nobody says that it was stopped from outside
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$RunId, [datetime]$NowUtc = [datetime]::UtcNow, [int]$Minutes = $script:EpsStallGoneMinutes)
    if (-not $script:EpsStallLastLookSql) { return $null }
    $l = try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ r = $RunId } -Query $script:EpsStallLastLookSql } catch { $null }
    if (-not $l -or $l -is [DBNull]) { return $null }
    if (([datetime]::SpecifyKind($NowUtc, 'Utc') - [datetime]::SpecifyKind([datetime]$l, 'Utc')).TotalMinutes -ge $Minutes) { [datetime]::SpecifyKind([datetime]$l, 'Utc') }
}

function Get-EpsStallVerdict {
    <# PURE. One running run -> @{ Stalled; Reason; AgeMin; UsualMin; Ratio; QuietMin }.
       -Durations: the job's last finished runs' lengths in minutes (the usual = their median, at least 1 min; fewer than 3 =
       no usual, only the progress rule). -ProgressAtUtc: $null = no progress row ever written - STALE-RUN-1 (2.1.89): past
       the stall limit (60 min) such a run is stalled too; -NoProgressGrace keeps the old "length rule only" reading. #>
    param([Parameter(Mandatory)][datetime]$StartedUtc, $ProgressAtUtc, [double[]]$Durations = @(), [datetime]$NowUtc = [datetime]::UtcNow, [switch]$NoProgressGrace)
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    $age = [Math]::Round(($now - [datetime]::SpecifyKind($StartedUtc, 'Utc')).TotalMinutes, 1)
    $quiet = if ($ProgressAtUtc -and $ProgressAtUtc -isnot [DBNull]) { [Math]::Round(($now - [datetime]::SpecifyKind([datetime]$ProgressAtUtc, 'Utc')).TotalMinutes, 1) } else { $null }
    $d = @($Durations | Where-Object { $null -ne $_ } | Sort-Object)
    $usual = if ($d.Count -ge 3) { [Math]::Max(1.0, [double]$d[[int][Math]::Floor(($d.Count - 1) / 2)]) } else { $null }
    $ratio = if ($usual) { [Math]::Round($age / $usual, 2) } else { $null }
    $v = @{ Stalled = $false; Reason = ''; AgeMin = $age; UsualMin = $usual; Ratio = $ratio; QuietMin = $quiet }
    if ($null -ne $quiet -and $quiet -ge $script:EpsStallQuietMinutes) {
        $v.Stalled = $true; $v.Reason = "no progress for $([int]$quiet) min (running $([int]$age) min)"; return $v
    }
    # STALE-RUN-1 (2.1.89, found 2026-12-04: a hung analyzer run whose execution was stopped stayed Running for ever - it never
    # wrote a progress row, so neither rule above ever judged it): every work job's watchdog writes its first progress within
    # its first look (60 s), so a run with NO progress row past the stall limit is not running any more - closed like a stall
    if (-not $NoProgressGrace -and $null -eq $quiet -and $age -ge $script:EpsStallQuietMinutes) {
        $v.Stalled = $true; $v.Reason = "no progress written at all in $([int]$age) min (its execution is gone or never reported) - closed"; return $v
    }
    if ($usual -and $age -gt 2 * $usual -and $age -ge $script:EpsStallMinMinutes -and ($null -eq $quiet -or $quiet -ge $script:EpsStallSlowQuietMinutes)) {
        $v.Stalled = $true
        $v.Reason = "running $([int]$age) min, more than twice its usual $([Math]::Round($usual, 1)) min$(if ($null -ne $quiet) { ", no progress for $([int]$quiet) min" })"
    }
    $v
}

function Get-EpsJobDurations {
    # the job's last 10 finished, completed runs' lengths in minutes (the usual, as the uplink's longRun)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Job)
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $Job } -Query "SELECT TOP 10 DATEDIFF(second, StartedAtUtc, EndedAtUtc) / 60.0 AS M FROM eps.Run WHERE Job = @j AND EndedAtUtc IS NOT NULL AND Status IN ('Succeeded', 'PartlyFailed') ORDER BY StartedAtUtc DESC" | ForEach-Object { [double]$_.M })
}

function Invoke-EpsStallWatch {
    <#
      The tick's side (every engine check). -Start { param($job, $why, $fromRequest, $envs) -> decision } is the tick's own
      start (claims, guards, its queue); -Blocked { param($job) -> $null or why } its guard. Returns the decisions.
      1. a running run judged stalled is MARKED: Failed, "stalled (stopping): <why>" - its watchdog ends the execution
      2. a run marked >= 2 min ago: started once more, unless it stalled before within 24 h, the job may not start now,
         or a person asked for that run (the request must be asked again - its signature is used up)
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow, [Parameter(Mandatory)][scriptblock]$Start, [Parameter(Mandatory)][scriptblock]$Blocked)
    $out = [System.Collections.Generic.List[object]]::new()
    $never = "'" + ($script:EpsStallNeverStop -join "','") + "'"
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT RunId, Job, Mode, StartedAtUtc, ProgressAtUtc, Phase, PhaseDone, PhaseTotal FROM eps.Run WHERE Status = 'Running' AND Job <> 'Tick' AND Job NOT IN ($never)")) {
        # review J S2 (§8.18): a run of a job WITHOUT a run-row watchdog (an undo and a tamper restore run in the configuration job;
        # the jobs with only the local no-progress watchdog) writes no progress row - it is never judged stalled here (its own
        # local watchdog decides), so a long undo is never closed nor its original job started again beside it
        # scoped read F S4 (hard bounds): an undo writes its progress with every line - an undo QUIET for the stall limit has lost
        # its execution: closed Failed (never "stalled (stopping)": its original job is NOT started again), so it never holds
        # that job's overlap guard for 7 days
        if ("$($r.Mode)" -eq 'Undo') {
            $since = if ($r.ProgressAtUtc -and $r.ProgressAtUtc -isnot [DBNull]) { [datetime]$r.ProgressAtUtc } else { [datetime]$r.StartedAtUtc }
            $qm = [int]([datetime]::SpecifyKind($NowUtc, 'Utc') - [datetime]::SpecifyKind($since, 'Utc')).TotalMinutes
            if ($qm -ge $script:EpsStallQuietMinutes) {
                $n = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $r.RunId; h = "the undo's execution ended without finishing (no progress for $qm min) - nothing more is put back; look at its log, then undo again if needed"; t = $NowUtc } `
                    -Query "UPDATE eps.Run SET Status = 'Failed', EndedAtUtc = @t, HeldReason = @h WHERE RunId = @r AND Status = 'Running' AND Mode = 'Undo'"
                if ($n -eq 1) { $out.Add(@{ Job = [string]$r.Job; Action = 'UndoClosed'; Reason = "an undo of $($r.Job) quiet for $qm min - its execution ended without finishing; closed (its job is not started again)" }) }
            }
            continue
        }
        if ("$($r.Job)" -in $script:EpsNoRunRowWatchdogJobs) { continue }
        $v = Get-EpsStallVerdict -StartedUtc $r.StartedAtUtc -ProgressAtUtc $r.ProgressAtUtc -Durations (Get-EpsJobDurations -ConnectionString $ConnectionString -Job $r.Job) -NowUtc $NowUtc
        if (-not $v.Stalled) { continue }
        # 2.1.160: its process is gone = it did not hang, it was stopped from outside - said as it is, with the step it was in
        $gone = Get-EpsRunGoneSince -ConnectionString $ConnectionString -RunId $r.RunId -NowUtc $NowUtc
        $mark = if ($gone) { "stopped from outside (closing): $(Get-EpsStoppedOutsideText -StartedUtc $r.StartedAtUtc -LastUtc $gone -Step "$($r.Phase)" -Done $r.PhaseDone -Total $r.PhaseTotal -More 'What it changed before that stays; the next run checks everything again.')" } else { "stalled (stopping): $($v.Reason)" }
        $n = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $r.RunId; h = $mark; t = $NowUtc } `
            -Query "UPDATE eps.Run SET Status = 'Failed', EndedAtUtc = @t, HeldReason = @h WHERE RunId = @r AND Status = 'Running'"
        if ($n -eq 1) { $out.Add(@{ Job = [string]$r.Job; Action = 'Stalled'; Reason = "$(if ($gone) { 'stopped from outside, its process is gone' } else { $v.Reason }) - marked, its execution ends; started once more in $script:EpsStallRestartAfterMinutes min" }) }
    }
    # 2.1.160: an UPDATE run is never stopped or started again here - but one whose process has been gone for an hour is not running: its row is closed as what it
    # is (before, it stood as running for up to 7 days and was told as a silent run the whole time). The next update run checks every part and goes on
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT RunId, Job, StartedAtUtc, ProgressAtUtc, Phase, PhaseDone, PhaseTotal FROM eps.Run WHERE Status = 'Running' AND Job IN ($never)")) {
        $gone = Get-EpsRunGoneSince -ConnectionString $ConnectionString -RunId $r.RunId -NowUtc $NowUtc -Minutes $script:EpsStallQuietMinutes
        if (-not $gone) { continue }
        $n = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $r.RunId; t = $NowUtc; h = (Get-EpsStoppedOutsideText -StartedUtc $r.StartedAtUtc -LastUtc $gone -Step "$($r.Phase)" -Done $r.PhaseDone -Total $r.PhaseTotal -More 'The next update run checks every part and goes on from there.') } `
            -Query "UPDATE eps.Run SET Status = 'Failed', EndedAtUtc = @t, HeldReason = @h WHERE RunId = @r AND Status = 'Running'"
        if ($n -eq 1) { $out.Add(@{ Job = [string]$r.Job; Action = 'Closed'; Reason = "the $($r.Job) run was stopped from outside: its process is gone" }) }
    }
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ c = $NowUtc.AddMinutes(-$script:EpsStallRestartAfterMinutes) } -Query "SELECT RunId, Job, Scope, HeldReason FROM eps.Run WHERE Status = 'Failed' AND (HeldReason LIKE 'stalled (stopping):%' OR HeldReason LIKE 'stopped from outside (closing):%') AND EndedAtUtc <= @c")) {
        $job = [string]$r.Job
        $outside = "$($r.HeldReason)" -like 'stopped from outside (closing):*'
        $why = ("$($r.HeldReason)" -replace '^(stalled \(stopping\)|stopped from outside \(closing\)):\s*', '')
        # the same job AND the same scope (one CA analyzer monitor is not another's earlier stall)
        $before = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ j = $job; r = $r.RunId; t = $NowUtc.AddHours(-24); sc = "$($r.Scope)" } -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = @j AND RunId <> @r AND (HeldReason LIKE 'stalled%' OR HeldReason LIKE 'stopped from outside%') AND EndedAtUtc > @t AND ISNULL(Scope, N'') = @sc")
        $sc = if ($r.Scope) { try { $r.Scope | ConvertFrom-Json } catch { $null } }
        $not = if ($before) { 'it stopped in the middle before within 24 h - look at its log' }
               elseif ($sc -and $sc.request) { "it was a person's request - ask for it again" }
               elseif ($job -eq 'SignInWatch') { 'the next engine check starts it (every 5 minutes)' }
               else { & $Blocked $job }
        $d = $null
        if (-not $not) {
            $d = & $Start $job "started once more after a run that $(if ($outside) { 'was stopped from outside' } else { "stalled ($why)" })" $false $(if ($sc -and $sc.monitor) { @{ EPS_CA_MONITOR = [string]$sc.monitor } } elseif ($sc -and $sc.daily -eq $true) { @{ EPS_CA_DAILY = '1' } })
            if ($d.Action -ne 'Started') { $not = "the start failed: $($d.Reason)" }
        }
        $text = if ($outside) { "$why $(if ($not) { "Not started again: $not." } else { 'It was started once more.' })" }
                elseif ($not) { "stalled: $why. Stopped; not started again: $not" } else { "stalled: $why. Stopped and started once more." }
        if ($text.Length -gt 1000) { $text = $text.Substring(0, 997) + '...' }
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $r.RunId; h = $text } -Query "UPDATE eps.Run SET HeldReason = @h WHERE RunId = @r AND (HeldReason LIKE 'stalled (stopping):%' OR HeldReason LIKE 'stopped from outside (closing):%')")
        $out.Add(@{ Job = $job; Action = $(if ($not) { 'Stopped' } else { 'Restarted' }); Reason = $text; Execution = $(if ($d) { $d.Execution }) })
    }
    # the run report goes NOW (Invardia's run monitor opens its ticket from it), not at the next 4-hourly cycle: one uplink
    # run, through its own queue, when a stalled run got its outcome in this check
    if (@($out | Where-Object { $_.Action -in 'Restarted', 'Stopped' }).Count -and -not (& $Blocked 'Uplink')) {
        $u = & $Start 'Uplink' 'a stalled run is reported to Invardia now' $false $null
        $out.Add(@{ Job = 'Uplink'; Action = $u.Action; Reason = $(if ($u.Action -eq 'Started') { 'a stalled run is reported to Invardia now' } else { $u.Reason }); Execution = $u.Execution })
    }
    @($out)
}
