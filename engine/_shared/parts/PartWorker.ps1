# The WORKER of work done in parts: takes one message, holds it with a heartbeat, works on that one part, marks it, and the worker that
# marks the last part finishes the step. Started by the queue, so more work = more workers.
#
# What gives the same result however often a message comes or wherever a worker dies:
#   - the work on a part replaces what an earlier try of that part wrote (PartSql.ps1: in one transaction)
#   - the order is: work -> done marker -> finish the step if it was the last part -> delete the message. Dying anywhere in it brings the
#     message back, and the next worker goes on from what is marked
#   - only the step's current run counts (PartCore.ps1). A message of any other run is dropped

Set-StrictMode -Off
. (Join-Path $PSScriptRoot 'PartCore.ps1')
$script:PartStorageFile = Join-Path $PSScriptRoot 'PartStorage.ps1'

# ---- the hold: short, and renewed while the worker lives ---------------------------------------------------------------
$script:PartBeatLoop = @'
param($b)
try { $key = @($b.Libraries) -join '|'; if ($global:PartBeatLoaded -cne $key) { foreach ($f in @($b.Libraries)) { . $f }; $global:PartBeatLoaded = $key }; $acc = @{} + $b.Account; $acc.Token = [scriptblock]::Create([string]$b.TokenText) }
catch { $b.LastError = "the heartbeat could not load its code: $($_.Exception.Message)"; $b.Ready.Set(); return }
$first = $true
while ($first -or -not $b.Wake.Wait([int]$b.BeatMs)) {
    $r = Update-PartMessage -Account $acc -Id $b.Id -PopReceipt $b.PopReceipt -Text $b.Text -Seconds $b.LeaseSeconds
    if ($r.Ok) { $b.PopReceipt = $r.PopReceipt; $b.Renewals = [int]$b.Renewals + 1 }
    elseif ($r.Lost) { $b.Lost = $true; $b.LastError = $r.Why; $b.Ready.Set(); return }
    else { $b.Failures = [int]$b.Failures + 1; $b.LastError = $r.Why }
    if ($first) { $first = $false; $b.Ready.Set() }
}
'@

function Start-PartBeat {
    <#
      Keeps this worker's hold on a message: a second thread renews it every -BeatMs, whatever the worker's own thread does. The first
      renewal is made at once and waited for. Returns the beat (PopReceipt = the newest receipt, Lost, Renewals, LastError). A beat whose
      first renewal did not work is ended and has Renewals 0: the caller holds the message with one long lease instead.
    #>
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)]$Message, [int]$LeaseSeconds = 600, [int]$BeatMs = 120000, [int]$ReadySeconds = 90)
    $data = @{}; foreach ($k in 'Account', 'Container', 'Queue', 'Blob', 'QueueHost') { $data[$k] = $Account[$k] }
    $b = [hashtable]::Synchronized(@{ Account = $data; TokenText = $Account.Token.ToString(); Libraries = @($script:PartStorageFile) + @($Account.Libraries); Id = $Message.Id; PopReceipt = $Message.PopReceipt; Text = $Message.Text
        LeaseSeconds = $LeaseSeconds; BeatMs = [math]::Max(1, $BeatMs); Lost = $false; Renewals = 0; Failures = 0; LastError = ''
        Wake = [System.Threading.ManualResetEventSlim]::new($false); Ready = [System.Threading.ManualResetEventSlim]::new($false) })
    # one runspace for all heartbeats of this process, one after another: a new one each time is not given back in full. Busy = one more, for this beat only
    if (-not $script:PartBeatSpace -or "$($script:PartBeatSpace.RunspaceStateInfo.State)" -ne 'Opened') { $script:PartBeatSpace = [runspacefactory]::CreateRunspace(); $script:PartBeatSpace.Open() }
    $b.PowerShell = [powershell]::Create()
    if ("$($script:PartBeatSpace.RunspaceAvailability)" -eq 'Available') { $b.PowerShell.Runspace = $script:PartBeatSpace }
    $null = $b.PowerShell.AddScript($script:PartBeatLoop).AddArgument($b); $b.Handle = $b.PowerShell.BeginInvoke()
    if (-not $b.Ready.Wait($ReadySeconds * 1000)) { $b.LastError = "no answer within $ReadySeconds s" }
    if (-not $b.Lost -and -not $b.Renewals) { Stop-PartBeat -Beat $b }
    $b
}

function Stop-PartBeat {
    # Ends the heartbeat and waits for a renewal under way, so its receipt is the newest one. May be called twice
    param($Beat, [int]$WaitSeconds = 75)
    if (-not $Beat -or -not $Beat.PowerShell) { return }
    $Beat.Wake.Set()
    if ($Beat.Handle.AsyncWaitHandle.WaitOne($WaitSeconds * 1000)) { $Beat.PowerShell.Dispose() } else { $script:PartBeatSpace = $null }
    $Beat.PowerShell = $null
}

# ---- reading a part -----------------------------------------------------------------------------------------------------
function Read-PartBlocks {
    <#
      Hands the blocks of this worker's part to -OnBlock, one at a time: [Parts.RowBuffer]::Lines($block) gives its lines. Only one block is
      in memory. -OnBlock adds the rows it took to $Context.RowsRead; a part read short throws, also one this worker no longer holds.
      (The names in here start with prb: the block sees them.)
    #>
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][scriptblock]$OnBlock)
    $prbPath = Get-PartPath -Step $Context.Step -RunId $Context.RunId -Kind data -Part $Context.Part
    $Context.RowsRead = 0L; $prbAt = 0L
    foreach ($prbSize in @(Get-PartBlockSizes -Account $Context.Account -Path $prbPath)) {
        if ($Context.Beat -and $Context.Beat.Lost) { throw 'another worker holds this part now' }
        $prbBytes = Read-PartRange -Account $Context.Account -Path $prbPath -Offset $prbAt -Length $prbSize; $prbAt += $prbSize
        $null = & $OnBlock $prbBytes
        if ($Context.OnProgress) { $null = & $Context.OnProgress }
    }
    if ($Context.RowsRead -ne $Context.Rows) { throw "$($Context.RowsRead) of $($Context.Rows) rows of the part were read" }
    $Context.ReadAll = $true
}

function Read-PartRows {
    # Hands the rows of the part to -OnRow, one at a time (an object). Nothing is kept
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][scriptblock]$OnRow)
    $prrCall = $OnRow
    Read-PartBlocks -Context $Context -OnBlock { param($prrBytes) foreach ($prrLine in [Parts.RowBuffer]::Lines($prrBytes)) { $null = & $prrCall (ConvertFrom-Json -InputObject $prrLine); $Context.RowsRead++ } }
}

# ---- the worker -----------------------------------------------------------------------------------------------------------
function Complete-PartStep {
    <#
      After a part is marked: when every part is marked, the step ends. Every part done = -Finish runs (it must give the same result when it
      runs twice) and finish.json says done. A part failed = -Finish does NOT run, finish.json says failed and names the parts.
      Then the rows are deleted and -Cleanup runs. Returns not-last | finished | failed.
    #>
    param([Parameter(Mandatory)]$Context, [scriptblock]$Finish, [scriptblock]$Cleanup)
    $pcsAt = Get-PartProgress -Account $Context.Account -Step $Context.Step -RunId $Context.RunId
    if ($pcsAt.State -in 'running', 'waiting') { return 'not-last' }
    if (-not $pcsAt.Ended) {
        $pcsPath = Get-PartPath -Step $Context.Step -RunId $Context.RunId -Kind finish
        if ($pcsAt.State -eq 'succeeded') {
            $pcsResult = if ($Finish) { & $Finish $Context }
            Write-PartMarker -Account $Context.Account -Path $pcsPath -Marker (New-PartMarker -State done -Rows $pcsAt.Rows -Worker $Context.Worker -Result $pcsResult)
        } else {
            Write-PartMarker -Account $Context.Account -Path $pcsPath -Marker (New-PartMarker -State failed -Rows $pcsAt.Rows -Reason $pcsAt.Text -Worker $Context.Worker)
        }
    }
    Clear-PartStep -Context $Context -Cleanup $Cleanup
    if ($pcsAt.State -eq 'succeeded') { 'finished' } else { 'failed' }
}

function Clear-PartStep {
    # The step ended: its rows go. A failure here changes nothing about the step: the next run deletes what is left
    param([Parameter(Mandatory)]$Context, [scriptblock]$Cleanup)
    try { $null = Remove-PartRun -Account $Context.Account -Step $Context.Step -RunId $Context.RunId -DataOnly; if ($Cleanup) { $null = & $Cleanup $Context } }
    catch { Write-Warning "$($Context.Step): the rows of the ended step could not all be deleted ($($_.Exception.Message)) - the next run deletes them" }
}

function Invoke-PartWorker {
    <#
      One message, one part. -Work { param($Context) } works on the part (Read-PartRows, or Write-PartStaging in PartSql.ps1) and must read
      all of it; $Context = Account, Step, RunId, Part, Parts, Rows, Worker. -Finish and -Cleanup: see Complete-PartStep.
      The blocks see the names of this function's parameters ($Account, $Step, $Worker ...) before the caller's own variables: name yours otherwise.
      A try that fails gives the part back at once (a few seconds later each time); after -MaxTries the part ends as failed with the last reason.
      Returns @{ State; RunId; Part; Rows; Step; Text }, State:
        empty     no message                      dropped   not a message of the step's current run
        done      the part is marked done         failed    the part is marked failed
        retry     this try failed, it comes back  lost      another worker has the part
      and Step = not-last | finished | failed | '' (what happened to the step as a whole).
    #>
    param([Parameter(Mandatory)]$Account, [Parameter(Mandatory)][string]$Step, [Parameter(Mandatory)][scriptblock]$Work, [scriptblock]$Finish, [scriptblock]$Cleanup, [scriptblock]$OnProgress,
          [int]$MaxTries = 5, [int]$LeaseSeconds = 600, [int]$BeatMs = 120000, [int]$RetrySeconds = 10, [string]$Worker = [Environment]::MachineName)
    $pwo = [ordered]@{ State = 'empty'; RunId = ''; Part = -1; Rows = 0L; Step = ''; Text = 'the queue is empty' }
    $pwMsg = Receive-PartMessage -Account $Account -Seconds $LeaseSeconds
    if (-not $pwMsg) { return [pscustomobject]$pwo }
    $pwDrop = {
        param($why) $null = Remove-PartMessage -Account $Account -Id $pwMsg.Id -PopReceipt $pwMsg.PopReceipt
        $pwo.State = 'dropped'; $pwo.Text = $why; [pscustomobject]$pwo
    }
    $pwJob = try { ConvertFrom-PartJson $pwMsg.Text } catch { $null }
    $pwNo = 0
    if (-not $pwJob -or $pwJob.Engine -cne $Step -or "$($pwJob.RunId)" -notmatch '^[A-Za-z0-9-]{8,64}$' -or -not [int]::TryParse("$($pwJob.ShardIndex)", [ref]$pwNo) -or $pwNo -lt 0) { return (& $pwDrop "not a message of the step $Step") }
    $pwo.RunId = [string]$pwJob.RunId; $pwo.Part = $pwNo; $pwo.Rows = [long]$pwJob.Rows
    $pwMark = Get-PartPath -Step $Step -RunId $pwo.RunId -Kind marker -Part $pwNo; $pwTry = Get-PartPath -Step $Step -RunId $pwo.RunId -Kind try -Part $pwNo
    $pwBeat = $null; $pwStage = 'part'
    $pwCtx = @{ Account = $Account; Step = $Step; RunId = $pwo.RunId; Part = $pwNo; Parts = [int]$pwJob.ShardCount; Rows = $pwo.Rows; RowsRead = 0L; ReadAll = $false; CollectionTime = $pwJob.CollectionTime; Worker = $Worker; Beat = $null; OnProgress = $OnProgress }
    try {
        $pwState = Get-PartRunState -Account $Account -Step $Step -RunId $pwo.RunId
        if ($pwState -ne 'current') {
            # a worker that died right after the step ended may have left its rows
            if ($pwState -eq 'finished') { Clear-PartStep -Context $pwCtx -Cleanup $Cleanup }
            return (& $pwDrop "the run is $pwState")
        }
        $pwBeat = Start-PartBeat -Account $Account -Message $pwMsg -LeaseSeconds $LeaseSeconds -BeatMs $BeatMs; $pwCtx.Beat = $pwBeat
        if (-not $pwBeat.Lost -and -not $pwBeat.Renewals) {
            # no heartbeat: one long hold, 2 hours 5 minutes. When that does not work either, a second worker may take the part as well: same result
            $pwLong = Update-PartMessage -Account $Account -Id $pwMsg.Id -PopReceipt $pwBeat.PopReceipt -Text $pwMsg.Text -Seconds 7500
            $pwBeat.PopReceipt = $pwLong.PopReceipt; $pwBeat.Lost = $pwLong.Lost
            Write-Warning "${Step}: the hold on part $($pwNo + 1) is not renewed ($($pwBeat.LastError)) - $(if ($pwLong.Ok) { 'held once for 125 minutes' } else { 'another worker may take it too; the result is the same' })"
        }
        if ($pwBeat.Lost) { $pwo.State = 'lost'; $pwo.Text = 'another worker took the part'; return [pscustomobject]$pwo }
        $pwSeen = ConvertFrom-PartJson (Read-PartText -Account $Account -Path $pwMark)
        if ($pwSeen) {
            $pwo.State = [string]$pwSeen.State; $pwo.Text = 'the part was marked before'
            if ($pwMsg.DequeueCount -gt 2 * $MaxTries) { $pwStage = 'step'; throw 'the workers that tried to finish the step ended without a word' }
        } elseif ($pwMsg.DequeueCount -gt $MaxTries) {
            # every try before ended without a word (a worker that died): the last known reason is told
            $pwLast = ConvertFrom-PartJson (Read-PartText -Account $Account -Path $pwTry)
            $pwo.State = 'failed'; $pwo.Text = "handed out $($pwMsg.DequeueCount) times without an end$(if ($pwLast) { "; the last reason: $($pwLast.Reason)" })"
            Write-PartMarker -Account $Account -Path $pwMark -Marker (New-PartMarker -Part $pwNo -State failed -Reason $pwo.Text -Worker $Worker)
        } else {
            $null = & $Work $pwCtx
            if (-not $pwCtx.ReadAll) { throw 'the work on the part ended before all its rows were read' }
            if ($pwBeat.Lost) { $pwo.State = 'lost'; $pwo.Text = 'another worker took the part'; return [pscustomobject]$pwo }
            Write-PartMarker -Account $Account -Path $pwMark -Marker (New-PartMarker -Part $pwNo -State done -Rows $pwo.Rows -Worker $Worker)
            $pwo.State = 'done'; $pwo.Text = "$($pwo.Rows) rows"
        }
        $pwStage = 'step'
        $pwo.Step = Complete-PartStep -Context $pwCtx -Finish $Finish -Cleanup $Cleanup
        Stop-PartBeat -Beat $pwBeat
        $null = Remove-PartMessage -Account $Account -Id $pwMsg.Id -PopReceipt $pwBeat.PopReceipt
        [pscustomobject]$pwo
    } catch {
        $pwWhy = [string]$_.Exception.Message
        Stop-PartBeat -Beat $pwBeat
        $pwRcpt = if ($pwBeat) { $pwBeat.PopReceipt } else { $pwMsg.PopReceipt }
        if ($pwBeat -and $pwBeat.Lost) { $pwo.State = 'lost'; $pwo.Text = $pwWhy; return [pscustomobject]$pwo }
        $pwo.State = 'retry'; $pwo.Text = $pwWhy
        if ($pwMsg.DequeueCount -ge $MaxTries) {
            try {
                if ($pwStage -eq 'part') {
                    Write-PartMarker -Account $Account -Path $pwMark -Marker (New-PartMarker -Part $pwNo -State failed -Reason $pwWhy -Worker $Worker)
                    $pwo.Step = Complete-PartStep -Context $pwCtx -Finish $Finish -Cleanup $Cleanup
                } elseif ((Get-PartRunState -Account $Account -Step $Step -RunId $pwo.RunId) -eq 'current') {
                    Write-PartMarker -Account $Account -Path (Get-PartPath -Step $Step -RunId $pwo.RunId -Kind finish) -Marker (New-PartMarker -State failed -Reason "the step could not be finished: $pwWhy" -Worker $Worker)
                    $pwo.Step = 'failed'; Clear-PartStep -Context $pwCtx -Cleanup $Cleanup
                }
                $pwo.State = 'failed'
                $null = Remove-PartMessage -Account $Account -Id $pwMsg.Id -PopReceipt $pwRcpt
                return [pscustomobject]$pwo
            } catch { $pwo.State = 'retry'; $pwo.Text = "$pwWhy; and its end could not be written: $($_.Exception.Message)" }
        }
        try { Write-PartText -Account $Account -Path $pwTry -Text (ConvertTo-PartJson ([ordered]@{ Part = $pwNo; Try = $pwMsg.DequeueCount; Reason = $pwWhy; AtUtc = [datetime]::UtcNow.ToString('o') })) } catch { }
        $null = Update-PartMessage -Account $Account -Id $pwMsg.Id -PopReceipt $pwRcpt -Text $pwMsg.Text -Seconds ($RetrySeconds * $pwMsg.DequeueCount)
        [pscustomobject]$pwo
    } finally { Stop-PartBeat -Beat $pwBeat }
}
