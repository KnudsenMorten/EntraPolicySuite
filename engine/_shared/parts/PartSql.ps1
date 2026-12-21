# Parts -> SQL: a worker streams its part into a STAGING table with bulk copies, and one set-based statement brings the whole list into
# the real table - only when every part is done. Loads the rest of this folder.
#
# A staging table belongs to ONE step. It has three columns of its own - RunId NVARCHAR(64), PartNo INT, RowNo BIGINT - and the columns the
# caller maps, with a clustered index that starts with (RunId, PartNo).
# -Connect { <an OPEN connection> }: the caller's sign-in to SQL. The functions dispose it.
# -Columns: [ordered]@{ <column> = @{ From = '<JSON name or a.b.c>'; Type = [guid] } }. Types: string, guid, bool, int, long, double, decimal, datetime.

Set-StrictMode -Off
. (Join-Path $PSScriptRoot 'PartWorker.ps1')

function Get-PartSqlName {
    # PURE. 'schema.Table' or a column as a quoted name; anything else is refused
    param([Parameter(Mandatory)][string]$Name, [switch]$Table)
    if ($Name -notmatch $(if ($Table) { '^[A-Za-z_]\w{0,127}\.[A-Za-z_]\w{0,127}$' } else { '^[A-Za-z_]\w{0,127}$' })) { throw "'$Name' is not a $(if ($Table) { 'table' } else { 'column' }) name" }
    ($Name -split '\.' | ForEach-Object { "[$_]" }) -join '.'
}

function Invoke-PartSqlCommand {
    # One command; the first value of its answer
    param([Parameter(Mandatory)]$Connection, $Transaction, [Parameter(Mandatory)][string]$Sql, [hashtable]$Parameters = @{}, [int]$Timeout = 3600)
    $c = $Connection.CreateCommand()
    try {
        $c.CommandText = $Sql; $c.CommandTimeout = $Timeout; if ($Transaction) { $c.Transaction = $Transaction }
        foreach ($k in $Parameters.Keys) { [void]$c.Parameters.AddWithValue("@$k", $Parameters[$k]) }
        $c.ExecuteScalar()
    } finally { $c.Dispose() }
}

function Lock-PartSql {
    # One at a time for -Name, until the transaction ends
    param([Parameter(Mandatory)]$Connection, [Parameter(Mandatory)]$Transaction, [Parameter(Mandatory)][string]$Name, [int]$Timeout = 3600)
    $r = Invoke-PartSqlCommand -Connection $Connection -Transaction $Transaction -Timeout ($Timeout + 60) -Parameters @{ n = $Name; t = $Timeout * 1000 } -Sql "DECLARE @r INT; EXEC @r = sp_getapplock @Resource = @n, @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = @t; SELECT @r"
    if ([int]$r -lt 0) { throw "$Name is busy in another worker" }
}

function Write-PartStaging {
    <#
      The part of -Context -> the staging table, in ONE transaction: what an earlier try of the same part wrote goes, the rows come in batches.
      A worker that dies leaves nothing half; a part worked on twice is there once. Returns the rows.
    #>
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][scriptblock]$Connect, [Parameter(Mandatory)][string]$StagingTable, [Parameter(Mandatory)][System.Collections.IDictionary]$Columns, [int]$BatchRows = 5000, [int]$Timeout = 3600)
    $pwsT = Get-PartSqlName -Name $StagingTable -Table
    $pwsNames = [string[]]@($Columns.Keys | ForEach-Object { $null = Get-PartSqlName -Name $_; $_ })
    $pwsBatch = [Parts.RowTable]::new('RunId', 'PartNo', 'RowNo', $Context.RunId, $Context.Part, $pwsNames, [string[]]@($pwsNames | ForEach-Object { $Columns[$_].From }), [type[]]@($pwsNames | ForEach-Object { $Columns[$_].Type }))
    $pwsConn = & $Connect
    try {
        $pwsTx = $pwsConn.BeginTransaction()
        try {
            Lock-PartSql -Connection $pwsConn -Transaction $pwsTx -Name "part:${StagingTable}:$($Context.RunId):$($Context.Part)" -Timeout $Timeout
            $null = Invoke-PartSqlCommand -Connection $pwsConn -Transaction $pwsTx -Timeout $Timeout -Parameters @{ r = $Context.RunId; p = $Context.Part } -Sql "DELETE FROM $pwsT WHERE RunId = @r AND PartNo = @p"
            $pwsType = ($pwsConn.GetType().FullName -replace 'SqlConnection$', 'SqlBulkCopy') -as [type]
            $pwsCopy = $pwsType::new($pwsConn, [Enum]::ToObject((($pwsType.FullName + 'Options') -as [type]), 2), $pwsTx)   # 2 = the table's checks hold for a bulk copy too
            $pwsCopy.DestinationTableName = $pwsT; $pwsCopy.BulkCopyTimeout = $Timeout
            foreach ($pwsC in $pwsBatch.Table.Columns) { [void]$pwsCopy.ColumnMappings.Add($pwsC.ColumnName, $pwsC.ColumnName) }
            Read-PartBlocks -Context $Context -OnBlock {
                param($pwsBytes)
                foreach ($pwsLine in [Parts.RowBuffer]::Lines($pwsBytes)) {
                    $Context.RowsRead++; $pwsBatch.Add($pwsLine, $Context.RowsRead)
                    if ($pwsBatch.Table.Rows.Count -ge $BatchRows) { $pwsCopy.WriteToServer($pwsBatch.Table); $pwsBatch.Table.Clear() }
                }
            }
            if ($pwsBatch.Table.Rows.Count) { $pwsCopy.WriteToServer($pwsBatch.Table); $pwsBatch.Table.Clear() }
            $pwsTx.Commit()
        } catch { try { $pwsTx.Rollback() } catch { }; throw }
    } finally { $pwsConn.Dispose(); $pwsBatch.Table.Dispose() }
    $Context.RowsRead
}

function Get-PartMergeSql {
    # PURE. The one batch that brings a staged run (@r) into the real table: changed rows updated, new rows added, with -RemoveMissing the rows
    # that are not in the list removed. A row read twice counts once, the later one wins. Gives the three counts as 'u|i|d'
    param([Parameter(Mandatory)][string]$StagingTable, [Parameter(Mandatory)][string]$TargetTable, [Parameter(Mandatory)][string[]]$Keys, [string[]]$Columns = @(), [switch]$RemoveMissing)
    $s = Get-PartSqlName -Name $StagingTable -Table; $t = Get-PartSqlName -Name $TargetTable -Table
    $k = @($Keys | ForEach-Object { Get-PartSqlName -Name $_ }); $c = @($Columns | Where-Object { $_ -notin $Keys } | ForEach-Object { Get-PartSqlName -Name $_ }); $all = @($k) + @($c)
    $on = (@($k | ForEach-Object { "t.$_ = s.$_" }) -join ' AND ')
    @(
        'SET NOCOUNT ON; SET XACT_ABORT ON; DECLARE @u BIGINT = 0, @i BIGINT = 0, @d BIGINT = 0;'
        "SELECT $($all -join ', ') INTO #part_src FROM (SELECT $($all -join ', '), ROW_NUMBER() OVER (PARTITION BY $($k -join ', ') ORDER BY PartNo DESC, RowNo DESC) AS part_n FROM $s WHERE RunId = @r) x WHERE part_n = 1;"
        "IF EXISTS (SELECT 1 FROM #part_src WHERE $(@($k | ForEach-Object { "$_ IS NULL" }) -join ' OR ')) THROW 50001, 'a staged row has no key', 1;"
        "CREATE UNIQUE CLUSTERED INDEX part_ix ON #part_src ($($k -join ', '));"
        $(if ($c.Count) { "UPDATE t SET $(@($c | ForEach-Object { "$_ = s.$_" }) -join ', ') FROM $t t JOIN #part_src s ON $on WHERE EXISTS (SELECT $(@($c | ForEach-Object { "s.$_" }) -join ', ') EXCEPT SELECT $(@($c | ForEach-Object { "t.$_" }) -join ', ')); SET @u = ROWCOUNT_BIG();" })
        "INSERT INTO $t ($($all -join ', ')) SELECT $(@($all | ForEach-Object { "s.$_" }) -join ', ') FROM #part_src s WHERE NOT EXISTS (SELECT 1 FROM $t t WHERE $on); SET @i = ROWCOUNT_BIG();"
        $(if ($RemoveMissing) { "DELETE t FROM $t t WHERE NOT EXISTS (SELECT 1 FROM #part_src s WHERE $on); SET @d = ROWCOUNT_BIG();" })
        "DROP TABLE #part_src; SELECT CONCAT(@u, '|', @i, '|', @d);"
    ) -join "`n"
}

function Merge-PartStaging {
    <#
      The -Finish of a step. Nothing is written unless EVERY part is done, the run is still the step's current one, and the staging table holds
      exactly the rows that were read - looked at under one lock for the real table, so a late older run can never write over a newer one.
      -RemoveMissing: the real table holds exactly this list, so a row that is not in it goes. Only a complete read gets this far.
      -Batch: the caller's own statement instead of the general one (@r = the run; its answer 'updated|inserted|removed'), under the same checks.
      Returns @{ Updated; Inserted; Removed }.
    #>
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][scriptblock]$Connect, [Parameter(Mandatory)][string]$StagingTable, [Parameter(Mandatory)][string]$TargetTable, [string[]]$Keys = @(), [string[]]$Columns = @(), [switch]$RemoveMissing, [string]$Batch = '', [int]$Timeout = 3600)
    $sql = if ($Batch) { $Batch } else { Get-PartMergeSql -StagingTable $StagingTable -TargetTable $TargetTable -Keys $Keys -Columns $Columns -RemoveMissing:$RemoveMissing }
    $at = Get-PartProgress -Account $Context.Account -Step $Context.Step -RunId $Context.RunId
    if ($at.State -ne 'succeeded') { throw "nothing is written: $($at.Text)" }
    $conn = & $Connect
    try {
        $tx = $conn.BeginTransaction()
        try {
            Lock-PartSql -Connection $conn -Transaction $tx -Name "merge:$TargetTable" -Timeout $Timeout
            $st = Get-PartRunState -Account $Context.Account -Step $Context.Step -RunId $Context.RunId
            if ($st -ne 'current') { throw "nothing is written: the run is $st" }
            $n = [long](Invoke-PartSqlCommand -Connection $conn -Transaction $tx -Timeout $Timeout -Parameters @{ r = $Context.RunId } -Sql "SELECT COUNT_BIG(*) FROM $(Get-PartSqlName -Name $StagingTable -Table) WHERE RunId = @r")
            if ($n -ne $at.Rows) { throw "nothing is written: $n of $($at.Rows) rows are in the staging table" }
            $c = "$(Invoke-PartSqlCommand -Connection $conn -Transaction $tx -Timeout $Timeout -Parameters @{ r = $Context.RunId } -Sql $sql)" -split '\|'
            $tx.Commit()
        } catch { try { $tx.Rollback() } catch { }; throw }
    } finally { $conn.Dispose() }
    [ordered]@{ Updated = [long]$c[0]; Inserted = [long]$c[1]; Removed = [long]$c[2] }
}

function Clear-PartStaging {
    # The -Cleanup of a step: the staged rows of this run go, and those an older run left, in slices. Returns the rows deleted.
    # The runs are listed BEFORE the current run is read: a run that started meanwhile is then the current one, or is not in the list
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][scriptblock]$Connect, [Parameter(Mandatory)][string]$StagingTable, [int]$SliceRows = 50000, [int]$Timeout = 3600)
    $t = Get-PartSqlName -Name $StagingTable -Table; $sum = 0L
    $conn = & $Connect
    try {
        $ids = "$(Invoke-PartSqlCommand -Connection $conn -Timeout $Timeout -Sql "SELECT STRING_AGG(CONVERT(NVARCHAR(MAX), RunId), '|') FROM (SELECT DISTINCT RunId FROM $t) x")" -split '\|' | Where-Object { $_ }
        $cur = "$((ConvertFrom-PartJson (Read-PartText -Account $Context.Account -Path (Get-PartPath -Step $Context.Step -Kind current))).RunId)"
        foreach ($id in $ids) {
            if ($id -ceq $cur -and $id -cne $Context.RunId) { continue }
            do {
                $n = [long](Invoke-PartSqlCommand -Connection $conn -Timeout $Timeout -Parameters @{ r = $id; n = $SliceRows } -Sql "SET NOCOUNT ON; DELETE TOP (@n) FROM $t WHERE RunId = @r; SELECT ROWCOUNT_BIG()")
                $sum += $n
            } while ($n -gt 0)
        }
    } finally { $conn.Dispose() }
    $sum
}
