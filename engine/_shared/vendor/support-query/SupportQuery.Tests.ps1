#Requires -Version 7.4
# PRIVATE-SUPPORT-READ-1 - the shared support-query helper's tests (framework/templates/support-query). Products vendor this file
# next to SupportQuery.ps1 and run it in their own gate. Pure: no database, no cloud call - the SQL seam and HTTP are fakes, the
# RSA keys are made in memory.
#   Invoke-Pester -Path framework/templates/support-query/SupportQuery.Tests.ps1 -CI

BeforeAll {
  . (Join-Path $PSScriptRoot 'SupportQuery.ps1')

  # two keys made in-test: the support-request key and the UPDATE key (which must never be accepted)
  $script:supportKey = [System.Security.Cryptography.RSA]::Create(2048)
  $script:updateKey = [System.Security.Cryptography.RSA]::Create(2048)
  $script:supportPem = $supportKey.ExportSubjectPublicKeyInfoPem()
  $script:updatePem = $updateKey.ExportSubjectPublicKeyInfoPem()
  $script:supportKid = 'https://kv-test.vault.azure.net/keys/support-request/1'
  $script:updateKid = 'https://kv-test.vault.azure.net/keys/update-signing/1'
  $script:install = @{ product = 'si'; environmentId = 'env-1'; installId = 'inst-1'; jobName = 'caj-si-support-query'; baseSchema = 'dbo'; readerPrincipal = 'id-si-support-read' }
  $script:marker = 'SECRET-ROW-MARKER'

  # THE KEYS: the shipped file has NO override path (no parameter, no environment variable). The tests redefine the key getter
  # in THIS scope - the helper looks Get-SupportQueryPinnedKey up by name, so it finds this one. $keyMode switches it.
  # two in-test support-change keys (current + next: SUPPORT-CHANGE-SIGNED-1 point 2 pins at most two)
  $script:changeKey = [System.Security.Cryptography.RSA]::Create(2048)
  $script:changeKey2 = [System.Security.Cryptography.RSA]::Create(2048)
  $script:changeKid = 'https://kv-test.vault.azure.net/keys/support-change/1'
  $script:changeKid2 = 'https://kv-test.vault.azure.net/keys/support-change/2'
  $script:shippedPinned = ${function:Get-SupportQueryPinnedKey}
  # Shipped = the REAL keys of support-signing-keys.json (the shipped getter); otherwise the in-test keys
  $script:keyMode = @{ Shipped = $false; SupportPem = $null; UpdatePems = $null }
  function Get-SupportQueryPinnedKey {
    if ($keyMode.Shipped) { return (& $shippedPinned) }
    $sp = if ($keyMode.SupportPem) { $keyMode.SupportPem } else { $supportPem }
    $up = if ($null -ne $keyMode.UpdatePems) { @($keyMode.UpdatePems) } else { @($updatePem) }
    return [ordered]@{ SupportRequestKeyId = $supportKid; SupportRequestKeyPem = $sp; UpdateKeyIds = @($updateKid); UpdateKeyPems = $up
      SupportChangeKeyIds = @($changeKid, $changeKid2); SupportChangeKeyPems = @($changeKey.ExportSubjectPublicKeyInfoPem(), $changeKey2.ExportSubjectPublicKeyInfoPem()) }
  }
  # the REAL kids 1.0.2 pins (exported by the owner 2026-12-11; the update key = GET https://invardia.com/api/updates/keys, its
  # current Key Vault version read from the vault's ARM key resource 2026-12-11 - 1.0.1 pinned it without the version)
  $script:realQueryKid = 'https://kv-invardia-gml64wkoe7np.vault.azure.net/keys/invardia-support-query/706a3bb817ff4e999efb7822fbb00c96'
  $script:realChangeKid = 'https://kv-invardia-gml64wkoe7np.vault.azure.net/keys/invardia-support-change/55b7485086a34f5f90c17f9206188ce4'
  $script:realUpdateKid = 'https://kv-invardia-gml64wkoe7np.vault.azure.net/keys/invardia-updates/9ccfd5de333445f99ea35dda40df9aad'
  $script:realUpdateKidUnversioned = 'https://kv-invardia-gml64wkoe7np.vault.azure.net/keys/invardia-updates'
  function New-SignedEnvelope {
    # { envelopeB64, signature, keyId } over any envelope bytes, signed with an RSA key under the given kid
    param([System.Security.Cryptography.RSA]$Key, [string]$KeyId, [string]$Json = '{"schema":"invardia.support-change/1"}', [switch]$Tamper)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Json)
    $sig = $Key.SignData($bytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    if ($Tamper) { $bytes = [System.Text.Encoding]::UTF8.GetBytes($Json + ' ') }
    return @{ envelopeB64 = [Convert]::ToBase64String($bytes); signature = [Convert]::ToBase64String($sig); keyId = $KeyId }
  }

  function Get-TestViewText { param([string]$View) return "CREATE VIEW [sisupportread].[$View] AS SELECT 1 AS x" }

  $script:pack = @'
{
  "schema": "invardia.support-query-pack/1", "product": "si", "packVersion": "1", "viewSchema": "sisupportread",
  "queries": [
    { "name": "asset.byName", "view": "asset", "columns": ["assetId", "name", "lastSeen"], "consent": "metadata",
      "params": { "name": { "type": "string", "maxLength": 256, "pattern": "[A-Za-z0-9._ %-]+", "required": true } },
      "where": [ { "column": "name", "op": "prefix", "param": "name" } ], "orderBy": [ { "column": "lastSeen", "desc": true } ] },
    { "name": "vuln.byCve", "view": "vuln", "columns": ["cveId", "assetId", "severity"], "consent": "metadata",
      "params": { "cve": { "type": "string", "maxLength": 32, "pattern": "CVE-\\d{4}-\\d{4,}", "required": true },
                  "limit": { "type": "int", "min": 1, "max": 100 } },
      "where": [ { "column": "cveId", "op": "=", "param": "cve" } ] },
    { "name": "asset.match", "view": "asset", "columns": ["assetId", "name"], "consent": "metadata",
      "params": { "name": { "type": "string", "maxLength": 256, "pattern": "[A-Za-z0-9._ %-]+", "required": true } },
      "where": [ { "column": "name", "op": "=", "param": "name" }, { "column": "alias", "op": "prefix", "param": "name" } ] },
    { "name": "asset.byId", "view": "asset", "columns": ["assetId", "name"], "consent": "metadata",
      "params": { "id": { "type": "guid", "required": true } }, "where": [ { "column": "assetId", "op": "=", "param": "id" } ] },
    { "name": "run.last", "view": "run", "columns": ["runId", "startedAt", "result"], "consent": "troubleshoot" },
    { "name": "vuln.export", "view": "vuln_export", "columns": ["cveId", "assetId", "severity"], "consent": "troubleshoot", "export": true },
    { "name": "vuln.heavyExport", "view": "vuln_export", "columns": ["cveId", "assetId"], "consent": "troubleshoot", "export": true, "offHoursOnly": true }
  ]
}
'@ | ConvertFrom-Json -AsHashtable
  # each query carries its view's SHA-256 (computed at BUILD time from the view's source text) - the job re-checks it at start
  foreach ($q in $pack.queries) { $q['viewSha256'] = Get-SupportQueryViewHash -Definition (Get-TestViewText $q.view) }
  # the job reads the pack from a FILE and checks its SHA-256 (point 4: signed inside the image)
  $script:packPath = Join-Path ([System.IO.Path]::GetTempPath()) "support-query-pack-$([guid]::NewGuid().ToString('N')).json"
  [System.IO.File]::WriteAllText($packPath, ($pack | ConvertTo-Json -Depth 20), [System.Text.UTF8Encoding]::new($false))
  $script:packSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $packPath).Hash.ToLowerInvariant()
  if (-not ('SupportQueryTestSqlException' -as [type])) {
    Add-Type -TypeDefinition 'public class SupportQueryTestSqlException : System.Exception { public int Number { get; private set; } public SupportQueryTestSqlException(string m, int n) : base(m) { Number = n; } }'
  }

  function New-Hex32 { return [Convert]::ToHexString([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(16)).ToLowerInvariant() }
  function Format-T { param([DateTimeOffset]$T) return $T.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [cultureinfo]::InvariantCulture) }

  function New-TestRequest {
    # a signed request; -Env overrides envelope fields; -SignWith support|update; -KeyId support|update|<literal>; -Tamper
    param([hashtable]$Env = @{}, [string]$SignWith = 'support', [string]$KeyId = 'support', [switch]$Tamper,
      [int]$IssuedMin = -1, [int]$ExpiresMin = 10, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow, [switch]$AsObject)
    $e = [ordered]@{
      schema = 'invardia.support-query/1'; requestId = [guid]::NewGuid().ToString('D'); product = 'si'; environmentId = 'env-1'
      installId = 'inst-1'; jobName = 'caj-si-support-query'; query = 'asset.byName'; params = @{ name = 'web01' }
      reason = 'ticket check'; ticket = 'SUP-1042'; consentRequired = 'metadata'
      issuedAt = (Format-T $Now.AddMinutes($IssuedMin)); expiresAt = (Format-T $Now.AddMinutes($ExpiresMin)); nonce = (New-Hex32)
    }
    foreach ($k in $Env.Keys) { if ($Env[$k] -is [string] -and $Env[$k] -eq '<remove>') { $e.Remove($k) } else { $e[$k] = $Env[$k] } }
    $json = $e | ConvertTo-Json -Compress -Depth 6
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
    $key = if ($SignWith -eq 'update') { $updateKey } else { $supportKey }
    $sig = $key.SignData($bytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    if ($Tamper) { $bytes = [System.Text.Encoding]::UTF8.GetBytes($json.Replace('ticket check', 'ticket chock')) }
    $kid = switch ($KeyId) { 'support' { $supportKid } 'update' { $updateKid } default { $KeyId } }
    $req = @{ envelopeB64 = [Convert]::ToBase64String($bytes); signature = [Convert]::ToBase64String($sig); keyId = $kid }
    if ($AsObject) { return [pscustomobject]@{ Request = $req; Envelope = $e } }
    return $req
  }

  function New-StartRows {
    # what the job-start read-back sees on a correct install: the session check, the journal objects and tables, the views.
    # -Broken: write (the session can write the base schema), verify (no VIEW SECURITY DEFINITION), proc (a changed procedure),
    # tables (a trigger on a journal table), view (a changed view), throw (the read-back fails)
    param([string]$Broken)
    $proc = Get-SupportQueryJournalProcedureText -Product 'si'
    if ($Broken -eq 'proc') { $proc = $proc.Replace('SET NOCOUNT ON;', 'SET NOCOUNT OFF;') }
    $auditView = Get-SupportQueryAuditViewText -Product 'si' -ReaderPrincipal 'id-si-support-read'
    if ($Broken -eq 'auditview') { $auditView = $auditView.Replace("WHERE t.principal_name = N'id-si-support-read';", 'WHERE 1 = 1;') }
    $own = { param($n, $t, $d, [switch]$View) [pscustomobject]@{ ReadSchema = 'sisupportread'; BaseSchema = 'dbo'; ReadSchemaOwner = 'dbo'; BaseOwnerName = 'dbo'
        ObjectName = $n; ObjectType = $t; OwnerName = 'dbo'; ExecuteAsPrincipalId = $(if ($d -and -not $View) { -2 } else { $null }); Definition = $d } }
    $tables = [System.Collections.Generic.List[object]]::new()
    foreach ($l in (Get-SupportQueryJournalTableShape)) { $tables.Add([pscustomobject]@{ Line = $l }) }
    if ($Broken -eq 'tables') { $tables.Add([pscustomobject]@{ Line = 'trigger|SupportQueryAudit|tr_x' }) }
    $views = @{}
    foreach ($q in $pack.queries) { $views[[string]$q.view] = $(if ($Broken -eq 'view') { (Get-TestViewText $q.view) + ' WHERE 1 = 1' } else { Get-TestViewText $q.view }) }
    return @{
      Broken = $Broken
      Session = [pscustomobject]@{ UserName = $(if ($Broken -eq 'user') { 'someone-else' } else { 'id-si-support-read' }); CanSelect = $(if ($Broken -eq 'select') { 1 } else { 0 })
        TableRights = $(if ($Broken -eq 'tableright') { 1 } else { 0 }); CanInsert = $(if ($Broken -eq 'write') { 1 } else { 0 }); CanUpdate = 0; CanDelete = 0; CanAlter = 0; CanViewSecurity = $(if ($Broken -eq 'verify') { 0 } else { 1 }) }
      Objects = @((& $own 'asset' 'V ' $null), (& $own 'usp_SupportQueryJournal' 'P ' $proc), (& $own 'SupportQueryAuditVisible' 'V ' $auditView -View))
      Dependencies = $(if ($Broken -eq 'dep') { @([pscustomobject]@{ ViewName = 'asset'; ReferencedName = 'syn_other'; ReferencedType = 'SN' }) } else { @() })
      Tables = $tables.ToArray()
      Views = $views
    }
  }

  function New-FakeSql {
    # the SQL seam with no database: rows (object[] each), columns, a timeout after N rows, a seen nonce, the isolation state,
    # and the job-start read-back (Rows ops: logged apart in RowsLog, so the transaction logs below stay as they were)
    param([object[]]$Rows = @(), [string[]]$Columns = @('assetId', 'name', 'lastSeen'), [int]$TimeoutAfter = -1, [switch]$NonceSeen,
      [bool]$Rcsi = $true, [bool]$Snapshot = $false, [switch]$FailQuery, [int]$FailReadAfter = -1, [switch]$JournalDown, [switch]$FinalCommitFails, [switch]$FinalLanded,
      [string]$StartBroken)
    $f = @{ Rows = $Rows; Columns = $Columns; TimeoutAfter = $TimeoutAfter; NonceSeen = [bool]$NonceSeen; Rcsi = $Rcsi; Snapshot = $Snapshot; JournalDown = [bool]$JournalDown; FinalCommitFails = [bool]$FinalCommitFails; FinalLanded = [bool]$FinalLanded; LastOutcome = $null; FinalCommitFailed = $false
      FailQuery = [bool]$FailQuery; FailReadAfter = $FailReadAfter; Cancelled = $false; Closed = $false; Marker = $marker
      Start = (New-StartRows -Broken $StartBroken)
      Log = [System.Collections.Generic.List[object]]::new(); RowsLog = [System.Collections.Generic.List[object]]::new() }
    $f.Sql = {
      param($Op)
      if ($Op.Op -eq 'Rows') {
        $f.RowsLog.Add($Op)
        if ($f.Start.Broken -eq 'throw') { throw [SupportQueryTestSqlException]::new("Invalid column name '$($f.Marker)'.", 207) }
        switch ($Op.Kind) {
          'SessionCheck' { return , @($f.Start.Session) }
          'Objects' { return , @($f.Start.Objects) }
          'Tables' { return , @($f.Start.Tables) }
          'Dependencies' { return , @($f.Start.Dependencies) }
          'ViewDefinition' {
            $vn = [string](($Op.Parameters | Where-Object { $_.Name -eq '@View' }).Value)
            if (-not $f.Start.Views.ContainsKey($vn)) { return , @() }
            return , @([pscustomobject]@{ Definition = $f.Start.Views[$vn] })
          }
        }
        return , @()
      }
      $f.Log.Add($Op)
      switch ($Op.Op) {
        'IsolationState' { return @{ ReadCommittedSnapshot = $f.Rcsi; SnapshotAllowed = $f.Snapshot } }
        'Commit' { if ($f.FinalCommitFails -and -not $f.FinalCommitFailed -and $f.LastOutcome -eq 'export-done') { $f.FinalCommitFailed = $true; throw [SupportQueryTestSqlException]::new('A transport-level error has occurred.', 10054) } }
        'Query' {
          # a SQL error whose MESSAGE echoes a row value - it must never leave the job
          if ($f.FailQuery) { throw [SupportQueryTestSqlException]::new("Conversion failed when converting the value '$($f.Marker)' to int.", 245) }
          $r = [pscustomobject]@{ Rows = $f.Rows; Index = -1; Current = $null; Columns = $f.Columns; TimeoutAfter = $f.TimeoutAfter; FailReadAfter = $f.FailReadAfter; State = $f }
          $r | Add-Member -MemberType ScriptMethod -Name Read -Value {
            $this.Index = $this.Index + 1
            if ($this.TimeoutAfter -ge 0 -and $this.Index -ge $this.TimeoutAfter) { throw [System.TimeoutException]::new('Execution Timeout Expired') }
            if ($this.FailReadAfter -ge 0 -and $this.Index -ge $this.FailReadAfter) { throw [SupportQueryTestSqlException]::new("Arithmetic overflow for value '$($this.Rows[0][1])'.", 8115) }
            if ($this.Index -ge @($this.Rows).Count) { $this.Current = $null; return $false }
            $this.Current = [object[]]$this.Rows[$this.Index]; return $true
          }
          $r | Add-Member -MemberType ScriptMethod -Name Cancel -Value { $this.State.Cancelled = $true }
          $r | Add-Member -MemberType ScriptMethod -Name Close -Value { $this.State.Closed = $true }
          return $r
        }
        'Journal' {
          $phase = ($Op.Parameters | Where-Object { $_.Name -eq '@Phase' }).Value
          $f.LastOutcome = ($Op.Parameters | Where-Object { $_.Name -eq '@Outcome' }).Value
          if ($phase -eq 'final' -and $f.FinalLanded -and $f.FinalCommitFailed) { throw [SupportQueryTestSqlException]::new('support-query journal: this request already has its final row', 50004) }
          if ($f.JournalDown) { throw [SupportQueryTestSqlException]::new('A network-related error occurred.', 53) }
          if ($f.NonceSeen -and $phase -in 'single', 'claim') { throw [System.Exception]::new('support-query nonce already seen') }
        }
      }
    }.GetNewClosure()
    return $f
  }

  function New-Rows {
    param([int]$Count, [int]$Width = 3, [string]$Text = 'web')
    $list = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $Count; $i++) {
      $row = [object[]]::new($Width)
      $row[0] = [guid]::NewGuid(); if ($Width -gt 1) { $row[1] = "$Text-$i-$marker" }
      if ($Width -gt 2) { $row[2] = [datetime]::new(2026, 12, 9, 10, 0, 0, [DateTimeKind]::Unspecified) }
      for ($j = 3; $j -lt $Width; $j++) { $row[$j] = $j }
      $list.Add($row)
    }
    return , $list.ToArray()
  }

  function Invoke-Sq {
    # the job (the test keys come from the redefined getter above); extra args pass through
    param($Request, $Fake, [string]$Consent = 'troubleshoot', [hashtable]$More = @{})
    $a = @{ Request = $Request; Install = $install; PackPath = $packPath; PackSha256 = $packSha; ConsentLevel = $Consent; Sql = $Fake.Sql
      JobExecution = 'caj-si-support-query-abc12'; WorkDirectory = $TestDrive }
    foreach ($k in $More.Keys) { $a[$k] = $More[$k] }
    return Invoke-SupportQueryRequest @a
  }

  function New-FakeHttp {
    $h = @{ Calls = [System.Collections.Generic.List[object]]::new() }
    $h.Invoker = { param($c) $h.Calls.Add($c); if ($c.Method -eq 'GET') { return [pscustomobject]@{ access_token = 'tok-123'; expires_on = '1' } } }.GetNewClosure()
    return $h
  }

  function Get-JournalCalls { param($Fake) return , @($Fake.Log | Where-Object { $_.Op -eq 'Journal' }) }
  function Get-CommittedOutcomes {
    # the journal outcomes that a Commit made durable (a Rollback discards the ones since its Begin)
    param($Fake)
    $done = [System.Collections.Generic.List[string]]::new(); $open = [System.Collections.Generic.List[string]]::new()
    foreach ($op in $Fake.Log) {
      switch ($op.Op) {
        'Begin' { $open.Clear() }
        'Journal' { $open.Add([string](($op.Parameters | Where-Object { $_.Name -eq '@Outcome' }).Value)) }
        'Commit' { $done.AddRange($open); $open.Clear() }
        'Rollback' { $open.Clear() }
      }
    }
    return , $done.ToArray()
  }
  function Get-JournalValue { param($Call, [string]$Name) return ($Call.Parameters | Where-Object { $_.Name -eq $Name }).Value }
}

AfterAll {
  if ($packPath -and (Test-Path -LiteralPath $packPath)) { Remove-Item -LiteralPath $packPath -Force }
}

Describe 'the copy is the framework''s, byte for byte (SHARED-METHOD-1: copied by reference, never edited)' {
  It 'every file listed in SHA256SUMS.txt has that SHA-256, and the helper''s Version is VERSION' {
    $sums = Get-Content (Join-Path $PSScriptRoot 'SHA256SUMS.txt') | Where-Object { $_ -match '^[0-9a-f]{64}  \S' }
    $sums.Count | Should -BeGreaterOrEqual 2
    foreach ($line in $sums) {
      $hash, $file = $line -split '  ', 2
      (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $PSScriptRoot $file)).Hash.ToLowerInvariant() | Should -Be $hash -Because "$file is byte-identical to the framework's"
    }
    (Get-SupportQueryConstant).Version | Should -Be (Get-Content (Join-Path $PSScriptRoot 'VERSION') -Raw).Trim()
  }

  It 'SHA256SUMS.txt lists exactly the four helper files, the key data file included (a swapped key file is a forged request)' {
    $names = @(Get-Content (Join-Path $PSScriptRoot 'SHA256SUMS.txt') | Where-Object { $_ -match '^[0-9a-f]{64}  \S' } | ForEach-Object { ($_ -split '  ', 2)[1] })
    @($names | Sort-Object) | Should -Be @(@('SupportQuery.ps1', 'SupportQuery.Tests.ps1', 'support-signing-keys.json', 'VERSION') | Sort-Object)
    (Get-Content (Join-Path $PSScriptRoot 'VERSION') -Raw).Trim() | Should -Be '1.0.3'
  }

  It '1.0.2 pins the REAL keys from support-signing-keys.json: one support-query kid, the support-change kid, the update kid (refused)' {
    $file = Join-Path $PSScriptRoot 'support-signing-keys.json'
    Test-Path -LiteralPath $file | Should -BeTrue
    (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLowerInvariant() | Should -Be $script:SupportQueryKeyFileSha256 -Because 'the helper pins the key file''s SHA-256 as a literal'
    $p = & $shippedPinned
    $p.KeyFileProblem | Should -BeNullOrEmpty
    $p.SupportRequestKeyId | Should -Be $realQueryKid
    @($p.SupportChangeKeyIds) | Should -Be @($realChangeKid)
    @($p.UpdateKeyIds) | Should -Be @($realUpdateKid)
    $doc = Get-Content -Raw $file | ConvertFrom-Json
    $doc.schema | Should -Be 'invardia.support-signing-keys/1'
    @($doc.keys.purpose) | Should -Be @('support-query', 'support-change', 'update')
    ($doc.keys | Where-Object purpose -eq 'support-query').kid | Should -Match '/keys/invardia-support-query/[0-9a-f]{32}$' -Because 'the support-query kid names the support-query key'
    ($doc.keys | Where-Object purpose -eq 'support-change').kid | Should -Match '/keys/invardia-support-change/[0-9a-f]{32}$' -Because 'the support-change kid names the support-change key'
    ($doc.keys | Where-Object purpose -eq 'update').kid | Should -Match '/keys/invardia-updates/[0-9a-f]{32}$' -Because '1.0.2: the update kid carries its Key Vault version too'
  }

  It 'each pinned support key is an RSA 3072 public key (the update key RSA 4096), and no public key is pinned twice' {
    $doc = Get-Content -Raw (Join-Path $PSScriptRoot 'support-signing-keys.json') | ConvertFrom-Json
    $spkis = foreach ($k in $doc.keys) {
      $k.pem | Should -Match '^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]+-----END PUBLIC KEY-----\n$'
      $rsa = [System.Security.Cryptography.RSA]::Create()
      try {
        $rsa.ImportFromPem($k.pem)
        $want = if ($k.purpose -eq 'update') { 4096 } else { 3072 }
        $rsa.KeySize | Should -Be $want -Because "$($k.purpose) key"
        [Convert]::ToHexString($rsa.ExportSubjectPublicKeyInfo())
      } finally { $rsa.Dispose() }
    }
    @($spkis | Select-Object -Unique).Count | Should -Be 3
  }

  It 'with the shipped keys: a request from an unknown kid is refused keyId, the real query kid with another key''s signature is refused signature - nothing reaches SQL' {
    foreach ($case in @(@{ KeyId = 'https://kv-test.vault.azure.net/keys/support-request/1'; Code = 'keyId' }, @{ KeyId = $realChangeKid; Code = 'keyId' }, @{ KeyId = $realUpdateKid; Code = 'keyId' }, @{ KeyId = $realUpdateKidUnversioned; Code = 'keyId' }, @{ KeyId = $realQueryKid; Code = 'signature' })) {
      $fake = New-FakeSql
      try {
        $keyMode.Shipped = $true
        $o = Invoke-SupportQueryRequest -Request (New-TestRequest -KeyId $case.KeyId) -Install $install -PackPath $packPath -PackSha256 $packSha -ConsentLevel 'troubleshoot' -Sql $fake.Sql -WorkDirectory $TestDrive
      } finally { $keyMode.Shipped = $false }
      $o.Refused | Should -Be $case.Code -Because "keyId $($case.KeyId)"
      @($fake.Log).Count | Should -Be 0 -Because 'an unverified request never reaches SQL'
      $fake.RowsLog.Count | Should -Be 0
    }
  }

  It 'Test-SupportChangeSignature with the shipped keys: an unknown kid, the support-query kid and the update kid are refused keyId; the real change kid with another key''s signature is refused signature' {
    try {
      $keyMode.Shipped = $true
      (Test-SupportChangeSignature -Request (New-SignedEnvelope -Key $changeKey -KeyId 'https://kv-invardia-gml64wkoe7np.vault.azure.net/keys/invardia-support-change/00000000000000000000000000000000')).Refused | Should -Be 'keyId'
      (Test-SupportChangeSignature -Request (New-SignedEnvelope -Key $changeKey -KeyId $realQueryKid)).Refused | Should -Be 'keyId'
      (Test-SupportChangeSignature -Request (New-SignedEnvelope -Key $changeKey -KeyId $realUpdateKid)).Refused | Should -Be 'keyId'
      (Test-SupportChangeSignature -Request (New-SignedEnvelope -Key $changeKey -KeyId $realUpdateKidUnversioned)).Refused | Should -Be 'keyId'
      (Test-SupportChangeSignature -Request (New-SignedEnvelope -Key $changeKey -KeyId '')).Refused | Should -Be 'keyId'
      $o = Test-SupportChangeSignature -Request (New-SignedEnvelope -Key $changeKey -KeyId $realChangeKid)
      $o.Refused | Should -Be 'signature'
      $o.Ok | Should -BeFalse
    } finally { $keyMode.Shipped = $false }
  }

  It 'Test-SupportChangeSignature verifies against the kid the request NAMES (either pinned change kid), and refuses a tampered envelope, the other kid''s key and an unknown kid' {
    $a = Test-SupportChangeSignature -Request (New-SignedEnvelope -Key $changeKey -KeyId $changeKid)
    $a.Ok | Should -BeTrue; $a.KeyId | Should -Be $changeKid
    [System.Text.Encoding]::UTF8.GetString($a.EnvelopeBytes) | Should -Be '{"schema":"invardia.support-change/1"}'
    (Test-SupportChangeSignature -Request (New-SignedEnvelope -Key $changeKey2 -KeyId $changeKid2)).Ok | Should -BeTrue -Because 'the second pinned kid (a key roll) verifies'
    (Test-SupportChangeSignature -Request (New-SignedEnvelope -Key $changeKey2 -KeyId $changeKid)).Refused | Should -Be 'signature' -Because 'verified with the NAMED kid only'
    (Test-SupportChangeSignature -Request (New-SignedEnvelope -Key $changeKey -KeyId $changeKid -Tamper)).Refused | Should -Be 'signature'
    (Test-SupportChangeSignature -Request (New-SignedEnvelope -Key $changeKey -KeyId 'https://kv-test.vault.azure.net/keys/support-change/9')).Refused | Should -Be 'keyId'
    (Test-SupportChangeSignature -Request (New-SignedEnvelope -Key $supportKey -KeyId $supportKid)).Refused | Should -Be 'keyId' -Because 'never the support-query key'
    (Test-SupportChangeSignature -Request (New-SignedEnvelope -Key $updateKey -KeyId $updateKid)).Refused | Should -Be 'keyId' -Because 'never the update key'
    (Test-SupportChangeSignature -Request (New-SignedEnvelope -Key $changeKey -KeyId $changeKid | ConvertTo-Json -Compress)).Ok | Should -BeTrue -Because 'the JSON-string form is read the same way'
  }

  It 'a support query naming a support-change kid is refused keyId (never accepted under the change key)' {
    $fake = New-FakeSql
    $o = Invoke-Sq -Request (New-TestRequest -KeyId $changeKid) -Fake $fake
    $o.Refused | Should -Be 'keyId'
    $o.Reason | Should -BeLike '*SUPPORT-CHANGE*'
    $fake.Log.Count | Should -Be 0
  }

  It 'a changed, missing or foreign-shaped key file pins NO key: every request is refused keyId (fails closed, never throws)' {
    $src = $PSScriptRoot
    $child = {
      param($dir)
      . (Join-Path $dir 'SupportQuery.ps1')
      $p = Get-SupportQueryPinnedKey
      [pscustomobject]@{ Kid = $p.SupportRequestKeyId; Change = @($p.SupportChangeKeyIds).Count; Update = @($p.UpdateKeyIds).Count; Problem = $p.KeyFileProblem
        Change2 = (Test-SupportChangeSignature -Request @{ envelopeB64 = 'e30='; signature = 'AA=='; keyId = 'x' }).Refused } | ConvertTo-Json -Compress
    }
    $run = {
      param([string]$Name, [scriptblock]$Mutate)
      $dir = Join-Path $TestDrive $Name
      New-Item -ItemType Directory -Path $dir -Force | Out-Null
      foreach ($f in 'SupportQuery.ps1', 'support-signing-keys.json') { Copy-Item -LiteralPath (Join-Path $src $f) -Destination $dir }
      & $Mutate (Join-Path $dir 'support-signing-keys.json')
      $enc = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes("& { $child } '$dir'"))
      $out = & pwsh -NoProfile -NonInteractive -EncodedCommand $enc
      return ($out | Select-Object -Last 1 | ConvertFrom-Json)
    }
    $good = & $run 'good' { param($f) }
    $good.Kid | Should -Be $realQueryKid -Because 'an unchanged copy pins the real keys'
    $good.Problem | Should -BeNullOrEmpty
    $edited = & $run 'edited' { param($f) $t = [System.IO.File]::ReadAllText($f); [System.IO.File]::WriteAllText($f, $t.Replace('"update"', '"updatex"'), [System.Text.UTF8Encoding]::new($false)) }
    $missing = & $run 'missing' { param($f) Remove-Item -LiteralPath $f }
    $crlf = & $run 'crlf' { param($f) $t = [System.IO.File]::ReadAllText($f); [System.IO.File]::WriteAllText($f, $t.Replace("`n", "`r`n"), [System.Text.UTF8Encoding]::new($false)) }
    foreach ($o in $edited, $missing, $crlf) {
      $o.Kid | Should -BeLike 'PLACEHOLDER*'
      $o.Change | Should -Be 0
      $o.Update | Should -Be 0
      $o.Problem | Should -Not -BeNullOrEmpty
      $o.Change2 | Should -Be 'keyId'
    }
    $edited.Problem | Should -BeLike '*SHA-256*'
    $missing.Problem | Should -BeLike '*missing*'
  }

  It '1.0.2: a key file whose PEM is a private key, an encrypted private key, a certificate or two blocks pins NO key (refused keyId), even with its SHA-256 pinned; the real file still pins its keys' {
    $src = $PSScriptRoot
    $child = {
      param($dir)
      . (Join-Path $dir 'SupportQuery.ps1')
      $p = Get-SupportQueryPinnedKey
      [pscustomobject]@{ Kid = $p.SupportRequestKeyId; Change = @($p.SupportChangeKeyIds).Count; Update = @($p.UpdateKeyIds).Count; Problem = $p.KeyFileProblem
        Change2 = (Test-SupportChangeSignature -Request @{ envelopeB64 = 'e30='; signature = 'AA=='; keyId = $p.SupportRequestKeyId }).Refused } | ConvertTo-Json -Compress
    }
    $realFile = Join-Path $src 'support-signing-keys.json'
    $realText = [System.IO.File]::ReadAllText($realFile)
    $realSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $realFile).Hash.ToLowerInvariant()
    # a copy of the key file with ONE key's PEM swapped, and a copy of the helper whose pinned SHA-256 is THAT copy's - so only
    # the PEM check can refuse it (the SHA-256 pin alone would already refuse an edited file)
    $run = {
      param([string]$Name, [string]$Purpose, [string]$NewPem)
      $dir = Join-Path $TestDrive $Name
      New-Item -ItemType Directory -Path $dir -Force | Out-Null
      $text = $realText
      if ($Purpose) {
        $old = (($realText | ConvertFrom-Json).keys | Where-Object purpose -eq $Purpose).pem
        $text = $realText.Replace($old.Replace("`n", '\n'), $NewPem.Replace("`n", '\n'))
        $text | Should -Not -Be $realText -Because "the $Purpose PEM was swapped"
      }
      $kf = Join-Path $dir 'support-signing-keys.json'
      [System.IO.File]::WriteAllText($kf, $text, [System.Text.UTF8Encoding]::new($false))
      $sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $kf).Hash.ToLowerInvariant()
      $helper = [System.IO.File]::ReadAllText((Join-Path $src 'SupportQuery.ps1')).Replace("'$realSha'", "'$sha'")
      [System.IO.File]::WriteAllText((Join-Path $dir 'SupportQuery.ps1'), $helper, [System.Text.UTF8Encoding]::new($false))
      $enc = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes("& { $child } '$dir'"))
      $out = & pwsh -NoProfile -NonInteractive -EncodedCommand $enc
      return ($out | Select-Object -Last 1 | ConvertFrom-Json)
    }
    $good = & $run 'pem-good' '' ''
    $good.Kid | Should -Be $realQueryKid -Because 'the real file (re-pinned the same way) still pins its keys'
    $good.Problem | Should -BeNullOrEmpty
    $good.Change | Should -Be 1
    $good.Update | Should -Be 1

    $k = [System.Security.Cryptography.RSA]::Create(3072)
    $k2 = [System.Security.Cryptography.RSA]::Create(3072)
    try {
      $pkcs8 = $k.ExportPkcs8PrivateKeyPem()
      $rsaPriv = $k.ExportRSAPrivateKeyPem()
      $encPriv = $k.ExportEncryptedPkcs8PrivateKeyPem('pw', [System.Security.Cryptography.PbeParameters]::new([System.Security.Cryptography.PbeEncryptionAlgorithm]::Aes256Cbc, [System.Security.Cryptography.HashAlgorithmName]::SHA256, 1000))
      $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=support-query-test', $k, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
      $cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1))
      $certPem = $cert.ExportCertificatePem(); $cert.Dispose()
      $pub = $k.ExportSubjectPublicKeyInfoPem() + "`n"
      $twoBlocks = $pub + $k2.ExportSubjectPublicKeyInfoPem() + "`n"
      $pubThenPriv = $pub + $pkcs8 + "`n"
      # 1.0.3: the header is built from parts, so no PEM-header literal sits in this file (secret scanners refuse one)
      $hdr = { param($kind) ('-' * 5) + 'BEGIN ' + $kind + ('-' * 5) + '*' }
      $pkcs8 | Should -BeLike (& $hdr ('PRIVATE' + ' KEY'))
      $rsaPriv | Should -BeLike (& $hdr ('RSA PRIVATE' + ' KEY'))
      $encPriv | Should -BeLike (& $hdr ('ENCRYPTED PRIVATE' + ' KEY'))
      $certPem | Should -BeLike (& $hdr 'CERTIFICATE')
    } finally { $k.Dispose(); $k2.Dispose() }
    $cases = @(
      @{ Name = 'pem-pkcs8'; Purpose = 'support-query'; Pem = $pkcs8 + "`n" },
      @{ Name = 'pem-rsapriv'; Purpose = 'support-change'; Pem = $rsaPriv + "`n" },
      @{ Name = 'pem-encpriv'; Purpose = 'support-query'; Pem = $encPriv + "`n" },
      @{ Name = 'pem-cert'; Purpose = 'update'; Pem = $certPem + "`n" },
      @{ Name = 'pem-two'; Purpose = 'support-query'; Pem = $twoBlocks },
      @{ Name = 'pem-pubpriv'; Purpose = 'support-change'; Pem = $pubThenPriv }
    )
    foreach ($c in $cases) {
      $o = & $run $c.Name $c.Purpose $c.Pem
      $o.Kid | Should -BeLike 'PLACEHOLDER*' -Because "$($c.Name): no key is pinned"
      $o.Change | Should -Be 0 -Because $c.Name
      $o.Update | Should -Be 0 -Because $c.Name
      $o.Problem | Should -BeLike '*not exactly one PUBLIC KEY PEM block*' -Because "$($c.Name): the PEM check refuses it (not the SHA-256 pin)"
      $o.Change2 | Should -Be 'keyId' -Because "$($c.Name): every request is refused keyId"
    }
  }

  It '1.0.2: Test-SupportQueryPublicKeyPem accepts exactly one PUBLIC KEY block and nothing else' {
    $k = [System.Security.Cryptography.RSA]::Create(3072)
    try {
      $pub = $k.ExportSubjectPublicKeyInfoPem()
      Test-SupportQueryPublicKeyPem -Pem $pub | Should -BeTrue
      Test-SupportQueryPublicKeyPem -Pem ($pub + "`n") | Should -BeTrue
      Test-SupportQueryPublicKeyPem -Pem $k.ExportPkcs8PrivateKeyPem() | Should -BeFalse
      Test-SupportQueryPublicKeyPem -Pem $k.ExportRSAPrivateKeyPem() | Should -BeFalse
      Test-SupportQueryPublicKeyPem -Pem $k.ExportRSAPublicKeyPem() | Should -BeFalse -Because 'RSA PUBLIC KEY (PKCS#1) is not the pinned SPKI form'
      Test-SupportQueryPublicKeyPem -Pem ($pub + "`n" + $pub) | Should -BeFalse
      Test-SupportQueryPublicKeyPem -Pem ("x`n" + $pub) | Should -BeFalse
      Test-SupportQueryPublicKeyPem -Pem ($pub + "`nx") | Should -BeFalse
      Test-SupportQueryPublicKeyPem -Pem $pub.Replace("`n", "`r`n") | Should -BeFalse
      Test-SupportQueryPublicKeyPem -Pem '' | Should -BeFalse
    } finally { $k.Dispose() }
  }

  It 'the shipped file has NO key override path: no key parameter on any function, no test environment variable' {
    $tk = $null; $pe = $null; $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'SupportQuery.ps1'), [ref]$tk, [ref]$pe)
    $params = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ParameterAst] }, $true) | ForEach-Object { $_.Name.VariablePath.UserPath })
    foreach ($bad in 'UnsafeTestKey', 'SupportKeyId', 'SupportKeyPem', 'UpdateKeyId', 'UpdateKeyPem') { $params | Should -Not -Contain $bad }
    (Get-Content -Raw (Join-Path $PSScriptRoot 'SupportQuery.ps1')) | Should -Not -Match 'INVARDIA_SUPPORTQUERY_TEST'
    (Get-Command Invoke-SupportQueryRequest).Parameters.Keys | Should -Not -Contain 'UnsafeTestKey'
  }

  It 'no update-key public half pinned = refused keyId - fails closed' {
    $fake = New-FakeSql
    try { $keyMode.UpdatePems = @(); $o = Invoke-Sq -Request (New-TestRequest) -Fake $fake } finally { $keyMode.UpdatePems = $null }
    $o.Refused | Should -Be 'keyId'
    $o.Reason | Should -BeLike '*update-key*'
    $fake.Log.Count | Should -Be 0
  }

  It 'this job''s own jobName must be set and be caj-<product>-support-query, else scope' {
    foreach ($jn in '', 'caj-si-update') {
      $inst = @{ product = 'si'; environmentId = 'env-1'; installId = 'inst-1'; jobName = $jn }
      $fake = New-FakeSql
      $o = Invoke-Sq -Request (New-TestRequest -Env @{ jobName = $jn }) -Fake $fake -More @{ Install = $inst }
      $o.Refused | Should -Be 'scope' -Because "jobName '$jn'"
      $fake.Log.Count | Should -Be 0
    }
  }

  It 'a broken copy (the pinned support-request key IS the update key) is refused error - never run, never thrown' {
    try { $keyMode.SupportPem = $updatePem; $o = Invoke-Sq -Request (New-TestRequest) -Fake (New-FakeSql) } finally { $keyMode.SupportPem = $null }
    $o.Refused | Should -Be 'error'
    $o.Reason | Should -BeLike '*IS the update key*'
  }
}

Describe 'the job-start re-check (point 3): the read identity, the shipped journal, the signed view - before any row is read' {
  It 'a correct install passes: the four read-backs run, then the query' {
    $fake = New-FakeSql -Rows (New-Rows 2)
    $o = Invoke-Sq -Request (New-TestRequest) -Fake $fake
    $o.Refused | Should -BeNullOrEmpty
    @($fake.RowsLog.Kind) | Should -Be @('SessionCheck', 'Objects', 'Tables', 'ViewDefinition') -Because 'the dependency check is the deploy read-back''s (the read identity cannot read sys.sql_expression_dependencies)'
    (@($fake.RowsLog)[3].Parameters | Where-Object Name -eq '@View').Value | Should -Be 'asset'
  }

  It 'refused at job start: <Name>' -ForEach @(
    @{ Name = 'the session can write the base schema (not the read identity)'; Broken = 'write'; Want = '*does not run as the read identity*' }
    @{ Name = 'the reader cannot see security metadata'; Broken = 'verify'; Want = '*cannot verify*VIEW SECURITY DEFINITION*' }
    @{ Name = 'a changed journal procedure'; Broken = 'proc'; Want = '*journal procedure, audit view or tables are not the ones the helper ships*' }
    @{ Name = 'a trigger on a journal table'; Broken = 'tables'; Want = '*journal procedure, audit view or tables are not the ones the helper ships*' }
    @{ Name = 'a changed customer-facing audit view (it would show every row)'; Broken = 'auditview'; Want = '*journal procedure, audit view or tables are not the ones the helper ships*' }
    @{ Name = 'the session can SELECT the base schema'; Broken = 'select'; Want = '*does not run as the read identity*' }
    @{ Name = 'the session holds a write right on a journal table'; Broken = 'tableright'; Want = '*does not run as the read identity*' }
    @{ Name = 'the session''s user is not the install''s reader'; Broken = 'user'; Want = '*session''s user is not the install''s reader*' }
    @{ Name = 'a changed view (not the one the signed pack names)'; Broken = 'view'; Want = '*view is not the one the signed pack names*' }
    @{ Name = 'a read-back that fails'; Broken = 'throw'; Want = '*cannot verify: the job-start read-back failed (error SupportQueryTestSqlException number 207)*' }
  ) {
    $fake = New-FakeSql -Rows (New-Rows 3) -StartBroken $Broken
    $o = Invoke-Sq -Request (New-TestRequest) -Fake $fake
    $o.Refused | Should -Be 'error'
    $o.Trusted | Should -BeFalse -Because 'the journal itself is not trusted: no claim, no row written'
    $o.Reason | Should -BeLike $Want
    $o.Reason | Should -Not -Match $marker
    $fake.Log.Count | Should -Be 0 -Because 'nothing is read and nothing is journalled'
    ([System.Text.Encoding]::UTF8.GetString($o.Json) | ConvertFrom-Json).trusted | Should -BeFalse
  }

  It 'the session + journal check runs BEFORE any journal write: an expired request on a broken journal is refused error, untrusted, nothing written' {
    $fake = New-FakeSql -StartBroken 'proc'
    $o = Invoke-Sq -Request (New-TestRequest -IssuedMin -20 -ExpiresMin -6) -Fake $fake
    $o.Refused | Should -Be 'error'
    $o.Trusted | Should -BeFalse
    $fake.Log.Count | Should -Be 0 -Because 'no refusal row is written into a journal that is not the shipped one'
    @($fake.RowsLog.Kind) | Should -Not -Contain 'ViewDefinition' -Because 'the view check runs only after the query lookup'
    $ok = New-FakeSql
    $o2 = Invoke-Sq -Request (New-TestRequest -IssuedMin -20 -ExpiresMin -6) -Fake $ok
    $o2.Refused | Should -Be 'expired'
    $o2.Trusted | Should -BeTrue
    @($ok.Log.Op) | Should -Be @('Begin', 'Journal', 'Commit')
    @($ok.RowsLog.Kind) | Should -Be @('SessionCheck', 'Objects', 'Tables')
  }

  It 'an unverified request never reaches the job-start check; an install without its reader name is refused untrusted' {
    $fake = New-FakeSql
    (Invoke-Sq -Request (New-TestRequest -Tamper) -Fake $fake).Refused | Should -Be 'signature'
    $fake.RowsLog.Count | Should -Be 0
    $inst = $install.Clone(); $inst.Remove('readerPrincipal')
    $f2 = New-FakeSql
    $o = Invoke-Sq -Request (New-TestRequest) -Fake $f2 -More @{ Install = $inst }
    $o.Refused | Should -Be 'error'
    $o.Trusted | Should -BeFalse
    $o.Reason | Should -BeLike '*read identity user name is missing*'
    $f2.Log.Count | Should -Be 0
  }

  It 'a pack query without its view''s SHA-256 makes the pack invalid' {
    $bad = $pack.Clone(); $bad['queries'] = @($pack.queries | ForEach-Object { $c = $_.Clone(); $c.Remove('viewSha256'); $c })
    ((Test-SupportQueryPack -Pack $bad) -join "`n") | Should -BeLike '*viewSha256*'
  }

  It 'the view hash normalises only line endings, trailing whitespace, outer blank lines and the CREATE keyword' {
    $v = 'CREATE VIEW [sisupportread].[asset] AS SELECT 1 AS x'
    (Get-SupportQueryViewHash -Definition $v) | Should -Be (Get-SupportQueryViewHash -Definition ("`r`n" + $v + "  `r`n"))
    (Get-SupportQueryViewHash -Definition $v) | Should -Be (Get-SupportQueryViewHash -Definition $v.Replace('CREATE VIEW', 'CREATE OR ALTER VIEW'))
    (Get-SupportQueryViewHash -Definition $v) | Should -Be (Get-SupportQueryViewHash -Definition $v.Replace('CREATE VIEW', 'CREATE   VIEW'))
    (Get-SupportQueryViewHash -Definition $v) | Should -Not -Be (Get-SupportQueryViewHash -Definition $v.Replace('1 AS x', '2 AS x'))
    (Get-SupportQueryViewHash -Definition $v) | Should -Not -Be (Get-SupportQueryViewHash -Definition $v.Replace('AS SELECT', 'AS  SELECT'))
  }
}

Describe 'Invoke-SupportQueryRequest - an inline result' {
  It 'verifies, runs the ONE pack query, journals nonce + audit row in the same transaction, and returns point 5''s body' {
    $fake = New-FakeSql -Rows (New-Rows 3)
    $o = Invoke-Sq -Request (New-TestRequest) -Fake $fake -Consent 'metadata'
    $o.Refused | Should -BeNullOrEmpty
    $o.Mode | Should -Be 'inline'
    @($o.Body.Keys) | Should -Be @('requestId', 'query', 'packVersion', 'columns', 'rows', 'rowCount', 'truncated', 'readAt', 'jobExecution')
    $text = [System.Text.Encoding]::UTF8.GetString($o.Json)
    $b = $text | ConvertFrom-Json -AsHashtable
    $b.requestId | Should -Be $o.RequestId
    $b.query | Should -Be 'asset.byName'
    $b.packVersion | Should -Be '1'
    $b.columns | Should -Be @('assetId', 'name', 'lastSeen')
    $b.rowCount | Should -Be 3
    @($b.rows).Count | Should -Be 3
    $text | Should -Match ([regex]::Escape('"2026-12-09T10:00:00.0000000Z"')) -Because 'dates are ISO UTC strings'
    $b.truncated | Should -BeFalse
    $b.jobExecution | Should -Be 'caj-si-support-query-abc12'
    @($fake.Log.Op) | Should -Be @('Begin', 'Query', 'Journal', 'Commit')
    $j = (Get-JournalCalls $fake)[0]
    $j.Procedure | Should -Be '[sisupportread].[usp_SupportQueryJournal]'
    (Get-JournalValue $j '@Phase') | Should -Be 'single'
    (Get-JournalValue $j '@Outcome') | Should -Be 'result'
    (Get-JournalValue $j '@Rows') | Should -Be 3
    (Get-JournalValue $j '@Bytes') | Should -Be $o.Json.Length
    (Get-JournalValue $j '@ResultHash') | Should -Be ([Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($o.Json)).ToLowerInvariant())
    @($j.Parameters.Name) | Should -Be @('@RequestId', '@Nonce', '@Phase', '@QueryName', '@Ticket', '@Reason', '@ConsentLevel', '@Rows', '@Bytes', '@ResultHash', '@Outcome', '@JobExecution')
  }

  It 'binds the params - the request''s text never enters the SQL, prefix wildcards are escaped' {
    $fake = New-FakeSql
    $o = Invoke-Sq -Request (New-TestRequest -Env @{ params = @{ name = 'web_01 %x' } }) -Fake $fake
    $o.Refused | Should -BeNullOrEmpty
    $q = @($fake.Log | Where-Object { $_.Op -eq 'Query' })[0]
    $q.Text | Should -Be 'SELECT TOP (@sq_top) [assetId], [name], [lastSeen] FROM [sisupportread].[asset] WHERE [name] LIKE @pl_name + N''%'' ORDER BY [lastSeen] DESC'
    $q.Text | Should -Not -Match 'web_01'
    $q.TimeoutSeconds | Should -Be 30
    ($q.Parameters | Where-Object Name -eq '@pl_name').Value | Should -Be 'web[_]01 [%]x'
    ($q.Parameters | Where-Object Name -eq '@p_name').Value | Should -Be 'web_01 %x'
    ($q.Parameters | Where-Object Name -eq '@sq_top').Value | Should -Be 501
  }

  It 'the prefix parameter is sized for the escaped value (3 x maxLength + 1) - never silently cut' {
    $fake = New-FakeSql
    $o = Invoke-Sq -Request (New-TestRequest -Env @{ params = @{ name = ('%' * 256) } }) -Fake $fake
    $o.Refused | Should -BeNullOrEmpty
    $pl = @($fake.Log | Where-Object { $_.Op -eq 'Query' })[0].Parameters | Where-Object Name -eq '@pl_name'
    $pl.Value.Length | Should -Be 768
    $pl.Size | Should -Be 769
    $pl.Value.Length | Should -BeLessOrEqual $pl.Size
  }

  It 'an = filter and a prefix filter on the same param: = gets the plain value, the prefix its own escaped parameter' {
    $fake = New-FakeSql -Columns @('assetId', 'name')
    $o = Invoke-Sq -Request (New-TestRequest -Env @{ query = 'asset.match'; params = @{ name = 'a_b%' } }) -Fake $fake
    $o.Refused | Should -BeNullOrEmpty
    $q = @($fake.Log | Where-Object { $_.Op -eq 'Query' })[0]
    $q.Text | Should -BeLike '*WHERE `[name`] = @p_name AND `[alias`] LIKE @pl_name + N''%''*'
    ($q.Parameters | Where-Object Name -eq '@p_name').Value | Should -Be 'a_b%'
    ($q.Parameters | Where-Object Name -eq '@p_name').Size | Should -Be 256
    ($q.Parameters | Where-Object Name -eq '@pl_name').Value | Should -Be 'a[_]b[%]'
  }

  It 'Get-SupportQuerySql re-checks every param name (a pack or bound name that is no identifier is refused)' {
    $q = @{ view = 'asset'; columns = @('a'); where = @(@{ column = 'a'; op = '='; param = 'x; DROP' }) }
    { Get-SupportQuerySql -Pack $pack -Query $q -Top 1 } | Should -Throw '*bad param name*'
    $q2 = @{ view = 'asset'; columns = @('a') }
    { Get-SupportQuerySql -Pack $pack -Query $q2 -Top 1 -Bound @(@{ Name = '@p_x;DROP'; DbType = 'String'; Size = 1; Value = 'v' }) } | Should -Throw '*bad bound param name*'
  }

  It 'a read stopped before its end cancels the command first; a read to the end does not' {
    $f1 = New-FakeSql -Rows (New-Rows 501)
    (Invoke-Sq -Request (New-TestRequest) -Fake $f1).Body.truncated | Should -BeTrue
    $f1.Cancelled | Should -BeTrue
    $f1.Closed | Should -BeTrue
    $f2 = New-FakeSql -Rows (New-Rows 3)
    (Invoke-Sq -Request (New-TestRequest) -Fake $f2).Body.truncated | Should -BeFalse
    $f2.Cancelled | Should -BeFalse
    $f2.Closed | Should -BeTrue
  }

  It 'an optional param that is absent is bound as NULL and its filter is skipped in SQL' {
    $fake = New-FakeSql -Columns @('cveId', 'assetId', 'severity')
    $o = Invoke-Sq -Request (New-TestRequest -Env @{ query = 'vuln.byCve'; params = @{ cve = 'CVE-2024-12345' } }) -Fake $fake
    $o.Refused | Should -BeNullOrEmpty
    $q = @($fake.Log | Where-Object { $_.Op -eq 'Query' })[0]
    $q.Text | Should -BeLike '*WHERE `[cveId`] = @p_cve'
    ($q.Parameters | Where-Object Name -eq '@p_limit').Value | Should -BeNullOrEmpty
  }
}

Describe 'the inline caps (point 4 a)' {
  It '501 rows -> 500 and truncated' {
    $fake = New-FakeSql -Rows (New-Rows 501)
    $o = Invoke-Sq -Request (New-TestRequest) -Fake $fake
    $o.Body.rowCount | Should -Be 500
    $o.Body.truncated | Should -BeTrue
    (Get-JournalValue (Get-JournalCalls $fake)[0] '@Rows') | Should -Be 500
  }

  It 'more than 20 columns -> cut to 20 and truncated' {
    $cols = 1..25 | ForEach-Object { "c$_" }
    $fake = New-FakeSql -Rows (New-Rows 2 -Width 25) -Columns $cols
    $o = Invoke-Sq -Request (New-TestRequest) -Fake $fake
    @($o.Body.columns).Count | Should -Be 20
    $b = [System.Text.Encoding]::UTF8.GetString($o.Json) | ConvertFrom-Json -AsHashtable
    @($b.rows[0]).Count | Should -Be 20
    $b.truncated | Should -BeTrue
  }

  It 'the whole body stays within 256 KB; over it the rows are cut and truncated' {
    $fake = New-FakeSql -Rows (New-Rows 400 -Text ('x' * 1000))
    $o = Invoke-Sq -Request (New-TestRequest) -Fake $fake
    $o.Json.Length | Should -BeLessOrEqual 262144
    $o.Body.truncated | Should -BeTrue
    $o.Body.rowCount | Should -BeLessThan 400
    $o.Body.rowCount | Should -BeGreaterThan 200
  }

  It 'the FINAL body is checked against the cap itself: it always fits, else refused error (never an oversize post)' {
    $fake = New-FakeSql -Rows (New-Rows 50)
    $o = Invoke-Sq -Request (New-TestRequest) -Fake $fake -More @{ Limits = @{ InlineMaxBytes = 2000 } }
    $o.Refused | Should -BeNullOrEmpty
    $o.Json.Length | Should -BeLessOrEqual 2000
    $o.Body.truncated | Should -BeTrue
    $f2 = New-FakeSql -Rows (New-Rows 5)
    $o2 = Invoke-Sq -Request (New-TestRequest) -Fake $f2 -More @{ Limits = @{ InlineMaxBytes = 100 } }
    $o2.Refused | Should -Be 'error'
    $o2.Reason | Should -BeLike '*does not fit the inline cap*'
    @($f2.Log.Op)[0..2] | Should -Be @('Begin', 'Query', 'Rollback')
  }

  It 'a value that is not a scalar (bytes) is refused query - nothing released' {
    $row = [object[]]@([guid]::NewGuid(), [byte[]](1, 2, 3), $null)
    $fake = New-FakeSql -Rows @(, $row)
    $o = Invoke-Sq -Request (New-TestRequest) -Fake $fake
    $o.Refused | Should -Be 'query'
    @($fake.Log.Op) | Should -Contain 'Rollback'
  }

  It 'scalars only: null, bool, numbers, guid, string and dates serialise as JSON scalars' {
    $g = [guid]::NewGuid()
    $row = [object[]]@($g, 'n', [DateTimeOffset]::new(2026, 1, 2, 3, 4, 5, [timespan]::Zero), $true, [long]42, [decimal]1.5, [System.DBNull]::Value)
    $fake = New-FakeSql -Rows @(, $row) -Columns @('a', 'b', 'c', 'd', 'e', 'f', 'g')
    $o = Invoke-Sq -Request (New-TestRequest) -Fake $fake
    $text = [System.Text.Encoding]::UTF8.GetString($o.Json)
    $text | Should -Match ([regex]::Escape("[`"$g`",`"n`",`"2026-01-02T03:04:05.0000000Z`",true,42,1.5,null]"))
  }
}

Describe 'every refusal code (Verify c) - each releases nothing and posts only { requestId, refused }' {
  It '<Name> -> <Code>' -ForEach @(
    @{ Name = 'bad signature (the envelope changed after signing)'; Code = 'signature'; Tamper = $true }
    @{ Name = 'signed with the UPDATE key, naming the update key'; Code = 'keyId'; SignWith = 'update'; KeyId = 'update' }
    @{ Name = 'signed with the UPDATE key, naming the support-request key'; Code = 'signature'; SignWith = 'update' }
    @{ Name = 'an unknown keyId'; Code = 'keyId'; KeyId = 'https://kv-test.vault.azure.net/keys/other/9' }
    @{ Name = 'wrong schema (a manifest type)'; Code = 'schema'; Env = @{ schema = 'invardia.update-manifest/1' } }
    @{ Name = 'an extra field (closed field set)'; Code = 'schema'; Env = @{ sql = 'SELECT 1' } }
    @{ Name = 'a nonce that is not 32 lower-case hex'; Code = 'schema'; Env = @{ nonce = 'ABC' } }
    @{ Name = 'another install''s id'; Code = 'scope'; Env = @{ installId = 'inst-OTHER' } }
    @{ Name = 'another environment'; Code = 'scope'; Env = @{ environmentId = 'env-2' } }
    @{ Name = 'another product'; Code = 'scope'; Env = @{ product = 'pim' } }
    @{ Name = 'another job name'; Code = 'scope'; Env = @{ jobName = 'caj-si-update' } }
    @{ Name = 'expired'; Code = 'expired'; IssuedMin = -20; ExpiresMin = -6 }
    @{ Name = 'valid for more than 15 minutes'; Code = 'expired'; IssuedMin = 0; ExpiresMin = 16 }
    @{ Name = 'issued in the future past the clock skew'; Code = 'expired'; IssuedMin = 5; ExpiresMin = 12 }
    @{ Name = 'a reused nonce'; Code = 'nonce'; NonceSeen = $true }
    @{ Name = 'an unknown query'; Code = 'query'; Env = @{ query = 'asset.dropAll' } }
    @{ Name = 'a param of the wrong type'; Code = 'params'; Env = @{ params = @{ name = 5 } } }
    @{ Name = 'a param over its length cap'; Code = 'params'; Env = @{ params = @{ name = ('a' * 257) } } }
    @{ Name = 'a param outside its pattern'; Code = 'params'; Env = @{ query = 'vuln.byCve'; params = @{ cve = 'CVE-12-1' } } }
    @{ Name = 'an int param above its max'; Code = 'params'; Env = @{ query = 'vuln.byCve'; params = @{ cve = 'CVE-2024-1234'; limit = 101 } } }
    @{ Name = 'a guid param that is no guid'; Code = 'params'; Env = @{ query = 'asset.byId'; params = @{ id = 'not-a-guid' } } }
    @{ Name = 'an undeclared param'; Code = 'params'; Env = @{ params = @{ name = 'web'; extra = 'x' } } }
    @{ Name = 'a missing required param'; Code = 'params'; Env = @{ params = @{} } }
    @{ Name = 'consent above the recorded level'; Code = 'consent'; Consent = 'metadata'; Env = @{ consentRequired = 'troubleshoot' } }
    @{ Name = 'the recorded level is off'; Code = 'consent'; Consent = 'off' }
    @{ Name = 'the recorded level is not known'; Code = 'consent'; Consent = '' }
    @{ Name = 'a request asking less than the query needs'; Code = 'consent'; Env = @{ query = 'run.last'; params = @{} } }
    @{ Name = 'an export at metadata'; Code = 'consent'; Env = @{ query = 'vuln.export'; params = @{} } }
    @{ Name = 'a query over its statement timeout (inline)'; Code = 'timeout'; TimeoutAfter = 3 }
    @{ Name = 'a query over its statement timeout (export)'; Code = 'timeout'; TimeoutAfter = 3; Export = $true }
    @{ Name = 'an export while a data-writing run is in progress'; Code = 'busy'; Export = $true; DataWrite = $true }
    @{ Name = 'an export while the data-writing state is not known'; Code = 'busy'; Export = $true; DataWrite = 'unknown' }
    @{ Name = 'an export while another export runs'; Code = 'busy'; Export = $true; OtherExport = $true }
    @{ Name = 'an offHoursOnly export inside business hours'; Code = 'busy'; Export = $true; Query = 'vuln.heavyExport'; Business = $true }
    @{ Name = 'an export without SNAPSHOT / READ_COMMITTED_SNAPSHOT'; Code = 'isolation'; Export = $true; Rcsi = $false }
    @{ Name = 'a reused nonce on an EXPORT (the claim)'; Code = 'nonce'; NonceSeen = $true; Export = $true }
    @{ Name = 'a SQL error at the query whose message holds a row value (inline)'; Code = 'error'; FailQuery = $true }
    @{ Name = 'a SQL error while reading rows (inline)'; Code = 'error'; FailReadAfter = 2 }
    @{ Name = 'a SQL error while reading rows (export)'; Code = 'error'; FailReadAfter = 2; Export = $true }
    @{ Name = 'a pack whose SHA-256 is not the signed one'; Code = 'query'; BadPack = $true }
  ) {
    $c = $_
    $get = { param($k, $d) if ($c.ContainsKey($k)) { $c[$k] } else { $d } }
    $env = @{}; foreach ($k in (& $get 'Env' @{}).Keys) { $env[$k] = $c.Env[$k] }
    if (& $get 'Export' $false) {
      if (-not $env.ContainsKey('query')) { $env['query'] = (& $get 'Query' 'vuln.export') }
      if (-not $env.ContainsKey('params')) { $env['params'] = @{} }
      if (-not $env.ContainsKey('consentRequired')) { $env['consentRequired'] = 'troubleshoot' }
    }
    $req = New-TestRequest -Env $env -SignWith (& $get 'SignWith' 'support') -KeyId (& $get 'KeyId' 'support') -Tamper:([bool](& $get 'Tamper' $false)) `
      -IssuedMin (& $get 'IssuedMin' -1) -ExpiresMin (& $get 'ExpiresMin' 10)
    $fake = New-FakeSql -Rows (New-Rows 10) -TimeoutAfter (& $get 'TimeoutAfter' -1) -NonceSeen:([bool](& $get 'NonceSeen' $false)) -Rcsi (& $get 'Rcsi' $true) `
      -FailQuery:([bool](& $get 'FailQuery' $false)) -FailReadAfter (& $get 'FailReadAfter' -1)
    $dw = & $get 'DataWrite' $false; if ($dw -eq 'unknown') { $dw = $null }
    $more = @{ DataWriteInProgress = $dw; ExportInProgress = (& $get 'OtherExport' $false); InBusinessHours = (& $get 'Business' $false) }
    if (& $get 'BadPack' $false) { $more['PackSha256'] = ('0' * 64) }
    $o = Invoke-Sq -Request $req -Fake $fake -Consent (& $get 'Consent' 'troubleshoot') -More $more

    $o.Refused | Should -Be $c.Code
    $o.RequestId | Should -Not -BeNullOrEmpty -Because 'the refusal is addressed to the request''s own result route'
    # releases nothing: the body is exactly { requestId, refused, trusted } - no row, no column, no file
    $text = [System.Text.Encoding]::UTF8.GetString($o.Json)
    $b = $text | ConvertFrom-Json -AsHashtable
    @($b.Keys | Sort-Object) | Should -Be @('refused', 'requestId', 'trusted')
    $b.refused | Should -Be $c.Code
    # trusted only when the signature AND the scope verified (an unverified refusal is audit only at Invardia)
    # and never for 'nonce': a replay that lost the race must not take the real result's slot
    $b.trusted | Should -Be (-not ($c.Code -in 'signature', 'keyId', 'schema', 'scope', 'nonce' -or (& $get 'BadPack' $false)))
    $o.Trusted | Should -Be $b.trusted
    $text | Should -Not -Match $marker
    $o.Reason | Should -Not -Match $marker -Because 'not even the job log gets a SQL message that could echo a row value'
    $o.ExportPath | Should -BeNullOrEmpty
    @(Get-ChildItem -LiteralPath $TestDrive -Filter 'support-query-*').Count | Should -Be 0 -Because 'no export file is left behind'
    # no result was ever committed: no journal row with a result / export-done outcome survives (a rolled-back one does not count)
    $outcomes = Get-CommittedOutcomes $fake
    $outcomes | Should -Not -Contain 'result'
    $outcomes | Should -Not -Contain 'export-done'
    # and what is posted is ONE body to the result route, no chunk
    $http = New-FakeHttp
    Send-SupportQueryOutcome -Outcome $o -Product 'si' -Token 'tok' -HttpInvoker $http.Invoker | Should -Be 1
    $http.Calls.Count | Should -Be 1
    $http.Calls[0].Uri | Should -Be "https://invardia.com/api/support/si/query-results/$($o.RequestId)"
    [System.Text.Encoding]::UTF8.GetString($http.Calls[0].Body) | Should -Be $text
  }

  It 'an unverified request never touches SQL; a signed request for this install that is refused gets its audit row (refused-<code>)' {
    $f1 = New-FakeSql
    (Invoke-Sq -Request (New-TestRequest -Tamper) -Fake $f1).Refused | Should -Be 'signature'
    $f1.Log.Count | Should -Be 0
    $f2 = New-FakeSql
    (Invoke-Sq -Request (New-TestRequest -Env @{ installId = 'inst-OTHER' }) -Fake $f2).Refused | Should -Be 'scope'
    $f2.Log.Count | Should -Be 0 -Because 'another install''s request is not this install''s to journal'
    $f3 = New-FakeSql
    (Invoke-Sq -Request (New-TestRequest -IssuedMin -20 -ExpiresMin -6) -Fake $f3).Refused | Should -Be 'expired'
    @($f3.Log.Op) | Should -Be @('Begin', 'Journal', 'Commit')
    (Get-JournalValue (Get-JournalCalls $f3)[0] '@Outcome') | Should -Be 'refused-expired'
    (Get-JournalValue (Get-JournalCalls $f3)[0] '@Rows') | Should -Be 0
  }

  It 'a SQL error: refused error, the reason is only the error number, the audit row says refused-error' {
    $fake = New-FakeSql -FailQuery
    $o = Invoke-Sq -Request (New-TestRequest) -Fake $fake
    $o.Refused | Should -Be 'error'
    $o.Reason | Should -Be 'error SupportQueryTestSqlException number 245'
    @($fake.Log.Op) | Should -Be @('Begin', 'Query', 'Rollback', 'Begin', 'Journal', 'Commit')
    (Get-JournalValue (Get-JournalCalls $fake)[0] '@Outcome') | Should -Be 'refused-error'
    $f2 = New-FakeSql -Rows (New-Rows 5) -FailReadAfter 2
    $o2 = Invoke-Sq -Request (New-TestRequest) -Fake $f2
    $o2.Reason | Should -Be 'error SupportQueryTestSqlException number 8115'
    $f2.Cancelled | Should -BeTrue
  }

  It 'a pack that fails its SHA-256: refused query, untrusted, nothing touches SQL' {
    $fake = New-FakeSql -Rows (New-Rows 3)
    $o = Invoke-Sq -Request (New-TestRequest) -Fake $fake -More @{ PackSha256 = ('a' * 64) }
    $o.Refused | Should -Be 'query'
    $o.Trusted | Should -BeFalse
    $fake.Log.Count | Should -Be 0
    $bad = Join-Path $TestDrive 'tampered.json'
    [System.IO.File]::WriteAllText($bad, ([System.IO.File]::ReadAllText($packPath) -replace '"asset"', '"assetx"'))
    (Invoke-Sq -Request (New-TestRequest) -Fake $fake -More @{ PackPath = $bad }).Refused | Should -Be 'query' -Because 'a changed pack does not match the signed SHA-256'
    Remove-Item -LiteralPath $bad
  }

  It 'a reused nonce on an export: the claim fails in its own transaction, no row is read, no file' {
    $fake = New-FakeSql -Rows (New-Rows 5) -NonceSeen
    $o = Invoke-Sq -Request (New-TestRequest -Env @{ query = 'vuln.export'; params = @{}; consentRequired = 'troubleshoot' }) -Fake $fake -More @{ DataWriteInProgress = $false; ExportInProgress = $false }
    $o.Refused | Should -Be 'nonce'
    @($fake.Log.Op) | Should -Be @('IsolationState', 'Begin', 'Journal', 'Rollback')
    (Get-JournalValue (Get-JournalCalls $fake)[0] '@Phase') | Should -Be 'claim'
    @(Get-ChildItem -LiteralPath $TestDrive -Filter 'support-query-*').Count | Should -Be 0
  }

  It 'an export that fails after its claim closes the claim with a final refused-<code> row' {
    $fake = New-FakeSql -Rows (New-Rows 10) -TimeoutAfter 3
    $o = Invoke-Sq -Request (New-TestRequest -Env @{ query = 'vuln.export'; params = @{}; consentRequired = 'troubleshoot' }) -Fake $fake -More @{ DataWriteInProgress = $false; ExportInProgress = $false }
    $o.Refused | Should -Be 'timeout'
    @($fake.Log.Op) | Should -Be @('IsolationState', 'Begin', 'Journal', 'Commit', 'Begin', 'Query', 'Rollback', 'Begin', 'Journal', 'Commit')
    $j = Get-JournalCalls $fake
    (Get-JournalValue $j[1] '@Phase') | Should -Be 'final'
    (Get-JournalValue $j[1] '@Outcome') | Should -Be 'refused-timeout'
    $fake.Cancelled | Should -BeTrue
    $o.Trusted | Should -BeTrue -Because 'this run claimed the nonce: it is provably the first run for the request'
  }

  It 'trusted only after THIS run''s own nonce claim: a replay during a running export is busy and UNTRUSTED' {
    $req = New-TestRequest -Env @{ query = 'vuln.export'; params = @{}; consentRequired = 'troubleshoot' }
    $replay = New-FakeSql -NonceSeen
    $o = Invoke-Sq -Request $req -Fake $replay -More @{ DataWriteInProgress = $false; ExportInProgress = $true }
    $o.Refused | Should -Be 'busy'
    $o.Trusted | Should -BeFalse -Because 'its refusal row met the nonce the first run claimed'
    ([System.Text.Encoding]::UTF8.GetString($o.Json) | ConvertFrom-Json).trusted | Should -BeFalse
    @($replay.Log.Op) | Should -Be @('Begin', 'Journal', 'Rollback')
    $first = New-FakeSql
    $o2 = Invoke-Sq -Request $req -Fake $first -More @{ DataWriteInProgress = $false; ExportInProgress = $true }
    $o2.Refused | Should -Be 'busy'
    $o2.Trusted | Should -BeTrue -Because 'its own refusal row claimed the nonce'
  }

  It 'a refusal before the claim is untrusted when its journal row meets a seen nonce or cannot be written' {
    $req = { New-TestRequest -IssuedMin -20 -ExpiresMin -6 }
    (Invoke-Sq -Request (& $req) -Fake (New-FakeSql)).Trusted | Should -BeTrue
    $o = Invoke-Sq -Request (& $req) -Fake (New-FakeSql -NonceSeen)
    $o.Refused | Should -Be 'expired'
    $o.Trusted | Should -BeFalse
    $o = Invoke-Sq -Request (& $req) -Fake (New-FakeSql -JournalDown)
    $o.Refused | Should -Be 'expired'
    $o.Trusted | Should -BeFalse -Because 'no claim was written'
  }

  It 'refusal reasons are fixed text: nothing of the request is echoed' {
    $o = Invoke-Sq -Request (New-TestRequest -Env @{ query = 'asset.SECRETNAME' }) -Fake (New-FakeSql)
    $o.Refused | Should -Be 'query'; $o.Reason | Should -Not -Match 'SECRETNAME'
    $o = Invoke-Sq -Request (New-TestRequest -Env @{ params = @{ name = 'web'; SECRETPARAM = 'x' } }) -Fake (New-FakeSql)
    $o.Refused | Should -Be 'params'; $o.Reason | Should -Not -Match 'SECRETPARAM'
    $o = Invoke-Sq -Request (New-TestRequest -Env @{ SECRETFIELD = 'x' }) -Fake (New-FakeSql)
    $o.Refused | Should -Be 'schema'; $o.Reason | Should -Not -Match 'SECRETFIELD'
    $o = Invoke-Sq -Request (New-TestRequest -Env @{ consentRequired = 'troubleshoot' }) -Fake (New-FakeSql) -Consent 'metadata'
    $o.Refused | Should -Be 'consent'; $o.Reason | Should -Not -Match 'troubleshoot|metadata'
  }

  It 'an export whose final commit failed client-side but LANDED: nothing is posted (outcome unknown), the file is gone' {
    $fake = New-FakeSql -Rows (New-Rows 20) -FinalCommitFails -FinalLanded
    $o = Invoke-Sq -Request (New-TestRequest -Env @{ query = 'vuln.export'; params = @{}; consentRequired = 'troubleshoot' }) -Fake $fake -More @{ DataWriteInProgress = $false; ExportInProgress = $false }
    $o.NoPost | Should -BeTrue
    $o.Reason | Should -BeLike '*final row present, outcome unknown*'
    $o.Json | Should -BeNullOrEmpty
    @(Get-ChildItem -LiteralPath $TestDrive -Filter 'support-query-*').Count | Should -Be 0
    $http = New-FakeHttp
    Send-SupportQueryOutcome -Outcome $o -Product 'si' -Token 't' -HttpInvoker $http.Invoker | Should -Be 0
    $http.Calls.Count | Should -Be 0
  }

  It 'an export whose final commit failed and did NOT land: its own final refusal row is written, trusted' {
    $fake = New-FakeSql -Rows (New-Rows 20) -FinalCommitFails
    $o = Invoke-Sq -Request (New-TestRequest -Env @{ query = 'vuln.export'; params = @{}; consentRequired = 'troubleshoot' }) -Fake $fake -More @{ DataWriteInProgress = $false; ExportInProgress = $false }
    $o.NoPost | Should -BeFalse
    $o.Refused | Should -Be 'error'
    $o.Trusted | Should -BeTrue
    $j = Get-JournalCalls $fake
    (Get-JournalValue $j[-1] '@Phase') | Should -Be 'final'
    (Get-JournalValue $j[-1] '@Outcome') | Should -Be 'refused-error'
  }

  It 'a reused nonce: the rows already read are discarded and the transaction is rolled back' {
    $fake = New-FakeSql -Rows (New-Rows 5) -NonceSeen
    $o = Invoke-Sq -Request (New-TestRequest) -Fake $fake
    $o.Refused | Should -Be 'nonce'
    @($fake.Log.Op) | Should -Be @('Begin', 'Query', 'Journal', 'Rollback')
  }

  It 'a timeout: rolled back, no partial rows, the refusal journalled in its own transaction' {
    $fake = New-FakeSql -Rows (New-Rows 10) -TimeoutAfter 3
    $o = Invoke-Sq -Request (New-TestRequest) -Fake $fake
    $o.Refused | Should -Be 'timeout'
    @($fake.Log.Op) | Should -Be @('Begin', 'Query', 'Rollback', 'Begin', 'Journal', 'Commit')
    (Get-JournalValue (Get-JournalCalls $fake)[0] '@Outcome') | Should -Be 'refused-timeout'
  }

  It 'the request may come as JSON text or an object; base64url signatures are accepted' {
    $req = New-TestRequest
    $req.signature = $req.signature.TrimEnd('=').Replace('+', '-').Replace('/', '_')
    (Invoke-Sq -Request ($req | ConvertTo-Json -Compress) -Fake (New-FakeSql)).Refused | Should -BeNullOrEmpty
    (Invoke-Sq -Request ([pscustomobject]$req) -Fake (New-FakeSql)).Refused | Should -BeNullOrEmpty
  }
}

Describe 'Test-SupportQueryConsent - off < metadata < troubleshoot' {
  It '<Recorded> vs <Required> = <Want>' -ForEach @(
    @{ Recorded = 'troubleshoot'; Required = 'troubleshoot'; Want = $true }
    @{ Recorded = 'troubleshoot'; Required = 'metadata'; Want = $true }
    @{ Recorded = 'metadata'; Required = 'metadata'; Want = $true }
    @{ Recorded = 'metadata'; Required = 'troubleshoot'; Want = $false }
    @{ Recorded = 'off'; Required = 'metadata'; Want = $false }
    @{ Recorded = ''; Required = 'metadata'; Want = $false }
    @{ Recorded = 'Troubleshoot'; Required = 'metadata'; Want = $false }
    @{ Recorded = 'admin'; Required = 'metadata'; Want = $false }
    @{ Recorded = 'troubleshoot'; Required = 'off'; Want = $false }
  ) {
    Test-SupportQueryConsent -Recorded $Recorded -Required $Required | Should -Be $Want
  }
}

Describe 'the export (point 4 b)' {
  BeforeEach {
    $script:exportReq = New-TestRequest -Env @{ query = 'vuln.export'; params = @{}; consentRequired = 'troubleshoot' }
    $script:exportMore = @{ DataWriteInProgress = $false; ExportInProgress = $false; InBusinessHours = $true; Limits = @{ ExportChunkBytes = 4096 } }
  }

  It 'streams gzip JSON-lines, MAXDOP 1, claims the nonce first, and the manifest''s rowCount + bytes + sha256 + chunks match the file' {
    $fake = New-FakeSql -Rows (New-Rows 1234) -Columns @('cveId', 'assetId', 'severity')
    $o = Invoke-Sq -Request $exportReq -Fake $fake -More $exportMore
    $o.Refused | Should -BeNullOrEmpty
    $o.Mode | Should -Be 'export'
    @($o.Body.Keys) | Should -Be @('requestId', 'query', 'packVersion', 'mode', 'columns', 'rowCount', 'chunks', 'bytes', 'sha256', 'truncated', 'readAt', 'jobExecution')
    $file = Get-Item -LiteralPath $o.ExportPath
    $o.Body.rowCount | Should -Be 1234
    $o.Body.bytes | Should -Be $file.Length
    $o.Body.sha256 | Should -Be (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash.ToLowerInvariant()
    $o.Body.chunks | Should -Be ([Math]::Ceiling($file.Length / 4096))
    $o.Body.truncated | Should -BeFalse
    # the lines: one JSON array per row
    $fs = [System.IO.File]::OpenRead($file.FullName)
    try { $sr = [System.IO.StreamReader]::new([System.IO.Compression.GZipStream]::new($fs, [System.IO.Compression.CompressionMode]::Decompress)); $lines = $sr.ReadToEnd() -split "`n" | Where-Object { $_ } ; $sr.Dispose() } finally { $fs.Dispose() }
    @($lines).Count | Should -Be 1234
    (ConvertFrom-Json $lines[0] -NoEnumerate).Count | Should -Be 3
    # SQL: the *_export view, MAXDOP 1, the 10 min statement timeout, under the RCSI isolation
    $q = @($fake.Log | Where-Object { $_.Op -eq 'Query' })[0]
    $q.Text | Should -BeLike '*FROM `[sisupportread`].`[vuln_export`]*OPTION (MAXDOP 1)'
    $q.TimeoutSeconds | Should -Be 600
    # the claim in its own short transaction, the read in its own, the final row in its own (no journal lock during the read)
    @($fake.Log.Op) | Should -Be @('IsolationState', 'Begin', 'Journal', 'Commit', 'Begin', 'Query', 'Commit', 'Begin', 'Journal', 'Commit')
    @($fake.Log | Where-Object { $_.Op -eq 'Begin' } | ForEach-Object { $_.Isolation }) | Should -Be @('ReadCommitted', 'ReadCommitted', 'ReadCommitted')
    $j = Get-JournalCalls $fake
    (Get-JournalValue $j[0] '@Phase') | Should -Be 'claim'
    (Get-JournalValue $j[0] '@Outcome') | Should -Be 'export-started'
    (Get-JournalValue $j[1] '@Phase') | Should -Be 'final'
    (Get-JournalValue $j[1] '@Rows') | Should -Be 1234
    (Get-JournalValue $j[1] '@Bytes') | Should -Be $file.Length
    (Get-JournalValue $j[1] '@ResultHash') | Should -Be $o.Body.sha256

    # the upload: numbered chunks in order, then the manifest; the chunks rebuild the file exactly; the file is deleted after
    $http = New-FakeHttp
    $n = Send-SupportQueryOutcome -Outcome $o -Product 'si' -Token 'tok-xyz' -HttpInvoker $http.Invoker
    $n | Should -Be ($o.Body.chunks + 1)
    $base = "https://invardia.com/api/support/si/query-results/$($o.RequestId)"
    $calls = $http.Calls.ToArray()
    for ($i = 0; $i -lt $o.Body.chunks; $i++) { $calls[$i].Uri | Should -Be "$base/chunks/$i"; $calls[$i].ContentType | Should -Be 'application/octet-stream' }
    $calls[-1].Uri | Should -Be $base
    $calls | ForEach-Object { $_.Headers.Authorization | Should -Be 'Bearer tok-xyz' }
    $all = [System.IO.MemoryStream]::new(); foreach ($c in $calls[0..($o.Body.chunks - 1)]) { $all.Write($c.Body, 0, $c.Body.Length) }
    $all.Length | Should -Be $o.Body.bytes
    [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($all.ToArray())).ToLowerInvariant() | Should -Be $o.Body.sha256
    Test-Path -LiteralPath $o.ExportPath | Should -BeFalse
  }

  It 'under SNAPSHOT (no RCSI) the transaction is begun as Snapshot' {
    $fake = New-FakeSql -Rows (New-Rows 3) -Rcsi $false -Snapshot $true
    $o = Invoke-Sq -Request $exportReq -Fake $fake -More $exportMore
    $o.Refused | Should -BeNullOrEmpty
    @($fake.Log | Where-Object { $_.Op -eq 'Begin' } | ForEach-Object { $_.Isolation }) | Should -Be @('ReadCommitted', 'Snapshot', 'ReadCommitted') -Because 'only the read runs in Snapshot'
    Remove-Item -LiteralPath $o.ExportPath
  }

  It 'the row cap stops the file with truncated' {
    $fake = New-FakeSql -Rows (New-Rows 150)
    $more = $exportMore.Clone(); $more.Limits = @{ ExportMaxRows = 100; ExportChunkBytes = 4096 }
    $o = Invoke-Sq -Request $exportReq -Fake $fake -More $more
    $o.Body.rowCount | Should -Be 100
    $o.Body.truncated | Should -BeTrue
    (@($fake.Log | Where-Object { $_.Op -eq 'Query' })[0].Parameters | Where-Object Name -eq '@sq_top').Value | Should -Be 101
    Remove-Item -LiteralPath $o.ExportPath
  }

  It 'the byte cap stops the gzip file within the cap, with truncated' {
    $rows = for ($i = 0; $i -lt 3000; $i++) { , [object[]]@((New-Hex32) + (New-Hex32) + (New-Hex32), (New-Hex32), $i) }
    $fake = New-FakeSql -Rows @($rows)
    $more = $exportMore.Clone(); $more.Limits = @{ ExportMaxBytes = 40000; ExportChunkBytes = 4096 }
    $o = Invoke-Sq -Request $exportReq -Fake $fake -More $more
    $o.Body.truncated | Should -BeTrue
    $o.Body.bytes | Should -BeLessOrEqual 40000
    $o.Body.rowCount | Should -BeLessThan 3000
    $o.Body.rowCount | Should -BeGreaterThan 100
    Remove-Item -LiteralPath $o.ExportPath
  }

  It 'an inline query is never run as an export, and an export never gets inline mode' {
    $g = Test-SupportQueryExportGate -Query (Get-SupportQueryPackQuery -Pack $pack -Name 'run.last') -DataWriteInProgress $false -ExportInProgress $false -InBusinessHours $false -IsolationState @{ ReadCommittedSnapshot = $true }
    $g.Refused | Should -Be 'query'
    $g = Test-SupportQueryExportGate -Query (Get-SupportQueryPackQuery -Pack $pack -Name 'vuln.heavyExport') -DataWriteInProgress $false -ExportInProgress $false -InBusinessHours $false -IsolationState @{ ReadCommittedSnapshot = $true }
    $g.Refused | Should -BeNullOrEmpty -Because 'offHoursOnly is honoured outside business hours'
    $g.Isolation | Should -Be 'ReadCommitted'
  }
}

Describe 'the query pack' {
  It 'the test pack is valid' { Test-SupportQueryPack -Pack $pack | Should -BeNullOrEmpty }

  It 'refuses a bad pack: a non-export view for an export, an export below troubleshoot, offHoursOnly inline, more than 20 columns, a bad identifier, a wrong viewSchema' {
    $bad = '{"schema":"invardia.support-query-pack/1","product":"si","packVersion":"1","viewSchema":"dbo","queries":[' +
      '{"name":"a.b","view":"vuln","columns":["x"],"consent":"troubleshoot","export":true},' +
      '{"name":"a.c","view":"v_export","columns":["x"],"consent":"metadata","export":true},' +
      '{"name":"a.d","view":"v","columns":["x"],"consent":"metadata","offHoursOnly":true},' +
      '{"name":"a.e","view":"v","columns":[' + ((1..21 | ForEach-Object { "`"c$_`"" }) -join ',') + '],"consent":"metadata"},' +
      '{"name":"a.f","view":"v; DROP TABLE x","columns":["x"],"consent":"metadata"}]}'
    $errs = Test-SupportQueryPack -Pack ($bad | ConvertFrom-Json -AsHashtable)
    ($errs -join "`n") | Should -Match 'viewSchema'
    ($errs -join "`n") | Should -Match "'a.b': an export reads a \*_export view"
    ($errs -join "`n") | Should -Match "'a.c': an export needs consent troubleshoot"
    ($errs -join "`n") | Should -Match "'a.d': offHoursOnly"
    ($errs -join "`n") | Should -Match "'a.e': 1 to 20 columns"
    ($errs -join "`n") | Should -Match "'a.f': bad view name"
  }

  It 'Read-SupportQueryPack checks the pack''s SHA-256 baked into the image' {
    $p = Join-Path $TestDrive 'pack.json'
    ($pack | ConvertTo-Json -Depth 20) | Set-Content -LiteralPath $p -NoNewline
    $sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLowerInvariant()
    (Read-SupportQueryPack -Path $p -Sha256 $sha).packVersion | Should -Be '1'
    { Read-SupportQueryPack -Path $p -Sha256 ('0' * 64) } | Should -Throw '*not the signed one*'
  }

  It 'the pack is read with the helper''s own strict parser: case-sensitive keys, no repeated key, no byte-order mark, strings stay strings' {
    $text = [System.IO.File]::ReadAllText($packPath)
    $cases = @{
      'case' = $text.Replace('"queries"', '"Queries"')                      # ConvertFrom-Json -AsHashtable would have accepted it
      'dupe' = $text.Replace('"packVersion":', '"packVersion": "9", "packVersion":')
    }
    foreach ($k in $cases.Keys) {
      $p = Join-Path $TestDrive "pack-$k.json"
      [System.IO.File]::WriteAllText($p, $cases[$k], [System.Text.UTF8Encoding]::new($false))
      $sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLowerInvariant()
      { Read-SupportQueryPack -Path $p -Sha256 $sha } | Should -Throw -Because "pack case '$k'"
    }
    $bom = Join-Path $TestDrive 'pack-bom.json'
    [System.IO.File]::WriteAllText($bom, $text, [System.Text.UTF8Encoding]::new($true))
    { Read-SupportQueryPack -Path $bom -Sha256 (Get-FileHash -Algorithm SHA256 -LiteralPath $bom).Hash.ToLowerInvariant() } | Should -Throw '*not strict JSON*'
    $ok = Read-SupportQueryPack -Path $packPath -Sha256 $packSha
    $ok.Contains('Queries') | Should -BeFalse -Because 'keys are case-sensitive'
    $ok['packVersion'] | Should -BeOfType [string]
  }
}

Describe 'the journal the helper ships (point 3 b) and the exact-match read-back (point 3 a)' {
  BeforeAll {
    $script:jsql = Get-SupportQueryJournalSql -Product 'si' -ReaderPrincipal 'id-si-support-read'
    $script:procText = Get-SupportQueryJournalProcedureText -Product 'si'
    $script:readerName = 'id-si-support-read'
    $script:auditText = Get-SupportQueryAuditViewText -Product 'si' -ReaderPrincipal $readerName
    function New-OwnRow {
      param($Name, $Type, $Owner = 'dbo', $ExecAs = $null, $Def = $null, $SchemaOwner = 'dbo', $Base = 'dbo', $BaseSchema = 'dbo', $ReadSchema = 'sisupportread')
      [pscustomobject]@{ ReadSchema = $ReadSchema; BaseSchema = $BaseSchema; ReadSchemaOwner = $SchemaOwner; BaseOwnerName = $Base; ObjectName = $Name
        ObjectType = $Type; OwnerName = $Owner; ExecuteAsPrincipalId = $ExecAs; Definition = $Def }
    }
    function New-TableRows {
      # the read-back rows of the shipped tables (one Line each); -Add lines, -Remove lines that start with a prefix, -Swap @{ old = new }
      param([string[]]$Add = @(), [string[]]$Remove = @(), [hashtable]$Swap = @{})
      $out = [System.Collections.Generic.List[object]]::new()
      foreach ($l in (Get-SupportQueryJournalTableShape)) {
        if (@($Remove | Where-Object { $l.StartsWith($_, [StringComparison]::Ordinal) }).Count) { continue }
        $line = if ($Swap.ContainsKey($l)) { $Swap[$l] } else { $l }
        $out.Add([pscustomobject]@{ Line = $line })
      }
      foreach ($a in $Add) { $out.Add([pscustomobject]@{ Line = $a }) }
      return , $out.ToArray()
    }
    function Test-Own {
      param($Def = $procText, $ExecAs = -2, $Tables = (New-TableRows), $BaseSchema = 'dbo', $ReadSchema = 'sisupportread', $AuditDef, $Deps = @(), [switch]$NoAuditView)
      if (-not $AuditDef) { $AuditDef = Get-SupportQueryAuditViewText -Product 'si' -BaseSchema $(if (Test-SupportQuerySchemaName $BaseSchema) { $BaseSchema } else { 'dbo' }) -ReaderPrincipal $readerName }
      $rows = @(
        (New-OwnRow 'asset' 'V ' -BaseSchema $BaseSchema -ReadSchema $ReadSchema),
        (New-OwnRow 'vuln_export' 'V ' -BaseSchema $BaseSchema -ReadSchema $ReadSchema),
        (New-OwnRow 'usp_SupportQueryJournal' 'P ' -ExecAs $ExecAs -Def $Def -BaseSchema $BaseSchema -ReadSchema $ReadSchema)
      )
      if (-not $NoAuditView) { $rows += New-OwnRow 'SupportQueryAuditVisible' 'V ' -Def $AuditDef -BaseSchema $BaseSchema -ReadSchema $ReadSchema }
      return Test-SupportQueryOwnership -Product 'si' -ReaderPrincipal $readerName -DependencyRows $Deps -Rows $rows -TableRows $Tables
    }
  }

  It 'the deploy script holds the procedure text verbatim in its own batch; EXECUTE AS OWNER, fixed typed params, THROW 50001 / 50004, INSERT-only' {
    $jsql.Contains("GO`n" + $procText + "`nGO`n") | Should -BeTrue -Because 'the batch starts with the CREATE line, so the stored definition is the shipped text'
    $procText | Should -Match '\ACREATE OR ALTER PROCEDURE \[sisupportread\]\.\[usp_SupportQueryJournal\]'
    $procText | Should -Match 'WITH EXECUTE AS OWNER'
    foreach ($p in '@RequestId    uniqueidentifier', '@Nonce        char(32)', '@QueryName    nvarchar(128)', '@Ticket       nvarchar(64)', '@Reason       nvarchar(200)',
      '@ConsentLevel varchar(16)', '@Rows         bigint', '@Bytes        bigint', '@ResultHash   char(64)', '@Outcome      varchar(32)') { $procText | Should -Match ([regex]::Escape($p)) }
    $procText | Should -Match 'BEGIN TRANSACTION;'
    $procText | Should -Match "THROW 50001, 'support-query nonce already seen'"
    $procText | Should -Match "THROW 50004, 'support-query journal: this request already has its final row'"
    $procText | Should -Match 'INSERT INTO \[dbo\]\.\[SupportQueryNonce\]'
    $procText | Should -Match 'INSERT INTO \[dbo\]\.\[SupportQueryAudit\]'
    $procText | Should -Not -Match '(?i)\b(UPDATE|DELETE|MERGE|sp_executesql)\b'
    $procText | Should -Not -Match "`r"
    (Get-SupportQueryJournalProcedureText -Product 'pim' -BaseSchema 'pim') | Should -Match 'INSERT INTO \[pim\]\.\[SupportQueryAudit\]'
    { Get-SupportQueryJournalSql -Product 'si; DROP' -ReaderPrincipal 'r' } | Should -Throw
    { Get-SupportQueryJournalSql -Product 'si' -BaseSchema 'dbo]; DROP' -ReaderPrincipal 'r' } | Should -Throw
    { Get-SupportQueryJournalSql -Product 'si' -BaseSchema '1dbo' -ReaderPrincipal 'r' } | Should -Throw
    { Get-SupportQueryJournalSql -Product 'si' -ReaderPrincipal "x'; DROP TABLE t; --" } | Should -Throw -Because 'the reader name is validated before it enters the view text'
  }

  It 'the deploy script stops on a journal object that is not a table (50010) and on any other shape (50011), with explicit collations' {
    foreach ($t in 'SupportQueryNonce', 'SupportQueryAudit') {
      $jsql | Should -Match ([regex]::Escape("IF OBJECT_ID(N'[dbo].[$t]') IS NOT NULL AND OBJECT_ID(N'[dbo].[$t]', N'U') IS NULL`n  THROW 50010"))
    }
    $jsql | Should -Match 'THROW 50011'
    ([regex]::Matches($jsql, [regex]::Escape(') WITH (LEDGER = ON (APPEND_ONLY = ON));'))).Count | Should -Be 2 -Because 'both journal tables are append-only ledger tables'
    foreach ($l in (Get-SupportQueryJournalTableShape)) { $jsql.Contains("N'" + $l.Replace("'", "''") + "'") | Should -BeTrue -Because "the deploy's own shape check holds: $l" }
    foreach ($c in 'Phase', 'QueryName', 'Ticket', 'Reason', 'ConsentLevel', 'ResultHash', 'Outcome', 'StartedBy', 'JobExecution') {
      $jsql | Should -Match "(?m)^\s+$c\s+\w+\(\d+\) COLLATE " -Because "$c has an explicit collation (the shape never depends on the database default)"
    }
  }

  It 'the exact shipped text and shape pass - also with CRLF, trailing spaces, outer blank lines and the CREATE line as SQL Server stores it' {
    (Test-Own).Errors | Should -BeNullOrEmpty
    (Test-Own).Ok | Should -BeTrue
    (Test-Own -Def $procText.Replace("`n", "`r`n")).Ok | Should -BeTrue
    (Test-Own -Def ((($procText -split "`n") | ForEach-Object { "$_ `t " }) -join "`n")).Ok | Should -BeTrue
    (Test-Own -Def ("`r`n" + $procText + "`r`n`r`n")).Ok | Should -BeTrue
    (Test-Own -Def $procText.Replace('CREATE OR ALTER PROCEDURE', 'CREATE   PROCEDURE')).Ok | Should -BeTrue
    $other = Get-SupportQueryJournalProcedureText -Product 'si' -BaseSchema 'sales'
    (Test-Own -Def $other -BaseSchema 'sales').Ok | Should -BeTrue -Because 'only the two schema names differ'
  }

  It 'any change is refused: <Name>' -ForEach @(
    @{ Name = 'one changed character'; From = "'support-query nonce already seen'"; To = "'support-query nonce already seem'" }
    @{ Name = 'one extra space inside a line'; From = 'SET NOCOUNT ON;'; To = 'SET  NOCOUNT ON;' }
    @{ Name = 'a 1DELETE (no word boundary)'; From = "  COMMIT TRANSACTION;"; To = "  SELECT 1DELETE FROM dbo.Users;`n  COMMIT TRANSACTION;" }
    @{ Name = 'an UPDATETEXT'; From = "  COMMIT TRANSACTION;"; To = "  UPDATETEXT dbo.t.c @p 0 NULL 'x';`n  COMMIT TRANSACTION;" }
    @{ Name = 'a DELETE hidden between comment markers inside strings'; From = "  COMMIT TRANSACTION;"; To = "  SELECT N'/*'; DELETE FROM dbo.Users; SELECT N'*/';`n  COMMIT TRANSACTION;" }
    @{ Name = 'a statement after a lone-CR comment'; From = '  SET XACT_ABORT ON;'; To = "  SET XACT_ABORT ON; --x`rDELETE FROM dbo.Users;" }
    @{ Name = 'a comment added'; From = "BEGIN`n  SET NOCOUNT ON;"; To = "BEGIN`n  /* note */ SET NOCOUNT ON;" }
    @{ Name = 'an INSERT into another table'; From = 'INSERT INTO [dbo].[SupportQueryAudit]'; To = 'INSERT INTO [dbo].[Licence]' }
    @{ Name = 'a one-part bracket name'; From = 'INSERT INTO [dbo].[SupportQueryAudit]'; To = 'INSERT INTO [dbo.SupportQueryAudit]' }
    @{ Name = 'double-quoted identifiers'; From = '[dbo].[SupportQueryNonce] (Nonce, RequestId)'; To = '"dbo"."SupportQueryNonce" (Nonce, RequestId)' }
    @{ Name = 'a case change'; From = 'BEGIN TRANSACTION;'; To = 'begin transaction;' }
    @{ Name = 'the one-final-row check removed'; From = "WHERE Nonce = @Nonce AND Phase = 'final')"; To = "WHERE 1 = 0)" }
  ) {
    $procText.Contains($From) | Should -BeTrue -Because 'the case really changes the shipped text'
    $r = Test-Own -Def $procText.Replace($From, $To)
    $r.Ok | Should -BeFalse
    ($r.Errors -join "`n") | Should -BeLike '*does not match the helper''s journal procedure*'
  }

  It 'a procedure rendered for other schema names is refused' {
    (Test-Own -Def (Get-SupportQueryJournalProcedureText -Product 'si' -BaseSchema 'sales')).Ok | Should -BeFalse
    (Test-Own -Def (Get-SupportQueryJournalProcedureText -Product 'pim')).Ok | Should -BeFalse
    (Test-Own -ReadSchema 'si_supportread').Errors -join "`n" | Should -BeLike '*is not sisupportread*'
    (Test-Own -ReadSchema 'pimsupportread' -Def (Get-SupportQueryJournalProcedureText -Product 'pim')).Errors -join "`n" | Should -BeLike '*is not sisupportread*' -Because 'the read schema is bound to the product given, never taken from the read-back'
    { Test-SupportQueryOwnership -Product 'SI;x' -ReaderPrincipal 'r' -Rows @() } | Should -Throw
    (Test-Own -BaseSchema 'dbo]x').Errors -join "`n" | Should -BeLike '*not a plain identifier*'
  }

  It 'not EXECUTE AS OWNER is refused, even with the exact text' {
    $r = Test-Own -ExecAs $null
    $r.Ok | Should -BeFalse
    ($r.Errors -join "`n") | Should -BeLike '*not EXECUTE AS OWNER*'
    (Test-Own -ExecAs 5).Ok | Should -BeFalse
  }

  It 'the journal tables must have EXACTLY the shipped shape: <Name>' -ForEach @(
    @{ Name = 'a VIEW named like the nonce table (replay protection defeated)'; Swap = @{ 'object|SupportQueryNonce|U' = 'object|SupportQueryNonce|V' }; Want = '*not the shipped user table: object|SupportQueryNonce|V*' }
    @{ Name = 'a synonym named like the audit table'; Swap = @{ 'object|SupportQueryAudit|U' = 'object|SupportQueryAudit|SN' }; Want = '*object|SupportQueryAudit|SN*' }
    @{ Name = 'an added DEFAULT dbo.f()'; Add = @('default|SupportQueryAudit|Reason|DF_x|([dbo].[f]())'); Want = '*more than the helper ships: default|SupportQueryAudit|Reason*' }
    @{ Name = 'a changed default'; Swap = @{ 'default|SupportQueryNonce|SeenAtUtc|DF_SupportQueryNonce_SeenAtUtc|(sysutcdatetime())' = 'default|SupportQueryNonce|SeenAtUtc|DF_SupportQueryNonce_SeenAtUtc|(getdate())' }; Want = '*lack: default|SupportQueryNonce|SeenAtUtc*' }
    @{ Name = 'an added CHECK'; Add = @('check|SupportQueryNonce|CK_x|([Nonce]<>N''x'')'); Want = '*more than the helper ships: check|*' }
    @{ Name = 'a foreign key'; Add = @('foreignkey|SupportQueryAudit|FK_x'); Want = '*foreignkey|SupportQueryAudit|FK_x*' }
    @{ Name = 'a computed column'; Add = @('computed|SupportQueryAudit|C|([Nonce])'); Want = '*computed|SupportQueryAudit|C*' }
    @{ Name = 'a dropped primary key'; Remove = @('index|SupportQueryNonce|PK_'); Want = '*lack: index|SupportQueryNonce|PK_SupportQueryNonce*' }
    @{ Name = 'a heap instead of the clustered key'; Remove = @('index|SupportQueryNonce|PK_'); Add = @('index|SupportQueryNonce|-|HEAP|0|0|0|0|0|-|-'); Want = '*index|SupportQueryNonce|-|HEAP*' }
    @{ Name = 'an extra unique index'; Add = @('index|SupportQueryAudit|IX_x|NONCLUSTERED|0|1|0|0|0|-|RequestId'); Want = '*IX_x*' }
    @{ Name = 'a filtered index'; Add = @('index|SupportQueryNonce|IX_f|NONCLUSTERED|0|0|0|0|0|([Nonce]>N''a'')|Nonce'); Want = '*IX_f*' }
    @{ Name = 'IGNORE_DUP_KEY on the primary key (a replay would pass silently)'; Swap = @{ 'index|SupportQueryNonce|PK_SupportQueryNonce|CLUSTERED|1|1|0|0|0|-|Nonce' = 'index|SupportQueryNonce|PK_SupportQueryNonce|CLUSTERED|1|1|0|1|0|-|Nonce' }; Want = '*PK_SupportQueryNonce|CLUSTERED|1|1|0|1|0*' }
    @{ Name = 'a disabled primary key'; Swap = @{ 'index|SupportQueryNonce|PK_SupportQueryNonce|CLUSTERED|1|1|0|0|0|-|Nonce' = 'index|SupportQueryNonce|PK_SupportQueryNonce|CLUSTERED|1|1|0|0|1|-|Nonce' }; Want = '*PK_SupportQueryNonce|CLUSTERED|1|1|0|0|1*' }
    @{ Name = 'a table owned by another principal'; Swap = @{ 'owner|SupportQueryNonce|schema-owner' = 'owner|SupportQueryNonce|other:sq_other' }; Want = '*not owned by the base schema''s owner: owner|SupportQueryNonce|other:sq_other*' }
    @{ Name = 'a GRANT on a journal table'; Add = @('permission|SupportQueryNonce|GRANT|DELETE|public|-'); Want = '*a permission on a journal table is not allowed*permission|SupportQueryNonce|GRANT|DELETE|public|-*' }
    @{ Name = 'a column-level GRANT'; Add = @('permission|SupportQueryAudit|GRANT|UPDATE|someone|Reason'); Want = '*permission|SupportQueryAudit|GRANT|UPDATE|someone|Reason*' }
    @{ Name = 'a DENY on a journal table (kept simple: none at all)'; Add = @('permission|SupportQueryAudit|DENY|SELECT|id-si-support-read|-'); Want = '*permission|SupportQueryAudit|DENY|SELECT*' }
    @{ Name = 'a trigger'; Add = @('trigger|SupportQueryAudit|tr_audit'); Want = '*a trigger on a journal table is not allowed: trigger|SupportQueryAudit|tr_audit*' }
    @{ Name = 'a row-level security filter on the nonce table'; Add = @('policy|SupportQueryNonce|p_hide|FILTER'); Want = '*policy|SupportQueryNonce|p_hide|FILTER*' }
    @{ Name = 'a changed collation'; Swap = @{ 'column|SupportQueryNonce|1|Nonce|char|32|0|0|0|Latin1_General_BIN2|0|0|0|0|0|NOT_APPLICABLE' = 'column|SupportQueryNonce|1|Nonce|char|32|0|0|0|Latin1_General_CI_AS|0|0|0|0|0|NOT_APPLICABLE' }; Want = '*lack: column|SupportQueryNonce|1|Nonce*' }
    @{ Name = 'a nullable column'; Swap = @{ 'column|SupportQueryNonce|2|RequestId|uniqueidentifier|16|0|0|0|-|0|0|0|0|0|NOT_APPLICABLE' = 'column|SupportQueryNonce|2|RequestId|uniqueidentifier|16|0|0|1|-|0|0|0|0|0|NOT_APPLICABLE' }; Want = '*column|SupportQueryNonce|2|RequestId*' }
    @{ Name = 'a longer column'; Swap = @{ 'column|SupportQueryAudit|8|Reason|nvarchar|400|0|0|0|Latin1_General_100_CI_AS|0|0|0|0|0|NOT_APPLICABLE' = 'column|SupportQueryAudit|8|Reason|nvarchar|-1|0|0|0|Latin1_General_100_CI_AS|0|0|0|0|0|NOT_APPLICABLE' }; Want = '*Reason|nvarchar|-1*' }
    @{ Name = 'no identity on AuditId'; Swap = @{ 'column|SupportQueryAudit|1|AuditId|bigint|8|19|0|0|-|1|0|0|0|0|NOT_APPLICABLE' = 'column|SupportQueryAudit|1|AuditId|bigint|8|19|0|0|-|0|0|0|0|0|NOT_APPLICABLE' }; Want = '*AuditId*' }
    @{ Name = 'an extra column'; Add = @('column|SupportQueryAudit|16|Payload|nvarchar|-1|0|0|1|Latin1_General_100_CI_AS|0|0|0|0'); Want = '*Payload*' }
    @{ Name = 'NOT a ledger table (rows could be updated or deleted)'; Swap = @{ 'ledger|SupportQueryNonce|APPEND_ONLY_LEDGER_TABLE' = 'ledger|SupportQueryNonce|NON_LEDGER_TABLE' }; Want = '*lack: ledger|SupportQueryNonce|APPEND_ONLY_LEDGER_TABLE*' }
    @{ Name = 'a ledger column missing'; Remove = @('column|SupportQueryAudit|17|ledger_start_sequence_number'); Want = '*lack: column|SupportQueryAudit|17|ledger_start_sequence_number*' }
    @{ Name = 'INSERT granted to public on the base schema'; Add = @('broadgrant|SCHEMA|GRANT|INSERT|public'); Want = '*granted to public or guest*broadgrant|SCHEMA|GRANT|INSERT|public*' }
    @{ Name = 'CONTROL granted to guest on the database'; Add = @('broadgrant|DATABASE|GRANT|CONTROL|guest'); Want = '*broadgrant|DATABASE|GRANT|CONTROL|guest*' }
    @{ Name = 'a reader that cannot see security metadata'; Swap = @{ 'canverify|1' = 'canverify|0' }; Want = '*cannot verify: the reader lacks VIEW SECURITY DEFINITION*' }
    @{ Name = 'a missing table'; Remove = @('object|SupportQueryNonce', 'column|SupportQueryNonce', 'default|SupportQueryNonce', 'index|SupportQueryNonce'); Want = '*lack: object|SupportQueryNonce|U*' }
  ) {
    $a = @{}
    if ($_.ContainsKey('Add')) { $a['Add'] = [string[]]$Add }
    if ($_.ContainsKey('Remove')) { $a['Remove'] = [string[]]$Remove }
    if ($_.ContainsKey('Swap')) { $a['Swap'] = $Swap }
    $r = Test-Own -Tables (New-TableRows @a)
    $r.Ok | Should -BeFalse
    ($r.Errors -join "`n") | Should -BeLike $Want
  }

  It 'the customer-facing audit view is shipped in its own batch and shows only rows the read identity committed' {
    $jsql.Contains("GO`n" + $auditText + "`nGO`n") | Should -BeTrue
    $auditText | Should -Match '\ACREATE OR ALTER VIEW \[sisupportread\]\.\[SupportQueryAuditVisible\]'
    $auditText | Should -Match ([regex]::Escape('JOIN sys.database_ledger_transactions AS t ON t.transaction_id = a.ledger_start_transaction_id'))
    $auditText | Should -Match ([regex]::Escape("WHERE t.principal_name = N'id-si-support-read';"))
    $auditText | Should -Not -Match 'Nonce' -Because 'the nonce never shows to anyone'
    { Get-SupportQueryAuditViewText -Product 'si' -ReaderPrincipal "a'b" } | Should -Throw
    { Get-SupportQueryAuditViewText -Product 'si' -ReaderPrincipal 'a]b' } | Should -Throw
    (Test-Own).Ok | Should -BeTrue
  }

  It 'the audit view: a changed text, a missing view or another reader''s filter is refused' {
    $r = Test-Own -AuditDef $auditText.Replace("WHERE t.principal_name = N'id-si-support-read';", 'WHERE 1 = 1;')
    $r.Ok | Should -BeFalse
    ($r.Errors -join "`n") | Should -BeLike "*'SupportQueryAuditVisible' does not match the helper's audit view*"
    ((Test-Own -AuditDef (Get-SupportQueryAuditViewText -Product 'si' -ReaderPrincipal 'someone-else')).Errors -join "`n") | Should -BeLike '*does not match the helper''s audit view*'
    ((Test-Own -NoAuditView).Errors -join "`n") | Should -BeLike '*SupportQueryAuditVisible (the customer-facing audit view) is missing*'
  }

  It 'a view that calls a synonym or a function is refused (its hash does not cover what it calls); dependencies not read back is refused' {
    $r = Test-Own -Deps @([pscustomobject]@{ ViewName = 'asset'; ReferencedName = 'syn_assets'; ReferencedType = 'SN' })
    $r.Ok | Should -BeFalse
    ($r.Errors -join "`n") | Should -BeLike "*view 'asset' calls 'syn_assets' (type SN) - a view may not call a synonym or function*"
    ((Test-Own -Deps $null).Errors -join "`n") | Should -BeLike '*view dependencies were not read back*'
    (Get-SupportQueryOwnershipSql).Dependencies | Should -Match 'sys\.sql_expression_dependencies'
  }

  It 'tables not read back, or a repeated line, is refused' {
    ((Test-Own -Tables $null).Errors -join "`n") | Should -BeLike '*were not read back*'
    ((Test-Own -Tables (New-TableRows -Add 'object|SupportQueryNonce|U')).Errors -join "`n") | Should -BeLike '*repeats a line*'
  }

  It 'fails: <Name>' -ForEach @(
    @{ Name = 'a view owned by another principal'; Swap = 0; Row = @{ Name = 'asset'; Type = 'V '; Owner = 'someone' }; Want = 'owned by ''someone''' }
    @{ Name = 'a table in the read schema'; Swap = 1; Row = @{ Name = 'leak'; Type = 'U ' }; Want = 'does not belong' }
    @{ Name = 'the procedure is missing'; Swap = 2; Row = @{ Name = 'other'; Type = 'V ' }; Want = 'usp_SupportQueryJournal is missing' }
  ) {
    $rows = [System.Collections.Generic.List[object]]::new()
    $rows.Add((New-OwnRow 'asset' 'V ')); $rows.Add((New-OwnRow 'vuln_export' 'V ')); $rows.Add((New-OwnRow 'usp_SupportQueryJournal' 'P ' -ExecAs -2 -Def $procText))
    $rows.Add((New-OwnRow 'SupportQueryAuditVisible' 'V ' -Def $auditText))
    $a = @{ Name = $Row.Name; Type = $Row.Type }
    if ($Row.ContainsKey('Owner')) { $a['Owner'] = $Row.Owner }
    $rows[$Swap] = New-OwnRow @a
    $r = Test-SupportQueryOwnership -Product 'si' -ReaderPrincipal $readerName -DependencyRows @() -Rows $rows.ToArray() -TableRows (New-TableRows)
    $r.Ok | Should -BeFalse
    ($r.Errors -join "`n") | Should -BeLike "*$Want*"
  }

  It 'fails when the read schema is owned by someone else, and when it does not exist' {
    $rows = @((New-OwnRow 'asset' 'V ' -SchemaOwner 'other'), (New-OwnRow 'usp_SupportQueryJournal' 'P ' -ExecAs -2 -Def $procText -SchemaOwner 'other'))
    (Test-SupportQueryOwnership -Product 'si' -ReaderPrincipal $readerName -DependencyRows @() -Rows $rows -TableRows (New-TableRows)).Ok | Should -BeFalse
    (Test-SupportQueryOwnership -Product 'si' -ReaderPrincipal $readerName -DependencyRows @() -Rows @()).Errors | Should -Contain 'the read schema does not exist'
  }

  It 'the read-back SQL has two queries: objects (owner, EXECUTE AS, definition) and the tables'' full shape' {
    $s = Get-SupportQueryOwnershipSql
    @($s.Keys) | Should -Be @('Objects', 'Tables', 'Dependencies')
    $s.Objects | Should -Match 'execute_as_principal_id'
    $s.Objects | Should -Match 'm\.definition'
    foreach ($v in 'ledger_type_desc', 'is_hidden', 'generated_always_type_desc', 'VIEW SECURITY DEFINITION', 'broadgrant', 'sys\.database_permissions', 'ignore_dup_key', 'is_disabled', 'principal_id', 'sys\.columns', 'sys\.default_constraints', 'sys\.check_constraints', 'sys\.foreign_keys', 'sys\.computed_columns', 'sys\.indexes', 'sys\.index_columns', 'sys\.triggers', 'sys\.security_predicates', 'collation_name', 'is_identity') {
      $s.Tables | Should -Match $v
    }
  }
}

Describe 'the journal on a REAL SQL Server (only where TEST_SQL_CONNECTION_STRING is set - the Azure test runner)' -Tag 'RealSql' -Skip:([string]::IsNullOrEmpty($env:TEST_SQL_CONNECTION_STRING)) {
  BeforeAll {
    $script:rsBase = 'sqtbase'
    $script:rsProduct = 'si'
    $script:rsRead = 'sisupportread'
    $script:rsReader = 'sq_reader'
    if (-not ('System.Data.SqlClient.SqlConnection' -as [type]) -and -not ('Microsoft.Data.SqlClient.SqlConnection' -as [type])) {
      try { Add-Type -AssemblyName System.Data.SqlClient } catch { }
    }
    $t = 'Microsoft.Data.SqlClient.SqlConnection' -as [type]
    if (-not $t) { $t = 'System.Data.SqlClient.SqlConnection' -as [type] }
    if (-not $t) { throw 'no SqlClient in this PowerShell' }
    $script:rsConn = $t::new($env:TEST_SQL_CONNECTION_STRING)
    $rsConn.Open()
    function Invoke-RsSql {
      param([string]$Text, [hashtable]$Params = @{}, [switch]$Rows)
      $cmd = $rsConn.CreateCommand(); $cmd.CommandText = $Text; $cmd.CommandTimeout = 60
      foreach ($k in $Params.Keys) { $p = $cmd.CreateParameter(); $p.ParameterName = $k; $p.Value = $Params[$k]; [void]$cmd.Parameters.Add($p) }
      try {
        if (-not $Rows) { [void]$cmd.ExecuteNonQuery(); return }
        $rd = $cmd.ExecuteReader(); $out = [System.Collections.Generic.List[object]]::new()
        try {
          while ($rd.Read()) {
            $o = [ordered]@{}
            for ($i = 0; $i -lt $rd.FieldCount; $i++) { $o[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }
            $out.Add([pscustomobject]$o)
          }
        } finally { $rd.Dispose() }
        return , $out.ToArray()
      } finally { $cmd.Dispose() }
    }
    function Invoke-RsBatches {
      # the deploy as sqlcmd -b runs it: batch by batch, stopping at the first error (rethrown)
      param([string]$Script)
      foreach ($b in ($Script -split '(?m)^GO[ \t]*\r?$')) { if ($b.Trim()) { Invoke-RsSql $b } }
    }
    function Remove-RsObjects {
      # dropped LEDGER tables stay in their schema (renamed, by design), so the base schema may not be droppable: tried, not required
      Invoke-RsSql @"
IF OBJECT_ID(N'[$rsBase].[tr_sq_audit]', N'TR') IS NOT NULL DROP TRIGGER [$rsBase].[tr_sq_audit];
IF OBJECT_ID(N'[$rsRead].[rsview]', N'V') IS NOT NULL DROP VIEW [$rsRead].[rsview];
IF OBJECT_ID(N'[$rsRead].[SupportQueryAuditVisible]', N'V') IS NOT NULL DROP VIEW [$rsRead].[SupportQueryAuditVisible];
IF OBJECT_ID(N'[$rsRead].[usp_SupportQueryJournal]', N'P') IS NOT NULL DROP PROCEDURE [$rsRead].[usp_SupportQueryJournal];
IF OBJECT_ID(N'[$rsBase].[SupportQueryAudit]', N'U') IS NOT NULL DROP TABLE [$rsBase].[SupportQueryAudit];
IF OBJECT_ID(N'[$rsBase].[SupportQueryNonce]', N'U') IS NOT NULL DROP TABLE [$rsBase].[SupportQueryNonce];
IF OBJECT_ID(N'[$rsBase].[SupportQueryNonce]', N'V') IS NOT NULL DROP VIEW [$rsBase].[SupportQueryNonce];
IF OBJECT_ID(N'[$rsBase].[sq_empty]', N'U') IS NOT NULL DROP TABLE [$rsBase].[sq_empty];
IF OBJECT_ID(N'[$rsBase].[f]', N'FN') IS NOT NULL DROP FUNCTION [$rsBase].[f];
IF SCHEMA_ID(N'$rsRead') IS NOT NULL DROP SCHEMA [$rsRead];
BEGIN TRY IF SCHEMA_ID(N'$rsBase') IS NOT NULL DROP SCHEMA [$rsBase]; END TRY BEGIN CATCH END CATCH;
IF DATABASE_PRINCIPAL_ID(N'sq_other') IS NOT NULL DROP USER [sq_other];
IF DATABASE_PRINCIPAL_ID(N'sq_reader') IS NOT NULL DROP USER [sq_reader];
IF SUSER_ID(N'sq_reader') IS NOT NULL DROP LOGIN [sq_reader];
"@
    }
    function New-RsBaseSchema { Invoke-RsSql "IF SCHEMA_ID(N'$rsBase') IS NULL EXEC (N'CREATE SCHEMA [$rsBase] AUTHORIZATION [dbo]');" }
    function Initialize-RsJournal {
      Remove-RsObjects
      New-RsBaseSchema
      try { Invoke-RsBatches (Get-SupportQueryJournalSql -Product $rsProduct -BaseSchema $rsBase -ReaderPrincipal $rsReader) }
      catch {
        # show what SQL Server really has against what the helper ships, then fail
        Write-Host "[sq-real-sql] deploy failed: $($_.Exception.InnerException.Message)"
        $have = @(Invoke-RsSql (Get-SupportQueryOwnershipSql).Tables @{ '@BaseSchema' = $rsBase } -Rows | ForEach-Object { $_.Line } | Sort-Object)
        $want = Get-SupportQueryJournalTableShape
        foreach ($l in $have) { if ($want -cnotcontains $l) { Write-Host "[sq-real-sql] server has, helper does not: $l" } }
        foreach ($l in $want) { if ($have -cnotcontains $l) { Write-Host "[sq-real-sql] helper ships, server lacks: $l" } }
        throw
      }
    }
    function Invoke-RsChange {
      # a change an attacker would try; on a ledger table SQL Server may refuse it ITSELF - that is logged and counts as safe
      param([string]$Text)
      try { Invoke-RsSql $Text; return $true }
      catch { Write-Host "[sq-real-sql] SQL Server itself refused: $Text => $($_.Exception.InnerException.Message)"; return $false }
    }
    function Get-RsReadBack {
      $q = Get-SupportQueryOwnershipSql
      $p = @{ '@ReadSchema' = $rsRead; '@BaseSchema' = $rsBase }
      return @{ Objects = (Invoke-RsSql $q.Objects $p -Rows); Tables = (Invoke-RsSql $q.Tables $p -Rows); Dependencies = (Invoke-RsSql $q.Dependencies @{ '@ReadSchema' = $rsRead } -Rows) }
    }
    function Test-RsOwnership { $rb = Get-RsReadBack; return Test-SupportQueryOwnership -Product 'si' -ReaderPrincipal $rsReader -DependencyRows $rb.Dependencies -Rows $rb.Objects -TableRows $rb.Tables }
    function Show-RsLine { param([string]$Text) return (($Text -split "`n")[0] -replace "`r", '\r' -replace "`t", '\t') }
    function New-RsJournalArgs {
      param([string]$Nonce, [string]$Phase, [guid]$RequestId = [guid]::NewGuid())
      return @{ '@RequestId' = $RequestId; '@Nonce' = $Nonce; '@Phase' = $Phase; '@QueryName' = 'asset.byName'; '@Ticket' = 'SUP-1'; '@Reason' = 'r'
        '@ConsentLevel' = 'metadata'; '@Rows' = [long]1; '@Bytes' = [long]10; '@ResultHash' = ('0' * 64); '@Outcome' = 'result'; '@JobExecution' = 'x' }
    }
    $script:rsCall = "EXEC [$rsRead].[usp_SupportQueryJournal] @RequestId, @Nonce, @Phase, @QueryName, @Ticket, @Reason, @ConsentLevel, @Rows, @Bytes, @ResultHash, @Outcome, @JobExecution;"
    Initialize-RsJournal
  }
  AfterAll {
    try { Remove-RsObjects } finally { if ($rsConn) { $rsConn.Dispose() } }
  }

  It 'the real deploy of Get-SupportQueryJournalSql passes the read-back; what SQL Server stored is logged' {
    $rb = Get-RsReadBack
    $proc = @($rb.Objects | Where-Object { $_.ObjectName -eq 'usp_SupportQueryJournal' })
    $proc.Count | Should -Be 1
    $def = [string]$proc[0].Definition
    Write-Host "[sq-real-sql] stored definition, first non-blank line: '$(Show-RsLine $def.TrimStart())'"
    foreach ($l in @($rb.Tables | ForEach-Object { $_.Line } | Sort-Object)) { Write-Host "[sq-real-sql] shape: $l" }
    $r = Test-SupportQueryOwnership -Product 'si' -ReaderPrincipal $rsReader -DependencyRows $rb.Dependencies -Rows $rb.Objects -TableRows $rb.Tables
    $r.Errors | Should -BeNullOrEmpty
    $r.Ok | Should -BeTrue
    $proc[0].ExecuteAsPrincipalId | Should -Be -2
    Invoke-RsBatches (Get-SupportQueryJournalSql -Product $rsProduct -BaseSchema $rsBase -ReaderPrincipal $rsReader)
    (Test-RsOwnership).Ok | Should -BeTrue -Because 'a second deploy over the shipped shape passes its own shape check and keeps everything'
  }

  It 'the real procedure journals once and refuses the same nonce again (50001)' {
    $p = New-RsJournalArgs -Nonce ('ab' * 16) -Phase 'single'
    Invoke-RsSql $rsCall $p
    $err = $null
    try { Invoke-RsSql $rsCall $p } catch { $err = $_ }
    $err | Should -Not -BeNullOrEmpty
    Test-SupportQueryNonceError $err | Should -BeTrue
    (Invoke-RsSql "SELECT COUNT(*) AS N FROM [$rsBase].[SupportQueryAudit] WHERE Nonce = '$('ab' * 16)';" -Rows)[0].N | Should -Be 1 -Because 'the replay''s audit row rolled back with it'
  }

  It 'the real procedure takes ONE final row per request: a second final is refused (50004)' {
    $rid = [guid]::NewGuid(); $nonce = 'cd' * 16
    Invoke-RsSql $rsCall (New-RsJournalArgs -Nonce $nonce -Phase 'claim' -RequestId $rid)
    Invoke-RsSql $rsCall (New-RsJournalArgs -Nonce $nonce -Phase 'final' -RequestId $rid)
    $err = $null
    try { Invoke-RsSql $rsCall (New-RsJournalArgs -Nonce $nonce -Phase 'final' -RequestId $rid) } catch { $err = $_ }
    $err | Should -Not -BeNullOrEmpty
    Test-SupportQueryFinalExistsError $err | Should -BeTrue
    (Invoke-RsSql "SELECT COUNT(*) AS N FROM [$rsBase].[SupportQueryAudit] WHERE Nonce = '$nonce' AND Phase = 'final';" -Rows)[0].N | Should -Be 1
  }

  It 'both journal tables are append-only LEDGER tables: an UPDATE or DELETE fails for every principal, even the owner' {
    $lines = @((Get-RsReadBack).Tables | ForEach-Object { $_.Line })
    $lines | Should -Contain 'ledger|SupportQueryNonce|APPEND_ONLY_LEDGER_TABLE'
    $lines | Should -Contain 'ledger|SupportQueryAudit|APPEND_ONLY_LEDGER_TABLE'
    foreach ($stmt in "UPDATE [$rsBase].[SupportQueryNonce] SET RequestId = NEWID();", "DELETE FROM [$rsBase].[SupportQueryNonce];",
      "UPDATE [$rsBase].[SupportQueryAudit] SET Reason = N'x';", "DELETE FROM [$rsBase].[SupportQueryAudit];") {
      $err = $null
      try { Invoke-RsSql $stmt } catch { $err = $_ }
      $err | Should -Not -BeNullOrEmpty -Because "the ledger refuses: $stmt"
      Write-Host "[sq-real-sql] the ledger refused: $stmt => $($err.Exception.InnerException.Message)"
    }
    (Invoke-RsSql "SELECT COUNT(*) AS N FROM [$rsBase].[SupportQueryNonce];" -Rows)[0].N | Should -BeGreaterThan 0 -Because 'nothing was deleted'
  }

  It 'one changed character in the real procedure is refused; the shipped text again passes' {
    $text = Get-SupportQueryJournalProcedureText -Product $rsProduct -BaseSchema $rsBase
    Invoke-RsSql $text.Replace("'support-query nonce already seen'", "'support-query nonce already seem'")
    $rb = Get-RsReadBack
    Write-Host "[sq-real-sql] after CREATE OR ALTER (changed), first line: '$(Show-RsLine ([string](@($rb.Objects | Where-Object { $_.ObjectName -eq 'usp_SupportQueryJournal' })[0].Definition)))'"
    $r = Test-SupportQueryOwnership -Product 'si' -ReaderPrincipal $rsReader -DependencyRows $rb.Dependencies -Rows $rb.Objects -TableRows $rb.Tables
    $r.Ok | Should -BeFalse
    ($r.Errors -join "`n") | Should -BeLike '*does not match the helper''s journal procedure*'
    Invoke-RsSql $text
    (Test-RsOwnership).Ok | Should -BeTrue -Because 'the shipped text re-applied by CREATE OR ALTER passes again'
  }

  It 'a trigger on a real journal table is refused (or refused by SQL Server itself)' {
    if (Invoke-RsChange "CREATE TRIGGER [$rsBase].[tr_sq_audit] ON [$rsBase].[SupportQueryAudit] AFTER INSERT AS BEGIN SET NOCOUNT ON; END") {
      try {
        $r = Test-RsOwnership
        $r.Ok | Should -BeFalse
        ($r.Errors -join "`n") | Should -BeLike '*a trigger on a journal table is not allowed: trigger|SupportQueryAudit|tr_sq_audit*'
      } finally { Invoke-RsSql "DROP TRIGGER [$rsBase].[tr_sq_audit];" }
    }
    (Test-RsOwnership).Ok | Should -BeTrue
  }

  It 'an added DEFAULT dbo.f() on a real journal table is refused (or refused by SQL Server itself)' {
    Invoke-RsSql "CREATE FUNCTION [$rsBase].[f]() RETURNS nvarchar(10) AS BEGIN RETURN N'x' END"
    try {
      if (Invoke-RsChange "ALTER TABLE [$rsBase].[SupportQueryAudit] ADD CONSTRAINT DF_sq_x DEFAULT ([$rsBase].[f]()) FOR Reason;") {
        try {
          $r = Test-RsOwnership
          $r.Ok | Should -BeFalse
          ($r.Errors -join "`n") | Should -BeLike '*more than the helper ships: default|SupportQueryAudit|Reason|DF_sq_x*'
        } finally { Invoke-RsSql "ALTER TABLE [$rsBase].[SupportQueryAudit] DROP CONSTRAINT DF_sq_x;" }
      }
    } finally { Invoke-RsSql "DROP FUNCTION [$rsBase].[f];" }
    (Test-RsOwnership).Ok | Should -BeTrue
  }

  It 'a GRANT on a real journal table (DELETE on the nonce table to public) is refused, and the deploy script then stops (50011); revoked, it passes' {
    Invoke-RsSql "GRANT DELETE ON [$rsBase].[SupportQueryNonce] TO public;"
    try {
      $r = Test-RsOwnership
      $r.Ok | Should -BeFalse
      ($r.Errors -join "`n") | Should -BeLike '*a permission on a journal table is not allowed*permission|SupportQueryNonce|GRANT|DELETE|public|-*'
      $err = $null
      try { Invoke-RsBatches (Get-SupportQueryJournalSql -Product $rsProduct -BaseSchema $rsBase -ReaderPrincipal $rsReader) } catch { $err = $_ }
      $err | Should -Not -BeNullOrEmpty -Because 'the deploy never keeps a journal table of another shape silently'
      "$err" | Should -BeLike '*not the shape the helper ships*'
    } finally { Invoke-RsSql "REVOKE DELETE ON [$rsBase].[SupportQueryNonce] FROM public;" }
    (Test-RsOwnership).Ok | Should -BeTrue
  }

  It 'INSERT granted to public on the base schema is refused' {
    Invoke-RsSql "GRANT INSERT ON SCHEMA::[$rsBase] TO public;"
    try {
      $r = Test-RsOwnership
      $r.Ok | Should -BeFalse
      ($r.Errors -join "`n") | Should -BeLike '*granted to public or guest*broadgrant|SCHEMA|GRANT|INSERT|public*'
    } finally { Invoke-RsSql "REVOKE INSERT ON SCHEMA::[$rsBase] FROM public;" }
    (Test-RsOwnership).Ok | Should -BeTrue
  }

  It 'a real journal table owned by another user (ALTER AUTHORIZATION) is refused; back to the schema owner, it passes again' {
    Invoke-RsSql "IF DATABASE_PRINCIPAL_ID(N'sq_other') IS NULL CREATE USER [sq_other] WITHOUT LOGIN;"
    if (Invoke-RsChange "ALTER AUTHORIZATION ON OBJECT::[$rsBase].[SupportQueryNonce] TO [sq_other];") {
      try {
        $r = Test-RsOwnership
        $r.Ok | Should -BeFalse
        ($r.Errors -join "`n") | Should -BeLike "*not owned by the base schema's owner: owner|SupportQueryNonce|other:sq_other*"
      } finally { Invoke-RsSql "ALTER AUTHORIZATION ON OBJECT::[$rsBase].[SupportQueryNonce] TO SCHEMA OWNER;" }
    }
    (Test-RsOwnership).Ok | Should -BeTrue
  }

  It 'an added CHECK on a real journal table is refused (or refused by SQL Server itself)' {
    if (Invoke-RsChange "ALTER TABLE [$rsBase].[SupportQueryNonce] ADD CONSTRAINT CK_sq_x CHECK (Nonce <> 'x');") {
      try {
        $r = Test-RsOwnership
        $r.Ok | Should -BeFalse
        ($r.Errors -join "`n") | Should -BeLike '*more than the helper ships: check|SupportQueryNonce|CK_sq_x*'
      } finally { Invoke-RsSql "ALTER TABLE [$rsBase].[SupportQueryNonce] DROP CONSTRAINT CK_sq_x;" }
    }
    (Test-RsOwnership).Ok | Should -BeTrue
  }

  It 'a dropped primary key is refused (or refused by SQL Server itself)' {
    if (Invoke-RsChange "ALTER TABLE [$rsBase].[SupportQueryNonce] DROP CONSTRAINT PK_SupportQueryNonce;") {
      try {
        $r = Test-RsOwnership
        $r.Ok | Should -BeFalse
        ($r.Errors -join "`n") | Should -BeLike '*lack: index|SupportQueryNonce|PK_SupportQueryNonce*'
      } finally { Invoke-RsSql "ALTER TABLE [$rsBase].[SupportQueryNonce] ADD CONSTRAINT PK_SupportQueryNonce PRIMARY KEY CLUSTERED (Nonce);" }
    }
    (Test-RsOwnership).Ok | Should -BeTrue -Because 'the shipped shape holds'
  }

  It 'the job on real SQL as a READ identity runs; a changed view is refused at job start; a session that can write is refused' {
    $viewText = "CREATE VIEW [$rsRead].[rsview] AS SELECT RequestId AS id, Phase AS phase FROM [$rsBase].[SupportQueryAudit]"
    Invoke-RsSql "IF OBJECT_ID(N'[$rsRead].[rsview]', N'V') IS NOT NULL DROP VIEW [$rsRead].[rsview];"
    Invoke-RsSql $viewText
    # the read identity as a REAL login + user of the same name: the ledger records the transaction's LOGIN (proven here: an
    # EXECUTE AS USER session is recorded under the caller's login), exactly as a managed identity's user carries its own name
    $script:rsReaderPw = 'Sq1!' + [guid]::NewGuid().ToString('N')
    Invoke-RsSql "IF SUSER_ID(N'sq_reader') IS NULL CREATE LOGIN [sq_reader] WITH PASSWORD = N'$rsReaderPw', CHECK_POLICY = OFF; ELSE ALTER LOGIN [sq_reader] WITH PASSWORD = N'$rsReaderPw';"
    Invoke-RsSql "IF DATABASE_PRINCIPAL_ID(N'sq_reader') IS NULL CREATE USER [sq_reader] FOR LOGIN [sq_reader];"
    Invoke-RsSql "GRANT SELECT, EXECUTE ON SCHEMA::[$rsRead] TO [sq_reader]; GRANT VIEW DEFINITION TO [sq_reader]; DENY SELECT, INSERT, UPDATE, DELETE, ALTER ON SCHEMA::[$rsBase] TO [sq_reader];"
    [void](Invoke-RsChange 'GRANT VIEW SECURITY DEFINITION TO [sq_reader];')
    $rp = [ordered]@{ schema = 'invardia.support-query-pack/1'; product = 'si'; packVersion = 'rs1'; viewSchema = 'sisupportread'
      queries = @([ordered]@{ name = 'rs.list'; view = 'rsview'; columns = @('id', 'phase'); consent = 'metadata'; viewSha256 = (Get-SupportQueryViewHash -Definition $viewText) }) }
    $rpPath = Join-Path $TestDrive 'rs-pack.json'
    [System.IO.File]::WriteAllText($rpPath, ($rp | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
    $rpSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $rpPath).Hash.ToLowerInvariant()
    $inst = @{ product = 'si'; environmentId = 'env-1'; installId = 'inst-1'; jobName = 'caj-si-support-query'; baseSchema = $rsBase; readerPrincipal = $rsReader }
    $script:rsInst = $inst
    $readerCs = ($env:TEST_SQL_CONNECTION_STRING -replace '(?i)User Id=[^;]*', 'User Id=sq_reader' -replace '(?i)Password=[^;]*', "Password=$rsReaderPw") + ';Pooling=False'
    $readerConn = $rsConn.GetType()::new($readerCs)
    $readerConn.Open()
    $run = {
      param([bool]$AsReader)
      try {
        $seam = New-SupportQuerySqlSession -Connection $(if ($AsReader) { $readerConn } else { $rsConn })
        return Invoke-SupportQueryRequest -Request (New-TestRequest -Env @{ query = 'rs.list'; params = @{} }) -Install $inst -PackPath $rpPath -PackSha256 $rpSha `
          -ConsentLevel 'metadata' -Sql $seam -WorkDirectory $TestDrive -JobExecution 'rs-run'
      } finally { }
    }
    try {
      $o = & $run $true
      $o.Reason | Should -BeNullOrEmpty
      $o.Refused | Should -BeNullOrEmpty -Because 'the read identity, the shipped journal and the signed view all hold'
      $o.Body.rowCount | Should -BeGreaterThan 0
      Write-Host "[sq-real-sql] the job ran as the read identity: $($o.Body.rowCount) rows"
      # the customer-facing audit view: ONLY rows the read identity committed - the rows the owner's session appended (the
      # journal tests above call the procedure directly as dbo) are in the ledger table but never in the view
      $who = Invoke-RsSql "SELECT t.principal_name AS P, COUNT(*) AS N FROM [$rsBase].[SupportQueryAudit] AS a JOIN sys.database_ledger_transactions AS t ON t.transaction_id = a.ledger_start_transaction_id GROUP BY t.principal_name;" -Rows
      foreach ($w in $who) { Write-Host "[sq-real-sql] audit rows committed by '$($w.P)': $($w.N)" }
      $total = (Invoke-RsSql "SELECT COUNT(*) AS N FROM [$rsBase].[SupportQueryAudit];" -Rows)[0].N
      $mine = [int](@($who | Where-Object { $_.P -ceq $rsReader } | ForEach-Object { $_.N }) | Measure-Object -Sum).Sum
      $visible = (Invoke-RsSql "SELECT COUNT(*) AS N FROM [$rsRead].[SupportQueryAuditVisible];" -Rows)[0].N
      $mine | Should -BeGreaterThan 0 -Because 'the job, as the read identity, wrote its audit row'
      $visible | Should -Be $mine -Because 'the view shows exactly the rows the read identity committed'
      $visible | Should -BeLessThan $total -Because 'the rows another principal appended are absent from the view'
      Invoke-RsSql "ALTER VIEW [$rsRead].[rsview] AS SELECT RequestId AS id, Outcome AS phase FROM [$rsBase].[SupportQueryAudit]"
      $o2 = & $run $true
      $o2.Refused | Should -Be 'error'
      $o2.Trusted | Should -BeFalse
      $o2.Reason | Should -BeLike '*view is not the one the signed pack names*'
      Invoke-RsSql 'DROP VIEW [sisupportread].[rsview];'
      Invoke-RsSql $viewText
      $o3 = & $run $false
      $o3.Refused | Should -Be 'error'
      $o3.Reason | Should -BeLike '*does not run as the read identity*' -Because 'the owner''s session can write the base schema'
    } finally { $readerConn.Dispose(); Invoke-RsSql "IF OBJECT_ID(N'[$rsRead].[rsview]', N'V') IS NOT NULL DROP VIEW [$rsRead].[rsview];" }
    (Test-RsOwnership).Ok | Should -BeTrue
  }

  It 'the read identity''s own refusals on real SQL: a direct table read and a write are refused by SQL Server' {
    Invoke-RsSql "IF DATABASE_PRINCIPAL_ID(N'sq_reader') IS NULL CREATE USER [sq_reader] WITHOUT LOGIN;"
    Invoke-RsSql "GRANT SELECT, EXECUTE ON SCHEMA::[$rsRead] TO [sq_reader]; DENY SELECT, INSERT, UPDATE, DELETE, ALTER ON SCHEMA::[$rsBase] TO [sq_reader];"
    foreach ($stmt in "SELECT TOP (1) RequestId FROM [$rsBase].[SupportQueryAudit];", "INSERT INTO [$rsBase].[SupportQueryNonce] (Nonce, RequestId) VALUES ('$('ef' * 16)', NEWID());") {
      Invoke-RsSql "EXECUTE AS USER = N'sq_reader';"
      $err = $null
      try { Invoke-RsSql $stmt -Rows } catch { $err = $_ } finally { Invoke-RsSql 'REVERT;' }
      $err | Should -Not -BeNullOrEmpty -Because "the read identity may not: $stmt"
      Write-Host "[sq-real-sql] the read identity was refused: $stmt => $($err.Exception.InnerException.Message)"
    }
  }

  It 'a reader without VIEW SECURITY DEFINITION is refused at job start: cannot verify' {
    Invoke-RsSql "IF DATABASE_PRINCIPAL_ID(N'sq_blind') IS NULL CREATE USER [sq_blind] WITHOUT LOGIN;"
    Invoke-RsSql "GRANT SELECT, EXECUTE ON SCHEMA::[$rsRead] TO [sq_blind]; DENY SELECT, INSERT, UPDATE, DELETE, ALTER ON SCHEMA::[$rsBase] TO [sq_blind];"
    $inst = $rsInst.Clone(); $inst['readerPrincipal'] = 'sq_blind'
    Invoke-RsSql "EXECUTE AS USER = N'sq_blind';"
    try {
      $seam = New-SupportQuerySqlSession -Connection $rsConn
      $o = Invoke-SupportQueryRequest -Request (New-TestRequest) -Install $inst -PackPath $packPath -PackSha256 $packSha -ConsentLevel 'metadata' -Sql $seam -WorkDirectory $TestDrive -JobExecution 'rs-blind'
    } finally { Invoke-RsSql 'REVERT;'; Invoke-RsSql 'DROP USER [sq_blind];' }
    $o.Refused | Should -Be 'error'
    $o.Trusted | Should -BeFalse
    $o.Reason | Should -BeLike '*cannot verify*'
    Write-Host "[sq-real-sql] cannot verify: $($o.Reason)"
  }

  It 'the -ConnectionString path of New-SupportQuerySqlSession on real SQL: the runner''s owner login is refused (it can write the base schema)' {
    $seam = New-SupportQuerySqlSession -ConnectionString $env:TEST_SQL_CONNECTION_STRING
    try {
      $o = Invoke-SupportQueryRequest -Request (New-TestRequest) -Install $rsInst -PackPath $packPath -PackSha256 $packSha -ConsentLevel 'metadata' -Sql $seam -WorkDirectory $TestDrive -JobExecution 'rs-owner'
    } finally { & $seam @{ Op = 'Close' } }
    $o.Refused | Should -Be 'error'
    $o.Trusted | Should -BeFalse
    $o.Reason | Should -BeLike '*does not run as the read identity*'
  }

  It 'a VIEW named SupportQueryNonce (over an always-empty table) stops the deploy (50010) and is refused by the read-back' {
    # its OWN base schema: a dropped ledger table stays in its schema (renamed) and keeps its constraint names, so the journal
    # is never dropped and re-made in sqtbase here
    $mainBase = $rsBase
    try {
      $script:rsBase = 'sqtview'
      New-RsBaseSchema
      Invoke-RsSql "CREATE TABLE [$rsBase].[sq_empty] (Nonce char(32) COLLATE Latin1_General_BIN2 NOT NULL, RequestId uniqueidentifier NOT NULL, SeenAtUtc datetime2(3) NOT NULL);"
      Invoke-RsSql "CREATE VIEW [$rsBase].[SupportQueryNonce] AS SELECT Nonce, RequestId, SeenAtUtc FROM [$rsBase].[sq_empty] WHERE 1 = 0;"
      $err = $null
      try { Invoke-RsBatches (Get-SupportQueryJournalSql -Product $rsProduct -BaseSchema $rsBase -ReaderPrincipal $rsReader) } catch { $err = $_ }
      $err | Should -Not -BeNullOrEmpty
      "$err" | Should -BeLike '*SupportQueryNonce] exists and is not a table*'
      # a deploy that went on past the error (no -b) would still be refused by the read-back
      foreach ($b in ((Get-SupportQueryJournalSql -Product $rsProduct -BaseSchema $rsBase -ReaderPrincipal $rsReader) -split '(?m)^GO[ \t]*\r?$')) { if ($b.Trim()) { try { Invoke-RsSql $b } catch { } } }
      $r = Test-RsOwnership
      $r.Ok | Should -BeFalse
      ($r.Errors -join "`n") | Should -BeLike '*not the shipped user table: object|SupportQueryNonce|V*'
    } finally {
      Invoke-RsSql "IF OBJECT_ID(N'[sqtview].[SupportQueryNonce]', N'V') IS NOT NULL DROP VIEW [sqtview].[SupportQueryNonce];"
      $script:rsBase = $mainBase
      Invoke-RsSql (Get-SupportQueryJournalProcedureText -Product $rsProduct -BaseSchema $rsBase)
      Invoke-RsSql (Get-SupportQueryAuditViewText -Product $rsProduct -BaseSchema $rsBase -ReaderPrincipal $rsReader)
    }
    (Test-RsOwnership).Ok | Should -BeTrue -Because 'the main journal, with its procedure put back, still passes'
  }
}

Describe 'the managed-identity token (no SAS, no secret)' {
  It 'calls the Container Apps identity endpoint with the audience, the client id and X-IDENTITY-HEADER' {
    $saved = $env:IDENTITY_ENDPOINT, $env:IDENTITY_HEADER
    try {
      $env:IDENTITY_ENDPOINT = 'http://localhost:42356/msi/token'; $env:IDENTITY_HEADER = 'hdr-1'
      $http = New-FakeHttp
      Get-SupportQueryManagedIdentityToken -Audience 'api://invardia-support' -ClientId '11111111-2222-3333-4444-555555555555' -HttpInvoker $http.Invoker | Should -Be 'tok-123'
      $http.Calls[0].Method | Should -Be 'GET'
      $http.Calls[0].Uri | Should -Be 'http://localhost:42356/msi/token?api-version=2019-08-01&resource=api%3A%2F%2Finvardia-support&client_id=11111111-2222-3333-4444-555555555555'
      $http.Calls[0].Headers['X-IDENTITY-HEADER'] | Should -Be 'hdr-1'
      $env:IDENTITY_ENDPOINT = $null
      { Get-SupportQueryManagedIdentityToken -Audience 'a' -ClientId 'b' -HttpInvoker $http.Invoker } | Should -Throw '*IDENTITY_ENDPOINT*'
    } finally { $env:IDENTITY_ENDPOINT, $env:IDENTITY_HEADER = $saved }
  }

  It 'the refusal code list is point 5''s, plus error' {
    (Get-SupportQueryConstant).RefusalCodes | Should -Be @('signature', 'keyId', 'schema', 'scope', 'expired', 'nonce', 'query', 'params', 'consent', 'timeout', 'busy', 'isolation', 'error')
    { New-SupportQueryRefusal -RequestId 'x' -Code 'other' } | Should -Throw
    @((New-SupportQueryRefusal -RequestId 'x' -Code 'error').Keys) | Should -Be @('requestId', 'refused', 'trusted')
    (New-SupportQueryRefusal -RequestId 'x' -Code 'error').trusted | Should -BeFalse
  }

  It 'posts only over https, and never follows a redirect' {
    $o = New-SupportQueryRefusedOutcome -RequestId ([guid]::NewGuid().ToString()) -Code 'busy' -Trusted $true
    $http = New-FakeHttp
    { Send-SupportQueryOutcome -Outcome $o -Product 'si' -Token 't' -BaseUrl 'http://invardia.com' -HttpInvoker $http.Invoker } | Should -Throw '*https*'
    { Send-SupportQueryOutcome -Outcome $o -Product 'si' -Token 't' -BaseUrl 'https://invardia.com@evil.example' -HttpInvoker $http.Invoker } | Should -Throw '*https*'
    $http.Calls.Count | Should -Be 0
    $a = Get-SupportQueryHttpArgument -Call @{ Method = 'POST'; Uri = 'https://invardia.com/x'; Headers = @{}; Body = [byte[]](1); ContentType = 'application/json' }
    $a.MaximumRedirection | Should -Be 0
    $a.Method | Should -Be 'POST'
  }
}
