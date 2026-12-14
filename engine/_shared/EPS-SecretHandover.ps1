# EntraPolicySuite -- SECRETS-WRITE (framework §12.25, SI + PIM agreed 2026-10-20; SI's SecretHandover.cs +
# SI-UpdaterSecretHandover.ps1 is the reference, COPIED here on purpose - isolation beats DRY). 2.1.104, BEHIND A SWITCH THAT
# IS OFF: Security.SecretWrite.Enabled (default false, not editable in the web app) - it needs the owner's word first (a NEW
# right for the update identity, new own security code; SEC-DEVIATION-1 point 2).
#
#   A SuperAdmin sets a secret WRITE-ONLY in the web app. The WEB APP HOLDS NO KEY VAULT RIGHT: it seals the value in memory -
#   a random AES-256-GCM data key encrypts it, RSA-OAEP-256 with the PUBLIC half of the update job's hand-over key wraps the
#   data key, the ciphertext is bound (AAD) to the setting, the secret name and the key version - and leaves only that sealed
#   row in eps.PendingSecret (the value is never stored, logged, shown or sent elsewhere). The UPDATE job (id-eps-updater)
#   unwraps the data key INSIDE the install's Key Vault (keys/decrypt - the private half never leaves the vault), decrypts,
#   writes a new version of the secret, points the setting at the secret's address, deletes the row and audits
#   secret.value.set (name / who / when / product - never the value). Only the names below, product-declared and
#   customer-settable, are accepted - in the web app's handler AND in the update job; Invardia-issued secrets (the install key,
#   the update feed) are refused. Dot-source EPS-SqlStore, EPS-Audit, EPS-Settings (and in the job EPS-Uplink for the vault name).

Set-StrictMode -Off
$script:EpsSecretHandoverKeyName = 'eps-settings-handover'
$script:EpsSecretHandoverSetting = 'secret.handover.key'      # the PUBLIC half + key version, written by the update job only
$script:EpsSecretKvApi = '7.4'
$script:EpsSecretMaxLength = 4096
# the product-declared, customer-settable secrets: setting -> the secret's name in the install's own Key Vault
$script:EpsSettableSecrets = [ordered]@{
    'Mail.SmtpCredentialSecret' = 'eps-smtp-password'
    'ProPolicyCode.TokenSecret' = 'eps-policycode-token'
}
# Invardia-issued secrets are never set this way (Invardia's condition): the install key, enrollment and the update feed
$script:EpsSecretRefusedName = '(?i)uplink|install-key|enrol|feed|sas|invardia'

function Test-EpsSecretSettable {
    # PURE. -> @{ Ok; SecretName; Why } - only a declared setting, never an Invardia-issued secret name
    param([AllowEmptyString()][string]$Setting)
    if (-not $script:EpsSettableSecrets.Contains("$Setting")) { return @{ Ok = $false; SecretName = ''; Why = "$Setting is not a secret you can set here" } }
    $n = "$($script:EpsSettableSecrets["$Setting"])"
    if ($n -match $script:EpsSecretRefusedName -or $n -notmatch '^[A-Za-z0-9-]{1,127}$') { return @{ Ok = $false; SecretName = ''; Why = 'an Invardia-issued secret is never set here' } }
    @{ Ok = $true; SecretName = $n; Why = '' }
}

function Test-EpsSecretValueShape {
    # PURE. A value: 1 to 4096 characters, no control character. -> '' (fine) or the reason (never the value)
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if ($null -eq $Value -or $Value.Length -eq 0) { return 'the value is empty' }
    if ($Value.Length -gt $script:EpsSecretMaxLength) { return "the value is longer than $($script:EpsSecretMaxLength) characters" }
    if ($Value -match '[\u0000-\u001f\u007f]') { return 'the value holds a control character (a line break or a tab)' }
    ''
}

function ConvertTo-EpsB64Url { param([Parameter(Mandatory)][byte[]]$Bytes) [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
function ConvertFrom-EpsB64Url {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $t = $Text.Replace('-', '+').Replace('_', '/')
    switch ($t.Length % 4) { 2 { $t += '==' } 3 { $t += '=' } }
    , [Convert]::FromBase64String($t)
}
function Get-EpsSecretAad { param([string]$Setting, [string]$SecretName, [string]$KeyVersion) , [Text.Encoding]::UTF8.GetBytes(('eps-secret-handover|{0}|{1}|{2}' -f $Setting, $SecretName, $KeyVersion)) }
function New-EpsAesGcm { param([byte[]]$Key) try { [System.Security.Cryptography.AesGcm]::new($Key, 16) } catch { [System.Security.Cryptography.AesGcm]::new($Key) } }

function Protect-EpsSecretValue {
    <# PURE (crypto). The web app's half: seal -Value for the update job's public key (-Key @{ N; E; KeyVersion }).
       -> @{ WrappedKey; Nonce; Tag; Ciphertext } (base64url). The data key and the plain bytes are zeroed. #>
    param([Parameter(Mandatory)][hashtable]$Key, [Parameter(Mandatory)][string]$Setting, [Parameter(Mandatory)][string]$SecretName, [Parameter(Mandatory)][string]$Value)
    $plain = [Text.Encoding]::UTF8.GetBytes($Value)
    $dk = [Security.Cryptography.RandomNumberGenerator]::GetBytes(32); $nonce = [Security.Cryptography.RandomNumberGenerator]::GetBytes(12)
    $cipher = New-Object byte[] $plain.Length; $tag = New-Object byte[] 16
    try {
        $aes = New-EpsAesGcm $dk
        try { $aes.Encrypt($nonce, $plain, $cipher, $tag, (Get-EpsSecretAad $Setting $SecretName "$($Key.KeyVersion)")) } finally { $aes.Dispose() }
        $rsa = [Security.Cryptography.RSA]::Create()
        try {
            $p = [Security.Cryptography.RSAParameters]::new(); $p.Modulus = ConvertFrom-EpsB64Url "$($Key.N)"; $p.Exponent = ConvertFrom-EpsB64Url "$($Key.E)"
            $rsa.ImportParameters($p)
            $wrapped = $rsa.Encrypt($dk, [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
        } finally { $rsa.Dispose() }
        @{ WrappedKey = (ConvertTo-EpsB64Url $wrapped); Nonce = (ConvertTo-EpsB64Url $nonce); Tag = (ConvertTo-EpsB64Url $tag); Ciphertext = (ConvertTo-EpsB64Url $cipher) }
    } finally { [Array]::Clear($dk, 0, $dk.Length); [Array]::Clear($plain, 0, $plain.Length) }
}

function Unprotect-EpsSecretValue {
    <# PURE (crypto). The update job's half after the vault unwrapped the data key: AES-GCM decrypt, bound to the setting,
       the secret name and the key version (a row pointed at another secret fails here). Throws on a wrong tag. #>
    param([Parameter(Mandatory)][byte[]]$DataKey, [Parameter(Mandatory)]$Row)
    $nonce = ConvertFrom-EpsB64Url "$($Row.Nonce)"; $tag = ConvertFrom-EpsB64Url "$($Row.Tag)"; $cipher = ConvertFrom-EpsB64Url "$($Row.Ciphertext)"
    $plain = New-Object byte[] $cipher.Length
    $aes = New-EpsAesGcm $DataKey
    try { $aes.Decrypt($nonce, $cipher, $tag, $plain, (Get-EpsSecretAad "$($Row.SettingName)" "$($Row.VaultItemName)" "$($Row.KeyVersion)")) } finally { $aes.Dispose() }
    $t = [Text.Encoding]::UTF8.GetString($plain); [Array]::Clear($plain, 0, $plain.Length); $t
}

function Get-EpsSecretHandoverKey {
    # The PUBLIC hand-over key the update job published (eps.Setting) -> @{ N; E; KeyVersion } or $null (not published yet)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $v = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsSecretHandoverSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')" } catch { '' }
    $j = try { $v | ConvertFrom-Json } catch { $null }
    if (-not $j -or "$($j.n)" -notmatch '^[A-Za-z0-9_-]{300,}$' -or "$($j.e)" -notmatch '^[A-Za-z0-9_-]{1,8}$' -or "$($j.kv)" -notmatch '^[0-9a-f]{32}$') { return $null }
    @{ N = "$($j.n)"; E = "$($j.e)"; KeyVersion = "$($j.kv)" }
}

function Test-EpsSecretWriteOn {
    param([Parameter(Mandatory)][string]$ConnectionString)
    $v = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.Setting WHERE Name = N'Security.SecretWrite.Enabled'")" } catch { '' }
    $v.Trim().ToLowerInvariant() -eq 'true'
}

function Save-EpsPendingSecret {
    <# THE WEB APP's half (eps_web: INSERT / SELECT on eps.PendingSecret - never DELETE, SEC-AUDIT-1 S1; no Key Vault right).
       A value waits ONE at a time per setting: while one waits (the update job stores and deletes it), a new one is refused. Refused unless the
       switch is on, the setting is declared and the update job published its key. -> @{ Ok; Status; Error; SecretName; KeyVersion } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Setting, [AllowEmptyString()][string]$Value, [Parameter(Mandatory)][string]$Actor)
    $no = { param($s, $e) @{ Ok = $false; Status = $s; Error = $e; SecretName = ''; KeyVersion = '' } }
    if (-not (Test-EpsSecretWriteOn -ConnectionString $ConnectionString)) { return (& $no 409 'setting a secret value in the web app is off on this install (Security.SecretWrite.Enabled) - put it in the install''s Key Vault as before') }
    $s = Test-EpsSecretSettable $Setting
    if (-not $s.Ok) { return (& $no 400 $s.Why) }
    $bad = Test-EpsSecretValueShape $Value
    if ($bad) { return (& $no 400 $bad) }
    $k = Get-EpsSecretHandoverKey -ConnectionString $ConnectionString
    if (-not $k) { return (& $no 409 'the update job has not published its hand-over key yet - it does at its next run once the switch is on') }
    $sealed = Protect-EpsSecretValue -Key $k -Setting $Setting -SecretName $s.SecretName -Value $Value
    # 2.1.104 gate (SEC-AUDIT-1 S1): the web app never deletes - one waiting value per setting, inserted only while none waits
    $ins = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ st = $Setting; sn = $s.SecretName; kv = $k.KeyVersion; w = $sealed.WrappedKey; nc = $sealed.Nonce; tg = $sealed.Tag; c = $sealed.Ciphertext; by = $Actor } -Query @'
INSERT INTO eps.PendingSecret (SettingName, VaultItemName, KeyVersion, WrappedKey, Nonce, Tag, Ciphertext, CreatedBy) SELECT @st, @sn, @kv, @w, @nc, @tg, @c, @by WHERE NOT EXISTS (SELECT 1 FROM eps.PendingSecret WITH (UPDLOCK, HOLDLOCK) WHERE SettingName = @st);
SELECT @@ROWCOUNT;
'@
    if ("$ins".Trim() -ne '1') { return (& $no 409 'a value for this setting is already waiting for the update job - it is stored at its next run; set it again after that') }
    @{ Ok = $true; Status = 200; Error = ''; SecretName = $s.SecretName; KeyVersion = $k.KeyVersion }
}

function Get-EpsSecretStates {
    # THE WEB APP: each settable secret's state - not set / stored (the setting names the secret) / waiting / failed (the
    # update job's own words). Never a value.
    param([Parameter(Mandatory)][string]$ConnectionString)
    $rows = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT SettingName, CreatedAtUtc, CreatedBy, Attempts, FailureText FROM eps.PendingSecret' } catch { })
    @(foreach ($k in $script:EpsSettableSecrets.Keys) {
        $p = @($rows | Where-Object { "$($_.SettingName)" -eq $k })[0]
        $cur = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $k } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')" } catch { '' }
        $state = if ($p -and "$($p.FailureText)") { 'failed' } elseif ($p) { 'waiting' } elseif ($cur.Trim()) { 'stored' } else { 'notSet' }
        [ordered]@{ setting = $k; secretName = "$($script:EpsSettableSecrets[$k])"; state = $state; since = $(if ($p) { $p.CreatedAtUtc }); by = $(if ($p) { "$($p.CreatedBy)" }); failure = $(if ($p) { "$($p.FailureText)" }) }
    })
}

function Invoke-EpsSecretKv {
    # one Key Vault data-plane call as the update identity. Never throws: @{ Status; Json }
    param([Parameter(Mandatory)][scriptblock]$Http, [Parameter(Mandatory)][string]$Token, [string]$Method = 'GET', [Parameter(Mandatory)][string]$Uri, $Body)
    # MAIL-UTF8-1: a JSON string with the caller's JSON content type - the transport sends it as UTF-8 bytes
    $b = if ($null -ne $Body) { ConvertTo-Json -InputObject $Body -Depth 6 -Compress } else { $null }
    $h = @{ Authorization = "Bearer $Token" }; if ($null -ne $b) { $h['Content-Type'] = 'application/json; charset=utf-8' }
    $r = try { & $Http $Method $Uri $h $b } catch { $null }
    $code = 0; try { $code = [int]$r.Status } catch { }
    $j = $null; if ($r -and "$($r.Body)".Trim()) { try { $j = "$($r.Body)" | ConvertFrom-Json } catch { } }
    @{ Status = $code; Json = $j }
}

function Invoke-EpsSecretHandover {
    <#
      THE UPDATE JOB's half, every normal update run (tools\eps-engine\job-entry.ps1, Job Update). Off = nothing at all. On:
        1. the hand-over KEY: an RSA 3072 Key Vault KEY 'eps-settings-handover' in the install's vault (never exportable),
           created once, its PUBLIC half + version published in eps.Setting 'secret.handover.key' for the web app;
        2. every pending row: the data key unwrapped INSIDE the vault (keys/decrypt RSA-OAEP-256), the value decrypted here,
           checked again (declared name, shape), written as a new secret version, the setting pointed at the secret's
           address, the row deleted, secret.value.set audited (never the value). A row that fails keeps its reason in plain
           words (no value, no token) and is tried again; a row that can never be stored (older hand-over key, not
           settable, refused shape) is deleted with its reason in the audit (secret.value.set, state refused), so the
           value can be set again.
      The update identity needs Key Vault Crypto Officer + Key Vault Secrets Officer on the install's vault for this
      (eps-rights.json proposedRights, NOT granted - the owner's word first). Never throws: @{ State; Stored; Failed; Lines }.
      -Http / -Token: test seams.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) }, [scriptblock]$Http = $script:EpsHttp, [string]$Token = '', [string]$VaultName = '')
    $res = @{ State = 'off'; Stored = 0; Failed = 0; Lines = [System.Collections.Generic.List[string]]::new() }
    $say = { param($l, $m) $res.Lines.Add($m); & $Log $l $m }
    try {
        if (-not (Test-EpsSecretWriteOn -ConnectionString $ConnectionString)) { return $res }
        if (-not $VaultName) { $VaultName = Get-EpsUplinkVaultName }
        if ($VaultName -notmatch '^[A-Za-z0-9-]{3,24}$') { $res.State = 'no-vault'; & $say 'Warning' 'secret hand-over: the install''s Key Vault is not known to this job - nothing done'; return $res }
        if (-not $Token) { $Token = Get-EpsManagedIdentityToken -Resource 'https://vault.azure.net' -ClientId "$env:EPS_UPDATER_CLIENT_ID" }
        $base = "https://$($VaultName.ToLowerInvariant()).vault.azure.net"; $api = "api-version=$($script:EpsSecretKvApi)"
        $kn = $script:EpsSecretHandoverKeyName
        $g = Invoke-EpsSecretKv -Http $Http -Token $Token -Uri "$base/keys/$kn`?$api"
        if ($g.Status -eq 404) { $g = Invoke-EpsSecretKv -Http $Http -Token $Token -Method 'POST' -Uri "$base/keys/$kn/create?$api" -Body @{ kty = 'RSA'; key_size = 3072; key_ops = @('decrypt', 'unwrapKey') }; if ($g.Status -lt 300) { & $say 'Info' 'secret hand-over: the hand-over key was created in the install''s Key Vault' } }
        if ($g.Status -ge 300 -or -not $g.Json.key.kid) { $res.State = 'no-key'; & $say 'Warning' "secret hand-over: the hand-over key cannot be read or made (HTTP $($g.Status)) - the update identity needs its Key Vault rights for this feature"; return $res }
        $kid = "$($g.Json.key.kid)"; $kv = ($kid -split '/')[-1]
        $pub = (@{ n = "$($g.Json.key.n)"; e = "$($g.Json.key.e)"; kv = $kv } | ConvertTo-Json -Compress)
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsSecretHandoverSetting; v = $pub } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED AND ISNULL(d.Value, N'') <> @v THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'caj-eps-updater (secret hand-over)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Security', @v, N'caj-eps-updater (secret hand-over)');" | Out-Null
        $res.State = 'on'
        foreach ($row in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT PendingId, SettingName, VaultItemName, KeyVersion, WrappedKey, Nonce, Tag, Ciphertext, CreatedBy FROM eps.PendingSecret ORDER BY PendingId')) {
            $why = ''; $dk = $null; $val = $null; $final = $false
            try {
                $s = Test-EpsSecretSettable "$($row.SettingName)"
                if (-not $s.Ok -or $s.SecretName -ne "$($row.VaultItemName)") { $final = $true; throw 'not a secret that may be set this way' }
                if ("$($row.KeyVersion)" -ne $kv) { $final = $true; throw 'sealed for an older hand-over key - set the value again' }
                $u = Invoke-EpsSecretKv -Http $Http -Token $Token -Method 'POST' -Uri "$kid/decrypt?$api" -Body @{ alg = 'RSA-OAEP-256'; value = "$($row.WrappedKey)" }
                # 2.1.105 (2.1.104 review nit): a 4xx from the vault's decrypt is final (the wrapped key itself is refused) - except
                # 401 / 403 / 408 / 429, which can pass (a right, a timeout, throttling) and are tried again
                if ($u.Status -ge 400 -and $u.Status -lt 500 -and $u.Status -notin 401, 403, 408, 429) { $final = $true; throw "the Key Vault refused to open it (HTTP $($u.Status))" }
                if ($u.Status -ge 300 -or -not $u.Json.value) { throw "the Key Vault could not open it (HTTP $($u.Status))" }
                $dk = ConvertFrom-EpsB64Url "$($u.Json.value)"
                # 2.1.105: an integrity failure (AES-GCM tag, wrong binding) can never pass - final
                try { $val = Unprotect-EpsSecretValue -DataKey $dk -Row $row } catch { $final = $true; throw "the sealed value failed its integrity check ($((("$($_.Exception.Message)") -split "`n")[0]))" }
                $bad = Test-EpsSecretValueShape $val; if ($bad) { $final = $true; throw $bad }
                $p = Invoke-EpsSecretKv -Http $Http -Token $Token -Method 'PUT' -Uri "$base/secrets/$($s.SecretName)?$api" -Body @{ value = $val; contentType = 'set in the web app (SECRETS-WRITE)' }
                if ($p.Status -ge 300) { throw "the Key Vault refused the write (HTTP $($p.Status))" }
                $addr = "$base/secrets/$($s.SecretName)"
                $e = Get-EpsSettingEntry "$($row.SettingName)"
                if ($e) { [void](Save-EpsSetting -ConnectionString $ConnectionString -Entry $e -Value $addr -Actor 'caj-eps-updater (secret hand-over)' -Source 'updater') }
                Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [int]$row.PendingId } -Query 'DELETE FROM eps.PendingSecret WHERE PendingId = @id' | Out-Null
                [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'secret.value.set' -Actor "$($row.CreatedBy)" -ActorSource 'job' -Target "Secret|$($s.SecretName)" -Reason 'SECRETS-WRITE: written by the update job' -After @{ setting = "$($row.SettingName)"; secretName = $s.SecretName; product = 'entrapolicysuite'; state = 'stored' })
                $res.Stored++; & $say 'Info' "secret hand-over: $($row.SettingName) stored as a new version of $($s.SecretName)"
            } catch { $why = "$($_.Exception.Message)" }
            finally { if ($dk) { [Array]::Clear($dk, 0, $dk.Length) }; $val = $null }
            if ($why) {
                $w = if ($why.Length -gt 300) { $why.Substring(0, 300) } else { $why }
                # 2.1.104 review (reviewer A S2 / B 1): a value that can NEVER be stored (older hand-over key, not settable, refused
                # shape) is deleted by this job - the web app may not delete (SEC-AUDIT-1 S1) and one row per setting is unique, so
                # it would block setting the value again for good. Its reason goes to the audit trail (never the value). A failure
                # that can pass (the Key Vault answered an error) stays and is tried again at the next run.
                if ($final) {
                    $gone = $false
                    try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [int]$row.PendingId } -Query 'DELETE FROM eps.PendingSecret WHERE PendingId = @id' | Out-Null; $gone = $true } catch { }
                    if ($gone) {
                        # 2.1.105 (2.1.104 review nits): the audit says Outcome refused; an audit write that fails after the DELETE
                        # is said in the run log, never swallowed
                        try { [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'secret.value.set' -Actor "$($row.CreatedBy)" -ActorSource 'job' -Target "Secret|$($row.VaultItemName)" -Outcome 'refused' -Reason "SECRETS-WRITE: not stored and removed - $w" -After @{ setting = "$($row.SettingName)"; product = 'entrapolicysuite'; state = 'refused' }) }
                        catch { & $say 'Warning' "secret hand-over: $($row.SettingName) was removed but its audit entry could not be written: $((("$($_.Exception.Message)") -split "`n")[0])" }
                        $res.Failed++; & $say 'Warning' "secret hand-over: $($row.SettingName) NOT stored and removed (set it again): $w"; continue
                    }
                }
                try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [int]$row.PendingId; t = $w } -Query 'UPDATE eps.PendingSecret SET Attempts = Attempts + 1, LastAttemptUtc = SYSUTCDATETIME(), FailureText = @t WHERE PendingId = @id' | Out-Null } catch { }
                $res.Failed++; & $say 'Warning' "secret hand-over: $($row.SettingName) NOT stored: $w"
            }
        }
    } catch { $res.State = 'error'; & $say 'Warning' "secret hand-over failed: $((("$($_.Exception.Message)") -split "`n")[0])" }
    $res
}
