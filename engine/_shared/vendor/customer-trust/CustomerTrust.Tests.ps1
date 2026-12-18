#Requires -Version 7.4
# CUSTOMER-TRUST-LAYER-1 - the shared helper's tests (framework/templates/customer-trust). Products vendor this file next to
# CustomerTrust.ps1 and run it in their own gate. Pure: no cloud call, certificates made in memory.
#   Invoke-Pester -Path framework/templates/customer-trust/CustomerTrust.Tests.ps1 -CI

BeforeAll {
  . (Join-Path $PSScriptRoot 'CustomerTrust.ps1')
  function New-TestCert {
    param([string]$Cn = 'Test Root CA', [int]$FromDays = -1, [int]$ToDays = 365, [switch]$Leaf, [switch]$NoBasicConstraints, [switch]$KeepKey, [string]$KeyUsage)
    $key = [System.Security.Cryptography.ECDsa]::Create()
    $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Cn, O=Test, C=DK", $key, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    if (-not $NoBasicConstraints) { $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new(-not $Leaf, $false, 0, $true)) }
    if ($KeyUsage) { $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]$KeyUsage, $true)) }
    $c = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays($FromDays), [DateTimeOffset]::UtcNow.AddDays($ToDays))
    if ($KeepKey) { return [pscustomobject]@{ Cert = $c; Key = $key } }
    return $c
  }
  # .NET's CertificateRequest no longer signs with SHA-1: a small generator writes the SHA-1 algorithm id (sha1WithRSA, or RSA-PSS
  # with absent parameters = SHA-1 by default) - only the algorithm id matters to the helper, never the signature's validity
  if (-not ('CustomerTrustTestSha1Generator' -as [type])) {
    Add-Type -TypeDefinition @'
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public sealed class CustomerTrustTestSha1Generator : X509SignatureGenerator {
  private readonly RSA _key; private readonly bool _pss;
  public CustomerTrustTestSha1Generator(RSA key, bool pss) { _key = key; _pss = pss; }
  public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm) {
    return _pss ? new byte[] { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A, 0x30, 0x00 }
                : new byte[] { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05, 0x05, 0x00 };
  }
  public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) {
    try { return _key.SignData(data, HashAlgorithmName.SHA1, _pss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1); }
    catch (CryptographicException) { return new byte[_key.KeySize / 8]; }   // a platform that refuses SHA-1 signing
  }
  protected override PublicKey BuildPublicKey() { return X509SignatureGenerator.CreateForRSA(_key, RSASignaturePadding.Pkcs1).PublicKey; }
}
'@
  }
  function New-RsaCa {
    # an RSA CA certificate: self-signed, or issued by -Issuer (a certificate with its private key); -Hash SHA1 / SHA256; -Pss
    param([string]$Cn = 'RSA CA', [int]$Bits = 2048, [ValidateSet('SHA1', 'SHA256')][string]$Hash = 'SHA256', [switch]$Pss, $Issuer)
    $key = [System.Security.Cryptography.RSA]::Create($Bits)
    $pad = if ($Pss) { [System.Security.Cryptography.RSASignaturePadding]::Pss } else { [System.Security.Cryptography.RSASignaturePadding]::Pkcs1 }
    $subject = [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new("CN=$Cn, O=Test, C=DK")
    $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new($subject, $key, [System.Security.Cryptography.HashAlgorithmName]::SHA256, $pad)
    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]'KeyCertSign, CrlSign', $true))
    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($req.PublicKey, $false))
    # an issued certificate ends before its issuer (CertificateRequest.Create refuses one that outlives it)
    $from = [DateTimeOffset]::UtcNow.AddDays(-1); $to = [DateTimeOffset]::UtcNow.AddDays($(if ($Issuer) { 300 } else { 365 }))
    $serial = [byte[]](1..16 | ForEach-Object { Get-Random -Minimum 1 -Maximum 255 })
    if ($Hash -eq 'SHA256') {
      if (-not $Issuer) { return $req.CreateSelfSigned($from, $to) }
      return $req.Create($Issuer, $from, $to, $serial)
    }
    if ($Issuer) { $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($Issuer, $true, $false)) }
    $signKey = if ($Issuer) { [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Issuer) } else { $key }
    $issuerName = if ($Issuer) { $Issuer.SubjectName } else { $subject }
    return $req.Create($issuerName, [CustomerTrustTestSha1Generator]::new($signKey, [bool]$Pss), $from, $to, $serial)
  }
  function PemOf { param($Cert) return $Cert.ExportCertificatePem() + "`n" }
  $script:root = New-TestCert -Cn 'Customer Root CA' -ToDays 3650
  $script:inter = New-TestCert -Cn 'Customer Issuing CA' -ToDays 400
  $script:kv = 'https://kv-pim-abc123.vault.azure.net/secrets/customer-trust-ca'
  $script:uami = '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-pim/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-pim-updater'
  function New-AppProperties {
    param([string]$Image = 'crpim.azurecr.io/pim/engine:3.1.90')
    return ('{"configuration":{"activeRevisionsMode":"Single","secrets":[{"name":"db","keyVaultUrl":"https://kv-pim-abc123.vault.azure.net/secrets/db","identity":"system"},{"name":"plain"}]},' +
      '"template":{"containers":[{"name":"engine","image":"' + $Image + '","env":[{"name":"A","value":"1"}],"resources":{"cpu":0.5,"memory":"1Gi"}}],"scale":{"minReplicas":0}}}') |
      ConvertFrom-Json -AsHashtable
  }
}

Describe 'the copy is the framework''s, byte for byte (SHARED-METHOD-1: copied by reference, never edited)' {
  It 'every file listed in SHA256SUMS.txt has that SHA-256, and the helper''s Version is VERSION' {
    $sums = Get-Content (Join-Path $PSScriptRoot 'SHA256SUMS.txt') | Where-Object { $_ -match '^[0-9a-f]{64}  \S' }
    $sums.Count | Should -BeGreaterOrEqual 2
    foreach ($line in $sums) {
      $hash, $file = $line -split '  ', 2
      (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $PSScriptRoot $file)).Hash.ToLowerInvariant() | Should -Be $hash -Because "$file is byte-identical to the framework's"
    }
    (Get-CustomerTrustConstant).Version | Should -Be (Get-Content (Join-Path $PSScriptRoot 'VERSION') -Raw).Trim()
  }
}

Describe 'Test-CustomerTrustPem - validate before anything is written' {
  It 'accepts a root + an intermediate CA bundle and returns the normalised PEM (LF, one block each, soonest expiry first)' {
    $r = Test-CustomerTrustPem -Pem ((PemOf $root) + "subject=CN=whatever`r`n" + (PemOf $inter))
    $r.Errors | Should -BeNullOrEmpty
    $r.Ok | Should -BeTrue
    $r.Certs.Count | Should -Be 2
    $r.Certs[0].Subject | Should -Match 'Customer Issuing CA'
    $r.Certs[0].Thumbprint | Should -Match '^[0-9a-f]{64}$'
    $r.Certs[0].Thumbprint | Should -Be ([Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($inter.RawData)).ToLowerInvariant())
    $r.Certs[0].NotAfter | Should -Match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$'
    ([regex]::Matches($r.NormalizedPem, '-----BEGIN CERTIFICATE-----')).Count | Should -Be 2
    $r.NormalizedPem | Should -Not -Match "`r"
    $r.NormalizedPem | Should -Not -Match 'subject='
    (Test-CustomerTrustPem -Pem $r.NormalizedPem).Ok | Should -BeTrue
  }
  It 'refuses a private key block anywhere in the bundle' {
    $k = New-TestCert -KeepKey
    $r = Test-CustomerTrustPem -Pem ((PemOf $root) + $k.Key.ExportPkcs8PrivateKeyPem())
    $r.Ok | Should -BeFalse
    ($r.Errors -join ' ') | Should -Match 'private key'
    $r.NormalizedPem | Should -BeNullOrEmpty
    (Test-CustomerTrustPem -Pem ((PemOf $root) + "-----BEGIN RSA PRIVATE KEY-----`nAAAA`n-----END RSA PRIVATE KEY-----`n")).Ok | Should -BeFalse
  }
  It 'refuses a broken block (it would silently drop every later certificate)' {
    $broken = (PemOf $inter) -replace '(?m)^(MI\S{10})', '$1!'
    $r = Test-CustomerTrustPem -Pem ((PemOf $root) + $broken)
    $r.Ok | Should -BeFalse
    ($r.Errors -join ' ') | Should -Match 'block 2: the body is not valid base64'
    (Test-CustomerTrustPem -Pem ((PemOf $root) -replace '-----END CERTIFICATE-----', '')).Ok | Should -BeFalse
    (Test-CustomerTrustPem -Pem ((PemOf $root) -replace '-----END CERTIFICATE-----', '----END CERTIFICATE-----')).Ok | Should -BeFalse
    (Test-CustomerTrustPem -Pem ((PemOf $root) -replace 'BEGIN CERTIFICATE', 'BEGIN TRUSTED CERTIFICATE')).Ok | Should -BeFalse
  }
  It 'refuses a certificate that is not a CA (basicConstraints CA:true), with or without the extension' {
    ($r = Test-CustomerTrustPem -Pem (PemOf (New-TestCert -Leaf))).Ok | Should -BeFalse
    ($r.Errors -join ' ') | Should -Match 'not a CA certificate'
    (Test-CustomerTrustPem -Pem (PemOf (New-TestCert -NoBasicConstraints))).Ok | Should -BeFalse
    (Test-CustomerTrustPem -Pem (PemOf (New-TestCert -KeyUsage DigitalSignature))).Ok | Should -BeFalse -Because 'a CA without keyCertSign signs no certificate'
    (Test-CustomerTrustPem -Pem (PemOf (New-TestCert -KeyUsage 'KeyCertSign, CrlSign'))).Ok | Should -BeTrue
  }
  It 'refuses an expired certificate, a repeated one, an empty text, more than 10, and a PFX under a CERTIFICATE label' {
    (Test-CustomerTrustPem -Pem (PemOf (New-TestCert -FromDays -30 -ToDays -1))).Errors -join ' ' | Should -Match 'expired'
    (Test-CustomerTrustPem -Pem ((PemOf $root) + (PemOf $root))).Errors -join ' ' | Should -Match 'repeats block 1'
    (Test-CustomerTrustPem -Pem '').Errors -join ' ' | Should -Match 'no CERTIFICATE block'
    (Test-CustomerTrustPem -Pem 'just text').Ok | Should -BeFalse
    $many = -join (1..11 | ForEach-Object { PemOf (New-TestCert -Cn "CA $_") })
    (Test-CustomerTrustPem -Pem $many).Errors -join ' ' | Should -Match 'at most 10'
    $k = New-TestCert -KeepKey
    $k.Cert.HasPrivateKey | Should -BeTrue
    $pfx = $k.Cert.Export('Pfx')
    $b64 = [Convert]::ToBase64String($pfx) -replace '(.{64})', "`$1`n"
    (Test-CustomerTrustPem -Pem "-----BEGIN CERTIFICATE-----`n$b64`n-----END CERTIFICATE-----`n").Ok | Should -BeFalse
  }
  It 'judges expiry against -Now' {
    (Test-CustomerTrustPem -Pem (PemOf $inter) -Now ([DateTimeOffset]::UtcNow.AddDays(500))).Ok | Should -BeFalse
  }
}

Describe 'Test-CustomerTrustPem - key and signature strength (1.0.1: OpenSSL security level 2 refuses weaker at runtime)' {
  BeforeAll {
    $script:rsaRoot = New-RsaCa -Cn 'Strong Root CA'
  }
  It 'refuses an RSA 1024-bit INTERMEDIATE CA, naming the subject and what to do (1.0.6: only a self-signed root may be 1024)' {
    $r = Test-CustomerTrustPem -Pem ((PemOf $rsaRoot) + (PemOf (New-RsaCa -Cn 'Weak Inspection CA' -Bits 1024 -Issuer $rsaRoot)))
    $r.Ok | Should -BeFalse
    $r.NormalizedPem | Should -BeNullOrEmpty
    ($r.Errors -join ' ') | Should -Match 'block 2: CN=Weak Inspection CA, O=Test, C=DK: RSA 1024-bit key: reissue with at least 2048 bits \(a 1024-bit key is accepted only on a self-signed root CA\)'
    $r.Warnings | Should -BeNullOrEmpty
  }
  It '1.0.6: ACCEPTS a self-signed RSA 1024-bit root CA WITH a warning (customer''s responsibility, framework v7 point 4)' {
    $weakRoot = New-RsaCa -Cn 'Weak Inspection CA' -Bits 1024
    $r = Test-CustomerTrustPem -Pem (PemOf $weakRoot)
    $r.Errors | Should -BeNullOrEmpty
    $r.Ok | Should -BeTrue
    $r.NormalizedPem | Should -Match 'BEGIN CERTIFICATE'
    $r.AcceptedWeak | Should -BeTrue
    $r.Warnings.Count | Should -Be 1
    $r.Warnings[0] | Should -Match "block 1: CN=Weak Inspection CA, O=Test, C=DK: RSA 1024-bit key on a self-signed root CA: accepted with a warning as the customer's responsibility - 2048 bits or more is recommended"
    $r.Certs.Count | Should -Be 1
    $r.Certs[0].AcceptedWeak | Should -BeTrue
    $r.Certs[0].Warning | Should -Match 'RSA 1024-bit key on a self-signed root CA'
    # beside a strong root: both accepted, only the weak one carries the warning
    $both = Test-CustomerTrustPem -Pem ((PemOf $rsaRoot) + (PemOf $weakRoot))
    $both.Ok | Should -BeTrue
    $both.Warnings.Count | Should -Be 1
    @($both.Certs | Where-Object AcceptedWeak).Count | Should -Be 1
    @($both.Certs | Where-Object { -not $_.AcceptedWeak -and $null -eq $_.Warning }).Count | Should -Be 1
    # PSS-padded 1024-bit self-signed root: the same exception
    (Test-CustomerTrustPem -Pem (PemOf (New-RsaCa -Cn 'Weak PSS Root' -Bits 1024 -Pss))).AcceptedWeak | Should -BeTrue
  }
  It '1.0.6: a strong bundle carries no warning (AcceptedWeak false, Warnings empty)' {
    $r = Test-CustomerTrustPem -Pem (PemOf $rsaRoot)
    $r.Ok | Should -BeTrue
    $r.AcceptedWeak | Should -BeFalse
    $r.Warnings | Should -BeNullOrEmpty
    $r.Certs[0].AcceptedWeak | Should -BeFalse
    $r.Certs[0].Warning | Should -BeNullOrEmpty
  }
  It '1.0.6: an RSA 1024-bit intermediate under a 1024-bit root refuses the whole bundle' {
    $weakRoot = New-RsaCa -Cn 'Weak Root CA' -Bits 1024
    $r = Test-CustomerTrustPem -Pem ((PemOf $weakRoot) + (PemOf (New-RsaCa -Cn 'Weak Issuing CA' -Bits 1024 -Issuer $weakRoot)))
    $r.Ok | Should -BeFalse
    $r.NormalizedPem | Should -BeNullOrEmpty
    ($r.Errors -join ' ') | Should -Match 'block 2: CN=Weak Issuing CA, O=Test, C=DK: RSA 1024-bit key'
  }
  It '1.0.6: an RSA key under 1024 bits is refused even on a self-signed root' {
    try { $tiny = New-RsaCa -Cn 'Tiny Root CA' -Bits 768 } catch { $tiny = $null }
    if ($null -eq $tiny) { Set-ItResult -Skipped -Because 'this platform cannot make an RSA 768-bit key'; return }
    $r = Test-CustomerTrustPem -Pem (PemOf $tiny)
    $r.Ok | Should -BeFalse
    ($r.Errors -join ' ') | Should -Match 'CN=Tiny Root CA, O=Test, C=DK: RSA 768-bit key: reissue with at least 2048 bits'
    ($r.Errors -join ' ') | Should -Not -Match 'accepted only on a self-signed root'
  }
  It 'accepts an RSA 2048-bit root and an RSA 2048-bit intermediate signed with SHA-256 (PKCS#1 and PSS)' {
    $inter256 = New-RsaCa -Cn 'Strong Issuing CA' -Issuer $rsaRoot
    $interPss = New-RsaCa -Cn 'PSS Issuing CA' -Issuer $rsaRoot -Pss
    $r = Test-CustomerTrustPem -Pem ((PemOf $rsaRoot) + (PemOf $inter256) + (PemOf $interPss))
    $r.Errors | Should -BeNullOrEmpty
    $r.Ok | Should -BeTrue
    $r.Certs.Count | Should -Be 3
  }
  It 'refuses an intermediate signed with SHA-1 (PKCS#1 or PSS), naming the subject' {
    $r = Test-CustomerTrustPem -Pem ((PemOf $rsaRoot) + (PemOf (New-RsaCa -Cn 'Old Issuing CA' -Issuer $rsaRoot -Hash SHA1)))
    $r.Ok | Should -BeFalse
    ($r.Errors -join ' ') | Should -Match 'block 2: CN=Old Issuing CA, O=Test, C=DK: signed with SHA-1: reissue it signed with SHA-256'
    (Test-CustomerTrustPem -Pem (PemOf (New-RsaCa -Cn 'Old PSS CA' -Issuer $rsaRoot -Hash SHA1 -Pss))).Errors -join ' ' | Should -Match 'signed with SHA-1'
  }
  It 'accepts SHA-1 on a self-signed root (its own signature is not used for trust); 1.0.6: a 1024-bit one only with a warning' {
    $r = Test-CustomerTrustPem -Pem (PemOf (New-RsaCa -Cn 'Legacy Root CA' -Hash SHA1))
    $r.Errors | Should -BeNullOrEmpty
    $r.Ok | Should -BeTrue
    $r.AcceptedWeak | Should -BeFalse
    $w = Test-CustomerTrustPem -Pem (PemOf (New-RsaCa -Cn 'Legacy Weak Root' -Hash SHA1 -Bits 1024))
    $w.Ok | Should -BeTrue
    $w.AcceptedWeak | Should -BeTrue
    ($w.Warnings -join ' ') | Should -Match 'CN=Legacy Weak Root, O=Test, C=DK: RSA 1024-bit key on a self-signed root CA'
  }
  It 'a key-rollover link certificate (same name, signed by the OLD key) is no self-signed root: SHA-1 refused' {
    $old = New-RsaCa -Cn 'Rollover Root CA'
    # (New-RsaCa adds the issuer's key id as authority key id; the new key's own subject key id differs)
    $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new($old.SubjectName, [System.Security.Cryptography.RSA]::Create(2048), [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($req.PublicKey, $false))
    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($old, $true, $false))
    $link = $req.Create($old.SubjectName, [CustomerTrustTestSha1Generator]::new([System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($old), $false), [DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(300), [byte[]](1..8))
    $link.Subject | Should -Be $link.Issuer
    ($r = Test-CustomerTrustPem -Pem (PemOf $link)).Ok | Should -BeFalse
    ($r.Errors -join ' ') | Should -Match 'CN=Rollover Root CA, O=Test, C=DK: signed with SHA-1'
  }
  It 'EC: P-256 and stronger accepted; a smaller curve refused' {
    foreach ($curve in 'nistP256', 'nistP384') {
      $key = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName($curve))
      $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=EC CA', $key, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
      $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
      (Test-CustomerTrustPem -Pem (PemOf ($req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(30))))).Ok | Should -BeTrue -Because $curve
    }
    try { $small = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('secp224r1')) } catch { $small = $null }
    if ($null -eq $small) { Set-ItResult -Skipped -Because 'this platform cannot make a secp224r1 key'; return }
    $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Small EC CA', $small, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $r = Test-CustomerTrustPem -Pem (PemOf ($req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(30))))
    $r.Ok | Should -BeFalse
    ($r.Errors -join ' ') | Should -Match 'CN=Small EC CA: EC 224-bit key: reissue with at least 256 bits'
  }
}

Describe 'Update-CustomerTrustTemplate - the layer on a Container Apps app / job template' {
  It 'adds the Key Vault reference, the secret volume, the mount and the TEMPLATE env; never mutates its input' {
    $in = New-AppProperties
    $before = $in | ConvertTo-Json -Depth 32 -Compress
    $r = Update-CustomerTrustTemplate -Properties $in -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity $uami
    ($in | ConvertTo-Json -Depth 32 -Compress) | Should -Be $before
    $r.Changed | Should -BeTrue
    $p = $r.Properties
    $s = @($p.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' })
    $s.Count | Should -Be 1
    $s[0].keyVaultUrl | Should -Be $kv
    $s[0].identity | Should -Be $uami
    @($p.configuration.secrets).Count | Should -Be 3
    $v = @($p.template.volumes | Where-Object { $_.name -eq 'customer-trust' })
    $v[0].storageType | Should -Be 'Secret'
    $v[0].secrets[0].secretRef | Should -Be 'customer-trust-ca'
    $v[0].secrets[0].path | Should -Be 'customer-trust-ca'
    $c = $p.template.containers[0]
    @($c.volumeMounts | Where-Object { $_.volumeName -eq 'customer-trust' })[0].mountPath | Should -Be '/mnt/customer-trust'
    @($c.env | Where-Object { $_.name -eq 'SSL_CERT_DIR' })[0].value | Should -Be '/etc/ssl/certs:/mnt/customer-trust'
    @($c.env | Where-Object { $_.name -eq 'NODE_EXTRA_CA_CERTS' })[0].value | Should -Be '/mnt/customer-trust/customer-trust-ca'
    @($c.env | Where-Object { $_.name -eq 'A' })[0].value | Should -Be '1'
    @($c.env | Where-Object { $_.name -eq 'SSL_CERT_FILE' }).Count | Should -Be 0
    ($r.NeedsSecretValues -join ',') | Should -Be 'plain'
    Test-CustomerTrustMounted -Properties $p | Should -BeTrue
    Test-CustomerTrustMounted -Properties $in | Should -BeFalse
  }
  It 'is idempotent: a second Add changes nothing' {
    $one = (Update-CustomerTrustTemplate -Properties (New-AppProperties) -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity 'system').Properties
    $two = Update-CustomerTrustTemplate -Properties $one -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity 'system'
    $two.Changed | Should -BeFalse
    ($two.Properties | ConvertTo-Json -Depth 32 -Compress) | Should -Be ($one | ConvertTo-Json -Depth 32 -Compress)
  }
  It 'Remove takes off exactly what Add put on; the rest stays' {
    $one = (Update-CustomerTrustTemplate -Properties (New-AppProperties) -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity 'system' -Route InitContainer).Properties
    $r = Update-CustomerTrustTemplate -Properties $one -Action Remove
    $r.Changed | Should -BeTrue
    $json = $r.Properties | ConvertTo-Json -Depth 32 -Compress
    $json | Should -Not -Match 'customer-trust|SSL_CERT|NODE_EXTRA_CA_CERTS'
    ((@($r.Properties.configuration.secrets) | ForEach-Object { $_['name'] }) -join ',') | Should -Be 'db,plain'
    ((@($r.Properties.template.containers[0].env) | ForEach-Object { $_['name'] }) -join ',') | Should -Be 'A'
    (Update-CustomerTrustTemplate -Properties $r.Properties -Action Remove).Changed | Should -BeFalse
  }
  It 'refuses to overwrite an env var that holds another value (nothing changed)' {
    $in = New-AppProperties
    $in.template.containers[0].env += [ordered]@{ name = 'SSL_CERT_DIR'; value = '/opt/certs' }
    { Update-CustomerTrustTemplate -Properties $in -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity 'system' } | Should -Throw '*SSL_CERT_DIR already holds another value*'
    $in2 = New-AppProperties
    (Update-CustomerTrustTemplate -Properties $in2 -Action Remove).Changed | Should -BeFalse
  }
  It 'refuses a versioned / foreign Key Vault URL and a bad identity' {
    { Update-CustomerTrustTemplate -Properties (New-AppProperties) -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-other' -Identity 'system' } | Should -Throw '*not the install*'
    (Update-CustomerTrustTemplate -Properties (New-AppProperties) -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity 'system').Changed | Should -BeTrue
    { Update-CustomerTrustTemplate -Properties (New-AppProperties) -Action Add -KeyVaultSecretUrl $kv.ToUpper() -Identity 'system' } | Should -Throw
    { Update-CustomerTrustTemplate -Properties (New-AppProperties) -Action Add -KeyVaultSecretUrl $kv -Identity 'system' } | Should -Throw '*ExpectedVaultName is required*'
    { Update-CustomerTrustTemplate -Properties (New-AppProperties) -Action Add -KeyVaultSecretUrl "$kv`n" -Identity 'system' } | Should -Throw
    { Update-CustomerTrustTemplate -Properties (New-AppProperties) -Action Add -KeyVaultSecretUrl "$kv/0123456789abcdef" -Identity 'system' } | Should -Throw '*VERSIONLESS*'
    { Update-CustomerTrustTemplate -Properties (New-AppProperties) -Action Add -KeyVaultSecretUrl 'https://evil.example.com/secrets/customer-trust-ca' -Identity 'system' } | Should -Throw
    { Update-CustomerTrustTemplate -Properties (New-AppProperties) -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity 'someone' } | Should -Throw '*Identity*'
  }
  It 'the init-container route: the EmptyDir bundle, SSL_CERT_FILE, and the init container follows the image on re-apply' {
    $r = Update-CustomerTrustTemplate -Properties (New-AppProperties) -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity 'system' -Route InitContainer
    $p = $r.Properties
    $init = @($p.template.initContainers)
    $init.Count | Should -Be 1
    $init[0].name | Should -Be 'customer-trust-init'
    $init[0].image | Should -Be 'crpim.azurecr.io/pim/engine:3.1.90'
    $init[0].args[0] | Should -Be 'cat /etc/ssl/certs/ca-certificates.crt /mnt/customer-trust/customer-trust-ca > /mnt/customer-trust-bundle/ca-bundle.crt'
    @($p.template.volumes | Where-Object { $_.name -eq 'customer-trust-bundle' })[0].storageType | Should -Be 'EmptyDir'
    @($p.template.containers[0].env | Where-Object { $_.name -eq 'SSL_CERT_FILE' })[0].value | Should -Be '/mnt/customer-trust-bundle/ca-bundle.crt'
    Test-CustomerTrustMounted -Properties $p -Route InitContainer | Should -BeTrue
    # the image job moves the app to a new image: the init container is stale until the layer is re-applied
    $p.template.containers[0].image = 'crpim.azurecr.io/pim/engine:3.1.91'
    Test-CustomerTrustMounted -Properties $p -Route InitContainer | Should -BeFalse
    $again = Update-CustomerTrustTemplate -Properties $p -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity 'system' -Route InitContainer
    $again.Changed | Should -BeTrue
    @($again.Properties.template.initContainers)[0].image | Should -Be 'crpim.azurecr.io/pim/engine:3.1.91'
    Test-CustomerTrustMounted -Properties $again.Properties -Route InitContainer | Should -BeTrue
  }
  It 'a re-apply on what ARM returns (its own extra keys, another key order) is no change' {
    $p = (Update-CustomerTrustTemplate -Properties (New-AppProperties) -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity 'system' -Route InitContainer).Properties
    $init = $p.template.initContainers[0]
    $init.resources = [ordered]@{ memory = '0.5Gi'; ephemeralStorage = '1Gi'; cpu = 0.25 }
    $init['probes'] = $null
    $vol = @($p.template.volumes | Where-Object { $_.name -eq 'customer-trust' })[0]
    $vol['mountOptions'] = $null
    $arm = $p | ConvertTo-Json -Depth 32 | ConvertFrom-Json -AsHashtable
    (Update-CustomerTrustTemplate -Properties $arm -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity 'system' -Route InitContainer).Changed | Should -BeFalse
  }
  It 'a Secret volume named customer-trust that mounts more than the one secret is not the layer' {
    $p = (Update-CustomerTrustTemplate -Properties (New-AppProperties) -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity 'system').Properties
    @($p.template.volumes | Where-Object { $_.name -eq 'customer-trust' })[0].Remove('secrets')
    Test-CustomerTrustMounted -Properties $p | Should -BeFalse
  }
}

Describe 'the value route (1.0.2) - the internet-facing web app carries the layer with NO Key Vault right' {
  BeforeAll {
    $script:bundle = (Test-CustomerTrustPem -Pem ((PemOf $root) + "`r`n" + (PemOf $inter))).NormalizedPem
    function New-WebProperties {
      return ('{"configuration":{"ingress":{"external":true,"targetPort":8080},"secrets":[{"name":"plain"}]},' +
        '"template":{"containers":[{"name":"web","image":"crpim.azurecr.io/pim/web:3.1.90","env":[{"name":"A","value":"1"}]}]}}') | ConvertFrom-Json -AsHashtable
    }
  }
  It 'writes the validated, NORMALISED PEM as a Container Apps secret VALUE - no keyVaultUrl, no identity - plus the volume, mount and env' {
    $in = New-WebProperties
    $before = $in | ConvertTo-Json -Depth 32 -Compress
    $raw = (PemOf $root) + "subject=CN=noise`r`n" + (PemOf $inter)
    $r = Update-CustomerTrustTemplate -Properties $in -Action Add -Route Value -Pem $raw
    ($in | ConvertTo-Json -Depth 32 -Compress) | Should -Be $before
    $r.Changed | Should -BeTrue
    $p = $r.Properties
    $s = @($p.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' })
    $s.Count | Should -Be 1
    $s[0].value | Should -BeExactly $bundle -Because 'only the normalised PEM Test-CustomerTrustPem returns is written'
    $s[0].Contains('keyVaultUrl') | Should -BeFalse
    $s[0].Contains('identity') | Should -BeFalse
    ($p | ConvertTo-Json -Depth 32 -Compress) | Should -Not -Match 'keyVaultUrl|vault\.azure\.net|"identity"'
    @($p.template.volumes | Where-Object { $_.name -eq 'customer-trust' })[0].secrets[0].secretRef | Should -Be 'customer-trust-ca'
    $c = $p.template.containers[0]
    @($c.volumeMounts | Where-Object { $_.volumeName -eq 'customer-trust' })[0].mountPath | Should -Be '/mnt/customer-trust'
    @($c.env | Where-Object { $_.name -eq 'SSL_CERT_DIR' })[0].value | Should -Be '/etc/ssl/certs:/mnt/customer-trust'
    @($c.env | Where-Object { $_.name -eq 'NODE_EXTRA_CA_CERTS' })[0].value | Should -Be '/mnt/customer-trust/customer-trust-ca'
    @($c.env | Where-Object { $_.name -eq 'SSL_CERT_FILE' }).Count | Should -Be 0
    $p.template.Contains('initContainers') | Should -BeFalse -Because 'no init container on the value route'
    ($r.NeedsSecretValues -join ',') | Should -Be 'plain' -Because 'the helper fills its own value; only the others come from listSecrets'
    ($r.Changes -join ' ') | Should -Match "SHA-256 $(Get-CustomerTrustValueHash -Value $bundle)"
    ($r.Changes -join ' ') | Should -Not -Match 'BEGIN|MII'
  }
  It 'never gives the web identity a Key Vault right: a Key Vault URL or an identity on the value route is refused' {
    { Update-CustomerTrustTemplate -Properties (New-WebProperties) -Action Add -Route Value -Pem $bundle -Identity 'system' } | Should -Throw '*no Key Vault reference and no identity*'
    { Update-CustomerTrustTemplate -Properties (New-WebProperties) -Action Add -Route Value -Pem $bundle -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' } | Should -Throw '*web identity never gets a Key Vault right*'
    { Update-CustomerTrustTemplate -Properties (New-WebProperties) -Action Add -Route Value -Pem $bundle -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity $uami } | Should -Throw
  }
  It 'refuses a PEM the validation refuses (a key, a leaf, nothing) and changes nothing' {
    $k = New-TestCert -KeepKey
    { Update-CustomerTrustTemplate -Properties (New-WebProperties) -Action Add -Route Value -Pem ((PemOf $root) + $k.Key.ExportPkcs8PrivateKeyPem()) } | Should -Throw '*PEM is refused*private key*'
    { Update-CustomerTrustTemplate -Properties (New-WebProperties) -Action Add -Route Value -Pem (PemOf (New-TestCert -Leaf)) } | Should -Throw '*not a CA certificate*'
    { Update-CustomerTrustTemplate -Properties (New-WebProperties) -Action Add -Route Value } | Should -Throw '*PEM is refused*'
  }
  It 'turns a Key Vault reference on the web app into the value, is idempotent, and Remove takes it all off' {
    $kvRef = (Update-CustomerTrustTemplate -Properties (New-WebProperties) -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity 'system').Properties
    $one = Update-CustomerTrustTemplate -Properties $kvRef -Action Add -Route Value -Pem $bundle
    $one.Changed | Should -BeTrue
    ($one.Properties | ConvertTo-Json -Depth 32 -Compress) | Should -Not -Match 'keyVaultUrl'
    $two = Update-CustomerTrustTemplate -Properties $one.Properties -Action Add -Route Value -Pem $bundle
    $two.Changed | Should -BeFalse
    $off = Update-CustomerTrustTemplate -Properties $two.Properties -Action Remove
    $off.Changed | Should -BeTrue
    ($off.Properties | ConvertTo-Json -Depth 32 -Compress) | Should -Not -Match 'customer-trust|SSL_CERT|NODE_EXTRA_CA_CERTS|BEGIN'
  }
  It 'the read-back: the SHA-256 of the stored value matches the vault bundle = mounted; a mismatch (renewal not carried, value edited) = not mounted, and a re-apply fixes it' {
    $p = (Update-CustomerTrustTemplate -Properties (New-WebProperties) -Action Add -Route Value -Pem $bundle).Properties
    Test-CustomerTrustMounted -Properties $p -Route Value -Pem $bundle | Should -BeTrue
    Get-CustomerTrustValueHash -Value $bundle | Should -Match '^[0-9a-f]{64}$'
    (Get-CustomerTrustValueHash -Value $bundle) | Should -Be ([Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($bundle))).ToLowerInvariant())
    # the vault bundle was renewed: the web app still holds the old value
    $renewed = (Test-CustomerTrustPem -Pem ((PemOf $root) + (PemOf (New-TestCert -Cn 'Customer Issuing CA 2' -ToDays 500)))).NormalizedPem
    Test-CustomerTrustMounted -Properties $p -Route Value -Pem $renewed | Should -BeFalse
    # a value changed past the updater (one byte)
    $edited = $p | ConvertTo-Json -Depth 32 | ConvertFrom-Json -AsHashtable
    @($edited.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' })[0].value = $bundle + "`n"
    Test-CustomerTrustMounted -Properties $edited -Route Value -Pem $bundle | Should -BeFalse
    # no vault bundle given, or the value not filled from listSecrets (ARM GET) = not confirmed
    Test-CustomerTrustMounted -Properties $p -Route Value | Should -BeFalse
    $armGet = $p | ConvertTo-Json -Depth 32 | ConvertFrom-Json -AsHashtable
    @($armGet.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' })[0].Remove('value')
    Test-CustomerTrustMounted -Properties $armGet -Route Value -Pem $bundle | Should -BeFalse
    # a Key Vault reference on the web app is not the value route
    $kvRef = (Update-CustomerTrustTemplate -Properties (New-WebProperties) -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity 'system').Properties
    Test-CustomerTrustMounted -Properties $kvRef -Route Value -Pem $bundle | Should -BeFalse
    # the updater re-applies the renewed bundle: matching again
    $fixed = Update-CustomerTrustTemplate -Properties $p -Action Add -Route Value -Pem $renewed
    $fixed.Changed | Should -BeTrue
    Test-CustomerTrustMounted -Properties $fixed.Properties -Route Value -Pem $renewed | Should -BeTrue
    # the value route's app is not the Key Vault route's
    Test-CustomerTrustMounted -Properties $p | Should -BeFalse
  }
  It 'the heartbeat judges the web app by the value route: matched = mounted, mismatched = notMounted' {
    $p = (Update-CustomerTrustTemplate -Properties (New-WebProperties) -Action Add -Route Value -Pem $bundle).Properties
    @((Get-CustomerTrustHeartbeat -Pem $bundle -Resources @(@{ Name = 'ca-pim-manager'; Properties = $p; Route = 'Value' })).notMounted).Count | Should -Be 0
    $renewed = (Test-CustomerTrustPem -Pem (PemOf (New-TestCert -Cn 'Customer Root CA 2' -ToDays 900))).NormalizedPem
    (@((Get-CustomerTrustHeartbeat -Pem $renewed -Resources @(@{ Name = 'ca-pim-manager'; Properties = $p; Route = 'Value' })).notMounted) -join ',') | Should -Be 'ca-pim-manager'
  }
}

Describe 'Get-CustomerTrustHeartbeat - the TrustLayer field, never the PEM' {
  It 'off when the install setting is not set' {
    $h = Get-CustomerTrustHeartbeat -Pem $null -Resources @(@{ Name = 'caj-pim-engine'; Properties = (New-AppProperties) })
    $h.enabled | Should -BeFalse
    @($h.certs).Count | Should -Be 0
    @($h.notMounted).Count | Should -Be 0
    $h.invalidBlocks | Should -Be 0
    $h.readUtc | Should -Match 'Z$'
  }
  It 'on: the certificates soonest first, the apps / jobs that do not mount it, exactly the agreed keys and no PEM' {
    $mounted = (Update-CustomerTrustTemplate -Properties (New-AppProperties) -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity 'system').Properties
    $h = Get-CustomerTrustHeartbeat -Pem ((PemOf $root) + (PemOf $inter)) -Resources @(
      @{ Name = 'caj-pim-engine'; Properties = $mounted }, @{ Name = 'ca-pim-web'; Properties = (New-AppProperties) }, @{ Name = 'Not_A_Name'; Properties = (New-AppProperties) })
    @($h.Keys) | Should -Be @('enabled', 'certs', 'notMounted', 'invalidBlocks', 'readUtc')
    $h.invalidBlocks | Should -Be 0
    $h.enabled | Should -BeTrue
    @($h.certs).Count | Should -Be 2
    $h.certs[0].subject | Should -Match 'Customer Issuing CA'
    @($h.certs[0].Keys) | Should -Be @('subject', 'thumbprint', 'notAfter')
    $h.certs[0].thumbprint | Should -Match '^[0-9a-f]{64}$'
    (@($h.notMounted) -join ',') | Should -Be 'ca-pim-web'
    $json = $h | ConvertTo-Json -Depth 8 -Compress
    $json | Should -Not -Match 'BEGIN|MII'
  }
  It 'judges only the containers the layer was applied to (Resources[].ContainerName)' {
    $in = New-AppProperties
    $in.template.containers += [ordered]@{ name = 'sidecar'; image = 'mcr.microsoft.com/k8se/quickstart:latest' }
    $p = (Update-CustomerTrustTemplate -Properties $in -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity 'system' -ContainerName engine).Properties
    (@((Get-CustomerTrustHeartbeat -Pem (PemOf $root) -Resources @(@{ Name = 'caj-x'; Properties = $p })).notMounted) -join ',') | Should -Be 'caj-x' -Because 'without ContainerName the sidecar counts'
    @((Get-CustomerTrustHeartbeat -Pem (PemOf $root) -Resources @(@{ Name = 'caj-x'; Properties = $p; ContainerName = @('engine') })).notMounted).Count | Should -Be 0
  }
  It 'dot-sourcing the helper leaves the caller''s strict mode alone' {
    # (a file-level Set-StrictMode would make the undefined variable throw in the dot-sourcing script)
    $r = pwsh -NoProfile -Command ". '$(Join-Path $PSScriptRoot 'CustomerTrust.ps1')'; `$null -eq `$undefinedVariable"
    $LASTEXITCODE | Should -Be 0
    ($r | Select-Object -Last 1) | Should -Be 'True'
  }
  It 'set but unreadable: enabled with no certificate (Invardia shows it red)' {
    $h = Get-CustomerTrustHeartbeat -Pem 'garbage' -Resources @()
    $h.enabled | Should -BeTrue
    @($h.certs).Count | Should -Be 0
  }
  It 'the secret cannot be read (-Unreadable): state unreadable, enabled while an app still carries the reference, the reason cleaned' {
    $mounted = (Update-CustomerTrustTemplate -Properties (New-AppProperties) -Action Add -KeyVaultSecretUrl $kv -ExpectedVaultName 'kv-pim-abc123' -Identity 'system').Properties
    $h = Get-CustomerTrustHeartbeat -Unreadable -Reason "Key Vault answered 403`n on customer-trust-ca" -Resources @(@{ Name = 'caj-pim-engine'; Properties = $mounted })
    @($h.Keys) | Should -Be @('enabled', 'certs', 'notMounted', 'invalidBlocks', 'state', 'reason', 'readUtc')
    $h.enabled | Should -BeTrue
    $h.state | Should -Be 'unreadable'
    $h.reason | Should -Be 'Key Vault answered 403? on customer-trust-ca'
    @($h.certs).Count | Should -Be 0
    @($h.notMounted).Count | Should -Be 0
    $off = Get-CustomerTrustHeartbeat -Unreadable -Reason ('x' * 300) -Resources @(@{ Name = 'caj-pim-engine'; Properties = (New-AppProperties) })
    $off.enabled | Should -BeFalse -Because 'no app carries the layer any more'
    $off.reason.Length | Should -Be 200
    @((Get-CustomerTrustHeartbeat -Unreadable).Keys) | Should -Be @('enabled', 'certs', 'notMounted', 'invalidBlocks', 'state', 'readUtc') -Because 'no reason, no key'
  }
  It 'counts every block that is not a readable CA certificate (a secret edited past the cmdlet shows red)' {
    $k = New-TestCert -KeepKey
    $h = Get-CustomerTrustHeartbeat -Pem ((PemOf $root) + $k.Key.ExportPkcs8PrivateKeyPem() + (PemOf (New-TestCert -Leaf)))
    @($h.certs).Count | Should -Be 1
    $h.invalidBlocks | Should -Be 2
  }
  It 'takes resources as objects without Route (strict mode never trips) and lists one with no properties as not mounted' {
    $h = Get-CustomerTrustHeartbeat -Pem (PemOf $root) -Resources @([pscustomobject]@{ Name = 'caj-a'; Properties = (New-AppProperties) }, [pscustomobject]@{ Name = 'caj-b' })
    (@($h.notMounted) -join ',') | Should -Be 'caj-a,caj-b'
  }
  It 'cleans a subject to what Invardia accepts (no control or markup characters, at most 256)' {
    ConvertTo-CustomerTrustSubject "CN=<b>Evil`u{0007}</b>, O=`"A & B`"" | Should -Be 'CN=?b?Evil??/b?, O="A & B"'
    (ConvertTo-CustomerTrustSubject ('x' * 300)).Length | Should -Be 256
  }
}

Describe '1.0.4 carry-as-is - an expired certificate never blocks an update; a new value is still fully checked' {
  BeforeAll {
    $script:bundleFresh = (Test-CustomerTrustPem -Pem (PemOf $root)).NormalizedPem
    $script:oldPem = (Test-CustomerTrustPem -Pem ((PemOf $root) + (PemOf (New-TestCert -Cn 'Expired Issuing CA' -FromDays -400 -ToDays -2))) -AllowExpired).NormalizedPem
    function New-StoredWeb {
      param([string]$Value)
      $p = ('{"configuration":{"secrets":[{"name":"plain","value":"x"}]},"template":{"containers":[{"name":"web","image":"crpim.azurecr.io/pim/web:3.1.90"}]}}') | ConvertFrom-Json -AsHashtable
      $p.configuration.secrets += [ordered]@{ name = 'customer-trust-ca'; value = $Value }
      return $p
    }
  }
  It 'Test-CustomerTrustPem -AllowExpired keeps the expired certificate and lists it; without it the bundle is refused' {
    (Test-CustomerTrustPem -Pem $oldPem).Ok | Should -BeFalse
    $r = Test-CustomerTrustPem -Pem $oldPem -AllowExpired
    $r.Ok | Should -BeTrue
    @($r.Expired).Count | Should -Be 1
    $r.Expired[0].Subject | Should -Match 'Expired Issuing CA'
    $r.NormalizedPem | Should -BeExactly $oldPem
    @((Test-CustomerTrustPem -Pem (PemOf $root)).Expired).Count | Should -Be 0
  }
  It 'a stored value byte-identical to the vault bundle is carried on the re-write without the expiry check (Carried, Expired listed)' {
    $in = New-StoredWeb -Value $oldPem
    $r = Update-CustomerTrustTemplate -Properties $in -Action Add -Route Value -Pem $oldPem
    $r.Carried | Should -BeTrue
    @($r.Expired).Count | Should -Be 1
    @($r.Properties.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' })[0].value | Should -BeExactly $oldPem
    ($r.Changes -join ' ') | Should -Not -Match 'secret customer-trust-ca'
    Test-CustomerTrustMounted -Properties $r.Properties -Route Value -Pem $oldPem | Should -BeTrue
    # the expiry warning stays red: the heartbeat still reports the expired notAfter
    $h = Get-CustomerTrustHeartbeat -Pem $oldPem -Resources @(@{ Name = 'ca-pim-manager'; Properties = $r.Properties; Route = 'Value' })
    @($h.notMounted).Count | Should -Be 0
    ([datetime]$h.certs[0].notAfter) -lt [datetime]::UtcNow | Should -BeTrue
  }
  It 'a NEW value (not stored, or not byte-identical) is fully checked: an expired one is refused, nothing changed' {
    { Update-CustomerTrustTemplate -Properties (New-StoredWeb -Value $bundleFresh) -Action Add -Route Value -Pem $oldPem } | Should -Throw '*PEM is refused*expired*'
    $noValue = New-StoredWeb -Value 'x'; $noValue.configuration.secrets = @($noValue.configuration.secrets[0])
    { Update-CustomerTrustTemplate -Properties $noValue -Action Add -Route Value -Pem $oldPem } | Should -Throw '*expired*'
    { Update-CustomerTrustTemplate -Properties (New-StoredWeb -Value ($oldPem + "`n")) -Action Add -Route Value -Pem $oldPem } | Should -Throw '*expired*' -Because 'one byte different is a new value'
    $fresh = Update-CustomerTrustTemplate -Properties (New-StoredWeb -Value $oldPem) -Action Add -Route Value -Pem (PemOf $root)
    $fresh.Carried | Should -BeFalse
    $fresh.Changed | Should -BeTrue
  }
  It 'carry-as-is still refuses what is never public CA material (a key in the stored value)' {
    $k = New-TestCert -KeepKey
    $bad = (PemOf $root) + $k.Key.ExportPkcs8PrivateKeyPem()
    { Update-CustomerTrustTemplate -Properties (New-StoredWeb -Value $bad) -Action Add -Route Value -Pem $bad } | Should -Throw '*stored value is refused*private key*'
  }
}

Describe '1.0.4 Get-CustomerTrustReadState - absent ONLY when the secret itself is gone' {
  BeforeAll {
    $script:dp = 'https://kv-pim-abc123.vault.azure.net/secrets/customer-trust-ca?api-version=7.4'
    $script:arm = 'https://management.azure.com/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-pim/providers/Microsoft.KeyVault/vaults/kv-pim-abc123/secrets/customer-trust-ca?api-version=2023-07-01'
  }
  It '2xx is ok' {
    (Get-CustomerTrustReadState -StatusCode 200 -Uri $dp).State | Should -Be 'ok'
  }
  It 'SecretNotFound / ResourceNotFound / a bare 404 on the secret''s own path is absent' {
    $r = Get-CustomerTrustReadState -StatusCode 404 -Uri $dp -Body '{"error":{"code":"SecretNotFound","message":"A secret with (name/id) customer-trust-ca was not found in this key vault."}}'
    $r.State | Should -Be 'absent'; $r.Absent | Should -BeTrue; $r.Code | Should -Be 'SecretNotFound'
    (Get-CustomerTrustReadState -StatusCode 404 -Uri $arm -Body @{ error = @{ code = 'ResourceNotFound'; message = "The Resource 'Microsoft.KeyVault/vaults/kv-pim-abc123/secrets/customer-trust-ca' under resource group 'rg-pim' was not found." } }).State | Should -Be 'absent'
    (Get-CustomerTrustReadState -StatusCode 404 -Uri $dp -Body '').State | Should -Be 'absent'
    (Get-CustomerTrustReadState -StatusCode 404 -Uri $dp -Body $null).State | Should -Be 'absent'
    (Get-CustomerTrustReadState -StatusCode 404 -Uri 'https://kv-pim-abc123.vault.azure.net/secrets/customer-trust-ca/0123456789abcdef0123456789abcdef').State | Should -Be 'absent'
  }
  It 'SubscriptionNotFound, ResourceGroupNotFound, the vault gone, 403, throttling, 5xx, no answer and another path are unreadable - never strip' {
    (Get-CustomerTrustReadState -StatusCode 404 -Uri $arm -Body '{"error":{"code":"SubscriptionNotFound","message":"The subscription was not found."}}').State | Should -Be 'unreadable'
    (Get-CustomerTrustReadState -StatusCode 404 -Uri $arm -Body '{"error":{"code":"ResourceGroupNotFound","message":"Resource group rg-pim could not be found."}}').State | Should -Be 'unreadable'
    (Get-CustomerTrustReadState -StatusCode 404 -Uri $arm -Body "{`"error`":{`"code`":`"ResourceNotFound`",`"message`":`"The Resource 'Microsoft.KeyVault/vaults/kv-pim-abc123' under resource group 'rg-pim' was not found.`"}}").State | Should -Be 'unreadable' -Because 'the vault is gone, not the secret'
    (Get-CustomerTrustReadState -StatusCode 404 -Uri $dp -Body '{"error":{"code":"SecretNotFound","innererror":{"code":"VaultNotFound"}}}').State | Should -Be 'unreadable'
    (Get-CustomerTrustReadState -StatusCode 404 -Uri $dp -Body 'The subscription could not be found').State | Should -Be 'unreadable' -Because 'a bare 404 naming another cause'
    $f = Get-CustomerTrustReadState -StatusCode 403 -Uri $dp -Body '{"error":{"code":"Forbidden","message":"Caller is not authorized"}}'
    $f.State | Should -Be 'unreadable'; $f.Absent | Should -BeFalse
    $f.Reason | Should -Be 'Key Vault answered 403 (Forbidden) on the secret customer-trust-ca - the layer is kept unchanged'
    (Get-CustomerTrustReadState -StatusCode 429 -Uri $dp -Body '{"error":{"code":"Throttled"}}').Reason | Should -Match '429 \(throttled\)'
    (Get-CustomerTrustReadState -StatusCode 503 -Uri $dp).State | Should -Be 'unreadable'
    (Get-CustomerTrustReadState -StatusCode 0 -Uri $dp).Reason | Should -Match 'no answer'
    (Get-CustomerTrustReadState -StatusCode 404 -Uri 'https://kv-pim-abc123.vault.azure.net/secrets/other' -Body '{"error":{"code":"SecretNotFound"}}').State | Should -Be 'unreadable'
    (Get-CustomerTrustReadState -StatusCode 404 -Uri 'https://evil.example.com/secrets/customer-trust-ca' -Body '{"error":{"code":"SecretNotFound"}}').State | Should -Be 'unreadable'
    (Get-CustomerTrustReadState -StatusCode 404 -Uri 'https://kv-pim-abc123.vault.azure.net/deletedsecrets/customer-trust-ca' -Body '{"error":{"code":"SecretNotFound"}}').State | Should -Be 'unreadable'
  }
  It 'the reason never carries the vault name, the URL or a body text' {
    $r = Get-CustomerTrustReadState -StatusCode 403 -Uri $dp -Body '{"error":{"code":"Forbidden <script>","message":"kv-pim-abc123 secret"}}'
    $r.Reason | Should -Not -Match 'kv-pim|vault\.azure|<script>'
  }
}

Describe '1.0.4 the deliberate-removal marker and the updater decision' {
  It 'Mark writes <product>-customer-trust-removed = removed-<UTC>, every other tag kept; Clear takes it off; read back' {
    $now = [DateTimeOffset]::new(2026, 12, 9, 10, 11, 12, [TimeSpan]::Zero)
    $m = Update-CustomerTrustRemovalTag -Tags ([pscustomobject]@{ owner = 'it'; 'PIM-Customer-Trust-Removed' = 'old' }) -Product pim -Action Mark -Now $now
    $m.Changed | Should -BeTrue
    $m.Name | Should -Be 'pim-customer-trust-removed'
    $m.Value | Should -Be 'removed-2026-12-09T10:11:12Z'
    @($m.Tags.Keys) | Should -Be @('owner', 'pim-customer-trust-removed')
    $m.Tags['owner'] | Should -Be 'it'
    $t = Test-CustomerTrustRemovalTag -Tags $m.Tags -Product pim
    $t.Marked | Should -BeTrue; $t.RemovedUtc | Should -Be '2026-12-09T10:11:12Z'
    (Test-CustomerTrustRemovalTag -Tags $m.Tags -Product si).Marked | Should -BeFalse -Because 'another product''s marker is not this one'
    $c = Update-CustomerTrustRemovalTag -Tags $m.Tags -Product pim -Action Clear
    $c.Changed | Should -BeTrue
    @($c.Tags.Keys) | Should -Be @('owner')
    (Update-CustomerTrustRemovalTag -Tags $c.Tags -Product pim -Action Clear).Changed | Should -BeFalse
    (Update-CustomerTrustRemovalTag -Tags $null -Product sit -Action Mark).Tags.Keys | Should -Be @('sit-customer-trust-removed')
    (Test-CustomerTrustRemovalTag -Tags @{ 'pim-customer-trust-removed' = 'yes' } -Product pim).Marked | Should -BeFalse -Because 'only removed-<UTC> is the marker'
    { Get-CustomerTrustRemovalTagName -Product 'PIM' } | Should -Throw
    { Get-CustomerTrustRemovalTagName -Product 'p/x' } | Should -Throw
  }
  It 'the updater: read ok = carry; absent + marker = deliberate strip with a readable off; absent alone = deleted outside setup; unreadable = keep' {
    $dp = 'https://kv-pim-abc123.vault.azure.net/secrets/customer-trust-ca'
    $tags = (Update-CustomerTrustRemovalTag -Tags @{ env = 'x' } -Product pim -Action Mark).Tags
    $ok = Get-CustomerTrustReadState -StatusCode 200 -Uri $dp
    $gone = Get-CustomerTrustReadState -StatusCode 404 -Uri $dp -Body '{"error":{"code":"SecretNotFound"}}'
    $denied = Get-CustomerTrustReadState -StatusCode 403 -Uri $dp
    $d = Get-CustomerTrustUpdaterDecision -ReadState $ok -Tags @{ env = 'x' } -Product pim
    $d.Action | Should -Be 'carry'; $d.Heartbeat | Should -Be 'on'; $d.Reason | Should -Be ''
    (Get-CustomerTrustUpdaterDecision -ReadState $ok -Tags $tags -Product pim).Reason | Should -Match 'removal marker'
    $d = Get-CustomerTrustUpdaterDecision -ReadState $gone -Tags $tags -Product pim
    $d.Action | Should -Be 'strip'; $d.Deliberate | Should -BeTrue; $d.Heartbeat | Should -Be 'off'
    $d = Get-CustomerTrustUpdaterDecision -ReadState $gone -Tags @{ env = 'x' } -Product pim
    $d.Action | Should -Be 'strip'; $d.Deliberate | Should -BeFalse; $d.Heartbeat | Should -Be 'unreadable'
    $d.Reason | Should -Match 'deleted outside setup'
    $d = Get-CustomerTrustUpdaterDecision -ReadState $denied -Tags $tags -Product pim
    $d.Action | Should -Be 'keep'; $d.Heartbeat | Should -Be 'unreadable'; $d.Reason | Should -Match '403'
  }
}

Describe '1.0.5 a DISABLED secret (-Remove disables it, never deletes it) is stripped like an absent one' {
  BeforeAll {
    $script:dp = 'https://kv-pim-abc123.vault.azure.net/secrets/customer-trust-ca?api-version=7.4'
    $script:arm = 'https://management.azure.com/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-pim/providers/Microsoft.KeyVault/vaults/kv-pim-abc123/secrets/customer-trust-ca?api-version=2023-07-01'
    $script:armOff = '{"id":"/subscriptions/x/resourceGroups/rg-pim/providers/Microsoft.KeyVault/vaults/kv-pim-abc123/secrets/customer-trust-ca","name":"customer-trust-ca","properties":{"attributes":{"enabled":false,"created":1765400000},"secretUri":"https://kv-pim-abc123.vault.azure.net/secrets/customer-trust-ca"}}'
    $script:dpForbidden = '{"error":{"code":"Forbidden","message":"Operation get is not allowed on a disabled secret.","innererror":{"code":"SecretDisabled"}}}'
    $script:marked = (Update-CustomerTrustRemovalTag -Tags @{ env = 'x' } -Product pim -Action Mark -Now ([DateTimeOffset]::new(2026, 12, 11, 8, 0, 0, [TimeSpan]::Zero))).Tags
  }
  It 'ARM 200 with properties.attributes.enabled = false is disabled (a string body and an object body)' {
    $r = Get-CustomerTrustReadState -StatusCode 200 -Uri $arm -Body $armOff
    $r.State | Should -Be 'disabled'; $r.Absent | Should -BeFalse
    $r.Reason | Should -Be 'the secret customer-trust-ca is disabled'
    (Get-CustomerTrustReadState -StatusCode 200 -Uri $arm -Body ($armOff | ConvertFrom-Json)).State | Should -Be 'disabled'
    (Get-CustomerTrustReadState -StatusCode 200 -Uri $dp -Body @{ value = 'x'; attributes = @{ enabled = $false } }).State | Should -Be 'disabled' -Because 'the data plane flag is attributes.enabled'
  }
  It 'data plane 403 with innererror SecretDisabled on the secret''s own path is disabled' {
    $r = Get-CustomerTrustReadState -StatusCode 403 -Uri $dp -Body $dpForbidden
    $r.State | Should -Be 'disabled'; $r.Absent | Should -BeFalse
    $r.Reason | Should -Be 'the secret customer-trust-ca is disabled'
    (Get-CustomerTrustReadState -StatusCode 403 -Uri 'https://kv-pim-abc123.vault.azure.net/secrets/other' -Body $dpForbidden).State | Should -Be 'unreadable' -Because 'another path is never this secret'
  }
  It '200 with enabled = true (or no flag) is still ok; another 403 is still unreadable' {
    (Get-CustomerTrustReadState -StatusCode 200 -Uri $arm -Body ($armOff -replace '"enabled":false', '"enabled":true')).State | Should -Be 'ok'
    (Get-CustomerTrustReadState -StatusCode 200 -Uri $dp -Body '{"value":"x","attributes":{"enabled":true}}').State | Should -Be 'ok'
    (Get-CustomerTrustReadState -StatusCode 200 -Uri $dp -Body 'not json').State | Should -Be 'ok'
    (Get-CustomerTrustReadState -StatusCode 200 -Uri $dp).State | Should -Be 'ok'
    $f = Get-CustomerTrustReadState -StatusCode 403 -Uri $dp -Body '{"error":{"code":"Forbidden","message":"Caller is not authorized","innererror":{"code":"AccessDenied"}}}'
    $f.State | Should -Be 'unreadable'
    (Get-CustomerTrustReadState -StatusCode 403 -Uri $dp).State | Should -Be 'unreadable'
  }
  It 'the updater: disabled + marker = deliberate strip with a readable off; disabled alone = disabled outside setup' {
    foreach ($read in @((Get-CustomerTrustReadState -StatusCode 200 -Uri $arm -Body $armOff), (Get-CustomerTrustReadState -StatusCode 403 -Uri $dp -Body $dpForbidden))) {
      $d = Get-CustomerTrustUpdaterDecision -ReadState $read -Tags $marked -Product pim
      $d.Action | Should -Be 'strip'; $d.Deliberate | Should -BeTrue; $d.Heartbeat | Should -Be 'off'
      $d.Reason | Should -Be 'removed through support on 2026-12-11T08:00:00Z'
      $d = Get-CustomerTrustUpdaterDecision -ReadState $read -Tags @{ env = 'x' } -Product pim
      $d.Action | Should -Be 'strip'; $d.Deliberate | Should -BeFalse; $d.Heartbeat | Should -Be 'unreadable'
      $d.Reason | Should -Be 'the secret customer-trust-ca was disabled outside setup'
    }
  }
}
