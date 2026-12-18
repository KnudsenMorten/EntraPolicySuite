# EntraPolicySuite -- CUSTOMER-TRUST-LAYER-1 v4/v5/v7 "Text set" (Invardia ruling 2026-12-09: ONE customer-visible wording for SI,
# PIM, EPS and ScheduleIT, used WORD FOR WORD - only the placeholders are swapped in; a wording change is Invardia's).
# Source: Invardia framework/REQUIREMENTS.md, CUSTOMER-TRUST-LAYER-1 "### Text set", copied cell by cell, never edited here. The
# test (Test-EpsCustomerTrust) compares every cell with the vendored copy of that section (tests/fixtures/customer-trust-textset.md)
# byte for byte. PURE data + the fill; no Azure, no SQL. Dot-sourced by EPS-Mail.ps1, EPS-CustomerTrust.ps1, EPS-InstallNetwork.ps1.
#
# EPS's placeholders: {product} = Entra Policy Suite (as its own GUI names itself), {PRODUCT} the same in capitals,
# {cmdlet} = Set-EpsCustomerTrustCa.ps1, {where} = Settings (the page with the read-only card).

$script:EpsCtProduct = 'Entra Policy Suite'
$script:EpsCtCmdlet = 'Set-EpsCustomerTrustCa.ps1'
$script:EpsCtWhere = 'Settings'

# Each cell exactly as the framework writes it. Alert mails: '<id>|Title' / '|Problem' / '|Todo'. The two bullet texts: the parts
# in backticks. Every other row: its one Text cell (CT-GUI-COLUMNS, CT-GUI-ALERT-EXPIRED and CT-SCRIPT-BANNER hold several parts;
# Get-EpsCtPart takes them apart).
$script:EpsCtTextSet = [ordered]@{
    'CT-MAIL-1|Title'          = 'The customer CA certificate is not on every part of {product}'
    'CT-MAIL-1|Problem'        = 'Your company''s CA certificate for the firewall is set up in {product}, but not on: {names}. Their connections through the firewall can fail.'
    'CT-MAIL-1|Todo'           = 'Ask Invardia support to check the certificate setup for these parts of {product}.'
    'CT-MAIL-2|Title'          = 'Part of the customer CA certificate in {product} cannot be used'
    'CT-MAIL-2|Problem'        = '{n} part(s) of the CA certificate file stored for your firewall cannot be used by {product}.'
    'CT-MAIL-2|Todo'           = 'Ask Invardia support to set up the certificate file again.'
    'CT-MAIL-3|Title'          = 'A customer CA certificate in {product} has expired'
    'CT-MAIL-3|Problem'        = 'The CA certificate ''{subject}'' that {product} trusts for your firewall expired on {date}. Connections through the firewall can fail.'
    'CT-MAIL-3|Todo'           = 'Get the renewed CA certificate from your firewall team and ask Invardia support to update it in {product}.'
    'CT-MAIL-4|Title'          = 'A customer CA certificate in {product} expires in {days} days or less'
    'CT-MAIL-4|Problem'        = 'The CA certificate ''{subject}'' that {product} trusts for your firewall expires on {date}.'
    'CT-MAIL-4|Todo'           = '(as CT-MAIL-3)'
    'CT-MAIL-5|Title'          = 'The customer CA certificate in {product} cannot be read'
    'CT-MAIL-5|Problem'        = '{product} could not read your company''s CA certificate on its last check, so it kept the current setup unchanged. Ask Invardia support to check it.'
    'CT-MAIL-5|Todo'           = '- (the to-do is the text''s last sentence)'
    'CT-MAIL-LABEL|Title'      = 'Customer CA certificate needs attention'
    'CT-MAIL-LABEL|Text'       = 'Your company''s CA certificate for the firewall expires in 30, 14 or 7 days, has expired, is not on every app and job, or cannot be read.'
    'CT-MAIL-JOB'              = 'Warns 30, 14 and 7 days before your company''s CA certificate for the firewall expires, and when it has expired (only when Invardia support has set one up). Reports only.'
    'CT-GUI-TITLE'             = 'Customer CA certificate (firewall TLS inspection)'
    'CT-GUI-ON'                = 'On.'
    'CT-GUI-OFF'               = 'Off: no customer CA certificate is set.'
    'CT-GUI-PARTIAL'           = 'Set, but not mounted on every app and job.'
    'CT-GUI-NOTMOUNTED'        = 'Set but not mounted on: {names}'
    'CT-GUI-INVALID'           = '{n} part(s) of the stored certificate file could not be used.'
    'CT-GUI-NOTREAD'           = 'Not read yet: the update check records it.'
    # (the separator is U+00B7, the middle dot - written as [char] so this file stays ASCII)
    'CT-GUI-COLUMNS'           = 'Certificate ' + [char]0xB7 + ' SHA-256 thumbprint ' + [char]0xB7 + ' Expires - and after the date `(expired)` or `({days} days left)`'
    'CT-GUI-SUPPORT'           = 'Set up and changed only by Invardia support together with you ({cmdlet}). There is no switch in {product}.'
    'CT-GUI-ALERT-EXPIRED'     = 'Expired {date} / Expires in {days} days or less'
    'CT-GUI-WEAK'              = 'Accepted on your company''s responsibility: ''{subject}'' has a {bits}-bit RSA key (2048 bits or more is recommended).'   # v7 (2.1.143)
    'CT-NET-INTRO'             = 'Your company''s CA certificate is set up in {product}, so your firewall may inspect {product}''s own traffic. These hosts must still be allowed outbound and must NOT be decrypted (inspected): Azure platform traffic (image pulls and builds) and Microsoft sign-in.'
    'CT-NET-OTHER'             = 'Every other {product} host must still be allowed outbound (it may be inspected): from {source}: {hosts}.'
    'CT-NET-HANDSHAKE'         = 'Your firewall inspects or drops TLS to {host} - check that the CA certificate {product} trusts ({where}) is the one your firewall signs with, and exempt these hosts from TLS inspection for traffic from {source}: {hosts}'
    'CT-SCRIPT-SYNOPSIS'       = 'Sets up, or removes, your company''s CA certificate for {product}, for a firewall that inspects TLS. Only with Invardia support. -WhatIf shows the plan first.'
    'CT-SCRIPT-DESCRIPTION'    = 'Off by default. Invardia support runs this together with you, during setup, when your firewall inspects TLS and {product} must trust your firewall''s CA certificate. There is no switch for it in {product}. Every step is read back. Image updates keep the certificate: it lives outside the image.'
    'CT-SCRIPT-EX-WHATIF'      = 'Preview: reads everything and prints what it would do. Then the same command without -WhatIf.'
    'CT-SCRIPT-EX-REMOVE'      = 'Takes the certificate off every app and job, then disables the vault secret.'
    'CT-SCRIPT-BANNER'         = '{PRODUCT} -- CUSTOMER CA CERTIFICATE (+ `REMOVE` / `PREVIEW`)'
    'CT-SCRIPT-REFUSED'        = 'REFUSED: {reason}'
    'CT-SCRIPT-REFUSED-END'    = 'The file was refused. Nothing was written.'
    'CT-SCRIPT-WEAK'           = 'WARNING: {warning}'   # v7 (2.1.143)
    'CT-SCRIPT-WEAK-END'       = 'The certificate was accepted on your company''s responsibility: its key is weaker than recommended (2048 bits or more). Ask your firewall team to reissue the CA with at least 2048 bits when you can.'   # v7 (2.1.143)
    'CT-SCRIPT-NOTARGET'       = 'NOT DONE: this install has no {product} app or job the layer could reach. Nothing was written.'
    'CT-SCRIPT-KEPT'           = 'NOT DONE: the secret customer-trust-ca is kept, because an app or job still carries the layer (disabling it would stop that app''s next start). Run -Remove again.'
    'CT-SCRIPT-WHATIF-WRITE'   = 'What if: write the checked certificate(s) ({n}) to the secret customer-trust-ca and read it back'
    'CT-SCRIPT-WHATIF-ADD'     = 'What if: add the certificate to {kind} {name}, then read it back'
    'CT-SCRIPT-WHATIF-REMOVE'  = 'What if: take the certificate off {kind} {name}, then read it back'
    'CT-SCRIPT-WHATIF-DELETE'  = 'What if: disable the secret customer-trust-ca once every app and job is clean, then read it back'
    'CT-SCRIPT-PREVIEW'        = 'Preview only: nothing was changed.'
    'CT-SCRIPT-RESULT-PREVIEW' = 'RESULT: preview only -- nothing was changed.'
    'CT-SCRIPT-RESULT-NOTDONE' = 'RESULT: NOT DONE (see above).'
    'CT-SCRIPT-RESULT-ADD'     = 'RESULT: done -- the customer CA certificate is on {n} app(s) and job(s). Each step was read back.'
    'CT-SCRIPT-RESULT-NOTON'   = 'Not on: {names} (see above).'
    'CT-SCRIPT-RESULT-REMOVE'  = 'RESULT: done -- the customer CA certificate is off every app and job, the one-secret read rights are off, and the vault secret is disabled. Each step was read back.'
    'CT-SCRIPT-RECOVER'        = 'NOT DONE: the secret customer-trust-ca was deleted earlier and is still in the vault''s deleted secrets, which this script cannot recover. Ask an admin of your Azure subscription to recover it (Key Vault {vault} > Secrets > Manage deleted secrets > customer-trust-ca > Recover), then run this command again. Nothing was written.'
    'CT-SCRIPT-RESULT-GUI'     = '{product} shows the certificate and its expiry under {where}, and warns 30, 14 and 7 days before it expires.'
}

# EPS's no-decrypt list (point 8): Azure platform traffic (image pulls and builds) and Microsoft sign-in - with the layer on, the
# printed exempt list is this one; every other host may be inspected
$script:EpsCtNoDecryptHosts = @('mcr.microsoft.com', '*.data.mcr.microsoft.com', '*.azurecr.io', 'api.nuget.org', 'login.microsoftonline.com')

function Format-EpsCtText {
    # PURE. Fills the placeholders of one text: EPS's own ({product}, {PRODUCT}, {cmdlet}, {where}) and -Values (name -> value).
    # Case-sensitive ({product} and {PRODUCT} differ); a placeholder without a value stays as it is (never a guess).
    param([AllowEmptyString()][string]$Text, [hashtable]$Values = @{})
    $t = "$Text" -creplace '\{product\}', $script:EpsCtProduct.Replace('$', '$$') -creplace '\{PRODUCT\}', $script:EpsCtProduct.ToUpperInvariant().Replace('$', '$$') -creplace '\{cmdlet\}', $script:EpsCtCmdlet -creplace '\{where\}', $script:EpsCtWhere
    foreach ($k in @($Values.Keys)) { $t = $t.Replace("{$k}", "$($Values[$k])") }
    $t
}

function Get-EpsCtText {
    # PURE. One text of the set by its id (as in $script:EpsCtTextSet), filled. Throws on an unknown id (a typo never shows a blank).
    param([Parameter(Mandatory)][string]$Id, [hashtable]$Values = @{})
    if (-not $script:EpsCtTextSet.Contains($Id)) { throw "no customer trust text '$Id'" }
    Format-EpsCtText -Text $script:EpsCtTextSet[$Id] -Values $Values
}

function Get-EpsCtMail {
    # PURE. An alert mail CT-MAIL-<N>: @{ Title; Problem; Todo; Text = problem + to-do } (CT-MAIL-4's to-do is CT-MAIL-3's; CT-MAIL-5
    # has none - its to-do is its problem's last sentence)
    param([Parameter(Mandatory)][ValidateRange(1, 5)][int]$N, [hashtable]$Values = @{})
    $todoId = if ($N -eq 4) { 'CT-MAIL-3|Todo' } else { "CT-MAIL-$N|Todo" }
    $title = Get-EpsCtText -Id "CT-MAIL-$N|Title" -Values $Values
    $problem = Get-EpsCtText -Id "CT-MAIL-$N|Problem" -Values $Values
    $todo = if ($N -eq 5) { '' } else { Get-EpsCtText -Id $todoId -Values $Values }
    [ordered]@{ Title = $title; Problem = $problem; Todo = $todo; Text = $(if ($todo) { "$problem $todo" } else { $problem }) }
}

function Get-EpsCtPart {
    <# PURE. The parts of the rows that hold several: Columns (CT-GUI-COLUMNS) -> @{ Headers = 3 names; Expired = '(expired)';
       DaysLeft = '({days} days left)' }; Alert (CT-GUI-ALERT-EXPIRED / -EXPIRING) -> @{ Expired; Expiring }; Banner
       (CT-SCRIPT-BANNER) -> @{ Text; Remove = 'REMOVE'; Preview = 'PREVIEW' }. Unfilled - fill with Format-EpsCtText. #>
    param([Parameter(Mandatory)][ValidateSet('Columns', 'Alert', 'Banner')][string]$Part)
    $tick = { param($s) @([regex]::Matches($s, '`([^`]+)`') | ForEach-Object { $_.Groups[1].Value }) }
    switch ($Part) {
        'Columns' { $c = $script:EpsCtTextSet['CT-GUI-COLUMNS']; $i = $c.IndexOf(' - and after the date '); $t = & $tick $c
                    @{ Headers = @($c.Substring(0, $i) -split [regex]::Escape(" $([char]0xB7) ")); Expired = $t[0]; DaysLeft = $t[1] } }
        'Alert' { $a = $script:EpsCtTextSet['CT-GUI-ALERT-EXPIRED'] -split ' / ', 2; @{ Expired = $a[0]; Expiring = $a[1] } }
        'Banner' { $b = $script:EpsCtTextSet['CT-SCRIPT-BANNER']; $t = & $tick $b; @{ Text = $b.Substring(0, $b.IndexOf(' (+ ')); Remove = $t[0]; Preview = $t[1] } }
    }
}
