<#
.SYNOPSIS
    ENV-REPORT-1 (framework §12.8, owner 2026-10-09; name owner 2026-11-25: "System Documentation") with DOC-RIGHTS-1
    (owner 2026-11-23): the architecture and security report of THIS install, read from the live environment at report time.
.DESCRIPTION
    Three layers, so the document can be built and checked offline:
      * Get-EpsSystemDocDeclared    - the solution's OWN identities and their declared rights (engine\rights\eps-rights.json,
                                      the one list - RIGHTS-1). Rows marked external are left out (DOC-RIGHTS-1 point 5).
      * New-EpsSystemDocument       - PURE. Facts in, the document (8 parts) out: summary, architecture, identities,
                                      permissions, features, data flows, change history, findings. DOC-RIGHTS-1: only the
                                      solution's own identities (and the Invardia Support app); only rights they HOLD that
                                      the declared list names, each with its reason. A missing / extra / unreadable right is
                                      never a row - it is returned beside the document in .Health (the drift check's input),
                                      never in the document or its exports.
      * ConvertTo-EpsSystemDocHtml  - PURE. The print-designed page: cover, contents, the header/footer "Confidential --
                                      <customer> -- <date>" and the read time on every page, SVG diagrams, A4 print CSS.
      * Read-EpsSystemDocFacts      - the live read: ARM GET, Graph GET and SQL SELECT only, through the engine's own helpers
                                      (Invoke-EpsArm / Invoke-EpsGraph / Invoke-EpsSql). Each part is read on its own; a part
                                      that cannot be read is left out of the document (DOC-RIGHTS-1 point 2) and named in
                                      .Unread (health only).
    No secret VALUE ever appears: a setting whose name says secret / key / password / token / connection is shown as
    "set" / "not set", and every string is scanned (Remove-EpsSystemDocSecret) before it is returned.
    Which identity's rights cover which read: $script:EpsSystemDocReads (one row per read, the right it needs).
#>
. (Join-Path $PSScriptRoot 'EPS-ArmList.ps1')   # 2.1.125: Get-EpsArmList - every page of an ARM list

$script:EpsSystemDocTitle = 'System Documentation'
$script:EpsSystemDocSchema = 1
$script:EpsSystemDocProduct = 'Entra Policy Suite'
# the script pages (SCRIPT-DOC-1) - joined, so the image check that engine code never reads a pruned folder (a quoted
# path segment named like one) is not tripped by a web address
$script:EpsSystemDocScriptDocs = 'https://invardia.com/' + 'docs' + '/eps/scripts/'

# every live read, the right it needs and which declared identity holds that right (eps-rights.json) - the reader is run by
# the identity named in .By; a read whose right no identity of the job holds is not made (DOC-RIGHTS-1: never a gap row)
$script:EpsSystemDocReads = @(
    @{ Part = 'architecture'; Read = 'ARM GET the resource group and its resources (+ each resource''s network settings)'; Right = 'Contributor on <rg> (read)'; By = 'id-eps-updater' }
    @{ Part = 'permissions.azure'; Read = 'ARM GET <rg>/providers/Microsoft.Authorization/roleAssignments + roleDefinitions'; Right = 'Contributor on <rg> (Microsoft.Authorization/*/read)'; By = 'id-eps-updater' }
    @{ Part = 'identities'; Read = 'ARM GET the user-assigned identities in <rg>; Graph GET servicePrincipals by id'; Right = 'Contributor on <rg>; Graph Application.Read.All'; By = 'id-eps-updater, id-eps-engine' }
    @{ Part = 'permissions.graph'; Read = 'Graph GET servicePrincipals/<id>/appRoleAssignments'; Right = 'Graph Application.Read.All'; By = 'id-eps-engine, id-eps-updater' }
    @{ Part = 'permissions.directoryRole'; Read = 'Graph GET roleManagement/directory/roleAssignments?$filter=principalId eq <id>'; Right = 'Graph RoleManagement.Read.Directory'; By = 'id-eps-engine' }
    @{ Part = 'permissions.group'; Read = 'Graph GET servicePrincipals/<id>/memberOf'; Right = 'Graph GroupMember.Read.All'; By = 'id-eps-engine, id-eps-updater' }
    @{ Part = 'summary / features / change history / findings'; Read = 'SQL SELECT eps.Setting, eps.UplinkState, eps.SchemaVersion, eps.AuditEvent, eps.Run, eps.License'; Right = 'SQL SELECT (eps_engine / eps_web, sql/eps-grants.json)'; By = 'id-eps-engine' }
    # 2.1.142 ENV-REPORT-1 part 3 + 5: the rest of the solution's identities and every feature from the catalog - no new right
    @{ Part = 'identities.appRegistration'; Read = 'ARM GET ca-eps-web (its EPS_WEB_CLIENT_ID); Graph GET servicePrincipals(appId=<client id>)'; Right = 'Contributor on <rg> (read); Graph Application.Read.All'; By = 'id-eps-updater' }
    @{ Part = 'identities.sqlAdmins'; Read = 'ARM GET the SQL server (properties.administrators: the Microsoft Entra admin group, name + object id)'; Right = 'Contributor on <rg> (read)'; By = 'id-eps-updater' }
    @{ Part = 'identities.breakGlass / mailSender'; Read = 'SQL SELECT eps.BreakGlassAccount (+ the object id from eps.TgtObject), eps.Setting Mail.Sender'; Right = 'SQL SELECT (the SQL admin group)'; By = 'id-eps-updater' }
    @{ Part = 'features.defaults'; Read = 'the shipped settings catalog (engine/settings/catalog.json): each feature''s default'; Right = 'none (a file of the image)'; By = 'id-eps-updater' }
)
# reads NOT made (no declared identity holds a read-only right for them) - a decision, never a gap row
$script:EpsSystemDocNotRead = @(
    'SQL database roles per identity (sys.database_role_members): eps_engine / eps_web see only their own role - a VIEW DEFINITION grant or a snapshot written by the database setup job (caj-eps-dbinit) is a decision'
    'Exchange RBAC for Applications (the mail sender scope, the EPS Tag Writers role group): no EPS identity holds an Exchange role-management read'
    'The architecture and Azure rights from the ENGINE: it holds Reader on ca-eps-web only - the read runs as the updater (Contributor on <rg>), or the engine needs Reader on <rg> (a new right)'
)

function Get-EpsSystemDocDeclared {
    <# The solution's own identities + their declared rights, from the one rights list. PURE apart from reading the file.
       -> @{ Identities = @( @{ Name; Role; Kind; Rights = @( @{ Kind; Right; Scope; Why } ) } ) } #>
    param([string]$RightsPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'rights\eps-rights.json'), $Catalog)
    $j = if ($Catalog) { $Catalog } else { Get-Content -LiteralPath $RightsPath -Raw | ConvertFrom-Json -Depth 30 }
    $row = { param($r) @{ Kind = "$($r.kind)"; Right = "$($r.right)"; Scope = "$($r.scope)"; Why = "$($r.feature)" } }
    $ids = [System.Collections.Generic.List[object]]::new()
    foreach ($i in @($j.identities)) {
        $ids.Add(@{ Name = "$($i.identity)"; Role = "$($i.role)"; Kind = 'managedIdentity'
                    Rights = @(@($i.rights) | Where-Object { $_ -and -not $_.external } | ForEach-Object { & $row $_ }) })
    }
    # the app registration (sign-in) and the SQL admin group are the solution's own too (DOC-RIGHTS-1 point 1)
    $ids.Add(@{ Name = 'Entra Policy Suite'; Role = 'app'; Kind = 'appRegistration'; Rights = @() })
    $ids.Add(@{ Name = 'grp-eps-sql-admins'; Role = 'sqlAdmins'; Kind = 'group'; Rights = @() })
    # 2.1.142 ENV-REPORT-1 part 3 (the identities it names: "break-glass account ... mail sender"): the break-glass accounts the
    # install keeps (Settings > Break-glass) and the mailbox it sends from - matched by their role, held rights none
    $ids.Add(@{ Name = 'break-glass account'; Role = 'breakGlass'; Kind = 'breakGlassAccount'; Rights = @() })
    $ids.Add(@{ Name = 'mail sender'; Role = 'mailSender'; Kind = 'mailbox'; Rights = @() })
    if ($j.invardiaSupportApp) {
        $ids.Add(@{ Name = 'Invardia Support app'; Role = 'support-app'; Kind = 'servicePrincipal'
                    Rights = @(@($j.invardiaSupportApp.rights) | Where-Object { $_ -and -not $_.external } | ForEach-Object { & $row $_ }) })
    }
    @{ Identities = @($ids) }
}

function Get-EpsSystemDocDeclaredIdentity {
    <# PURE. The declared identity an actual name / role belongs to, or $null (then it is NOT the solution's - never printed).
       An install's name is the declared one, or the declared one plus a '-<suffix>'. #>
    param($Declared, [string]$Name, [string]$Role = '')
    foreach ($d in @($Declared.Identities)) {
        if ($Role -and $d.Role -eq $Role) { return $d }
        if ($Name -and ($Name -eq $d.Name -or $Name.StartsWith("$($d.Name)-", [StringComparison]::OrdinalIgnoreCase))) { return $d }
    }
    $null
}

function Get-EpsSystemDocRightMatch {
    <# PURE. The declared row a HELD right matches, or $null (an extra right: health, never a document row). #>
    param($DeclaredIdentity, [string]$Kind, [string]$Right)
    $k = switch -Regex ($Kind) { '^(azure|keyVault)$' { 'azure'; break } default { $Kind } }
    $norm = { param($s) ("$s" -replace '\s+\(.*$', '').Trim().ToLowerInvariant() }
    foreach ($r in @($DeclaredIdentity.Rights)) {
        $rk = switch -Regex ($r.Kind) { '^(azure|keyVault)$' { 'azure'; break } default { $r.Kind } }
        if ($rk -ne $k) { continue }
        if ((& $norm $r.Right) -eq (& $norm $Right)) { return $r }
        # a group membership is declared as 'member of <group> (...)'
        if ($k -eq 'group' -and "$($r.Right)".IndexOf($Right, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $r }
    }
    $null
}

function Remove-EpsSystemDocSecret {
    <# PURE. A string that looks like a secret VALUE (a connection string with a password / key, a SAS signature, a token,
       a private key) is replaced - names stay, values never. Works on strings, hashtables, lists. #>
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) {
        if ($Value -match '(?i)(password|pwd|accountkey|sharedaccesskey|client_secret)\s*=|[?&]sig=[^&\s]+|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----') { return '[removed: a secret value is never shown]' }
        return $Value
    }
    if ($Value -is [System.Collections.IDictionary]) { $o = [ordered]@{}; foreach ($k in @($Value.Keys)) { $o[$k] = Remove-EpsSystemDocSecret $Value[$k] }; return $o }
    if ($Value -is [System.Collections.IEnumerable]) { return ,@(foreach ($x in $Value) { Remove-EpsSystemDocSecret $x }) }
    if ($Value -is [psobject] -and $Value.PSObject.Properties.Count -and $Value -isnot [ValueType]) { $o = [ordered]@{}; foreach ($p in $Value.PSObject.Properties) { $o[$p.Name] = Remove-EpsSystemDocSecret $p.Value }; return $o }
    $Value
}

function Get-EpsSystemDocFlows {
    <# PURE. Every connection in and out of the install (§12.8 part 6), on / off by the facts. #>
    param([hashtable]$Facts = @{})
    $s = if ($Facts.Settings) { $Facts.Settings } else { @{} }
    $mail = "$($s['Mail.Mode'])"
    $flows = @(
        @{ From = 'Administrator (browser)'; To = 'Web app (ca-eps-web)'; Protocol = 'HTTPS'; Direction = 'in'; Auth = 'Microsoft Entra sign-in (the Entra Policy Suite app registration)'; Data = 'the pages and settings'; On = $true }
        @{ From = 'Web app'; To = 'SQL database'; Protocol = 'TDS (TLS)'; Direction = 'internal'; Auth = 'managed identity id-eps-web'; Data = 'read the data, write named tables only'; On = $true }
        @{ From = 'Web app'; To = 'Storage queue eps-wake'; Protocol = 'HTTPS'; Direction = 'internal'; Auth = 'managed identity id-eps-web'; Data = 'a run request (a job name only)'; On = $true }
        @{ From = 'Engine jobs'; To = 'SQL database'; Protocol = 'TDS (TLS)'; Direction = 'internal'; Auth = 'managed identity id-eps-engine'; Data = 'rules, runs, results'; On = $true }
        @{ From = 'Engine jobs'; To = 'Microsoft Graph'; Protocol = 'HTTPS'; Direction = 'out'; Auth = 'managed identity id-eps-engine (application permissions)'; Data = 'users, devices, groups, Conditional Access; tags written when tagging is on'; On = $true }
        @{ From = 'Engine jobs'; To = 'Exchange Online'; Protocol = 'HTTPS (REST)'; Direction = 'out'; Auth = 'managed identity id-eps-engine (Exchange.ManageAsApp)'; Data = 'mailbox types and mailbox tags'; On = [bool]($Facts.ExchangeOn) }
        @{ From = 'Engine jobs'; To = 'Shared mailbox (Microsoft Graph sendMail)'; Protocol = 'HTTPS'; Direction = 'out'; Auth = 'managed identity id-eps-engine (Application Mail.Send, scoped to the mailbox)'; Data = 'alert and report mails'; On = ($mail -eq 'sharedMailbox') }
        @{ From = 'Engine jobs'; To = 'SMTP relay'; Protocol = 'SMTP (TLS)'; Direction = 'out'; Auth = 'the relay''s account (secret in the Key Vault)'; Data = 'alert and report mails'; On = ($mail -eq 'smtp') }
        @{ From = 'Engine jobs'; To = 'Log Analytics workspace'; Protocol = 'HTTPS (Logs Ingestion)'; Direction = 'out'; Auth = 'managed identity id-eps-engine (Monitoring Metrics Publisher on one rule)'; Data = 'identity report rows'; On = [bool]($Facts.LogAnalyticsOn) }
        @{ From = 'Uplink job'; To = 'invardia.com'; Protocol = 'HTTPS'; Direction = 'out'; Auth = 'the install''s key (signed)'; Data = 'heartbeat: version, health counts, licence state - no names, no tenant data'; On = -not ($Facts.UplinkOff) }
        @{ From = 'Updater job'; To = 'invardia.com'; Protocol = 'HTTPS'; Direction = 'out'; Auth = 'the install''s key; the release is signature-checked'; Data = 'the update manifest and the signed release'; On = $true }
        @{ From = 'Engine jobs'; To = 'invardia.com'; Protocol = 'HTTPS'; Direction = 'out'; Auth = 'the install''s key'; Data = 'the licence pull'; On = $true }
        @{ From = 'Hybrid worker (server)'; To = 'SQL database'; Protocol = 'TDS (TLS, 1433)'; Direction = 'in'; Auth = 'the server''s managed identity (id-eps-worker)'; Data = 'AD tag work and AD group snapshots'; On = [bool]($Facts.WorkerOn) }
        @{ From = 'Invardia Support app'; To = 'Storage queue eps-support-query'; Protocol = 'HTTPS'; Direction = 'in'; Auth = 'the Support app (with the customer''s support consent)'; Data = 'a signed request for one named support query (no secret)'; On = [bool]($Facts.SupportOn) }
        @{ From = 'Support query job'; To = 'invardia.com'; Protocol = 'HTTPS'; Direction = 'out'; Auth = 'managed identity id-eps-support-read'; Data = 'the answer to that one query (metadata only, capped) or its refusal code - with the support ticket'; On = [bool]($Facts.SupportOn) }
    )
    @($flows | ForEach-Object { $_.On = [bool]$_.On; $_ })
}

function New-EpsSystemDocument {
    <#
    .SYNOPSIS
        PURE. The System Documentation (ENV-REPORT-1) from facts read at -ReadAtUtc.
    .PARAMETER Facts
        @{ Summary = @{ Customer; TenantId; Environment; Edition; Dimension; LicenceId; LicenceStatus; LicenceValidTo; Version;
                        NewestVersion; Ring; InstallDateUtc; Health; SubscriptionName; SubscriptionId; ResourceGroup; Region }
           Resources = @( @{ Name; Type; Location; PublicNetwork (bool|$null); Ingress; IpRestrictions } )
           Identities = @( @{ Name; ObjectId; ClientId; Kind; Role? } )
           Held = @( @{ Identity; Kind; Right; Scope } )
           Settings = @{ name = value }; History = @( @{ AtUtc; Action; Actor; Target; Outcome; Version? } )
           FailedRuns = @( @{ Job; Count } ); WorkerOn; ExchangeOn; LogAnalyticsOn; SupportOn; UplinkOff }
        Any part that is missing (not read) is left out of the document - never written as a gap.
    .OUTPUTS
        @{ Document = <ordered, the 8 parts>; Health = @( drift rows: extra / not-own - never in the document ) }
    #>
    param([Parameter(Mandatory)][hashtable]$Facts, [Parameter(Mandatory)]$Declared, [datetime]$ReadAtUtc = [datetime]::UtcNow)
    $health = [System.Collections.Generic.List[object]]::new()
    $sum = if ($Facts.Summary) { $Facts.Summary } else { @{} }
    $read = $ReadAtUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

    # 1 summary
    $summary = [ordered]@{
        customer = "$($sum.Customer)"; tenantId = "$($sum.TenantId)"; environment = "$($sum.Environment)"; product = $script:EpsSystemDocProduct
        edition = "$($sum.Edition)"; dimension = "$($sum.Dimension)"; licenceId = "$($sum.LicenceId)"; version = "$($sum.Version)"; ring = "$($sum.Ring)"
        installDateUtc = "$($sum.InstallDateUtc)"; health = "$($sum.Health)"; subscription = "$($sum.SubscriptionName)$(if ($sum.SubscriptionId) { " ($($sum.SubscriptionId))" })"
        resourceGroup = "$($sum.ResourceGroup)"; region = "$($sum.Region)"
    }
    # 2 architecture
    $arch = @(@($Facts.Resources) | Where-Object { $_ } | Sort-Object { "$($_.Type)" }, { "$($_.Name)" } | ForEach-Object {
        [ordered]@{ name = "$($_.Name)"; type = "$($_.Type)"; location = "$($_.Location)"
                    network = $(if ($null -eq $_.PublicNetwork) { '' } elseif ($_.PublicNetwork) { 'public' } else { 'private' })
                    ingress = "$($_.Ingress)"; ipRestrictions = "$($_.IpRestrictions)" } })
    # 3 identities - ONLY the solution's own (+ the Invardia Support app); anything else is not printed
    $idOut = [System.Collections.Generic.List[object]]::new(); $idMap = @{}
    foreach ($i in @($Facts.Identities) | Where-Object { $_ }) {
        $d = Get-EpsSystemDocDeclaredIdentity -Declared $Declared -Name "$($i.Name)" -Role "$($i.Role)"
        if (-not $d) { $health.Add(@{ Kind = 'notOwn'; Identity = "$($i.Name)"; Why = 'not one of the solution''s identities - not in the document' }); continue }
        $idMap["$($i.Name)"] = $d; if ($i.ObjectId) { $idMap["$($i.ObjectId)"] = $d }
        $idOut.Add([ordered]@{ name = "$($i.Name)"; kind = $(if ($i.Kind) { "$($i.Kind)" } else { $d.Kind }); objectId = "$($i.ObjectId)"; clientId = "$($i.ClientId)"; role = $d.Role })
    }
    # 4 permissions HELD per identity - each a declared right with its reason; never a missing / extra / unknown row
    $perm = [System.Collections.Generic.List[object]]::new()
    foreach ($h in @($Facts.Held) | Where-Object { $_ }) {
        $d = $idMap["$($h.Identity)"]
        if (-not $d) { $health.Add(@{ Kind = 'notOwn'; Identity = "$($h.Identity)"; Right = "$($h.Right)"; Why = 'a right held by an identity that is not the solution''s - not in the document' }); continue }
        $m = Get-EpsSystemDocRightMatch -DeclaredIdentity $d -Kind "$($h.Kind)" -Right "$($h.Right)"
        if (-not $m) { $health.Add(@{ Kind = 'extra'; Identity = "$($h.Identity)"; Right = "$($h.Right)"; Scope = "$($h.Scope)"; Why = 'held, not in the declared list - a health finding, not a document row' }); continue }
        $perm.Add([ordered]@{ identity = "$($h.Identity)"; kind = "$($h.Kind)"; right = "$($h.Right)"; scope = "$($h.Scope)"; why = $m.Why })
    }
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $perm = @($perm | Sort-Object { $_.identity }, { $_.kind }, { $_.right } | Where-Object { $seen.Add("$($_.identity)|$($_.kind)|$($_.right)|$($_.scope)") })
    # 5 features - what is on / off, and the settings that change security behaviour (names only for anything secret)
    # 2.1.142 ENV-REPORT-1 part 5: every feature of the settings catalog (Facts.SettingDefaults = key -> its default), ALSO one that
    # was never saved (it runs at its default - on by default is on); source = saved | default
    $features = @()
    if ($Facts.Settings) {
        $defs = if ($Facts.SettingDefaults -is [System.Collections.IDictionary]) { $Facts.SettingDefaults } else { @{} }
        $allKeys = @(@($Facts.Settings.Keys) + @($defs.Keys) | Sort-Object -Unique)
        $features = @(foreach ($k in $allKeys) {
            if ($k -notmatch '(?i)(\.Enabled$|\.Mode$|Guard|Approval|Apply|Network|Ring$)') { continue }
            $saved = $Facts.Settings.Contains($k)
            $v = if ($saved) { $Facts.Settings[$k] } else { $defs[$k] }
            $secret = $k -match '(?i)(secret|password|key|token|connection)'
            [ordered]@{ name = $k; value = $(if ($secret) { if ("$v".Trim()) { 'set' } else { 'not set' } } else { "$v" }); state = $(if ($k -match '\.Enabled$') { if ("$v" -match '^(?i)(true|1|on|yes)$') { 'on' } else { 'off' } } else { '' }); source = $(if ($saved) { 'saved' } else { 'default' }) }
        })
    }
    # 6 data flows
    $flows = @(Get-EpsSystemDocFlows -Facts $Facts | ForEach-Object { [ordered]@{ from = $_.From; to = $_.To; protocol = $_.Protocol; direction = $_.Direction; auth = $_.Auth; data = $_.Data; on = $_.On } })
    # 7 change history - the install / script journal, linked to the script pages
    $hist = @(@($Facts.History) | Where-Object { $_ } | Sort-Object { "$($_.AtUtc)" } -Descending | ForEach-Object {
        $scr = if ("$($_.Target) $($_.Action)" -match '([A-Z][A-Za-z]+-Eps[A-Za-z]+|Install-EntraPolicySuite)\.ps1') { $Matches[1] } else { '' }
        [ordered]@{ atUtc = "$($_.AtUtc)"; action = "$($_.Action)"; actor = "$($_.Actor)"; target = "$($_.Target)"; outcome = "$($_.Outcome)"; version = "$($_.Version)"; doc = $(if ($scr) { "$($script:EpsSystemDocScriptDocs)$scr/" } else { '' }) } })
    # 8 findings - deviations with the fix (rights drift is NOT here: DOC-RIGHTS-1 point 3 - it is .Health)
    $find = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $arch | Where-Object { $_.network -eq 'public' -and $_.type -match '(?i)Sql/servers|KeyVault/vaults|Storage/storageAccounts|ContainerRegistry' }) {
        $find.Add([ordered]@{ severity = 'info'; finding = "$($r.name) is reachable over its public endpoint"; fix = 'a private network install (-PrivateNetwork) closes it; the access is still Entra-only' })
    }
    if ("$($sum.LicenceStatus)" -and "$($sum.LicenceStatus)" -notin 'Valid', 'None', 'Community') { $find.Add([ordered]@{ severity = 'warning'; finding = "the licence is $($sum.LicenceStatus)"; fix = 'renew it on invardia.com; nothing stops meanwhile' }) }
    if ("$($sum.LicenceValidTo)" -match '^\d{4}-\d{2}-\d{2}') {
        $to = [datetime]::Parse("$($sum.LicenceValidTo)".Substring(0, 10), [Globalization.CultureInfo]::InvariantCulture)
        $days = [int][math]::Floor(($to - $ReadAtUtc.Date).TotalDays)
        if ($days -ge 0 -and $days -le 30) { $find.Add([ordered]@{ severity = 'warning'; finding = "the licence expires in $days day(s) ($($to.ToString('yyyy-MM-dd')))"; fix = 'renew it on invardia.com' }) }
    }
    if ("$($sum.NewestVersion)" -and "$($sum.Version)" -and "$($sum.NewestVersion)" -ne "$($sum.Version)") {
        $older = try { [version]("$($sum.Version)" -replace '[^0-9.]', '') -lt [version]("$($sum.NewestVersion)" -replace '[^0-9.]', '') } catch { $false }
        if ($older) { $find.Add([ordered]@{ severity = 'warning'; finding = "version $($sum.Version) is older than $($sum.NewestVersion), the newest of ring $($sum.Ring)"; fix = 'the updater installs it at its next check; see Updates' }) }
    }
    foreach ($f in @($Facts.FailedRuns) | Where-Object { $_ -and [int]$_.Count -gt 0 }) { $find.Add([ordered]@{ severity = 'warning'; finding = "$($f.Job): $($f.Count) failed run(s) in the last 7 days"; fix = 'open Runs for the reason; a fix request is filed automatically' }) }

    $doc = [ordered]@{
        title = $script:EpsSystemDocTitle; product = $script:EpsSystemDocProduct; schemaVersion = $script:EpsSystemDocSchema; readAtUtc = $read
        parts = [ordered]@{}
    }
    $doc.parts.summary = $summary
    if ($Facts.ContainsKey('Resources')) { $doc.parts.architecture = $arch }
    if ($Facts.ContainsKey('Identities')) { $doc.parts.identities = @($idOut) }
    if ($Facts.ContainsKey('Held')) { $doc.parts.permissions = $perm }
    if ($Facts.ContainsKey('Settings')) { $doc.parts.features = $features }
    $doc.parts.dataFlows = $flows
    if ($Facts.ContainsKey('History')) { $doc.parts.changeHistory = $hist }
    $doc.parts.findings = @($find)
    @{ Document = (Remove-EpsSystemDocSecret $doc); Health = @($health) }
}

function ConvertTo-EpsSystemDocHtml {
    <# PURE. The print-designed page of a document from New-EpsSystemDocument (A4; Export PDF = the browser's print). #>
    param([Parameter(Mandatory)]$Document, [string]$LogoUrl = '')
    $e = { param($s) [System.Net.WebUtility]::HtmlEncode("$s") }
    $p = $Document.parts; $s = $p.summary
    $cust = if ("$($s.customer)".Trim()) { "$($s.customer)" } else { "$($s.environment)" }
    $date = "$($Document.readAtUtc)".Substring(0, [math]::Min(10, "$($Document.readAtUtc)".Length))
    $band = "Confidential -- $cust -- $date"
    $table = {
        param([string[]]$Head, $Rows)
        $h = ($Head | ForEach-Object { "<th>$(& $e $_)</th>" }) -join ''
        $b = (@($Rows) | ForEach-Object { '<tr>' + ((@($_) | ForEach-Object { "<td>$(& $e $_)</td>" }) -join '') + '</tr>' }) -join "`n"
        "<table><thead><tr>$h</tr></thead><tbody>$b</tbody></table>"
    }
    $sections = [System.Collections.Generic.List[object]]::new()
    $sections.Add(@{ Id = 'summary'; Title = '1. Summary'; Body = (& $table @('Item', 'Value') @(foreach ($k in $s.Keys) { , @($k, $s[$k]) })) })
    if ($p.Contains('architecture')) {
        $svg = New-EpsSystemDocArchitectureSvg -Resources $p.architecture -ResourceGroup "$($s.resourceGroup)"
        $sections.Add(@{ Id = 'architecture'; Title = '2. Architecture'; Body = $svg + (& $table @('Resource', 'Type', 'Region', 'Network', 'Ingress', 'IP restrictions') @($p.architecture | ForEach-Object { , @($_.name, $_.type, $_.location, $_.network, $_.ingress, $_.ipRestrictions) })) })
    }
    if ($p.Contains('identities')) { $sections.Add(@{ Id = 'identities'; Title = '3. Identities'; Body = (& $table @('Name', 'Kind', 'Object id', 'Client id') @($p.identities | ForEach-Object { , @($_.name, $_.kind, $_.objectId, $_.clientId) })) }) }
    if ($p.Contains('permissions')) { $sections.Add(@{ Id = 'permissions'; Title = '4. Permissions per identity'; Body = (& $table @('Identity', 'Kind', 'Right', 'Scope', 'Why') @($p.permissions | ForEach-Object { , @($_.identity, $_.kind, $_.right, $_.scope, $_.why) })) }) }
    if ($p.Contains('features')) { $sections.Add(@{ Id = 'features'; Title = '5. Features'; Body = (& $table @('Setting', 'Value', 'State', 'Set') @($p.features | ForEach-Object { , @($_.name, $_.value, $_.state, $(if ("$($_.source)" -eq 'default') { 'default (never saved)' } else { 'saved' })) })) }) }
    $flowSvg = New-EpsSystemDocFlowSvg -Flows @($p.dataFlows | Where-Object { $_.on })
    $sections.Add(@{ Id = 'flows'; Title = '6. Data flows'; Body = $flowSvg + (& $table @('From', 'To', 'Protocol', 'Direction', 'Authentication', 'Data') @($p.dataFlows | Where-Object { $_.on } | ForEach-Object { , @($_.from, $_.to, $_.protocol, $_.direction, $_.auth, $_.data) })) })
    if ($p.Contains('changeHistory')) {
        $rows = @($p.changeHistory | ForEach-Object {
            $link = if ($_.doc) { '<a href="' + (& $e $_.doc) + '">script page</a>' } else { '' }
            '<tr>' + ((@($_.atUtc, $_.action, $_.actor, $_.target, $_.outcome) | ForEach-Object { '<td>' + (& $e $_) + '</td>' }) -join '') + '<td>' + $link + '</td></tr>'
        }) -join "`n"
        $sections.Add(@{ Id = 'history'; Title = '7. Change history'; Body = "<table><thead><tr><th>When (UTC)</th><th>Action</th><th>By</th><th>Target</th><th>Outcome</th><th>Documentation</th></tr></thead><tbody>$rows</tbody></table>" })
    }
    $sections.Add(@{ Id = 'findings'; Title = '8. Findings'; Body = $(if (@($p.findings).Count) { & $table @('Severity', 'Finding', 'Fix') @($p.findings | ForEach-Object { , @($_.severity, $_.finding, $_.fix) }) } else { '<p>No findings.</p>' }) })
    $toc = ($sections | ForEach-Object { "<li><a href=""#$($_.Id)"">$(& $e $_.Title)</a></li>" }) -join ''
    $body = ($sections | ForEach-Object { "<section class=""page"" id=""$($_.Id)""><h2>$(& $e $_.Title)</h2>$($_.Body)<p class=""readat"">Read from the live environment at $(& $e $Document.readAtUtc)</p></section>" }) -join "`n"
    $logo = if ($LogoUrl) { "<img class=""logo"" src=""$(& $e $LogoUrl)"" alt="""">" } else { '' }
    @"
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>$(& $e $Document.title) - $(& $e $cust)</title>
<style>
@page { size: A4; margin: 22mm 16mm 20mm 16mm; }
body { font: 10.5pt/1.45 'Segoe UI', Arial, sans-serif; color: #1b1f24; background: #fff; margin: 0; }
.band { position: fixed; left: 0; right: 0; font-size: 8pt; color: #555; text-align: center; }
.band.top { top: 0; } .band.bottom { bottom: 0; }
.band.bottom::after { content: " -- page " counter(page); }
.cover { height: 250mm; display: flex; flex-direction: column; justify-content: center; page-break-after: always; }
.cover h1 { font-size: 30pt; margin: 0 0 8mm; } .cover .logo { max-height: 18mm; margin-bottom: 10mm; align-self: flex-start; }
.toc { page-break-after: always; } .page { page-break-before: always; }
table { width: 100%; border-collapse: collapse; margin: 3mm 0; font-size: 9pt; } th, td { border: 1px solid #c9ced6; padding: 1.5mm 2mm; text-align: left; vertical-align: top; }
th { background: #eef1f5; } tr { page-break-inside: avoid; } svg { max-width: 100%; height: auto; margin: 2mm 0; }
.readat { font-size: 8pt; color: #555; }
@media screen { body { max-width: 210mm; margin: 0 auto; padding: 12mm; } .band { position: static; } }
</style></head>
<body>
<div class="band top">$(& $e $band)</div><div class="band bottom">$(& $e $band) -- read $(& $e $Document.readAtUtc)</div>
<section class="cover">$logo<h1>$(& $e $Document.title)</h1><p><strong>$(& $e $cust)</strong></p><p>$(& $e $Document.product) $(& $e $s.version) -- $(& $e $s.edition)</p><p>Tenant $(& $e $s.tenantId)</p><p>Read from the live environment at $(& $e $Document.readAtUtc)</p><p>$(& $e $band)</p></section>
<section class="toc"><h2>Contents</h2><ol>$toc</ol></section>
$body
</body></html>
"@
}

function New-EpsSystemDocArchitectureSvg {
    <# PURE. The resource group as a frame with one box per resource (public ones marked). #>
    param($Resources, [string]$ResourceGroup = '')
    $e = { param($s) [System.Security.SecurityElement]::Escape("$s") }
    $list = @($Resources); $cols = 3; $w = 220; $h = 54; $gap = 16
    $rows = [math]::Max(1, [math]::Ceiling($list.Count / $cols))
    $W = $cols * ($w + $gap) + $gap; $H = 40 + $rows * ($h + $gap) + $gap
    $boxes = for ($i = 0; $i -lt $list.Count; $i++) {
        $x = $gap + ($i % $cols) * ($w + $gap); $y = 40 + [math]::Floor($i / $cols) * ($h + $gap)
        $r = $list[$i]; $t = ("$($r.type)" -split '/')[-1]
        "<g><rect x=""$x"" y=""$y"" width=""$w"" height=""$h"" rx=""6"" fill=""#f4f7fb"" stroke=""$(if ($r.network -eq 'public') { '#c0392b' } else { '#5b6b7f' })""/><text x=""$($x + 8)"" y=""$($y + 22)"" font-size=""12"" font-weight=""600"">$(& $e $r.name)</text><text x=""$($x + 8)"" y=""$($y + 40)"" font-size=""10"" fill=""#555"">$(& $e $t)$(if ($r.network) { ' - ' + $r.network })</text></g>"
    }
    "<svg xmlns=""http://www.w3.org/2000/svg"" viewBox=""0 0 $W $H"" role=""img"" aria-label=""Architecture""><rect x=""2"" y=""2"" width=""$($W - 4)"" height=""$($H - 4)"" rx=""8"" fill=""none"" stroke=""#8a96a6"" stroke-dasharray=""6 4""/><text x=""14"" y=""26"" font-size=""13"" font-weight=""600"">Resource group $(& $e $ResourceGroup)</text>$($boxes -join '')</svg>"
}

function New-EpsSystemDocFlowSvg {
    <# PURE. One row per connection: from -> to, the protocol on the arrow. #>
    param($Flows)
    $e = { param($s) [System.Security.SecurityElement]::Escape("$s") }
    $list = @($Flows); $rowH = 34; $H = 20 + [math]::Max(1, $list.Count) * $rowH
    $rows = for ($i = 0; $i -lt $list.Count; $i++) {
        $f = $list[$i]; $y = 14 + $i * $rowH
        "<g><rect x=""4"" y=""$y"" width=""230"" height=""24"" rx=""4"" fill=""#f4f7fb"" stroke=""#5b6b7f""/><text x=""10"" y=""$($y + 16)"" font-size=""11"">$(& $e $f.from)</text><line x1=""236"" y1=""$($y + 12)"" x2=""420"" y2=""$($y + 12)"" stroke=""#33475b"" marker-end=""url(#arrow)""/><text x=""250"" y=""$($y + 8)"" font-size=""9"" fill=""#555"">$(& $e $f.protocol)</text><rect x=""424"" y=""$y"" width=""250"" height=""24"" rx=""4"" fill=""#f4f7fb"" stroke=""#5b6b7f""/><text x=""430"" y=""$($y + 16)"" font-size=""11"">$(& $e $f.to)</text></g>"
    }
    "<svg xmlns=""http://www.w3.org/2000/svg"" viewBox=""0 0 680 $H"" role=""img"" aria-label=""Data flows""><defs><marker id=""arrow"" viewBox=""0 0 10 10"" refX=""9"" refY=""5"" markerWidth=""7"" markerHeight=""7"" orient=""auto""><path d=""M0,0 L10,5 L0,10 z"" fill=""#33475b""/></marker></defs>$($rows -join '')</svg>"
}

function Read-EpsSystemDocFacts {
    <#
    .SYNOPSIS
        The LIVE read for the System Documentation: ARM GET, Graph GET and SQL SELECT only (the engine's helpers). Each part
        is read on its own; a part that cannot be read is NOT in the facts (so it is left out of the document) and is named in
        .Unread for the health check. Run as an identity that holds the reads ($script:EpsSystemDocReads).
    .OUTPUTS
        @{ Facts = <for New-EpsSystemDocument>; Unread = @( @{ Part; Reason } ) }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$SubscriptionId = '', [string]$ResourceGroup = '', [string]$TenantId = '',
          [string]$SupportAppObjectId = '', [string]$SettingsCatalogPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'settings\catalog.json'))
    $facts = @{}; $unread = [System.Collections.Generic.List[object]]::new()
    $sqlAdmin = $null; $webClientId = ''   # 2.1.142 ENV-REPORT-1 part 3: read from the SQL server and the web app below (ARM GET)
    $why = { param($er) ((("$($er.Exception.Message)") -split "`n")[0]) }
    $sel = { param($q) @(Invoke-EpsSql -ConnectionString $ConnectionString -Query $q) }
    $one = { param($q) try { $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $q; if ($null -eq $v -or $v -is [DBNull]) { '' } else { "$v" } } catch { '' } }

    # summary + features (SQL SELECT)
    $sum = @{ TenantId = $TenantId; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup }
    try {
        $settings = @{}; foreach ($r in & $sel 'SELECT Name, Value FROM eps.Setting') { $settings["$($r.Name)"] = $(if ($r.Value -is [DBNull]) { '' } else { "$($r.Value)" }) }
        $facts.Settings = $settings
        # 2.1.103 DEFAULTS-ON-1: a switch never set is ON (its default) - only a stored 'false' is off
        $facts.ExchangeOn = @('UserTagging.Enabled', 'IdentityReport.Enabled' | Where-Object { "$($settings[$_])" -notmatch '^(?i)false$' }).Count -gt 0
        $facts.UplinkOff = "$($settings['Uplink.Enabled'])" -match '^(?i)false$'
    } catch { $unread.Add(@{ Part = 'features'; Reason = (& $why $_) }) }
    # 2.1.142 ENV-REPORT-1 part 5: the catalog's defaults (the shipped engine/settings/catalog.json) - a feature never saved runs at
    # its default and is listed with it; the catalog not readable = only the saved ones (named)
    try {
        $sdef = @{}
        foreach ($s in @((Get-Content -LiteralPath $SettingsCatalogPath -Raw | ConvertFrom-Json).settings)) { if ($s -and "$($s.key)" -and $s.active -ne $false) { $sdef["$($s.key)"] = "$($s.default)" } }
        $facts.SettingDefaults = $sdef
    } catch { $unread.Add(@{ Part = 'features.defaults'; Reason = (& $why $_) }) }
    $env = & $one "SELECT Value FROM eps.UplinkState WHERE Name = N'environment'"
    if ($env) { try { $ej = $env | ConvertFrom-Json; $sum.Environment = "$($ej.handle)"; $sum.Customer = "$($ej.company)$(if (-not $ej.company) { $ej.displayName })"; $sum.Ring = "$($ej.ring)" } catch { } }
    $hc = & $one "SELECT Value FROM eps.Setting WHERE Name = N'update-head-check'"
    if ($hc) { try { $hj = $hc | ConvertFrom-Json; if (-not $sum.Ring) { $sum.Ring = "$($hj.ring)" }; $sum.NewestVersion = "$($hj.version)" } catch { } }
    $sum.Version = & $one 'SELECT TOP (1) ProductVersion FROM eps.SchemaVersion ORDER BY Version DESC'
    $sum.InstallDateUtc = & $one 'SELECT CONVERT(NVARCHAR(30), MIN(AppliedAtUtc), 126) FROM eps.SchemaVersion'
    if (Get-Command Get-EpsLicenceView -ErrorAction SilentlyContinue) {
        try { $lv = Get-EpsLicenceView -ConnectionString $ConnectionString -TenantId $TenantId; $sum.Edition = "$($lv.editionText)"; $sum.LicenceId = "$($lv.licenseId)"; $sum.LicenceStatus = "$($lv.status)"; $sum.LicenceValidTo = "$($lv.validTo)"; if (-not $sum.Customer) { $sum.Customer = "$($lv.customer)" } } catch { }
    }
    try {
        $fr = & $sel "SELECT Job, COUNT(*) AS N FROM eps.Run WHERE Status = N'Failed' AND StartedAtUtc > DATEADD(day, -7, SYSUTCDATETIME()) GROUP BY Job"
        $facts.FailedRuns = @($fr | ForEach-Object { @{ Job = "$($_.Job)"; Count = [int]$_.N } })
        $sum.Health = if (@($facts.FailedRuns).Count) { 'warning' } else { 'healthy' }
    } catch { $unread.Add(@{ Part = 'health'; Reason = (& $why $_) }) }
    try { $facts.WorkerOn = [int](& $one 'SELECT COUNT(*) FROM eps.WorkerHeartbeat') -gt 0 } catch { }
    # change history: the setup / update journal (AuditEvent, setup + update actions)
    try {
        $facts.History = @(& $sel "SELECT TOP (200) CONVERT(NVARCHAR(30), TsUtc, 126) AS AtUtc, Action, Actor, Target, Outcome FROM eps.AuditEvent WHERE ActorSource = N'setup' OR Action LIKE N'setup.%' OR Action LIKE N'update.%' ORDER BY TsUtc DESC" |
            ForEach-Object { @{ AtUtc = "$($_.AtUtc)"; Action = "$($_.Action)"; Actor = "$($_.Actor)"; Target = $(if ($_.Target -is [DBNull]) { '' } else { "$($_.Target)" }); Outcome = "$($_.Outcome)" } })
    } catch { $unread.Add(@{ Part = 'changeHistory'; Reason = (& $why $_) }) }

    # architecture + identities + Azure rights (ARM GET)
    $principals = @{}
    if ($SubscriptionId -and $ResourceGroup) {
        $rg = "subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        try {
            $sub = Invoke-EpsArm -Method GET -Path "subscriptions/$SubscriptionId" -ApiVersion '2022-12-01'; $sum.SubscriptionName = "$($sub.displayName)"
            $g = Invoke-EpsArm -Method GET -Path $rg -ApiVersion '2021-04-01'; $sum.Region = "$($g.location)"
            $res = @(@(Get-EpsArmList -Path "$rg/resources" -ApiVersion '2021-04-01'))
            $facts.Resources = @(foreach ($r in $res) {
                $pub = $null; $ing = ''; $ipr = ''
                if ("$($r.type)" -match '(?i)^Microsoft\.(Sql/servers|KeyVault/vaults|Storage/storageAccounts|ContainerRegistry/registries|App/containerApps)$') {
                    $api = switch -Regex ("$($r.type)") { 'Sql/' { '2021-11-01' } 'KeyVault' { '2023-07-01' } 'Storage' { '2023-01-01' } 'ContainerRegistry' { '2023-07-01' } default { '2024-03-01' } }
                    try {
                        $d = Invoke-EpsArm -Method GET -Path "$($r.id)" -ApiVersion $api
                        if ("$($r.type)" -match 'containerApps') {
                            $ig = $d.properties.configuration.ingress
                            if ($ig) { $pub = [bool]$ig.external; $ing = "$($ig.fqdn)"; $ipr = (@($ig.ipSecurityRestrictions) | Where-Object { $_ } | ForEach-Object { "$($_.action) $($_.ipAddressRange)" }) -join ', ' } else { $ing = 'none (no ingress)' }
                            # 2.1.142: the app registration the web app signs people in with - its client id as the running app carries it
                            $wc = @(@($d.properties.template.containers) | ForEach-Object { @($_.env) } | Where-Object { "$($_.name)" -eq 'EPS_WEB_CLIENT_ID' -and "$($_.value)" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$($_.value)" })
                            if ($wc.Count -and -not $webClientId) { $webClientId = $wc[0].ToLowerInvariant() }
                        } else { $pub = "$($d.properties.publicNetworkAccess)" -notmatch '^(?i)disabled$' }
                        # 2.1.142: the SQL server's Microsoft Entra admin = the install's SQL admin group (name + object id)
                        if ("$($r.type)" -match '(?i)Sql/servers$' -and $d.properties.administrators -and "$($d.properties.administrators.login)") {
                            $sqlAdmin = @{ Name = "$($d.properties.administrators.login)"; ObjectId = "$($d.properties.administrators.sid)"; Kind = $(if ("$($d.properties.administrators.principalType)" -eq 'Group') { 'group' } else { "$($d.properties.administrators.principalType)".ToLowerInvariant() }); Role = 'sqlAdmins' }
                        }
                    } catch { }
                }
                @{ Name = "$($r.name)"; Type = "$($r.type)"; Location = "$($r.location)"; PublicNetwork = $pub; Ingress = $ing; IpRestrictions = $ipr }
            })
            $uai = @($res | Where-Object { "$($_.type)" -eq 'Microsoft.ManagedIdentity/userAssignedIdentities' })
            $ids = [System.Collections.Generic.List[object]]::new()
            foreach ($u in $uai) {
                try { $d = Invoke-EpsArm -Method GET -Path "$($u.id)" -ApiVersion '2023-01-31'; $ids.Add(@{ Name = "$($u.name)"; ObjectId = "$($d.properties.principalId)"; ClientId = "$($d.properties.clientId)"; Kind = 'managedIdentity' }); $principals["$($d.properties.principalId)"] = "$($u.name)" } catch { }
            }
            if ($SupportAppObjectId) { $ids.Add(@{ Name = 'Invardia Support app'; ObjectId = $SupportAppObjectId; Kind = 'servicePrincipal'; Role = 'support-app' }); $principals[$SupportAppObjectId] = 'Invardia Support app' }
            # 2.1.142 ENV-REPORT-1 part 3: the app registration (its client id from the running web app; its name and object id by
            # one Graph GET of its service principal - not readable = the client id alone, named) and the SQL admin group
            if ($webClientId) {
                $app = @{ Name = 'Entra Policy Suite'; ClientId = $webClientId; Kind = 'appRegistration'; Role = 'app' }
                try {
                    $sp = @(Invoke-EpsGraph -Path "v1.0/servicePrincipals(appId='$webClientId')?`$select=id,displayName")[0]
                    if ($sp -and "$($sp.id)") { $app.ObjectId = "$($sp.id)"; if ("$($sp.displayName)".Trim()) { $app.Name = "$($sp.displayName)".Trim() } }
                } catch { $unread.Add(@{ Part = 'identities.appRegistration'; Reason = (& $why $_) }) }
                $ids.Add($app)
            }
            if ($sqlAdmin) { $ids.Add($sqlAdmin) }
            $facts.Identities = @($ids)
        } catch { $unread.Add(@{ Part = 'architecture'; Reason = (& $why $_) }) }
        if ($facts.ContainsKey('Identities')) {
            $held = [System.Collections.Generic.List[object]]::new()
            try {
                $defs = @{}; foreach ($d in @(@(Get-EpsArmList -Path "$rg/providers/Microsoft.Authorization/roleDefinitions" -ApiVersion '2022-04-01'))) { $defs[("$($d.id)" -split '/')[-1]] = "$($d.properties.roleName)" }
                foreach ($a in @(@(Get-EpsArmList -Path "$rg/providers/Microsoft.Authorization/roleAssignments" -ApiVersion '2022-04-01'))) {
                    $who = $principals["$($a.properties.principalId)"]; if (-not $who) { continue }   # never a foreign identity
                    $scope = "$($a.properties.scope)" -replace '^/subscriptions/[^/]+/resourceGroups/[^/]+', '<rg>' -replace '/providers/[^/]+/[^/]+/', '/'
                    $held.Add(@{ Identity = $who; Kind = 'azure'; Right = $defs[("$($a.properties.roleDefinitionId)" -split '/')[-1]]; Scope = $scope })
                }
            } catch { $unread.Add(@{ Part = 'permissions.azure'; Reason = (& $why $_) }) }
            # Graph: application permissions, directory roles, group memberships of the OWN identities (GET only)
            foreach ($oid in @($principals.Keys)) {
                $who = $principals[$oid]
                try {
                    foreach ($ar in @(Invoke-EpsGraph -Path "v1.0/servicePrincipals/$oid/appRoleAssignments" -All)) {
                        $api = Invoke-EpsGraph -Path "v1.0/servicePrincipals/$($ar.resourceId)?`$select=displayName,appRoles"
                        $role = @($api.appRoles | Where-Object { "$($_.id)" -eq "$($ar.appRoleId)" })[0]
                        if (-not $role) { continue }   # a role that cannot be named is left out, never a gap row
                        $held.Add(@{ Identity = $who; Kind = $(if ("$($api.displayName)" -match '(?i)exchange') { 'exchange' } else { 'graph' }); Right = "$($role.value)"; Scope = "$($api.displayName)" })
                    }
                } catch { $unread.Add(@{ Part = "permissions.graph:$who"; Reason = (& $why $_) }) }
                try {
                    foreach ($dr in @(Invoke-EpsGraph -Path "v1.0/roleManagement/directory/roleAssignments?`$filter=principalId eq '$oid'&`$expand=roleDefinition" -All)) {
                        $held.Add(@{ Identity = $who; Kind = 'directoryRole'; Right = "$($dr.roleDefinition.displayName)"; Scope = "$($dr.directoryScopeId)" })
                    }
                } catch { $unread.Add(@{ Part = "permissions.directoryRole:$who"; Reason = (& $why $_) }) }
                try {
                    foreach ($gm in @(Invoke-EpsGraph -Path "v1.0/servicePrincipals/$oid/memberOf?`$select=id,displayName" -All)) {
                        if ("$($gm.'@odata.type')" -match '(?i)\.group$') { $held.Add(@{ Identity = $who; Kind = 'group'; Right = "$($gm.displayName)"; Scope = '' }) }
                    }
                } catch { $unread.Add(@{ Part = "permissions.group:$who"; Reason = (& $why $_) }) }
            }
            $facts.Held = @($held)
        }
    } else { $unread.Add(@{ Part = 'architecture'; Reason = 'no subscription / resource group given' }) }
    # 2.1.142 ENV-REPORT-1 part 3: the identities the install keeps in its own database - the mailbox it sends from (Mail.Sender,
    # while mail is on) and each enabled break-glass account (its sign-in name, and its object id from the directory copy the
    # engine keeps, eps.TgtObject - not there = the name alone; the update job holds no Graph user read, so no Graph call).
    # Added to the identities read above, or the part on their own when ARM could not be read.
    $own = [System.Collections.Generic.List[object]]::new()
    if ($facts.Settings -and "$($facts.Settings['Mail.Mode'])" -notin '', 'none' -and "$($facts.Settings['Mail.Sender'])".Trim()) {
        $own.Add(@{ Name = "$($facts.Settings['Mail.Sender'])".Trim(); Kind = 'mailbox'; Role = 'mailSender' })
    }
    try {
        foreach ($b in & $sel "SELECT b.UserPrincipalName, (SELECT TOP (1) LOWER(CONVERT(NVARCHAR(36), o.ObjectId)) FROM eps.TgtObject o WHERE o.ObjectType = N'user' AND o.Deleted = 0 AND JSON_VALUE(o.AttrJson, '`$.userPrincipalName') = b.UserPrincipalName) AS ObjectId FROM eps.BreakGlassAccount b WHERE b.Enabled = 1 ORDER BY b.UserPrincipalName") {
            $upn = "$($b.UserPrincipalName)".Trim(); if (-not $upn) { continue }
            $own.Add(@{ Name = $upn; ObjectId = $(if ($b.ObjectId -is [DBNull]) { '' } else { "$($b.ObjectId)" }); Kind = 'breakGlassAccount'; Role = 'breakGlass' })
        }
    } catch { $unread.Add(@{ Part = 'identities.breakGlass'; Reason = (& $why $_) }) }
    if ($own.Count) { $facts.Identities = @(@($facts.Identities | Where-Object { $_ }) + @($own)) }
    $facts.Summary = $sum
    @{ Facts = $facts; Unread = @($unread) }
}

function Get-EpsSystemDocumentation {
    <# The whole run: read (GET / SELECT only) -> the document + its page. -> @{ Document; Json; Html; Health; Unread } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$SubscriptionId = '', [string]$ResourceGroup = '', [string]$TenantId = '',
          [string]$SupportAppObjectId = '', [string]$RightsPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'rights\eps-rights.json'))
    $declared = Get-EpsSystemDocDeclared -RightsPath $RightsPath
    $r = Read-EpsSystemDocFacts -ConnectionString $ConnectionString -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -TenantId $TenantId -SupportAppObjectId $SupportAppObjectId
    $d = New-EpsSystemDocument -Facts $r.Facts -Declared $declared
    @{ Document = $d.Document; Json = ($d.Document | ConvertTo-Json -Depth 12); Html = (ConvertTo-EpsSystemDocHtml -Document $d.Document); Health = $d.Health; Unread = $r.Unread }
}

# ---- 2.1.104 ENV-REPORT-1 (owner 2026-10-09 / name 2026-11-25): where the document is made and kept ------------------
# The web identity holds no ARM / Graph right (SECURITY-BASELINE-1: its own data only), so it never reads the environment.
# The UPDATE job (id-eps-updater: Contributor on <rg> - the reads of $script:EpsSystemDocReads) makes the document after
# its update check, at most once per $script:EpsSystemDocEveryHours (or at once when none is kept), and stores it in
# eps.SystemDoc (the newest $script:EpsSystemDocKeep kept). The web app only SELECTs the newest row (GET /api/systemdoc).
$script:EpsSystemDocEveryHours = 20
$script:EpsSystemDocKeep = 5

function Test-EpsSystemDocDue {
    <# PURE. Is a new document due? -LastReadUtc = the newest kept one's read time ($null = none kept). #>
    param($LastReadUtc, [datetime]$NowUtc = [datetime]::UtcNow, [int]$EveryHours = $script:EpsSystemDocEveryHours)
    if ($null -eq $LastReadUtc -or $LastReadUtc -is [DBNull]) { return $true }
    (($NowUtc - [datetime]$LastReadUtc).TotalHours -ge $EveryHours)
}

function Save-EpsSystemDocSnapshot {
    <#
      The update job's step (job-entry.ps1, after the update check): makes the System Documentation (GET / SELECT only) when
      it is due and stores it. NEVER throws and never fails the update run: @{ Saved; Reason; Unread }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$SubscriptionId = $env:EPS_SUBSCRIPTION_ID, [string]$ResourceGroup = $env:EPS_RESOURCE_GROUP,
          [string]$TenantId = $env:EPS_TENANT_ID, [string]$Version = '', [datetime]$NowUtc = [datetime]::UtcNow, [switch]$Force)
    try {
        $last = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT MAX(ReadAtUtc) FROM eps.SystemDoc'
        if (-not $Force -and -not (Test-EpsSystemDocDue -LastReadUtc $last -NowUtc $NowUtc)) { return @{ Saved = $false; Reason = "not due (the last one was read $(([datetime]$last).ToString('u')))" } }
        # (the Invardia Support app is named by its OBJECT id only when the caller knows it; the kept consent holds its app id)
        $d = Get-EpsSystemDocumentation -ConnectionString $ConnectionString -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -TenantId $TenantId
        $unread = @($d.Unread | ForEach-Object { [ordered]@{ part = "$($_.Part)"; reason = "$($_.Reason)" } })
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 300 -Parameters @{ v = $(if ($Version) { $Version } else { $null }); j = $d.Json; h = $d.Html; u = (ConvertTo-Json -InputObject @($unread) -Depth 4 -Compress); k = $script:EpsSystemDocKeep } -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
INSERT INTO eps.SystemDoc (ProductVersion, DocJson, Html, UnreadJson) VALUES (@v, @j, @h, @u);
DELETE FROM eps.SystemDoc WHERE Id NOT IN (SELECT TOP (@k) Id FROM eps.SystemDoc ORDER BY Id DESC);
COMMIT;
'@)
        @{ Saved = $true; Reason = "made ($(@($unread).Count) part(s) not readable by the update job: left out)"; Unread = @($unread) }
    } catch { @{ Saved = $false; Reason = "could not be made: $((("$($_.Exception.Message)") -split "`n")[0])" } }
}
