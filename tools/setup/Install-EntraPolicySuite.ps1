<#
.SYNOPSIS
    Installs Entra Policy Suite 2.1 in your own Azure subscription (Container Apps + Azure SQL), as yourself, in a browser.
.DESCRIPTION
    Signs you in in a browser (no PowerShell module, no az CLI, works in Cloud Shell), checks the subscription, then
    creates - in one resource group - five managed identities (the engine, which also runs the schedule check; the web
    app; the database setup job; the update job; the support read job), a Log
    Analytics workspace, a container registry with the engine image built in it, Azure SQL (Entra-only) with the
    database and its schema, a Container Apps environment, the job queues and the jobs (the engine checks its schedules
    every 5 minutes; user and device tagging and the other jobs start from their own queues), the web app, and grants
    each identity the rights listed in engine/rights/eps-rights.json (the engine: Microsoft Graph read rights and the
    Conditional Access / group rights its SuperAdmin-approved changes use; User.ReadWrite.All and Device.ReadWrite.All once
    a feature that writes them is on; Exchange.ManageAsApp + Exchange Recipient Administrator only when a feature needs
    mailboxes). A right is never removed by itself. The engine identity also runs the
    schedule check and puts the run requests on the job queues. Then it runs the engine's schedule check once.
    Every feature that changes your directory is OFF after the install, and a scheduled tagging run only previews until
    you switch it to Apply. On from the start: the nightly backup and the monthly read of the policy options (both only
    read the tenant), the nightly check for an approved update, and the Invardia support link (sent only once Invardia has
    issued the install's key).
    -WhatIf shows every step and what it would create, and changes nothing. A failed install resumes where it stopped. Exit code: 0 done, 1 a step failed, 2 a check failed (nothing was created), 10 waiting for a step of yours (DNS records, a check from inside your network) - run the same command again when it is done.

    PUBLIC (the default): the web app has a public HTTPS address behind the Entra sign-in; Azure SQL, Key Vault, the job
    queues and the registry use their public endpoints, protected by Entra sign-in and managed identities.
    PRIVATE (-PrivateNetwork): everything runs in your virtual network. The Container Apps environment is created in its
    own subnet with no public address (the web app is reachable from your network only, still behind the sign-in);
    Azure SQL, Key Vault, the job queues and the registry (Premium) are CREATED with public access off and reached
    through private endpoints with private DNS zones. The machine that runs a private install needs no line of sight
    into your network - only Azure Resource Manager, Entra and Graph (Cloud Shell works): every step that needs the
    network runs INSIDE it as a one-time Container Apps job in the install's environment, started and read back through
    Azure Resource Manager. First a DNS check inside the network: every private name must resolve to its endpoint and
    answer; when not, the install WAITS (exit 10) and prints the exact A records your hub needs, or the blocked
    connections (source subnet -> destination:port) - run the same command again afterwards; it resumes. The image is
    built by the registry's build pool inside the network; the database is set up by the database setup job inside the
    network (never SQL from this machine). At the end a one-time check INSIDE the network proves private DNS, the web
    app and every job queue; only then is the install reported as done. A re-run continues from the first missing step
    and never makes again what Azure already shows complete. What the network blocked is printed at the end
    ("Blocked by the network: ...") for your network admin. The network hand-off list (peering, DNS zones and records, the
    outbound hosts, the check to run) is printed and written to network-hand-off.txt in the state folder, and with
    -HubVnetId the hub owner's command (the published hub network script, with your values filled in) in it.
    Outbound from the network the jobs reach graph.microsoft.com, login.microsoftonline.com, outlook.office365.com,
    management.azure.com and invardia.com (default outbound, or allow them on your firewall). The registry's build pool
    runs in the endpoints subnet and needs a way out too (mcr.microsoft.com for the base images, archive.ubuntu.com and security.ubuntu.com on TCP 80 for the
    OS security updates the build takes): a subnet the install
    makes has default outbound access on; your own subnet needs a NAT gateway, a 0.0.0.0/0 route to your firewall, or
    default outbound access - the install checks it before it creates anything.
    PUBLIC -> PRIVATE: run the same command with -PrivateNetwork on a public install. A Container Apps environment cannot
    move into a network, so a new one (the network environment) is created, the jobs and the web app are re-created in it (same
    identities, database and queues; the web app gets a new address), the data resources get their private endpoints,
    and only after the inside check is the old environment removed and public access turned off. -WhatIf shows the plan.
.PARAMETER TenantId
    Your Entra tenant id.
.PARAMETER SubscriptionId
    The Azure subscription to install in (you need Owner on it, and Global Administrator or Privileged Role
    Administrator in Entra for the Graph and Exchange grants).
.PARAMETER Location
    The Azure region. Default westeurope.
.PARAMETER ResourceGroup
    Default: rg-eps for a new install; an existing install in rg-entrapolicysuite (the default before 2.0.55) keeps it.
.PARAMETER SqlLocation
    The Azure SQL server's region, when Azure SQL does not take new servers in -Location. Default: -Location.
.PARAMETER SqlAdminGroupId
    The object id of YOUR admin group (Entra security group) to be the Azure SQL server's Entra admin. Without it a new
    server gets the group grp-eps-sql-admins (found, else created). Either way the install adds the database setup job's
    identity id-eps-dbinit to the group and the job does the database work - you need no SQL right. An EXISTING server
    always keeps the admin it has - a re-run never changes it (a group admin gets id-eps-dbinit added). Setup stops, before
    it changes anything, when the Invardia Support app has access to the group.
.PARAMETER RenameJobs
    On an install made before 2.0.55: move the scheduler job and the update job to the standard job names - only when
    you give this switch. Each new job is made from the old one's own settings, proven with one run, and only then is the
    old one deleted and the schedule moved; the identities, their rights and the web address do not change. Without the
    switch the step only shows its plan.
.PARAMETER ReplaceSqlAdminGroup
    Replace an existing SQL admin group that is NOT role-assignable (framework §4.5 G1 / G3a) - only when you give this
    switch; a run never does it by itself. The old group is renamed '<name>-old' and kept; a new role-assignable
    grp-eps-sql-admins is made and the old group's members are copied into it (never the Invardia Support app). The server's admin moves to the new
    group only when its members have been in it for 24 hours (a managed identity's token keeps its old groups that long)
    - run the install with this switch again after the time it names. Right after the move the database setup job runs;
    if it cannot sign in, the admin is moved back and read back. Plan it first with -WhatIf.
.PARAMETER CheckVault
    Only checks whether the install's Key Vault can be proven to be its own, prints the proof point by point, and ends. Nothing is
    created or changed. Exit code 0: proven, or every point holds. 2: a point is missing or could not be read.
.PARAMETER AcceptOwnVault
    Only for an install that stopped before its first job and was started by a setup before 2.1.139. The name of the install's
    Key Vault. Setup takes the vault as its own only when every point of the proof holds (see -CheckVault). Your name, the time and
    the proof go into the setup log, and setup does not ask again. Network rules you put on the vault stay.
.PARAMETER VaultConfirmationTicket
    Only with -AcceptOwnVault or -CheckVault, when Azure can no longer say who made the Key Vault: the number of the Invardia
    support ticket (SUP-2026-00000) that holds the written confirmation Invardia accepted. It is written to the setup log.
.PARAMETER SqlAdminGroupName
    The display name of that group (shown as the SQL admin).
.PARAMETER EnrollmentKey
    An enrollment key from Invardia (ek-...). The install hands it to its own update job as a protected job secret; the
    first update run claims the install key with it, stores the key in the install's Key Vault and removes the job secret.
    It is never shown or logged.
.PARAMETER AskEnrollmentKey
    Ask for the enrollment key (hidden input) instead of -EnrollmentKey, so it is not kept in the shell's command history.
    The key can also come from -EnrollmentKeyFile (a file holding only the key) or the environment variable EPS_ENROLLMENT_KEY.
.PARAMETER EnrollmentKeyFile
    A file that holds only the enrollment key (see -AskEnrollmentKey).
.PARAMETER Edition
    Community, Trial or Pro. Empty: what the copy you downloaded installs (the GitHub copy: Community; the invardia.com
    copy: Pro). Trial installs the 60-day trial of Pro the same way as Pro: after the install the update job asks Invardia
    for the license by itself, and the trial shows on Administration > License. After the trial the Pro features switch
    off and the install goes on as Community; nothing is deleted. A re-run keeps the edition the install has.
.PARAMETER StepReporter
    For an install run through the Invardia Support app: called with one event per install step and once at the end
    (@{ installId; step = @{ id; title }; state; message }). Without it nothing is reported.
.PARAMETER SupportGrantsSubscription
    Only for an install run through the Invardia Support app, and only when you gave the Support app User Access
    Administrator at a parent scope (the tenant root or a management group) and support level setup: the Support app grants
    itself Contributor on this subscription for this run only, and removes it again at the end - succeeded or stopped - read
    back each time; both show in your audit log and in the deploy report. Without that parent right the install stops before
    any change and names the one grant your admin makes. Off by default.
.PARAMETER UpdateRing
    The update ring to use only when Invardia cannot be reached (0-3 in use; -Ring is the older name and still works). A new
    install without it takes ring 3. An install with an install key takes its updates on the ring Invardia has on record
    for it, and reports that ring on the heartbeat. Empty: a re-run keeps the ring the install has.
.PARAMETER ExcludeGraphRole
    A Graph role of the engine your approver did not approve. It is never granted; the feature that needs it reports
    its data as unavailable (Organization.Read.All: the licence lookup of the Teams Rooms rule condition).
.PARAMETER StatePath
    The install journal. Default ~/clouddrive/invardia/eps-<subscription> in Cloud Shell, else ~/invardia/eps-<subscription>.
.PARAMETER PrivateNetwork
    Install into your virtual network (see PRIVATE above). Off by default.
.PARAMETER VnetId
    Your existing virtual network (resource id), in the same region as the install. The install needs Network
    Contributor on it. Leave it empty to let the install make its own network from -VnetAddressPrefix.
.PARAMETER VnetAddressPrefix
    Only without -VnetId: the range of the network the install makes (at least a /25). Default 10.230.0.0/24.
.PARAMETER VnetName
    Only without -VnetId: the name of that network. Default vnet-eps.
.PARAMETER AppsSubnetName
    The subnet of the Container Apps environment (at least a /27, delegated to Microsoft.App/environments; an existing
    empty subnet is delegated). Default snet-eps-apps.
.PARAMETER AppsSubnetPrefix
    Its range, when the subnet is created. Default in a network the install makes: the first /26.
.PARAMETER EndpointsSubnetName
    The subnet of the private endpoints and the registry's build pool (no delegation). Default snet-eps-endpoints.
.PARAMETER EndpointsSubnetPrefix
    Its range, when the subnet is created. Default in a network the install makes: the second /26.
.PARAMETER PrivateDnsZonesResourceGroupId
    The resource group of your central private DNS zones (resource id). Its zones are USED, never created, changed or
    linked. The private endpoints of the install add their own address records there when your sign-in may; otherwise the
    records are on the hand-off list, as is a missing zone. Empty: the zones are made in the install's resource
    group and linked to the network. The web app's own zone always stays in the install's resource group.
.PARAMETER HubVnetId
    Your hub network (resource id, may be in another subscription). Nothing is written in it unless -PeerToHub or
    -LinkZonesToHub is given; it makes the hand-off list exact and names the hub owner's command (values filled in).
.PARAMETER InternalRanges
    Your internal address ranges (e.g. 10.0.0.0/8, 192.168.0.0/16) that reach the web app through your hub firewall.
    With -FirewallIp, on a network the install makes, it creates the route table rt-eps on the apps subnet: each range
    -> your firewall, so the replies go back the way the requests came (without it they time out). On your own network
    the route is on the network hand-off list.
.PARAMETER FirewallIp
    Your hub firewall's private address, the next hop of the return route (see -InternalRanges).
.PARAMETER PeerToHub
    Peer the spoke with the hub, both directions - only when your rights on both networks allow it (checked before any
    change). Never half a peering: when the second side fails, the first is removed. Off by default.
.PARAMETER LinkZonesToHub
    Link the install's DNS zones to the hub - only when you may join the hub network (checked first). Off by default.
.PARAMETER WebAppAccess
    external (default, public install) or internal (your network only; -PrivateNetwork means internal).
.PARAMETER ConfirmedFromInside
    A private install whose inside check job could not run: you checked the web app from a machine in your network
    yourself.
.PARAMETER ConnectToInvardia
    Community only: yes connects this install to Invardia (health reports from the support link, and "update now"); no
    keeps it anonymous (it sends nothing but the nightly question which release is approved). Without it the install asks
    once when it runs interactively; the default answer is no. A re-run keeps an earlier yes; no takes it back.
.PARAMETER WebAppAlwaysOn
    The web app keeps one copy running around the clock (24x7). Off by default: the web app starts on demand (it stops
    when nobody uses it; the first page after a quiet period takes up to about a minute) - the jobs never depend on it.
    The install writes it as the setting 'Web app runs around the clock' (Settings > General); from then on that setting
    decides and the update job applies a change. A re-run without the switch keeps the web app's size, replicas and tags.
.PARAMETER MailboxName
    A new install only (no alert mail set up yet): the install creates the shared mailbox the alerts are sent from, with
    the right to send as that mailbox only (Initialize-EpsMailSender.ps1; Exchange admin rights needed). Default eps-alerts.
    An install whose alert mail is set up is left as it is.
.PARAMETER MailboxDomain
    A verified domain of your tenant for that mailbox. Default: the domain of your own sign-in.
.PARAMETER AlertRecipients
    Who receives the alert mails. Default: you.
.PARAMETER SkipMailSender
    Do not set up the alert mail sender now; run Initialize-EpsMailSender.ps1 later.
.EXAMPLE
    # the install: two lines. The launcher downloads the release, checks it and runs this script with the same parameters
    # (add -WhatIf at the end of line 2 to see the plan first; nothing is created in Azure)
    Invoke-WebRequest https://github.com/KnudsenMorten/EntraPolicySuite/releases/latest/download/Start-EpsInstall.ps1 -OutFile Start-EpsInstall.ps1
    ./Start-EpsInstall.ps1 -TenantId <tenant id> -SubscriptionId <subscription id>
.EXAMPLE
    # private, in a network the install makes (10.230.0.0/24), the hub given for an exact hand-off list (line 1 as above)
    ./Start-EpsInstall.ps1 -TenantId <tenant id> -SubscriptionId <subscription id> -PrivateNetwork -HubVnetId <hub network id>
.EXAMPLE
    # private, in your own spoke network, your central DNS zones, the peering made by the install (line 1 as above)
    ./Start-EpsInstall.ps1 -TenantId <tenant id> -SubscriptionId <subscription id> -PrivateNetwork -VnetId <network id> -AppsSubnetName snet-eps-apps -EndpointsSubnetName snet-eps-endpoints -PrivateDnsZonesResourceGroupId <zones resource group id> -HubVnetId <hub network id> -PeerToHub
.LINK
    https://invardia.com/docs/eps/scripts/Install-EntraPolicySuite
.NOTES
    Requirements (HOST-2):
      - PowerShell 7.2 or later (Windows, macOS, Linux or Azure Cloud Shell); Windows PowerShell 5.1 is not supported. No PowerShell module to install.
      - Rights of the person running it: Owner (the subscription).
      - Rights of the person running it: Global Administrator or Privileged Role Administrator (the tenant).
      - Rights of the person running it: Exchange Administrator (or Global Administrator) for the alert mail sender of a new install (the tenant) - without it that last step is named, not done.
      - Hosts it calls: login.microsoftonline.com, management.azure.com, graph.microsoft.com, outlook.office365.com (the alert mail sender of a new install), <server>.database.windows.net, the web app's address <web app>.<environment>.<region>.azurecontainerapps.io (the verify step); private install: login.microsoftonline.com, management.azure.com, graph.microsoft.com and the registry's build-context upload address only - no private name (the DNS check and the database steps run inside your network as jobs, through Azure Resource Manager).
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][guid]$TenantId,
    [Parameter(Mandatory)][guid]$SubscriptionId,
    [ValidatePattern('^[a-z0-9]{3,30}$')][string]$Location = 'westeurope',
    [ValidatePattern('^[A-Za-z0-9._()-]{0,80}$')][string]$ResourceGroup = '',
    [string]$StatePath,
    # the Azure SQL server's region when it differs from -Location (Azure SQL can refuse new servers in a region that
    # takes everything else - North Europe, 2026-10-30). Default: -Location.
    [ValidatePattern('^$|^[a-z0-9]{3,30}$')][string]$SqlLocation = '',
    # the customer's admin group as the SQL server's Entra admin (framework §12.23 P5); an existing server keeps its admin
    [ValidatePattern('^$|^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')][string]$SqlAdminGroupId = '',
    [ValidatePattern('^$|^[^\x00-\x1f]{1,120}$')][string]$SqlAdminGroupName = '',
    # framework §4.5 G1 / G3a: replace an existing NON-role-assignable SQL admin group - a step the operator starts, never
    # a run by itself (old renamed '<name>-old' and kept, members copied, the admin moved only after 24 h, moved back if
    # the setup job cannot sign in)
    [switch]$ReplaceSqlAdminGroup,
    # NAMING-PROGRAMME-1: move an older install's scheduler and update jobs to the standard names (the engine job and
    # the updater job, as the naming table names them) - a step the operator starts once the install's plan is approved; without it the plan is shown only
    [switch]$RenameJobs,
    # the update ring (framework §3; TEL-01: the heartbeat's Ring; INSTALL-1 point 4: -UpdateRing, ring 3 for a new install -
    # the engine's own default when none is set) - empty = a re-run keeps the install's ring. -Ring is the older name, kept.
    [Alias('Ring')][ValidatePattern('^$|^([0-9]|10)$')][string]$UpdateRing = '',
    # a Graph role of the engine that the approver did not approve: never granted (the feature that needs it then
    # reports its data as unavailable). e.g. -ExcludeGraphRole Organization.Read.All
    [ValidateSet('User.ReadWrite.All', 'Device.ReadWrite.All', 'GroupMember.Read.All', 'Organization.Read.All', 'AuditLog.Read.All', 'Policy.Read.All', 'RoleManagement.Read.Directory', 'DeviceManagementManagedDevices.Read.All', 'Application.Read.All', 'Policy.ReadWrite.ConditionalAccess', 'Group.ReadWrite.All', 'AdministrativeUnit.ReadWrite.All', 'Policy.ReadWrite.AuthenticationMethod')][string[]]$ExcludeGraphRole = @(),
    [switch]$Quiet,
    # the Invardia Support app, named by its client id - never found by name (as SI / PIM). It then starts with
    # -SupportAccess (in the database - default troubleshoot: reads only; setup: reads, and is database admin while a support session is open or a support ticket is active, at most 8 hours at a time); without it nothing is
    # granted at the install. From then on the level your organization sets in the Invardia portal applies.
    [ValidatePattern('^$|^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')][string]$SupportAppId = '',
    [ValidateSet('troubleshoot', 'setup', 'read', 'none')][string]$SupportAccess = 'troubleshoot',
    # continue an interrupted install with the same values (finished steps are skipped); refused when there is none
    [switch]$Resume,
    # ---- NET-1: the private network install (names as SecurityInsight's, so the products read the same) ----
    [switch]$PrivateNetwork,
    [string]$VnetId = '',
    [string]$VnetAddressPrefix = '10.230.0.0/24',
    [string]$VnetName = 'vnet-eps',
    [string]$AppsSubnetName = 'snet-eps-apps',
    [string]$AppsSubnetPrefix = '',
    [string]$EndpointsSubnetName = 'snet-eps-endpoints',
    [string]$EndpointsSubnetPrefix = '',
    [string]$PrivateDnsZonesResourceGroupId = '',
    [string]$HubVnetId = '',
    [switch]$LinkZonesToHub,
    [switch]$PeerToHub,
    [string[]]$InternalRanges = @(),
    [string]$FirewallIp = '',
    [ValidateSet('external', 'internal')][string]$WebAppAccess = 'external',
    [switch]$ConfirmedFromInside,
    # OPT-IN-1 (owner 2026-11-11 "Ask at install (opt-in)"): Community only - "Connect this install to Invardia: health
    # reports + updates on request". yes / no answers it; empty = asked once when the install runs interactively (default no).
    [ValidateSet('', 'yes', 'no')][string]$ConnectToInvardia = '',
    # WEBAPP-ONDEMAND-1 (owner 2026-11-29): the web app around the clock (24x7) instead of on demand (the default). Written as
    # the setting Platform.WebAppAlwaysOn; from then on the setting decides and the update job applies it (never the web app)
    [switch]$WebAppAlwaysOn,
    # UPLINK-ENROL (framework §8.6, 2.1.92): an enrollment key from Invardia (ek-...). It is handed to the update job's FIRST run
    # as a Container Apps job SECRET (never a plain value); that run claims the install key, stores it in the install's Key
    # Vault and removes the job secret. Never printed or logged.
    [ValidatePattern('^$|^ek-[A-Za-z0-9_-]{43}$')][string]$EnrollmentKey = '',
    # 2.1.96 (review C L5): the key without putting it on the command line (shell history): -AskEnrollmentKey asks for it
    # (hidden input), -EnrollmentKeyFile reads it from a file, or the environment variable EPS_ENROLLMENT_KEY holds it
    [switch]$AskEnrollmentKey,
    [string]$EnrollmentKeyFile = '',
    # TRIAL-PARITY (2.1.93, SITE-PARITY-1 row 4 / INSTALL-1, as PIM's -Edition): Community | Trial | Pro. Empty = what the
    # copy you downloaded installs (GitHub: Community; invardia.com: Pro). Trial = the 60-day trial of Pro: installed the
    # same way, recorded as a trial; the update job's first run asks Invardia for the license, and the trial arrives by
    # itself. A re-run keeps the edition the install has (a Community run never turns a trial or Pro install back).
    [ValidateSet('', 'Community', 'Trial', 'Pro')][string]$Edition = '',
    # UPLINK-FIX (framework §8.5, 2.1.92, as PIM's -Reporter): called with one event per install step (started / ok / failed /
    # waiting / skipped) and once at the end (completed / failed / waiting) - the Invardia Support app's install run passes
    # it; a run without it reports nothing. Event: @{ installId; step = @{ id; title }; state; message }
    [scriptblock]$StepReporter,
    # SUPPORT-JIT-SUB-GRANT-1 (framework, owner 2026-12-05; 2.1.104): only in an Invardia Support session - the Support app
    # grants ITSELF Contributor on THIS subscription for this run through Invardia's ONE shared helper
    # (Grant-InvardiaSupportInstallSubscription: only under your own User Access Administrator at a parent scope and support
    # level setup, read back) and removes it again at the end of the run, succeeded or stopped (read back). Off by default.
    [switch]$SupportGrantsSubscription,
    # 2.1.110 MAIL-1 (owner decision 70c8f69b "A) Yes": the installer creates the mail sender mailbox): a new install (no alert
    # mail set up yet) gets the shared mailbox <MailboxName>@<MailboxDomain> as its ONE sender and -AlertRecipients as who
    # gets the alerts, through Initialize-EpsMailSender.ps1 (scoped send right, read back, the engine's own probe). Empty =
    # eps-alerts @ your own sign-in's domain, and you as the recipient. -SkipMailSender leaves it for later.
    [ValidatePattern('^$|^[A-Za-z0-9._-]{1,64}$')][string]$MailboxName = '',
    [ValidatePattern('^$|^[A-Za-z0-9.-]{3,255}$')][string]$MailboxDomain = '',
    [string[]]$AlertRecipients = @(),
    [switch]$SkipMailSender,
    # DELIVERY-CONTRACT-1 rule 11 (2.1.148): a Key Vault an older setup made before its record existed - read-only check, a person's explicit
    # yes that names the vault, and the ticket of the written confirmation Invardia accepted (only where Azure cannot say who made it)
    [switch]$CheckVault,
    [ValidatePattern('^$|^[A-Za-z0-9-]{3,24}$')][string]$AcceptOwnVault = '',
    [ValidatePattern('^$|^SUP-\d{4}-\d{3,6}$')][string]$VaultConfirmationTicket = ''
)
#Requires -Version 7.2

$ErrorActionPreference = 'Stop'
$docUrl = 'https://invardia.com/docs/eps/scripts/Install-EntraPolicySuite'   # SCRIPT-DOC-1: its documentation page (the docUrl of its .doc.json)
Write-Host "Documentation: $docUrl"
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\EPS-ScriptLog.ps1'); [void](Start-EpsScriptLog -Name 'Install-EntraPolicySuite' -Parameters $PSBoundParameters -Quiet:$Quiet)   # SECURITY-PACK-1 (2.1.142): a local log of this run, its path printed
$sol = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
foreach ($f in 'EPS-SqlStore', 'EPS-Graph', 'EPS-Arm', 'EPS-SignIn', 'EPS-Scheduler', 'EPS-Install', 'EPS-Onboarding', 'EPS-EnginePermissions', 'EPS-Exchange', 'EPS-ExchangeTagRole') { . (Join-Path $sol "engine\_shared\$f.ps1") }
$version = (Get-Content -LiteralPath (Join-Path $sol 'VERSION') -Raw).Trim()
$what = [bool]$WhatIfPreference -or [bool]$CheckVault   # -CheckVault reads only: every write of this script is behind $what
$WhatIfPreference = $false   # the install decides what -WhatIf means: read, plan, change nothing (its own calls stay real reads)
$script:EpsInstallStartUtc = [datetime]::UtcNow   # DEPLOY-REPORT-1 (b): the start the report's command names
# UPLINK-FIX (2.1.92): the step reporter - a failing reporter never stops the install; a plan (-WhatIf) reports nothing
$script:EpsReportInstallId = ''
$script:EpsStepReport = { param($ev) if ($StepReporter -and $ev -and -not $what) { try { & $StepReporter $ev | Out-Null } catch { Write-Verbose "step reporter failed: $($_.Exception.Message)" } } }
$script:EpsSubGrant = $null   # SUPPORT-JIT-SUB-GRANT-1: this run's own subscription grant, removed on EVERY way out (Finish)
$script:EpsSetupRun = $null   # 2.1.146 UPLINK-FIX: the report of a setup run again (Open-EpsSetupReport), sent on every way out
# SCRIPT-PLUS-PREFILLED-COMMAND (2.1.121, Invardia 2026-12-11): a STOP where another team must act exits 10, the framework code;
# 2.1.122: 4 (the code before 2.1.121, kept as an alias for ONE release) is no longer a STOP - 10 only
$script:EpsStopExitCode = 10
$script:EpsStopExitCodes = @(10)
function Finish([int]$code, [string]$msg) {
    # 2.1.146 UPLINK-FIX: a setup run again reports itself through the install's own support link job (started here, not waited for)
    if ($script:EpsSetupRun) { $rp = $script:EpsSetupRun; $script:EpsSetupRun = $null; $rr = Send-EpsSetupReport -Report $rp -Result $(if ($code -eq 0) { 'completed' } elseif ($code -in $script:EpsStopExitCodes) { 'waiting' } else { 'failed' }); Write-Verbose "setup report: $($rr.Reason)" }
    if ($script:EpsSubGrant) { $rm = Remove-EpsSupportSubscriptionGrant; if ($rm) { $msg = "$msg`n$rm" } }
    if ($msg) { Write-Host $msg -ForegroundColor $(if ($code -in $script:EpsStopExitCodes) { 'Yellow' } elseif ($code) { 'Red' } else { 'Green' }) }
    if ($StepReporter -and -not $what) { & $script:EpsStepReport (ConvertTo-EpsInstallStepEvent -InstallId $script:EpsReportInstallId -StepId 'install' -Title 'Entra Policy Suite install' -State $(if ($code -eq 0) { 'completed' } elseif ($code -in $script:EpsStopExitCodes) { 'waiting' } else { 'failed' }) -Message "$msg") }
    exit $code }

# ---- 2.1.110 MAIL-1 (owner decision 70c8f69b "A) Yes"): the alert mail sender of a NEW install ----
function Get-EpsInstallMailSenderPlan {
    <# PURE. What the install does about the alert mail sender. -MailMode: the install's Mail.Mode ('' / none = not set up,
       $null = could not be read); -Person: who signed in. -> @{ Do = $true/$false; Sender; Recipients; Why } - never on a
       guess: an install whose mail is set up, or whose mail could not be read, is left alone; an application's sign-in or
       a person without a usable domain names the script to run instead. #>
    # (2.1.110 gate round 3: -MailMode is NOT typed [string] - PowerShell turns a $null [string] into '', so "could not be
    #  read" became "not set up" and the sender was created on a guess)
    param([AllowNull()][AllowEmptyString()]$MailMode, $Person, [string]$MailboxName = '', [string]$MailboxDomain = '', [string[]]$AlertRecipients = @(), [switch]$Skip)
    $run = "run tools/setup/Initialize-EpsMailSender.ps1 as an Exchange admin when you want alert mail"
    if ($Skip) { return @{ Do = $false; Why = "skipped (-SkipMailSender): $run" } }
    if ($null -eq $MailMode) { return @{ Do = $false; Why = "the install's mail setting could not be read - nothing changed on a guess; $run" } }
    if ("$MailMode".Trim() -and "$MailMode".Trim() -ne 'none') { return @{ Do = $false; Why = "alert mail is already set up ($("$MailMode".Trim())) - left as it is" } }
    $upn = "$($Person.Upn)".Trim()
    $isApp = "$($Person.PrincipalType)" -eq 'Application' -or $upn -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$'
    $dom = if ($MailboxDomain) { $MailboxDomain } elseif (-not $isApp -and $upn -notmatch '#EXT#') { ($upn -split '@')[1] } else { '' }
    $rcpt = @(if (@($AlertRecipients | Where-Object { "$_".Trim() }).Count) { @($AlertRecipients | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) } elseif (-not $isApp -and $upn -notmatch '#EXT#') { $upn })
    if (-not $dom -or -not $rcpt.Count) { return @{ Do = $false; Why = "no mailbox domain or recipient is known for this sign-in - give -MailboxDomain and -AlertRecipients, or $run" } }
    $name = if ($MailboxName) { $MailboxName } else { 'eps-alerts' }
    @{ Do = $true; Sender = "$name@$dom"; MailboxName = $name; MailboxDomain = $dom; Recipients = $rcpt; Why = "the shared mailbox $name@$dom sends the alerts to $($rcpt -join ', ')" }
}

function Invoke-EpsInstallMailSender {
    <# The install's last step (never fails the install - it is complete by then): a new install's alert mail sender through
       the ONE mail sender script (Initialize-EpsMailSender.ps1: the shared mailbox, the scoped send right, Exchange's own test,
       the engine's own probe; a right Exchange has not applied in time is put back and said). Reuses this run's sign-in. #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$ResourceGroup, [switch]$Plan)
    $mode = if ($Plan) { '' } elseif ($Ctx.NewDatabase -eq $true) { '' }   # a database this run created has no mail set up
            elseif ($Ctx.Network.Private) { $null }   # IN-VNET-1: no SQL from this machine
            else {
                try { $r = Invoke-EpsSetupSql -Ctx $Ctx -Script "SELECT CAST(ISNULL((SELECT TOP (1) Value FROM eps.Setting WHERE Name = N'Mail.Mode'), N'') AS NVARCHAR(40)) AS MailMode" -Rows
                      $rows = if ($r -and $r.PSObject.Properties['Rows']) { @($r.Rows) } else { @($r) }
                      $row = @($rows | Where-Object { $_ -and $_ -isnot [string] })[0]
                      if ($row) { "$($row.MailMode)" } else { $null } } catch { $null }
            }
    $p = Get-EpsInstallMailSenderPlan -MailMode $mode -Person $Ctx.Person -MailboxName $MailboxName -MailboxDomain $MailboxDomain -AlertRecipients $AlertRecipients -Skip:$SkipMailSender
    if ($Plan) { return "Alert mail sender (only when the install has none yet): $(if ($p.Do) { "would create $($p.Why)" } else { $p.Why })" }
    if (-not $p.Do) { return "Alert mail sender: $($p.Why)" }
    Write-Host "`nAlert mail sender: $($p.Why) (Exchange can take up to 30 minutes to apply the send right)" -ForegroundColor Cyan
    try {
        & (Join-Path $PSScriptRoot 'Initialize-EpsMailSender.ps1') -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -MailboxName $p.MailboxName -MailboxDomain $p.MailboxDomain -Recipients $p.Recipients -WaitMinutes 30 | Out-Null   # its lines are Write-Host; nothing it returns goes into the message
        "Alert mail sender: $($p.Sender) is set up and read back - alerts go to $($p.Recipients -join ', ')."
    } catch {
        "Alert mail sender NOT set up yet: $((("$($_.Exception.Message)") -split "`n")[0]). The install itself is complete. Run tools/setup/Initialize-EpsMailSender.ps1 -TenantId $TenantId -SubscriptionId $SubscriptionId -MailboxName $($p.MailboxName) -MailboxDomain $($p.MailboxDomain) -Recipients $($p.Recipients -join ',') as an Exchange admin to finish it."
    }
}

# ---- the network parameters (NET-1): checked before the sign-in, a wrong range or id is refused (exit 2) ----
$netPlan = Get-EpsNetworkPlan -P @{ PrivateNetwork = [bool]$PrivateNetwork; VnetId = $VnetId; VnetAddressPrefix = $VnetAddressPrefix; VnetName = $VnetName
    AppsSubnetName = $AppsSubnetName; AppsSubnetPrefix = $AppsSubnetPrefix; EndpointsSubnetName = $EndpointsSubnetName; EndpointsSubnetPrefix = $EndpointsSubnetPrefix
    PrivateDnsZonesResourceGroupId = $PrivateDnsZonesResourceGroupId; HubVnetId = $HubVnetId; LinkZonesToHub = [bool]$LinkZonesToHub; PeerToHub = [bool]$PeerToHub
    InternalRanges = @($InternalRanges); FirewallIp = $FirewallIp
    WebAppAccess = $WebAppAccess; ConfirmedFromInside = [bool]$ConfirmedFromInside } -Bound @($PSBoundParameters.Keys)
if (-not $netPlan.Ok) { Finish 2 "Refused: $($netPlan.Reason)" }

# ---- sign in (a Support-app session or a test can provide the token source instead) ----
# INSTALL-HANDOFF check 2 (owner decision e05da3df, 2.1.89): a handed-over APP token is accepted only from the Invardia Support
# app recorded for this environment (-SupportAppId, from the install answers) in this tenant - any other is refused, said
# INSTALL-HANDOFF (2.1.104): the bootstrap's EPS_HANDOFF_TOKENS is read (and removed) inside; ONE 'signin' progress event
# for the tracked install - ok with its source and audience names, failed when the handoff is refused (never a token)
$person = try { Connect-EpsSetupSignIn -TenantId "$TenantId" -SupportAppId $SupportAppId } catch {
    $why = "$($_.Exception.Message)"; $se = Get-EpsSignInEvent -State failed -Why $why
    & $script:EpsStepReport (ConvertTo-EpsInstallStepEvent -InstallId '' -StepId $se.StepId -Title $se.Title -State $se.State -Message $se.Message)
    Finish 2 $why }
$se = Get-EpsSignInEvent -State ok
& $script:EpsStepReport (ConvertTo-EpsInstallStepEvent -InstallId '' -StepId $se.StepId -Title $se.Title -State $se.State -Message $se.Message)
Write-Host "Signed in as $($person.Upn) ($($se.Message))" -ForegroundColor Cyan
# SUPPORT-JIT-SUB-GRANT-1 (2.1.104): the Support app's own just-in-time Contributor on this subscription, before the first read
# (a plan with -WhatIf grants nothing); every way out of this script removes it again (Finish)
# 2.1.138 (Invardia's audit): ONE try from here to the end of the script - its finally removes the grant and reads it back on EVERY way out:
# an error before the install's own try, "exit", Finish, the end, and Ctrl+C
try {
if ($SupportGrantsSubscription -and -not $what) {
    $sg = try { Request-EpsSupportSubscriptionGrant -TenantId "$TenantId" -SubscriptionId "$SubscriptionId" } catch { Finish 2 "$($_.Exception.Message)" }
    Write-Host "The Support app holds Contributor on subscription $SubscriptionId for this run only$(if ($sg.existing) { ' (it held it already - nothing new granted)' }) - removed again at the end of the run." -ForegroundColor Cyan
}
# 2.1.117 PARAM-REASSIGN guard: the resource group this run uses is a local ($rgName) - -ResourceGroup carries a ValidatePattern
$rgName = $ResourceGroup
# framework §5.5 (owner 2026-11-04, OPEN-30): a new install goes in rg-eps; an install in the old default
# rg-entrapolicysuite keeps it, so a re-run without -ResourceGroup never starts a second install next to it
if (-not $rgName) {
    $rgPick = Resolve-EpsResourceGroup -SubscriptionId "$SubscriptionId"
    if (-not $rgPick.Ok) { Finish 2 "Refused: $($rgPick.Reason)." }
    $rgName = $rgPick.Name
    if ($rgPick.Reason) { Write-Host "Resource group $rgName`: $($rgPick.Reason)." -ForegroundColor Cyan }
}

# ---- checks (exit 2) ----
# Rights: Owner on the subscription, OR Owner on an EXISTING resource group only (internal 2026-10-30: the owner gave
# the Support app Owner on rg-entrapolicysuite and nothing at subscription level). With the resource group only, the
# subscription cannot be read: the tenant is then proven by reading the resource group with this tenant's token
# (ARM refuses a token of another tenant), and the resource providers must already be registered (they cannot be
# registered without a subscription right - a later step that needs one fails with Azure's MissingSubscriptionRegistration).
$rgOnly = $false
$subInfo = try { Invoke-EpsArm -Path "/subscriptions/$SubscriptionId" -ApiVersion '2022-12-01' } catch { if ("$_" -match '(?i)AuthorizationFailed|403') { $null } else { Finish 2 "Subscription $SubscriptionId cannot be read as $($person.Upn): $($_.Exception.Message)" } }
if (-not $subInfo) {
    $rgInfo = try { Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$rgName" -ApiVersion '2021-04-01' -AllowNotFound } catch { Finish 2 "Neither subscription $SubscriptionId nor resource group $rgName can be read as $($person.Upn): $($_.Exception.Message)" }
    if (-not $rgInfo) { Finish 2 "Subscription $SubscriptionId cannot be read as $($person.Upn), and resource group $rgName does not exist: with rights on a resource group only, it must exist first." }
    if ("$($rgInfo.location)" -ne $Location) { Finish 2 "Resource group $rgName is in '$($rgInfo.location)', not '$Location' - run with -Location $($rgInfo.location)." }
    $rgOnly = $true
    $subInfo = [pscustomobject]@{ tenantId = "$TenantId"; displayName = "(rights on $rgName only)" }
}
if ("$($subInfo.tenantId)" -ne "$TenantId") { Finish 2 "Subscription $SubscriptionId belongs to tenant $($subInfo.tenantId), not $TenantId - refused." }
# HWLAB-1 (found live 2026-11-29): every resource provider the install creates resources of - Microsoft.Storage too (the
# queues' storage account; a subscription that never used Storage stopped at "409 MissingSubscriptionRegistration")
# INSTALL-PROVIDERS-1 (2.1.92): the ONE list (Get-EpsRequiredProviders); registered and WAITED for before the first write
$need = @(Get-EpsRequiredProviders -Private:([bool]$netPlan.Private))
$provState = @{}
foreach ($p in $need) { $provState[$p] = try { "$((Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/providers/$p" -ApiVersion '2021-04-01').registrationState)" } catch { if ($rgOnly) { '?' } else { Finish 2 "The state of the resource provider $p in subscription $SubscriptionId cannot be read as $($person.Upn): $($_.Exception.Message)" } } }
$unregistered = @($need | Where-Object { $provState[$_] -ne 'Registered' -and $provState[$_] -ne '?' })
if ($rgOnly) {
    # a resource-group-only install cannot register: a provider it can SEE is not registered = stop BEFORE any write, named
    if ($unregistered.Count) { Finish 2 "Rights on resource group $rgName only, and the resource provider(s) $($unregistered -join ', ') are not registered in subscription $SubscriptionId - NOTHING was created. A subscription Owner or Contributor registers them (Azure portal > Subscriptions > Resource providers > Register), then run the same command again." }
    $unseen = @($need | Where-Object { $provState[$_] -eq '?' })
    if ($unseen.Count) { Write-Host "Rights on resource group $rgName only: the state of $($unseen -join ', ') cannot be read - taken as registered; a create Azure refuses as not registered stops with the provider named." -ForegroundColor Yellow }
}

$names = Resolve-EpsInstallNames -TenantId "$TenantId" -SubscriptionId "$SubscriptionId" -ResourceGroup $rgName -Private:([bool]$netPlan.Private)
$script:EpsReportInstallId = "$($names.InstallId)"   # UPLINK-FIX: the step events carry the install id
if ($names.Legacy) { Write-Host "An install made before 2.0.55: it keeps its Azure resource names (suffix $($names.Suffix))." -ForegroundColor Cyan }
elseif ("$($names.Suffix)".Length -eq 6) { Write-Host "An existing install (made before 2.1.89): it keeps its Azure resource names (token $($names.Suffix))." -ForegroundColor Cyan }
if (-not $netPlan.Private) {
    # a private install stays private: a run without -PrivateNetwork would put a public environment next to it
    $privEnv = (Get-EpsInstallNames -TenantId "$TenantId" -SubscriptionId "$SubscriptionId" -ResourceGroup $rgName -Private -Legacy:([bool]$names.Legacy)).Environment
    $pe = try { Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$rgName/providers/Microsoft.App/managedEnvironments/$privEnv" -ApiVersion '2025-01-01' -AllowNotFound } catch { $null }
    if ($pe -and "$($pe.name)" -eq $privEnv -and -not $CheckVault) { Finish 2 "$rgName holds a PRIVATE install ($privEnv): run the same command with -PrivateNetwork (and its network parameters)." }
}
$ctx = @{ TenantId = "$TenantId"; SubscriptionId = "$SubscriptionId"; Location = $Location; Names = $names; Version = $version; SolutionRoot = $sol; Person = $person; Identities = @{}; ExcludeGraphRoles = @($ExcludeGraphRole); RenameJobs = [bool]$RenameJobs; Ring = $UpdateRing;SqlLocation = $SqlLocation
    SqlAdminGroup = $(if ($SqlAdminGroupId) { @{ ObjectId = $SqlAdminGroupId.ToLowerInvariant(); Name = $(if ($SqlAdminGroupName) { $SqlAdminGroupName } else { "group $SqlAdminGroupId" }) } })
    ReplaceSqlAdminGroup = [bool]$ReplaceSqlAdminGroup
    # WEBAPP-ONDEMAND-1: $true only when -WebAppAlwaysOn is given (a NEW web app starts with one replica + the tag, and the
    # setting is written); $null = not said (a new app on demand; a re-run keeps what the app has)
    WebAppAlwaysOn = $(if ($WebAppAlwaysOn) { $true } else { $null })
    # INSTALL-PRO (2.0.86): the Pro launcher (invardia.com/support/eps/, its INSTALL-CHANNEL line says 'pro') runs this
    # installer in its own process with EPS_INSTALL_CHANNEL=pro - the update job then asks Invardia for the licence. The two
    # install lines stay the same for both editions; a licence is never part of them. TRIAL-PARITY (2.1.93): -Edition, when
    # given, decides (community | trial | pro, as PIM); empty = the copy's channel as before, so no existing command changes.
    Edition = $(if ($Edition) { ConvertTo-EpsInstallEdition $Edition } elseif ("$env:EPS_INSTALL_CHANNEL" -eq 'pro') { 'pro' } else { 'community' }) }
if ($ctx.Edition -eq 'trial') { Write-Host 'Edition: the 60-day trial of Entra Policy Suite Pro. After the install the update job asks Invardia for the license by itself; it shows on Administration > License. A re-run keeps the edition.' -ForegroundColor Cyan }
elseif ($Edition -eq 'Pro') { Write-Host 'Edition: Entra Policy Suite Pro. After the install the update job asks Invardia for the license by itself; it shows on Administration > License.' -ForegroundColor Cyan }
# OPT-IN-1: a Community install stays ANONYMOUS - it sends Invardia nothing beyond the nightly "which release" question -
# unless its user says yes here. A yes claims a Community install key at the update job's first run (the support link's
# health reports + "update now"). A re-run keeps a yes given before; -ConnectToInvardia no takes it back. Pro / trial: not asked.
# a person at the keyboard: the only run that is ever asked something
$interactive = -not $what -and -not $Quiet -and -not $global:EPS_TokenProvider -and -not [Console]::IsInputRedirected -and [Environment]::UserInteractive
# OWN-RESOURCE-1 (2.1.139): a resource that is there under this install's name but is not proven its own - setup names it, says
# what it would change, and the person types its NAME once (never a plain yes). A run without a person has neither question: it
# stops and changes nothing on it.
if ($interactive) {
    $ctx.AskTyped = { param([string]$Text, [string]$Name)
        Write-Host ''; Write-Host $Text -ForegroundColor Yellow
        Write-Host "To go on, type its name: $Name" -ForegroundColor Yellow
        Write-Host 'Press Enter to stop. Nothing is then changed on it.'
        "$(Read-Host 'Name')" }
    $ctx.AskYes = { param([string]$Text) Write-Host ''; "$(Read-Host "$Text [y/N]")".Trim() -match '^(?i)y(es)?$' }
}
if ($ctx.Edition -eq 'community') {
    $ans = $ConnectToInvardia
    if (-not $ans -and $interactive) {
        Write-Host ''
        Write-Host 'Connect this install to Invardia: health reports + updates on request?' -ForegroundColor Cyan
        Write-Host '  Yes: Invardia gets this install''s health (numbers and states only - never a user, device, tag or name) and can' 
        Write-Host '  ask it to update now. No: it sends nothing but the nightly "which release" question. You can change it later.'
        $ans = if ("$(Read-Host 'Connect to Invardia? [y/N]')".Trim() -match '^(?i)y(es)?$') { 'yes' } else { '' }
    }
    if ($ans) { $ctx.ConnectInvardia = $ans }
}
# UPLINK-ENROL (2.1.92): the enrollment key goes to the update job as a job secret only (Get-EpsJobBodies); never printed
# 2.1.96 (review C L5): from a hidden prompt, a file or the environment when it is not given on the command line
# 2.1.117 PARAM-REASSIGN guard: the key read here is a local ($ekValue) - -EnrollmentKey carries a ValidatePattern, so a
# key of the wrong form written back into it threw PowerShell's own validation error before the message below
$ekValue = $EnrollmentKey
if (-not $ekValue) {
    $ekWhy = ''
    if ($EnrollmentKeyFile) { $ekValue = "$(Get-Content -LiteralPath $EnrollmentKeyFile -Raw)".Trim(); $ekWhy = 'the file' }
    elseif ("$env:EPS_ENROLLMENT_KEY".Trim()) { $ekValue = "$env:EPS_ENROLLMENT_KEY".Trim(); $ekWhy = 'EPS_ENROLLMENT_KEY' }
    elseif ($AskEnrollmentKey) { $ekValue = "$(Read-Host -Prompt 'Enrollment key from Invardia (ek-...)' -MaskInput)".Trim(); $ekWhy = 'the prompt' }
    if ($ekValue -and $ekValue -notmatch '^ek-[A-Za-z0-9_-]{43}$') { throw "the enrollment key from $ekWhy is not an Invardia enrollment key (ek- and 43 characters)" }
}
if ($ekValue) { $ctx.EnrollmentKey = $ekValue; Write-Host 'Enrollment key: handed to the install''s update job as a protected job secret - its first run claims the install key and removes it.' -ForegroundColor Cyan }

if (-not $StatePath) {
    $base = if ((Test-EpsCloudShell) -and (Test-Path (Join-Path $HOME 'clouddrive'))) { Join-Path $HOME 'clouddrive/invardia' } else { Join-Path $HOME 'invardia' }
    $StatePath = Join-Path $base "eps-$SubscriptionId"
}
$stateFile = Join-Path $StatePath 'state.json'
if ($netPlan.Private) { $ctx.Network = $netPlan; $ctx.Network.Notes = @(); $ctx.StatePath = $(if ($what) { '' } else { $StatePath }) }
$completed = @(); $ctx.Made = @()
if (Test-Path -LiteralPath $stateFile) {
    $st = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
    # OWN-RESOURCE-1 (2.1.139): the setup record - 'made' = what setup itself MADE in this resource group. A file from an older
    # setup has no such list and proves nothing: its finished Key Vault step may have used a vault it only found
    if ($st.resourceGroup -eq $rgName) {
        $ctx.Made = @(@($st.made) | Where-Object { "$_" })

    }
    if ($st.resourceGroup -eq $rgName -and $st.version -eq $version) { $completed = @($st.completed) ; if ($completed) { Write-Host "Resuming: $($completed.Count) step(s) already done ($stateFile)" -ForegroundColor Cyan } }
}
# DELIVERY-CONTRACT-1 rule 11 (2.1.148): the Key Vault of an install an older setup left without jobs
$ctx.AcceptOwnVault = $AcceptOwnVault; $ctx.VaultConfirmationTicket = $VaultConfirmationTicket
$ctx.ProveVaultFirst = $true   # 2.1.148: the Key Vault that is already there is proven BEFORE the first step - an unproven one stops setup with nothing made
if ($CheckVault) {
    $vf = try { Get-EpsInstallVaultFacts -Ctx $ctx } catch { Finish 2 "The Key Vault $($names.KeyVault) could not be read: $((("$($_.Exception.Message)") -split "`n")[0]). Nothing was changed." }
    $vp = Get-EpsOwnProof -Resource $vf.Vault -ExpectedId $vf.Id -InstallKey "$($names.Suffix)" -UsedBy $vf.UsedBy -Made @($ctx.Made) -UsedByUnread:([bool]$vf.Unread)
    if ($vp.Own) { Finish 0 "The Key Vault $($names.KeyVault) is proven to be this install's own: $($vp.Why). Nothing was changed." }
    $op = Get-EpsOldVaultProof -Ctx $ctx
    foreach ($l in @(Format-EpsOldVaultProof -Proof $op)) { Write-Host $l -ForegroundColor $(if ($l -like '  missing*') { 'Yellow' } else { 'Cyan' }) }
    if ($op.Ok) { Finish 0 "`nEvery point holds. Nothing was changed. To go on with the install, run setup with -AcceptOwnVault $($names.KeyVault)." }
    Finish 2 "`nThe Key Vault is not proven to be this install's own. Nothing was changed. Setup stops at this vault until every point holds."
}
# -Resume (as SI / PIM): only when an interrupted install of THIS version and resource group is there to continue
if ($Resume -and -not $completed.Count) { Write-Host "Nothing to resume: no interrupted install of $version in $rgName ($stateFile). Run the same command without -Resume to install." -ForegroundColor Red; exit 2 }
# the Invardia Support app's starting level (the database setup job writes it once, only when no level is there yet)
if ($SupportAppId) { $ctx.SupportSeed = @{ AppId = $SupportAppId.ToLowerInvariant(); Level = $SupportAccess } }   # review G: 'read' is seeded as 'read' (read only, never admin - SUPPORT-ACCESS-1)

Write-Host ''
Write-Host "Entra Policy Suite $version -> subscription $($subInfo.displayName) ($SubscriptionId), $rgName, $Location" -ForegroundColor Cyan
if ($unregistered) { Write-Host "Resource providers to register: $($unregistered -join ', ')" -ForegroundColor Yellow }
$print = { param($e) if (-not $Quiet) {
    $c = switch ($e.State) { 'ok' { 'Green' } 'failed' { 'Red' } 'waiting' { 'Yellow' } 'warning' { 'Yellow' } 'plan' { 'Gray' } 'skipped' { 'DarkGray' } default { 'Cyan' } }
    Write-Host ("  {0,-8} {1,-60} {2}" -f $e.State, $e.Step.Title, $e.Message) -ForegroundColor $c } }

# Installer rule 9 (framework §0): the region accepts new resources in THIS subscription - a validate, nothing is made
$rgExists = [bool]$(if ($rgOnly) { $true } else { Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$rgName" -ApiVersion '2021-04-01' -AllowNotFound })
$reg = Test-EpsRegionAccepts -SubscriptionId $SubscriptionId -ResourceGroup $rgName -Location $Location -SqlLocation $SqlLocation -TenantId $TenantId -ResourceGroupExists:$rgExists
if ($reg.Accepts -eq $false) {
    # Invardia's wording, word for word (framework §0 installer rule 9); the examples are regions that validate OK here
    $ok = @($script:EpsRegionAlternatives | Where-Object { $_ -ne $Location } | Where-Object { (Test-EpsRegionAccepts -SubscriptionId $SubscriptionId -ResourceGroup $rgName -Location $_ -TenantId $TenantId -ResourceGroupExists:$rgExists).Accepts -eq $true } | Select-Object -First 3)
    Finish 2 ("`nAzure does not accept new resources in $Location for this subscription (the region is not taking new customers). Choose another region, for example $(if ($ok.Count) { $ok -join ', ' } else { 'northeurope or swedencentral' })." + $(if ($rgExists) { "`nResource group $rgName is in ${Location}: use another resource group (-ResourceGroup) with the new -Location." }) + "`nNOTHING was created.")
}if ($null -eq $reg.Accepts) { Write-Host "Region $Location`: $($reg.Reason) - the install goes on." -ForegroundColor DarkYellow }
# INS-06 / INS-07 (2.0.99): your roles and the region's quotas, read BEFORE anything is made - every definite miss in one
# list (nothing made, also with -WhatIf); what cannot be read is said and the install goes on
$pf = Test-EpsInstallPreflight -Ctx $ctx -RgOnly $rgOnly -ResourceGroup $rgName
foreach ($x in @($pf.Notes)) { if ($x) { Write-Host "Note: $x" -ForegroundColor DarkYellow } }
if (@($pf.Missing).Count) { Finish 2 ("`nNot ready to install - NOTHING was created. Missing ($(@($pf.Missing).Count)):`n" + ((@($pf.Missing) | ForEach-Object { "  - $_" }) -join "`n") + "`nFix these and run the same command again.") }
# SQLADMIN-SUPPORT-NEVER-1 (2.1.147): the Invardia Support app never has access to the SQL admin group - checked before anything is made
try { Assert-EpsSupportNotSqlAdmin -Ctx $ctx } catch { Finish 2 "`n$($_.Exception.Message)" }
# Installer rule 8 (framework §0, a real install 2026-11-03): every prerequisite of the chosen network options, checked
# BEFORE anything is created - ALL missing ones in one list, and nothing made (also with -WhatIf, so the plan shows it)
if ($netPlan.Private) {
    $pre = @(Test-EpsNetworkPrerequisites -Ctx $ctx)
    # PRIVATE-NO-TLS-INSPECT-1 point 1 (2.1.121): per source subnet, the hosts to allow and leave out of TLS inspection + the
    # DNS needed - printed BEFORE anything is created (also with -WhatIf and when a prerequisite is missing)
    Write-Host ''; foreach ($tl in @(Get-EpsTlsExemptPlanLines -Ctx $ctx)) { Write-Host $tl -ForegroundColor Cyan }; Write-Host ''
    # 2.1.121 (reviewer D LOW): the network team must act here - a STOP of another team = exit 10 (framework code), not 2
    if ($pre.Count) { Finish $script:EpsStopExitCode ("`nNot ready for the private network install - NOTHING was created. Missing ($($pre.Count)):`n" + (($pre | ForEach-Object { "  - $_" }) -join "`n") + "`nFix these (your network team creates them) and run the same command again." + $(if ($ctx.Network.ZonesRgId) { "`nOr leave out -PrivateDnsZonesResourceGroupId and the install makes and links its own private DNS zones." })) }
    foreach ($w in @($ctx.Network.Warnings)) { if ($w) { Write-Host "WARNING - a task for your network team: $w" -ForegroundColor Yellow } }
    Write-Host "Private network: every prerequisite is there (network, subnets, hub, DNS zones)$(if (@($ctx.Network.Warnings).Count) { ' - except the tasks above, which the install does not need to go on' })." -ForegroundColor Green
}
if ($what) {
    # 2.1.148: a Key Vault that only the six points can prove - the plan shows them (reads only)
    try {
        $vf = Get-EpsInstallVaultFacts -Ctx $ctx
        if ((Get-EpsOwnProof -Resource $vf.Vault -ExpectedId $vf.Id -InstallKey "$($names.Suffix)" -UsedBy $vf.UsedBy -Made @($ctx.Made) -UsedByUnread:([bool]$vf.Unread)).Case -eq 'unused') { foreach ($l in @(Format-EpsOldVaultProof -Proof (Get-EpsOldVaultProof -Ctx $ctx))) { Write-Host $l -ForegroundColor $(if ($l -like '  missing*') { 'Yellow' } else { 'Cyan' }) } }
    } catch { Write-Host "Note: the Key Vault $($names.KeyVault) could not be read: $((("$($_.Exception.Message)") -split "`n")[0])" -ForegroundColor DarkYellow }
    [void](Invoke-EpsInstall -Ctx $ctx -WhatIf -Completed $completed -OnStep $print)
    if (-not $Quiet) { Write-Host "  plan     $(Invoke-EpsInstallMailSender -Ctx $ctx -ResourceGroup $rgName -Plan)" -ForegroundColor Gray }   # 2.1.110 MAIL-1
    Finish 0 "`nWhatIf: nothing was changed. Run again without -WhatIf to install."
}

if ($unregistered.Count) {
    # INSTALL-PROVIDERS-1 point 2: register, then WAIT until Registered (a line at least every minute, a time limit); an
    # account that may not register stops HERE - before any write - with the exact providers named
    $pw = Wait-EpsProvidersRegistered -SubscriptionId "$SubscriptionId" -Providers $unregistered -Log { param($l) Write-Host "  $l" }
    if (-not $pw.Ok) { Finish 2 "`nNOTHING was created: $($pw.Why)." }
}
New-Item -ItemType Directory -Force -Path $StatePath | Out-Null
$ctx.Done = @($completed)
# the setup log: who confirmed a found resource, and when (one JSON line each; kept after the install, unlike the state file)
$setupLog = Join-Path $StatePath 'setup-log.jsonl'
$ctx.OnConfirm = { param($Entry) Add-Content -LiteralPath $setupLog -Value ($Entry | ConvertTo-Json -Compress) -Encoding utf8 -ErrorAction Stop }.GetNewClosure()
$ctx.OnMade = { [ordered]@{ schema = 1; product = 'EntraPolicySuite'; version = $version; resourceGroup = $rgName; completed = @($ctx.Done); made = @($ctx.Made); updatedUtc = [datetime]::UtcNow.ToString('o') } | ConvertTo-Json | Set-Content -LiteralPath $stateFile -Encoding utf8 }.GetNewClosure()
$journal = { param($e) & $print $e
    & $script:EpsStepReport (ConvertTo-EpsInstallStepEvent -Event $e -InstallId $script:EpsReportInstallId)   # UPLINK-FIX
    Add-EpsSetupReportStep -Report $script:EpsSetupRun -Event $e
    if ($e.State -eq 'ok') { $ctx.Done = @($e.Completed); & $ctx.OnMade } }
# a run with a -StepReporter (the Invardia Support app) reports its steps itself, with its own token
if (-not $StepReporter) { $script:EpsSetupRun = Open-EpsSetupReport -Ctx $ctx }
try { [void](Invoke-EpsInstall -Ctx $ctx -Completed $completed -OnStep $journal) }
catch {
    $m = "$($_.Exception.Message)"
    # found live 2026-10-30: a new subscription may be refused a region ("not accepting new customers")
    $hint = if ($m -match '(?i)Microsoft.Sql/servers.*not accepting creation') { "`nAzure SQL does not take new servers in '$(if ($SqlLocation) { $SqlLocation } else { $Location })' now: run again with -SqlLocation <another region> (e.g. swedencentral) - the steps already done are kept." } elseif ($m -match '(?i)locationineligible|not accepting new customers|SkuNotAvailable|LocationNotAvailableForResourceType') { "`nAzure does not take new resources in '$Location' for this subscription: run again with another -Location (e.g. northeurope, swedencentral) - the steps already done are kept." } else { '' }
    if ($ctx.Network.Private -and -not $ctx.Network.HandoffPath -and (Test-Path -LiteralPath (Join-Path $StatePath 'network-hand-off.txt'))) { $ctx.Network.HandoffPath = Join-Path $StatePath 'network-hand-off.txt' }
    if ($ctx.Network.HandoffPath) { $hint += "`nThe network hand-off for your network team: $($ctx.Network.HandoffPath)$(if ($ctx.Network.HubVnetId) { " (it names the hub owner's command, values filled in)" })" }
    # IN-VNET-1 point 4: what the in-network jobs found blocked (source -> destination:port), once, at the end - unless the
    # step's own message already carries the list
    $bl = @(Format-EpsBlockedList -Blocked $ctx.Network.Blocked)
    if ($bl.Count -and -not $m.Contains($bl[0])) { $hint += "`n" + ($bl -join "`n") }
    # framework rule 14: waiting is not a failure - its own exit code (10, SCRIPT-PLUS-PREFILLED-COMMAND), its own words
    if ($m.StartsWith('EPS-WAITING: ')) { Finish $script:EpsStopExitCode "`nThe install is WAITING (nothing failed): $($m.Substring(13))$hint`nWhen that is done, run the same command again - it resumes here ($stateFile)." }
    # DEPLOY-REPORT-1 (b) (2.1.92): run through an Invardia Support session = its last line is the deploy report's command
    $rmSg = Remove-EpsSupportSubscriptionGrant   # SUPPORT-JIT-SUB-GRANT-1: removed (read back) before the report line names it
    $drl = Get-EpsSupportDeployReportLine -TenantId "$TenantId" -Result stopped -StartedUtc $script:EpsInstallStartUtc -EndedUtc ([datetime]::UtcNow) -ResourceGroup $rgName -Why $m -SupportGrants @($script:EpsSubGrantLines)
    Finish 1 "`n$(if ($m -like 'Setup stopped:*') { $m } else { "The install stopped: $m" })$hint`nFix the cause and run the same command again - it resumes ($stateFile).$(if ($rmSg) { "`n$rmSg" })$(if ($drl) { "`n$drl" })"
}
if ($ctx.Network.Private) {
    # written again at the end: it then shows the final state (a resumed run may have skipped the step)
    try { Invoke-EpsHandoffStep -Ctx $ctx } catch { Write-Warning "the network hand-off could not be written: $($_.Exception.Message)" }
    Write-Host "`n---- network hand-off ($($ctx.Network.HandoffPath)) ----" -ForegroundColor Cyan
    Write-Host $ctx.Network.HandoffText
    Write-Host "Proven from inside the network: $($ctx.Network.InsideCheck.How)" -ForegroundColor Cyan
    # IN-VNET-1 point 4: outbound destinations the in-network jobs could not reach (the install finished without them)
    foreach ($l in @(Format-EpsBlockedList -Blocked $ctx.Network.Blocked)) { Write-Host $l -ForegroundColor Yellow }
}
# finished: the journal is only for resuming a STOPPED install - kept, a re-run of the same version would skip every
# step (2.0.7 live 2026-11-01: a re-run to re-apply the grants did nothing)
Remove-Item -LiteralPath $stateFile -Force -ErrorAction SilentlyContinue
$url = if ($ctx.Web -and $ctx.Web.Url) { "`nThe web app: $($ctx.Web.Url) - sign in as $($person.Upn) (its first SuperAdmin); others need an assignment to the '$($names.WebAppRegistration)' enterprise application and a role on the Access page." } else { '' }
# the standard identity names (framework §12.11c): what this run renamed in place, read back
if ($ctx.Renamed -and $ctx.Renamed.Count) { Write-Host "`nChanged to the standard (each read back):" -ForegroundColor Cyan; foreach ($r in $ctx.Renamed) { Write-Host "  $r" } }
# SECAUDIT-1a: who owns the web app registration (the updater identity; the Support app never)
if ($ctx.OwnerLines -and @($ctx.OwnerLines).Count) { Write-Host "`nThe web app registration's owner:" -ForegroundColor Cyan; foreach ($r in $ctx.OwnerLines) { Write-Host "  $r" -ForegroundColor $(if ("$r" -like 'WARNING*') { 'Yellow' } else { 'Gray' }) } }
# 2.1.110 MAIL-1 (owner decision 70c8f69b): a new install's alert mail sender - its line goes into the final message (never fails the install)
$url += "`n$(Invoke-EpsInstallMailSender -Ctx $ctx -ResourceGroup $rgName)"
# SUPPORT-APP-DB-1 points 3 + 4 (2.1.122): the end-of-install read of the Invardia Support app's SQL rights (read only, nothing changed)
# 2.1.122 walk-through S4: ok goes into the final message; anything else is a WARNING line of its own (never inside the green text)
if ($ctx.SupportSqlProof) { if ("$($ctx.SupportSqlProof.State)" -eq 'ok') { $url += "`nInvardia Support app, SQL rights: $($ctx.SupportSqlProof.Text)" } else { Write-Warning "Invardia Support app, SQL rights: $($ctx.SupportSqlProof.Text)" } }
$rmSg = Remove-EpsSupportSubscriptionGrant   # SUPPORT-JIT-SUB-GRANT-1 pt 3: removed (read back) before the report line names it
if ($rmSg) { $url += "`n$rmSg" }
$drl = Get-EpsSupportDeployReportLine -TenantId "$TenantId" -Result succeeded -StartedUtc $script:EpsInstallStartUtc -EndedUtc ([datetime]::UtcNow) -ResourceGroup $rgName -SupportGrants @($script:EpsSubGrantLines)   # DEPLOY-REPORT-1 (b)
if ($drl) { $url += "`n$drl" }
Finish 0 "`nEntra Policy Suite $version is installed in $rgName. Every feature that changes your directory is off; switch one on in the settings, preview, then go live.$url"
} finally {
    if ($script:EpsSetupRun) { $rp = $script:EpsSetupRun; $script:EpsSetupRun = $null; [void](Send-EpsSetupReport -Report $rp -Result 'failed') }   # stopped by hand (Ctrl+C) or by an error outside the steps
    # SUPPORT-JIT-SUB-GRANT-1 (2.1.138): whatever ended this run; Finish and the two report lines above have removed it already (then nothing here)
    if ($script:EpsSubGrant) { $rmLast = Remove-EpsSupportSubscriptionGrant; if ($rmLast) { Write-Host $rmLast -ForegroundColor Yellow } }
}
