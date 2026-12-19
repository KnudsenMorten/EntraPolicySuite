# Install Entra Policy Suite

Entra Policy Suite runs in your own Azure subscription, in one resource group. Two lines in PowerShell 7 or Azure Cloud Shell install it. The install uses REST calls only - no PowerShell modules, no Azure CLI - and you sign in in your browser. Tagging only previews until you switch it to Apply, so no tag is written until you say so. The tamper monitor is on and puts back a tag that something else changed after Entra Policy Suite wrote it; before you apply tags it has nothing to put back. On from the start: a nightly backup of your Conditional Access policies, named locations and authentication strengths (kept: the newest 30 nightly backups by default, and the backups taken before a change or with Back up now for 30 days by default (one setting); a pinned backup until you unpin it), a monthly read of the policy options from Microsoft Graph - both only read your tenant - and the nightly update check, which installs the release approved for your ring. On installations with a key from Invardia (Pro, trial, and Community installations that said yes to Invardia), a job asks invardia.com every 15 minutes for a newer Microsoft base image for the version you run and installs it at once. The Invardia support link is on as well, but nothing is sent until Invardia has issued your install's key.

## Before you start

You need these rights for the install. The person who runs it signs in once in the browser.

| Right | Why |
|---|---|
| Owner on the subscription | Creates the resource group, the resources and the role assignments of Entra Policy Suite's own identities |
| Global Administrator or Privileged Role Administrator | Gives the engine identity its Microsoft Graph and Exchange Online application permissions, and creates the app registration people sign in to the web app with (with admin consent) |

You also need:

- PowerShell 7.2 or later on Windows, macOS or Linux, or Azure Cloud Shell.
- Entra ID P1 in the tenant for the sign-in activity and audit log that the identity report and the tamper monitor read. Counting users who are eligible for or active in a role group through Privileged Identity Management for Groups needs Entra ID P2 (or Microsoft Entra ID Governance).
- For AD-synced users: a domain-joined Windows Server for the hybrid worker (an Azure VM or an Azure Arc-enabled server). See [Hybrid worker](hybrid-worker).

**Cost (estimate, list prices).** An Azure SQL database (Standard S1, 250 GB), a container registry (Basic), Container Apps jobs and the web app (it scales to zero), a Log Analytics workspace, a storage account for the job queues and a Key Vault (Standard). The cost does not grow with the number of rules.

## 1. See the plan first

The install is two lines: line 1 downloads the launcher, line 2 runs it. The launcher downloads the Entra Policy Suite 2 release approved for your ring, checks that Invardia signed it, its size and its SHA-256, and runs the installer.

**Community** (from GitHub):

```powershell
Invoke-WebRequest https://github.com/KnudsenMorten/EntraPolicySuite/releases/latest/download/Start-EpsInstall.ps1 -OutFile Start-EpsInstall.ps1
./Start-EpsInstall.ps1 -TenantId <tenant id> -SubscriptionId <subscription id>
```

**Pro** (from [invardia.com/support/eps](https://invardia.com/support/eps/)):

```powershell
Invoke-WebRequest https://invardia.com/support/eps/Start-EpsInstall.ps1 -OutFile Start-EpsInstall.ps1
./Start-EpsInstall.ps1 -TenantId <tenant id> -SubscriptionId <subscription id>
```

The Pro line is the same for Pro and the 60-day trial: the trial is a license, not another install. For the trial, add
`-Edition Trial` at the end of line 2 - see [Start a 60-day trial](trial). The Pro launcher
asks you to sign in to the tenant you install into and takes the Pro package from Invardia, signed by Invardia and
checked before anything runs. After the install the product asks Invardia for its license by itself and shows it on
Administration > License; you never paste or upload a license. Pro and the 60-day trial are ordered at invardia.com.
A license that cannot be installed (for example one Invardia must issue again) is named at the top of Administration > License;
the installation keeps the edition it had, and the next update run asks Invardia again.

To see the plan first, add `-WhatIf` at the end of line 2: it shows every step the installer would take. Nothing is created in Azure.

| Parameter | Default | What it is |
|---|---|---|
| `-TenantId` | (required) | Your Entra tenant id |
| `-SubscriptionId` | (required) | The subscription to install in |
| `-Location` | westeurope | The Azure region |
| `-ResourceGroup` | (the product's default name) | The resource group to install into |
| `-Edition` | what the downloaded copy installs (GitHub: Community; invardia.com: Pro) | Community, Trial or Pro. Trial installs the 60-day trial of Pro the same way as Pro; the license arrives by itself. A re-run keeps the edition the install has. See [Start a 60-day trial](trial). |
| `-Version` | the release of your ring | Only the release approved for your ring installs; another version is refused. Leave it out - the installation updates by itself from then on. |
| `-StatePath` | `~/invardia/eps-<subscription>` (in Cloud Shell under `~/clouddrive`) | The install journal a stopped install resumes from, and the network hand-off |
| `-Resume` | off | Continue an interrupted install with the same values; finished steps are skipped |
| `-SqlLocation` | the install's region | The Azure SQL server's region, when Azure SQL does not take new servers in the install's region |
| `-SqlAdminGroupId`, `-SqlAdminGroupName` | the product's SQL admin group (the one this install made before, else created; its name is in the naming table below) | Your own Entra security group as the Azure SQL server's admin. Either way the database setup job's identity is added to it; you need no database right. An existing server keeps its admin. Your Support app for Invardia must never have access to this group: when it is a member or an owner, setup stops before it changes anything and names the group. Remove the app from the group, then run setup again. |
| `-ReplaceSqlAdminGroup` | off | Replaces a SQL admin group that is not role-assignable with a new role-assignable one (the old one is kept as `<name>-old`); the admin moves after 24 hours, on a second run. The members are copied, but never your Support app for Invardia |
| `-RenameJobs` | off | On an install made before 2.0.55: moves the scheduler and update jobs to the standard names, each proven with one run first |
| `-UpdateRing` | 3 for a new install; a re-run keeps the install's ring | The update ring set in the install (0-3; `-Ring` is the older name and still works). An install with an install key normally takes its updates on the ring Invardia has on record for it, and uses this one when Invardia cannot be reached or has no ring on record. When Invardia answers an update check with busy, the check waits for the next scheduled check and does not use this ring. An install without an install key always uses this one. |
| `-ExcludeGraphRole` | none | A Microsoft Graph permission your approver did not approve (the script names the ones that can be left out): the install does not grant it, and the feature that needs it reports its data as unavailable |
| `-SupportAppId`, `-SupportAccess` | none, troubleshoot | Your Support app for Invardia, by its client id, and its starting level: none, troubleshoot or setup. At none, an installation that reads its support level from Invardia (it has its install key) removes the queues the app sends support read requests to, and checks that they are gone. When you raise the level again, the update job makes the support read queue again; the queue of the earlier support read job is not made again. If the new queue needs a one-time grant, the update reports it: run the install again. At level Setup, an open support session or an active support ticket makes the Support app database admin. Entra Policy Suite closes this access after 8 hours at the latest. While a ticket is active, it opens the access again by itself, after a pause. A ticket is active until 24 hours after its last change; a message from Invardia counts too. The Support app is optional and does not exist until you create it. Ask Invardia what it can do at each level before you do. Without `-SupportAppId` nothing is granted to it. |
| `-CheckVault` | off | Only checks whether the installation's Key Vault can be proven to be its own, and prints the proof point by point. Nothing is created or changed. Exit code 0: proven, or every point holds. Exit code 2: a point is missing or could not be read. |
| `-AcceptOwnVault` | none | Only for an installation that stopped before its first job and was started by a setup before 2.1.139: the name of its Key Vault. See "Running it again" below. |
| `-VaultConfirmationTicket` | none | Only with the two above, when Azure can no longer say who made the Key Vault: the number of the ticket that holds the written confirmation Invardia accepted. It is written to the setup log. |
| `-Quiet` | off | Prints less while installing and asks nothing. When setup finds a resource under its own name that it cannot prove it made, it then stops without changing it; without `-Quiet` you can confirm that resource by typing its name. |

**A private network** (`-PrivateNetwork`): everything runs in your virtual network. The machine that runs the install does not need to be inside your network: it only talks to Azure Resource Manager, Microsoft Entra and Microsoft Graph (Azure Cloud Shell works). The network parameters:

| Parameter | Default | What it is |
|---|---|---|
| `-PrivateNetwork` | off | No public address; Azure SQL, Key Vault, the job queues and the registry (Premium) are created with public access off and reached through private endpoints |
| `-VnetId` | (the install makes its own network) | Your existing network in the same region (Network Contributor on it) |
| `-VnetAddressPrefix`, `-VnetName` | `10.230.0.0/24`, the product's network name | The network the install makes (at least a /25) |
| `-AppsSubnetName`, `-AppsSubnetPrefix` | the product's apps subnet name, the first /26 | The Container Apps environment's subnet (at least a /27, delegated to Microsoft.App/environments) |
| `-EndpointsSubnetName`, `-EndpointsSubnetPrefix` | the product's endpoints subnet name, the second /26 | The private endpoints' and the registry build pool's subnet |
| `-PrivateDnsZonesResourceGroupId` | (zones made in the install's resource group) | The resource group of your central private DNS zones. No zone is made, changed or linked there. The private endpoints of the install add their own address records to your zones when your sign-in may write there; otherwise the records are on the list for your network team. |
| `-HubVnetId` | none | Your hub network: makes the hand-off list exact and names the hub owner's command with your values filled in: the script `Initialize-EpsHubNetwork.ps1` from invardia.com, the same file for every installation (without `-Apply` it shows its plan; with `-Apply` it makes the hub side of the peering and links the install's zones to the hub). Nothing is written in the hub by default. |
| `-PeerToHub`, `-LinkZonesToHub` | off | Peer with the hub in both directions, link the zones to the hub - only when your rights allow it, checked first. A peering to your hub that already exists under another name is recognised: the network hand-off list shows it as done and no second peering is made. |
| `-InternalRanges`, `-FirewallIp` | none | Your internal ranges that reach the web app through your hub firewall, and the firewall's address for the return route |
| `-WebAppAccess` | external (a private install: internal) | Whether the web app is reached from the internet behind the sign-in, or from your network only |
| `-ConfirmedFromInside` | off | Only when the inside check job could not run: you checked the web app from inside your network yourself |

The default names of the network and its subnets are in the naming table below.

**How a private install runs.** Every step that needs your network runs inside it, as a one-time job in the install's own Container Apps environment. The install starts each job and reads its result through Azure Resource Manager, then deletes the job. Nothing is opened to the internet, and the machine that runs the install never looks up a private name or connects to SQL.

| Step | Where it runs |
|---|---|
| Network, subnets, private DNS zones, private endpoints, the Container Apps environment and its DNS zone | Azure Resource Manager |
| DNS check: every private name resolves to its private endpoint and answers on its port; the outbound hosts answer | A one-time job inside your network. Its image (the same Microsoft base image as the product image) is first copied into the install's own registry by Azure, and the job pulls it from there through the registry's private endpoint, so nothing inside your network pulls from the internet |
| The product image | The registry's build pool inside your network |
| Database setup: schema, roles, grants, users | The database setup job inside your network |
| Jobs, permissions, web app, the scheduler's first run | Azure Resource Manager and Microsoft Graph |
| Inside check: private DNS, the web app, every job queue, and an HTTPS connection to each public host below | A one-time job inside your network |
| Lockdown: public access read back as off | Azure Resource Manager |

When a name does not resolve to its private endpoint inside your network yet, the install waits (exit code 10) and prints the DNS records your hub needs. Run the same command again afterwards, on the same computer and as the same user.

**Running it again.** A private install continues from the first step that is not done. A private endpoint, the environment or its DNS zone that Azure already shows complete is skipped, and an image already built for this version is not built again. Nothing that exists is created again or deleted. A newer version of the installer continues too. Until the installation has its first jobs, run it again on the same computer and as the same user: setup keeps a record there of what it made. Without that record setup cannot prove that the Key Vault is its own, and it stops before it changes anything. From the first jobs on, any computer works.

**A Key Vault without a record.** A setup before 2.1.139 kept no such record. If that installation stopped before its first job, setup checks six points and prints each one:

1. The vault's name is the one this installation calculates, in its own resource group.
2. The vault carries Entra Policy Suite's mark, for this installation.
3. An approved private endpoint in the same resource group, with the same mark, points to the vault. A public installation has none, so setup stops there.
4. Azure names who made the vault: you, or your Support app for Invardia. When Azure can no longer say it, ask Invardia. A written confirmation from your contact on record, accepted by Invardia, has a ticket number for `-VaultConfirmationTicket`.
5. Everything the vault holds has a name that setup gave. Only names are read, never a value.
6. You say yes yourself. Setup never takes the vault by itself: run the same command again with `-AcceptOwnVault` and the vault's name.

One point that is missing or cannot be read stops setup, and nothing is changed. Your yes is written to the setup log with your name and the time, and you are asked only once. The network rules you put on the vault stay. The check needs no right beyond the ones the installation already asks for. To see only the check, add `-CheckVault`.

**Blocked by your network.** When a job inside your network cannot reach a destination (your firewall, a network security group or a route blocks it), the install collects it and prints one list at the end, `Blocked by the network: ...`. Each line names the source (the subnet, its range, its way out, and the job's address when known), the destination host and the port. A public name that your network's DNS servers cannot resolve is listed apart, as `DNS cannot resolve <host> via <servers>`. If the check job cannot pull its image from the install's own registry, the install says so: that points at the registry's private endpoint or its private DNS, not at internet access. Give the list to your network admin, then run the same command again. The list is also written to the network hand-off file.

**Firewall and TLS inspection.** When your network sends its traffic to the internet through a firewall, give your network admin these two points before you install. A private install also prints them first, before anything is created (also with `-WhatIf`), per source subnet: the Container Apps subnet and the endpoints (build) subnet, each with the hosts to allow and leave out of TLS inspection, then the DNS it needs. From the endpoints (build) subnet the registry's build pool also needs your registry `<registry>.azurecr.io` and its data endpoint, `api.nuget.org`, and the Azure service tags AzureKeyVault, Storage, EventHub, AzureActiveDirectory and AzureMonitor on TCP 443 and 12000. The image build also takes the operating system's security updates from `archive.ubuntu.com` and `security.ubuntu.com` on TCP 80 (HTTP), from the endpoints (build) subnet.

- **Outbound HTTPS, not inspected.** Allow outbound TCP 443 from the Container Apps subnet and from the endpoints (build) subnet to `login.microsoftonline.com`, `management.azure.com`, `graph.microsoft.com`, `outlook.office365.com`, `mcr.microsoft.com`, `*.data.mcr.microsoft.com` and `invardia.com`, and leave these hosts out of TLS (SSL) inspection: no decrypt. Azure checks the product's images from inside your Container Apps environment, and a firewall that decrypts that connection makes Azure refuse the job or the web app (the error ends with `Get "https://mcr.microsoft.com/v2/": EOF`, or names an `x509` certificate error). When the install sees this, it says so and names the host: "Your firewall breaks or inspects HTTPS to ... Allow TCP 443 ... and exclude them from TLS inspection".
- **Optional hosts.** `ghcr.io` and `pkg-containers.githubusercontent.com`, TCP 443, from the Container Apps subnet only. About once an hour the image update job checks, without signing in and without sending anything about your installation, whether it can reach Invardia's public image on GitHub: `ghcr.io` is GitHub's image registry, and `pkg-containers.githubusercontent.com` is where it serves its files from. You can leave both blocked: updates still work.
- **DNS.** The private names must resolve to their private endpoints. Forward the `privatelink.*` zones and `<region>.azurecontainerapps.io` to Azure DNS (`168.63.129.16`) from DNS servers that run inside Azure, or, from DNS servers on-premises, to the inbound endpoint of an Azure DNS Private Resolver.

**Your own root certificates (optional, for TLS inspection).** If your firewall inspects TLS and you want Entra Policy Suite's own calls (Microsoft Graph, Azure Resource Manager, Exchange, invardia.com) to go through that inspection, Entra Policy Suite can also trust your own certificate authorities. It is off by default and opt-in. Invardia sets it up with you, with the script [`Set-EpsCustomerTrustCa.ps1`](https://invardia.com/support/eps/Set-EpsCustomerTrustCa.ps1) (`-WhatIf` first). The certificates are kept outside the product image, in the install's own Key Vault, and mounted into every job and the web app, so every update keeps them. The web app gets them as its own setting holding the same public certificates, so its identity never needs a Key Vault right.

- **What you give:** a PEM file with your root and intermediate CA certificates. Public certificates only: the script refuses a private key, a certificate that is not a CA, an expired one, a repeated one, and more than 10. It also refuses a weak key - the minimum is RSA 2048 bits or EC 256 bits - and a certificate signed with MD5 or SHA-1 (SHA-1 is accepted only on a self-signed root). One exception: your own self-signed root certificate with an RSA key of 1024 to 2047 bits is accepted, on your company's responsibility, with a warning on the Settings card; 2048 bits or more is recommended, and some connections may still refuse a key under 2048 bits.
- **What you see:** the Settings page shows the card "Customer CA certificate (firewall TLS inspection)": on or off, and each certificate's subject, SHA-256 thumbprint and expiry. Nothing in the app changes it. Home and the alert mails warn 30, 14 and 7 days before a certificate expires, and when it has expired. Invardia sees the same (never the certificates themselves) and contacts you in time.
- **What it does not cover:** Azure's own platform traffic stays on your firewall's no-decrypt list: image pulls (`mcr.microsoft.com`, `*.data.mcr.microsoft.com`, your registry `<registry>.azurecr.io` and its data endpoint), the registry's build pool (including `api.nuget.org`, and its service tags AzureKeyVault, Storage, EventHub, AzureActiveDirectory and AzureMonitor on 443 and 12000) and Entra sign-in (`login.microsoftonline.com`). A hybrid worker uses its Windows server's own certificate store: add your CA there yourself.
- **To turn it off:** Invardia runs the script with `-Remove`. It takes the certificate off every app and job, then switches the item off in the install's own Key Vault (disabled, never deleted). Setting it up again writes the new certificates as a new version and switches it back on. If an earlier version deleted the item, setup stops and says how an admin of your Azure subscription recovers it from the Key Vault's list of deleted items; then run the script again. For a private Key Vault, that admin needs access from inside the install's network.

## 2. Install

Run the two lines as shown (without `-WhatIf`). Each step prints `ok`, `skipped` (already there) or `failed`. If a step fails, fix the cause and run the same command again: the steps already done are kept and the install continues where it stopped.

The installer creates:

| What | Why |
|---|---|
| Five managed identities: the engine (it also runs the schedule check), the web app, the database setup job, the update job and the support read job | Each part signs in as its own identity, with only its own rights. No identity has a client secret or a certificate. A hybrid worker, when you install one, signs in as its own identity too. |
| An Azure SQL database (Microsoft Entra authentication only) | Every rule, setting, run, tag change, snapshot and audit row |
| A container registry, with the Entra Policy Suite image built inside it | The jobs and the web app run this image |
| A Container Apps environment with the jobs and the web app | The engine check, woken when work waits and on a timer (every 5 minutes for the directory check, otherwise every 15 minutes); one job per feature, each started from its own queue |
| A storage account with one queue per job and one container for the web app's sign-in sessions (no shared keys) | The scheduler asks for a run by a message on the job's queue; Microsoft's built-in Container Apps sign-in keeps each person's sign-in session in that one container |
| A Log Analytics workspace | The container logs |
| A Key Vault (Standard, soft delete, purge protection) | The Key Vault holds the connection key for the Invardia support link, when Invardia has issued one (the update job writes it; the engine and the database setup job read it, and the update job reads it with the engine identity it also carries); the license of a Pro install (the update job writes it and reads it with the engine identity); and, only when you set them up, a mail server or Git credential you keep there yourself (you give the engine read on that one item). The web app holds no Key Vault right. |
| An app registration named "Entra Policy Suite" for the web app sign-in, with no secret and no certificate | Microsoft's built-in Container Apps sign-in stands in front of the web app: a browser without a sign-in goes to the Microsoft sign-in page, anything else is refused. People sign in with Microsoft Entra ID, the sign-in always lets them choose the account, and only users you assign can sign in. The web app still checks each person's sign-in itself. |

It grants:

| Identity | Permission | Why |
|---|---|---|
| Engine | Microsoft Graph application: `User.Read.All`, `Device.Read.All` (read only, always); `User.ReadWrite.All` granted at a new install, because the tamper monitor's automatic restore is on there (an older install: when user tagging in Apply mode, that restore or the stale identity clean-up's disable action needs it), `Device.ReadWrite.All` when device tagging runs in Apply mode (turning a feature off keeps the right - nothing is removed by itself) | Reads users and devices; writes the tags |
| Engine | Microsoft Graph application: `Policy.ReadWrite.ConditionalAccess` | Writes a Conditional Access policy only when a SuperAdmin asks for it, after seeing what changes: deploys a template, saves an edit or a copy, moves a policy to another stage, promotes or rolls back a new version, puts a policy back from a backup, and deletes policies that are off |
| Engine | Sign-in method settings (Microsoft Graph Policy.ReadWrite.AuthenticationMethod) | Not granted by the install. A change to sign-in method settings (Registration and the passkey strengths) waits on Pending changes for a write grant for that one change. **Record the sign-in methods write grant** there shows the command that gives the engine the right (`Grant-EpsEnginePermissions.ps1`, run by a Global Administrator or Privileged Role Administrator) and the one that takes it away after the change. An installation made before version 2.1.156 that has had the right ever since keeps it: Pending changes then says that it is held from before, and the window asks for no command. See [A right for one change](rights-for-one-change) |
| Engine | Temporary Access Passes and Intune (Microsoft Graph UserAuthMethod-TAP.ReadWrite.All, DeviceManagementConfiguration.ReadWrite.All, DeviceManagementScripts.ReadWrite.All, DeviceManagementServiceConfig.ReadWrite.All, DeviceManagementApps.ReadWrite.All) | Not granted by the install. Each is given for one change only, in the same way: the window on Pending changes shows the command that gives it and the one that takes it away. DeviceManagementScripts.ReadWrite.All (remediations, shell scripts and custom attribute scripts) is recorded for at most 60 minutes. A right that is still there without a valid grant is shown on Pending changes and on Home until it is taken away. See [A right for one change](rights-for-one-change) and [Temporary Access Passes](temporary-access-pass) |
| Engine | Microsoft Graph application: `Group.ReadWrite.All`, `AdministrativeUnit.ReadWrite.All` | Creates the groups the Conditional Access policies use, sets a dynamic pilot group's rule for the policy's stage, changes pilot and exclude group members, and makes the administrative units, when a SuperAdmin approves the change; creates and changes targeting groups when a person with a role on that package asks for it; and, only after a SuperAdmin switches on EPS fills groups, writes the members of targeting groups on a schedule |
| Engine | Microsoft Graph application (read only): `GroupMember.Read.All`, `Organization.Read.All`, `AuditLog.Read.All`, `Policy.Read.All`, `RoleManagement.Read.Directory`, `DeviceManagementManagedDevices.Read.All`, `Application.Read.All`, `UserAuthenticationMethod.Read.All`, `PrivilegedEligibilitySchedule.Read.AzureADGroup`, `PrivilegedAssignmentSchedule.Read.AzureADGroup`, `DeviceManagementConfiguration.Read.All`, `DeviceManagementApps.Read.All`, `DeviceManagementServiceConfig.Read.All`, `DeviceManagementScripts.Read.All` | Group membership and licenses for the rules, sign-in activity and audit log for the identity report and the tamper monitor, Intune devices for the identity report, Conditional Access policies and application names for the Conditional Access page, each user's sign-in methods (the per-user sign-in methods job), who is eligible for or active in a role group through Privileged Identity Management for Groups (counted as admins in the identity report), and the Intune policies, profiles, scripts, apps, enrollment settings and assignment filters with their assignments for the Targeting pages (read only) |
| Engine | Exchange Online `Exchange.ManageAsApp` and the Exchange Recipient Administrator role, only while the identity report (on by default), user tagging in Apply mode or a rule with a mailbox condition is on | Reads mailbox types for the rules and the identity report (shared mailbox, room mailbox), and writes the tag of a mail-enabled user when Microsoft Graph cannot. A new install grants both, because the identity report is on by default (user tagging starts in Preview, which writes nothing and needs neither). On an older install, when you switch on one of these features, run the install again (or `Grant-EpsEnginePermissions.ps1 -Exchange`). When none of them is on any more, the rights are kept: Entra Policy Suite never removes a right by itself (take them away with `Grant-EpsEnginePermissions.ps1 -Exchange -Remove`). |
| Engine | Exchange Online application `Mail.Send`, limited to the sender mailbox only, when alert mail is sent from a mailbox of yours | Alert and report mail (set up once by an Exchange admin with `Initialize-EpsMailSender.ps1`) |
| Engine | Message sender, processor and reader on the job queues | The schedule check asks for a run; a job takes its own run request |
| Engine | Pull from the container registry; Reader on the web app; read the key of the Invardia support link in the Key Vault | Runs the image; reports the web app's version in the heartbeat; signs the Invardia support link with the install's key |
| Engine | Monitoring Metrics Publisher on one data collection rule, Log Analytics Reader on one workspace - only after you ran `Initialize-EpsLogAnalytics.ps1` | Sends the identity report's rows to your Log Analytics and checks they landed |
| Web app | Its own database role; pull from the container registry; send on the wake-up queue only; read and write the one sign-in session container; a federated credential on its app registration | It reads and stages, wakes the engine right after a request instead of waiting up to 5 minutes, and signs people in with no stored password or key: its own identity is the sign-in registration's credential. It holds no Key Vault, Microsoft Graph or Exchange right. |
| Database setup job | Member of the Azure SQL server's Entra admin group; pull from the container registry; read the key of the Invardia support link | Creates the schema and every database role, so no person needs a database right by default; reads Invardia's support consent state |
| Support read job | Its own database role; processor and reader on its own queue; pull from the container registry | Runs a named read that Invardia's support asked for and you allowed, sends the answer to Invardia, and records the read in your installation |
| Updater | Contributor on the resource group; pull from the container registry; a read-only database role for one value: whether the Invardia support link is on or off | Installs an approved release: builds the image in your registry and moves the jobs and the web app to it. On installations with the image update job (Pro, trial, and Community installations that said yes to Invardia) the database role lets that job read whether the Invardia support link is on: it reports its state to Invardia only then |
| Hybrid worker | Its own database role (only when a hybrid worker is installed) | Takes its Active Directory work and reports back |
| Updater | Microsoft Graph application: `GroupMember.Read.All` and `Application.Read.All` (both read only); the owner of the web app's sign-in registration | On every run the update job checks, read only, that the database setup identity is still a member of the SQL admin group, and reports it when not - it never adds or renews that membership. It also owns the web app's sign-in registration and keeps that registration's own settings (its address, sign-in addresses, the web identity's credential) as they should be - no other app |

Did your approver not approve a permission? Many can be left out: run the install with `-ExcludeGraphRole <permission>`; the script accepts only the ones that can. The feature that needs it then reports its data as unavailable instead of failing.

The database has one role per part (engine, schedule check, web app, support read job, hybrid worker), each with grants on the tables it uses. None of these parts is a database owner, reader or writer of everything. Only the database setup job is the server's admin, through the admin group, because it creates the schema and the roles.

## 3. Name the first SuperAdmin

You are the web app's first SuperAdmin after the install. A SuperAdmin grants access to other people on the People & roles page (**Administration > People & roles**). If no SuperAdmin is left, `Set-EpsWebAccess.ps1` from the release names one through the install's database setup job (you need the right to start a job in the resource group, no database right). The user and a reason are required; the job names a SuperAdmin only when there is none, and the change is written to the audit trail. Admin and Reader are given on the Access page.

```powershell
./Set-EpsWebAccess.ps1 -TenantId <tenant id> -SubscriptionId <subscription id> -UserPrincipalName admin@contoso.test -Reason 'first SuperAdmin after the install' -WhatIf
```

See [Access and audit](access-and-audit).

## 4. Set up the alert mail

Alerts (for example a change to a watched tag that the engine did not make) are sent from a shared mailbox. `Initialize-EpsMailSender.ps1` creates the shared mailbox (no license), lets the engine identity send as that one mailbox only, and stores the sender and the recipients. Run it as an Exchange Administrator:

```powershell
./Initialize-EpsMailSender.ps1 -TenantId <tenant id> -SubscriptionId <subscription id> -Sender eps-alerts@contoso.test -Recipients soc@contoso.test -WhatIf
```

Run it again without `-WhatIf` to make the change. The engine never gets a tenant-wide right to send mail.

## Scripts you run

Every script below is one file from the release (or from invardia.com/support/eps), signs you in in your browser, needs no PowerShell module, and shows its plan with `-WhatIf` first. Each has its own page with its parameters, the rights it needs and how to undo it.

| Script | What it does |
|---|---|
| `Start-EpsInstall.ps1` | Downloads the release, checks it, and runs the installer |
| `Set-EpsWebAccess.ps1` | Names a SuperAdmin when there is none |
| `Initialize-EpsMailSender.ps1` | Creates the shared mailbox the alerts are sent from, and lets the engine send as that mailbox only |
| `Initialize-EpsLogAnalytics.ps1` | Sets up sending the identity report to your Log Analytics workspace |
| `Deploy-EpsAzureMonitorAlerts.ps1` | Deploys Azure Monitor alert rules in your Azure that keep working even when the product does not |
| `Enable-EpsUserTagging.ps1` | Grants the one right writing to users needs: `User.ReadWrite.All` |
| `Enable-EpsDeviceTagging.ps1` | Grants the one right device tagging needs: `Device.ReadWrite.All` |
| `Enable-EpsExchangeAccess.ps1` | Grants the Exchange rights: `Exchange.ManageAsApp` and the Exchange Recipient Administrator role |
| `Grant-EpsEnginePermissions.ps1` | Grants the engine any Microsoft Graph or Exchange right it is missing, or takes one away with `-Remove` |
| `Grant-EpsUpdaterPermissions.ps1` | Grants the update job any Microsoft Graph right it is missing, or takes one away with `-Remove` |
| `Set-EpsApiAuth.ps1` | The API for applications is switched off in this release; the script changes nothing |
| `Import-EpsV1Data.ps1` | Shows what the rules and settings of the older Entra Policy Suite scripts become; writes nothing |
| `Initialize-EpsHybridWorkerAd.ps1`, `Grant-EpsHybridWorkerAccess.ps1`, `Install-EpsHybridWorker.ps1` | The hybrid worker - see [Hybrid worker](hybrid-worker) |

Every grant is read back. Entra Policy Suite never removes a right by itself.

## 5. Install the hybrid worker

Only needed when you have AD-synced users. See [Hybrid worker](hybrid-worker).

## 6. Bring your rules

- Create your tag types and rules. See [Tag types and conditions](tag-types-and-conditions) and [Rules](rules).
- Did you use the older Entra Policy Suite scripts? See [Import from the older scripts](move-from-v1).

## 7. Switch the features on

Open the web app (its address is printed at the end of the install). **Get Started**, the first item in the menu, takes you through eight steps with the real fields: access, the tenant check, the break-glass accounts, the alert mail, the Conditional Access policy for this app, who fills the groups, names, and the modules you want. Each module then has its own **Set up**. The menu item shows how many steps are still open. See [What Entra Policy Suite does](overview).

1. **User tagging** and **Device tagging**: in **Tagging > Rules**, **Set up**, step **Tagging mode** (or on **Settings**), choose **Preview** for users and for devices. A preview run computes every change and writes none.
2. Check the preview on the **Tag changes** page, then press **Write tags ...** for a test scope on the **Jobs** page.
3. When the result is right, choose **Live** (on **Settings**: the mode **Apply**).
4. **Identity report** (the Get Started step **Modules**) and **Tamper monitor** (**Settings > Tamper monitor**): switch them on.

See [Jobs and runs](jobs-and-runs) and [Settings](settings).

## Names in your Azure and Entra ID

The rest of this documentation names each part by its role. This is the one place with the names you see in your
Azure resource group and in Entra ID. `<t>` is a short code the install derives from your install.

<!-- naming-table -->
| Role | Standard name | Earlier name (installs before 2.0.55) | Identity |
|---|---|---|---|
| Engine job (the engine check's timer: every 5 minutes for the directory check, otherwise every 15 minutes) | `caj-eps-engine` | `caj-eps-tick` | `id-eps-engine` |
| Work jobs (tagging, tamper monitor, CA analyzer, identity report, per-user sign-in methods, the wake-up check, configuration, the Invardia support link, named locations, backup, CA options, the targeting read, membership, switch and reports) | `caj-eps-usertag`, `caj-eps-devicetag`, `caj-eps-tamper`, `caj-eps-caanalyzer`, `caj-eps-idreport`, `caj-eps-signinmethods`, `caj-eps-wake`, `caj-eps-config`, `caj-eps-uplink`, `caj-eps-namedloc`, `caj-eps-backup`, `caj-eps-caoptions`, `caj-eps-tgtsync`, `caj-eps-tgtmember`, `caj-eps-tgtswitch`, `caj-eps-tgtreports` | | `id-eps-engine` |
| Update job | `caj-eps-updater` | `caj-eps-update` | `id-eps-updater` |
| Image update job (Pro, trial, and Community installs that said yes to Invardia; checks every 15 minutes for a newer Microsoft base image Invardia signed for your update ring, on the version you run) | `caj-eps-image-patch` | | `id-eps-updater` (it runs as this identity); `id-eps-engine` only to read the install key through a Key Vault reference, no other use |
| Database job and support access check | `caj-eps-dbinit`, `caj-eps-support` | | `id-eps-dbinit` |
| Support query job | `caj-eps-support-query` | | `id-eps-support-read` |
| Support read job (older installs, until the update replaces it) | `caj-eps-supportread` | | `id-eps-support` |
| Web app | `ca-eps-web` | | `id-eps-web` |
| Hybrid worker (a user-assigned identity, when you give one) | - | | `id-eps-worker` |
| SQL admin group | `grp-eps-sql-admins` | | - |
| Database | `sql-eps-<t>`, database `eps` | | - |
| Key Vault, registry, storage | `kv-eps-<t>`, `acreps<t>`, `steps<t>` | | - |
| Container Apps environment, logs | `cae-eps`, `log-eps` | | - |
| Private network install: the network and its subnets | `vnet-eps`, `snet-eps-apps`, `snet-eps-endpoints` | | - |
| Web sign-in registration | Entra Policy Suite | | - |

An install made before version 2.0.55 keeps its earlier job names until one install run with `-RenameJobs` moves them to
the standard names. The web app keeps its address.
<!-- /naming-table -->
## Remove Entra Policy Suite

Delete the resource group. Then remove the app registration "Entra Policy Suite" of the web app sign-in. The tags already written stay on your users and devices until you clear them.

Verified against Entra Policy Suite 2.1.127 on 2026-12-13
