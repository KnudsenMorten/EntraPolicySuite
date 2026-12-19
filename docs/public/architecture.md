---
title: Architecture and security
updated: 2026-11-24
---

Entra Policy Suite manages your Conditional Access policies through a stage lifecycle and gives every user and device the tags those policies and your dynamic groups depend on, from rules you control. It watches those tags for changes it did not make and reports your identity gaps every day. It runs in your own Azure subscription and keeps its data in your own database. This page covers Entra Policy Suite 2, Community and Pro - they install and run the same way: how the parts fit together, how they sign in, which rights are highly privileged, who can do what, and how long data is kept.

## At a glance

- **Runs in your own tenant and subscription.** The jobs, the web app, the database, the container registry, the job queues and the Key Vault are installed into one resource group of your subscription. Nothing is hosted by Invardia.
- **Your data stays in your environment.** Rules, runs, tag changes, identity report snapshots, tamper events and the audit trail are kept in your own Azure SQL database. Without a key from Invardia, a Community installation only asks invardia.com which release is approved for its ring and sends only the ring. What other installations send is under Invardia's touch points below.
- **Writes tags, and Conditional Access changes only on a SuperAdmin's request - enforced by the engine.** The engine writes the extension attributes of your tag types on users and devices - in Entra ID through Microsoft Graph, and for AD-synced users in Active Directory through the hybrid worker. It changes a Conditional Access policy only when a SuperAdmin asks for it, after seeing what changes: deploy a template, edit or copy a policy, move it to another stage, promote or roll back a new version, put it back from a backup, or delete policies that are off. The web app only records the request; the engine checks the person's role at the moment it applies the change and refuses it otherwise. Nothing changes a policy on a schedule (when you switch it on, the daily named-locations job also uses it, for the Azure.Network.ServiceTag.* named locations only - never a policy). The engine holds these write rights in your tenant - see [Highly privileged rights](#highly-privileged-rights).
- **Preview first.** Every tagging run builds a plan before it writes. The tagging mode is Preview until you choose Apply, and the features that change your directory on a schedule are off after the install - except that the tamper monitor puts back a tag something else changed.
- **Managed identities only.** Every part signs in with its own managed identity. No Entra Policy Suite identity has a client secret or a certificate to create, store or rotate. The few keys that exist are outside the identities: what the Key Vault holds (below) and the credential of Invardia's Support app (only when you create that app; you keep it in the Invardia customer portal).
- **No PowerShell modules to install.** The install, the jobs and the hybrid worker use REST and .NET only; the hybrid worker's installer uses only the scheduled-task commands built into Windows.
- **Governed changes.** Rule changes wait in a commit queue until an admin commits them, and every change is in an append-only audit trail.

## Components

| Component | What it does |
|---|---|
| **Scheduler** | A Container Apps job that runs every 5 minutes as the engine, works out which job is due, and asks for it by putting a message on that job's queue |
| **Wake-up job** | Runs the same check at once when someone commits a request in the web app, so a request does not wait for the next 5-minute run |
| **Work jobs** | Container Apps jobs, each started from its own queue: user tagging, device tagging, identity report, per-user sign-in methods, tamper monitor, named locations, the CA Policy Analyzer (the read of the Conditional Access policies), backup and configuration (the job that applies the changes people make in the web app) |
| **Updater** | A job with its own identity that installs an approved release: it builds the image in your registry and moves the jobs and the web app to it |
| **Database setup job** | Makes the database schema and one role per part, as its own identity. No person needs database admin rights by default. At level Setup, an open support session or an active support ticket makes the Support app database admin. Entra Policy Suite closes this access after 8 hours at the latest. While a ticket is active, it opens the access again by itself, after a pause. A ticket is active until 24 hours after its last change; a message from Invardia counts too. |
| **Web app** | A Container App behind Microsoft's built-in Container Apps sign-in (the only address the internet reaches; it also serves the script API and the MCP server, both switched off in this release): rules, commit queue, tag types, condition types, identity report, tamper events, Conditional Access, jobs, runs, tag changes, settings, access and audit |
| **Hybrid worker** | A scheduled task on a domain-joined Windows Server (Azure VM or Azure Arc-enabled server): writes the tags of AD-synced users in Active Directory and reads AD users and groups |
| **Azure SQL Database** | Every rule, setting, run, tag change, snapshot and audit row. Microsoft Entra authentication only. |
| **Storage account** | One queue per job, through which the scheduler asks for runs. Shared keys are off. |
| **Container registry** | The Entra Policy Suite image, built inside your registry from the release |
| **Key Vault** | The Key Vault holds the connection key for the Invardia support link, when Invardia has issued one (the update job writes it; the engine and the database setup job read it, and the update job reads it with the engine identity it also carries); the license of a Pro install (the update job writes it and reads it with the engine identity); and, only when you set them up, a mail server or Git credential you keep there yourself (you give the engine read on that one item). The web app holds no Key Vault right. |
| **Log Analytics** | The container logs |

## Identities and secrets

| Identity | Rights | Why |
|---|---|---|
| Engine (managed identity) | Microsoft Graph application, read only: `User.Read.All`, `Device.Read.All`, `GroupMember.Read.All`, `Organization.Read.All`, `AuditLog.Read.All`, `Policy.Read.All`, `RoleManagement.Read.Directory`, `DeviceManagementManagedDevices.Read.All`, `Application.Read.All`, `UserAuthenticationMethod.Read.All`, `PrivilegedEligibilitySchedule.Read.AzureADGroup`, `PrivilegedAssignmentSchedule.Read.AzureADGroup`. Microsoft Graph application, used to apply what a person with the needed role asks for: `Policy.ReadWrite.ConditionalAccess` (every change a SuperAdmin asks for), `Group.ReadWrite.All` and `AdministrativeUnit.ReadWrite.All` (the groups the policies use and the targeting groups; see Highly privileged rights). Sign-in method settings (`Policy.ReadWrite.AuthenticationMethod`) are not a standing right: a change to them (Authentication registration and the passkey strengths) waits on Pending changes for a write grant for that one change. An installation that got this right from a version before 2.1.156 still holds it. The optional rights are listed under Optional components below. Message sender and reader on the job queues | Writes the tags; reads what the rules, the identity report, the tamper monitor and the Conditional Access page need; the scheduler asks for runs but cannot start a job itself |
| Engine, in the Key Vault | Key Vault Secrets User on the connection key of the Invardia support link only | Reads the connection key Invardia issued for the Invardia support link; another item only when you give it read on that item (a mail server or Git credential of yours) |
| Engine, on the web app | Reader on the web app's container app only | Reports to Invardia which sign-in stands in front of the web app. It can change nothing in Azure. |
| Web app (managed identity) | Its own database role; message sender on the wake-up queue only; the one storage container where Microsoft's sign-in keeps its sessions; it is also the sign-in's credential (no secret) | Reads the database, records requests and wakes the engine. It holds no Microsoft Graph or Exchange right and no Azure management right. |
| Updater (managed identity) | Contributor on the resource group; read-only Microsoft Graph application rights to read the admin group membership and the web app's registration; owner of the web app's sign-in registration; a read-only database role for one value: whether the Invardia support link is on or off (only with the image update job; no other setting and no table) | Installs an approved release. It checks, read only, that the database setup identity is in the SQL admin group (it cannot change that membership) and, as the registration's owner, keeps the web app's sign-in registration (its settings and credential) as it should be - see Highly privileged rights. |
| Database setup job (managed identity) | Member of the database server's admin group; reads the connection key of the Invardia support link to check the support access you chose | Sets up the database and the access Invardia's support has, within what you consented to |
| Support read job (managed identity) | Its own read-only database role; takes messages from its own queue | Answers a named read request from Invardia's support and sends the answer to Invardia. Every read it answers is recorded in your installation. |
| Hybrid worker | The server's managed identity (database, worker role only); in Active Directory a group managed service account, through a permission group of which it is the only member, may write only the tag attributes you list, on user objects, granted at the domain root | Takes its own work and writes the AD tags. It cannot read or change rules or settings. |

- An approver who does not approve a permission can leave many of them out at install (the installer names which); the feature that needs it reports its data as unavailable.
- The engine may send mail as one shared mailbox only (Exchange role-based access for applications). It holds no tenant-wide right to send mail.
- No Entra Policy Suite identity has a client secret or a certificate. The Invardia connection key and the Support app's credential are described under [Invardia's touch points](#invardias-touch-points).

## Highly privileged rights

These rights can change who gets access in your tenant or what runs in your installation. Treat the identities that hold them as Tier 0, and review their sign-ins like those of your administrators.

| Identity | Highly privileged right | What it could do | How it is limited |
|---|---|---|---|
| Engine | Microsoft Graph `Policy.ReadWrite.ConditionalAccess` | Create, change or delete any Conditional Access policy | Used only to apply a SuperAdmin's request; the engine checks the person's role when it applies the change. No schedule changes a policy; when you switch it on, the daily named-locations job also uses it, for the Azure.Network.ServiceTag.* named locations only - never a policy. |
| Engine | Microsoft Graph `Group.ReadWrite.All`, `AdministrativeUnit.ReadWrite.All` | Change any group or administrative unit, and so who a policy applies to | Used for the groups and administrative units a SuperAdmin asks for, for targeting groups a person with a role on that package asks for, and - only after a SuperAdmin switches on EPS fills groups - to write the members of targeting groups on a schedule |
| Engine | Microsoft Graph `Policy.ReadWrite.AuthenticationMethod` | Change the authentication method policy and authentication strengths | Not held standing by a new installation: granted for one change at a time, on Pending changes (Registration and the passkey strengths). An installation that got it from a version before 2.1.156 still holds it; the nightly update run says so while updates are on |
| Engine (optional) | Microsoft Graph `User.ReadWrite.All`, `Device.ReadWrite.All` | Change users and devices | Only for the features you turn on: it writes the tag attributes, puts back a tampered tag value (tamper monitor), creates the break-glass accounts of Get Started on a SuperAdmin's request, and (Pro) disables and re-enables an approved stale account |
| Engine (optional) | Exchange Online `Exchange.ManageAsApp` with the Exchange Recipient Administrator role | Change mail recipients | Only while the identity report (on by default), user tagging in Apply mode or a rule with a mailbox condition is on; used for mailbox types and the tag of a mail-enabled user |
| Hybrid worker (optional) | Write the tag attributes you list in Active Directory, on user objects, at the domain root | Change those attributes on any user | Writes only the work the engine queues for it; tagging protected AD accounts (opt-in) makes it a Tier 0 system |
| Updater | Contributor on the resource group | Change any resource in the resource group, including the image every job runs - also the database setup job, which is the database server's admin | Installs only a release signed by Invardia, with the signed size and SHA-256 checked first; a SuperAdmin can switch off new versions in Settings (a newer Microsoft base image for the version you run is still installed). It also owns the web app's sign-in registration (its settings and credential); it only checks the SQL admin group's membership, read only. |
| Database setup job | Member of the database server's admin group | Read, change or delete anything in the database, including the audit trail | Runs when the install or an update starts it, and every 5 minutes to apply the support access you chose. Rights to change the install's resource group are strong enough to reach the database as well: treat them as highly privileged too. |

A person who can change the resource group (for example an Owner or Contributor of the subscription) has the same reach as the updater. The extension attribute writes through the hybrid worker are covered under Optional components; tagging protected AD accounts makes the worker a Tier 0 system.

## Optional components

An optional component holds no rights until it is on. At a new install user tagging (in Preview), the identity report and the tamper monitor's automatic restore are on, so the install adds the rights for writing to users and for Exchange; the others come when you turn them on. **Administration > Settings > Optional components** shows each one, whether it is on, which of its rights are missing and the script that adds exactly those rights. Turning a component off removes nothing; the rights are reported as not needed and stay until you take them away.

| Component | Rights it adds | Script |
|---|---|---|
| Writing to users (user tagging, tamper monitor's restore, stale account clean-up) | Microsoft Graph `User.ReadWrite.All` | `Enable-EpsUserTagging` |
| Writing to devices (device tagging) | Microsoft Graph `Device.ReadWrite.All` | `Enable-EpsDeviceTagging` |
| Exchange (mailbox tags and mailbox types) | Exchange Online `Exchange.ManageAsApp` with the Exchange Recipient Administrator role | `Enable-EpsExchangeAccess` |
| Alert and report mails | Send as one shared mailbox only | `Initialize-EpsMailSender` |
| Identity report to Log Analytics | Publish to one data collection rule, read one workspace | `Initialize-EpsLogAnalytics` |
| Hybrid worker | Its own database role | `Install-EpsHybridWorker` |
| Hybrid worker writing tags in Active Directory | Write the attributes you list, on user objects, at the domain root | `Initialize-EpsHybridWorkerAd` |
| Tagging protected AD accounts (opt-in; makes the worker a Tier 0 system) | The same attributes, on AdminSDHolder | `Initialize-EpsHybridWorkerAd -IncludeProtectedAccounts` |
| Support access by Invardia | What you consent to in the Invardia customer portal | The portal |

A step that waits for your Active Directory admin finishes by itself: the hybrid worker reads the delegation back, and the step clears once the rights are there.

## Network

- The web app has a public HTTPS endpoint, and Microsoft's built-in Container Apps sign-in stands in front of all of it - the pages, the script API and the MCP server. A request without a sign-in never reaches Entra Policy Suite's code: a browser goes to the Microsoft sign-in page, anything else is refused. Only people assigned to its enterprise application can sign in, and your Conditional Access policies apply to that sign-in.
- The jobs reach Microsoft Graph, Exchange Online and the database over HTTPS from the Container Apps environment.
- The connection to the database uses TLS 1.2 or later. On a standard install, the database, the Key Vault, the storage account and the registry have public endpoints. Every connection needs a Microsoft Entra sign-in with a role on them; the database accepts no passwords. Choose the private network install if you do not want public endpoints. With the private network install, the database, the Key Vault, the registry and the job queues are reached through private endpoints in your own network, and a new install turns their public access off.
- The hybrid worker connects out to the database. Nothing connects in to it, and it needs no public IP address.
- The install and the launcher reach Microsoft Entra ID, Azure Resource Manager, Microsoft Graph, the database, and GitHub (Community) or invardia.com (Pro) for the release.

## Sign-in and access layers

1. **Microsoft Entra ID, through Microsoft's built-in sign-in.** People sign in with their Entra account to the web app's own app registration (single tenant, assignment required, no password or certificate - the web app's own Azure identity is its credential). The account picker always shows, so an admin can choose an admin account.
2. **The app checks the sign-in again.** On every request the app itself checks the person's Microsoft sign-in - that it comes from your tenant, is for this app and is still valid - and takes who the person is from that checked sign-in.
3. **Roles in Entra Policy Suite.** Reader, Admin or SuperAdmin. Someone who is not named is a Reader. A role is bound to the person's account, so a new account with the same UPN does not inherit it. The last SuperAdmin cannot be removed.
4. **The engine.** A change made in the web app is recorded with the person and their reason, and the engine carries it out after it checks the person's role at that moment. The web app's own identity cannot change the directory or the configuration.
5. **The database.** Each part has its own database role with object-level grants on the tables it uses; none of them is owner, reader or writer of everything. Only the database setup job is the server's admin, through the admin group, because it creates the schema and the roles.

## Change control

- Rule, tag type, tag value and condition type changes are checked, then staged in a commit queue. An admin commits them; a change to something edited in the meantime fails. A second approver can be required.
- Every tagging run plans before it writes. Preview records the plan only; Apply writes it. Runs can be limited to a saved test scope.
- A run whose plan is far larger than usual is held for an admin's approval.
- Every setting, schedule and access change is confirmed once and audited (no reason is asked). In the web app, the protection settings need a SuperAdmin.
- The audit trail records every change and every refused request with who, when, why, before and after. The database refuses every Entra Policy Suite part and every person that uses the product a change or delete of an audit row: their database roles may only add and read rows. The database setup job is the server's admin and is not bound by this, and nor is an admin of your database server. For a record outside the product's reach, turn on Azure SQL auditing to a storage account or Log Analytics workspace you control.
- Every rule, tag type, setting and scope keeps its version history, and an earlier version can be put back as a new change.

## Updates

- A release is tested on early rings first and reaches the general rings only after it is approved. An install follows its own ring.
- The updater installs an approved release at its nightly run. On installations with a key from Invardia (Pro, trial, and Community installations that said yes to Invardia), a job asks invardia.com every 15 minutes for a newer Microsoft base image for the version you run and installs it at once. An update waits for running jobs to finish; only a job run that has stopped working is stopped, and a run that still writes to its log never is. A SuperAdmin can switch off new versions in Settings; a newer Microsoft base image for the version you run is still installed. The hybrid worker follows the version its install runs and checks the release's signed digest before it switches, and switches back if its self-test fails.
- A change that needs something from you, such as a new right or an Active Directory step, is listed before it is scheduled.

## Licensing and integrity

- Entra Policy Suite Community is free. It needs no license key. Community and Pro are installed, updated and run the same way - the same installer, sign-in, jobs, identities, rights and settings; only the licensed features differ.
- Community releases are published on GitHub. The launcher takes the release approved for your ring and checks that Invardia signed it, its size and its SHA-256 before it unpacks it.
- Pro: the launcher from invardia.com takes the release from Invardia after you sign in for your tenant, and checks that Invardia signed it, its size and its SHA-256 before it unpacks it.
- Updates of both editions are checked to be signed by Invardia, with the signed size and SHA-256, before they are installed.
- The container image is built inside your own registry from the release.

## Invardia's touch points

Every night an installation asks invardia.com which release is approved for its update ring. A Community installation without a key sends only the ring with that question; a Pro or trial installation also sends its key and its license, which names the tenants it is for. On installations with a key from Invardia (Pro, trial, and Community installations that said yes to Invardia), a job asks invardia.com every 15 minutes for a newer Microsoft base image for the version you run and installs it at once. A Pro or trial installation also asks for its license while it has no valid one or it ends within 30 days (the product, the version, the tenant id and an install id); a Community installation asks only when you said yes at install to connect it to Invardia. Beyond that an installation sends Invardia nothing unless Invardia has issued it a key, kept in the installation's own Key Vault (the engine and the database setup job may read it): then the Invardia support link sends a heartbeat every hour, one record per finished run, and records of open findings, setup state, data health and held runs. They are counts and states, plus what identifies the installation itself (such as its tenant id, its web address and the alert mail sender) - no field is made to hold a device, group, policy or tag value, or a user other than who opened a support session. A SuperAdmin can switch it off in Settings. The [security review pack](https://invardia.com/products/entrapolicysuite/security/) lists every record and every other call.

**Support access is yours to give and to take back.** The Support app is optional and does not exist until you create it. Ask Invardia what it can do at each level before you do. Its credential is kept in the Invardia customer portal. While it exists:
- **Support read job.** Invardia's support may ask the support read job for one named read from a fixed list shipped with the release (for example the newest runs, the job schedules, chosen settings, the hybrid workers) - never a query of its own. The request reaches the job through its own queue. The job reads only the views made for those reads and sends the answer to Invardia over HTTPS. No read returns a list of users or devices, but message texts are sent as stored and can contain a name. Every read it answers is recorded in your installation with who asked and why. Removing the Support app stops it.
- **Database access.** In the Invardia customer portal you choose the support level for the database. At level Setup, an open support session or an active support ticket makes the Support app database admin. Entra Policy Suite closes this access after 8 hours at the latest. While a ticket is active, it opens the access again by itself, after a pause. A ticket is active until 24 hours after its last change; a message from Invardia counts too. The database setup job applies your choice every 5 minutes, and every change is in your audit trail.

Pro: support from Invardia (the support service, the Support app and time-limited database admin access - each optional). Community: help on GitHub; the Support app is optional.

## Data retention

| Data | Kept |
|---|---|
| Rules, tag types, values, condition types, settings, scopes and their version history | Until you change or delete them; the history stays |
| Run logs | 90 days by default, then deleted (a setting) |
| Run records and tag changes | In your database; the product does not delete them |
| CA Policy Analyzer results, with sign-in details per user | 90 days by default, then deleted (the same setting) |
| Identity report snapshots | The newest 7 by default (a setting), and always the newest complete one |
| Tamper events | In your database, with the decision made on each |
| Audit trail | Append-only, in your database |
| Backups (Conditional Access policies, named locations, authentication strengths, the tagging configuration) | The newest 30 nightly backups by default, and the backups taken before a change or with Back up now for 30 days by default (one setting); a pinned backup until you unpin it |

Deleting the resource group removes all of it. The tags already written stay on your users and devices.

## Compliance support

Entra Policy Suite helps you evidence identity controls that frameworks such as NIS2, ISO 27001 and DORA ask for: identities classified by role, privileged accounts without phishing-resistant MFA listed, accounts without a recent sign-in found, changes reviewed before they apply, and an append-only record of who changed what and why.
