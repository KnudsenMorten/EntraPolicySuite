# Security

Entra Policy Suite writes the tags your Conditional Access policies depend on, so it is built to give each part only what it needs and to leave a record of everything it does.

## Where it runs and where your data is

- Everything runs in **your** Azure subscription, in one resource group: the jobs, the web app, the database, the registry, the queues and the Key Vault.
- Rules, runs, tag changes, identity report snapshots, tamper events and the audit trail are kept in **your** Azure SQL database.
- Nothing is hosted by Invardia. Every night an installation asks invardia.com which release is approved for its update ring. A Community installation without a key sends only the ring with that question; a Pro or trial installation also sends its key and its license. On installations with a key from Invardia (Pro, trial, and Community installations that said yes to Invardia), a job asks invardia.com every 15 minutes for a newer Microsoft base image for the version you run and installs it at once. A Pro or trial installation also asks for its license while it has no valid one or it ends within 30 days (the product, the version, your tenant id and an install id). A Community installation sends nothing more unless you said yes at install to connect it to Invardia. With the key Invardia issues, the Invardia support link also sends status records every hour: that the installation runs, finished runs, open findings, setup state, data health and held runs. The [security review pack](https://invardia.com/products/entrapolicysuite/security/) lists every record, every other call to Invardia and how to switch them off.
- Run logs and the CA Policy Analyzer's results are deleted after 90 days by default (Settings > Logging). Run records, tag changes and the audit trail stay in your database.

## One identity per part, no client secret on any product identity

| Part | Signs in as | Can |
|---|---|---|
| Engine (the jobs and the scheduler) | Its own managed identity | Write the tag attributes on users and devices; read what the rules, the identity report, the tamper monitor and the Conditional Access page need (see [Install](install) for every permission); put a run request on a job's queue, without being able to start a job itself |
| Web app | Its own managed identity | Read the database, record requests and put one wake-up message on one queue. It has no Microsoft Graph or Exchange right and no Azure management right. |
| Engine, its write rights | The same identity | Change Conditional Access policies, administrative units and authentication strengths when a SuperAdmin asks for it, and groups also when a person with a role on a targeting package asks for it - the engine checks the role; only after a SuperAdmin switches on EPS fills groups it writes the members of targeting groups on a schedule; when you switch it on, the daily named-locations job also uses it, for the Azure.Network.ServiceTag.* named locations only - never a policy |
| Updater | Its own managed identity | Contributor on the resource group: installs an approved release signed by Invardia; checks, read only, that the database setup identity is in the SQL admin group; owns the web app's sign-in registration. On installations with the image update job (Pro, trial, and Community installations that said yes to Invardia) also a read-only database role for one value: whether the Invardia support link is on or off: that job reports its state to Invardia only while the Invardia support link is on |
| Database setup job | Its own managed identity | The database server's admin, through the SQL admin group: creates the schema and the roles, and applies the support access you chose |
| Support read job | Its own managed identity | Its own read-only database role: runs one named read Invardia's support asked for and sends the answer to Invardia; every read it answers is recorded in your installation |
| Hybrid worker | The server's managed identity (database) and a gMSA (Active Directory) | Write the tag attributes you listed, on user objects, through a permission group granted at the domain root; read AD users and groups |

The engine's write rights, the updater, the database setup job and a hybrid worker that tags protected accounts are highly privileged - see [Architecture and security](https://invardia.com/products/entrapolicysuite/architecture/) for what each could do and how it is limited.

No Entra Policy Suite identity has a client secret or a certificate to create, store or rotate. Microsoft's built-in Container Apps sign-in stands in front of the web app, and the web app's own identity is its sign-in credential: the sign-in needs no secret and no key. The sign-in sessions are kept in one storage container that only the web app's identity can use. The Key Vault holds the connection key for the Invardia support link, when Invardia has issued one (the update job writes it; the engine and the database setup job read it, and the update job reads it with the engine identity it also carries); the license of a Pro install (the update job writes it and reads it with the engine identity); and, only when you set them up, a mail server or Git credential you keep there yourself (you give the engine read on that one item). The web app holds no Key Vault right.

## The web app changes nothing by itself

A person's change in the web app - a rule, a setting, a schedule, a run request, a commit - is recorded with that person's identity and reason. The engine carries it out after it checks the person's role at that moment. The web app's own identity has no right to change the directory or the configuration.

## In the database

Each part has its own database role with grants on the tables it uses, and nothing else - none of them is owner, reader or writer of everything. Only the database setup job is the server's admin, through the admin group, because it creates the schema and the roles; no person needs a database right by default. At level Setup, an open support session or an active support ticket makes the Support app database admin. Entra Policy Suite closes this access after 8 hours at the latest. While a ticket is active, it opens the access again by itself, after a pause. A ticket is active until 24 hours after its last change; a message from Invardia counts too. Once a day Entra Policy Suite checks the database admin group and shows on the Overview page how many people are permanent members (never who). The database uses Microsoft Entra authentication only.

## Changes are controlled

- Rule changes wait on the [Waiting for approval](commit-queue) page until an admin commits them; a second approver can be required.
- New or changed rules are proven with a Preview on everyone and an Apply on a test scope before they run on everyone.
- A run whose plan is far larger than usual is held for an admin's approval.
- The rights to change sign-in method settings, to make Temporary Access Passes and to change Intune are not given by the install. They are given for one change, for a limited time, and a right that is still there afterwards is shown until it is taken away. See [A right for one change](rights-for-one-change).
- A [Temporary Access Pass](temporary-access-pass) is opened once, only in the browser of the person who asked for it. Entra Policy Suite keeps no readable copy.
- Every change is in an append-only audit trail with who, when, why, before and after. See [Access and audit](access-and-audit).

## Conditional Access stays yours

Entra Policy Suite reads your Conditional Access policies. It changes a Conditional Access policy only when a SuperAdmin asks for it, after seeing what changes: deploying a template, saving an edit or a copy, moving an adopted policy to another stage, promoting or rolling back a new version, putting a policy back from a backup, or deleting policies that are off. Nothing changes a policy on a schedule. For a stage move, the engine reads the policy again first and makes the change only if it is unchanged since the person looked and your break-glass accounts stay excluded. See [Conditional Access](conditional-access).

## Tampering is seen

A change to a watched tag that Entra Policy Suite did not make is reported, with who made it when the audit log says so. See [Tamper monitor](tamper-monitor).

## Releases

The Community edition is published as releases on GitHub. The launcher takes only the release approved for your ring and checks that Invardia signed it, its size and its SHA-256 before it unpacks it; a file that does not match is deleted and the install stops. The Pro launcher from invardia.com takes the release from Invardia after you sign in for your tenant, and checks that Invardia signed it, its size and its SHA-256 the same way. Updates of both editions are checked to be signed by Invardia before they are installed.

Verified against Entra Policy Suite 2.0.116 on 2026-11-09
