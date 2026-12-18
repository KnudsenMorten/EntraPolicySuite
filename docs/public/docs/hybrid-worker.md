# Hybrid worker

For a user that is synced from Active Directory, Active Directory is the source of truth: a tag written only in Entra ID is overwritten by the next sync. So Entra Policy Suite writes the tags of AD-synced users in Active Directory, and Microsoft Entra Connect carries them to Entra ID. The hybrid worker does that work. It also reads Active Directory for the rules (OU, group membership) and for the identity report (last logon, enabled, locked out, expiry).

## How it works

- The worker is a scheduled task on a domain-joined Windows Server: an Azure VM or an Azure Arc-enabled server, with no public IP address needed.
- Every 5 minutes it connects **out** to the Entra Policy Suite database with the server's managed identity. Nothing connects in to it.
- It takes the work the tagging job recorded for it (one AD change per user), writes it in AD, and records the result. It writes only what the engine recorded.
- It writes AD as a group managed service account (gMSA). There is no password to store or rotate.
- It uses .NET directory services: no gallery module, no RSAT. Its installer uses only the scheduled-task commands built into Windows.
- A second scheduled task (every hour, as SYSTEM) keeps the worker on the version your install runs: it takes only Invardia's signed release, and switches back by itself when the new version fails its self-test.
- It reports a heartbeat. The **Overview** page shows each worker, its version, when it was last seen and its last result.

![The Home page: the last run of each job and the hybrid worker's heartbeat](images/docs-overview.png)

## One server per product

The Entra Policy Suite worker runs on a server of its own. Running it on the same server as another product's hybrid worker (for example PIM Manager's) is not supported yet; the install refuses it. A worker already installed on such a shared server keeps running and updating; running its install again is refused, and `-Remove` still works.

## Install it - three scripts, each with a plan first

Every script shows what it would do with `-WhatIf` (or, for the AD script, without `-Apply`) and changes nothing.

### Before you start

- **PowerShell 7** on the worker server and on the machine you run the AD script on (the scripts need PowerShell 7.2 or later; Windows Server ships Windows PowerShell 5.1 only). Install it from [Microsoft's PowerShell releases](https://github.com/PowerShell/PowerShell/releases) with the MSI, into its standard folder (`PowerShell\7` under Program Files): the worker install uses only that copy, so a copy from the Microsoft Store or another folder is refused.
- **extensionAttribute1-15 in your AD schema.** They come with the Exchange schema extension (Exchange Server setup `/PrepareSchema`), which most hybrid Exchange environments already have. A forest that was never extended does not have them, and the AD script says so.
- **An Azure Arc-enabled server** needs the Azure Connected Machine agent connected first, so the worker can use the server's managed identity.
- **The way to the database.** A public install: the worker's outbound TCP 1433 (and 11000-11999 inside Azure); a worker outside Azure needs its egress address in the SQL firewall (`Grant-EpsHybridWorkerAccess.ps1 -SqlAllowedPublicIp <address> -WorkerName <server>`, see step 2). A private install: the worker must resolve the database to its private endpoint (link the zone, or forward your DNS to Azure DNS) and reach it. Peering is not transitive: a worker's virtual network must peer directly with the install's network, or route through a hub with a firewall or VPN. `Install-EpsHybridWorker.ps1 -Network Private` checks both before it installs anything and says which one is missing.

### Prepare the server

Use a domain-joined Windows Server you already have, or build one with the two host scripts. They are the shared hybrid worker host scripts, the same for every Invardia product; this release is tested with host version 1.1.1. Check the downloads against [SHA256SUMS.txt](https://invardia.com/support/hybrid-worker/SHA256SUMS.txt): New-HybridWorkerHost.ps1 `baec0fecb31f520a4e52d107c2eb23993d0ed761c6d47df2e37227363a326b69`, Join-HybridWorkerHost.ps1 `2c9bc7256a3525380a8a1c3e63b3f4ab940433dd5facf65fac78d52677c2d580`. No PIM Manager install is needed.

1. [New-HybridWorkerHost.ps1](https://invardia.com/support/hybrid-worker/New-HybridWorkerHost.ps1) (PowerShell 7) builds the server in Azure: a Windows VM without a public IP address, in its own network (`-PeerVnetId` and `-DnsServers` are then required; the NAT gateway it builds costs money) or in a subnet you already have. For an Azure Arc-enabled server it checks the machine and builds no server or network; it can add the SQL and private DNS entries you ask for. `-SqlServerId` is the Entra Policy Suite SQL server; `-Product entrapolicysuite` only labels what it creates. `-WhatIf` shows the plan.
2. [Join-HybridWorkerHost.ps1](https://invardia.com/support/hybrid-worker/Join-HybridWorkerHost.ps1) (Windows PowerShell 5.1 or PowerShell 7) joins an Azure VM to your domain in manual steps. `-ComputerName` is the `-VmName` of step 1; you choose the OU.
   - `-Provision`: a person with AD rights runs it on any domain-joined Windows machine, not on the new server. It writes a one-time join file: keep it private and copy it to the server.
   - `-Apply`: a local administrator runs it on the server. It joins the domain, deletes the copy of the file it was given and restarts the server.
   - `-Verify`: after the restart, it checks the name and the OU. It only reads.

   `-Provision` and `-Apply` show a plan with `-WhatIf`. An Azure Arc-enabled server you join your own way; then run only `-Verify -AnyOu`.
### 1. Delegate the gMSA in Active Directory

Create a gMSA for the worker (your normal process). Then give the worker the right to write exactly the tag attributes you use, on user objects anywhere in the domain - your users are spread over many OUs. (Device tags are written in Entra ID by the engine, not in AD.)

```powershell
./Initialize-EpsHybridWorkerAd.ps1 -Gmsa gMSA-EPS-Worker -Attributes extensionAttribute6, extensionAttribute7
./Initialize-EpsHybridWorkerAd.ps1 -Gmsa gMSA-EPS-Worker -Attributes extensionAttribute6, extensionAttribute7 -Apply
```

Every permission goes to a group named after the gMSA with `-PermissionGroup` at the end, with the gMSA as its only member; the script makes the group if it is missing. It adds one inheritable permission per attribute on user objects at the domain root and nothing else (`-ObjectClasses computer` exists, but no feature writes computer objects today); you list your attributes, there is no default. `-IncludeProtectedAccounts` also covers protected admin accounts, which makes the worker a Tier 0 account. Run it as a domain admin; with `-Apply` it reads every change back. `-Remove -Apply` takes the same permissions away.

When a tag type uses another attribute, run it again with `-Attributes`. The worker refuses a change to an attribute the AD schema does not have, and a change AD does not allow fails; both are shown with the reason on the Tag changes page.

### 2. Give the worker access to the database

The server needs a managed identity (system-assigned on an Azure VM, or the Arc agent's identity). Add it to the database in the worker role only:

```powershell
./Grant-EpsHybridWorkerAccess.ps1 -TenantId <tenant id> -SubscriptionId <subscription id> -WorkerClientId <the managed identity's client id> -WhatIf
```

Run it without `-WhatIf` as someone who may start jobs in the install's resource group: it starts the install's database setup job, which creates the worker's database user and reads it back - no database right is needed. The worker role reads its work and writes its results and heartbeat; it cannot read or change rules or settings.

The same script also sets up the way to the database, when your worker needs it:

| Parameter | What it does | What you need to hold |
|---|---|---|
| `-SqlAllowedPublicIp <address>` with `-WorkerName <server>` | A public install: one SQL firewall rule per worker egress address, named after the server, read back | Write access to the SQL server's firewall rules |
| `-PrivateDnsLinkVnetId <network id>` (and `-PrivateSqlDnsZoneId` when the zone is not the install's own) | A private install: links the database's private DNS zone to the network your worker or your DNS servers resolve names in | Write access to the zone's network links, and the right to join that network |
| `-DnsForwarderIp <address> -HostType AzureVm` or `Arc` | Prints the conditional forwarder your DNS administrator adds on the domain controllers | - |
| `-Remove -RemoveDnsLink -PrivateDnsLinkVnetId <network id>` | Removes the link this script made to that network (never the install's own) - and, as every `-Remove`, the worker's database user; add `-PrivateSqlDnsZoneId` when the link is in a central zone | Write access to the zone's network links |

### 3. Install the worker on the server

As a local administrator on the server:

```powershell
./Install-EpsHybridWorker.ps1 -GmsaName 'CORP\gMSA-EPS-Worker$' -SqlServer <server>.database.windows.net -WhatIf
```

Without `-WhatIf` it copies the worker into its own folder (only administrators can change the code the gMSA runs), lets the gMSA log on as a batch job, and creates the scheduled task (every 5 minutes, as the gMSA) and the hourly update task. The heartbeat appears on the Overview page within minutes.

| Parameter | Default | What it is |
|---|---|---|
| `-GmsaName` | (required) | The gMSA, as `DOMAIN\name$` |
| `-SqlServer` | (required) | The Entra Policy Suite SQL server, `<name>.database.windows.net` |
| `-ManagedIdentityClientId` | the server's own identity | A user-assigned identity's client id, when the worker should use one |
| `-Environment` | none (the only AD) | With several AD environments: the one this worker serves; it then takes only the changes of users in it (setting **AD environments**, by UPN suffix) |
| `-AdServer` | the domain's own | A domain controller to talk to |
| `-HostType` | Auto | `AzureVm` or `Arc`, when the automatic check should not decide |
| `-Network` | Auto | `Public` or `Private`: checks before it installs anything that the database name resolves the way that install needs (`Private`: only to its private endpoint) and answers on TCP 1433; `Auto` stops when the name does not resolve or TCP 1433 does not answer, and warns when it resolves to a public address |
| `-Guests` | - | Lists the other products' workers registered on this server (none, while sharing a server is not supported) and changes nothing |
| `-WorkerName` | the computer name | The name shown on the Home page |
| `-Root` | the product's own folder on the system drive | The worker's folder |
| `-Remove` | - | Removes both tasks and the code; the logs, the gMSA and its delegation stay |

## What the worker can and cannot do

| It can | It cannot |
|---|---|
| Write the tag attributes you listed, on user objects in the domain | Write any other attribute, or any other kind of object |
| Read users and group membership in AD | Change a group, a password or an account state |
| Read its own work and write its results in the database | Read or change rules, settings or the access list |

## Drain the worker before you patch its server

Windows updates, a restart or other maintenance on the worker's server can stop the worker in the middle of an AD change. Drain the worker first, so that nothing is running when you patch. A drained worker takes no new work; the AD change it is writing finishes, and changes it had picked up but not started go back in the queue. Nothing is lost: new AD changes wait in the queue and are written when the drain ends.

### From your patch automation (the normal way)

Add one step on the worker server before the patch step. It drains this worker with the server's own identity and waits until nothing runs:

```powershell
$root = '<the worker''s folder>'   # as Install-EpsHybridWorker.ps1 -Root set it up
& "$root\app\tools\eps-hybrid-worker\Invoke-EpsWorkerDrain.ps1" -Root $root -Wait
if ($LASTEXITCODE -ne 0) { throw 'the Entra Policy Suite worker is not drained - not patching' }
```

Run it as a local administrator or SYSTEM (the account your patch automation uses). `$root` is the worker's folder on the server.

| Exit code | Meaning | Patch? |
|---|---|---|
| 0 | Drained: nothing runs, no new work is taken | Yes |
| 1 | Still draining when the wait ended | No |
| 2 | Not set up on this server, or the drain was refused | No |
| 3 | Timed out: jobs still run (the wait ended first) | No |
| 4 | The worker did not confirm (it is stopped, or older than 2.1.120) | No - check the worker first |

Every run writes a local log and prints its path.

`-WaitMinutes` (1-240, default 15) is how long the drain waits for running jobs. `-HoldMinutes` (0-480, default 60) is how long the drain stays after that wait if the server does not restart. Without `-Wait` the drain is asked and the command returns at once.

A worker belongs to the identity it first reported with, and only that identity drains or clears it from the server. A new server is a new worker (`Install-EpsHybridWorker.ps1` names it after the server by default); remove the old one on the Hybrid worker page once it no longer reports.

### By hand

Open **Operations > Jobs > Hybrid worker** and click **Drain** on the worker's row (Admins; recorded in the audit log). The picker next to the button sets how long the drain waits for running jobs: 15 (the default), 30, 60 or 120 minutes. Patch when the **Drain** column says **drained**. The button is greyed, with the reason, for a worker that cannot drain yet: one older than 2.1.120 (it updates itself within the hour) or one that does not report.

### The drain ends by itself

Every drain clears itself, and the reason is recorded in the audit log:

- after the patch: at the worker's first cycle after its server restarted;
- otherwise when its hold ends: the wait plus the hold (15 + 60 minutes by default) after the drain was asked.

So a drain lasts until the first worker cycle after the server restarts, or until the wait plus the hold, whichever comes first. If your patch restarts the server more than once, the worker takes work again after the first restart. Run `Invoke-EpsWorkerDrain.ps1 -Wait` again after each restart, before the next patch step. A longer `-HoldMinutes` keeps a drain longer only while the server does not restart.

Until then, drained or timed out stays on the page. To end it earlier, click **Undrain**, or run `Invoke-EpsWorkerDrain.ps1 -Clear` on the server after a patch that needed no restart. While a worker drains, Home and Operations > Jobs show it with the AD changes that wait, and warn when a drain lasts more than 3 hours.

### What the Drain column says

| State | What it means | What to do |
|---|---|---|
| active | The worker takes new work | Nothing - this is normal |
| draining | A drain was asked; jobs still run, or the worker has not confirmed yet | Wait - do not patch yet |
| drained | Nothing runs and no new work is taken | Patch or restart the server |
| timed out | The wait ended and jobs still run; the page shows how many | Do not patch yet: wait until it says drained, or undrain |
| not reported yet | The worker has not reported its drain state yet (older than 2.1.120, or it did not answer during the wait) | Check the server before you patch |

A drained worker still reports its heartbeat, so it does not show as late. If you skip the drain, the worker's jobs start again by themselves at its next cycle after the server is back.
## Remove it

Run `Install-EpsHybridWorker.ps1 -Remove`, then `Initialize-EpsHybridWorkerAd.ps1 -Remove -Apply` and `Grant-EpsHybridWorkerAccess.ps1 -Remove` (with `-WorkerName <server>` when the worker had SQL firewall rules, so they are removed too; add `-RemoveDnsLink -PrivateDnsLinkVnetId <network id>` for a DNS link it made). The gMSA's right to log on as a batch job stays in the server's local security policy; remove it there if you want to.

A retired worker stays on the Hybrid worker page (and in the count on Operations > Jobs) until an Admin removes it there: **Remove worker** is offered only for a worker that has not reported for longer than the late limit (Settings > Hybrid worker), takes a note (optional) and is recorded in the audit log. The AD changes it made stay in the history; a worker that runs again reports as a new row.

The page's **failed** count shows the AD changes that failed in the last 7 days. Older ones are under **Show older**. An Admin can **Mark as handled** a failure that needs no more work (with a note (optional), recorded in the audit log): it stays in the history and no longer counts on the page or in the count on Operations > Jobs.

An update to 2.1.80 or later moves an older worker's log folder aside, into a folder named `EpsRetiredLogs-...` next to the worker's folder. You can delete it once you no longer need the old logs: disable the worker's scheduled task, delete the folder without changing its permissions, then enable the task again.

Verified against Entra Policy Suite 2.0.16 on 2026-11-01
