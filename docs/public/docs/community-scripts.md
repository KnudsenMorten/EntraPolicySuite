# Community edition: the scripts you run

Entra Policy Suite Community is free on GitHub (PolyForm Shield 1.0.0) for one tenant. It runs in your own Azure subscription, in one resource group: Azure Container Apps jobs and a web app with an Azure SQL database, each part signed in with its own managed identity. Conditional Access management, user and device tagging, the identity report, backups, the tamper monitor and signed updates are all in Community, and keep working without a license. Community and Pro install, update and run the same way - the same installer, sign-in, jobs and settings; only the licensed features differ.

This page lists every script in the Community download that a person runs, one by one: what it is for, when you run it, the rights it needs and how it shows its plan first. Every script runs in PowerShell 7 or Azure Cloud Shell, signs you in in your browser and needs no PowerShell module and no Azure CLI: Azure, Microsoft Graph and Exchange Online are called over REST. Each script also has its own page with its parameters and how to undo it.

## How the pieces fit

| Step | What runs | Where the result goes |
|---|---|---|
| Install | The launcher and the installer, once | One resource group in your subscription: the database, the jobs, the web app and their identities |
| Set up | The setup scripts, each once and only when you need its feature | Rights for the engine, the alert mail, Log Analytics, Azure Monitor alerts |
| Hybrid | The hybrid worker scripts, only when you have AD-synced users | A small worker on a domain-joined server |
| Run | Nothing by hand: the scheduler starts each job on its schedule | The database and the web app: rules, runs, tag changes, the identity report, backups |
| Update | Nothing by hand: the update job | The release approved for your ring, installed between runs |

After the install everything is done in the web app: rules, Conditional Access, settings, jobs, backups and access. The scripts below are for the rights and the setup that the web app cannot do itself.

## What you need

- An Azure subscription where you are Owner, for the resource group, its resources and the role assignments of Entra Policy Suite's own identities.
- Global Administrator or Privileged Role Administrator in Microsoft Entra ID, once during the install, for the engine's Microsoft Graph and Exchange Online permissions and the web app's sign-in registration.
- PowerShell 7.2 or later on Windows, macOS or Linux, or Azure Cloud Shell.
- Entra ID P1 in the tenant for the sign-in activity and the audit log that the identity report and the tamper monitor read.
- For AD-synced users: a domain-joined Windows Server for the hybrid worker (an Azure VM or an Azure Arc-enabled server).

## Install

Open PowerShell 7 or Azure Cloud Shell. The install is two lines: line 1 downloads the launcher from the latest public release on GitHub, line 2 runs it. The launcher downloads the release approved for your ring, checks that Invardia signed it, its size and its SHA-256, and runs the installer.

```powershell
Invoke-WebRequest https://github.com/KnudsenMorten/EntraPolicySuite/releases/latest/download/Start-EpsInstall.ps1 -OutFile Start-EpsInstall.ps1
./Start-EpsInstall.ps1 -TenantId <tenant id> -SubscriptionId <subscription id>
```

To see the plan first, add `-WhatIf` at the end of line 2: it shows every step the installer would take, and nothing is created. A stopped install continues where it stopped when you run the same command again. Every other setting (region, resource group, private network, the update ring) is a parameter of line 2 - see [Install Entra Policy Suite](install).

When the install finishes, every feature that changes your directory is off, and tagging only previews until you switch it to Apply.

**Pro and the 60-day trial** use the same two lines with line 1 from invardia.com. The trial is a license, not another install, and the license arrives by itself. Pro and the trial are ordered at invardia.com.

```powershell
Invoke-WebRequest https://invardia.com/support/eps/Start-EpsInstall.ps1 -OutFile Start-EpsInstall.ps1
./Start-EpsInstall.ps1 -TenantId <tenant id> -SubscriptionId <subscription id>
```

### The install scripts

<!-- community-scripts:install -->

## Set up: the scripts you run once

Each one is needed only for the feature it names. Run it with `-WhatIf` first to see what it would do.

Every setup script keeps a local log of its run on your own machine: the script, the version, who ran it, its parameters (a key value is hidden) and every line it printed. It prints where the log is - the folder Entra Policy Suite/logs in your local application data folder. A script that another script starts writes into the same log.

<!-- community-scripts:setup -->

## The hybrid worker

Only needed when you have AD-synced users. See [Hybrid worker](hybrid-worker).

<!-- community-scripts:worker -->

## Move a configuration

Copy a configuration between installs, keep one as a file, or see what the rules of the older Entra Policy Suite scripts become. See [Import from the older scripts](move-from-v1).

<!-- community-scripts:move -->

## Update

You run nothing. Every installation updates itself at the nightly run to the release approved for the update ring you chose, installed between runs. On installations with a key from Invardia (Pro, trial, and Community installations that said yes to Invardia), a job asks invardia.com every 15 minutes for a newer Microsoft base image for the version you run and installs it at once. Each release is signed by Invardia and checked before it is installed.

Community asks invardia.com once a night which release is approved for its ring and sends no tenant data. With `-ConnectToInvardia yes` on line 2 the installation also sends status records through the Invardia support link (counts and states, plus what identifies the installation itself, such as its tenant id and web address); without it the installation stays anonymous.

## Files that ship but are not for Community use

| File | Why it is there |
|---|---|
| `Set-EpsApiAuth.ps1` | The API for applications, a Pro feature planned for a later release. It is switched off in this release and the script changes nothing. |

## What Community does not include

These are in the Pro editions only:

- **Support from Invardia:** the support service, the Support app and time-limited database admin access - each optional. In Community, help is on GitHub (see [Support](support)), and the Support app is optional there too.
- **Passkey rollout tracker** per persona.
- **Move to passkeys:** your users moved from MFA to passkeys step by step, with waves you start yourself.
- **Stale identity clean-up:** reviewed, approved, then disabled.
- **Exposure Clean-up:** the sign-off by the right people, then disable with one click. The facts of each account are in Community.
- **License optimization**, priced with your own price table.
- **Conditional Access policy as code:** zip, GitHub or Azure DevOps.
- **A 60-day trial.**

Pro Enterprise is one tenant with no user limit; Pro Business has the same for up to 1,000 users in scope in one tenant. API and MCP access for your own scripts and AI assistants is planned for a later release. Every feature of the Community edition stays free.

Questions: info@invardia.com.

Verified against Entra Policy Suite 2.1.93 on 2026-12-06
