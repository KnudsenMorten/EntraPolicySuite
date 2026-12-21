<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://invardia.com/brand/Invardia-EntraPolicySuite-Community-logo/horizontal/invardia-entrapolicysuite-community-horizontal-reversed.svg"><img alt="Invardia Entra Policy Suite Community" src="https://invardia.com/brand/Invardia-EntraPolicySuite-Community-logo/horizontal/invardia-entrapolicysuite-community-horizontal-colour.svg" width="460"></picture></p>

# Entra Policy Suite 2.1

Conditional Access management, user and device tagging, and identity reporting for Microsoft Entra ID - running in
your own Azure subscription as Container Apps with Azure SQL, with a web app your admins sign in to with Microsoft
Entra ID.

> **The older Entra Policy Suite scripts are unchanged** and stay on the [`v1` branch](https://github.com/KnudsenMorten/EntraPolicySuite/tree/v1)
> with their releases v1.0.1 and v1.0.2. Entra Policy Suite 2 is a new major: it can read their rule files and move them
> into its database (Settings > Import from the older scripts), and it never changes the scripts.

## What it does

| Feature | What you get |
|---|---|
| **User and device tagging** | Rules (persona, tag type, value, conditions) write tags to extension attributes on users and devices. Every run is planned first: you preview what would change, then switch a rule set to Apply. |
| **Tag tamper monitor** | A change to a watched tag that Entra Policy Suite did not make is found and alerted; you accept it or restore the tag. |
| **Conditional Access** | The template library as data, a review of your policies against it (template, stage, difference, break-glass), adopt / release, a documentation export, and stage buttons: a SuperAdmin moves an adopted policy one stage (Pilot1, Pilot2, Pilot3, Prod, back, or off) after seeing exactly what changes. Nothing changes a policy by itself. |
| **CA Policy Analyzer** | Analyse policies by persona or series (for example CA2 for the whole CA2xx series), and monitor them with alerts to the team that owns them. |
| **Identity report** | Every user with licences, sign-in activity, MFA methods, roles and devices, plus ready-made gap views; downloadable as a workbook. |
| **Hybrid worker** | For AD-synced users, a domain-joined Windows Server writes the tags in Active Directory. |

Every feature is **off** after the install, and a scheduled run only previews until you switch it to Apply.

## Install

Two lines in PowerShell 7 (Windows, macOS, Linux) or Azure Cloud Shell. You sign in in your browser; no PowerShell
modules, no Azure CLI, no secret.

```powershell
Invoke-WebRequest https://github.com/KnudsenMorten/EntraPolicySuite/releases/latest/download/Start-EpsInstall.ps1 -OutFile Start-EpsInstall.ps1
./Start-EpsInstall.ps1 -TenantId <tenant id> -SubscriptionId <subscription id>
```

This is the Community install. Pro customers install from invardia.com: <https://invardia.com/support/eps/>.
The 60-day trial uses the same Pro lines with `-Edition Trial` at the end of line 2; the license then arrives by itself. Pro and the trial are ordered at
invardia.com. Everything in Community stays in Community.
Community and Pro install, update and run the same way - the same installer, sign-in, jobs and settings, and every
installation updates itself at its nightly run; only the licensed features differ.

Line 2 downloads the release approved for your ring, checks that Invardia signed it, its size and its SHA-256, and installs.
To see the plan first, add `-WhatIf` at the end of line 2: it shows every step the installer would take - nothing is
created. A stopped install continues where it stopped when you run the same command again.

| Parameter | Default | What it is |
|---|---|---|
| `-TenantId` | (required) | Your Entra tenant id |
| `-SubscriptionId` | (required) | The subscription to install in |
| `-Location` | westeurope | The Azure region |
| `-ResourceGroup` | rg-eps | The resource group to install into (an install made before 2.0.55 in rg-entrapolicysuite is found and kept) |
| `-Edition` | what the downloaded copy installs (here: Community) | Community, Trial or Pro. Trial = the 60-day trial of Pro; the license arrives by itself, and after the trial the Pro features switch off - nothing is deleted. A re-run keeps the edition. |
| `-Version` | the release of your ring | Only the release approved for your ring installs; another version is refused |
| `-ConnectToInvardia` | asked once (no) | `yes` connects this installation to Invardia: health reports (numbers and states only) and updates on request. `no` keeps it anonymous: it then sends nothing but the nightly question which release is approved. |

### Private network

Add `-PrivateNetwork` to the same line to install inside your own virtual network: the web app gets no public address
(you reach it from your network, still behind the Entra sign-in), and the database, Key Vault, job queues and container
registry are created with public access off and reached through private endpoints and private DNS zones.

```powershell
./Start-EpsInstall.ps1 -TenantId <tenant id> -SubscriptionId <subscription id> -PrivateNetwork
```

| Parameter | What it is |
|---|---|
| `-VnetId` | Your existing virtual network (same region); without it the install creates one from `-VnetAddressPrefix` (default 10.230.0.0/24) |
| `-AppsSubnetName` / `-EndpointsSubnetName` | The subnets for the apps and for the private endpoints (created when missing) |
| `-PrivateDnsZonesResourceGroupId` | Use your central private DNS zones instead of zones in Entra Policy Suite's resource group |
| `-HubVnetId`, `-PeerToHub`, `-LinkZonesToHub` | Peer with your hub network and link the zones to it (both off by default) |

A private install runs from any machine that reaches Azure Resource Manager: the DNS check and the database setup run
inside your network as one-time jobs. It checks DNS inside your network before it touches any data, prints the DNS
records your network needs when a name does not resolve (and what your network blocks, source to destination and
port), and continues where it stopped when you run it again. It also
writes a hand-off list (and a ready-to-run script for your hub network's owner). An existing public install moves to
the private network with the same command and `-PrivateNetwork`.

**Rights for the person who installs:** Owner on the subscription, and Global Administrator or Privileged Role
Administrator in Microsoft Entra ID (for the engine's Microsoft Graph and Exchange Online permissions and the web app's
sign-in registration).

**What it creates, in one resource group:** three managed identities (engine, scheduler, web app - no client secrets,
no certificates), an Azure SQL database (Microsoft Entra authentication only), a container registry with the image
built inside it, a Container Apps environment with the jobs and the web app, a storage account for the job queues, a
Log Analytics workspace and a Key Vault. The installer's help (`Get-Help ./tools/setup/Install-EntraPolicySuite.ps1
-Full`) lists every permission it grants and why.

## After the install

1. Open the web app address the installer prints and sign in - you are its first SuperAdmin.
2. Optional: `tools/setup/Initialize-EpsMailSender.ps1` sets up the shared mailbox the alerts are sent from.
3. Optional: Settings > Import from the older scripts in the web app brings the rules and settings of the older scripts over (upload the files, see the plan, approve).
4. Switch a feature on in Settings, preview, then go live.

## Documentation

The full documentation, page by page with screenshots, is in [docs/public/docs](docs/public/docs) (the same pages as on invardia.com):

- [What Entra Policy Suite does](docs/public/docs/overview.md)
- [Install Entra Policy Suite](docs/public/docs/install.md)
- [Get Started](docs/public/docs/get-started.md)
- [Community edition: the scripts you run](docs/public/docs/community-scripts.md)
- [Rules](docs/public/docs/rules.md)
- [Tag types and conditions](docs/public/docs/tag-types-and-conditions.md)
- [Conditional Access](docs/public/docs/conditional-access.md)
- [Temporary Access Passes](docs/public/docs/temporary-access-pass.md)
- [EPS-assigned groups](docs/public/docs/targeting-groups.md)
- [A right for one change](docs/public/docs/rights-for-one-change.md)
- [Identity report](docs/public/docs/identity-report.md)
- [Exposure Clean-up](docs/public/docs/exposure-cleanup.md)
- [Move to passkeys](docs/public/docs/move-to-passkeys.md)
- [Tamper monitor](docs/public/docs/tamper-monitor.md)
- [Waiting for approval](docs/public/docs/commit-queue.md)
- [Jobs and runs](docs/public/docs/jobs-and-runs.md)
- [Alerts and reports](docs/public/docs/alerts-and-reports.md)
- [Access and audit](docs/public/docs/access-and-audit.md)
- [Settings](docs/public/docs/settings.md)
- [Hybrid worker](docs/public/docs/hybrid-worker.md)
- [Import from the older scripts](docs/public/docs/move-from-v1.md)
- [Security](docs/public/docs/security.md)
- [Support](docs/public/docs/support.md)
- [Start a 60-day trial](docs/public/docs/trial.md)
- [Frequently asked questions](docs/public/docs/faq.md)

## Folders

| Folder | What is in it |
|---|---|
| `engine` | the engine: shared libraries, condition types, Conditional Access templates, settings |
| `sql` | the database schema (idempotent, additive) and each part's database grants |
| `tools/setup` | the scripts a person runs, each with its `.doc.json` |
| `tools/eps-engine`, `tools/eps-web`, `tools/eps-hybrid-worker` | the engine image, the web app and the hybrid worker |

## Licence

The Community edition: PolyForm Shield 1.0.0 - see [LICENSE](LICENSE) (use, change and run it, also commercially in
your own organisation - not to offer a product that competes with it). Entra Policy Suite Pro is not part of this copy; it
comes under its own commercial licence with the Pro package. Versions published before this licence keep the licence
they were published with. What each release brings, in plain words: [WHATSNEW.md](WHATSNEW.md) (also in the app under
Help > What's new). The full release notes: [RELEASENOTES.md](RELEASENOTES.md).
