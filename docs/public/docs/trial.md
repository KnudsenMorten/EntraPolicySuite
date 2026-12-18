# Start a 60-day trial

The trial is Entra Policy Suite Pro for 60 days, in your own tenant and your own Azure subscription. It installs exactly
like Pro: the same installer, the same sign-in, the same jobs and settings. Only the license is different - it ends after
60 days. You never paste or upload a license: the installation asks Invardia for it by itself.

## 1. Take the trial at invardia.com

Start the trial at [invardia.com/trial](https://invardia.com/trial/) with the tenant you will install into. The trial is
for that one tenant.

## 2. Install with -Edition Trial

Two lines in PowerShell 7 or Azure Cloud Shell. Line 1 downloads the Pro launcher from invardia.com; line 2 installs, with
`-Edition Trial` at the end:

```powershell
Invoke-WebRequest https://invardia.com/support/eps/Start-EpsInstall.ps1 -OutFile Start-EpsInstall.ps1
./Start-EpsInstall.ps1 -TenantId <tenant id> -SubscriptionId <subscription id> -Edition Trial
```

You need the same rights as for any install - see [Install Entra Policy Suite](install). Add `-WhatIf` at the end of
line 2 to see the plan first; nothing is created in Azure.

The installer records the installation as a trial. Right after the install the update job runs once and asks Invardia for
the license of your tenant; Invardia hands out the trial for that tenant by itself, and the installation checks the
license (that it comes from Invardia and is for this product, your tenant and these dates) before it stores it. Nobody has to approve it by hand.

## 3. See the trial in the web app

Open **Administration > License**. The edition reads **Pro (trial)**, and **Valid** shows the day the trial started and
the day it ends. The Pro features are listed below it with **On here** for each one. The header shows the Pro logo while
the trial runs.

The trial has every Pro feature for one tenant. Everything Community does is there as well and stays there.

## After 60 days

- When the trial license ends, the Pro features switch off and Entra Policy Suite goes on as Community. The header and
  Administration > License then say Community.
- Nothing is deleted: your rules, tags, settings, runs, backups and audit trail stay in your database, and every
  Community feature keeps working.
- Order Pro at invardia.com to keep the Pro features. The Pro license arrives the same way the trial did - the
  installation asks for it by itself, with no new install and no change to the installation.
- To stop altogether, remove the installation - see [Install Entra Policy Suite](install).

## An installation you already have

- A Community installation: run the same two lines with `-Edition Trial`. The installation is updated in place and keeps
  everything it has; it then asks Invardia for the trial license by itself.
- Running the install again later (for example with `-Resume`, or to add a right) keeps the edition the installation
  has: a run without `-Edition` never turns a trial or Pro installation back into Community.

Verified against Entra Policy Suite 2.1.93 on 2026-12-06
