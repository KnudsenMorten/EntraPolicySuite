# Access and audit

People sign in to the Entra Policy Suite web app with their Microsoft Entra account. Only people you assign to the web app's enterprise application can sign in, and Conditional Access applies to that sign-in like to any other app.

## Roles

| Role | Can |
|---|---|
| **Reader** | See every page except People & roles and Audit: rules, runs, tag changes, the identity report, the tamper events, Conditional Access, jobs and settings |
| **Admin** | Everything a Reader can, plus: stage and commit rule changes, run jobs (Preview or Apply), change schedules and most settings, accept or restore tamper events, export, and read the audit trail |
| **SuperAdmin** | Everything an Admin can, plus: grant and remove access, change the protection settings, every Conditional Access change (deploy a template, edit or copy a policy, move it to another stage, promote or roll back a new version, put it back from a backup, delete policies that are off, adopt and release policies), the Conditional Access groups and the Get Started steps, record the write grant of a change (see [A right for one change](rights-for-one-change)), make [Temporary Access Passes](temporary-access-pass), share saved views |

Someone who signs in and is not named on the People & roles page (**Administration > People & roles**) is a Reader. The last SuperAdmin cannot be removed.

## Grant access

On the **Access** page a SuperAdmin names a person by UPN and picks a role. The role is bound to that person's account in Entra ID, so a new account that later gets the same UPN does not inherit the role.

![The People & roles page](images/docs-access.png)

If nobody is SuperAdmin (for example the person who installed has left), someone who may start jobs in the install's resource group runs `Set-EpsWebAccess.ps1` once to name a new one. It starts the install's database setup job, which names the person only when there is no SuperAdmin; no database right is needed.

## The audit trail

Every change made in the web app is in the audit trail: who, when, the action, the target, the reason, the outcome (ok or refused), and the value before and after. This covers rules, tag types and values, condition types, commits and discards, settings, schedules, job requests, tamper decisions, access, Conditional Access adoptions, exports and saved views. A refused request is recorded too.

The audit trail is append-only for the product: every part of Entra Policy Suite and every person who uses it may only add and read audit rows - the database refuses them a change or delete. The database setup job is the server's admin and is not bound by this, and nor is an admin of your database server; turn on Azure SQL auditing to a store you control for a record outside the product's reach.

![The Audit page](images/docs-audit.png)

Admins and SuperAdmins open it on the **Audit** page: search it, filter it and export it as CSV.

## The change history

Besides the audit trail, every saved rule, tag type, value, condition type, scope and setting has its own history of versions. The side panel of a rule and the More info panel of a setting show it, and an earlier version can be put back as a new change.

Verified against Entra Policy Suite 2.0.16 on 2026-11-01
