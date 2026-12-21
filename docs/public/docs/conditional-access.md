# Conditional Access

The Conditional Access page shows your policies next to the Entra Policy Suite template library: which template each policy comes from, which stage it is in, whether it still matches its template, and whether it excludes your break-glass accounts. Only a SuperAdmin changes a policy here - enforced by the engine, which checks the person's role when it applies the change - and every change is shown first and confirmed once: deploy a template, edit or copy a policy, move an adopted policy to another stage - Pilot1, Pilot2, Pilot3 or Prod, or Disable - promote or roll back a new version, and delete policies that are off. Everything else on the page only reads.

## The template library

The release ships 137 Conditional Access templates, CA000 to CA802, by persona (global, admins, internal users, external users, guests, service accounts, shared devices, shared mailboxes, Teams Rooms, break-glass accounts and more). A template names groups and accounts by their role (the break-glass group, the pilot group of the policy, the internal users group); the actual names come from your settings, never from the template.

![The template library](images/docs-ca-templates.png)

### Deploy a template

The **Templates** view shows which templates are in your tenant already. A SuperAdmin deploys a template as a new policy with **Deploy** (one template) or **Deploy (off)** (the selected ones). Before anything is sent you see the policy it creates, every group it uses and whether each group is in your tenant. The new policy starts **off** (Initial) or **report-only for the pilot group** (Pilot1). Groups it needs that are missing are listed, and **Create the groups and deploy** makes them, with their administrative units, before the policy. The policy is adopted at once; move it through the stages from its page. A template that is in your tenant already is not deployed again.

Some templates cannot be deployed in every tenant. They are named with the reason, and the other templates you selected go on:

- **The app is not in your tenant yet** (the Microsoft Intune Enrollment templates, CA206 and CA256). The setup adds it. Where it is still missing, the window shows one command with this install's values that adds it. A Global Administrator runs it; the window sees the app by itself within a minute or two.
- **Global Secure Access** (CA210 and CA260). These two come in the next version, so they are left out for now.

### Test a new version next to your policy

When a release brings a newer version of a template, the policy's page shows **Test a new version**. It creates a second policy, named with the new version (for example `CA200-v1.1-...`), report-only for the pilot group; your policy is not touched. When the new version is ready:

| Action | What happens |
|---|---|
| **Promote** | The new version is turned on with the template's Prod targets first; then your old policy is turned off and renamed with its version. It is kept. |
| **Roll back** | The old policy is turned back on as it was before the promote first; then the new version is turned off. |
| **Remove the old version** | After a promote, the old policy (off) is deleted from your tenant. You type its name to confirm. |

Each is a SuperAdmin's action. Both policies are read again first; the change is refused when one of them changed since you looked, or when the result would no longer exclude the break-glass accounts.

## Your policies

The engine reads every Conditional Access policy (read only) when the CA Policy Analyzer job runs, or when an admin chooses **Read the policy list**. For each policy the page shows:

| Column | What it says |
|---|---|
| Template | The template the policy comes from, by the CA number in its name. A policy made by hand has none. |
| Impacted | How many users the last analysis found impacted, as a link that opens that analysis. Every policy that is on or report-only is analyzed once a day, so the number is normally from today; a number older than 36 hours shows its date under it. **not analyzed** means there is no analysis yet, for example because the policy is off. Sort by it, or filter it on **0**, **1 or more** or **not analyzed**. It is exported with the table. |
| Stage | Read from the policy's real state: Initial (off), Pilot1 (report-only), Pilot2 / Pilot3 (on for a pilot group), Prod (on for everyone), or Custom |
| Analysis | Hidden at first - show it under **Columns**. The date of the last analysis (a link to it), or **requested** / **running** for an analysis you asked for. Point at it for the whole line. |
| Monitored by | The monitors whose runs covered the policy in the last 14 days |
| Findings | The open monitor findings for the policy |
| Compared | **As the template**, or **differs** with the number of differences. Groups, users, roles and locations are compared by name. |
| Break-glass | **excluded**, or **MISSING** when the policy does not exclude the break-glass group and accounts |
| Adoption | Whether you recorded that this policy is managed with Entra Policy Suite |

![The Conditional Access page](images/docs-ca-policies.png)

Open a policy for its body with every id resolved to a name, the differences from its template field by field, and its documentation row.

A row's **Actions** menu starts a read-only analysis of who the policy hits (its sign-ins); the row shows **requested** at once and the result when the engine is done. Once a day, at 05:00 in your installation's time zone, Entra Policy Suite analyzes every policy that is on or report-only by itself. The sign-ins of the last 24 hours are read once for all of them, and a policy one of your own monitors analyzed in the last 24 hours is left out. This run only reads and sends no mail. Its result lists the impacted users; the counts cover everyone in scope. Switch it off under **Settings > CA Policy Analyzer > Analyze every policy daily**.

A monitor runs such an analysis on a schedule of yours, with its own policies and mail recipients; its name may hold letters, digits, spaces, `-`, `_` and `.`.

Who fills the groups is one choice for all policies, on the **Groups** page. Switching it moves every policy after a check; a single policy has no choice of its own. **Roll back to the groups before ...** in a row's **Actions** menu undoes the last switch of that policy: every group it replaced goes back together, in one change, and the preview names them. See [Groups](targeting-groups).

### Pilot members

**Pilot members ...** on the selection bar, and on the **Targeting** card of a policy, shows who the Pilot tag brings in and who you added by name in the pilot group of each selected policy. You add or take out people for all of them in one go, with an optional end date per person. See [EPS-assigned groups](targeting-groups#pilot-members).

## Adopt

**Adopt** records that a policy is managed with Entra Policy Suite; **Release** removes the record. Both are records only - nothing in the tenant changes - and only a SuperAdmin makes them. A policy you do not adopt is listed and compared, nothing more.

With **Conditional Access monitor (adopted policies)** switched on (Settings > Conditional Access, SuperAdmin), an alert mail goes out when an adopted policy changes from what was recorded, or no longer excludes the break-glass accounts. Entra Policy Suite never acts on such a change: what happens next is your decision.

### Put back or Keep a policy changed outside Entra Policy Suite

When an adopted policy changed from what was recorded, its finding has two buttons (SuperAdmin):

- **Put back ...** shows every setting that changes first, with the break-glass check on the result. When you confirm, the policy is read again, checked again, backed up, and the recorded version is written to your tenant and read back. A put back that would leave the break-glass accounts without their exclusion is not sent. **Undo** on the policy's history reverses it.
- **Keep ...** makes the policy as it is now the recorded version. Nothing in your tenant changes; the finding closes.

The policies are read and checked every hour, inside the hourly targeting read (or inside the next scheduled run when that job is off) - no extra job and no extra cost. The break-glass check looks at **every** policy, also the ones you have not adopted. A changed policy names who changed it, from the Entra audit log. Home and this page say **Policies last checked** with the time. A check that could not read the policies is shown in red and mailed once.

## Exclude a user until a date

**Conditional Access > Policies > Exclude until a date** leaves one user out of your policies for a while - for example while a phone is replaced - and ends by itself. A SuperAdmin gives the user, the last day (at most 90 days ahead) and a reason, and chooses **Check**: the preview lists the exclude groups and the policies the exception covers. When you confirm, Entra Policy Suite adds the user to each policy's own exclude group; no policy is changed. After the last day, the next run of Entra Policy Suite takes the user out of the groups it added the user to (a group the user was in before is left as it is). **End now** ends an exception early.

One user at a time: never all users, a group or a list. The break-glass accounts are never given an exception. The page lists the active exceptions with their end dates, and the ones that ended in the last 30 days. Every exception, every end and every removal is in the audit trail.

## Registration

**Conditional Access > Authentication methods** is where you ask people to register a passkey, and see who has one. You do it wave by wave: pick the people of a wave, start it, and follow how many are registered and how many are missing. A deadline only lists who is missing. It never blocks anyone.

- A change to the sign-in method settings, also the start and the end of a wave, waits on **Operations > Jobs > Pending changes** until a right is given for it. See [A right for one change](rights-for-one-change).
- For people who cannot register by themselves, a SuperAdmin makes one-time passes under **Temporary Access Pass for the missing**. See [Temporary Access Passes](temporary-access-pass).

## Documentation and export

The **Documentation** view is the Conditional Access documentation as a table: one row per policy, with users, groups, roles, applications, platforms, locations, grant and session controls, every id resolved to a name where the engine could read it. Export it as Excel or CSV.

![The Conditional Access documentation](images/docs-ca-documentation.png)

## Rights

The engine reads with `Policy.Read.All`, `RoleManagement.Read.Directory`, `GroupMember.Read.All` and `Application.Read.All` (application names). It holds `Policy.ReadWrite.ConditionalAccess` for the actions a SuperAdmin approves - the stage move, edit and copy, deploy, and testing / promoting / rolling back / removing a template version: the engine reads the policy again, changes it only if it is unchanged since you looked and the break-glass accounts stay excluded, and reads it back. With `Group.ReadWrite.All` and `AdministrativeUnit.ReadWrite.All` it creates and keeps the groups the policies use (**Groups**, Create the missing groups) - each change only when a SuperAdmin approves it - and a stage move sets the policy's dynamic pilot group for the stage first.

The rights to change sign-in method settings and to make Temporary Access Passes are not among them. They are given for one change at a time. See [A right for one change](rights-for-one-change).

Verified against Entra Policy Suite 2.0.16 on 2026-11-01
