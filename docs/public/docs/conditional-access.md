# Conditional Access

The Conditional Access page shows your policies next to the Entra Policy Suite template library: which template each policy comes from, which stage it is in, whether it still matches its template, and whether it excludes your break-glass accounts. Only a SuperAdmin changes a policy here - enforced by the engine, which checks the person's role when it applies the change - and every change is shown first and confirmed once: deploy a template, edit or copy a policy, move an adopted policy to another stage - Pilot1, Pilot2, Pilot3 or Prod, or Disable - promote or roll back a new version, and delete policies that are off. Everything else on the page only reads.

## The template library

The release ships 111 Conditional Access templates, CA000 to CA800, by persona (global, admins, internal users, external users, guests, service accounts, shared devices, shared mailboxes, Teams Rooms, break-glass accounts and more). A template names groups and accounts by their role (the break-glass group, the pilot group of the policy, the internal users group); the actual names come from your settings, never from the template.

![The template library](images/docs-ca-templates.png)

### Deploy a template

The **Templates** view shows which templates are in your tenant already. A SuperAdmin deploys a template as a new policy with **Deploy** (one template) or **Deploy (off)** (the selected ones). Before anything is sent you see the policy it creates, every group it uses and whether each group is in your tenant. The new policy starts **off** (Initial) or **report-only for the pilot group** (Pilot1). Groups it needs that are missing are listed, and you create them in the same window first. The policy is adopted at once; move it through the stages from its page. A template that is in your tenant already is not deployed again.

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

When one of a policy's groups has a twin - the Dynamic group and the Assigned group made for the same purpose - the row's **Actions** menu also has **Change targeting ...**. It lists each such group with its state, and you can switch it to its twin in the same include or exclude slot: from the Dynamic group to the Assigned group, or back. The preview names the people who gain or lose the policy and says whether the switch can go ahead (an exclude slot needs nobody missing, an include slot needs the two groups to match). A SuperAdmin who manages the Conditional Access package sends it; nothing else in the policy changes, and a roll back is offered afterwards.

### Use EPS groups or Entra dynamic groups

A row's **Actions** menu has **Use EPS groups ...** and **Use Entra dynamic groups ...**: each group in the policy is replaced by its twin of the type you chose. **Roll back to the groups before ...** in the same menu undoes a policy's last switch: every group that switch replaced goes back together, in one change, and the preview names them. A group whose place in the policy was changed since is left as it is. A switch that was sent but that Entra did not confirm can be rolled back the same way. When the package needs a second approver, the groups go back one at a time. Select several policies and the same two actions are on the selection bar. Before anything is sent you see one preview:

- every policy and every group swap;
- **Users in scope** per policy: the people the policy reaches through these groups now and after the switch, for example *Users in scope: 1,234 now -> 1,234 with EPS groups - the same people*. When they are not the same people, the line is red, says how many more and fewer, and **See who** lists them by name. Such a policy waits until both groups hold the same people: **Read the members again** on both groups (or wait for the next sync), then open the switch again - or accept the differences on Move to EPS groups. A policy whose users in scope cannot be known yet (a group's member list is not stored) waits the same way;
- the policies that cannot switch yet, first in the preview: how many there are per reason and what releases them, then each policy by name. They are left out; the others go ahead, and the result says how many were left out and why. A policy that is not adopted is one of them: adopt it first. Two groups that are both empty can switch when their members were read and verified.

You confirm once. Each policy is then checked again, backed up, checked for the break-glass accounts, switched and read back, one at a time, and each result is shown. A SuperAdmin who manages the Conditional Access package sends it.

People added by hand to an EPS group are named in the dialog and accepted there before the switch.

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

## Documentation and export

The **Documentation** view is the Conditional Access documentation as a table: one row per policy, with users, groups, roles, applications, platforms, locations, grant and session controls, every id resolved to a name where the engine could read it. Export it as Excel or CSV.

![The Conditional Access documentation](images/docs-ca-documentation.png)

## Rights

The engine reads with `Policy.Read.All`, `RoleManagement.Read.Directory`, `GroupMember.Read.All` and `Application.Read.All` (application names). It holds `Policy.ReadWrite.ConditionalAccess` for the actions a SuperAdmin approves - the stage move, edit and copy, deploy, and testing / promoting / rolling back / removing a template version: the engine reads the policy again, changes it only if it is unchanged since you looked and the break-glass accounts stay excluded, and reads it back. With `Group.ReadWrite.All` and `AdministrativeUnit.ReadWrite.All` it creates and keeps the groups the policies use (Conditional Access > Groups > Create groups) - each change only when a SuperAdmin approves it - and a stage move sets the policy's dynamic pilot group for the stage first.

Verified against Entra Policy Suite 2.0.16 on 2026-11-01
