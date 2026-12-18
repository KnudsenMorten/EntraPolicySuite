# What Entra Policy Suite does

Conditional Access policies, dynamic groups and access reviews only work when every identity and device carries the right tag. In most tenants nobody can say with confidence which accounts are admins, which are service accounts, which are shared devices or guests - and a label that is wrong or missing quietly takes an account out of the policy that should protect it.

Entra Policy Suite gives every user and device its tags from rules you control, writes them into extension attributes in Entra ID (and in Active Directory for synced users), watches those tags for changes it did not make, and shows the identity gaps in your tenant as a report you can filter. It runs in your own Azure subscription. These docs cover Community and Pro; a Pro feature says so.

## What you get

| Area | What it does |
|---|---|
| **Rules** | One rule per persona and tag type, with its conditions. You edit them on a page that works like a spreadsheet: select, copy and paste to and from Excel, fill down, duplicate, move, switch on and off. See [Rules](rules). |
| **Waiting for approval** (the commit queue) | A saved change waits until an admin commits it. Nothing reaches the directory the moment someone types. See [Commit queue](commit-queue). |
| **User and device tagging** | A job reads every user and device, decides each tag from the rules, and writes only what differs. Cloud users and devices are written through Microsoft Graph; AD-synced users are written in Active Directory by the hybrid worker. See [Jobs and runs](jobs-and-runs). |
| **Hybrid worker** | A small service on a domain-joined Windows server. It writes the tags of AD-synced users and reads AD for the rules and the identity report. No inbound connection, no password. See [Hybrid worker](hybrid-worker). |
| **Identity report** | A daily, read-only snapshot of every user and device: MFA, sign-in, licenses, Active Directory and Intune. Each view is a gap with a severity, what it means and how to close it. See [Identity report](identity-report). |
| **Tamper monitor** | Finds a change to a watched tag that Entra Policy Suite did not make, and alerts you. See [Tamper monitor](tamper-monitor). |
| **Conditional Access overview** | Every Conditional Access policy matched to its template, with its stage and what differs. A SuperAdmin moves an adopted policy to another stage after seeing what changes. See [Conditional Access](conditional-access). |
| **EPS-assigned groups** | The groups your Conditional Access policies and Intune profiles target, described once per package: the group name, the Entra dynamic rule and the expected members come from one definition, and you create the Dynamic group, the Assigned group or both from it. See [EPS-assigned groups](targeting-groups). |
| **Alerts and reports** | Every list as CSV or Excel, mailed on a schedule with **Mail this**, and alert mails per kind of problem. See [Alerts and reports](alerts-and-reports). |
| **Settings, access and audit** | Every behavior is a setting with an explanation. Three roles. Every change is in an audit trail. See [Settings](settings) and [Access and audit](access-and-audit). |

## How it works in one picture

1. **Rules decide.** A rule says: users whose UPN starts with `adm-` get the Classification `Internal_Admin_Cloud` and the Authentication tag `Internal_Admin_Cloud_FIDO`.
2. **A job plans.** On its schedule, the tagging job reads everyone and works out every change, with the old value, the new value and the rule behind it.
3. **The plan is applied.** In Preview mode the plan is only recorded. In Apply mode each change is written, and each one is listed on the Tag history page.
4. **Your policies follow.** Dynamic groups read the tags, and your Conditional Access policies target those groups.
5. **The tags are watched.** A change that the engine did not make is reported with who made it and what it means.

## Who it is for

- Identity and security teams who run Conditional Access by persona (admins, internal users, guests, service accounts, shared devices, Teams Rooms).
- Teams that used the older Entra Policy Suite scripts and want the same rules in a managed service with a web app. Their rule files import as they are. See [Import from the older scripts](move-from-v1).

## The pages of the web app

The menus are grouped by area: Get Started first, then Home, Tagging, EPS-assigned groups, Conditional Access, Intune, Operations, Administration, Security and Help. Each area has at most four tabs; a further page is a button on the tab it belongs to (for example **Operations > Jobs** has the **Hybrid worker** button). An old link opens the page in its new place, and each page title matches its menu label.

The Operations menu (2.1.135): **Home** is one link again; **Operations** holds Jobs, Runs, Guards and Audit; **Security** holds Tamper Detection of Attribute Changes, Identity Gaps and Release timeline. Every other page is a button on the tab it belongs to (for example Backups / Undo on Runs, Hybrid worker on Jobs, Support reads on Audit). Bookmarks and links to the old places still work.

**Needs your attention**: on every page, a red count in the menu means a run needs you. Clicking it opens **Operations > Runs** with the box "Needs your attention": each problem in one line, with **Open the run**, **Run again** and **Mark as seen**. The counts refresh every minute and clear when the job's next real run succeeds.

| Menu | Page | What it is |
|---|---|---|
| Get Started | Get Started | The first menu item, with the number of required steps still open (it stays when all are done). What Entra Policy Suite needs before it works, step by step with the real fields, checked against your tenant. See **Get Started** below and [Get Started](get-started). |
| Home | Home | Fact tiles first: users and devices in the last tagging runs, identity gaps High and Medium, adopted Conditional Access policies with drift and break-glass findings, guard holds, jobs that need attention, the version and update ring. Each tile opens its page; a fact that could not be read says unknown. Below the tiles, what needs attention: open tag changes, runs, findings; while a required Get Started step is open, the next one to finish |
| Conditional Access | Policies | Your policies against their templates: adopt, deploy, edit, clone, stage moves, versions, remove. The **Guidance and targeting** tab has every policy with its guidance, linked groups, break-glass and targeting checks, and the switch from a Dynamic group to its Assigned twin after a preview. See [Conditional Access](conditional-access). |
| Conditional Access | Groups | The administrative units and the groups your policies use, as the type you chose: which are there, which are missing, and whether each has the people who should be in it. Create them here. The buttons above the list show only the groups that are **Ready**, **Missing**, **Check it**, **Not used** and so on; give a choice a name and it is kept in your browser as a saved view. See **Targeting naming** below. |
| Conditional Access | Templates | The template library of this release; the **Updates** tab shows what a newer library brings - you decide what to take |
| Conditional Access | Sign-in impact | Who a policy blocked or challenged in the sign-ins, and why; monitors that mail when users are impacted |
| Conditional Access | Policies: the **Documentation** button | Every policy with its ids resolved, as Excel or CSV |
| Conditional Access | Policies: the **Named locations** button | The Azure service-tag named locations Entra Policy Suite keeps, and the duplicates of their names to remove |
| Conditional Access | Policies: the **Policy as code (Pro)** button | Your policies as JSON in Git |
| Intune | Assignments | Who gets each Intune policy and app: its assignments and filters; **Assign to a group** adds a group, after a preview |
| Intune | Groups | The Intune targeting groups by management, tier, operating system, join and language, with their members, and the same filters and saved views |
| Intune | Waiting requests | Prepared Intune changes that wait for their write grant; the person who asked runs a granted one with **Run it now** |
| Tagging | Rules, Test runs | The rules that set the tags, and test runs on the people you pick. See [Rules](rules). |
| Tagging | Tag values | The tags Entra Policy Suite writes and their values; the **Condition types** tab has what a rule can test. See [Tag types and conditions](tag-types-and-conditions). |
| Tagging | Tag history; Rules: the **Waiting for approval** button | Every tag written; changes waiting for an admin. See [Jobs and runs](jobs-and-runs) and [Commit queue](commit-queue). |
| EPS-assigned groups | Groups, Definitions, Move to EPS groups, Reports; Groups: the **Package settings** button | Every targeting group of every package with its actions (members, Edit logic, Create Assigned twin, Check, export); tick several rows to pause, resume or delete them in one go, after a plan; the definitions of each package, edited in the configurator, from which you create a group's Dynamic group, its Assigned group or both; the one switch **EPS fills groups** (off by default: Entra dynamic rules fill the groups), each package's stops, **Creating groups** and people. See [EPS-assigned groups](targeting-groups). |
| EPS-assigned groups | Groups: the **Why is it in scope?** and **Not linked - can be deleted** buttons; Definitions: the **Dimensions** and **Custom packages (Pro)** buttons | Why a user or device is in a group; what each dimension reads; the groups whose name follows no package and that nothing uses; your own packages (a SuperAdmin makes them). See [EPS-assigned groups](targeting-groups). |
| Security | Identity Gaps, with the **Passkey rollout**, **Stale identities** and **License optimization (disabled users or no sign-in)** buttons | Users and devices, the gaps by severity, follow-up actions (the three buttons are Pro). License optimization lists the licenses on disabled accounts and on accounts with no sign-in for a while, and also licenses held twice and plans switched off for everyone. See [Identity report](identity-report). |
| Operations | Jobs, Runs, Guards | Each job with its schedule and **Run now**; every run with its log; what a safety limit holds and how to let it through. See [Jobs and runs](jobs-and-runs) |
| Operations | Runs: the **Backups / Undo** button | The backups of your policies and tagging (the newest 30 nightly ones by default, and the others for 30 days); put something back, undo a change |
| Operations | Audit, with the **Support reads** button | Every change made in Entra Policy Suite and who made it; every read Invardia made through the support query. See [Access and audit](access-and-audit). |
| Operations | Jobs: the **Hybrid worker** button | The AD worker: its scheduled task, AD domain, queue, connection test, how to add one. See [Hybrid worker](hybrid-worker). |
| Administration | People & roles | Who may use the app and their role (**App access**), and who manages each targeting package (**Package access**). See [Access and audit](access-and-audit). |
| Administration | Settings | Every setting, one area at a time, with a search across all areas. See [Settings](settings) |
| Administration | Alerts & reports | Every report and alert mail in one place: who gets what, how often, the alert kinds and level. Start a report with **Mail this** next to a list's export. See [Alerts and reports](alerts-and-reports). |
| Administration | Settings: the **Optional components** button | What is optional, whether it is on, which rights are missing and the script that adds them |
| Administration | License | Community or Pro: the edition, validity, users against the license, the Pro features |
| Administration | Settings: the **Import from the older scripts** button | Only if you used the older Entra Policy Suite scripts: upload their files, see the plan, approve. See [Import from the older scripts](move-from-v1). |
| Administration | Settings: the **API & MCP (Pro)** button | With Pro, in a later release, your own scripts and AI assistants use it with your own sign-in and role (switched off in this release) |
| Security | Tamper Detection of Attribute Changes | Changes to watched tags made outside Entra Policy Suite. See [Tamper monitor](tamper-monitor). |
| Security | Release timeline | Each security image release for this install: detected, work started, and when each update ring got it. See [Jobs and runs](jobs-and-runs). |
| Help | What's new, API reference | What each release brings; the API route by route |

Each page's title is its menu label. The Conditional Access pages follow the role a person has in the Conditional Access package, and the Intune pages the role in the Intune package: while nobody is named in a package, everyone keeps the access their Entra Policy Suite role gives; once a SuperAdmin names people in it (**Administration > People & roles > Package access**), a person sees and changes only what the smaller of the two roles allows. The app checks every call again. A change to your tenant is confirmed once, under a red **Changes your tenant** banner. After **Save** or **Create** the dialog closes at once; a small panel at the bottom right follows each change you sent (Waiting to start, Applying, Checking, Done or Failed with what to do), also while you move to another page. Simpler tables and dialogs (2.1.135): a table shows only the controls it needs, and a dialog says in one sentence what will happen.

**What is switched off.** Under the title of every page, an amber bar names what is switched off in that page's area and can be why something there does not work: a feature switch that is off, **EPS fills groups** switched off (Entra dynamic rules fill the groups), a kill switch or a stop, a job switched off or set to run only on **Run now**, no alert mail sender, a hybrid worker that does not report, a right still missing, or a Pro feature on a Community license. Each line says what it stops, links to where it is turned on (**Turn on: ...**) and names who can do it. Home, Get Started and Settings show the whole list. The settings are read again at every page load (since 2.1.131): a setting you turn on leaves the bar at the next page load.

## Get Started

**Get Started** is the first item in the menu: seven steps, then you can start. What a module needs is in the module's own **Set up**. While a step is open, the menu item shows how many, and **Home** says **Finish setup - next:** with the next step to finish, what is still open in it, and a link to it. The full page is [Get Started](get-started).

The page shows **N of M steps done**, a progress bar, and one chip per step: a check mark for a step that is done, **!** for one that is still open. Each step has its own card, **STEP X OF N**, with one sentence on what the step is for and what is still open.

| Step | What it covers |
|---|---|
| 1. Access | Who may use Entra Policy Suite: at least two named SuperAdmins, and the Admins and Readers |
| 2. Tenant and rights | The install's names and time zone, and the rights the engine always needs in your tenant |
| 3. Mail sender and alert recipients | Who the alert mails come from and who gets them, with **Send a test mail** |
| 4. Conditional Access for this app | Your own Conditional Access policy protects the sign-in to Entra Policy Suite. You make the policy in the Microsoft Entra admin center and confirm it here. |
| 5. Who fills the groups | Entra Policy Suite, from the tags (**EPS-assigned**, filled in for you), or Microsoft Entra, from a rule (**Entra dynamic**). No group is made here. |
| 6. Names | How the names of new groups and policies start: **EPS_** or your own, with examples. Nothing you have is renamed. |
| 7. Modules | What you want to use: user tagging, device tagging, Conditional Access, Intune, the identity report. None is also fine. |Each module that is on has its own **Set up** on its own page, with the same kind of steps: Conditional Access (break-glass accounts, authentication strengths, named locations, templates) and Tagging (attributes and rules, mode, hybrid worker). Do it when you want to use the module. See [Set up a module](get-started#set-up-a-module).

How a step works:

- A step shows its real fields - the same fields as on the Settings page, writing the same setting. People and mailboxes are found by name (type part of a name and pick from the list), and fields with known values are lists you can search - the time zone, the region, the authentication strengths, the named location and the AD OU patterns (built from the AD domains your hybrid workers reported; you can also type your own).
- **Simpler tables and dialogs:** a table with fewer than 10 rows has no search, column or export toolbar (a list that grows keeps it); a dialog says in one sentence what will happen, lists it, and has one button named after the action (and Cancel).
- **Save & next** (or **Save & exit**, or **Save & finish** on the last step) saves the fields the way the Settings page does: the change is checked, is applied by the engine and is read back, and the page then says what the store holds. A save that is refused stays on the step, with the reason under its field. A step with nothing to save has **Next** (or **Exit**). **Previous** goes back one step and saves nothing. Enter in a field is **Save & next**. A step whose fields your role cannot change says who can. After the last step the page says that everything required is done, or which required steps are still open.
- Everything a step needs is done in the step itself, not on another page:
  - **Mail**: the mode, the sender and the alert recipients (picked by name), **Send a test mail**, and the script an Exchange admin runs once for the sender mailbox.
  - **Tag attributes and rules**: **Set its attribute** on a tag type that has none, and **Add ... to "Never tag these users"** for the AD Connect sync account.
  - **Hybrid AD worker**: the workers and how they report, the three commands that add a worker, and **Test the connection**.
  - **Templates that need an input**: the template list with a **Deploy** button each.
  - What is done outside Entra Policy Suite (a group's members, an authentication method in the Microsoft Entra admin center, your own Conditional Access policy for this app) is said in words with who does it; a confirmation you save is what marks such a step done.
  - Each step ends with a small **Also on its own page** line, for when you want the full page.
- A step that depends on your tenant shows what **Check the tenant** found (it only reads the tenant), worst first, each with **How to fix**: a button that creates or fills in what is missing, the command to run with this install's values filled in and who runs it, or where to go in a Microsoft admin center. A SuperAdmin presses the create buttons. A step that needs another step first says so and waits for it.
- Each action in a step is followed until it is done or refused, and the outcome is shown there.
- A step is done when the data says so - nothing is ticked by hand.
- While a required step is open, the alert recipients get one reminder mail a day that names the open steps. On an install that existed before a release added a new step, that step joins the mail 14 days after the release reached the install; the page and the menu count it from the first day. See [The setup reminder mail](alerts-and-reports#the-setup-reminder-mail).
- Each setting a step shows is also on **Settings**, in its own area (one area at a time, with quick links and a search across all areas). See [Settings](settings).

## Targeting naming

Each targeting package (the Groups pages under Conditional Access and Intune, and the EPS-assigned groups menu) builds its group names from the same parts, joined with an underscore (`_`):

| Package | Pattern | Example |
|---|---|---|
| Conditional Access | prefix, policy number, target, dimensions, ring, role, group type | `EPS_Entra_CA_CA251_Users_Internal_Developers_Pilot_Dynamic` |
| Intune | prefix, dimensions, ring, role, group type | `EPS_Intune_ENT_Windows_Client_Tier3_Dynamic` |

- **The prefix.** By default every targeting group name a package builds starts with `EPS_` in front of the product: `EPS_Entra_CA_` for Conditional Access and `EPS_Intune_` for Intune. A SuperAdmin changes the prefix of a package, and the older prefixes it still reads, in the package's settings on the Targeting pages.
- **Older names keep working.** Groups named with the earlier conventions (`Entra-CA-...`, `Intune_...`, `Intune-...`) are still read and matched to the same purpose. They are listed in the package's rename preview, which shows each older name next to the name it would get. A SuperAdmin can tick groups there and rename them; nothing is renamed by itself.
- **Why an underscore and never a dash.** Intune refuses a dash in the name of a Windows Autopilot deployment profile (the Intune admin center says the character `-` is not allowed), and device groups are matched on that enrollment profile name. So that one convention works everywhere, the targeting packages use `_` in every group name they build, for Conditional Access and Intune alike. Groups created on Conditional Access > Groups follow the same prefix. Groups you already have keep their names. A dash is refused wherever a name is shaped: the separator, a name template, a dimension or value part, and the prefix a package builds with. The names of Conditional Access policies themselves (for example `CA251-Prod-...`) are not group names and keep their dashes.

## What it is not

- It does not change Conditional Access on its own or on a schedule. It changes a policy only when a SuperAdmin asks for it, after seeing what changes - enforced by the engine, which checks the person's role when it applies the change. The Conditional Access page reads your policies and compares them with the template library; from there a SuperAdmin can deploy a template, edit or copy a policy, move it to another stage, promote or roll back a new version, put a policy back from a backup, and delete policies that are off.
- It is not a replacement for Entra ID Governance. It tags identities so that your own policies and groups can rely on the tags.

Verified against Entra Policy Suite 2.0.16 on 2026-11-01
