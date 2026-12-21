# Identity report

Which admins still sign in without phishing-resistant MFA? Which accounts are disabled in Active Directory but still enabled in Entra ID? Which licensed users have not signed in for a year? The identity report answers these questions every day, as gaps you can work through.

## What it reads

Once a day (02:00 by default) the identity report takes a snapshot of every user and device. It is read only: nothing in the tenant or in Active Directory is changed.

| Source | What |
|---|---|
| Microsoft Graph | Users, their tags, licenses, sign-in activity, and the MFA registration report |
| Intune | Managed devices: platform, ownership, compliance, encryption, last sync |
| Exchange Online | The mailbox type of each user (shared mailbox, room mailbox) |
| Active Directory, through the hybrid worker | Last logon, enabled, locked out, account expiry, password never expires |

Admins are found through their roles, including roles that come from a group: the report also follows the owners of groups managed with PIM for Groups, with no limit on the number of groups.

Without a hybrid worker the AD columns stay empty and the snapshot says so. When the hybrid worker has read AD before but has not read it recently, the report keeps the AD values from the last read, marked "not known since" the date of that read, or "an earlier read" when that date is not known (on the AD column headings, with the date per user in column **AD as of**), so AD findings stay visible. While they are held they are not sent to Log Analytics as current data, and a view that rests on AD offers no Action or Action status for those users (notes and who can still be set) until AD is read again. When Exchange or Intune has not been read for more than 7 days, its findings stay listed, marked "not checked since" the last read (IDENTITYREPORT-SOURCE-STALE); the run is partly done until the missing right named in the snapshot is granted. When Exchange Online or Intune is not licensed for the tenant, the findings of the last read are held, marked "not known - not checked since" that date, and the run stays complete; to read it again, license or switch on Exchange Online or Intune for the tenant. Most tenants count as licensed through a basic plan (INTUNE_O365, EXCHANGE_S_FOUNDATION), so "held" applies to tenants without those. Held and stale values are never sent to Log Analytics as current, and a view that rests on them offers no Action or Action status for those users (notes and who can still be set) until the source is read again. The newest 7 snapshots are kept (a setting), so the page shows how each gap changed since the last run.

## The Identity page

The page opens on the open gaps: how many High, Medium and Low gaps have objects in them, and how many users and devices the snapshot holds.

![The Identity page: the gaps by severity and the views by topic](images/docs-identity-gaps.png)

On the left are the views, grouped by topic:

| Topic | Examples |
|---|---|
| MFA and authentication | Admins without MFA, admins without phishing-resistant MFA, active users without MFA, MFA by phone or mail only, cannot do MFA, passkey users without a passkey |
| Sign-in and lifecycle | No sign-in for 90 days, no sign-in for a year, only failed attempts in 90 days, never signed in, signs in to AD only, password never expires |
| Guests | Guests without a recent sign-in, guests with an admin role, guests with a license |
| Licenses | Disabled but licensed, missing the license they need, more license than needed |
| Tagging coverage | No Classification tag, no Authentication tag, cloud users missing HR data |
| AD hygiene | Disabled in AD but enabled in Entra, expired in AD but still enabled, locked out, accounts in the wrong OU, shared mailboxes that can sign in |
| Devices | Non-compliant, active malware, jailbroken or rooted, not encrypted, stale, without a user, personal smartphone only |

There are 49 views: 47 gap views and 2 full lists (all users, all devices). The full list is in [Identity report views](identity-views).

Each gap view has a **severity** (High, Medium, Low or Info), says **what it means** and **how to close it**, and shows its count with the change since the previous snapshot. Under **What this view assumes** it lists what its answer rests on: where each fact comes from (for example the registration report for MFA, or AD's last logon time, which AD updates only every 9-14 days) and who is left out. A user the registration report does not list is not known, never counted as having no MFA: such an account is in no list of people without a method, and the list says how many are not known and what to do. Admins that are not known have their own list, and Home names them.

**What the sign-in dates mean.** Microsoft Entra keeps the date of the last **attempt** to sign in, also a failed one: one for a person and one for an app that signs in for the user. It also keeps the last **successful** sign-in, since December 2023. The report shows all three, and the last sign-in in AD. "No sign-in for 90 days" means that nobody even tried: people, admins, service accounts and shared device accounts are in the same list, and the Classification column tells them apart. Guests have their own list. Shared, room and equipment mailboxes, break-glass accounts and accounts made in the last 30 days are left out. An account where somebody tries and never gets in is in "Only failed attempts in 90 days".

![One gap view: admins without phishing-resistant MFA](images/docs-identity-view.png)

## Filter, pivot and save

- **Filter** any view on any column: contains, does not contain, is, starts with, show only these values (each value offered with how many rows have it), at least, at most.
- **Choose the columns** to show.
- **Pivot** a view by one column (counts per value) or by two (a table). Click a number to see those objects.
- Six **ready-made pivots** sit under the views: MFA strength by classification, last sign-in attempt by classification, license fit by classification, authentication tag by MFA strength, devices by platform and ownership, and compliance by platform.
- **Save** a view with its filters, columns and pivot as your own. A SuperAdmin can share a view with everyone and make one the default.

![A ready-made pivot: MFA strength by classification](images/docs-identity-pivot.png)

## Export

Export any filtered view as Excel or CSV, in the format you pick, at any size up to 200,000 rows. A view of more than 20,000 rows is built by the engine in the background, still as Excel or CSV, and the page downloads it when it is ready. Every export is in the audit trail. If someone needs the workbook every day, switch on **Mail the workbook after each run** (Settings > Identity report): it goes to the alert recipients, with the open High and Medium gaps in the mail. It is off by default, because the workbook holds every user's details.

Each view also has **Mail this**: the view, with its filter, mailed every day, every Monday or when it changes. See [Alerts and reports](alerts-and-reports).

## Service accounts and shared devices by location

With **Settings > Identity report > Send the report to Log Analytics** switched on, and the Entra sign-in logs in the same workspace, the Identity page has two more entries under **Exposure (Log Analytics)**: service accounts and shared device users. Each shows, for the last 90 days: who signed in from a trusted location, who signed in from a location that is not trusted and those sign-ins one by one, sign-ins where the log gives no location, and who did not even try to sign in. The accounts are found by their Classification tag, so an account without the tag is not in these lists. A list holds at most 5,000 rows, and exports to Excel.

## Passkey rollout (Pro)

**Security > Identity Gaps > Passkey rollout** follows the rollout of passkeys person by person: who is ready, who is not, and how. The cards, the percentage ready, the targets and the pace count only the people in the rollout.

- **Which personas it counts.** By default the rollout counts the personas Internal_User, External_User, Internal_Admin, External_Admin and Break_Glass_Account; every other persona is out until an Admin puts it in. An Admin takes a persona out of the rollout, or puts one in (required, kept in the audit trail).
- **Single people.** An Admin takes one person out of the rollout, or puts one in. The choice is listed with who made it; removing the choice lets the persona decide again.
- **Out of scope but configured.** A list, and a card, of the people outside the rollout who already have a passkey.
- The people list filters on in the rollout, out of scope but configured, out of scope, or everyone.

## Settings

The report's windows and rules are settings with defaults: the inactive windows (90 and 365 days, guests 90), the device count window (30 days), the new-hire grace period (7 days), the hire date attribute, the AD OU patterns that decide whether an account is in the right OU, and the users the report leaves out (the directory synchronization account). Which license each classification needs is a shipped rule file. See [Settings](settings).

## Rights

The engine reads with `User.Read.All` (the users), `AuditLog.Read.All` (sign-in activity and the MFA registration report, Entra ID P1), `DeviceManagementManagedDevices.Read.All` (Intune devices) and Exchange Online (mailbox types). The hybrid worker reads AD users. A source that cannot be read is named in the snapshot; the columns and views that need it are either held from the last read, marked with that date, or left out.

Verified against Entra Policy Suite 2.1.127 on 2026-12-13
