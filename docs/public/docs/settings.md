# Settings

Every behavior of Entra Policy Suite is a setting on the **Settings** page (**Administration > Settings**) - nothing is hidden in a file or in code. Each setting has a **More info** panel that says what it does, what happens when it is on and when it is off, the risk and how to reverse it, what it needs, and what we recommend.

The settings you need to get started are also in the steps of **Get Started**, with the same fields and the same save. See [Get Started](get-started) and [What Entra Policy Suite does](overview).

## Finding a setting

The page shows one area at a time:

- A row of quick links, one per area (the groups below), each with the number of settings in it. Click one to show that area. The page remembers the last area you opened in this browser.
- **Show all** shows every area on one page.
- **Find a setting** searches every area at once - by a setting's name, its key or what it does - and shows only the settings that match. While you search, the quick links show only the areas with a match.
- Each area has its own address, so a link such as **Settings > Alert mail** elsewhere in the app opens that area. A link to one setting opens the area it is in.
- Changing area keeps what you typed in a field of another area; nothing is saved until you press **Save**.

The five **EPS-assigned groups** rows below are one area on the page, with a section for each.

A SuperAdmin also sees **Export the configuration (JSON)** and **Import a configuration** at the top of the page: one file with the rules, tag types and values, condition types, saved scopes, settings (never a password) and the CA Policy Analyzer's personas and monitors, and an import that shows every change before anything is saved.

## Each setting

Each setting is a card with its name, its value and these actions:

- **More info**: what the setting does, as above. Where invardia.com has a page for the setting, **Read more on invardia.com** opens it.
- **History**: every change of the setting - who, when, the reason, before and after.
- **Save**: saves the value you changed. It stays quiet until you change the field.
- **Use default**: shown when the setting holds another value than the default; saves the default again.

Where a setting is set by a script you run, the command is shown with **What does this script do?** beside it, which opens the script's page on invardia.com.

## How a save works

- Every save is checked first: the type, the limits, and the role it needs.
- A switch that turns on a feature that writes to your directory asks you to confirm first and says what it changes.
- A save is applied by the engine. The card says **Saving** while it waits, then reads the value back from the store and shows it (**Applied** with the value, "read back from the store"), or says why it was not saved. When the store holds another value than the one sent, the card says so and shows what the store holds. A page you leave meanwhile does not stop it: the result is in the audit trail.
- Every setting has a history of every change: who, when, the reason, before and after. **Put this back** saves an earlier value again, as a new change.

![The User tagging settings](images/docs-settings-user-tagging.png)

## The groups

Each group is one area of the page, with its own quick link.

| Group | What it holds |
|---|---|
| General | The environment name in the header and in alert mails, the tenant name, the time zone the schedules are read in (picked from a searchable list), the master switch for the jobs, the web app on demand or 24x7, and raising job sizes by themselves (off by default) |
| Get Started | The confirmations and answers of the steps: that there is nothing to import from the older scripts, that your own Conditional Access policy protects the sign-in to Entra Policy Suite, whether something else already writes the tags, and that its tagging is stopped |
| Security | The protections for requests from applications and from Invardia's support (SuperAdmin only) |
| Commit queue | Whether rule changes wait on the [Waiting for approval](commit-queue) page, and whether a second approver is required |
| User tagging | On or off, the mode of scheduled runs (Preview or Apply), tagging a new or changed user within minutes (on by default), users that are never tagged, the mass-change guard |
| Device tagging | The same for devices |
| Guards | The mail when a guard holds a run, and releasing a held run from the Guards view (both on by default) |
| Data quality | How far off a count must be to be unusual, the smallest difference that counts, and the daily Data quality alert mail |
| Tamper monitor | On or off, automatic restore, known writers, the high-severity values |
| CA Policy Analyzer | On or off |
| Alert mail | How alerts are sent, the sender mailbox and the recipients |
| Conditional Access | The group targeting method, the authentication strength names and the denied-countries location name the templates expect, and the monitor for adopted policies |
| Identity report | On or off, the snapshots to keep, the mailed workbook, the inactive windows, the hire date attribute, the AD OU patterns, the users left out, sending the report to Log Analytics |
| Logging | The log level per job, and how many days run logs are kept (90 by default) |
| Named locations | On or off, and the Azure region whose service tags are read (the tags themselves come from the list you import) |
| Per-user sign-in methods | On or off, whose methods are read, after how many days a user is read again, and the minutes each run may take |
| Invardia support link | Sending the heartbeat and the run records to Invardia, and the records of security findings, held runs, setup state and data health, each with its own switch (all on by default; the support link sends nothing without the install's key) |
| Updates | Installing new versions approved for the install's ring (on by default), and requesting the license from Invardia automatically (on by default; off, the update job only says what it would request) |
| Backups | The nightly backup (on by default) and how long backups are kept: the newest 30 nightly backups by default, and the backups taken before a change or with Back up now for 30 days by default (one setting); a pinned backup until you unpin it |
| Conditional Access options from Graph | The monthly read of the policy options (on by default) |
| EPS-assigned groups: read | Reading the targeting groups, Conditional Access and Intune assignments (on by default) |
| EPS-assigned groups: membership engine | Running the targeting membership engine |
| EPS-assigned groups: switch and Intune links | Running the operators' switch, roll back and Intune link requests (off by default) |
| EPS-assigned groups: reports | Making and mailing the targeting reports |
| EPS-assigned groups: safety and packages | EPS fills groups, the kill switches, the safety stops, the accepted group name prefixes and the allowed group types - shown here, changed under **Administration > People & roles** (Package access) - and each targeting report's schedule |
| Hybrid worker | After how many minutes a worker counts as late, and the Active Directory environments (one worker each, by UPN suffix) |
| Pro: passkey rollout, stale identities, license optimization, policy as code | The settings of each Pro feature. The passkey rollout's daily summary goes only to owners whose address is in one of your tenant's verified domains. |

**A setting that writes in your directory checks its permission first.** Switching **User tagging mode** or **Device tagging mode** to **Apply**, turning on **Restore foreign changes automatically**, or turning on the stale identity clean-up's disable action needs a Microsoft Graph write permission (User.ReadWrite.All, or Device.ReadWrite.All for devices). When Entra Policy Suite does not hold it, the setting is not saved: the page shows the permission, the command a Global Administrator runs to grant it (with Copy), and a button that checks the permissions again and then saves. The server refuses the same save too, so the switch is never on without the permission it needs.

The alert mail is sent either from a mailbox of yours through Microsoft Graph, or through your own SMTP relay (**SMTP server** in the Alert mail group). With Microsoft Graph, mail comes from your sender mailbox, which Initialize-EpsMailSender.ps1 sets (with -SmtpRelay for a relay). With an SMTP relay, mail keeps the From address the relay already accepts until a test mail from the new sender passes (**Settings > Alert mail > Send a test mail**). The settings page says which address is used. Once a day Entra Policy Suite checks that it may send as that mailbox only. An alert mail that could not be sent is sent again on the next cycle.

## Passwords and access keys: kept in your Key Vault

Entra Policy Suite never asks you to type a password or an access key. The SMTP relay's password and the Git access key of policy as code (Pro) stay in an Azure Key Vault of yours. The setting holds only the address of that item in Key Vault, and the engine reads the value when it needs it. It is never stored, shown or logged by Entra Policy Suite.

How to store one in Key Vault, copy its address into the setting and give the engine read access to it, with Microsoft's own steps and links, is under **More info** of each of the two settings (Settings > Alert mail, and Settings > Pro: policy as code). To change the value later, add a new version of the same item in Key Vault: the address without a version always reads the newest one, so copy the item's address without the version part at the end. Give the read role to the engine's identity; the vault must use Azure role-based access control.

## The web app: on demand or 24x7

The web app (the pages you work in) runs **on demand** by default: it stops when nobody has used it for a while and starts again on the next visit. The first page after a quiet period can take up to about a minute to open; after that it is as fast as before. The jobs never depend on the web app - tagging, monitoring, reports and updates run on their own schedules either way.

To keep the web app running around the clock (**24x7**), a SuperAdmin turns on **Web app runs around the clock (24x7)** in **Settings > General**. The next update check applies it, and turning it off again works the same way. 24x7 costs the web app's compute for every hour of the day; on demand costs only while it runs. Nothing in your directory changes either way. A new installation can start at 24x7 with the installer's `-WebAppAlwaysOn` switch.

![The Identity report settings](images/docs-settings-identity-report.png)

## Who may change what

Admins change most settings. In the web app, the protections need a SuperAdmin: the jobs master switch, the commit queue and its second approver, the tamper monitor and its allow list, the alert mail and its recipients, the Conditional Access monitor, the security settings, sending to Log Analytics, the Invardia support link, updates and backups. The sender mailbox is shown, not edited: it is set by `Initialize-EpsMailSender.ps1`, together with the engine's right to send as it.

Each setting also has its own page on invardia.com with the More info text (**Read more on invardia.com** in the setting's More info).

Verified against Entra Policy Suite 2.1.125 on 2026-12-13
