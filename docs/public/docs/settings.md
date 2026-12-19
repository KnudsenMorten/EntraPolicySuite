# Settings

Every behavior of Entra Policy Suite is a setting on the **Settings** page (**Administration > Settings**) - nothing is hidden in a file or in code. Each setting has a **More info** panel that says what it does, what happens when it is on and when it is off, the risk and how to reverse it, what it needs, and what we recommend.

The settings you need to get started are also in the steps of **Get Started**, with the same fields and the same save. See [Get Started](get-started) and [What Entra Policy Suite does](overview).

## What the page lists

The page lists the settings that differ from one install to the next: on a new install, 46 settings (57 with every Pro feature). Every other setting keeps a good default and is not listed, but it is never hidden from you:

- **A setting you changed** is always listed, in its group, marked **You changed this**, with **Use default** to go back to the default.
- **Find a setting** finds every setting by its name or its key, listed or not. A match shows the setting with its field and its Save.
- **A link that tells you to switch something on** (on a page, in a message or on the Jobs page) opens that setting itself, ready to change.
- **The on and off switches of the jobs** (User tagging, Device tagging, Tamper monitor, CA Policy Analyzer, the Identity report, Named locations, Per-user sign-in methods, Backups, Updates, the Invardia support link and the jobs of the EPS-assigned groups) are reached from **Operations > Jobs**: a job that is switched off says so there, with **Switch on...** beside it, which opens its switch. To switch a job off, find its switch with **Find a setting** (for example "User tagging").
- **What you choose in Get Started** is changed in **Get Started**: who fills the groups for Intune, the policies you plan to use, the start of new names, the break-glass accounts and the answers of its steps.

## Finding a setting

The page shows one area at a time:

- A row of quick links, one per area (the groups below), each with the number of settings in it. Click one to show that area. The page remembers the last area you opened in this browser.
- **Show all** shows every area on one page.
- **Find a setting** searches every area at once - by a setting's name, its key or what it does - and shows only the settings that match. While you search, the quick links show only the areas with a match.
- Each area has its own address, so a link such as **Settings > Alert mail** elsewhere in the app opens that area. A link to one setting opens the area it is in, with that setting shown. A link to an area none of whose settings is listed shows that area's settings.
- Changing area keeps what you typed in a field of another area; nothing is saved until you press **Save**.

The five **EPS-assigned groups** rows below are one area on the page, with a section for each. Their settings are not listed on a new install; the search finds them.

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

Each group is one area of the page, with its own quick link while it lists a setting. "Not listed" below means: kept at a good default, shown when you changed it, when a link names it, or when you search for it.

| Group | What it holds |
|---|---|
| General | Listed: the environment name in the header and in alert mails, the tenant name, the time zone the schedules are read in (picked from a searchable list), the master switch for the jobs, the number format. Not listed: the web app on demand or 24x7 (see below) and raising job sizes by themselves (off by default) |
| Get Started | Not listed: the confirmations and answers of the steps (nothing to import from the older scripts, your own Conditional Access policy protects the sign-in to Entra Policy Suite, whether something else already writes the tags, that its tagging is stopped). They are answered in **Get Started** |
| Security | Listed: the applications and Invardia's support application that may send requests (SuperAdmin only) |
| Commit queue | Listed: whether a second approver is required. Not listed: whether rule changes wait on the [Waiting for approval](commit-queue) page (on) |
| User tagging | Listed: users that are never tagged. Not listed: on or off (from **Operations > Jobs**), the mode of scheduled runs (Preview by default; Apply is chosen when you go live), tagging a new or changed user within minutes (on) |
| Device tagging | The same for devices |
| Guards | Listed: **Stop all writes**, the one emergency brake for group members (off), and the tag change and overwrite limits of user and device tagging (100 percent = off). Not listed: the mail when a guard holds a run (on) |
| Data quality | Not listed: how far off a count must be to be unusual, the smallest difference that counts, and the daily Data quality alert mail |
| Tamper monitor | Listed: known writers. Not listed: on or off (from **Operations > Jobs**), automatic restore (on), the high-severity values |
| CA Policy Analyzer | Not listed: on or off, and the daily analysis of every policy (from **Operations > Jobs**: **Change...** beside its schedule opens it) |
| Alert mail | Listed: how alerts are sent, the sender mailbox, the recipients, the alert level and the SMTP relay. Not listed: the hours before a throttled job alerts, SMTP with TLS (on) |
| Conditional Access | Listed: who fills the groups (Entra Policy Suite or Microsoft Entra), the authentication strength names and the denied-countries location name the templates expect. Not listed: the policies you plan to use (chosen in **Get Started**), the monitor for adopted policies (on) |
| Intune | Not listed: who fills the Intune groups (chosen in **Get Started** and on the Groups page) |
| Identity report | Listed: the mailed workbook and who gets it, the Log Analytics target, the inactive windows, the hire date attribute, the AD OU patterns, the users left out. Not listed: on or off (from **Operations > Jobs**), the snapshots to keep, sending the report to Log Analytics, the device count window, long inactive, the new-hire grace period |
| Logging | Not listed: the log level per job, and how many days run logs are kept (90 by default) |
| Named locations | Listed: the Azure region whose service tags are read (the tags themselves come from the list you import). Not listed: on or off (from **Operations > Jobs**) |
| Per-user sign-in methods | Not listed: on or off (from **Operations > Jobs**), whose methods are read, after how many days a user is read again, and the minutes each run may take |
| Invardia support link | Not listed: sending the heartbeat and the run records to Invardia, and the records of security findings, held runs, setup state and data health, each with its own switch (all on by default; the support link sends nothing without the install's key) |
| Updates | Not listed: installing new versions approved for the install's ring (on), and requesting the license from Invardia automatically (on; off, the update job only says what it would request) |
| Backups | Not listed: the nightly backup (on, from **Operations > Jobs**) and how long backups are kept: the newest 30 nightly backups by default, and the backups taken before a change or with Back up now for 30 days by default (one setting); a pinned backup until you unpin it |
| Conditional Access options from Graph | Not listed: the monthly read of the policy options (on, from **Operations > Jobs**) |
| Hybrid worker | Listed: the Active Directory environments (one worker each, by UPN suffix). Not listed: after how many minutes a worker counts as late |
| Pro: passkey rollout, stale identities, license optimization, policy as code | The settings of each Pro feature. The passkey rollout's daily summary goes only to owners whose address is in one of your tenant's verified domains. |

**A setting that writes in your directory checks its permission first.** Switching **User tagging mode** or **Device tagging mode** to **Apply**, turning on **Restore foreign changes automatically**, or turning on the stale identity clean-up's disable action needs a Microsoft Graph write permission (User.ReadWrite.All, or Device.ReadWrite.All for devices). When Entra Policy Suite does not hold it, the setting is not saved: the page shows the permission, the command a Global Administrator runs to grant it (with Copy), and a button that checks the permissions again and then saves. The server refuses the same save too, so the switch is never on without the permission it needs.

The alert mail is sent either from a mailbox of yours through Microsoft Graph, or through your own SMTP relay (**SMTP server** in the Alert mail group). With Microsoft Graph, mail comes from your sender mailbox, which Initialize-EpsMailSender.ps1 sets (with -SmtpRelay for a relay). With an SMTP relay, mail keeps the From address the relay already accepts until a test mail from the new sender passes (**Settings > Alert mail > Send a test mail**). The settings page says which address is used. Once a day Entra Policy Suite checks that it may send as that mailbox only. An alert mail that could not be sent is sent again on the next cycle.

## Passwords and access keys: kept in your Key Vault

Entra Policy Suite never asks you to type a password or an access key. The SMTP relay's password and the Git access key of policy as code (Pro) stay in an Azure Key Vault of yours. The setting holds only the address of that item in Key Vault, and the engine reads the value when it needs it. It is never stored, shown or logged by Entra Policy Suite.

How to store one in Key Vault, copy its address into the setting and give the engine read access to it, with Microsoft's own steps and links, is under **More info** of each of the two settings (Settings > Alert mail, and Settings > Pro: policy as code). To change the value later, add a new version of the same item in Key Vault: the address without a version always reads the newest one, so copy the item's address without the version part at the end. Give the read role to the engine's identity; the vault must use Azure role-based access control.

## The web app: on demand or 24x7

The web app (the pages you work in) runs **on demand** by default: it stops when nobody has used it for a while and starts again on the next visit. The first page after a quiet period can take up to about a minute to open; after that it is as fast as before. The jobs never depend on the web app - tagging, monitoring, reports and updates run on their own schedules either way.

To keep the web app running around the clock (**24x7**), a SuperAdmin turns on **Web app runs around the clock (24x7)** in **Settings > General** (search for "24x7"; the setting is not listed until it is changed). The next update check applies it, and turning it off again works the same way. 24x7 costs the web app's compute for every hour of the day; on demand costs only while it runs. Nothing in your directory changes either way. A new installation can start at 24x7 with the installer's `-WebAppAlwaysOn` switch.

![The Identity report settings](images/docs-settings-identity-report.png)

## Who may change what

Admins change most settings. In the web app, the protections need a SuperAdmin: the jobs master switch, the commit queue and its second approver, the tamper monitor and its allow list, the alert mail and its recipients, the Conditional Access monitor, the security settings, sending to Log Analytics, the Invardia support link, updates and backups. The sender mailbox is shown, not edited: it is set by `Initialize-EpsMailSender.ps1`, together with the engine's right to send as it.

Each setting also has its own page on invardia.com with the More info text (**Read more on invardia.com** in the setting's More info).

Verified against Entra Policy Suite 2.1.125 on 2026-12-13
