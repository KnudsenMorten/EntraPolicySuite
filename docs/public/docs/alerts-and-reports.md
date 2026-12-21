# Alerts and reports

Every list and report in the web app can be taken away as a file, and mailed to the people who need it on a schedule. Alert mails send the problems you pick to the people you pick.

## Export CSV and Export Excel

Every **Export CSV** has **Export Excel** next to it. Both hold the same rows and columns: the list as it is filtered on the page. A large list is built by the engine in the background and the page downloads it when it is ready, in the format you picked. Every export is in the audit trail.

## Mail this

Next to a list's export, an Admin finds **Mail this**. It mails that list, with the filter it has now, on a schedule:

- **To** - people with a role in Entra Policy Suite (**Administration > People & roles**) whose address is in one of your tenant's verified domains. Each person gets only what their own role may see: the engine builds the file for each recipient with that person's role.
- **How often** - **Every day** or **Every Monday**, at the first hourly check from 06:00 UTC, or **When it changes**, checked every hour.
- **What** - the mail has a summary and every row as an Excel file.

Entra Policy Suite sends the mails itself, from the sender in **Settings > Alert mail**.

## Administration > Alerts & reports

**Administration > Alerts & reports** has every mail in one place, reports and alert mails alike: the name, what it sends, to whom, how often, whether it is on, the last mail and the last check. An Admin uses **Change** to edit one and **Stop** to end it; both take a note (optional) that is kept in the audit trail. The mails already sent stay in the audit trail.

**New alert mail** sends the alerts of the kinds you pick to the people you pick:

| Kind | What it covers |
|---|---|
| Runs needing attention | A job, an update or the connection to Invardia that fails or is held, a job that was stopped from outside before it was finished, and a license that ends in 30, 7 or 1 day(s) or was refused |
| Tamper Detection of Attribute Changes | A change to a watched tag that Entra Policy Suite did not make |
| Hybrid worker not reporting | A hybrid worker that has gone silent |
| Conditional Access findings | What the Conditional Access monitor finds |
| Changes waiting for a grant or an approver | Targeting changes that wait for a write grant |
| Target groups out of sync | Targeting groups whose members are not what they should be |

Every alert and report mail has a link, **Open in the web app**, that opens the result: the run, the analysis, the finding or the page.

The **level** is **Critical only**, **Standard** (critical and warnings) or **Everything**. An alert mail goes out once per problem, with at most one reminder a day while it lasts and one mail when it is over: "Resolved" when Entra Policy Suite saw that it works again, for example a run that completed; otherwise the mail says that it was not seen solved. A license that ends is mailed once at each of its three steps, without reminders. A failing job mails after 3 runs in a row and a silent worker after 60 minutes; a critical alert mails at once, at every level.

**One alert level for the install (from 2.1.142).** **Settings > Alert mail > Alert level** sets the level for the whole install: **Critical only**, **Standard** (critical and warnings, the default) or **Everything**. Once it is saved, every alert mail on this page uses it, and the level in the alert mail's own window shows it instead of a choice of its own. Until it is saved, each alert mail keeps the level it was saved with. A lower level only mails less: every alert stays on its page and in the audit trail, and a change of the level is in the audit trail too.

## Mails Entra Policy Suite sends by itself

Below the subscriptions, **Administration > Alerts & reports** also lists the mails Entra Policy Suite sends on its own to the alert recipients of **Settings > Alert mail**: **Get Started not completed**, the **Data quality alert**, **Tamper Detection of Attribute Changes** and **Guard holds**. For each you see who gets it (~~for **Get Started not completed**, without the people who switched it off under **Notifications**~~ - from 2.1.142, for each of the four, without the people who switched that mail off under **Notifications**), when it goes, whether it is on, and its **Next run** in the install's time zone (**Settings > General**).

## Notifications: what each person gets

The **Notifications** button on **Administration > Alerts & reports** lists every person Entra Policy Suite mails: the people with a role, the alert recipients and the recipients of each mail above. For each person an Admin chooses:

- **Button opens** - the page the blue button in their mails opens: **SOC analyst** (Tamper Detection), **Posture** (the Identity report) or **Manager** (Home). Left empty, the button opens the page the mail is about.
- **Mails** - each report and alert type on or off for that person: reports ("Mail this"), each alert kind, and **Get Started not completed**.
- **Alerts** - the lowest alert severity they are mailed: **Every alert**, **Warnings and critical** or **Critical only**.

A person with nothing set gets every mail exactly as before. **Set back to every mail as before** clears what was set. Four security mails cannot be switched off on this page: a watched tag changed to a HIGH value outside Entra Policy Suite, a Conditional Access policy that does not exclude the break-glass accounts, a break-glass account that is deleted or disabled in Entra, and a change of which account is a break-glass account. Only a SuperAdmin can change a SuperAdmin's notifications. ~~The data quality alert, guard holds and the tamper monitor's own mail go to every alert recipient.~~ From 2.1.142 every mail Entra Policy Suite sends follows these settings: the data quality alert and guard holds count as **Runs needing attention**, the tamper monitor's own mail as **Tamper Detection of Attribute Changes**, the Conditional Access mails as **Conditional Access findings**, held group removals as **Changes waiting for a grant or an approver**, and the identity report, the Targeting reports and the passkey rollout digest as reports. The button of each mail opens the page chosen under **Button opens**. A change of which account is a break-glass account is a security mail too: it cannot be switched off on this page. Each change is in the audit trail.

## Times in mails

A mail names its times in the install's time zone (**Settings > General**), with the zone, for example "2026-12-11 11:00 Europe/Copenhagen". An install set to UTC says UTC.

## The setup reminder mail

While a required step of **Get Started** is not done, the alert recipients (**Settings > Alert mail**) get one mail a day, **Get Started not completed**, that lists the required steps still open and what is open in each, with an **Open Get Started** button. It is sent in the install's daytime, between 07:00 and 19:00 in the time zone of **Settings > General**. A mail that could not be sent is tried again after 6 hours at the earliest.

- It stops by itself on the day every required step is done. Optional steps are never in it.
- On an install that existed before a release added a new required step, that step joins the mail 14 days after the release reached the install. The Get Started page, the menu count and Home show it from the first day.
- The mail goes out the same way as every alert mail (the sender and the recipients of **Settings > Alert mail**), and each one is in the audit trail. Without a sender or a recipient no reminder is sent; the Get Started step **Mail sender and alert recipients** is then itself one of the open steps.

See [Get Started](overview#get-started) for the steps, and the [Get Started](get-started) page for how each step works.

Verified against Entra Policy Suite 2.1.99 on 2026-12-07
