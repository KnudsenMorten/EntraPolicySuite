# Jobs and runs

Every feature that reads or writes your directory is a job with a schedule. The engine check works out which job is due and asks for it; the job starts, does its work and records a run.

The engine check starts in two ways:

- **When work waits.** A change you save, **Run now**, a name you look up, and a job that ends while a request waits behind it each wake the engine check at once - the work starts without waiting for the next check.
- **On a timer, for what nothing announces.** Entra does not tell the install when a user or device changes, so the engine asks: every 5 minutes while **Also tag a user / a device at once when it changes** is on (the default), so new users and devices are tagged within minutes. The same timer starts the scheduled jobs at their time. When both of those settings are off and every schedule is on the quarter hour (all default schedules are), the timer runs every 15 minutes instead; the next nightly update run makes that change, and switching the setting back on brings the 5 minutes back at the next nightly update run.

## The jobs

| Job | Default schedule | What it does |
|---|---|---|
| User tagging | daily 01:00 | Reads every user, plans every tag change from the user rules, and in Apply mode writes them |
| Device tagging | daily 01:30 | The same for devices |
| Identity report | daily 02:00 | Takes the read-only snapshot for the [Identity report](identity-report) |
| Tamper monitor | every 15m | Looks for changes to the watched tags that the engine did not make. See [Tamper monitor](tamper-monitor). |
| CA Policy Analyzer | manual | Reads the Conditional Access policies for the [Conditional Access](conditional-access) page; its monitors run on their own schedules, and once a day it analyzes every policy that is on or report-only. Its results are kept for the log keep time (90 days by default); older ones are removed every hour. Run records and the audit trail are kept. |
| Per-user sign-in methods | every 15m | Reads each user's sign-in methods in the background, a user again only when something changed. **On by default.** |
| Named locations | daily 06:00 | Keeps the Azure service tags you listed as named locations. Off by default. |
| Backup | daily 00:30 | Stores every Conditional Access policy, named location and authentication strength, and the tagging configuration. Kept: the newest 30 nightly backups by default, and the backups taken before a change or with Back up now for 30 days by default (one setting); a pinned backup until you unpin it. Only reads the tenant. **On by default.** |
| Conditional Access options | monthly 1 04:00 | Reads from Microsoft Graph the values each policy field allows and your tenant's authentication strengths, named locations, terms of use and roles, for the policy Edit form. Only reads. **On by default.** |
| Update | daily 03:00 | Asks Invardia which release is approved for this install's update ring, and installs a newer one between runs. An install with an install key uses the ring Invardia has on record for it, and the ring set in the install when Invardia cannot be reached or has no ring on record. An install without an install key always uses the ring set in the install. After an update, images no longer used are removed once a job has run on the new version. Each update compares the rights of every Entra Policy Suite identity with its approved list and tells Invardia about any difference; nothing is changed. A job queue an older install never got is named, with the advice to re-run the install. A newer Microsoft base image does not wait for the night: on installations with a key from Invardia (Pro, trial, and Community installations that said yes to Invardia), a job asks invardia.com every 15 minutes for a newer Microsoft base image for the version you run and installs it at once. A job run that has stopped working is stopped so the update can go on; a run that still writes to its log is never stopped, except when Invardia support sends an urgent update. **On by default.** |
| Invardia support link | every 1h | Sends Entra Policy Suite's health and run results to Invardia support, so support can see problems and updates can roll out: a heartbeat, one record per finished run, and records of open findings, setup state, data health and held runs. They are counts and states, plus what identifies the install itself (such as its tenant id and web address). **On by default**, but sends nothing until Invardia has issued the install's key. |
| Configuration | on request | Applies the changes people make in the web app. Always on. |
| Wake-up | on request | Started right after a request is saved, a name is looked up, or a job ends while a request waits, so the work starts within seconds instead of at the next timer check. Several wake-ups at once start one check. Always on. |

Schedules are read in the install's time zone (**Settings > General**, picked from a list), summer time included.

The **Jobs** page is one table: each job with what it does, its schedule, its next run, its last run and **Run now**. A job you cannot start by hand says **Runs by itself**. After **Run now** the row says **Started, waiting**, then shows the result by itself. The jobs stand by area - Tagging, EPS-assigned groups, Conditional Access, Identity reporting and Platform. Jobs of a feature that is switched off are folded under **Not in use**, and the job you never start or schedule yourself is under **Background jobs**. **Tagging** holds User tagging, Device tagging and the Tamper monitor; **EPS-assigned groups** holds Read the groups, Fill the groups, Switch policies to other groups and Group reports; **Conditional Access** holds the CA Policy Analyzer, Conditional Access options and Named locations; **Identity reporting** holds the Identity report and Per-user sign-in methods; **Platform** holds every other job (Backup, Update, the Invardia support link and the rest). A job whose last real run failed says why, with **Open the run** and **Run again**.

## What needs your attention

A red count on the menu means something waits for you. On **Runs** it opens **Needs your attention**: each job whose last run on everyone failed, stopped at the safety limit, or could not read a source it needs (for example Exchange), in one line with what went wrong and the way out - **Open the run**, **Run again**, or **Mark as seen** (an admin; recorded in the audit trail). The count is read again every minute and clears when the job's next real run succeeds; a test run or a run on a few people never hides or raises it. A failed run opens with **What went wrong** before its log.

The pages use plain words: no error codes, setting keys or internal names - a switched-off feature names its setting and where it is.

![The Jobs page](images/docs-jobs.png)

## Change a schedule

On the **Jobs** page, an admin edits a job's schedule and switches it on or off. A schedule is one of:

| Schedule | Means |
|---|---|
| `daily 01:00` | Every day at 01:00 |
| `weekly sun 19:00` | Every Sunday at 19:00 |
| `monthly 1 04:00` | On the 1st of every month at 04:00 (a day from 1 to 28) |
| `every 3h` | 3 hours after the previous run finishes |
| `every 15m` | 15 minutes after the previous run finishes (5 minutes at least; a schedule that is not a multiple of 15 minutes keeps the engine timer at 5 minutes) |
| `manual` | Only when someone asks for a run |

An interval counts from the END of the previous run, never from its start: a run that takes longer than its interval never has a second run start on top of it, and the Jobs page shows the next run as the last runs finish plus the interval. A job at a time of day keeps its time and never starts while its previous run is still running.

A new or changed user or device is tagged within minutes: **Also tag a user at once when it changes** and **Also tag a device at once when it changes** are on by default, so the engine reads only what changed in Entra and tags those, in between the scheduled runs. The daily full run still reads everyone. Switch them off in Settings > User tagging / Device tagging.

## Run now: Preview or Write tags

In the **Run now** column of each tagging job, an admin chooses who it runs on and asks for a run:

- **Preview** computes every change and writes none. Use it on everyone after a rule change.
- **Write tags ...** writes the changes. Choose **everyone**, a **saved scope**, or name the objects there and then.

A request wakes the engine at once; it is listed under **Requests**, with who asked, the reason, the status and a link to its run.

A **saved scope** is a list of objects or a property filter (for example `userPrincipalName` like `*@pilot.contoso.test`) that you pick for a Preview or a run that writes tags. Save scopes under **Saved scopes** on the Jobs page.

The mode of a scheduled run is a setting per feature (**User tagging mode**, **Device tagging mode**). Leave it on Preview until a rule set is proven.

## Runs

The **Runs** page lists every run with its job, mode, status and counts: objects read, changes planned, overwrites (a tag that had another value), applied and failed. Open a run for its step-by-step log.

Above the list, **Service jobs running now** names the service jobs that are working at this moment - the job that applies saved changes, the database setup and the support access job - each marked as a service job, with its step. When one ends, its run is in the list as before.

![The Runs page](images/docs-runs.png)

| Status | Means |
|---|---|
| Succeeded | The run did everything it planned |
| PartlyFailed | Some changes failed; each one is listed with its error |
| Failed | The run stopped; the log says why |
| Held | The run waits for a SuperAdmin: a person asked for an Apply that changes more objects than the mass-change limit, and only a SuperAdmin may run that. A SuperAdmin approves it or leaves it. |
| Cancelled | An urgent update from Invardia support stopped the run so the update could install; the scheduled jobs run once more after the update |

A request that was waiting when an urgent update from Invardia support started is refused with the reason "cancelled by an urgent update from Invardia support - ask again after the update": ask for it again once the update is in. A configuration change is kept and applied after the update.

A run never leaves the tenant half-tagged without saying so: a run that did not finish says in its status and log what it did and did not do.

## Guards

**Operations > Guards** shows what a guard holds right now, the guard mode, the data quality checks and the state of each part after an update.

A guard holds only the part of a run that could lock people out: emptying a group a Conditional Access policy or an Intune assignment uses, a change to the break-glass group, and a mass tag overwrite while Entra fills the groups from the tags. A large removal from a group is written at once and said on the run page and in the daily mail. Additions and every other change of the same run are written. Everything else is a message: the run goes on, and it is shown here and in the daily Data quality alert mail.

**Settings > Guards** has the tagging limits and one emergency brake, **Stop all writes** (off), and a SuperAdmin changes them there. 100 percent turns a tagging limit off. Always on, whatever is set: a group a policy uses is never emptied, and the break-glass accounts keep their tag, their groups and their exclusion.

**After a release** every page shows it at once, and what was held runs right away by itself.

- **A held change** is written to the audit trail and shown here; it is also mailed to the alert recipients - at most one *Action needed* mail a day, and only for a real hold. A SuperAdmin looks at the numbers and lets it through once, or you fix the cause.
- **A tagging run that changes or clears many more tags than usual** - more than the overwrite limit (by default the larger of 100 and 1 % of the objects, over the last run) - depends on who fills your groups:
  - **Entra fills the groups** (Get Started, step **Who fills the groups**): Entra's dynamic groups follow the tags, so a changed or cleared tag can take a person out of a group a policy uses at once. The changed and cleared tags wait until a SuperAdmin lets the run through once; tags set where there was none are written. The run is shown as partly held, and an *Action needed* mail goes out (at most one a day).
  - **EPS fills the groups**: the run writes its tags. A group removal that such a run causes is written too, and said on the run page; a group a policy uses is never emptied.
- **A tagging run that changes much more than usual** in any other way - for example many tags set for the first time - runs and writes its tags. It gets one line: what moved, how much, against the last run, and what to check (the rules behind most of the changes and the settings changed before the run). The line is in the Data quality part of Guards and in the daily Data quality alert mail.
- **A run a person asks for** that changes more objects than the mass-change limit needs a SuperAdmin: it waits until a SuperAdmin approves it. Scheduled runs never wait for this. When your SuperAdmin has switched it on, a SuperAdmin can also release that one run from here: only a run that makes exactly the held changes goes through.
- **Strict mode** runs for 24 hours after an update that changed the engine: "Strict until (time) (release (version)): extra warnings only, limits unchanged". A run that reaches half of a limit runs as usual and gets one line - what moved, how much, against the usual number, after which release - and what to check. It is shown on the run page, in the Data quality part of Guards and in the daily Data quality alert mail; it never sends a mail of its own. A SuperAdmin can end it early. The header shows a short chip, "Strict · until (time)", or "Strict-mode warnings ended early"; hover it for the whole line. Updates are never stopped by a safety limit.
- **Release mode**: for the same 24 hours the install tells Invardia it runs a new engine and reports every 15 minutes instead of every hour, so support watches it more closely.
- **Data quality**: each job's newest run on everyone is compared with its last three runs. An unusual number is a warning with the settings and rules changed before the run - it never holds a run. With the setting **Daily Data quality alert mail** (on by default): at most one *Data quality alert* mail a day, and only when something is off.

| Guard | Kind |
|---|---|
| Emptying a group a policy uses | Holds the removals until a SuperAdmin lets them through; the additions are written |
| Mass tag overwrite while Entra fills the groups from the tags: more tags changed or cleared than the overwrite limit | Holds the changed and cleared tags until a SuperAdmin lets the run through once; tags set where there was none are written |
| A change to the break-glass group | Holds that change until a SuperAdmin lets it through |
| A break-glass account that cannot be found in Entra | Until it is fixed in **Get Started**, step **Break-glass accounts**: holds removals from exclusion groups and the break-glass group, tag changes that take `Break_Glass_Account` away from anyone, new rules for the break-glass group and exclusion groups, and disabling or enabling accounts in Pro stale identities |
| A tag change on a break-glass account, or a break-glass tag for anyone else | Always refused, never released: tagging gives a break-glass account its break-glass tag and never changes or removes any of its tags; it never gives the break-glass tag to a user who is not in the break-glass list |
| A new rule for the break-glass group that a break-glass account would not match, or for an exclusion group that would take a break-glass account out | Always refused, never released: change the rule so every break-glass account stays in the group |
| The break-glass exclusion of a policy, the last SuperAdmin, two tag types on one attribute | Always refused, never released |
| Mass tag overwrite while EPS fills the groups; and, either way, a run with many more tag changes than usual (for example many tags set for the first time) | A warning only: the run writes its tags |
| A large removal from a group, a large addition, a first fill, an addition to an exclude group | A message only: written, audited and can be undone |
| A run's numbers far off its last three runs, and strict mode after an update | A warning only |
| A person's Apply that changes more objects than the mass-change limit | Not a guard: a right - it needs a SuperAdmin |
| Database, update, license, mail and support-link problems | Not a guard: alerts and the Jobs page |

### Parts after an update

Entra Policy Suite is made of parts. Each update names the parts it changed (an update that names none counts as changing every part; an update of the base image only changes none). A part an update changed is **Testing** from that version; it is **Stable** after 3 good days in a row - after the day of the update - with no newer update changing it. A good day is a day on which the jobs that run its code had a succeeded run and no failed or partly failed run; a day with such a run starts the count again, and a day without a run changes nothing. A part no update has named yet is **Unknown**. **Operations > Guards** lists each part with its state, the version that changed it, its good days so far and the jobs they are counted from.

| Part | Counted from |
|---|---|
| User and device tagging | User tagging, Device tagging |
| Identity report | Identity report |
| Conditional Access | Backup, Conditional Access options, CA Policy Analyzer |
| Tamper monitor | Tamper monitor |
| Update | Update check |
| Install and setup | Update check |
| Invardia support link | Invardia support link |
| License | Update check, Invardia support link |
| Hybrid worker | User tagging |
| Engine check and schedules | The engine check |
| Engine (everything else, Targeting included) | The engine check, Fill the groups |
| Web app, Database | The engine check |
| Pro features: common part, license optimization, MCP server, passkeys, policy as code, stale identities, Pro web pages | The engine check |

## Tag changes

The **Tag changes** page lists every tag a run planned or wrote: the object, AD or cloud, the tag type and attribute, the old and the new value, why (a rule or the fallback), the persona, and the status. Search it, filter it by status or run, and export it as CSV.

![The Tag history page](images/docs-tag-changes.png)

For AD-synced users the change is written by the hybrid worker, and the status follows it: queued, then applied or failed with the worker's error.

## Release timeline (security image releases)

The **Release timeline** page (**Security > Release timeline**) lists each security image release of Entra Policy Suite for this install: a new base image on the version you run. Pick the last 7, 30, 90 or 365 days (90 by default).

| Column | Means |
|---|---|
| Base image | The base image the release carries, or "detected - no release yet" when the new base image is known but not released yet |
| Detected, Work started | When the new base image was detected, and when the work on the release started |
| Ring 0, Ring 1, Ring 2, Ring 3 | When each update ring got the release; "not yet" while the release is still rolling out and has not reached that ring |
| Hours to the newest ring, Newest ring | As Invardia records them |
| In progress, Replaced | Whether the release is still rolling out, and whether a newer one replaced it |

Every value is Invardia's record of the release; the page computes nothing. A time Invardia holds no record of is shown as such, never estimated.

The engine reads the list from Invardia with every heartbeat of the Invardia support link (every hour) and once after a security image update; the page shows when it was last read ("As of"). The web app never contacts Invardia and holds no key. If Invardia refused this install's key, the page says "This install's key was not accepted by Invardia"; if Invardia could not be reached, it says "Invardia could not be reached". In both cases the last list that was read is still shown.

Verified against Entra Policy Suite 2.1.119 on 2026-12-11
