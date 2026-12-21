# What's new in Entra Policy Suite

## 2.1.162 · 2026-12-21 · Feature update

Conditional Access and Intune each get a page that moves to EPS-assigned groups a few at a time and only when both groups hold the same people, Group pairs shows every old group next to its new one, and a sign-in watch tells you within minutes when people have problems after a change.

### New features

- **Move to EPS-assigned groups** - Under Conditional Access and under Intune: select 1 to 10, each is compared, moved, read back and stored before the next, with Roll back. The switch window on the Groups page is gone.
- **Group pairs** - Each Entra dynamic group next to its EPS-assigned group: members, differences, people added by hand until a date, and a 14-day watch after a move.
- **Members one click away** - Every group shows its members, also two groups side by side.
- **Watch sign-ins** - Every 5 minutes: repeated failures, service accounts, policies that suddenly block many people and devices out of compliance; Watch it on a policy you change.
- **Intune baseline version 2** - Stronger settings and two new optional policies.

### Fixes

None in this version.

## 2.1.161 · 2026-12-20 · Feature update

The window that moves policies to the new groups says only what it read back and never moves everything at once, Create it and Disable account each work in one click, and a new tag puts people in their groups within seconds.

### New features

- **Templates you can sort** - A Status column shows what is pending first, every column filters, and Deploy new policies and Review updates are one click away.
- **Authentication methods** - The page under Conditional Access is now called Authentication methods, with Move to passkeys as its first card.
- **Disable account** - On Exposure Clean-up, Disable account disables the selected accounts at once and shows the result for each.

### Fixes

- **Moves that tell the truth** - A policy is read back before the window says anything; moved policies show Moved; the count is right; you move at most 10 at a time, and only when both groups hold the same people.
- **Passkey strengths** - Three names were too long for Microsoft and could never be created; they are shorter now, and Create it finishes in one click.
- **Tags in their groups at once** - A new tag fills its groups within seconds; agent accounts that cannot carry tags are left out.

## 2.1.160 · 2026-12-19 · Feature update

Move to passkeys plans your move from MFA to passkeys, Exposure Clean-up shows which accounts are a risk, one click takes a person who lost the phone back to MFA, and the MFA policy stays on for everybody.

### New features

- **Move to passkeys** - Pro: on Conditional Access > Registration > Move to passkeys, a wizard plans the move of one group from MFA to passkeys at the pace your helpdesk can take. Each wave starts only when you start it.
- **Exposure Clean-up** - Exposure Clean-up shows the facts of each account in plain words, per persona. Pro adds the sign-off by the right people, then Disable with one click. Delete only after 30 days; Microsoft Entra keeps it restorable.
- **Back to MFA after a lost phone** - On Conditional Access > Registration, Back to MFA takes one person out of the registration-based groups at once; a Temporary Access Pass can follow. A wave with the campaign off offers one change that turns it on.
- **Groups open at once** - The Groups page and the window that moves policies to the new groups show what was last read, with As of and its time. The newest numbers follow.
- **How a change ended** - Every change ends as Done, Partly done, or Accepted, not shown yet, in the Changes box and under Operations. A change that did not happen says Failed.

### Fixes

- **Nobody without MFA** - The MFA templates for users no longer leave people with a passkey out. A policy made from the version before shows differs; its preview puts them back under MFA when you save it.
- **Large waves** - Over 5,000 people, nobody new is put in, but whoever no longer uses a passkey is still taken out. A wave cut at 5,000 says so.
- **Waves that end and start** - A campaign change that Microsoft did not show yet counts as written. People of an ended wave leave the nudge group however late the check runs. Break-glass groups are left out of the campaign.
- **The identity report says not known** - An account Microsoft has no registration data for is no longer counted as without a method. Admins whose methods are not known have their own list and a line on Home. No sign-in now covers every account.
- **A switch that stopped half way** - The Groups page says how many policies still use the other groups, and offers to go on with the switch or to go back. You see each one before it moves.

## 2.1.159 · 2026-12-19 · Feature update

Most pages stay on the screen while they are read again, renaming groups no longer stops by mistake, and the regular check always does its most important work first. You do not have to do anything.

### New features

- **Pages stay while they refresh** - Most pages no longer disappear while they are read again. Filters, sorting and your place on the page stay. Get Started, Set up and Rules are still drawn from the start.
- **Plain words while you wait** - When a page takes long, it says what it is doing and offers Try again. A fault says which page it is and why, without technical codes.
- **Prepare the switch is calmer** - The window that moves policies to the new groups says what can move now, who a policy would no longer reach, and how to go back. When you close it, what is moved stays moved.
- **The license shows its end date** - The license stored in your Key Vault carries its end date plus the extra days, so your own overview shows when it ends.
- **The regular check does the important work first** - The check that runs every 5 minutes needs less memory. Before, it could stop before its last steps. It works out Home's numbers only when no other job did for an hour; that can still go over its limit.

### Fixes

- **Renaming groups** - Renaming could stop and say that it had failed although Microsoft Entra had accepted the new names. It now waits until Microsoft shows them and tells you at the end what is done.
- **Accepted is not the same as done** - A change that Microsoft accepted but does not show yet is called accepted. If Microsoft shows something else than what was set, for example a new break-glass account that is disabled, that is said as a failure.
- **Autopilot profiles keep their group** - When Intune showed a step in between, a change of an Autopilot profile was taken back and the profile could end without a group. It now waits until the change is through.
- **Smaller fixes** - The texts about Temporary Access Passes say exactly what is deleted and what stays valid. The image job tries again by itself before it asks for help.

## 2.1.158 · 2026-12-19 · Security

A right that a Global Administrator gives for one change is now seen until it is taken away again, and the right to run scripts is given for a shorter time.

### New features

- **A right left behind is shown** - When a right given for one change is still there without a valid grant, Pending changes and Home show its name, since when, and the command that removes it. The line goes away when the right is gone.

### Fixes

- **A narrower right for platform scripts** - Linking a group to an Intune platform script no longer asks for the right to run scripts on every device. It asks for the right to change Intune configuration instead.
- **Scripts: at most 60 minutes** - The grant for the right to run scripts is recorded for at most 60 minutes, and the grant window says what that right can do.
- **The command shows the script's version** - The command in the grant window prints the version of the script it downloaded. If the script does not know the right, it says so and changes nothing.
- **The report to Invardia is exact** - The setup report names a right given for one change only while that change waits or runs and its grant is valid.
- **A busy image job no longer stops updates** - An update no longer stops because the image-update job is running at that moment. It finishes and names that job, and the next run of the update job moves it.

## 2.1.157 · 2026-12-19 · Feature update

One-time sign-in passes for the passkey rollout, a safer pass for a break-glass account, and two fixes to the passkey registration settings.

### New features

- **One-time passes for people still missing** - Give the people of a registration wave who have no passkey yet a Temporary Access Pass, so they can register one. You see who gets one and who is left out, and why, before anything is made.
- **Passes only you can open** - The passes are opened in your browser only, once, as one file to download. Usable once and one hour by default, at most eight hours. Break-glass accounts never; admins only when you name them.
- **A pass for one break-glass account** - Security > Break-glass makes a pass for one account at a time: you type the account again to confirm, it is usable once and lasts at most one hour.
- **The grant window shows the command** - Record the write grant on Pending changes shows the command that gives the engine the right for that one change, and the command that takes it away again.

### Fixes

- **The registration campaign no longer shows as different** - After the passkey registration campaign was set, it no longer shows as different from the design, and applying it no longer says the result differs.
- **New passkey profiles are made as Microsoft expects** - A new passkey profile is sent without an id of its own; Microsoft gives it one.
- **Linking a group to an Intune script** - Linking a group to an Intune script now asks for the right that Microsoft requires for scripts, so the change can be made.
- **The image update job follows the installed version** - After a release the job that takes Microsoft's new images could, in rare cases, go on with the older version until the next release. It is now moved to the installed version.

## 2.1.156 · 2026-12-18 · Security

The image update job waits instead of rolling back when a proof run has not finished, and new installations no longer get a standing right to change sign-in method settings.

### New features

None in this version.

### Fixes

- **The image update job waits for its proof** - The image update job waits instead of rolling back when a proof run has not finished. After 24 hours without a run it keeps the new image and shows a warning.
- **No standing right for sign-in method settings** - New installations do not get the right to change sign-in method settings. Registration, registration waves and the passkey strengths ask for it for one change at a time. The other authentication strengths work as before.
- **An existing right is kept** - An installation that has the right from an earlier version keeps it. New installations do not get it. Pending changes shows the commands that give the right for one change and take it away again.

## 2.1.155 · 2026-12-18 · Fix-only

A missing permission no longer stops an update, the image update job has a new version, and a passkey policy stays protected on undo and edit.

### New features

None in this version.

### Fixes

- **Updates are not stopped by a missing permission** - A missing permission no longer stops an update; it is shown as a warning.
- **A new version of the image update job** - The job that keeps the Microsoft image up to date has a new version. If an update cannot finish, it puts the released image back.
- **Passkey policies stay protected on undo and edit** - Undo of a change, and an edit that takes the registration-based group out of a passkey policy, are refused while an MFA policy that is on still leaves that group out. Nobody is left without MFA.

## 2.1.154 · 2026-12-18 · Feature update

Registration waves for passkeys, registration-based groups, and passkey Conditional Access templates for internal, external and non-managed users.

### New features

- **Passkey policies for users** - New Conditional Access templates let internal, external and non-managed users register and sign in with a passkey. The MFA templates leave those users out only once their passkey policy is on at Prod, so nobody is left without MFA.
- **Registration waves** - Ask people to register a passkey wave by wave. Automatic fills a nudge group by tag, group, department or a list and takes each person out once registered; Manual adds your own groups; Pilot adds a Pilot group.
- **See each wave's progress** - Per wave: its people, who registered, who is missing and for how many days it has run. A deadline only lists who is missing. A running wave is read every 15 minutes.
- **Registration-based groups** - A new group category, EPS-assigned (by registration), badge Registration-based: people with a passkey used or registered in the last 30 days. The passkey policy includes it; the MFA policy leaves it out once that policy is on at Prod.
- **A passkey not used for a long time** - A passkey (device-bound or synced) that has not been used or registered in 30 days takes the person out of the registration-based group, back under the MFA policy, with a hint to give that person a Temporary Access Pass.

### Fixes

None in this version.

## 2.1.153 · 2026-12-18 · Feature update

An optional Intune baseline, passkey Conditional Access policies, a Registration page for passkeys and a Break-glass page.

### New features

- **Intune > Baseline** - An optional starting set of 30 Intune policies, all named [INV]. Check the tenant shows per policy what will be created, is there or is blocked. A SuperAdmin deploys only new [INV] policies, after their Intune write grant.
- **Passkey policies** - New Conditional Access templates use passkeys: device-bound only for admins, break-glass and service accounts; synced allowed for shared-device users, shared-mailbox users and Teams rooms. Test a new version creates the passkey successor in report-only; Promote switches over.
- **Conditional Access > Registration** - Your passkey settings, profiles, campaign and strengths, who has a device-bound, synced or no passkey, and each item against the best-practice design. Apply the design step by step; each step waits for its write grant.
- **Security > Break-glass** - Each break-glass account's kind, sign-in methods, Global Administrator role and last sign-in, the break-glass policies and the Azure Monitor alarm's trusted admins. Weekly, it checks every account is enabled, left out of other policies and has its sign-in methods.
- **Passkey strengths and checks** - Get started can create the four passkey strengths, after a write grant for that one change. Warnings show when device-bound people can register synced passkeys, or a device-bound strength has no key list. Nothing changes by itself.

### Fixes

None in this version.

## 2.1.151 · 2026-12-18 · Feature update

One Pending changes page for every change that waits, every kind of Intune policy and app with groups to link, and new groups named for who they are for first.

### New features

- **Operations > Jobs > Pending changes** - Every change that waits, who asked, why it waits and the result. Approve or refuse rule changes, cancel or try again here; Intune changes are approved on their own page. It replaces the two old waiting lists.
- **Held changes go on by themselves** - A change that a safety limit holds stays held, not done. When it is let through, approved or a setting changes, it goes on by itself.
- **Every kind of Intune policy and app** - Intune shows every kind of policy and app, also apps not assigned yet, app protection, Windows updates and Autopilot, and you can link groups to each. Each suggests the group it should have; nothing is linked by itself.
- **Filter Intune and see the gap** - Filter Intune by assigned, not assigned, EPS groups or Entra dynamic groups - every tile is a filter. The Gap column is green only at 0, and you can sort and filter on it.
- **Group names, and the password reset group** - New groups are named for who they are for first, then the policy number. Groups you have keep their names; a SuperAdmin can rename them with a way back. The password reset group can be EPS-assigned too.

### Fixes

- **Jobs with nothing to do are not failing** - A job that has nothing to do no longer shows as failing in the status Entra Policy Suite reports. For example, user tagging with no rules and no run in the last day.

## 2.1.150 · 2026-12-18 · Feature update

One Groups page: choose how each package's groups are filled, and Entra Policy Suite creates and checks them for you.

### New features

- **One Groups page, one choice per package** - Choose Entra dynamic or EPS-assigned for Conditional Access and for Intune. All groups of the package are created and their members checked by themselves. Switching either way runs a check first.
- **Groups up to date within minutes** - New users and devices are in their groups within minutes, not after the nightly run. Under EPS-assigned, the break-glass groups are filled from your break-glass list.
- **Far fewer settings** - Settings shows only what differs between installations. In Settings > Guards the tagging limits stay on; the limits on members leaving a group are removed. Break-glass accounts stay protected, and a used group is never emptied.
- **Progress by name** - Everything that runs shows its progress by name: what is done, to what, and how far it is.
- **Tagging > Users and devices** - See the tag values of every user and device, with search, filters and export, and read one again on request.

### Fixes

- **Half the memory** - The web app uses about half the memory.
- **Security releases installed at once** - A security release is installed at the next 15-minute check instead of in the nightly window. Work that is running goes on.
- **Microsoft Graph beta everywhere** - Every Microsoft Graph call uses the beta API.

## 2.1.149 · 2026-12-18 · Security

Requests are checked more strictly. The image an install runs is reported within the hour.

### New features

None in this version.

### Fixes

- **Requests checked more strictly** - Requests are checked more strictly.
- **The running image reported within the hour** - The image an install runs is reported within the hour.

## 2.1.148 · 2026-12-18 · Feature update

Move many Conditional Access policies to a stage at once, and deploy the templates that are ready.

### New features

- **Many policies at once** - Tick your policies on Conditional Access > Policies and choose Move to a stage. Each policy is checked, the ones in the way are named and left out, and the list shows what is done.
- **Deploy what is ready** - The Deploy window checks the groups by itself. Templates that are ready are deployed, the others are left out with the reason.

### Fixes

- **Long group names** - Groups with names over 120 characters are found and created. One such name no longer hides the others.
- **Faster deployment** - A new policy is no longer reported as different when Microsoft only added its own defaults, and the next one starts sooner.
- **Ticks stay on Templates** - Searching or filtering the templates keeps what you ticked.

## 2.1.147 · 2026-12-18 · Feature update

A critical alert when a break-glass account is gone, one roll back for a whole switch, and faster group pages.

### New features

- **Break-glass account gone** - You get a critical mail when a break-glass account on your list is deleted or disabled: which one, how many working ones are left, and what to do.
- **One roll back for a whole switch** - Roll back on a Conditional Access policy undoes every group of the same switch together, and names them before you confirm.
- **Filters and saved views on Groups** - Quick filters and saved views are back on the Conditional Access and Intune Groups pages. On EPS-assigned groups you pause, resume or delete several groups at once.
- **Confirm your names once** - Get Started asks an installation in use to confirm who fills the groups and how new names start.

### Fixes

- **A deleted person no longer stops a run** - Groups are filled for everybody else, and the log says who is no longer in Entra.
- **SQL admin group protected** - Setup stops before it changes anything when the Support app has access to the SQL admin group.
- **Smaller fixes** - The pages that show groups open faster, Create says when another change is running, and the worker drain script keeps a local log.

## 2.1.146 · 2026-12-17 · Feature update

A shorter Get Started, your own name prefix, and nothing is deployed before its groups are there.

### New features

- **Get Started in seven steps** - Get Started asks only what every installation needs. Groups are no longer part of it. What one module needs is set up in that module, when you want to use it.
- **One prefix, side by side** - Choose one prefix for new groups and Conditional Access policies, EPS_ by default. Those in use keep their names. What belongs to the older Entra Policy Suite scripts is never taken over, renamed or deleted.
- **One Groups page with lights** - See every group of the type you chose, also before it exists. Green means it has exactly the expected people. Older groups are compared with numbers.
- **Groups come before a deployment** - Conditional Access and Intune deploy only when the prefix, the group type and every needed group are in place. Missing groups can be created in the same window.
- **Undo exactly one change** - Undo takes back the change you choose and marks what others have changed since.

### Fixes

- **No more duplicate groups** - When several groups had the same name, Create made one more. They are now shown with what to do, and Create does not make another one.
- **Safer updates and setup** - The image-update job moves before the update job, setup proves the key vault is yours, and every changed job is checked to start.
- **Alert level for warning mails** - Warning mails follow the alert level in Settings. Critical mails, and mails about changed tags and Conditional Access policies, are always sent.
- **Smaller fixes** - Shared audit names for guards, backup details only for people who may see them, and setup logs that hide every secret.

## 2.1.144 · 2026-12-17 · Fix-only

The security fixes of 2.1.143, on the Microsoft base image your installation already runs.

### New features

None in this version.

### Fixes

- **Security fixes on your current base image** - The fixes of 2.1.143 now install on the Microsoft base image your installation already runs. The newer Microsoft image follows through the image-update job as soon as it is released to your ring.

## 2.1.143 · 2026-12-17 · Fix-only

The image-update job trusts your root certificates, a weaker root certificate is accepted with a warning, and user tagging in Preview no longer adds a reason for the Exchange role.

### New features

None in this version.

### Fixes

- **Preview tagging no longer needs the Exchange role** - User tagging in Preview writes nothing, so it no longer adds a reason for the Exchange Recipient Administrator role. A default install still holds the role, because the identity report reads mailbox types.
- **The image-update job trusts your root certificates** - On a private installation that trusts your own root certificates, the job that installs Microsoft's image updates now trusts them too, so its calls work behind your TLS inspection. It gets no new permission.
- **Weaker root certificates accepted with a warning** - On a private installation, your own self-signed root certificate with a 1024 to 2047-bit RSA key is now accepted with a warning, on your company's responsibility. Some connections may still refuse it; reissue it with 2048 bits or more.

## 2.1.142 · 2026-12-17 · Feature update

One alert level for the installation, a local log for every setup script, one hub network script, the full documentation in the GitHub release, and safer setup and updates.

### New features

- **One alert level for the installation** - Under Settings > Alert mail, Alert level sets Critical only, Standard or Everything for every alert mail at once. Until you save it, each alert mail keeps its own level. Changes are audited.
- **Every setup script keeps a local log** - Each script you run to install or set up Entra Policy Suite now writes a log of what it did on your own machine and prints where it is. Key values are hidden in it.
- **One hub network script for the hub owner** - A private install with a hub network names one published script for the hub owner, with your values filled in, instead of writing its own. It shows its plan first and changes nothing until you apply it.
- **Full documentation in the GitHub release** - The Community release on GitHub now carries the documentation pages with their screenshots, and the README links each page.

### Fixes

- **Setup and updates never run together** - When you run setup again while your installation installs an update, setup stops and asks you to run it again when the update has ended. While setup runs, the update waits.
- **Choose whether the licence is requested automatically** - Settings > Updates has a new switch, Request the license from Invardia automatically, on by default. Turned off, the update job only says what it would request and sends nothing.
- **Every mail follows the Notifications page** - Each person's Notifications settings now apply to every mail, also tamper, Conditional Access, guard holds, data quality and reports. The button opens the page they chose. Three security mails still reach everyone.
- **An Admin sees only their own commits** - On Backups / Undo, the list of commits now shows an Admin only the commits they made. A SuperAdmin still sees every commit. A Reader sees none.
- **Smaller fixes** - Service jobs show on the Runs page. System Documentation names every identity and feature. Every package setting has More info. License and Get Started link the security review pack. Script pages name parts by role.

## 2.1.141 · 2026-12-17 · Fix-only

Open safety stops are counted in the menu, the switched-off bar is clearer, the v1 culture is picked from a list, and Pro installations show their pre-release wave.

### New features

None in this version.

### Fixes

- **Open safety stops are counted in the menu** - Every open safety stop, for a group, a package or the tenant and for additions, removals or mass changes, now shows as a red count on Operations > Guards. Home links to it. It clears when let through.
- **The switched-off bar names more switches** - The bar at the top of a page now also says when Restore foreign changes automatically, or tagging a user or device at once when it changes, is switched off.
- **No Pro lines in the Community bar** - On a Community installation the switched-off bar no longer lists the Pro features. They are named on the License page and in the menu, as before.
- **Pick the v1 culture from a list** - When you import v1 rules, the v1 server's culture is picked from a list you can search by language or code. The last one you used stays filled in.
- **Pro installations show their pre-release wave** - A Pro installation that takes part in a pre-release wave now shows Ring and Pre-release with the wave name in its header, and reports the wave to Invardia. Community installations already did.

## 2.1.140 · 2026-12-17 · Fix-only

At support level none, Invardia support can no longer send read requests to your installation.

### New features

None in this version.

### Fixes

- **Support level none closes the request queue** - At support level none, the queue that Invardia support sends read requests to is removed, so nothing can be sent. Raising the level makes it again. Both steps are checked by your installation.

## 2.1.139 · 2026-12-17 · Fix-only

The Jobs page shows the daily analysis of your policies, the audit trail shows when a support access ended, and secrets are set only in your Key Vault.

### New features

None in this version.

### Fixes

- **The daily analysis on the Jobs page** - On Operations > Jobs, CA Policy Analyzer shows that it analyzes every policy once a day, and when it runs next. Before, it said Only by Run now.
- **Support access endings in the audit trail** - Operations > Audit has a row when the access of Invardia support ends: which ticket, who opened it and when it ended. Before, only the start was there.
- **Secrets only in your Key Vault** - The SMTP password and the Git access key of policy as code (Pro) are set in your own Key Vault. The web app only names where they are; typing a secret there is taken out. Settings explains the steps.
- **If this update cannot finish** - This update narrows what the web app may change. If it cannot finish, it stays held for Invardia support to look at, and does not go back to the version you had. Nothing for you to do.
- **Setup asks before changing others' resources** - When you run setup again, it changes only resources it made itself. For one it cannot recognise, it asks you to type its name; a setup that runs without a person stops and says why. Doors you closed stay closed.

## 2.1.138 · 2026-12-16 · Feature update

One dialog for the people in a pilot, exceptions that end by themselves, Put back or Keep for a changed policy, a daily analysis of every policy, and people added by hand stay in their groups.

### New features

- **Choose who is in a pilot group** - Pilot members on Conditional Access > Policies shows who the Pilot tag brings in and lets you add people by hand, with an end date if you want, for one or several policies.
- **Exclude a user until a date** - On Conditional Access > Policies, leave one user out of your policies until a day you choose. Put back or Keep answers a policy that was changed outside Entra Policy Suite.
- **Every policy analyzed once a day** - Every policy that is on or report-only is analyzed once a day, so the Impacted column on Conditional Access > Policies shows today's number.
- **Choose how your groups are filled** - Get Started has one choice, Groups: Entra dynamic or EPS-assigned. It decides how new groups are made. Groups and policies you have stay as they are.
- **Simpler pages** - Many pages show less and say it plainer: what matters comes first, details are one click away. Forms say what is missing when a field is empty. No page has moved and no menu has a new name.

### Fixes

- **People added by hand stay** - From 2.1.99 to 2.1.137 a run could take people you added by hand out of a group again. Look at Membership history on EPS-assigned groups > Groups, and add them again if needed.
- **Use EPS groups on many policies** - On Conditional Access > Policies, policies whose groups are empty can switch too, each switch is faster, and the policies left out come first, with the reason and what to do.
- **Identity report without your local AD** - When the hybrid worker cannot read your local AD, the identity report says it is not complete, and its mail is not sent. Before, it looked complete with old values.
- **Alerts for every failing job** - A second failing job gets its own mail, also while the first one is still failing. Alerts & reports now also opens when there is exactly one alert recipient.
- **Undo and restore of configuration** - On Commit queue, undo marks what a later change changed again and leaves it alone. The restore on the Backups page is for SuperAdmins.

## 2.1.137 · 2026-12-15 · Security

Security update: the job that keeps Microsoft's base image up to date on each install is more reliable. No feature changes.

### New features

None in this version.

### Fixes

- **More reliable security updates of the base image** - The job that takes Microsoft's newest base image every 15 minutes now tells a network fault from a faulty image, and starts the build pool of a private install itself when it needs it.

## 2.1.136 · 2026-12-15 · Fix-only

Changes you save in the web app are applied again. Make changes saved while on 2.1.135 again.

### New features

None in this version.

### Fixes

- **Saved changes are applied again** - On Conditional Access > Policies and other pages, a saved change stayed on Applying in 2.1.135 and was not applied. Saving works again. Make changes saved while on 2.1.135 again after this update.
- **A failed run is shown as failed** - On Operations > Runs, a run that cannot take a waiting change is now shown as Failed, with the reason. Before, it ended as succeeded.

## 2.1.135 · 2026-12-14 · Feature update

An Operations menu, faster saves with a progress tray, an hourly Conditional Access check with Changed by, and simpler tables and dialogs.

### New features

- **Operations menu** - Jobs, Runs, Guards and Audit are now under Operations, and Home is one link again. Bookmarks and links to the old places still work.
- **Hourly Conditional Access check** - Conditional Access > Policies are checked every hour for break-glass findings, inside the existing hourly run. A changed policy shows Changed by, from the Entra audit log.
- **Faster saves with a progress tray** - A save now applies at once instead of waiting for the next configuration run. The progress tray at the bottom of every page shows each save until it is done.
- **Simpler tables and dialogs** - Tables show only the controls they need, and dialogs say in one sentence what will happen. Tagging > Rules shows each condition on its own line, and bulk results are grouped by reason.

### Fixes

- **Templates with several break-glass accounts** - On Conditional Access > Templates, creating policies was refused when more than one break-glass account was switched on. It works again, and every break-glass account is still excluded.
- **Named locations and device tagging** - A named location is no longer reported as failed after a successful create. Device tagging no longer fails when there are no devices.
- **Requested runs shown at once** - On Operations > Runs, a run you request is shown at once, with the reason it waits when it cannot start yet.
- **Break-glass Remove and search** - On Get Started, a switched-off break-glass account can be removed from the list, and the Add a break-glass account search finds your tenant's accounts again.
- **Hybrid worker optional without AD users** - On Get Started, the hybrid worker is optional when no users are synced from Active Directory.

## 2.1.134 · 2026-12-14 · Security

Security update: the Microsoft base image is updated, and the image update on each install is more reliable. No feature changes.

### New features

None in this version.

### Fixes

- **Updated base image and image update** - Microsoft's base image is updated to its newest version. The image update that applies such patches on each install now handles a healthy web app correctly and retries short platform faults.

## 2.1.133 · 2026-12-14 · Feature update

Switch many policies to EPS groups at once, see the users in scope on every switch, and read the impacted count in its own column.

**Action needed:** Create the new non-managed user groups in Get Started or on Conditional Access > Groups > Create groups.

### New features

- **Switch many policies to EPS groups** - On Conditional Access > Policies, select several policies and choose Use EPS groups or Use Entra dynamic groups. One preview covers them all; a policy that cannot switch yet is left out with the reason.
- **Users in scope on every switch** - The switch preview on Conditional Access > Policies shows the users in scope now and after, and whether they are the same people. See who lists the people that differ.
- **Impacted count in its own column** - Conditional Access > Policies has an Impacted column with the count of the last analysis, as a link to it. The Analysis column is hidden at first; show it under Columns.
- **Pick the groups to create** - In Get Started and on Conditional Access > Groups > Create groups, tick the missing groups or units you want and choose Create selected. Only the ones you picked are made.

### Fixes

- **Switch waits when the people differ** - On Conditional Access > Policies, Use EPS groups and Use Entra dynamic groups now wait when the users in scope before and after are not the same people or cannot be known yet, unless you accepted the differences.
- **Create the missing groups no longer stops** - In Get Started, Create the missing groups now knows the NonManaged user groups. A group it cannot make is listed with the reason, and the others are made.
- **New names for the non-managed user groups** - The non-managed user groups now use the names v1 and the templates use. The old groups are not changed or deleted.

## 2.1.132 · 2026-12-14 · Fix-only

The release checks before wider rollout now handle a newly installed test site.

### New features

None in this version.

### Fixes

- **Release checks handle a new test site** - The speed check before a version goes to all customers no longer waits when a test site was installed after the version customers run today. Your installation is not changed by this version.

## 2.1.131 · 2026-12-14 · Feature update

A reused break-glass sign-in name never moves the protection to another user, and the switched-off bar follows your settings at once.

### New features

- **Reused break-glass sign-in name caught** - When a break-glass account's sign-in name now belongs to another user, the stored account stays protected and you get one High finding. Choose Keep the stored account, or Use the new account instead (SuperAdmin), on Tamper Detection.
- **Invardia sees the exact code you run** - The hourly status report tells Invardia exactly which code each part of your installation runs, also after a Microsoft base image patch.

### Fixes

- **Switched-off bar follows settings at once** - The bar that lists switched-off settings reads the setting values at every page load, so it is gone on the next page load after the setting is turned on.
- **Stale accounts: shorter refusal message** - Pro, stale identities: when a break-glass account cannot be checked, the message no longer shows the account's internal key. The key is kept in the run log.
- **Entra not-found answers read reliably** - When Entra says a user or group does not exist, Entra Policy Suite now recognizes it the same way every time.
- **Support changes marked in the change history** - A setting changed through the Invardia support link is recorded with the source support in the change history, never as a change made in the web app.

## 2.1.130 · 2026-12-13 · Feature update

Invardia sees whether the web app idles as it should, and tagging keeps working when the break-glass check cannot run.

### New features

- **Web app idle time reported** - The hourly status report now says where the choice between 24x7 and on demand came from, and in how many of the last 24 hours the web app was idle, so a web app that never sleeps is noticed.

### Fixes

- **Tagging goes on when break-glass check fails** - When the break-glass accounts cannot be checked, a tagging run no longer stops. Only the changes that give or take away a break-glass tag wait; every other tag change is written.
- **Shorter break-glass hold messages** - Messages about a break-glass account that cannot be found in Entra are shorter and say what to do: press Check the tenant in Get Started > Break-glass accounts.
- **Identity report notes are shorter** - The identity report says in one short line when Exchange Online or Intune is not licensed, which findings are held, and how to read the source again.
- **AD break-glass accounts found by their SID** - An AD break-glass account is also recognized by its security identifier, so its synced user stays protected under another name.
- **Clearer reasons when an action is refused** - Make the EPS groups and verify says see the reason above when the reason is already shown, and a refused tamper restore says to correct a synced account's tag in AD.

## 2.1.129 · 2026-12-13 · Security

Break-glass accounts keep the tag that excludes them from every Conditional Access policy, whatever changes around them.

### New features

None in this version.

### Fixes

- **Break-glass accounts keep their tags** - Tagging gives a break-glass account its break-glass tag and otherwise never changes or removes its tags, also after the account is renamed. While a break-glass account cannot be found in Entra, tagging removes the break-glass tag from no one.
- **Alert when a break-glass account loses its tag** - A break-glass account losing its Break_Glass_Account value is always a High tamper alert, even when Entra Policy Suite made the change. Restoring that alert puts the value back.
- **Group rules keep break-glass accounts in** - Conditional Access > Groups: a new rule for the break-glass group that a break-glass account would not match, or for an exclusion group that would take a break-glass account out, is refused.
- **Stale accounts: break-glass accounts protected** - Pro, stale identities: an account is never disabled or enabled when it is a break-glass account, also under another name. When the break-glass accounts cannot be checked, nothing is changed.

## 2.1.128 · 2026-12-13 · Fix-only

Use EPS groups on a Conditional Access policy runs its break-glass check again, and blocked changes say why.

### New features

None in this version.

### Fixes

- **Use EPS groups checks break-glass accounts** - Use EPS groups on a Conditional Access policy no longer stops on "break-glass account could not be resolved": the engine stores each account's id. While one cannot be found, removals from exclusion groups wait.
- **A blocked change shows its button** - A blocked change now shows its confirm button greyed out, with the reason beside it.
- **Check the tenant and Strict stand out** - Get Started: Check the tenant stands out while a step is open. The header's Strict note is now a short chip you can read; hover it for the details.
- **Monitor findings take less room** - Conditional Access: the monitor findings take one line when none is open.
- **Clearer identity report notes** - The identity report's notes, cards and column headings say what to do next: license or switch on the source, or grant the missing right named in the report.

## 2.1.127 · 2026-12-13 · Fix-only

Removing the CA certificate switches the Key Vault item off, and identity report findings stay listed when a source is stale or not licensed.

### New features

None in this version.

### Fixes

- **CA certificate removal keeps the Key Vault item** - Removing the CA certificate now switches the Key Vault item off instead of deleting it. Setting it up again switches it back on with the new certificates.
- **Findings kept when a source is unread** - When Exchange or Intune has not been read for more than 7 days, the identity report lists those findings as "not checked since" that date; when the source is not licensed, as "not known - not checked since" it.

## 2.1.126 · 2026-12-13 · Feature update

Invardia sees which installations wait for the support query's one-time permission, and one doc line is more precise.

### New features

- **Support query state sent to Invardia** - After the next update check that installs nothing, the hourly status report says whether the support query job is in place, waits for its one-time permission, or is off at support level none. Invardia can give that permission unasked.

### Fixes

- **Identity report doc more precise** - The identity report doc says how held AD values are marked when the date of the last read is not known.

## 2.1.125 · 2026-12-13 · Feature update

The page says which kind of update ran, AD findings stay visible when AD was not read recently, and switching off the support link sends one last report.

### New features

- **A clear update notice** - After an update, the page says Entra Policy Suite is restarting and, once it is back, which kind of update ran: a feature update to the new version, or a Microsoft base image patch with no feature changes.
- **AD findings stay visible** - When the hybrid worker has not read AD recently, the identity report keeps the AD values from the last read, marked "not known since <date>", so findings such as "Disabled in AD, enabled in Entra" stay visible.

### Fixes

- **No action on held AD values** - While AD values are held, they are not sent to your Log Analytics workspace as current data, and the identity report does not accept an action (disable, delete) on a finding that rests on them until AD is read again.
- **One last report at switch-off** - When you switch off the support link, Entra Policy Suite sends one last status report saying telemetry is off, then sends nothing more while it stays off.
- **Consistent updates** - During an update, every job and the web app get their new image and version label together, so the security image check always sees a consistent installation.
- **Lists read in full** - The security image update uses the newest shared updater. Lists of role assignments, permissions and firewall rules are always read in full.
- **Smaller fixes** - The Support reads page, its button and the Home link say the reads were made through the support query. The Settings page doc lists every settings area and the configuration export and import.

## 2.1.124 · 2026-12-13 · Fix-only

The image-update job runs the code your installation runs.

### New features

None in this version.

### Fixes

- **Image-update job follows each update** - The image-update job now runs the code your installation runs, so each update also updates the image-update job itself.

## 2.1.123 · 2026-12-12 · Feature update

You see every read Invardia made through the support query on a new Support reads page, and What's new and the image update are clearer and sturdier.

### New features

- **Support reads page** - A new Support reads page (Security > Audit > Support reads, linked from Home) shows each read Invardia made through the support query, for every role: when, query, ticket, reason, consent needed, rows, size, outcome, result hash and request id.

### Fixes

- **Each release listed once** - What's new lists each release once, by its own version. Security updates are named by Microsoft's image on Security > Release timeline.
- **A sturdier image update** - On Pro, trial and opted-in Community installations the image-update job checks every 15 minutes and moves to a newer Microsoft image Invardia signed for your ring and version; job lists are read in full.
- **Clearer Hybrid worker page** - The token protection text names the accounts in words. The page warns that a worker name still belongs to an earlier installation only after the old worker has stopped reporting and the new one has been refused for 30 minutes.
- **More facts for Invardia** - The heartbeat reports your telemetry setting and whether the mail sender's right is limited to its mailbox. "Send the last run of each version to Invardia" is now on by default; a SuperAdmin can switch it off in Settings.
- **Support query job state** - A new setting, off by default, is ready for when Invardia's heartbeat takes the support query job's state; this version sends nothing.

## 2.1.122 · 2026-12-12 · Feature update

Your Microsoft base images stay current by themselves, and support changes and updates are judged more reliably.

### New features

- **Base images kept current** - An installation connected to Invardia keeps its Microsoft base images current through Invardia's shared image update every 15 minutes, as its existing update identity; the engine identity only reads the install key. No new identity, no new permission.
- **Worker state in the Invardia portal** - Invardia's portal shows each hybrid worker's token protection and drain state, as your installation reports them in its heartbeat.
- **Portal link in alert mails** - The guard hold, targeting safety-stop, tamper and report alert mails end with a link to your environment's details and history in the Invardia portal, when the environment is known.
- **A Get Started documentation page** - The documentation has a Get Started page of its own: the steps, Previous / Save & next, How to fix and the daily reminder mail.
- **A network list for your network team** - A private installation's Get Started page lists the hosts each subnet must reach and the DNS it needs - the installer's own list - with a Copy button.

### Fixes

- **Clearer worker and guard texts** - The Hybrid worker page explains token protection, and names a worker re-installed under a new identity with its fix. The guard help says when a change waits: a person's Apply or undo over the limit waits for a SuperAdmin.
- **Sturdier support changes and sessions** - A support request for another installation, or one already used, is refused before anything is queued. A close from the Invardia support app is final, and a rolled-back change keeps its audit detail.
- **More reliable feature updates** - The rights a new version adds are read live before it installs, without downloading it again on every check, and the update's waiting state is kept reliably. A Microsoft base-image patch is never held once its package confirms it.
- **Fewer false job failures** - When the settings database briefly does not answer, the support access job tries again in the same run. It shows as failed on the third such run in a row, or when its earlier runs cannot be read either.
- **Smaller fixes** - The Release timeline's Base image column never shows an Entra Policy Suite version; script help shows with Get-Help; the installer's waiting stop uses exit code 10; Invardia support sees your sign-in layer and each failure's first error line.

## 2.1.121 · 2026-12-11 · Feature update

Support changes need a request Invardia signs for your installation, and a private install lists its network needs first.

### New features

- **Signed support changes** - A support change from Invardia runs only on a request Invardia signs for your installation, and each request is used once. Invardia can end an open support session; an ended session (each has its own session id) stays closed.
- **Network needs before a private install** - A private install lists, before it creates anything, which hosts each subnet must reach without TLS inspection and which DNS it needs.
- **Token protection** - On its own server, only the hybrid worker's own accounts can get the server's managed identity token; the worker's hourly update keeps this in place, and the Hybrid worker page shows its state per worker.

### Fixes

- **Updates wait for a missing right** - A feature update waits while a right the new version needs is missing; the run names it and its setup step, and the update installs once Invardia support grants it. Security releases and Microsoft base-image patches are never held.
- **Drain wait you choose** - Drain offers a wait of 15, 30, 60 or 120 minutes.
- **Clearer Notifications** - An Admin sees Change greyed with "needs: SuperAdmin" on a SuperAdmin's row, and "Saved" stays after a reload.
- **Clearer names** - One name per guard ("Mass tag overwrite" for the tagging hold), "Token protection" on the Hybrid worker page, "Base image" on the Release timeline, and "Sign-in impact" in its mail.
- **Last SuperAdmin kept** - The last SuperAdmin cannot be removed or demoted.

## 2.1.120 · 2026-12-11 · Feature update

Drain the hybrid worker before patching its server, and see the impacted users in the CA Policy Analyzer mail.

### New features

- **Drain the hybrid worker** - Before you patch the worker server, drain it: it takes no new work and lets running jobs finish. The page then says drained, safe to patch. Undrain resumes it.
- **Impacted users in the mail** - The CA Policy Analyzer mail names the impacted users when there are fewer than 50, and links straight to the full list when there are more.

### Fixes

- **One word for a hold** - A run held by a safety limit is shown as Held everywhere.
- **Notifications save at once** - Save on Notifications applies without a second confirmation, and only a SuperAdmin can change a SuperAdmin's notifications.
- **Safer update queue** - The update job runs only its known start messages and reads its own queue with its own identity.

## 2.1.119 · 2026-12-11 · Feature update

Guards hold only real damage, the menu is simpler, and each person can choose their notifications.

### New features

- **Notifications per person** - Under Alerts & reports, choose per person the page the mail button opens, each mail type on or off, and the lowest alert severity.
- **A simpler menu** - At most four tabs per area. Runs, Guards and Jobs are under Home; Audit and Identity Gaps are under Security. Old links still work.
- **Parts after an update** - Guards shows each part as Testing after an update that changed it, and Stable after 3 good days.

### Fixes

- **Guards only hold real damage** - A tagging run with many changes runs and warns; large tag overwrites wait for a SuperAdmin while Entra fills the groups. A tenant-wide removal holds only the removals.
- **Your time zone in mails** - Report and alert mails show times in your installation's time zone, with the zone named.
- **Release timeline** - An image-only security update is named by Microsoft's base image.

## 2.1.118 · 2026-12-10 · Feature update

Each change uses its own sign-in proof, updates are asked for more reliably, and the Sync wording is used everywhere.

### New features

- **Sync wording everywhere** - The target groups alert, its mail and its check say "out of sync", the same words as the Sync status.

### Fixes

- **Sign-in proof on every change** - Each change uses its own sign-in proof. A request refused for your role can be sent again.
- **Update now** - The engine asks for an "update now" on every check while updates are on, and records why when it cannot.
- **Job run limits** - The setup control now shows the measured value instead of "unknown".
- **Lighter spot-check** - The target group spot-check looks at a sample instead of every user and device.
- **Checked downloads** - The configuration scripts and the hybrid worker installer check the release they download before they run it.

## 2.1.117 · 2026-12-10 · Feature update

Pick a person from a list in every person field, safer sign-in proof for each change, and more control over Targeting Packages.

### New features

- **Pick a person everywhere** - Every field that names a person - break-glass account, alert recipients, second approvers, test user, trace - has a search list. You can still type an address.
- **Groups on notice mails** - Alerts about runs and the hybrid worker can go to a mail-enabled group or an outside address. Mails with tenant data still go only to people with a role, and a refused recipient is named with the reason.
- **Hand-picked members with an end date** - In a Targeting Package you can give a hand-picked member an end date; the member is taken out after that date.
- **Your own words in group names** - A SuperAdmin can set the words a Targeting Package uses in group names, for example a Danish name for a language.
- **Devices matched between Intune and Entra** - Targeting matches Intune devices to Entra devices and flags devices enrolled twice and shared devices.

### Fixes

- **Configuration scripts sign in again** - Export-EpsConfig and Import-EpsConfig failed to sign in with "Cannot validate argument" since 2.1.89. Fixed. Until now, import and export in the web app worked.
- **Scripts match your version** - The configuration scripts download the version your installation runs, so an import works before the version is public.
- **Sign-in proof per change** - Each change needs its own sign-in proof. A refused change shows the reason instead of asking you to sign in again.
- **Strict mode only warns** - After an engine update, Strict mode lists unusual changes under Data quality with what to check. It never lowers a limit or stops work.
- **Installer message** - A wrongly formed enrollment key now gets the installer's own message.

## 2.1.116 · 2026-12-10 · Security

The engine image no longer carries unused developer tools from Microsoft's image; one of them held a library with a known security issue.

### New features

None in this version.

### Fixes

- **Smaller, safer engine image** - The engine image no longer carries the developer tools from Microsoft's image. They were never used, and one of them held a library with a known security issue.

## 2.1.115 · 2026-12-10 · Feature update

Safer sign-in evidence for changes, private installs that finish on their own, and your own root certificates with the shared Invardia wording.

### New features

- **Root certificates: same words everywhere** - The setup script, Settings, Home, the alerts and the network check use the same words for your own root certificates as every Invardia product.

### Fixes

- **Stronger proof of who asked** - How a change waiting to run proves who asked for it was strengthened. Requests waiting during the update must be asked again.
- **Private install: existing network link** - A private install uses an existing DNS zone link to its network, whatever its name, instead of stopping.
- **Private install: check image** - A private install imports its network check image by itself and leaves the registry as private as before.
- **Removing your root certificates** - Removing your root certificates now deletes them, and setting them up again restores and replaces them.

## 2.1.114 · 2026-12-09 · Feature update

Fewer stops and quieter alerts: only a change that cannot heal by itself waits for a review, and the tenant check is quieter and faster.

### New features

- **Faster tenant check** - Check the tenant reads Microsoft Graph in batches of 20, several at once.

### Fixes

- **Unused groups fill at once** - A group no policy or Intune object uses is filled without a safety stop. Since 2.1.111 this did not work.
- **Only changes that cannot heal wait** - Only a mass removal from a group a policy uses, emptying such a group, or a break-glass change waits. Additions are written, logged and can be undone.
- **Fewer Action needed mails** - At most one Action needed mail a day, listing every held change. A stop of every write in the tenant still mails at once.
- **Data quality alert** - The alert no longer warns about normal work. It warns when the objects read drop or jump, or failures rise, and says why.
- **Quieter Get started** - An empty group is no longer flagged. A break-glass account is no longer flagged for a password policy EPS cannot read.

## 2.1.113 · 2026-12-09 · Feature update

A private install behind TLS inspection can trust your own root certificates, kept outside the image and watched for expiry.

### New features

- **Your own root certificates** - For a private install whose firewall inspects TLS, Invardia sets up your own root certificates with you. They stay in place on every update.
- **Certificates on Settings** - Settings shows whether your own root certificates are on, with each subject, thumbprint and expiry date.
- **Expiry warnings** - Home and the alert mails warn 30, 14 and 7 days before a certificate expires, and when it has expired. One mail per step.

### Fixes

None in this version.

## 2.1.112 · 2026-12-09 · Feature update

Switch each Conditional Access policy and Intune object between EPS groups and Entra dynamic groups, move Intune objects through pilot stages, and see exact member gaps.

### New features

- **Use EPS groups per policy** - Every Conditional Access policy and Intune object can switch to EPS groups and back to Entra dynamic groups from its own Actions menu, with a plan, one confirm, a backup and a read-back.
- **Intune pilot stages** - Move an Intune object to Pilot 1, 2, 3 or Production, unassign groups, or roll back the last change. The install intent and assignment filter are kept.
- **Targeting on the policy page** - Each policy page shows its groups, who fills them, members, expected members and the gap. The policy list has a Groups column and filter.
- **Exact member gaps** - The groups list shows expected, Entra dynamic and EPS group members with their gaps side by side. Compare twins lists who differs, with export.
- **Assigned filter in Intune** - Filter Intune objects by not assigned, assigned to EPS groups or to Entra dynamic groups. Every tile is a filter.

### Fixes

- **Match means no gap** - Match is shown only when the members are exactly as expected. A small difference is shown as such, never green.
- **No bulk migration** - Move to EPS groups no longer migrates or rolls back in bulk. A policy moves on its own, from its Actions menu.

## 2.1.111 · 2026-12-09 · Feature update

Faster pages and fewer stops and clicks: groups nothing uses fill by themselves, no reason boxes, and several safety stops can be let through at once.

### New features

- **Pages load faster** - The web app answers several requests at once, and each page asks for its data only once.
- **Let several safety stops through** - On Safety stops, tick the stops you want and let them through together, with one preview and one click.
- **Why a run stopped, on the run** - A run stopped by a safety limit lists its stops on its own page, with "Let it through once" and "Change the limit".
- **First-fill review can be switched off** - A new setting decides whether a group waits for a review the first time Entra Policy Suite fills it.

### Fixes

- **Unused groups are not held** - A group that no policy or Intune assignment uses fills without safety stops. Stops already open on such groups close by themselves.
- **No reason boxes** - Changes no longer ask for a reason. You still see the plan and confirm with one click.
- **Strict mode only warns** - After an update, strict mode no longer halves the limits. It marks runs that would have stopped instead.
- **Membership runs show the right mode** - Membership runs showed "Preview only" while Entra Policy Suite was filling groups. They now show what they did.

## 2.1.110 · 2026-12-09 · Feature update

Home opens in about a second, Conditional Access shows what differs from its template, and group work takes far fewer clicks.

### New features

- **Home opens at once** - Home's numbers are worked out after each run and kept, so the page opens in about a second. Each tile shows when its number was last updated.
- **See what differs from the template** - "differs" on the Conditional Access list opens each setting that differs, the template's value, yours and what to do, with a button to make it like the template.
- **Accept a break-glass finding** - A SuperAdmin can accept a break-glass finding for 90 days with a reason. It comes back by itself when the policy changes.
- **Delete groups nothing uses** - Groups that no policy or Intune assignment uses can be ticked and deleted together. Each is saved first and can be restored for 30 days.
- **A held run can be released from Guards** - When a guard holds a run, a SuperAdmin can release it from the Guards view. This is now on by default.

### Fixes

- **Fewer break-glass false alarms** - A policy that cannot reach the break-glass accounts, such as one for a single service account or one that only blocks device code flow, is no longer reported.
- **Select many groups at once** - Group actions take any number of groups, "Select all shown" ticks every row the filter shows, and ticking a row no longer jumps to the top.
- **Used groups are managed** - A group a policy or Intune assignment uses is managed even when its name does not follow the naming. It keeps its name.
- **Named locations with the same name** - When two named locations share a name, the run no longer fails. Operations > Named locations lists the duplicate with a button to remove it.
- **Invardia support can change diagnostic settings** - During an open support session, Invardia support can change a short, fixed list of diagnostic settings. Every change is logged and mailed to your admins.

## 2.1.109 · 2026-12-08 · Feature update

Mails for held runs and unusual numbers are on by default, and a named location that is too large for Microsoft is reported clearly.

### New features

- **Held-run and data quality mails on by default** - The mail when a guard holds a run and the daily Data quality alert mail are now on by default. You can switch each off in Settings.

### Fixes

- **Named location too large** - A service tag with more IP ranges than Microsoft allows in one named location is no longer sent. Its named location keeps its ranges, and the run says which tag to replace with a smaller one.
- **Clearer error codes** - A failed named-location write and a job that could not be started now have their own error codes with what to do, instead of an unclassified error.

## 2.1.108 · 2026-12-08 · Feature update

Home opens with fact tiles, and every alert and report mail has a link that opens the result.

### New features

- **Fact tiles on Home** - Home now starts with tiles for tagging, identity gaps, Conditional Access, guard holds, job health and the version with its update ring. Each tile opens its page. A fact that could not be read says unknown.
- **Open the result from the mail** - Each alert and report mail now carries a link, Open in the web app, that opens the result directly. The CA Policy Analyzer mail opens the analysis itself.

### Fixes

- **Missing group named in a tagging rule** - A tagging rule that names an Entra group that does not exist now tells you which rule and group to fix, instead of a source that could not be read.
- **Rollback is installed** - If Invardia releases an older version as a rollback, your install now takes it.
- **Old images cleaned up** - The update job's clean-up of old images also removes a locked image: it unlocks it first, then deletes it, and says so in the update log.
- **Web app restarts reported** - Invardia now sees when your web app restarts or fails its health check, so a restart loop is noticed early.

## 2.1.107 · 2026-12-08 · Feature update

The web app no longer restarts while a busy page loads, and the identity report says when a device view's result is unknown.

### New features

None in this version.

### Fixes

- **Web app stays up while pages load** - A page now sends at most four requests at a time, so the web app's health check is not stuck behind them, and Azure waits longer before it restarts the web app. Updates apply this.
- **Unknown device views in the identity report** - When the device list could not be read, a device view says its result is unknown since the last read: in the menu, on the gap cards and in its export. It is never shown as nothing found.
- **Support link reports on by default** - The setup report, data health verdict and held-run records are on by default (Settings > Invardia support link). The setup report is sent; the other two once Invardia accepts them.
- **Switched-off bar shows only what matters** - The yellow bar lists only what someone switched off that normally runs, never a feature that is off by default. Hide it; it comes back when its list changes.

## 2.1.106 · 2026-12-08 · Feature update

Rights that are not needed are no longer shown as missing, the identity report keeps its readable columns, and the service-tag named locations read Microsoft's file again.

### New features

None in this version.

### Fixes

- **Write rights not needed in Preview** - A tagging write right is needed only when something writes. In Preview, or with the feature off, Optional components and the rights check say not needed instead of missing. A right you still hold is kept.
- **Identity report without Exchange or Intune** - When Exchange or Intune refuses the engine, the identity report is still written. Only the mailbox type or device columns keep their last read values, with that date, for up to 7 days; after that they show as unknown.
- **Service-tag named locations** - The named-locations job reads Microsoft's published service-tag file again. When no service-tag source can be read, nothing is changed and the run says so with its own code.

## 2.1.105 · 2026-12-08 · Feature update

The identity report no longer fails when the Exchange right is missing, and Get Started asks for a write right only when something writes.

### New features

None in this version.

### Fixes

- **Identity report without the Exchange right** - When Exchange refuses the engine (its Exchange right is missing), the identity report no longer fails. The run is marked partial, the last complete report stays, and the log names the right and the command that grants it.
- **Write rights only when something writes** - Tagging in Preview writes nothing, so Get Started no longer lists the tagging write rights as missing. They are needed when you choose Apply, and the setting then asks for the grant first.
- **Smaller fixes** - A job started without work now says so as a warning. The Install new versions text says exactly what the off setting still reads. A value that can never be stored is removed and recorded as refused.

## 2.1.104 · 2026-12-07 · Feature update

Your install stays patched on the version it runs, and a setting that writes in your tenant tells you the missing right before you save.

### New features

- **Security patches for the version you run** - Your install, Community or Pro, gets Microsoft's security patches on the version it runs, without waiting for a code update. This starts as soon as Invardia serves these patches.
- **The right is checked before you save** - When you switch on a setting that writes in your tenant, such as tagging Apply or automatic restore, the missing right is named first. You see how to grant it, and nothing is saved.
- **EPS-assigned groups** - Targeting Groups is now called EPS-assigned groups in the menu and the docs. Nothing else changes.
- **System Documentation** - Administration > System Documentation shows your install's resources, identities and rights in one report, made by the nightly update. You can export it as PDF or JSON.
- **Guards and job progress** - Operations > Guards shows what a guard holds and the data quality checks; their mails stay off until you switch them on. The Jobs page shows a progress bar for each running job.

### Fixes

- **Smaller fixes** - Your install takes its update ring from Invardia's record, and a license that could not be installed is shown on the License page. Deleting a group checks its live Intune use first.

## 2.1.103 · 2026-12-07 · Feature update

Entra Policy Suite works out of the box and moves your groups from Entra dynamic to EPS-filled, step by step.

### New features

- **Works out of the box** - Tagging (Preview), the tamper monitor, the CA analyzer and monitor, the identity report and targeting reads and reports are on by default; your own settings stay. Automatic restore starts on new installs only; Get Started recommends it.
- **One switch: EPS fills groups** - Off by default, so Entra dynamic rules fill your groups. Switched on, EPS fills its assigned groups from conditions, protected by one guard set: holds on big changes, never empty, first fill previewed, break-glass kept, undo.
- **Move to EPS groups** - A new page takes you from Entra dynamic groups to EPS-filled groups in four clicked steps: build the twins, verify the members match, move CA and Intune, pause the old groups. One-click rollback.
- **Manage groups** - Delete, pause and resume groups, several at once, and rename them to the new prefix, each with a plan first and a read-back.
- **Work starts when there is work** - A save, commit, Run now or a finished job wakes the engine at once; the timer only remains for scheduled starts and the check for new users and devices.

### Fixes

- **Smaller fixes** - A throttled run is shown as throttled, not failed, and a failed AD write is tried again once its cause is fixed. The hybrid worker page says when the worker updates itself and only warns when it missed.

## 2.1.102 · 2026-12-07 · Feature update

Get Started is now a real step-by-step wizard, and a private network install tells you exactly what your firewall must let through.

### New features

- **Get Started wizard** - Each step shows the real fields and buttons, so you set things up inside the step: Previous, Save & next or Save & exit. A step is done when the data says so; the step is in the address.
- **Firewall and TLS inspection** - When a firewall inspects or breaks HTTPS, the installer and its check from inside the network now say so, name the host and list what to allow and exclude from TLS inspection.
- **New users and devices tagged within minutes** - New users and devices are tagged within minutes: Entra Policy Suite reads only what changed in Entra and tags those; the daily full run still checks everyone.
- **Break-glass exclusions in one click** - Get Started shows one button for the policies that do not leave out your break-glass accounts: see the plan, then apply it, each policy backed up and read back. CA095-CA099 get no exclusion in production.

### Fixes

- **A saved change shows when it is applied** - After a save the page follows it: Saving, Applying, then Applied with the result, or why it was not done. It no longer promises 5 minutes; most changes apply within a minute.
- **Smaller fixes** - An update that installs a new version is no longer reported as stuck. An export too big for the page is refused at once, so the web app keeps answering.

## 2.1.101 · 2026-12-07 · Fix-only

Pages load quickly again, and still show which settings are switched off.

### New features

None in this version.

### Fixes

- **Pages load quickly again** - The bar naming what is switched off is now prepared in the background about every 15 minutes and after each settings change, so pages no longer wait. After the update it appears within 5 minutes.

## 2.1.100 · 2026-12-07 · Fix-only

An install in a private network finishes from anywhere: its checks and database setup run inside the network.

### New features

None in this version.

### Fixes

- **Private network installs** - In a private network the DNS check and the database setup run inside the network, started through Azure. The machine running the installer no longer needs to reach the private addresses, and a re-run continues from the first missing step.
- **What the network blocks** - At the end the installer lists each destination the network blocked, with source, destination and port, and says when the network's DNS servers cannot resolve a public name.

## 2.1.99 · 2026-12-07 · Feature update

Create and fill your targeting groups from Entra Policy Suite, with a condition configurator, and see on every page which setting is off.

### New features

- **Create targeting groups** - Under Targeting Groups > Definitions you create a group's Dynamic group, its Assigned group or both. Entra Policy Suite fills an Assigned group itself, at once, where Entra can take up to a day in a large tenant.
- **Condition configurator** - Per group you choose the dimensions and, for each, the condition (equals, contains, starts with and more) and the values. The page shows the group name, the Entra rule and the expected members while you edit.
- **Which setting is off** - Every page shows at the top which setting, switch, licence or grant it depends on is off, what that stops, and where an Admin turns it on.
- **Passkey rollout scope** - Choose which personas the passkey rollout counts, take single people out or put them in, and see who outside the scope already has a passkey.
- **Smaller new features** - Export Excel next to every Export CSV; Mail this for reports and alerts; custom packages; Change targeting on a policy; Remove a hybrid worker that no longer reports.

### Fixes

- **Expected members for groups on your tags** - Groups whose rule reads your tags (for example extensionAttribute6 or 7) show their expected members again; one account without extension attributes no longer blocks the count.
- **A group that does not exist** - A tagging rule on a group that does not exist counts as not a member again, and the run names the group, instead of leaving the tags unchanged.
- **Dimensions page, filters and loading** - The Dimensions page loads, the column filters show their values, every page says Loading until it is drawn, and a request that fails is named.
- **Clearer names** - The menus are now Targeting Groups and Identity Gaps; Tamper Detection of Attribute Changes and License optimization (disabled users or no sign-in) are named for what they show. Old links still work.

## 2.1.98 · 2026-12-07 · Fix-only

The docs describe the Rules and Tag values pages as they work now.

### New features

None in this version.

### Fixes

- **Rules and Tag values pages in the docs** - The docs describe the one-row-per-rule view of the Rules page and the Tag values page with users and devices apart and the overview of extension attributes.
- **Time zone and update checks in the docs** - The docs say the time zone is picked from a list, and that a busy update check waits for the next scheduled check.

## 2.1.97 · 2026-12-06 · Feature update

Rules imported from v1 run in your CSV order again, and tagging runs stopped by the safety limit because of the old order clear by themselves.

### New features

None in this version.

### Fixes

- **Imported v1 rules back in CSV order** - Rules imported from v1 with 2.1.93 or older run in your CSV order again, top to bottom, first match wins. Rules made in the app or moved by hand keep their place.
- **Stopped tagging runs clear by themselves** - After the update, the next tagging run is a Preview that writes nothing. When it finds no mass change, the runs stopped by the safety limit are closed; a real mass change stays stopped.
- **Package roles apply everywhere** - Package roles and licence checks apply to every way a page's data is reached, including large exports and the Conditional Access steps of Get Started.
- **Clearer database setup reports** - When your SQL database refuses a step of the database setup, the report to Invardia support names the step and the SQL error.

## 2.1.96 · 2026-12-06 · Feature update

Menus by area with Get Started first, Conditional Access and Intune by package role, a reason for every tenant change, and expected members for almost every Targeting group.

**Action needed:** If you call the API from scripts, send a reason with every call that changes the tenant.

### New features

- **A reason for every change to your tenant** - Every change to your tenant needs a reason, in the app and in the API for scripts. A call without one is refused with "a reason is needed".
- **Menus by area** - Get Started comes first with its count of open steps, then Home, Conditional Access, Intune, Tagging, Targeting, Identity, Operations, Administration, Security and Help. Old links open the page in its new place.
- **Conditional Access and Intune by package role** - Conditional Access and Intune pages and actions follow the package role; the lower of the app role and the package role counts. A package with nobody named narrows nothing. Pick people and groups from the directory.
- **Pilot this policy and Intune waiting requests** - Each Conditional Access policy row has Pilot this policy. Intune > Waiting requests lists changes waiting for the one-time write grant; the person who asked runs them once the grant is given.
- **Large exports in the background** - An export of more than 20,000 rows is built by the engine and downloads on the page when ready, so the app keeps answering. Pages and labels use plain words, and tables page through large results.

### Fixes

- **Expected members for almost every group** - The targeting sync now reads every attribute the shipped group rules use, such as the enrollment profile, management type, device IDs and the extension attributes, so expected member counts are shown for nearly all managed groups.
- **A first sync is not a mass change** - The first read of users and devices, or after new attributes are added, only sets the starting point. A stop such a read raised in 2.1.95 is marked safe to release; a SuperAdmin releases it.
- **A stuck hybrid worker is ended and shown** - A worker cycle stops taking new work after 25 minutes and is ended after 35. The Overview, Jobs and the Hybrid worker page say when a worker task hangs and since when.
- **Safer changes** - A scoped Apply or undo is measured against the last full Apply, a change over the limit needs a SuperAdmin, and a Conditional Access change that was sent but not confirmed can be rolled back.
- **Smaller fixes** - Jobs added by updates start from their queues, each AD tag change is tied to its AD user, a licence must name Entra Policy Suite, and the changes monitor recovers by itself.

## 2.1.95 · 2026-12-06 · Feature update

The Targeting page loads, clearer menus by area, and jobs added by an update are created automatically.

### New features

- **Clearer menus by area** - Conditional Access, a new Intune menu and Targeting each have their own menu: policies and groups under Conditional Access, Intune groups and assignments under Intune, the packages under Targeting. Old links still work.

### Fixes

- **The Targeting page loads** - The Targeting page no longer fails to load. The targeting content is read once when the web app starts, every targeting call answers in plain words, and an empty page says how to switch the sync on.
- **Jobs added by an update are created automatically** - The jobs a new version adds are created by the update, with their queues and the rights on them, when the update identity may do so. Otherwise the update log names the missing right.

## 2.1.94 · 2026-12-06 · Feature update

Targeting Groups for Conditional Access and Intune, the v1 CSV row order, and rule priority.

### New features

- **Targeting Groups for Conditional Access and Intune** - Build Conditional Access and Intune packages from dimensions. Dynamic and Assigned groups sit side by side with the same members. Everything is off or a dry run until you switch it on.
- **A group grid with filters and saved views** - Filter the groups and save your views, compare twin groups, list and export the members, and see why a member is in scope.
- **Policy guidance and Intune linking** - Each package shows Conditional Access guidance as Minimum, Recommended and Optional, with a break-glass check. Intune objects show their assignments and filters, and a linking wizard with presets connects them.
- **A membership engine with previewed operator actions** - The membership engine runs in Auto or Manual mode. Switching to Assigned groups and rolling back are operator actions with a preview first.
- **Package access, approvals, reports and names** - Each package has access roles and a second approver. Reports go out by mail and as a stored file. New names start with EPS_Entra_CA_ or EPS_Intune_, use underscores only, and a read-only preview shows renames.

### Fixes

- **The v1 import keeps the CSV row order** - The v1 import keeps the row order of the CSV file by default, so the first matching row wins, as in v1.
- **Tagging rules show their Priority** - Tagging rules show their Priority, the processing order, in the list and the grid, and you can move a rule up or down.

## 2.1.93 · 2026-12-06 · Feature update

A 60-day trial, and the identity report on large Exchange tenants.

### New features

- **Start a 60-day trial** - You choose the edition when you install: Community, Trial or Pro. A trial asks Invardia for its license right after the install; after 60 days the Pro features switch off and nothing is deleted.
- **Community and trial pages in the docs** - The docs explain the Community edition's scripts and how to start a 60-day trial.

### Fixes

- **Identity report on large Exchange tenants** - Every page of a large tenant's Exchange recipients is read, so the identity report no longer fails on the second page. The run log names each page.
- **Database auditing without a filter** - Database auditing with no filter is set without an empty filter, which Azure refuses.

## 2.1.92 · 2026-12-05 · Feature update

Get Started as a step-by-step guide, Settings one area at a time.

### New features

- **Get Started as a step-by-step guide** - Get Started is first in the menu and shows how many required steps are open. Each step has its own fields and names what is missing, worst first, with how to fix it.
- **Settings one area at a time** - One area at a time, with quick links and a search across all areas. After each save it shows the value read back. Every setting links to Read more on invardia.com; every script command has What does this script do?
- **Tag types in the v1 structure** - Users and devices apart, one row per rule, the extension attribute shown clearly, values and fallbacks under More info. Pickers for people and groups search a list the engine keeps.
- **Setup reminder mail** - A daily mail lists required setup steps not done yet. On an existing install, steps new in this version join it 14 days after the update. The Overview names the next step to finish.
- **Install and identity report** - The install now sets up everything it needs in Azure by itself and waits until it is ready; the update ring setting has a clearer name. The identity report follows owners of PIM for Groups groups.

### Fixes

- **Security image updates always within 15 minutes** - A security update that only changes the container images is installed within 15 minutes, also when the jobs or the update job are switched off.
- **No major version by itself** - The update job never installs a new major version by itself; it waits until that version is planned.
- **A busy update check waits** - When Invardia answers an update check with busy, the check waits for the next scheduled check instead of using the install's own ring.
- **Install re-run keeps your sizes** - Running the install again keeps the sizes you pinned and the database's own tags.
- **New badge colour** - The New badge on What's new has the brand colour in the light theme too.

## 2.1.91 · 2026-12-05 · Fix-only

Database auditing turns on at the first update check.

### New features

None in this version.

### Fixes

- **Database auditing turns on at once** - Database auditing is checked and put right on every run of the update job, so it turns on at the first update check on this version instead of with the next update.
- **Alert mail command with several recipients** - The How to fix command for alert mail lists each recipient separately and takes only plain mail addresses.
- **Marked as seen, then failed** - A stuck run marked as seen shows as needing attention again if it then ends with an error, and can then be marked again.

## 2.1.90 · 2026-12-05 · Feature update

Clearer screens: what is wrong and how to fix it.

### New features

- **What is wrong, and how to fix it** - A red count opens Needs your attention: each problem in one line, with Open the run, Run again and Mark as seen. The counts refresh every minute and clear when the job's next real run succeeds.
- **How to fix, on every setup check** - Get started shows for every check a button that creates it, the exact command with your values and who must run it, or a link to where it is set. Each step's heading names what is missing; ready is green.
- **Jobs, tag values and plain words** - Jobs are grouped by area, with Run now and why a job failed. Tag types show their values with Add value; a value already right is marked correct in Entra. Plain words: no error codes or setting keys.
- **Database auditing** - Turns on with the next update (2.1.91): the database then records every sign-in and every change to rights and structure in your Log Analytics workspace, kept 90 days.
- **New Community licence** - The Community edition is now licensed under the PolyForm Shield License 1.0.0. The Pro terms ship only in the Pro package.

### Fixes

- **Exchange read on large tenants** - Reading Exchange recipients failed on the second page, so the identity report failed and tagging rules that need mailbox data decided nobody. Fixed; such a run now shows as needing attention instead of green.
- **Support sessions limited to 8 hours** - An Invardia support session gets database admin rights for at most 8 hours from when it was first opened, also when it is renewed. A new session starts a new window.
- **Runs that never started** - A job run that Azure scheduled but never started is stopped and closed by the update job and shown in its log.

## 2.1.89 · 2026-12-05 · Feature update

Tighter support access, safer updates and a signed licence check.

### New features

- **Web app on demand or 24x7** - The web app runs on demand by default. A new setting keeps it running around the clock.
- **Hourly status report** - The status report to Invardia is sent every hour.

### Fixes

- **Support access only while open** - Invardia support gets database admin rights only during an open support session. When it ends, only what it added is removed and its connections are ended.
- **Only your support application** - The installer and setup scripts accept an application sign-in only from your own Invardia support application.
- **Signed licence product** - The licence check reads the product name only from the signed part of the licence.
- **Updates when Invardia is busy** - Updates wait and ask again when Invardia is busy. A blocked update names the run that blocks it and raises an alert.
- **Smaller fixes** - A run that stopped making progress is stopped and closed, every job keeps its full time limit, and new installations get longer unique Azure names.

## 2.1.88 · 2026-12-04 · Feature update

Buttons now say what happens, the Tag types page is clearer, and a v1 import keeps the tags v1 set.

### New features

- **Tag types by users and devices** - The Tag types page is split into users and devices. Each tag type shows its extension attribute, whether it is active, and real buttons. Values are under More info, and an overview shows the attributes in use.
- **Get Started and Security in the menu** - Get Started is the first item in the main menu, with the number of open steps. The security image releases are under a new Security menu, as Release timeline.
- **Time zone list** - The time zone setting is a list to pick from.
- **What the scheduler did** - The scheduler's own runs show what it did with each job and why.

### Fixes

- **Schedule saves** - Save on a job schedule now saves the new schedule. Before, after a dialog was closed with Esc, the next OK could also send the earlier action instead.
- **Every action shows its result** - After you start a run or save a change, the page shows when it is done, refused or failed, and why. A button for a switched-off feature says so when you click it.
- **Missing permissions named** - When you switch a feature on and the engine is missing a permission it needs, the page now says which one and which script adds it.
- **Read the policy list** - Read the policy list now reads and stores the list only. Before, it could run on without storing the list.
- **v1 import keeps v1's tags** - A v1 import now gives the rules the order v1 really used, so the tags match v1. Tag types v1 did not use are imported switched off, and tagging stays off until you have checked a Preview.

## 2.1.87 · 2026-12-03 · Fix-only

A Pro install connects to Invardia support again, and the first SuperAdmin can be named by Invardia support.

### New features

None in this version.

### Fixes

- **Pro install connects to Invardia support** - A Pro install now stores the connection key Invardia sends when the licence is installed. Before, the key was not stored, so the install did not send its health reports.
- **First SuperAdmin named by Invardia support** - Invardia support can now name the first SuperAdmin of the web app for you. Before, the setup script for this stopped when Invardia support ran it.

## 2.1.86 · 2026-12-03 · Fix-only

What's new for 2.1.84 is corrected.

### New features

None in this version.

### Fixes

- **What's new for 2.1.84 corrected** - What's new for 2.1.84 no longer says that 2.1.82 is listed as fixes only. 2.1.82 is listed as a feature update.

## 2.1.85 · 2026-12-03 · Fix-only

Two help page sentences say plainly what happens.

### New features

None in this version.

### Fixes

- **Help pages reworded** - The hybrid worker page and the Jobs and runs page are reworded in two places.
- **2.1.82 listed as a feature update** - What's new lists 2.1.82 as a feature update again, because it also changed the database.

## 2.1.84 · 2026-12-03 · Fix-only

The help pages and What's new say exactly what the product does.

### New features

None in this version.

### Fixes

- **Prepare the hybrid worker server** - The hybrid worker page now says how to build a server for the worker, and how to join it to your domain by hand.
- **Help pages corrected** - The Settings, Jobs and runs, and Install pages are corrected where they did not match the product.
- **What's new reworded** - What's new for 2.1.75 to 2.1.81 is reworded to say what changed.

## 2.1.83 · 2026-12-01 · Feature update

Your installation now takes its updates on the ring Invardia has on record for it, and a private install recognises a hub peering that already exists.

### New features

- **Updates follow the ring on record** - An installation with an install key now takes its updates on the update ring Invardia has on record for it. It uses its own ring setting only when Invardia cannot be reached.

### Fixes

- **Existing hub peering recognised** - A private install now sees a peering to your hub that already exists under another name: the network hand-off list says it is done, and no second peering is made.

## 2.1.82 · 2026-11-30 · Feature update

The support read job runs with fewer rights, the 4-hourly status report keeps its rhythm, and a re-run of the install explains at once what it leaves unchanged.

### New features

None in this version.

### Fixes

- **Support read job with fewer rights** - The support read job now needs fewer rights to record its finished runs.
- **Status report every 4 hours** - The 4-hourly status report now counts from the last report sent, so an extra run of the support link no longer delays the next one.
- **Clearer install re-run** - A re-run of the install now says at once why it leaves the rights to change users and devices as they are, instead of retrying for about three minutes.
- **Urgent update details** - Waiting requests stopped by an urgent update now say to ask again after the update, and removing the hybrid worker also deletes its settings.

## 2.1.81 · 2026-11-30 · Feature update

An update Invardia support orders reaches the install at once, and the hybrid worker's messages and script reference say exactly what the scripts do.

### New features

- **Urgent update on Invardia support's request** - When Invardia support asks for an urgent update, the install stops its running work, installs that version or newer from its ring's signed release, starts a full run and reports the result at once. Updates you switched off stay off.

### Fixes

- **Cancelled runs shown as cancelled** - A run stopped by an urgent update shows as Cancelled, keeps its undo, raises no tamper alarm and does not count as a failure.
- **Clearer hybrid worker texts** - The worker's messages, help and script reference now say what each script changes and what removing the worker leaves behind.

## 2.1.80 · 2026-11-30 · Feature update

The hybrid worker sets up its own way to the database, and installs are more reliable on new subscriptions and private networks.

### New features

- **Hybrid worker access in one script** - The access setup adds the database firewall rule for a worker reaching a public database, and links the private DNS zone for a private install. The worker install checks the way to the database before it installs anything.
- **Worker folders locked down** - Only administrators can write to the worker's program folder, and its logs are kept in a protected folder of their own.

### Fixes

- **Web app start after sign-in setup** - After the sign-in setup, the install waits until the web app runs, restarts it once if it does not start, and says so if it still does not.
- **New subscriptions** - The install registers the storage service on a subscription that never used it, and waits while Entra ID finishes creating a new app.
- **Build pool wait** - A private install waits up to 45 minutes for Azure to create the registry's build pool, and says to run it again if Azure takes longer.
- **AD without Exchange attributes** - The AD setup says clearly when your AD schema has no extension attributes, instead of failing with a raw error.

## 2.1.79 · 2026-11-28 · Fix-only

The rights check names a job queue an older installation never got.

### New features

None in this version.

### Fixes

- **Rights check names a missing queue** - If an older install never got a job queue, the rights check names it and tells you to re-run the install, instead of reporting a missing right.
- **One update report** - The report after an update is sent once.

## 2.1.78 · 2026-11-28 · Fix-only

Identity rights are checked on each job queue.

### New features

None in this version.

### Fixes

- **Rights checked per queue** - The rights check now reads each job queue separately, so a right missing on one queue is reported for that queue.
- **Faster update report** - After an update, its result reaches Invardia support within minutes.

## 2.1.77 · 2026-11-28 · Fix-only

Smaller fixes and improvements.

### New features

None in this version.

### Fixes

- **Checked releases only** - Every public release is checked before it is published.
- **Neutral examples** - The example server names in the scripts are now neutral.

## 2.1.76 · 2026-11-27 · Feature update

Unused images are removed after updates, and every identity's rights are checked.

### New features

- **Only the running images are kept** - After an update, the images that are no longer used are removed from your registry once a job has run on the new version, so security scans show only what runs.
- **Identity rights checked on every update** - Each update reads the rights every Entra Policy Suite identity holds and compares them with its approved list. A missing or extra right is reported to Invardia support; nothing is changed.
- **Alert mail through a relay** - Alert mail settings now say which address mail comes from while your relay still sends from the old one, until a test mail from the new address passes.

### Fixes

- **Break-glass exemption needs the right sign-in strength** - A break-glass policy that requires an authentication strength is exempt only when it is the FIDO strength set for this install.
- **Changing the mail sender** - Changing the sender mailbox now waits while Microsoft still uses an older sign-in, and will not start if the check cannot run.
- **Safer updates** - A normal update and a security image update can no longer move the web app at the same time, and an update run that finds nothing to install puts back its setting for running two at once.

## 2.1.75 · 2026-11-26 · Feature update

Security image updates install faster and on their own, a new overview of them, and failed alert mails are sent again.

### New features

- **Security image release overview** - A new page lists each security image release for this install: when the new base image was detected, when work started, and when each update ring got it.
- **Security image updates arrive faster** - A security update of the base image now installs within 15 minutes on its own short path, without waiting for a running update and without touching the database or settings.
- **Failed alert mails are sent again** - A Conditional Access analyzer alert or a support notice that could not be sent is sent again on the next cycle, so none is lost.

### Fixes

- **Analyzer results kept for the log time** - Conditional Access analyzer results older than the log keep time (90 days by default) are now removed every hour. Run records and the audit trail are kept.
- **Passkey summary inside your tenant** - The passkey summary is now sent only to owners whose address is in one of your tenant's verified domains.
- **Hybrid worker folder locked down** - The hybrid worker's folder can now be changed only by Windows itself and administrators; an update sets this before the new worker starts.
- **Support access reads less** - Invardia support's read access no longer includes anything used to sign in, and its settings view shows addresses and names only as set or empty.
- **Smaller fixes** - Once a day the Overview page shows how many people are permanent members of the database admin group (never who). A break-glass policy that is off or report-only is shown as such, not as missing.

## 2.1.74 · 2026-11-26 · Fix-only

Mail through an SMTP relay keeps the From address the relay accepts.

### New features

None in this version.

### Fixes

- **SMTP mail keeps its accepted From** - With an SMTP relay, the From address the relay already accepts stays the From. A different saved sender becomes the From only when its test mail passes.

## 2.1.73 · 2026-11-26 · Security

Break-glass accounts can always sign in, and a mail sender change is proven before it switches.

### New features

None in this version.

### Fixes

- **Break-glass accounts can always sign in** - A Conditional Access change that would stop a break-glass account from signing in is refused. Only the break-glass templates may include them, with a control they can meet: MFA or the FIDO strength. CA095 is unchanged.
- **Queued changes checked again** - Changes the web app hands to the engine are checked again by the engine - who may make them and what they change - before they run.
- **A sender change proven first** - The mail setup switches the sender only after Entra Policy Suite itself may send as the new mailbox. If anything fails, the old rights are put back.

## 2.1.72 · 2026-11-25 · Security

Every mail comes from one sender, changing the sender works, and the send right is checked every day.

### New features

None in this version.

### Fixes

- **One sender for every mail** - Every mail now comes from the one sender mailbox, also through an SMTP relay. The separate SMTP from address is gone; an existing one is moved into the sender once, so no mail stops.
- **Changing the sender works** - The mail setup checks that the right for a new mailbox works before it switches (Exchange can take up to 2 hours), then removes the right for the old one. If it does not work, the old sender stays.
- **The send right checked every day** - Once a day Entra Policy Suite checks that it may send as the sender mailbox and as no other one - without sending anything - and reports the result.

## 2.1.71 · 2026-11-25 · Fix-only

A quieter change notice, and admins through PIM for Groups are counted again.

### New features

None in this version.

### Fixes

- **A quieter change notice** - After a change the bar shows one plain line - "Sent - the engine applies it within 5 minutes". Once you close it, it stays closed until your next change; the result is shown in the status line.
- **Admins through PIM for Groups** - The Identity report reads Privileged Identity Management for Groups per role group, as Microsoft Graph requires, so people who reach an admin role only through PIM for Groups are counted as admins again.

## 2.1.70 · 2026-11-25 · Fix-only

Copying, deploying and removing a Conditional Access policy no longer reports a false error.

### New features

None in this version.

### Fixes

- **No false error after a copy or deploy** - A new policy can take Microsoft a few seconds to show. Entra Policy Suite now waits for it (up to a minute) instead of reporting an error while the policy was in fact created.
- **Remove checks again before it reports** - After removing a policy, Entra Policy Suite waits up to a minute for Microsoft to confirm it is gone, so a removed policy is no longer reported as still there.
- **Edit and stage moves wait too** - Edit and moving a policy between stages also wait for Microsoft before they report.

## 2.1.68 · 2026-11-24 · Security

The support access check completes again.

### New features

None in this version.

### Fixes

- **Support access check completes** - Since 2.1.66 the support access check could not record the level Setup, so each check ended as failed, although the access was applied as you chose. It now completes.

## 2.1.67 · 2026-11-24 · Security

A first install is checked against Invardia's signature, and every page states the same security facts.

### New features

None in this version.

### Fixes

- **Signed first install, one set of facts** - The first install of the Community edition now takes only the release signed for your ring and checks it like every update. The security pages, the security pack and the product pages state the same rights and limits.

## 2.1.66 · 2026-11-24 · Fix-only

Invardia support uses the shared levels: Troubleshoot reads only, Setup adds a time-boxed admin session.

### New features

None in this version.

### Fixes

- **Support levels: Troubleshoot reads only** - Invardia support now uses the levels of the other Invardia products. Troubleshoot reads only. Setup also allows database admin, only during a support session you open, for at most 8 hours.

## 2.1.65 · 2026-11-24 · Fix-only

The architecture page lists the highly privileged rights and says where each claim stops.

### New features

None in this version.

### Fixes

- **Architecture page: privileged rights and limits** - The architecture page lists the rights that can change access in your tenant, what each could do and its limit, and how far the audit trail and the managed-identity sign-in reach.

## 2.1.64 · 2026-11-24 · Fix-only

Security updates install within 15 minutes, not at night.

### New features

None in this version.

### Fixes

- **Security updates install at once** - When a security update (a new base image on the version your installation runs) is released to its ring, the engine finds it within 15 minutes and starts the update at once, not at the nightly update at 03:00.

## 2.1.63 · 2026-11-23 · Fix-only

The install guide shows each part's standard and earlier name.

### New features

None in this version.

### Fixes

- **Names table shows earlier names** - The install guide's table of names now shows the standard name, the earlier name an install made before 2.0.55 may still use, and the identity of each part. The 2.1.59 notes now say what that version fixed.

## 2.1.62 · 2026-11-23 · Fix-only

The security pack lists only the product's own identities.

### New features

None in this version.

### Fixes

- **Security pack lists only its own identities** - The identities table in the security pack lists only the identities Entra Policy Suite creates and uses. The person who runs the install is named as a requirement of the install, not as an identity.

## 2.1.61 · 2026-11-23 · Fix-only

The Jobs docs say when an update stops a job run.

### New features

None in this version.

### Fixes

- **Jobs docs explain stopped job runs** - The Update job's description says that a job run which has stopped working is stopped so the update can go on, and that a run which still writes to its log is never stopped.

## 2.1.60 · 2026-11-21 · Fix-only

A job run that stopped working no longer holds an update back.

### New features

None in this version.

### Fixes

- **Updates go on past a stopped job run** - When a job run is far past its usual length and has logged nothing since it started, the update stops that run, reports it to Invardia and goes on. A run that still logs is never stopped.

## 2.1.59 · 2026-11-20 · Fix-only

Completes the 2.1.58 fix for the 4-hour reports to Invardia.

### New features

None in this version.

### Fixes

- **4-hour reports stay on schedule** - Completes the 2.1.58 fix: when the report right after an update came while a regular report was also due, the 4-hour schedule still moved. Now only a regular report sets it.

## 2.1.58 · 2026-11-20 · Fix-only

The connection to Invardia reports every 4 hours, also after an update.

### New features

None in this version.

### Fixes

- **Regular reports to Invardia after an update** - After an update your installation reports its new version to Invardia at once and then keeps its 4-hour schedule. Before, Invardia could hear nothing for up to 8 hours.

## 2.1.57 · 2026-11-20 · Fix-only

The security pack names each part by its role.

### New features

None in this version.

### Fixes

- **One table of names in the security pack** - The security pack lists the Azure names of your installation in one table, with the earlier names an older install may still use. The rest of the pack names each part by its role.

## 2.1.56 · 2026-11-20 · Security

The earlier sign-in's unused code is removed, and every failed run carries a support code.

### New features

None in this version.

### Fixes

- **Unused sign-in code removed** - The code of the earlier sign-in, unused since Microsoft's built-in sign-in took over, is gone from the install and the update. Your installation is not changed.
- **A support code on every failed run** - A job run that does not end OK now names a stable code, so Invardia support can tell you the cause and the next step without reading logs.
- **Corrected help pages** - The install and security pages describe Microsoft's built-in sign-in, and the tamper monitor page says when an accepted change closes.

## 2.1.55 · 2026-11-16 · Security

The API for scripts and the MCP server are switched off on every install until they are opened again on purpose.

### New features

None in this version.

### Fixes

- **Script API and MCP server switched off** - Both addresses and their sign-in information answer as if they did not exist, whatever the license. The API and MCP page says so. Sign-in to the web app and the connection to Invardia are unchanged.

## 2.1.53 · 2026-11-16 · Security

The API for applications is switched off on every install until it is opened again on purpose.

### New features

None in this version.

### Fixes

- **The API for applications is off** - Settings by code and Support fixes are switched off: the address answers as if it did not exist and the setup script changes nothing. Sign-in to the web app, the API for scripts and the connection to Invardia are unchanged.

## 2.1.52 · 2026-11-16 · Feature update

Your own programs can read and change Entra Policy Suite settings by code, with security controls kept for people.

### New features

- **Manage settings by code** - An application you approve can export and import settings through the API. Grants and tenant changes wait in the commit queue for a person. Sign-in, approval, audit and other security settings stay person-only.
- **Support fixes when you ask** - If you ask Invardia to fix a support ticket for you, your administrator can switch on Support fixes. Each fix is a listed, safe step on a ticket, recorded in the audit trail and mailed to you.

### Fixes

None in this version.

## 2.1.51 · 2026-11-15 · Fix-only

The hybrid worker page counts only the AD changes it really wrote.

### New features

None in this version.

### Fixes

- **Written means written** - On the hybrid worker page, the daily count of written AD changes no longer includes changes skipped because a newer value came. Those now show in their own column.

## 2.1.50 · 2026-11-15 · Feature update

The list of rights now says plainly which rights each optional feature needs.

### New features

- **Optional rights are marked by feature** - Each right that only an optional feature needs now names that feature in a fixed form, so checks of your install only expect it while the feature is switched on.

### Fixes

None in this version.

## 2.1.49 · 2026-11-15 · Fix-only

The Key Vault check no longer counts the sign-in's public app id as a secret.

### New features

None in this version.

### Fixes

- **The Key Vault check is right again** - The check that every secret is kept in Key Vault counted the web app's public sign-in id as a secret. It no longer does; any real secret outside Key Vault is still counted.

## 2.1.48 · 2026-11-15 · Fix-only

After an update, the support link reports the new version within minutes.

### New features

None in this version.

### Fixes

- **The new version is reported right away** - After an update, the support link tells Invardia support the new version within minutes instead of at its next four-hourly report, and an update no longer holds the support link back.

## 2.1.47 · 2026-11-15 · Fix-only

Each job report to Invardia support says when the job finished.

### New features

None in this version.

### Fixes

- **Job reports carry the time the job finished** - Each report to Invardia support now names when the job finished, not only when the report was sent, so an old problem is never mistaken for a new one.

## 2.1.46 · 2026-11-15 · Fix-only

A short hiccup during an update no longer looks like a failure to Invardia support.

### New features

None in this version.

### Fixes

- **A passing hiccup is reported as one** - When an update stops before it changes anything, because Azure or a download did not answer in time, the report says it will be tried again. Invardia support then waits for the next try instead of opening a ticket.

## 2.1.45 · 2026-11-15 · Fix-only

The support link sends only job reports from the last day.

### New features

None in this version.

### Fixes

- **Only recent job reports go to Invardia support** - The support link sends the reports of jobs that finished in the last 24 hours. Older reports are not sent, so an old problem that was solved long ago is never reported as new.

## 2.1.44 · 2026-11-15 · Fix-only

The support link sends the job reports again.

### New features

None in this version.

### Fixes

- **Job reports reach Invardia support again** - Since 8 November the support link sent only its regular status, not the reports of finished jobs. It now sends them again, the oldest first, and its count of reports still to send is right.

## 2.1.43 · 2026-11-15 · Feature update

The web app checks its own sign-in at start, and the support link reports which release its documentation describes.

### New features

None in this version.

### Fixes

- **The sign-in check proves itself at start** - At start, the web app runs the same check a sign-in takes, with Microsoft's library, on made-up input. If that fails, it does not start, so a problem shows right after an update, not at someone's first sign-in.
- **The documentation's release is reported** - The regular report to Invardia support now names the release the shipped documentation describes, so out-of-date documentation is noticed automatically.

## 2.1.42 · 2026-11-15 · Security

Sign-ins are now checked with Microsoft's own library - no custom sign-in code is left.

### New features

None in this version.

### Fixes

- **Microsoft's library checks every sign-in** - The web app and the engine check each person's Microsoft sign-in with Microsoft's own library instead of code of ours. Microsoft's built-in sign-in still stands in front of the web app.
- **The registry clean-up reports correctly** - Once the last earlier sign-in image is removed, the clean-up now reports the registry as empty instead of a warning.

## 2.1.41 · 2026-11-15 · Security

The earlier sign-in's leftovers are cleared, and your web session is renewed before it ends.

### New features

None in this version.

### Fixes

- **The earlier sign-in's images are removed** - Once the web app uses Microsoft's built-in sign-in, the update removes the earlier sign-in front's images from your registry. The install also removes its old key when the person running it may.
- **Your web session is renewed in time** - The web app renews your sign-in a few minutes before it ends, so you are not asked to sign in again while you work.

## 2.1.40 · 2026-11-15 · Security

The last traces of the earlier sign-in are removed from your installation.

### New features

None in this version.

### Fixes

- **The earlier sign-in's database tables are removed** - The database setup removes the tables the earlier sign-in front kept, and the web app's right to make tables, once the web app uses Microsoft's built-in sign-in.
- **Only Microsoft's sign-in address is kept** - The web app's sign-in registration now needs only the address of Microsoft's built-in sign-in; the earlier address is reported as a leftover.

## 2.1.39 · 2026-11-15 · Security

The engine can be given a much smaller Exchange right: the tag attributes only.

### New features

None in this version.

### Fixes

- **A smaller Exchange right for the engine** - A new setup script gives the engine an Exchange role that can only read recipients and write the tag attributes. It then removes the organization-wide Exchange Recipient Administrator role from the engine.

## 2.1.38 · 2026-11-15 · Security

The update job holds fewer rights, and a security update no longer waits for running jobs.

### New features

None in this version.

### Fixes

- **The update job holds fewer rights** - The update job can no longer change who administers the database. It only checks that the database setup identity is still in the admin group, and reports it when it is not.
- **Security updates install at once** - A security update now stops the jobs that are running and installs at once instead of waiting for them. The stopped jobs run again on their next schedule.

## 2.1.37 · 2026-11-15 · Security

Every public address of the install is checked for Microsoft's sign-in, and the old sign-in front is gone.

### New features

None in this version.

### Fixes

- **Every public address checked for sign-in** - Each update run now checks every address of your installation that the internet can reach, and reports any that is not behind Microsoft's sign-in.
- **The old sign-in front is removed** - The release no longer carries the earlier sign-in front. Your web app already uses Microsoft's built-in sign-in.

## 2.1.36 · 2026-11-15 · Security

The move to Microsoft's sign-in is safer, and every install is checked against one standard.

### New features

None in this version.

### Fixes

- **A safer move to Microsoft's sign-in** - The update now prepares the web app before it turns Microsoft's sign-in on, and waits while Azure is still busy with the app. A move that cannot finish leaves the earlier sign-in working.
- **Every install checked against one standard** - Each update run now checks that the web app is set up exactly as the standard says, and lists anything the earlier sign-in left behind. It only reports; nothing is removed.

## 2.1.35 · 2026-11-14 · Security

The web app now signs people in with Microsoft's built-in Container Apps sign-in.

### New features

None in this version.

### Fixes

- **Microsoft's sign-in now guards the web app** - Microsoft's own Container Apps sign-in now stands in front of the web app, so a request without a sign-in never reaches it. No secret is used, and the app still checks each sign-in itself.
- **Fewer rights for the web app** - The web app's identity holds no Key Vault right any more, and the update job can no longer change the web app's sign-in registration.

## 2.1.34 · 2026-11-14 · Security

Prepares the move to Microsoft's built-in sign-in for the web app.

### New features

None in this version.

### Fixes

- **Ready for Microsoft's built-in sign-in** - The web app's sign-in registration now also holds the address Microsoft's built-in Container Apps sign-in uses. Nothing changes for you today. The coming switch then needs no step from an admin.

## 2.1.33 · 2026-11-14 · Security

Closing a tamper alarm now needs the admin's own sign-in.

### New features

None in this version.

### Fixes

- **Tamper alarms close only after checking your sign-in** - When you accept a change on the Tamper page, the engine checks your own sign-in before it closes the alarm. The alarm closes at the next monitor run, within minutes.
- **The web app cannot change the licence** - The web app can only reset a refused licence claim. The licence itself is written only by the update job.

## 2.1.32 · 2026-11-14 · Fix-only

Start requests from the web app now expire after 15 minutes.

### New features

None in this version.

### Fixes

- **Old start requests are ignored** - When the web app asks the engine to check for work right away, the engine ignores a request older than 15 minutes. Each accepted or ignored request is logged.

## 2.1.31 · 2026-11-14 · Feature update

Security updates from Microsoft install faster and leave no old images behind.

### New features

- **Security updates install at once** - An update that only moves your installation onto Microsoft's newest images installs at once. It does not wait for running jobs and has no database step.
- **Old images are removed** - Once a job has succeeded on the new image, the previous images are removed from your registry.
- **Support sees what runs** - Your installation reports which image each job and the web app run, so Invardia support can see that every installation is patched.

### Fixes

- **The image build reads the version safely** - The image build no longer fails when the version file ends with a line break.

## 2.1.30 · 2026-11-14 · Fix-only

A stopped update reaches Invardia support right away.

### New features

None in this version.

### Fixes

- **A stopped update is reported right away** - When an update stops while preparing the new version, your installation now tells Invardia support right away, not at its next scheduled report up to four hours later.

## 2.1.28 · 2026-11-14 · Fix-only

A group-scoped test run never quietly covers fewer people.

### New features

None in this version.

### Fixes

- **A group-scoped run stops on an unclear group** - A tagging run limited to the members of an Entra group now stops with the reason when the group name matches more than one group, or its remembered group was deleted. Before, it ran on fewer people than asked.
- **Matched lists stay** - A rule's list of matched people from an earlier run no longer disappears when a later run failed or matched nobody.
- **Fewer repeated changes during an update** - An update that gets no answer from Azure sends its change at most once more.

## 2.1.27 · 2026-11-13 · Fix-only

A stuck update is reported to Invardia support at once.

### New features

None in this version.

### Fixes

- **A stopped update is reported at once** - When an update stops while preparing the new version, your installation keeps its current version and Invardia support is told at once, not only after several tries.

## 2.1.26 · 2026-11-13 · Fix-only

Pro installations update to the newest version again.

### New features

None in this version.

### Fixes

- **Pro installations update again** - A Pro installation could not install 2.1.24 or 2.1.25 and kept running the version before. It now updates straight to this version. Community installations were not affected.
- **Release notes in plain words** - The release notes now describe each fix by what you see.

## 2.1.25 · 2026-11-13 · Fix-only

Updates recover from a brief outage on Invardia's side by themselves, and say what happened.

### New features

None in this version.

### Fixes

- **Updates retry a check that got no answer** - Just before installing, an update checks its release once more. If Invardia does not answer, it now asks again a few seconds later.
- **The update's run says the real reason** - When the update still cannot confirm its release, its run says so and it tries again within the hour. It no longer claims it waited for jobs that were not running.

## 2.1.24 · 2026-11-13 · Feature update

You can now see what every release brings, in plain words, right in the app.

### New features

- **What's new in the Help menu** - Help > What's new shows every release, newest first: what is new and what was fixed. A New badge appears after an update until you open the page.
- **The same text on GitHub and invardia.com** - You read the same release notes in the app, on GitHub and on invardia.com.

### Fixes

None in this version.

## 2.1.23 · 2026-11-13 · Fix-only

The hybrid worker gets onto the new version faster after an update.

### New features

None in this version.

### Fixes

- **Hybrid worker catches up with updates sooner** - If your installation is still updating when the hybrid worker checks, it now checks again after 10 minutes instead of an hour. It still only takes the version your installation runs.

## 2.1.22 · 2026-11-13 · Fix-only

You can now see when the list of admins may be incomplete.

### New features

None in this version.

### Fixes

- **Admin views show when admins may be missing** - When the Identity report could not read some role groups, the admin views and the Admin column now say "May be incomplete" and how many groups were missed.

## 2.1.21 · 2026-11-13 · Fix-only

Tag changes meant for on-premises AD are no longer lost when a large run stops part way.

### New features

None in this version.

### Fixes

- **AD tag changes always reach the hybrid worker** - When a large tagging run stopped part way, some AD changes could wait forever and never be written. They now always reach the Hybrid worker, and no change is queued twice.
- **Runs report failure instead of false success** - If AD changes cannot be handed to the Hybrid worker, the tagging run, undo or Tamper restore now ends as failed with the reason, instead of reporting success.
- **A failed undo says why at once** - An undo that cannot record its outcome now ends as failed straight away, and the Backups / Undo page shows the reason.

## 2.1.20 · 2026-11-13 · Fix-only

On-premises AD always ends up with the newest tag value, never an older one.

### New features

None in this version.

### Fixes

- **AD always keeps the newest tag value** - The Hybrid worker now writes tag changes in the order they were queued and skips an older value when a newer one exists. The Hybrid worker page shows why a change was skipped.
- **Retry and restore respect newer values** - "Try again" on a failed AD tag change is refused when a newer value is already written or waiting. A Tamper restore waits until the newer value is written.
- **Two hybrid workers no longer block each other** - When you run two hybrid workers, they can now take work at the same time without getting in each other's way.

## 2.1.19 · 2026-11-13 · Fix-only

Brief connection drops no longer fail whole runs, and restored tags land in the right directory.

### New features

None in this version.

### Fixes

- **A dropped connection no longer fails a run** - When Microsoft Graph or Exchange Online gives no answer to a read, it is tried once more after a few seconds instead of failing the run. Changes are never sent twice.
- **Failed runs always say why** - A job run that fails now always shows the reason in its run record on the Runs page, not only in its log.
- **Tamper restores go through the right directory** - Restoring a tag on a user synced from on-premises AD is now written in AD by the Hybrid worker. The Tamper event stays open until the restored value is confirmed.
- **Tamper restores work for mail-enabled cloud users** - Restoring a tag on a mail-enabled cloud user now goes through Exchange Online when Entra refuses the change, just as tagging does.

## 2.1.18 · 2026-11-13 · Fix-only

Interrupted updates finish faster and more safely.

### New features

None in this version.

### Fixes

- **Finishing an update only redoes what's missing** - When an update that stopped part way is finished, only the parts left behind are moved. Work already done is not repeated.
- **Updates wait for a busy Azure** - When Azure is still busy with a repeated request, the update now waits up to 5 minutes instead of stopping. Repeated requests are shown in the update's run log and summary.

## 2.1.17 · 2026-11-13 · Fix-only

An update interrupted by Azure no longer leaves your installation half on the old version.

### New features

None in this version.

### Fixes

- **Updates retry when Azure does not answer** - When Azure does not answer a request during an update, the update tries it once more instead of stopping. Starting a job is never sent twice.
- **A stopped update finishes within minutes** - If an update still stops part way, the next check finishes it within minutes. Until then, the update's run shows which parts are on which version.

## 2.1.16 · 2026-11-13 · Fix-only

Every undo and restore is now fully recorded, and repeating analyzer problems no longer flood support.

### New features

None in this version.

### Fixes

- **Undo and restore are always recorded** - Undoing a tagging run and restoring a tampered tag now record each change before making it, then its outcome. No change is ever made without a record.
- **Analyzer gaps are counted and reported once** - When the CA Policy Analyzer cannot evaluate some users, the run says how many. If that repeats, Invardia support gets one item instead of one per run.
- **Partial analyzer runs are labelled reliably** - Whether a CA Policy Analyzer run was partial because of its sign-in limit is now recorded directly, so it is always shown correctly.

## 2.1.15 · 2026-11-13 · Feature update

Reports no longer present partial results as complete, so the numbers you see can be trusted.

**Action needed:** If the Identity report says Intune devices could not be read, grant that right again.

### New features

None in this version.

### Fixes

- **Partial analyzer runs are clearly marked** - A CA Policy Analyzer run that could not check every user is marked partial. Policy pages keep showing the last complete analysis, and the alert mail says it is partial.
- **Identity report never shows incomplete data** - Unknown admin roles are now shown as unknown, not as no role. If Intune devices cannot be read, the report keeps its last complete run.
- **Policy checks stay trustworthy when data is missing** - A failed policy review keeps the last review and its date. If a break-glass account cannot be found, the Conditional Access monitor says it cannot check and names the account.
- **Tags stay put when a rule is unclear** - When two Entra groups share a rule's group name, or its group is gone, the tags are left as they are. Imported v1 rules with an unknown condition are skipped and named.
- **Smaller fixes: records and mail text** - Every tag change is now recorded before it is made, then its outcome. Mails with characters such as æ, ø or å are no longer refused by Microsoft.

## 2.1.14 · 2026-11-12 · Fix-only

Missing information can no longer cause wrong tags or silently closed findings.

### New features

None in this version.

### Fixes

- **Unreadable sources never change a tag** - If tagging cannot read something a rule needs, that tag is left as it is and shown as "Unknown" on Tag changes. All other tags are applied as usual.
- **One broken rule no longer stops a run** - When a rule's condition fails, only that rule's tags are left unchanged and named. The rest of the run carries on.
- **Findings stay open until they are re-checked** - The Conditional Access monitor no longer closes a finding it could not check. The finding stays open, marked "awaiting a re-check since" with the date.

## 2.1.13 · 2026-11-12 · Fix-only

Image clean-up no longer removes the security scan results of images you still use.

### New features

None in this version.

### Fixes

- **Scan results are kept for kept images** - Microsoft Defender for Cloud's scan results and their signatures are now kept for every image the clean-up keeps. Removed images take their own scan results with them.

## 2.1.12 · 2026-11-12 · Feature update

Image clean-up can never remove anything your installation still runs or needs.

### New features

- **Clean-up keeps everything in use** - What is kept is now decided from what your installation actually runs and needs. If anything is unclear, nothing is deleted and the next update tries again.
- **Clean-up reports what it does** - The run log shows, as it happens, how many images exist, are kept and why, and are deleted. The totals also go to Audit.
- **Safe limits on each clean-up** - At most 100 images per registry folder are deleted per update, and Invardia support can switch the clean-up off for your installation. It starts with the update after this version.

### Fixes

None in this version.

## 2.1.11 · 2026-11-12 · Feature update

Old images no longer pile up and show vulnerabilities your running version does not have.

### New features

- **Old images are removed after each update** - Once an update is healthy, older Entra Policy Suite images are deleted from your own registry. The current and previous versions are kept, so you can still roll back one version.
- **Cleaner security reports in Defender** - Microsoft Defender for Cloud scans every stored image, so old images showed vulnerabilities you no longer run. Only your installation's own images are touched, and Audit shows how many were removed.

### Fixes

None in this version.

## 2.1.10 · 2026-11-12 · Fix-only

Every mail now clearly identifies which environment sent it.

### New features

None in this version.

### Fixes

- **Mails name the environment unambiguously** - Mails now name the environment by its unique handle, as Invardia holds it, instead of a display name that could be just "PROD". The display name is added only when it says more.

## 2.1.9 · 2026-11-12 · Feature update

You can see at a glance which environment and tenant every mail comes from.

### New features

- **Every mail names its environment** - Alert, report and test mails now show the environment in the subject, and the first line names the environment and tenant. Without a tenant name in Settings, your directory's own name is used.
- **Slow pages are caught earlier** - The Invardia support link now also reports the health of the database statistics, so Invardia support can catch a slowing page early.

### Fixes

None in this version.

## 2.1.8 · 2026-11-11 · Feature update

Community installations can connect to Invardia for health reports and updates, only if you choose to.

### New features

- **Optional connection to Invardia at install** - The install asks once whether to connect to Invardia; the answer is no unless you say yes. Running the install again keeps a yes; the install's no option takes it back.
- **What a connected installation shares** - Connected installations send health reports with numbers and states only, never users, devices, tag values or names. Invardia can then ask them to update now. No licence is needed.

### Fixes

None in this version.

## 2.1.7 · 2026-11-11 · Fix-only

Community installations share nothing with Invardia unless you agree.

### New features

None in this version.

### Fixes

- **No daily edition check without your consent** - A Community installation no longer checks its edition with Invardia each day unless you agreed at install to connect. It simply runs the free features. Pro installations are unchanged.

## 2.1.6 · 2026-11-11 · Feature update

Pro and Community installations are now set up the same way, so both behave predictably.

### New features

- **Same daily edition check for every installation** - Every installation now checks its edition with Invardia once a day. A licence or trial for your tenant then arrives by itself.

### Fixes

- **Installations carry their real edition** - Every installation was labelled Community in Azure, Pro included. It now shows its real edition.
- **Community installs are ready from day one** - Community installations now prepare the Invardia support link at install, like Pro, and every installation updates itself right after install, so it is current at once.

## 2.1.5 · 2026-11-11 · Feature update

Microsoft's security patches can now reach your installation within a day.

### New features

- **Same-day security patches** - When Microsoft publishes security fixes for its base images, Invardia can release them as a small patch. It reaches your installation and hybrid worker within a day, without waiting for the next release.

### Fixes

None in this version.

## 2.1.4 · 2026-11-11 · Fix-only

Applies Microsoft's latest .NET 10 security patches.

### New features

None in this version.

### Fixes

- **Latest Microsoft security patches applied** - The engine and the sign-in page now run on Microsoft's newest patched .NET 10 release. Signing in and everything else work as before, and your installation updates by itself.

## 2.1.3 · 2026-11-11 · Fix-only

Updates delayed by running jobs now install within hours instead of a day later.

### New features

None in this version.

### Fixes

- **Delayed updates are retried every hour** - When the nightly update had to wait for running jobs, it now tries again every hour for up to 24 hours. Invardia support is told if it gives up three times in a row.
- **Missing AD attributes are shown clearly** - If a rule writes an attribute your Active Directory does not have, Get started now names that attribute with what to do, and still checks the others.

## 2.1.2 · 2026-11-10 · Feature update

You and Invardia support can now see that secrets are stored safely and that updates keep running.

### New features

- **Key Vault checks in Get started** - Get started now checks every night that your Key Vault is protected against purging and that every secret is kept in it. The check shows a count, never a secret.
- **Stalled updates are noticed** - Invardia support now sees when your updater last ran and what it did, so an installation that stopped updating is noticed.

### Fixes

None in this version.

## 2.1.1 · 2026-11-10 · Feature update

The hybrid worker now stays on the same version as your installation.

### New features

- **Hybrid worker checks for updates hourly** - The Hybrid worker now checks for its update every hour instead of once a day. Existing workers switch by themselves after their next update; nothing to do on the server.

### Fixes

- **Hybrid worker no longer falls behind** - The Hybrid worker could stay a day behind after every update. It now follows your installation's current version, and Get started shows its AD check as ok or missing again.

## 2.1.0 · 2026-11-10 · Feature update

Entra Policy Suite 2.1 gathers recent improvements; nothing breaks and there is nothing to do.

### New features

- **Entra Policy Suite 2.1 installs by itself** - Your installation moves from 2.0 to 2.1 on its own, on its usual update ring. Nothing breaks and there is nothing for you to do.
- **Runs on Microsoft's current supported platform** - The whole product now runs on .NET 10 and PowerShell 7.6, both supported by Microsoft until November 2028.
- **Hanging jobs are restarted automatically** - A job that hangs is caught, stopped and started once more, and Invardia support is told at once.
- **Fewer false alarms from the support link** - One report to Invardia that could not be delivered no longer turns the Invardia support link amber, and you are never mailed about it.

### Fixes

None in this version.

## 2.0.125 · 2026-11-10 · Feature update

The Invardia support link is named and explained clearly wherever you see it.

### New features

- **Clearer name and setting for the support link** - The run log now says "Invardia support link". Its on/off setting in Settings explains that turning it off stops all reports to Invardia support.

### Fixes

None in this version.

## 2.0.124 · 2026-11-10 · Feature update

Fewer false alarms: one missed report to Invardia no longer looks like a problem.

### New features

- **The Invardia support link has its own name** - The job that sends health and run results to Invardia support is now called the Invardia support link on Jobs & schedule, the overview and Settings. It does not connect to another tenant.
- **No alarm for one missed report** - A report that could not be delivered is retried next cycle and the run stays green. Only three misses in a row turn it amber, and you are never mailed about it.

### Fixes

None in this version.

## 2.0.123 · 2026-11-10 · Feature update

A stuck job no longer blocks work for hours; it is caught and restarted.

### New features

- **Hanging jobs are stopped and restarted** - A job that makes no progress for 60 minutes, or runs far longer than usual, is stopped and started once more. Before, it ran until its time limit.
- **Repeated hangs stop and get attention** - A job that hangs again within 24 hours stays stopped and shows on Runs with the reason. Invardia support is told at once. An update is never stopped half-way.

### Fixes

None in this version.

## 2.0.121 · 2026-11-10 · Feature update

Every installation's sign-in page now gets its security update, including ones already up to date.

### New features

None in this version.

### Fixes

- **sign-in page updates on every installation** - An installation that was already up to date did not move its sign-in page to the new version. It now does on its next update run.
- **sign-in page on supported .NET 10** - The sign-in page now runs on .NET 10, the same as every Invardia product. Signing in works as before, with nothing to change in your tenant.

## 2.0.120 · 2026-11-10 · Feature update

Every part of Entra Policy Suite now runs on Microsoft-supported, patched software.

### New features

None in this version.

### Fixes

- **sign-in page moves to .NET 10** - The web app's sign-in page now runs on a small, patched .NET 10 base. Signing in works as before, with nothing to change in your tenant.

## 2.0.119 · 2026-11-10 · Feature update

The product moves off software versions that no longer receive Microsoft security fixes.

### New features

None in this version.

### Fixes

- **Moved to supported .NET 10 and PowerShell 7.6** - Microsoft ended security fixes for the previous versions on 10 November 2026. Every job and page now runs on versions supported until November 2028.
- **Patched, slimmer sign-in page** - The sign-in page moves to a smaller, patched base. Nothing changes in your directory, data, rights or settings, and the update installs like any other.

## 2.0.118 · 2026-11-10 · Feature update

Known High and Critical vulnerabilities in the base software no longer ship.

**Action needed:** If your private network firewall allows only listed hosts, add archive.ubuntu.com and security.ubuntu.com to it before the update installs.

### New features

None in this version.

### Fixes

- **Built on today's patched base software** - Every job and page is now built with the operating system's latest security updates, so fixed High and Critical vulnerabilities no longer ship.
- **Online documentation matches the product** - The pages on invardia.com now match the product: the Conditional Access changes a SuperAdmin can make, every identity and its rights, all jobs, settings and install options.

## 2.0.117 · 2026-11-10 · Feature update

You stay in control of rights: nothing is taken away unless you decide.

### New features

- **New Optional components page** - Administration > Optional components shows each optional part, whether it is on, which rights it lacks and the script that adds exactly those. The page only reads.
- **One script per component** - New scripts add the rights for user tagging, device tagging and Exchange one at a time. Each can show what it would add first, without changing anything.
- **Hybrid worker AD step completes itself** - The Hybrid worker confirms its Active Directory rights by itself, and the step clears once they are in place. Nobody has to mark it done.

### Fixes

- **Rights are never removed automatically** - Turning a feature off no longer takes its rights away; the install marks them as not needed and keeps them. You remove a right only when you choose to.
- **No false Tamper alerts for own changes** - Tamper no longer raises false alerts for Entra Policy Suite's own tag changes.

## 2.0.116 · 2026-11-09 · Feature update

Your changes take effect within seconds, and the app is clearer to read.

### New features

- **Requests start within seconds** - When you commit a change, press Run now or ask for an analysis, it now starts within seconds instead of waiting up to five minutes.
- **Identity report views explain their assumptions** - Each Identity report view now lists where its facts come from and who it leaves out, so you know what a result means.
- **Clearer Audit, Tamper and Tag changes** - The Audit page says in plain words what each request did. Tamper and Tag changes show the tag name instead of where it is stored.
- **A tidier Tagging Rules page** - New rule and Test run are the main actions, with the rest in one More menu. Rules imported from v1 carry a 'from v1' badge.
- **Smaller wording improvements** - Settings describes the alert mail choices in words, Get started folds the v1 import steps away, and the app spells 'Analyze' one way everywhere.

### Fixes

None in this version.

## 2.0.115 · 2026-11-09 · Feature update

The identity report now finds the users and admins it used to miss, and the menu shows what needs your attention.

### New features

- **Sign-in methods read per user** - An optional job reads every user's sign-in methods, admins first. Until a user is read, the report says unknown, never 'no MFA'.
- **Red markers show what waits for you** - The menu shows a red count where something waits for you or did not complete, such as queued changes, failed jobs or open tamper events. The Overview links each one.
- **Policy list shows analysis and monitors** - Each Conditional Access policy now shows the analysis it waits for or had last, and which monitors cover it.
- **Quicker cloud values in the rule editor** - Picking the value for AD-synced users now proposes the matching value for cloud users. One click accepts it, and a value you pick yourself is kept.

### Fixes

- **MFA views list the right users** - 'Active without MFA' and 'No MFA, but a company smartphone' never listed anyone. They now list enabled users who are not registered for MFA.
- **All admins are now recognised** - Anyone who can reach a directory role, directly, through a group or through PIM for Groups, now counts as an admin. Admins with a role through a group were missed before.
- **More accurate inactivity, guest and licence views** - Inactivity and guest views count background sign-ins and find every guest. Microsoft 365 E5 and E3 without Teams are now recognised, so those users are no longer listed as missing a licence.
- **Smaller fixes** - AD OU views stay empty until you set an OU pattern, monitor names may hold spaces, and row action menus no longer wrap over two lines.

## 2.0.112 · 2026-11-09 · Feature update

Committing changes without a reason works again.

### New features

None in this version.

### Fixes

- **Commit without a reason works again** - Committing queued changes without a reason failed with an error. The reason is optional again, and the commit goes through.
- **Run pages show a dash for unknowns** - A run page now shows '-' in its number cards when a number is not known, instead of a placeholder word.

## 2.0.111 · 2026-11-09 · Feature update

The web app is easier to read, and its buttons make clear what each action does.

### New features

- **Larger text and bigger buttons** - Text in the web app is larger and the buttons are bigger, so every page is easier to read.
- **Risky actions stand out in red** - The main action on each page is the filled button. Actions that write or remove something, such as Discard all or Disable, are red.
- **Clearer commit queue and policy pages** - The commit queue names each field in words, and a policy page shows its current stage as a marker.
- **Smaller layout and wording improvements** - The selected rule's panel stays in view, Settings highlights Save after a change, long explanations fold behind Read more, and Conditional Access groups say 'not read yet' instead of 0.

### Fixes

None in this version.

## 2.0.110 · 2026-11-09 · Feature update

Picking tag values is quicker, and the Tag types page loads again.

### New features

- **Tag values picked from a dropdown** - In the rule editor and the rules grid, a tag type with a value list now offers exactly those values. An older value no longer on the list stays visible and marked.

### Fixes

- **Tag types page loads again** - The Tag types page showed 'Could not load' when two rules set the same value. It loads again.

## 2.0.109 · 2026-11-09 · Feature update

Re-running the install now recognises a Pro installation correctly.

### New features

None in this version.

### Fixes

- **Install recognises Pro installations again** - On some installations, re-running the install did not see that it is Pro, and a new Pro install waited until night for its licence. Both now work at once.
- **Install guide matches today's names** - The install guide no longer lists old job names, and explains how an older installation moves to the current ones.

## 2.0.108 · 2026-11-09 · Feature update

Older installations can move to the standard names, and the hybrid worker gets only the AD rights you choose.

**Action needed:** When you set up the hybrid worker's AD rights, list the tag attributes it may write.

### New features

- **Older installs can adopt standard job names** - An installation made before 2.0.55 can switch to the standard job names with one install run. Each new job is proven before the old one is removed.
- **Hybrid worker gets only the rights you list** - The hybrid worker's AD rights now go to one permission group, for only the tag attributes you list. There is no default list any more.
- **One table of names in the guide** - The install guide lists, in one table, every name you will see in Azure and Entra ID.

### Fixes

None in this version.

## 2.0.107 · 2026-11-09 · Feature update

An install run never takes away a permission the product holds.

### New features

None in this version.

### Fixes

- **Install runs no longer remove permissions** - An install run now only adds missing Microsoft Graph permissions and names any extra ones, without removing them. The matching setup step is now a report and stays green.

## 2.0.106 · 2026-11-09 · Feature update

The product keeps only the Microsoft Graph permissions it needs.

### New features

- **Unneeded permissions are removed** - The next install run removes a Microsoft Graph permission the product no longer needs, and checks the result. Getting started shows a step that names any extra permission.

### Fixes

- **Guides describe today's identities** - The security pack and the hybrid worker guide now describe the product's identities as they are today.

## 2.0.105 · 2026-11-08 · Feature update

Every job now reports its runs, and a job that keeps failing recovers by itself.

### New features

- **Every job now shows its runs** - Database setup, support access and configuration changes now appear under Jobs & runs, like every other job.
- **Failing jobs retry with smaller batches** - A job whose last runs did not complete now works in smaller batches, halving each time. A size that keeps timing out is no longer retried unchanged.
- **New alerts to Invardia** - Invardia is now alerted when a job misses three runs in a row or when records had to be skipped. Both alerts close by themselves.

### Fixes

- **Backups open on every system** - A policy name with a character such as ':' or '?' no longer creates a backup file that Windows cannot open.
- **Identity report reads AD user ids correctly** - The identity report now reads the security identifier of on-premises AD users correctly.

## 2.0.104 · 2026-11-08 · Feature update

Repeated failures reach Invardia as one clear report instead of stalling.

### New features

None in this version.

### Fixes

- **Repeated failures reported once** - A job that fails three runs in a row is reported to Invardia as one repeated failure, and Invardia opens a fix request. A missing permission stays a step for you.
- **Reports to Invardia no longer get stuck** - One refused record no longer holds back the reports of other jobs, and it is skipped after three refusals.

## 2.0.103 · 2026-11-08 · Feature update

No change to the product: this release adds an automatic secret scan to the public code repository.

### New features

None in this version.

### Fixes

None in this version.

## 2.0.102 · 2026-11-08 · Feature update

The hybrid worker now keeps itself up to date safely, and rolls back by itself if an update fails.

**Action needed:** On each hybrid worker installed before 2.0.102, run the hybrid worker install once more; the server needs outbound HTTPS to invardia.com.

### New features

- **Hybrid worker updates itself daily** - Each worker moves once a day to the version your installation runs, never ahead and never back. It installs only releases Invardia signed.
- **Failed updates roll back by themselves** - The new version is set up next to the old one and tests itself. If the test fails, the worker switches back on its own.
- **Hybrid worker page shows last update** - The Hybrid worker page now shows each worker's last daily update.

### Fixes

None in this version.

## 2.0.101 · 2026-11-08 · Feature update

Invardia support can help with a private installation without you opening your network.

**Action needed:** Run the install once more to add support reads; an update alone does not add them.

### New features

- **Safe support reads for private installations** - Invardia support can now ask for one read from a short, fixed list, such as recent runs or settings. Every request is recorded in the audit.

### Fixes

None in this version.

## 2.0.100 · 2026-11-08 · Feature update

Entra Policy Suite now carries its own logo.

### New features

- **The Entra Policy Suite logo** - The web app header shows the Community or Pro logo for your licence, and the browser tab shows the app icon. Alert mails carry the logo too.
- **One word for tags** - The product's texts now say 'tag' everywhere they used to say 'label'.

### Fixes

None in this version.

## 2.0.99 · 2026-11-08 · Feature update

The product holds fewer standing rights, and the install checks your access before it starts.

### New features

- **Write rights only while needed** - Entra Policy Suite now reads users and devices with read-only rights, and holds write rights only while a feature that writes is on. The setup checks show which right is needed.
- **Install checks your access first** - Before it creates anything, the install checks your Azure and Entra roles and the region's capacity, and lists everything missing at once.
- **Pro: clean-up disables only when allowed** - Stale identities disables approved accounts only while a new SuperAdmin setting allows it. The setting is off by default.

### Fixes

- **Clear stop when a right is missing** - Creating a break-glass account without the needed right now stops, names the right and shows how to grant it.

## 2.0.98 · 2026-11-07 · Feature update

Update now works for Pro installations too.

### New features

None in this version.

### Fixes

- **Update now works for Pro** - On Pro installations, the quick 'update now' check did not go through. It now works for Pro as it does for Community.

## 2.0.97 · 2026-11-07 · Feature update

Urgent releases reach your installation within minutes instead of overnight.

### New features

- **Update now within 15 minutes** - When Invardia marks a release 'update now' for your ring, your installation starts the update within about 15 minutes. It does so only when updates are on.
- **Setup scripts run their own version** - The setup scripts on invardia.com now run the version they were published for, instead of the newest release.

### Fixes

None in this version.

## 2.0.96 · 2026-11-07 · Feature update

A smaller Pro package; nothing changes in how Entra Policy Suite works.

### New features

None in this version.

### Fixes

None in this version.

## 2.0.95 · 2026-11-07 · Feature update

After a support-run install, your installation fully owns its web app sign-in registration.

### New features

None in this version.

### Fixes

- **Ownership handover now completes** - When Invardia's Support app ran the install, it stayed an owner of the web app's sign-in registration. It now removes itself once the installation's own identity is in place.
- **No false owner warnings** - The install now waits briefly for Entra to show a new owner, instead of warning about one that was added.

## 2.0.94 · 2026-11-07 · Feature update

Your installation now owns its web app sign-in registration, not the tool that installed it.

### New features

- **The installation owns its sign-in registration** - The web app's sign-in registration in Entra is now owned by the installation itself. When Invardia's Support app runs the install, it removes itself as owner at the end.
- **Registration settings kept correct on updates** - Every update keeps the registration's own settings as they should be. An install run that may not change it says so, and the next update applies the change.

### Fixes

None in this version.

## 2.0.93 · 2026-11-07 · Feature update

Run reports now say clearly why a job did not start.

### New features

None in this version.

### Fixes

- **Clearer reasons when a job cannot start** - A run now names the job that could not start and why. A short storage hiccup is reported as such, not as a real failure.

## 2.0.92 · 2026-11-07 · Feature update

Every installation gets the tamper check's time limit with its next update.

### New features

None in this version.

### Fixes

- **Tamper check limit reaches every install** - The update now sets the tamper check's one-hour time limit, so every installation gets it without a new install run.

## 2.0.91 · 2026-11-07 · Feature update

Updates no longer get stuck behind a long wait or a stuck job.

### New features

None in this version.

### Fixes

- **Updates no longer fail after waiting** - An update that waited for a running job now fetches the release again before it downloads, so a long wait no longer stops it until the next night.
- **A stuck job no longer blocks updates** - A job stuck for hours is now stopped and reported instead of holding the update back. A stuck tamper check no longer holds back the next checks.
- **Smaller fixes** - Every job shows a first line in its log when it starts, the hybrid worker's database access is added without waiting for jobs, and Pro MCP tool names follow the standard form.

## 2.0.90 · 2026-11-06 · Feature update

Pro: your scripts and AI assistants can work with Entra Policy Suite, always under each person's own role.

**Action needed:** On an existing installation, run the install once more so getting your token needs no extra consent.

### New features

- **API for your own scripts (Pro)** - Your scripts reach Entra Policy Suite through its API as the signed-in person, with that person's role. There is no key to hand out, and changes go through the same checks and audit.
- **MCP server for AI assistants (Pro)** - AI assistants connect through the MCP server, with the same role, checks and audit as the pages.
- **New API and MCP page** - Administration > API and MCP shows your addresses, how to get your token, a script example and the tools your role gets.

### Fixes

None in this version.

## 2.0.89 · 2026-11-06 · Feature update

Entra Policy Suite Pro and its 60-day trial can now be ordered at invardia.com.

### New features

- **Pro and the 60-day trial** - Entra Policy Suite Pro and a 60-day trial are now ordered at invardia.com. Pro adds Passkey rollout, Stale identities, License optimization and Policy as code.
- **Header shows your edition** - The header now names the edition your licence gives, such as Pro Enterprise or Pro (trial).

### Fixes

- **License page loads again** - Administration > License showed only 'Could not load'. It now lists your edition, state, dates and Pro features.
- **Smaller fixes** - Pages no longer draw twice while Pro pages load, Stale identities asks for reasons in the app's own dialog, and Pro pages link to their own settings.

## 2.0.88 · 2026-11-06 · Feature update

Licence problems and missing rights now come with a clear reason.

**Action needed:** Ask your Key Vault administrator to grant the right Policy as code names before you use Git push and read.

### New features

- **Policy as code names its missing right** - Git push and read in Policy as code need a Key Vault right your administrator grants. Until then they stop and name the right; the zip download works without it.

### Fixes

- **Clear reason when a licence is refused** - When Invardia refuses a licence request, the update run's log now shows Invardia's reason.

## 2.0.87 · 2026-11-05 · Feature update

Entra Policy Suite Pro arrives with a self-renewing licence and four Pro features, while Community keeps everything it has.

### New features

- **Pro and the trial** - Entra Policy Suite Pro and a trial come alongside Community, which keeps every feature it has today. Pro installs from a package Invardia signs.
- **The licence arrives and renews itself** - A Pro installation requests, checks and stores its licence, and renews it before it ends. Nobody pastes or uploads a licence.
- **New License page** - Administration > License shows your edition, who it is for, how long it is valid, users against the licence and which Pro features it switches on.
- **Passkey rollout and Stale identities (Pro)** - Passkey rollout tracks, per persona, who can sign in with a passkey against a target date. Stale identities lists inactive accounts and disables them only after a SuperAdmin approves.
- **License optimization and Policy as code (Pro)** - License optimization prices the licences you could save on, without changing any. Policy as code puts your policies in Git for review and applies only what you pick.

### Fixes

None in this version.

## 2.0.85 · 2026-11-05 · Feature update

Smaller fixes and improvements.

### New features

None in this version.

### Fixes

- **Correct description of what Community shares** - The architecture page now says correctly that Community sends counts and states to Invardia once a key is issued, and that a SuperAdmin can switch this off.

## 2.0.84 · 2026-11-05 · Feature update

Updates keep their database access by themselves, without re-running the install.

**Action needed:** Run the install once more to grant the update job its new permissions; the update job reports any it still lacks.

### New features

- **Database access kept up to date** - Each update keeps the database setup identity in the SQL admin group and renews a time-limited assignment before it ends. You no longer re-run the install for this.
- **Safe replacement of the SQL admin group** - An optional install switch replaces a SQL admin group that is not role-assignable. It keeps the old group and moves back if sign-in fails.

### Fixes

None in this version.

## 2.0.83 · 2026-11-05 · Feature update

Test tagging changes safely before they go live, and bring over the rest of what v1 did.

**Action needed:** Run the Log Analytics setup script once, then a SuperAdmin switches on Send the report to Log Analytics in Settings > Identity report.

**Action needed:** Run the install once more to add the monthly job that reads the choices.

### New features

- **Test runs for tagging** - Test run tries your rules on the people you pick and writes nothing, or only their tags. Test queued changes before you commit, then Go live runs them on everyone.
- **Identity report in Log Analytics** - Each identity report can go to your Log Analytics workspace as v1 did, with v1's exposure lists on the Identity page.
- **Mail through your own SMTP relay** - Alert mail and the report can go through your own mail relay, with any password kept in your Key Vault. The workbook can go to its own recipients.
- **Policies edited by picking, not typing** - The Conditional Access Edit and Clone form shows names with an Add button and a dropdown for every fixed choice. The choices come from Microsoft Graph and stay current.
- **More control and safer clean-up** - Export and import the whole configuration, remove policies that are off with a backup first, restore named locations from a backup, and set log levels per feature. CA Policy Analyzer gets v1's options.

### Fixes

- **Fallback values protected from removal** - A tag type's fallback value can no longer be removed on Tag types. Change the fallback first.
- **Jobs show times in your time zone** - Jobs shows each next start in the schedule's time zone, and you pick times on a 24-hour clock.
- **Smaller fixes** - Tables no longer show a filter box over a column of buttons, and an object's tag changes are one click from Tamper.

## 2.0.82 · 2026-11-05 · Feature update

Deploy policies from templates, see your hybrid workers, and undo any change Entra Policy Suite makes.

**Action needed:** Run the install once more to grant the permission the authentication strengths need; Get started step 1 shows when it is granted.

**Action needed:** When you switch this job on in Settings, switch off v1's own named-locations job.

### New features

- **Deploy and upgrade templates** - A SuperAdmin deploys a template as a new policy, off or report-only, and missing groups are created first. A newer template version is tested next to your policy before you promote it.
- **New Hybrid worker page** - Administration > Hybrid worker shows each worker's state, version and last report, the AD changes waiting or failed, and the steps to add a worker. Several AD forests are supported.
- **Get started creates what is missing** - Get started can create v1's authentication strengths, named locations and missing break-glass accounts, each after you review it and give a reason.
- **Named locations from Azure service tags** - A daily job keeps your Azure service tag named locations up to date. It is off by default and changes no other location or policy.
- **Backups / Undo** - Your policies, named locations, strengths and tagging setup are backed up every night and before every change. You can restore from a backup or undo a change, always after approval.

### Fixes

None in this version.

## 2.0.81 · 2026-11-05 · Feature update

You can now change, copy and manage Conditional Access policies and their groups from one place, safely and with a full record.

**Action needed:** Run the install once more so the engine gets the two new group permissions; Get started, step 1, shows when they are granted.

### New features

- **Edit an adopted Conditional Access policy** - You can change any part of an adopted policy in a simple form, with names you can type. You see every change before it is sent, and you approve it with a reason.
- **Clone a policy into a new one** - Clone creates a new policy from an adopted one with your changes. The copy always starts switched off, so you move it through the stages when it is ready.
- **Edits stay safe and recorded** - Only SuperAdmins can edit or clone, and only by their own action. Changes are refused if the policy changed meanwhile or would lose the break-glass exclusion, and every change is recorded.
- **New Groups page for Conditional Access** - See every group your policies use, whether it exists, its members and whether its rule is right. SuperAdmins can create missing groups, fix rules and change pilot or exclude members.
- **Stage moves also update pilot groups** - Moving a policy to a new stage now widens or pauses its pilot group as needed. If the group cannot be set, the policy is left unchanged. Get started can also create a missing group.

### Fixes

- **Settings buttons stay on screen** - On a wide window, the Settings page now lines up each setting so Save and More info stay visible.
- **Private installs update more reliably** - An install on a private network now sets up its build resources the way Azure accepts, and finishes a replacement left over from an earlier run.

## 2.0.80 · 2026-11-05 · Feature update

Invardia now sees at once if run reports from your install fall behind.

### New features

- **Report backlog visible to Invardia** - Your install's regular health report now tells Invardia how many run reports are still waiting and how old the oldest is, so a delay is spotted quickly.

### Fixes

None in this version.

## 2.0.79 · 2026-11-05 · Feature update

Busy installs no longer fall behind in reporting their runs to Invardia.

### New features

None in this version.

### Fixes

- **Run reports catch up quickly** - An install with many runs could fall days behind in reporting them to Invardia. It now sends more at a time and clears a backlog within a few reports.
- **Failed runs are reported first** - Failed runs and update runs now reach Invardia first, while each job's runs still arrive in order so nothing is skipped.

## 2.0.78 · 2026-11-05 · Feature update

Saving a monitor now gives clear feedback, so you always know where your change stands.

### New features

None in this version.

### Fixes

- **Notices are always visible** - "Add to monitor..." seemed to do nothing because its answer appeared out of sight. Notices now float at the bottom right, wherever you are on the page.
- **Waiting monitor changes are shown** - A new or changed monitor is applied within 5 minutes. The Monitors list now shows what is still waiting, and keeps following it after a reload.
- **One change never overwrites another** - "Add to monitor..." now shows monitors that are saved but not yet applied, and waits until a pending change is done before changing that monitor again.

## 2.0.77 · 2026-11-05 · Feature update

Invardia can now see the state of a private install's update build resources.

### New features

- **Private install build state reported** - An install on a private network now tells Invardia the state of the resources it uses to build updates. Other installs send nothing for this.

### Fixes

- **Smaller fixes: zero counts reported correctly** - A count of zero in the health report to Invardia is no longer dropped as empty.

## 2.0.76 · 2026-11-05 · Feature update

Automatic updates work again and wait safely for running jobs before they install.

**Action needed:** If your install is on 2.0.74 or 2.0.75, run the install once to get this release; later updates install by themselves.

### New features

None in this version.

### Fixes

- **Automatic updates install again** - In 2.0.74 and 2.0.75 the update stopped safely before installing anything. It now waits for running jobs and then installs.
- **Only this product's jobs are waited for** - The update waits only for Entra Policy Suite's own jobs, never for another product's job in the same place.

## 2.0.75 · 2026-11-05 · Feature update

Private installs only run their update build resources while building, which keeps cost down.

### New features

- **Build resources run only when needed** - On a private network install, the resources that build updates now start only for a build and stop afterwards, even when the build fails.

### Fixes

- **Do not install this release** - This release was replaced by 2.0.76, because its update stops before installing anything. Use 2.0.76 or later.

## 2.0.74 · 2026-11-05 · Feature update

Updates now install only between runs, so a running job is never disturbed.

### New features

- **Updates wait for running jobs** - When an update is due, new jobs wait and the update installs only after running jobs finish. If they take over 45 minutes, it tries again the next night.

### Fixes

- **Do not install this release** - This release was replaced by 2.0.76, because its update stops before installing anything. Use 2.0.76 or later.

## 2.0.73 · 2026-11-05 · Feature update

Invardia can now confirm the support access your install actually applies.

### New features

- **Support access confirmed to Invardia** - Your install's health report now tells Invardia the support access level in place and until when any admin access lasts, as checked by the install itself.

### Fixes

None in this version.

## 2.0.72 · 2026-11-05 · Feature update

Smaller fixes and improvements.

### New features

None in this version.

### Fixes

- **Updated sign-in page wording** - The web app's sign-in page has updated wording. It works exactly as before.

## 2.0.71 · 2026-11-05 · Feature update

Smaller fixes and improvements.

### New features

None in this version.

### Fixes

- **Updated update-check wording** - The check that verifies updates now uses the newest wording. It checks the same things as before.

## 2.0.70 · 2026-11-04 · Feature update

You get a fuller record of who did what, and only verified releases can be installed.

### New features

- **A fuller audit trail** - Audit now also records sign-ins to the web app, who viewed the Identity report and sign-in details, alarm downloads, database setup runs and every installed update.
- **Only verified releases are installed** - The installer checks every release before it runs anything.

### Fixes

None in this version.

## 2.0.69 · 2026-11-04 · Feature update

Moving from version 1 is now done safely in the web app, with a preview before anything changes.

### New features

- **Import v1 data in the web app** - SuperAdmins can upload version 1 files on the new Import v1 page. You first see what would be added or changed, then import; rules made in the app are never touched.
- **No special database rights needed** - Importing version 1 data no longer needs database rights. Every import is recorded in the change history and Audit.
- **Simpler, consistent install options** - The install now names your Invardia Support app and its starting support level the same way as other Invardia products, and can resume an interrupted install.

### Fixes

None in this version.

## 2.0.68 · 2026-11-04 · Feature update

Setting up the external tamper alarm no longer needs database rights.

**Action needed:** After you change break-glass accounts, watched tags or known writers, download a fresh file on the Tamper page and set up the alarm again.

### New features

- **Download the alarm inputs on Tamper** - Admins and SuperAdmins can download one file from the Tamper page with everything the external Azure Monitor alarm needs. The alarm setup now builds from that file.

### Fixes

None in this version.

## 2.0.67 · 2026-11-04 · Feature update

Adding or removing a hybrid worker no longer needs database rights.

### New features

- **Hybrid worker access without database rights** - Giving or removing a Hybrid worker's access now runs inside your install and is checked afterwards. You only need the right to start a job in the install.

### Fixes

None in this version.

## 2.0.66 · 2026-11-04 · Feature update

Setting up alert mail no longer needs database rights.

### New features

- **Mail settings without database rights** - Mail settings are now stored by your install itself, which checks every value and records the change in Audit. You only need the right to start a job in the install.

### Fixes

None in this version.

## 2.0.65 · 2026-11-04 · Feature update

A private install's Key Vault now stays private, even after it is recovered.

### New features

- **Key Vault kept private automatically** - On a private network install, every update run checks that the Key Vault is still private and restores it if needed. Public installs are not changed.

### Fixes

None in this version.

## 2.0.64 · 2026-11-04 · Feature update

Every change to support access is now recorded, and naming the first SuperAdmin needs no database rights.

### New features

- **Name a SuperAdmin without database rights** - When an install has no SuperAdmin, you can now name one without database rights. Admins and Readers are still given on the Access page.

### Fixes

- **Support access changes are now audited** - Every change to Invardia's support access, and every refused support session, is now recorded in Audit.

## 2.0.63 · 2026-11-04 · Feature update

You decide in the Invardia portal how much access Invardia support has, and your install enforces it.

**Action needed:** Run the install once to add this feature.

### New features

- **Support access follows your portal setting** - Your install applies the support level you set in the Invardia customer portal: none, read only, or extra access only during an open support session, for at most 8 hours.
- **Support access is checked and recorded** - Every change is checked and recorded in Audit, and the product itself cannot raise or lower the level. If Invardia is unreachable, your last setting keeps applying.

### Fixes

None in this version.

## 2.0.62 · 2026-11-04 · Feature update

Invardia support can only work within the access your organization agreed to in the Invardia portal.

### New features

- **Support consent from the Invardia portal** - Your install keeps the support level you set in the Invardia customer portal. A support session beyond that level is refused and recorded in Audit.

### Fixes

- **Environment name read correctly** - Your install now reads its environment name from Invardia without being refused.

## 2.0.61 · 2026-11-04 · Feature update

Invardia can now see that your install's database setup and automatic updates are ready.

### New features

- **Two more setup steps reported** - Your install now tells Invardia whether its database is set up and whether automatic updates are ready, based on real records.
- **Fewer rights needed to install** - Recording the sign-in page version no longer needs database rights from the person who installs.

### Fixes

None in this version.

## 2.0.60 · 2026-11-04 · Feature update

Approved releases now install themselves overnight once you have run the install with this release, verified and checked.

**Action needed:** Run the install once with this release to switch on automatic installs; until then updates are only checked.

### New features

- **Approved updates install automatically** - Each night your install now installs a release Invardia approved for you, after verifying it. If any step fails, nothing changes and it tries again the next night.
- **Updates use limited, separate rights** - The update runs with its own rights, limited to your install only, and each step is reported to Invardia as it happens.

### Fixes

- **Database setup works for more installers** - An installer without directory read rights no longer falls back to the old database setup.

## 2.0.59 · 2026-11-04 · Feature update

Installing no longer needs database admin rights, and gives each part only the access it needs.

### New features

- **Install without database admin rights** - Your install now sets up its own database, with the least access for each part and you as the first SuperAdmin. The person who installs needs no database rights.
- **No temporary firewall opening** - The install no longer opens the database to the installer's machine, and a private install needs no machine inside your network for this step.
- **Existing installs keep their setup** - An existing install keeps its database admin. The installer tells you if it continues the old way.

### Fixes

None in this version.

## 2.0.58 · 2026-11-04 · Feature update

Invardia now sees long-running jobs clearly, and health reports arrive even when one part is refused.

### New features

- **Long runs reported to Invardia** - While a job runs, Invardia sees which job, since when, and how its length compares with normal.
- **Health reports always arrive** - If Invardia refuses one part of a health report, the rest is sent again without it.

### Fixes

- **Small databases are now enlarged** - 2.0.57 did not enlarge an existing smallest-size database. Running the install now does.

## 2.0.57 · 2026-11-04 · Feature update

Your database now starts larger.

### New features

- **A larger database from the start** - New installs start with a larger database. Running the install enlarges an existing small one; a size you chose yourself is left alone.
- **Sign-in page version reported** - Your install now tells Invardia which sign-in page version it runs, with no extra rights needed.

### Fixes

None in this version.

## 2.0.56 · 2026-11-04 · Feature update

Older installs now run with one less identity.

### New features

- **One less identity in older installs** - Installs made before 2.0.55 now run their scheduler as the engine, like new installs. Once that works, the old identity and its access are removed and checked.

### Fixes

None in this version.

## 2.0.55 · 2026-11-04 · Feature update

New installs use standard names, and private installs behind a firewall reply to your network correctly.

### New features

- **Standard names for new installs** - New installs use standard Azure names and fewer identities. Existing installs keep every name they have, and the setup tools still find them.
- **Private installs work behind a firewall** - A private install behind a central firewall can now route replies back to your network. Without this, connections from your network would time out.

### Fixes

None in this version.

## 2.0.54 · 2026-11-04 · Feature update

The install now pauses and tells you what it needs, instead of failing.

### New features

- **The install waits instead of failing** - When the install needs something from you first, such as DNS records, it shows waiting and the reason. Run the same command again and it continues there.
- **Network team tasks listed, not blocking** - When your sign-in cannot change your central network, a private install warns you and lists it as a task for your network team instead of stopping.

### Fixes

- **Smaller fixes for private installs** - Network links are checked before the install goes on, parts left broken by an earlier run are made again, and two messages no longer suggest removing shared items.

## 2.0.53 · 2026-11-04 · Feature update

Private installs keep building updates now that Azure creates new networks without internet access.

### New features

- **Private installs keep internet access for builds** - The network the install creates now allows the outbound access its update builds need. If you bring your own network without it, the install tells you what to add first.

### Fixes

None in this version.

## 2.0.52 · 2026-11-04 · Feature update

Entra Policy Suite now holds Exchange rights only when a feature you use needs them.

### New features

- **Exchange rights only when needed** - Exchange Online rights are granted only while user tagging, the Identity report or a mailbox rule is on. Running the install removes them when none is on.
- **Clearer Exchange setup step** - The Exchange setup step now says whether it is needed and how to grant or remove it.

### Fixes

None in this version.

## 2.0.51 · 2026-11-04 · Feature update

Invardia now receives your security findings by default, so serious issues get attention faster.

### New features

- **Security findings sent to Invardia** - Findings such as outside tag changes, Conditional Access drift, deleted policies or a silent Hybrid worker now go to Invardia by default. A SuperAdmin can switch it off in Settings.

### Fixes

None in this version.

## 2.0.50 · 2026-11-04 · Feature update

The install no longer stops right after renaming its identities.

### New features

None in this version.

### Fixes

- **Install waits for renamed identities** - Right after a rename, Microsoft can briefly show the old name. The install now waits up to two minutes instead of stopping.

## 2.0.49 · 2026-11-04 · Feature update

The suite's sign-in app and admin group now carry clear, standard names.

### New features

- **Standard name for the suite's app** - The suite's app in Microsoft Entra is now named Entra Policy Suite. Your next install run renames an older one in place, so nobody loses access.
- **Database admin group gets the standard name** - An admin group still named after the old product name is renamed in place. A group you named yourself keeps its name, and the install lists every rename.

### Fixes

None in this version.

## 2.0.48 · 2026-11-04 · Feature update

The nightly update check now finds and reports new versions.

### New features

None in this version.

### Fixes

- **Update check now reports new versions** - The nightly update check now asks Invardia whether an update is wanted and reports a new version, as intended. Before, it never did.

## 2.0.47 · 2026-11-04 · Feature update

You can now see why the update check did or did not ask about an update.

### New features

- **Update check explains what it did** - The update check's run log now always says whether it asked Invardia about updating now, and why not when it did not.

### Fixes

None in this version.

## 2.0.46 · 2026-11-04 · Feature update

You now see each night which approved version your install would update to.

### New features

- **Nightly check for approved updates** - Every night the suite asks Invardia which version is approved for your install and records what it would install. It installs nothing yet, and a setting switches it off.

### Fixes

None in this version.

## 2.0.45 · 2026-11-04 · Feature update

The product name is now consistent in the remaining texts.

### New features

- **Product name in the remaining places** - The installer's closing line, a few messages, the security review pack and the reference documentation now also say Entra Policy Suite.

### Fixes

None in this version.

## 2.0.44 · 2026-11-04 · Feature update

The product has one clear name everywhere you read it, with nothing renamed in Azure.

### New features

- **Entra Policy Suite name used everywhere** - The web app title, mails, alerts, help and documentation now say Entra Policy Suite. Your Azure resources keep their names, so an existing install updates in place.

### Fixes

None in this version.

## 2.0.43 · 2026-11-03 · Feature update

Smaller fixes and improvements.

### New features

None in this version.

### Fixes

- **Consistent spelling on the analyzer page** - The CA Policy Analyzer product page now uses US spelling, like the rest of the documentation.

## 2.0.42 · 2026-11-03 · Feature update

Mails now take you straight to the right page, and installs are easier to manage.

### New features

- **Mails open the right page in one click** - Every mail now has the product header, one button that opens the page it is about, and a link to the web app. All mails use the same subject format.
- **Grant or remove engine permissions after install** - A new script gives the engine a permission it is missing, or takes one away. Only the suite's own permissions can be asked for, you can preview the plan, and every change is checked.
- **Standard tags on the install's resource group** - The install now tags its resource group with product, ring, owner, purpose and more. Tags you set yourself are kept on a re-run.
- **Choose your install's update ring** - You can now set the update ring an install belongs to when you install it. It is reported to Invardia.

### Fixes

None in this version.

## 2.0.41 · 2026-11-03 · Feature update

Private network installs can now be re-run and resumed without stopping.

### New features

None in this version.

### Fixes

- **Re-installing a private install works again** - Re-installing a private network install into the same resource group no longer stops when it creates its Key Vault key.
- **Resumed installs get past the web app** - An install resumed from an early step no longer stops when it reaches the web app.

## 2.0.40 · 2026-11-03 · Feature update

Private network installs complete, and region problems are caught before anything is created.

### New features

- **Region check catches more problems up front** - The region check now also works on a fresh install and tests with the same settings as the real install, so it no longer stops installs your policies allow.

### Fixes

- **Private network install creates its key** - A private network install no longer stops when it creates its Key Vault key. The vault stays closed to the public internet.
- **Web sign-in step waits for Microsoft Entra** - The web sign-in step now waits for the new app to appear in Microsoft Entra before it gives consent, instead of failing once.

## 2.0.39 · 2026-11-03 · Feature update

The install now explains clearly when an Azure Policy blocks the region check.

### New features

- **Region check names a blocking Azure Policy** - When an Azure Policy in your subscription blocks the region check, the install now says so in plain words, names the policy and continues.

### Fixes

None in this version.

## 2.0.38 · 2026-11-03 · Feature update

Installs no longer fail halfway because of a blocked region or a private endpoint.

### New features

- **Region checked before anything is created** - Before it creates anything, the install checks that Azure accepts new resources in your chosen region. If not, it stops cleanly and names regions that work.

### Fixes

- **Private network install passes its endpoints** - A private network install no longer stops at its first private endpoint.

## 2.0.37 · 2026-11-03 · Feature update

Security reviewers get an up-to-date pack with every release.

### New features

- **Security pack with every release** - Reviewers now get a security pack with each release: architecture, identities, every permission and why, data, vendor access, hardening and more. It always matches the version you run.

### Fixes

- **Documentation describes policy stage moves correctly** - The documentation now says the suite can make one change to a Conditional Access policy: a SuperAdmin moves it to another stage after approval. The permission for it is listed.
- **Smaller fixes: outdated install description removed** - The install description no longer mentions a custom role that newer installs do not create.

## 2.0.36 · 2026-11-03 · Feature update

You can move a Conditional Access policy straight to the stage you want.

### New features

- **Move a policy to any stage** - A SuperAdmin can now move an adopted Conditional Access policy straight to any stage, up or down, or disable it. A move that skips stages says so.
- **Your Invardia environment name shown everywhere** - The page header, alert mails and reports to Invardia now use the environment name Invardia keeps for your install. The Environment name setting is the fallback.

### Fixes

- **Move dialog shows real users and groups** - The move dialog now lists the users and groups the policy covers, and no longer shows unchanged ones as a change.

## 2.0.35 · 2026-11-03 · Feature update

Installs catch missing network setup up front, and the install command is shorter.

### New features

- **Private install checks everything before starting** - A private network install now checks your networks and DNS zones first. Anything missing is listed in plain words, and nothing is created until you fix it.
- **Shorter install command** - The install command now needs only your tenant and subscription. The region is West Europe unless you choose another.
- **Support scripts come with a full guide** - The support scripts on invardia.com come with a guide: the install commands and every script with its documentation page and checksum.

### Fixes

None in this version.

## 2.0.34 · 2026-11-03 · Feature update

Setup scripts sign in reliably, and Invardia can spot slow jobs sooner.

### New features

- **Invardia sees addresses and job durations** - For installs that report to Invardia, the status report now includes the web app's addresses and how long a running job has taken compared with usual.
- **Every admin script on invardia.com** - Every script an admin runs is now available on invardia.com as one self-contained file, checked against the release before it runs.

### Fixes

- **Setup scripts sign in fresh each time** - The mail, web access and alert setup scripts now sign in again on a second run, instead of reusing an expired sign-in or one for another tenant.

## 2.0.33 · 2026-11-03 · Feature update

Every Conditional Access policy now shows its persona, and moving from v1 is explained step by step.

### New features

- **Every policy shows its persona** - A Conditional Access policy now shows a persona even when none of your managed personas takes it, taken from its template or its name. Your managed personas still come first.
- **Template library corrects persona names** - Template library 2.0-v1.1 corrects persona spelling slips in 29 templates. Conditional Access > Template updates shows each change, old against new, for you to adopt.
- **Template personas are marked** - In Manage personas, personas you do not manage yet are marked as coming from the template. Editing one makes it yours.
- **Get started explains moving from v1** - Get started now opens with how to bring your v1 setup over: tagging rules in the browser, or everything with the import script, step by step.
- **Simpler analyzer form and rules list** - The CA Policy Analyzer now reads long sign-in periods a day at a time by itself. Tagging Rules shows one run-order number per rule.

### Fixes

None in this version.

## 2.0.32 · 2026-11-03 · Feature update

The new menus now open as intended.

### New features

None in this version.

### Fixes

- **Menus now open properly** - The six menus added in the previous version stayed hidden under the menu bar. They now fold out when you click or point at them.

## 2.0.31 · 2026-11-03 · Feature update

Finding the right page is quicker with six grouped menus.

### New features

- **Six clear menus instead of sixteen tabs** - Pages are grouped in six menus: Overview, Tagging, Conditional Access, Identity report, Jobs & runs and Administration. Each page has one line on what it is for.
- **Easier-to-read product name in the header** - The full name next to EPS in the header is now light and easy to read.

### Fixes

None in this version.

## 2.0.30 · 2026-11-03 · Feature update

You can now track who follows up on each account in the Identity report, and how far they got.

### New features

- **Track follow-up actions per user** - Each user in the Identity report now has Action, Status, Who and Notes fields. They are kept across report runs and can be filtered, sorted and exported.
- **Set follow-up for many users at once** - Tick users, or take everyone a filtered view shows, and set the fields on all of them at once. Fields you leave alone stay unchanged.
- **Follow-up is a record only** - Setting the fields needs Admin and is audited. Nothing in Microsoft Entra or Active Directory changes.

### Fixes

None in this version.

## 2.0.29 · 2026-11-03 · Feature update

Alerts reach Invardia again, and Tagging Rules is easier to scan.

### New features

- **Tagging Rules easier to scan** - Rule groups start collapsed, and a search opens what it finds. The value column now says Tag Value, and Matched explains how many accounts a rule matched last run.
- **EPS in the header** - The header now shows EPS, with Entra Policy Suite in smaller letters.

### Fixes

- **Alerts to Invardia are delivered again** - For installs that report to Invardia, alerts were refused and the reporting job showed partly failed. Alerts now arrive.
- **Smaller fixes: clearer Get started text** - The mail sender step on Get started no longer reads like a command.

## 2.0.28 · 2026-11-03 · Feature update

You can see at a glance what your tenant still needs before the suite works fully.

### New features

- **Get started shows what is missing** - A new Get started page lists the 13 things the suite needs, such as permissions, break-glass accounts, groups and named locations. Check now reads your tenant, changes nothing, and marks each ready or missing.
- **Manage break-glass accounts on the page** - A SuperAdmin can now add and change the break-glass accounts list on Get started. It changes the suite's list only, never your tenant.
- **Invardia sees whether setup is complete** - For installs that report to Invardia, the status report now says whether every one-time setup step is in place, checked fresh each time.

### Fixes

None in this version.

## 2.0.27 · 2026-11-03 · Feature update

You can roll a Conditional Access policy out step by step, with a preview and safety checks.

**Action needed:** Run the install again after this update, so the engine gets the permission the stage buttons need.

### New features

- **Move policies through stages with buttons** - A SuperAdmin can now move an adopted Conditional Access policy one stage at a time, from off through pilots to production, or back. Each move first shows exactly what changes.
- **Safe moves, checked and recorded** - A move that enforces a policy needs your confirmation. The suite checks the policy first, refuses unsafe moves, keeps break-glass accounts excluded, and records every move in the policy's history.
- **Nothing changes a policy by itself** - No schedule, job, monitor or template update ever changes a Conditional Access policy. Only a move you approve does.

### Fixes

None in this version.

## 2.0.26 · 2026-11-03 · Feature update

New template versions never change your policies without your review.

### New features

- **Template updates you review first** - A new Template updates tab lists what a newer template library adds, changes or removes. Changed templates show before and after, and how your policies differ.
- **Apply or skip persona changes** - Persona changes from the library can be applied to your personas or skipped. Either way they are not offered again.
- **Your policies never change by themselves** - Taking a template change only marks it as seen; your policies stay as they are. Every take needs Admin and a reason, and is audited.

### Fixes

None in this version.

## 2.0.25 · 2026-11-02 · Feature update

You decide exactly which policies each persona and monitor covers.

### New features

- **Leave any policy out of a persona** - In Manage personas, untick a policy to keep it out of that persona, and tick it again to take it back.
- **Remove any policy from a monitor** - Remove from monitor now works for every policy, and the confirmation says what happens to each. Add to monitor takes a left-out policy back.
- **Persona column shows your personas** - On the Conditional Access page, the Persona column lists every persona that takes a policy, and filtering finds policies that are in several.
- **Personas are fully yours** - The built-in personas are only a starting list, made once from your policies. After that you can change or delete any of them.

### Fixes

None in this version.

## 2.0.24 · 2026-11-02 · Feature update

Monitoring policies is simpler with one form and personas you manage yourself.

### New features

- **One simple CA Policy Analyzer form** - Pick a new or existing monitor, choose policies and a sign-in period, then analyze now or save it as a monitor. Less common options sit under More options.
- **Manage your own personas** - Create, rename and delete personas, and add policies or name rules to them. A policy can be in several personas or none, and monitors follow a rename.
- **Add policies to monitors from Conditional Access** - Each policy shows the monitors it is in. On the Conditional Access page, select policies and add them to or remove them from a monitor.

### Fixes

- **Persona groups sort as intended** - Global comes first, then the personas A to Z, then policies without a persona.

## 2.0.23 · 2026-11-02 · Feature update

Bulk changes finish faster, and pages make full use of your screen.

### New features

- **Bulk changes apply in one go** - Adopting many Conditional Access policies at once is now applied in one engine check, instead of one per check.
- **Status bar says what really happens** - The bar at the top shows when changes are picked up and how many are applied or waiting. A second click no longer sends a change twice.
- **Pages use the full window width** - Text, settings, tables and search use the full width of your screen, on laptops and desktops alike.

### Fixes

None in this version.

## 2.0.22 · 2026-11-02 · Feature update

Long tagging rules are now easy to read and edit.

### New features

- **Tagging rules are easier to read** - Creating, editing, duplicating or restoring a rule in Tagging Rules now opens a wide dialog. Long tag types, values and notes are readable, and each condition explains itself.

### Fixes

None in this version.

## 2.0.21 · 2026-11-02 · Feature update

You can now run the suite with no public exposure, inside your own network.

### New features

- **Install inside your own private network** - You can now install the suite inside your own virtual network, with no public address for the web app or its data. Sign-in still goes through Microsoft Entra.
- **Network checks and a clear hand-off** - The install checks name resolution first, prints exactly what your network team must set up, and resumes where it stopped. A final check proves everything works from inside the network.
- **Move an existing install to private** - An existing public install moves to the private network with the same command, and you can preview the plan first.

### Fixes

None in this version.

## 2.0.20 · 2026-11-02 · Feature update

Entra Policy Suite now runs in your own Azure, with a web app your admins sign in to.

### New features

- **Install in two lines** - Install from PowerShell 7 or Azure Cloud Shell with a browser sign-in and no add-ons. You can preview the plan, a stopped install resumes, and every feature starts switched off.
- **User and device tagging with preview** - Tag users and devices with rules, preview every run before it applies, and import your v1 rule files. Tamper alerts you to tag changes the suite did not make.
- **Conditional Access templates and review** - Compare your policies with the template library, adopt or release them, and export documentation. The suite never writes a Conditional Access policy.
- **CA Policy Analyzer and Identity report** - The analyzer groups policies by persona and monitors them, with alerts per persona. The Identity report shows gaps and downloads as a workbook.
- **Hybrid worker, roles and audit** - A hybrid worker handles users synced from on-premises AD. SuperAdmin, Admin and Reader roles control access, and every change is audited.

### Fixes

None in this version.
