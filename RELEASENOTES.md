# Entra Policy Suite 2.0 - release notes

v1 (the scripts) stays on the `v1` branch with its releases v1.0.1 and v1.0.2.

## 2.1.162 - Move to EPS-assigned groups under Conditional Access and Intune, Group pairs, and a sign-in watch every 5 minutes
- In short: Conditional Access and Intune each get their own page that moves policies and Intune objects from Entra dynamic groups to their EPS-assigned groups, a few at a time and only when both groups hold exactly the same people; Groups > Group pairs shows every old group next to its EPS-assigned group at any size; the members of a group are one click away everywhere; and a new watch reads the sign-in logs every 5 minutes and tells you when people start to have problems after a change. Nothing in your tenant changes until you press a button.

### Move to EPS-assigned groups (Conditional Access)
- New: Conditional Access > Move to EPS-assigned groups lists every policy that still uses an Entra dynamic group, with the group it uses now and its EPS-assigned group after the move. A lamp per pair says whether both hold exactly the same people.
- New: select 1 to 10 policies and move them. Each policy is compared again just before it moves, moved, read back and stored before the next one; any difference stops the run, and each row says how far it is.
- New: Roll back per policy or for the last run, while the old group exists.
- Changed: a policy moves only to the EPS-assigned group of the same definition, never to a wider or narrower group.
- Changed: the Conditional Access manager moves policies; a SuperAdmin is no longer needed for this.

### Move to EPS-assigned groups (Intune)
- New: Intune > Move to EPS-assigned groups does the same for Intune objects: one change per object for all its groups, with its filters and intents kept, read back, and Roll back.
- New: the Intune manager moves Intune objects. When Entra Policy Suite does not hold the Intune write right yet, the same window shows the command that gives it.
- New: assigning or removing a group on more than 10 Intune objects runs as the same kind of run, one object at a time.
- Changed: the switch window on the Groups page is gone for both areas. The Groups page links to the two move pages.

### Group pairs and members
- New: Groups > Group pairs shows each Entra dynamic group next to its EPS-assigned group: the members of each, who is only in one of them, who was added by hand, and which policies use them. It filters, sorts and exports to Excel, at any size.
- New: people added by hand can be accepted until a date; after that date the pair shows the difference again.
- New: after a move, the old group is still compared with its EPS-assigned group for 14 days (a setting) or until you end it. A difference turns the pair amber and sends one alert.
- New: wherever a group is shown, one click shows its members, and two groups can be shown side by side with why each person is in them.
- Changed: groups over 5,000 members are now read whole for the groups Entra Policy Suite manages or a policy uses.

### Watch sign-ins
- New: every 5 minutes Entra Policy Suite reads the new sign-ins and device compliance and tells you when the same person fails again and again, a service account fails, one policy suddenly blocks many people, or a device falls out of compliance.
- New: who is told is set for Conditional Access and Intune, and can be set per persona.
- New: Watch it on a policy you change: the 15 minutes after the change are compared with the hour before, and you are told within one run.
- Changed: the daily Conditional Access analysis uses these sign-ins when it has the whole day, and shows how old the sign-ins are.

### Intune baseline
- Changed: the optional [INV] Intune baseline is updated to version 2 (32 policies: 19 core, 13 optional): stronger Defender, BitLocker and attack surface reduction settings, cloud Kerberos trust, and two new optional policies (Tamper Protection and Endpoint Analytics). Only policies you deploy change in your tenant.

## 2.1.161 - Moves that tell the truth, one click for passkey strengths and accounts, tags in their groups at once
- In short: the window that moves policies to the new groups says only what it read back, never moves the rest in one click and moves a policy only when both groups hold exactly the same people; Create it for a passkey strength works in one click; Disable account does what it says; a new tag puts a person or device in its groups within seconds; the Templates page sorts and filters what is pending.

### Moving policies to the new groups
- Fixed: after Microsoft answered a change with a server error, the window said "Not changed" although Microsoft had made it. The policy is now read back first, and the window says what is really there.
- Fixed: a policy already on its new groups showed "Needs a look" and "cannot move yet". It now shows Moved.
- Fixed: the count of moved policies counted some twice ("90 of 181"). It now counts the policies that were planned.
- Changed: "Move the other ... now" is gone. After the first policy you move only the ones you select, at most 10 at a time.
- Changed: a policy moves only when its old group and its new group hold exactly the same people. When the members are not known, it says so and does not move.
- Changed: each policy is read back and stored before the next one moves, so every page shows the new state at once.

### Passkey strengths
- Fixed: three passkey strength names were longer than Microsoft allows (30 characters), so they could never be created. They are now Passkey device-bound & TAP, Break-glass TAP only and Break-glass Authenticator.
- Changed: Create it finishes in the same window, in one click, and shows Created with the read-back.
- Fixed: Run it now on such a change called the wrong function.
- Fixed: the page under Conditional Access stopped with "forEach is not a function" after a change with one result.
- Changed: the page is now called Authentication methods, and Move to passkeys is its first card, with its state. Home shows it while a move is open.

### Exposure Clean-up
- Changed: Disable account disables the selected accounts at once, with every check as before, and shows Disabled for each. Ask for sign-off and Keep stay; Approve alone is gone.
- Fixed: Ask for sign-off on a kind of account that nobody signs off failed with "The app could not do this just now". It now says that nobody signs off these accounts and where to choose who.

### Tags and groups
- Changed: a new tag puts the person or device in its groups within seconds, and a saved tag rule starts at once. The run shows what started it and how long each step took.
- Fixed: a Microsoft agent account (for example Security Copilot) cannot carry tags. Such an account is now left out with its own message, and the run no longer ends as partly failed.

### Templates
- New: a Status column (Update available, New - not in your tenant, Needs an input, Recommended to retire, In the tenant), sorted with what is pending first. Every column filters on the words it shows.
- New: Deploy new policies and Review updates.

## 2.1.160 - Help for a lost phone, passkey waves that cannot leave anyone without MFA, and a Groups page that opens at once
- In short: Move to passkeys (Pro) plans the move of your users from MFA to passkeys, Exposure Clean-up shows which accounts are a risk and (Pro) has them signed off and disabled, one click takes a person who lost the phone back to MFA, the MFA policy stays on for everybody, the registration waves say when something stops them, the Groups page and the switch window open at once, every change says how it really ended, and the identity report says "not known" where it cannot know. You do not have to do anything. Nothing in your tenant changes until you press a button.

### The Groups page and the switch window
- Changed: the Groups page opens at once. It shows the groups as Entra Policy Suite last read them, with "As of <time>" above them, and the newest numbers take their place when they are read. After a change of your own, the page waits for numbers that include it.
- Changed: the list in the window that moves the policies to the new groups also stands at once, with its time. Before a policy is moved, its plan is made again; if the policy is no longer as it was in the list, it is not moved and the page says so.
- New: when a switch stopped half way, the Groups page says how many policies or Intune objects still use the other groups, with two buttons: go on with the switch, or go back. Nothing changes when you open either one; you see each one first.
- Fixed: the engine's check could be stopped because it ran out of memory while it worked out the numbers of the groups for Get Started on Home. Get Started now takes them from the stored Groups page, so they are the numbers the Groups page shows. The 5-minute check never works them out: until a Groups page of the new version is stored (at the end of the update, or after the next hourly run that reads the groups), Get Started says only how many groups there are.

### How a change ended
- Changed: the Changes box and the request lists under Operations end every change in one of three ways: Done, Partly done, or Accepted, not shown yet (when Microsoft took the change but does not show it yet). A change that did not happen says Failed. The ending comes from how the change ended, not from the words of its result, so a long result can no longer turn it into another ending.
- The window that moves policies counts its results the same way: moved, accepted but not shown yet, not certain, accepted but different, prepared, and not moved.

### The identity report
- Fixed: an account the registration report of Microsoft Entra does not know was counted as an account without a sign-in method. It is now in no such list. Each view that lists people without a method says how many accounts are not known, with a way to see them.
- New: admins whose sign-in methods are not known have a list of their own, and Home names them on a line of its own. Home never says "All healthy" while that list has anybody in it.
- Fixed: "No sign-in for 90 days" and "no sign-in for a year" now hold every kind of account, also admins, service accounts and shared device accounts. "No sign-in" means that nobody even tried. Guests, mailbox accounts and break-glass accounts are left out, and the page says so.
- Changed: the sign-in dates are named for what they are. Microsoft Entra keeps the last attempt to sign in, also a failed one, and the last successful sign-in since December 2023. The report shows both, and the last sign-in in AD.
- Fixed: the licence rules judge developers as the users they are, and non-managed users by every form of their tag. A shared mailbox shows why it counts as one. A passkey counts for a level only when it is the kind that level asks for.
- Fixed: service accounts and break-glass accounts are recognised by their Classification tag only, never by a word in a name. An account without the tag is listed and says so. The same goes for the stale accounts list (Pro).
- Changed: in the lists of service accounts and shared device users by location, a sign-in counts as trusted when any of its named locations is trusted.
- Fixed: when a rule of a list changes, the list can get longer or shorter without anything new in your tenant. The page then shows no change number for that list, and a mail "when its rows change" starts again from the new list without sending a mail.

### The database
- The update adds four steps. Step 63: one new column that keeps how a request ended, and one new table for the stored Groups page and switch list. Step 64: new columns that may be empty and new tables for very large tenants; they stay empty while that is switched off. Step 65: one new table for the plan of Move to passkeys. Step 66: new tables for Exposure Clean-up: who signs off, each account sent for a decision, the answers, the comments, and the facts of the newest identity report run. Nothing is changed or removed. A step back to 2.1.159 works with all four.
- Ready for very large tenants, switched off: Entra Policy Suite can keep the passkey state of each person and the people of the registration groups in the database instead of in memory, and split a very large change into parts. It stays off in this version; nothing changes for you.

### Move to passkeys (Pro)
- New: on Conditional Access > Registration > Move to passkeys, an Admin makes a plan in five steps for one group: how many calls a day your helpdesk can take, the days off, the order and how long. Entra Policy Suite works out the waves and their dates, and shows the progress.
- People who have only text message or voice codes for sign-in are asked first, because Microsoft ends those codes.
- Each wave is a registration wave that a SuperAdmin starts and ends. A person is moved as soon as the new passkey works. Nothing in your tenant changes without a click.
- Move to passkeys comes with the Pro license. The registration waves, Back to MFA and the Temporary Access Passes stay in Community.

### Exposure Clean-up
- New: Exposure Clean-up in the top menu shows, per persona (people, guests, admins, service accounts, shared device accounts and shared mailboxes), the facts of each account in plain words, such as "Has not signed in for 214 days", with a recommendation and how sure it is. Export CSV, Export Excel and Mail this. The facts are in Community.
- After the update, the page shows "The facts are worked out at the end of the next identity report run" until that run has finished.
- Break-glass accounts and accounts created less than 30 days ago are never proposed. An account with no sign-in data is "not enough data", never unused.
- Pro: the sign-off. An Admin sets per persona who signs off: an Admin alone, in a row, or side by side. A signer answers Yes, close it, No, keep it, or Ask me later; a comment is welcome, never required. One "keep" keeps the account.
- Pro: Disable, by a SuperAdmin after a preview. Each account is checked again in Microsoft Entra, disabled, read back and recorded. An account that signed in after the sign-off is not disabled. An account synced from AD is closed in AD. Enable again opens it.
- Pro: Delete has its own button and can be used only 30 days after the disable (service accounts: 90 days). A deleted account can be restored in Microsoft Entra (Deleted users) for 30 days; Entra Policy Suite never removes it from there.
- Pro: a report per persona and period, who signed what with the facts they saw, and the change log, each as CSV, Excel or by mail.
- Disable, enable and delete need the setting "Allow the clean-up to disable approved accounts" (Settings > Pro: stale identities). It is off until you turn it on.

### Mails that say what is true
- Fixed: an update that waited and then stopped could be mailed as "Resolved". It now stays the same problem and is never marked "Resolved"; a new mail goes out only when it becomes critical. A problem that is no longer reported, but was not seen solved, says "No longer reported", never "Resolved".
- Changed: when Microsoft slows Entra Policy Suite down or does not answer, the run ends with a warning that says it tries again by itself. It is not a failed job.
- Changed: a run that was stopped from outside, most often because memory ran out, is named as that in the mail and on the run, once per job and step.
- Fixed: the tamper mail goes out after the automatic restore and says how it ended: put back, accepted, or still being put back.
- Fixed: a mail says that Invardia support knows about a problem only when that is so. When the support link is switched off, Invardia is told once, with the time it was switched off.
- Fixed: the setup steps are reported to Invardia in the form Invardia reads, so none is dropped.
- Note: a value put back in Active Directory is written by the hybrid worker. Until it is read back, the mail says that it waits for the directory sync.
- Note: an installation with an install key reports each stage of an update to Invardia. A stage that gets no answer is tried again, a lost stage never stops the update, and the end of an update is sent at the next start when it could not be sent before.

### Somebody lost the phone or the passkey
- New: on Conditional Access > Registration, a SuperAdmin picks the person (or types the sign-in name) and presses Back to MFA. The person leaves the registration-based groups at once, so the passkey policy no longer covers them, and they sign in with MFA again. Microsoft can need some minutes.
- The person comes back under the passkey policy only after registering a NEW passkey. The old passkey of the lost phone is still listed in Microsoft Entra, but it no longer counts.
- If the person cannot sign in with MFA either, the next step is a Temporary Access Pass, usable once, for 1 hour. It is prepared in the same box. A pass does not work while the passkey policy still covers the person, so the box asks for Back to MFA first. Before, Entra Policy Suite refused a pass to anybody with a passkey listed, also the old one of a lost phone.
- If the person cannot be taken out of every group, the page says which, and that no pass should be made yet.

### The MFA policy stays on for everybody
- Changed: the MFA templates for users (CA200, CA250, CA300, CA350 and CA800) no longer leave the people with a passkey out. A passkey meets an MFA policy too, so they see no difference, and nobody is left without MFA if the passkey policy is turned off. New template versions: CA200, CA300 and CA350 v1.3, CA250 and CA800 v1.2.
- If your MFA policy was made from the version before, it still leaves those people out. It now shows "differs" from its template. Make it like the template ... shows in its preview that the registration-based group leaves the exclusions, so the people are under MFA again. Nothing changes until you save it.
- The Registration page names an MFA policy that still leaves the people out, and says what to press.

### Registration waves
- Fixed: a registration-based group with more than 5,000 people in its scope was not filled at all, so a person whose passkey was gone stayed under the passkey policy. Now nobody new is put in, the page says so, and whoever no longer uses a passkey is still taken out.
- New: when a wave runs but the registration campaign is off in Microsoft Entra, nobody is asked to register. The page now says so, names who else the campaign would ask, and has one button that prepares the change that turns it on. It waits for your write grant on Pending changes.
- Fixed: a wave's campaign change that Microsoft accepted but did not show yet was taken as not written, and the wave went back to a draft. It now counts as written.
- Fixed: a wave cut at 5,000 people did not say so. It now says that only the first 5,000 are in it, and to make another wave for the rest.
- A registration-based group that itself has more than 5,000 members (for example people added by hand) is not filled by the check; the page says so, and that the group must be made smaller in Microsoft Entra.
- Changed: when a wave starts, its campaign change also puts the break-glass groups into the campaign's exclusions, so break-glass accounts in a group you use are never asked to register. You see it in the change's preview.
- Fixed: the people of an ended wave left the nudge group only if the check ran within 30 minutes after the end. They now leave it at the next check, however late.
- Entra Policy Suite still takes people out of these groups by itself when their passkey is gone or their wave has ended; everything that adds or changes a policy waits for your click.

## 2.1.159 - Calmer pages, faster numbers, and groups renamed without a false stop
- In short: most pages stay on the screen while they are read again, loading and faults are said in plain words, and the check that runs every few minutes always does its most important work first. You do not have to do anything.

### Pages that stay
- Changed: most pages do not disappear any more while they are read again. The new numbers take the place of the old ones when they are there. Filters, sorting and the place you scrolled to stay. If the page cannot be read again, it stays and one line says so. A single part of a page that could not be read says that in its own place.
- The exceptions: Get Started, Set up and Rules, and pages that ask you to set something up first. They are still drawn from the start.
- Changed: when a page takes long, it says in a plain sentence what it is doing, after 10 seconds and after a minute, with Try again. A fault says which page it is and why, without technical codes.
- The Groups page is still slow. At about 300 groups, in our test of the whole app, the first opening right after the app has started took 19 to 25 seconds, and opening it again took 4 to 7 seconds. A faster page comes next.

### Groups
- Fixed: renaming groups could stop and say that it had failed although Microsoft Entra had accepted the new names. Microsoft shows a new name only after some seconds. Entra Policy Suite now waits for it, counts the groups while it works and tells you at the end what is done and what Microsoft does not show yet. Groups that were left in between are settled by the next read.
- Changed: the same wait is used for pausing and resuming a group, its rule, its members, deleting a group, and for changes to sign-in methods and Intune assignments. A change that Microsoft accepted but still shows with the old value is called accepted, not failed and not done. For groups and Intune assignments the next read settles it. For sign-in methods the text says to look in Microsoft Entra after a few minutes. If Microsoft shows something else than what was set, that is said as a failure, with what is there.
- Changed: many groups deleted or changed at once wait for Microsoft together, once, instead of one after the other.
- Fixed: an Autopilot profile is changed one group at a time. When Intune showed a step in between, the change was taken back, and the profile could end without a group.
- Changed: when Intune shows other assignments than the change made, Entra Policy Suite says which, and changes nothing more. Before, it put the earlier assignments back, and that could take away what somebody else had just added.
- Changed: the same for the rule of a pilot group: a rule that somebody else changed meanwhile stays.
- Fixed: a second change of the same Intune object, made before Intune shows the first one, is made on top of the first one. Before, it could take the first one away again. For an Autopilot profile it may ask you to try again in a few minutes.
- Changed: when Intune does not show a change an hour after it was sent, the history says what Intune shows instead. It does not wait for ever.
- Changed: a new break-glass account that Microsoft shows as disabled is said as a failure, not as made.
- Changed: when you leave a user out of the policies until a date and Microsoft does not show the user in the groups yet, the list says so. Entra Policy Suite looks again at its next runs. After an hour the list says what to do.
- Changed: Prepare the switch, the window that moves your policies to the new groups, says that nothing changes when you open it. The line on the Groups page says that everything keeps working. The window shows what can move now, who a policy would no longer reach, and how to go back. When you close it, no other policy is started. What is moved stays moved, and the rest is as it was.

### The check that runs every few minutes
- Changed: the check that runs every 5 minutes does its most important work first and needs less memory. Before, it could stop before its last steps. It works out the numbers for Home only when no other job has done it for an hour; that can still go over its limit. If the check is stopped then, only those numbers wait. The other jobs store the numbers for Home each time they end; with the usual schedules that is at least every 15 minutes or so. Home shows the time the numbers are from. Right after an update it shows the numbers from before the update until the first job has ended.
- Faster: the numbers of the groups in Get Started. They are the same numbers as on the Groups page.
- Fixed: a SuperAdmin can again let a held tagging run through once. Since 2.1.148 the Guards page did not offer it.

### Temporary Access Pass
- Changed: the texts say exactly what happens to a pass nobody opened. Entra Policy Suite deletes its own encrypted copy about 30 minutes after the pass was made. The pass itself stays valid in Microsoft Entra until its own time ends, and the text says where you can end it earlier.
- Changed: the texts also say that one pass is shown on the page and that two or more come as one CSV file.

### Rights given for one change
- Changed: the answer about a right that is still there is used for 48 hours at most. An older answer is not used any more: until the engine has read it again, the check of the rights counts such a right as one that should not be there.

### Image updates and the support link
- New: the job that keeps the Microsoft base image up to date can tell Invardia how its last run went. It reads your own switch for the support link at the start of every run and sends nothing while the switch is off or cannot be read. For this it gets one new read-only right in the database: one word, whether that switch is on. Installations without this job do not get the right.
- Changed: the Support reads page shows the support link as on, switched off by you, or could not be read.
- Changed: the image job tries a failed build or a busy service again by itself. It asks for help only when it has given up. A long test of a new image is no longer reported as a fault while the job still answers.

### License and support access
- New: the license stored in your Key Vault carries its end date plus the extra days, so your own Key Vault overview shows when it ends. Nothing stops on that date because of it.
- Changed: the earlier support identity is shown as "no longer used" only when nothing uses it any more. Then you can remove it.

### Not finished or not tried yet
- The end date on the license in the Key Vault, the image job's report and the new waiting after a rename have been tested without a customer tenant. They have not been seen working in one yet.
- The check that could stop: we measured that the earlier version used more memory than its small job has, also at smaller installations, and that this version used less in every run we measured. That fits what we saw. We have not reproduced the stop itself. It works out the numbers for Home only when no other job has done it for an hour; that can still go over its limit. We work on that for the next version.
- Prepare the switch can still take a while with very many policies.
- The image job reports only after the update job has given it the new right. That happens at the first update run that has no new version to install.

## 2.1.158 - Security: a right given for one change is seen until it is taken away
- In short: security only. The rights a Global Administrator gives the engine for one change are watched, shorter and narrower. No new right is needed.

### A right left behind is seen
- New: when the engine still holds a right that was given for one change, and no change that still waits or runs has a valid grant for it, Pending changes shows it at the top and Home shows it too: the name of the right, since when it was first seen, the time of the last read and the command that removes it for your installation. It goes away when the right is gone.
- The engine reads its own rights in Microsoft Entra: as soon as a grant was recorded or used, or its change or its time ended; otherwise at most once an hour while such a right was held or recorded in the last 30 days, and once a day at every installation, also with updates off. If the read fails, nothing new is said and the last answer stays.
- The right to change sign-in method settings (Policy.ReadWrite.AuthenticationMethod) is not a fault on an installation made before 2.1.156 that has had it ever since: Pending changes says "held from before", Home says nothing, and the grant window asks for no command. Once it was taken away there, and on every newer installation, it counts as a right given for one change.

### Scripts in Intune
- Changed: linking a group to a platform script now asks for DeviceManagementConfiguration.ReadWrite.All, which Microsoft also lists for it, instead of the right to run scripts. Remediations, shell scripts and custom attribute scripts still need DeviceManagementScripts.ReadWrite.All. A platform script change that was prepared before this version needs the new right; its window shows the command.
- Changed: the grant for DeviceManagementScripts.ReadWrite.All is recorded for at most 60 minutes, and the window says what that right can do. The other rights keep 120 minutes as the suggestion and 240 at most.

### The command in the grant window
- Changed: the command prints the version of the script it downloaded. A script that does not know the right says so in a plain sentence and changes nothing; the window says what to do then.

### The report to Invardia
- Fixed: the setup report named the right given for a change until its time ended. It now leaves it out as soon as the change itself has ended. If the same right is also given for another change that goes on, it stays.
- Not tried in a live tenant yet: the rights for one change, also the one for platform scripts, are built from Microsoft's documentation and tested without a tenant.

### Updates
- Fixed: the update stopped when only the image-update job could not be moved, for example because it was running. The update now finishes and names that job; the next run of the update job moves it. Any other part that is left behind still stops the update.
- New: if the image-update job stays at the same step of its own work for more than 24 hours, the update job says so as a warning on its run. Nothing is changed and no mail is sent.

## 2.1.157 - Temporary Access Passes for the passkey rollout, a sealed pass for a break-glass account, two passkey registration fixes
- In short: one-time sign-in passes for the people of a registration wave who have no passkey yet, opened only in your browser; the break-glass page's pass on the same path; and the registration campaign and new passkey profiles as Microsoft expects them.

### Temporary Access Pass for the missing
- Owner: yes to a bulk Temporary Access Pass for the passkey rollout. The security design is Invardia's.
- New: Conditional Access > Registration, "Temporary Access Pass for the missing": pick a wave, the lifetime (1 hour by default, at most 8 hours) and usable once (on by default). The preview shows how many get a pass and every person left out with the reason: already has a passkey, already has a pass, a break-glass account, an Entra admin role (active or eligible, read live) unless you name that person, or not found.
- The change waits for its write grant (UserAuthMethod-TAP.ReadWrite.All, for this one change) on Pending changes. Then the person who asked makes the passes on the page.
- Your browser makes a one-time key; each pass is encrypted to it on its own and can be opened once, in that browser only, as one CSV download. Nothing readable is stored, logged or mailed; Entra Policy Suite deletes its encrypted copy of an unopened pass within 30 minutes; the pass itself stays valid in Microsoft Entra until its own time ends, and can be deleted there under the person's Authentication methods. The audit keeps the people, the time, the lifetime, usable once, who asked and the count.
- If Temporary Access Pass is off in the tenant, the page says so and nothing is made.
- The person who asks must have used a second factor within the last 15 minutes, and the tenant's sign-in log must show it (one taken over from an earlier sign-in does not count). Microsoft's log can be some minutes late: then no pass is made, the page says that the log is not ready yet, and you try again; the prepared change is kept. What counts as a second factor: a passkey or security key, Windows Hello for Business, or the Microsoft Authenticator app. A text message, a phone call, a certificate and a Temporary Access Pass do not count; the page says so.
- If Microsoft does not ask for the second factor again, sign in from a new private browser window: there it does.
- The people are read once more right before the passes are made. Whoever is left out then is named with the reason, in the answer, the list and the audit. A pass that expired or was used does not count as "already has a pass".
- A request that waited more than 10 minutes before the engine took it makes no pass (25 minutes with the reading of the people): the prepared change is kept, and you ask again. The page goes on waiting as long as the engine shows progress.
- When Microsoft asks to wait, the engine tries again up to five times for that person, then shows the person as not made.
- A run makes passes for at most 20 minutes, so that the first one can still be opened. The people it did not come to are named as not tried: prepare a new change for them. If your browser receives fewer passes than the engine made, the page says so and what to do.
- Only a SuperAdmin sees on Pending changes, Jobs and Runs who a pass is for. The audit keeps it.
- You are never in your own bulk run. People who can reach an admin role through a group count as admins too: its members, the people eligible for it, and its owners. The list, and the window where the grant is recorded, show everyone by name with admins marked.
- If a pass cannot be handed over to your browser, it is deleted again and the person is shown as not made. If it is not certain, the list says whose sign-in methods you must look at, also when the engine stopped in the middle. A prepared change that nobody uses ends after 7 days. Only one run can use a change and its grant.
- Not tried in a live tenant yet: the passes, the proof of multifactor authentication, and the rights for one change are built from Microsoft's documentation and tested without a tenant.

### A pass for one break-glass account
- New: Security > Break-glass makes a pass for one account at a time on the same encrypted path: type the account again to confirm; usable once, at most 1 hour. Every new pass is a new change: the first click prepares it, and it needs its own write grant before the pass is made.

### The right for one change, with its command
- New: **Record the write grant** on Pending changes (for a SuperAdmin) shows the command that gives the engine exactly the right that change needs, and the one that takes it away again: sign-in method settings, Temporary Access Passes and Intune. Grant-EpsEnginePermissions.ps1 takes these rights by name only.
- Pending changes and the grant window name what an Intune change is: the object, its kind and the group.
- Fixed: an Intune change could wait for a right that none of our scripts could give.
- Fixed: linking a group to an Intune script now asks for the right Microsoft requires for scripts (DeviceManagementScripts.ReadWrite.All).

### Passkey registration fixes
- Fixed: Microsoft answers the registration campaign's method as FIDO2. The campaign is now compared in one spelling, so after it was set it no longer shows as different and the apply no longer reports that the read back differs.
- Fixed: a new passkey profile is sent without an id of its own; Microsoft gives it one and Entra Policy Suite reads it back by name.

### The image update job
- Fixed: after a release the image update job could stay marked with the old version for some minutes. If a new Microsoft image came in exactly that time, the job could go on with older code until the next release. Its version now follows the image at once, and the updater moves a job that runs older code to the installed version - never while it runs, never to an older version.

## 2.1.156 - Security: the image update job waits for its proof; no standing right to change sign-in method settings
- In short: security only, no new features.
- Owner: "never remove a right before its replacement is proven working at that install".

### The image update job waits for its proof
- Fixed: the shared image update job is at version 1.2.2. When the proof run on a new image has not started or has not finished yet, the job keeps the new image and waits instead of rolling back. With no run at all for 24 hours the image is kept and a warning says so. A run that fails on the new image still rolls back.
- This version sends no status report from the image update job: the tool has one, and it is switched off.

### New installations do not get the right to change sign-in method settings
- Changed: new installations no longer get the Microsoft Graph right to change sign-in method settings (Policy.ReadWrite.AuthenticationMethod). Authentication registration and registration waves need it, and wait on Pending changes for a write grant for that one change, as before.
- New: for one change, a Global Administrator or Privileged Role Administrator gives the right with Grant-EpsEnginePermissions.ps1 and takes it away again after the change. **Record the sign-in methods write grant** on Pending changes shows both commands for your installation.
- Authentication strengths work as before, in Get started, in a template deployment and from a backup. They use the right to change Conditional Access, which the engine already has. The passkey strengths are the exception: they wait for a write grant for that one change, like the registration settings; a new installation must also be given the right for it.
- An installation that has the right from an earlier version keeps it: this version removes it nowhere, and nothing is stopped. The installation run and the nightly update run say that the right is kept.

## 2.1.155 - A missing permission warns instead of stopping an update; the image update job 1.1.0; the passkey guard on undo and edit
- In short: fixes only, no new features.

### A rights check warns, never blocks
- Owner: "it is blocking rollouts more than it protects".
- Fixed: a missing permission no longer stops an update or a release; it is shown as a warning. The job starter role is removed only after a run started from the queue is proven.
- The two database-setup stops stay for code updates only, never for an image-only update, and each sends an alert at once with a plain reason.

### The image update job
- Fixed: the shared image update job is at version 1.1.0. The image update job itself is now updated by name with the other jobs, and when an update cannot finish the released image is written back by its digest.

### Passkey policies stay protected on undo and edit
- Fixed: the guard that keeps a passkey policy on at Prod while an MFA policy that is on leaves its registration-based group out now also runs on the Undo of a change and on an Edit that takes that group out of the passkey policy (or turns it off). Both are refused with the same message, so nobody is left without MFA.

## 2.1.154 - Registration waves for passkeys, registration-based groups and passkey templates for users
- In short: ask people to register a passkey wave by wave, see who is missing, and let a registration-based group move each person from the MFA policy to the passkey policy once they have an active passkey.

### Registration waves
- Owner 2026-12-18: "i woud like to have a way to support nudging in waves controllin the registration" / "where i instead of using eps-assigned automatic can switch to eps-manual and then manually put org-groups in" / "we can also use pilot groups for this maybe".
- New: Conditional Access > Registration lists waves (Wave 1..N). Automatic fills the nudge group by tag value, group, department or a pasted list and takes each person out once registered; Manual adds your own groups to the registration campaign; Pilot adds the Pilot 1, 2 or 3 group.
- New: a start date or Start now, and an optional deadline that only lists who is missing. Per wave: people, registered, missing, passkey not used, days running; copy the list of who is missing.
- The campaign changes only by one prepared change per start or end, after its write grant on Pending changes, and only while the campaign is as it was read. A running wave's people are read every 15 minutes. Nothing starts by itself.

### Registration-based groups
- Owner 2026-12-18: "maybe make a new category so it is clear to people that it is dynamic baed on the registation" / "only probem is that if they have an old passkey registration that will count as registered, but technically it cold have gotetn a new phone".
- New: the group category EPS-assigned (by registration), badge Registration-based: the people of a scope with a passkey used or registered in the last 30 days. A passkey not used for that long takes the person out again, with a hint to give that person a Temporary Access Pass.

### Passkey templates for users
- New: Conditional Access templates for Users-Internal (CA214 / CA215), Users-Internal-Developers (CA263 / CA264), Users-External (CA305 / CA306), Users-External-Developers (CA355 / CA356) and Users-NonManaged (CA801 / CA802): register security info and sign in with a passkey, targeting the registration-based group.
- The users' MFA templates (CA200, CA250, CA300, CA350, CA800) get a new version that leaves the registration-based group out only while the persona's passkey policy is on at Prod, so each person is under exactly one of the two policies and nobody is left without MFA.

## 2.1.153 - An optional Intune baseline ([INV]), passkey policies, Registration and a Break-glass page
- In short: an optional [INV] Intune baseline deployed only on a person's click; Conditional Access templates that use passkeys (device-bound or synced); a page that shows and applies the best-practice passkey registration design; one page for the break-glass accounts.

### Intune baseline
- Owner 2026-12-18: "make a new concept with new naming with [INV] in the display name and dump new concept to json + include into eps package for intune as an optional configuration where i can deploy a baseline to a customer if they dont have any, operator controlled".
- New: Intune > Baseline (Community and Pro): Invardia's baseline of 30 Intune policies named `[INV] <PLATFORM> - <AREA> - <Name>` (19 core, 11 optional), shipped unchanged with the product. The core set is ticked; the rest are picked by the operator.
- New: Check the tenant (read only) shows per policy whether it will be created, is skipped (an [INV] policy of that name is there) or is blocked, with why. The tenant settings the policies need (Entra LAPS, the Defender for Endpoint connector, "no compliance policy = not compliant", the enrollment restrictions) are shown, never changed.
- New: A SuperAdmin deploys the picked policies, unassigned or to the groups picked per policy (the EPS Intune groups are suggested; any group may be used). The deploy is one prepared change that waits on Pending changes for its per-change Intune write grant, as an Intune assignment does; no standing right is added.
- New: The engine creates only [INV] policies that are not there, in the baseline's order, and reads each one back; it never changes or removes another policy and never overwrites an [INV] policy that is there. A report per policy (created, skipped, blocked, failed, with the reason and the new id) is kept with the change and audited.
- Policies whose settings are not proven in a test tenant yet are shown as blocked until a release marks them proven. Nothing is deployed after an update by itself.

### Passkey policies
- Owner 2026-12-18: "in some ca policies we support synced, but in others we support only devicebound".
- New: Conditional Access templates that use passkeys: PasskeyDeviceBound (device-bound only) for admins, break-glass and service accounts; PasskeySynced (synced allowed, Microsoft's built-in Phishing-resistant MFA) for shared-device users, shared-mailbox users and Teams rooms. They get new numbers next to the policy they replace, for example CA107 next to CA105.
- New: on a FIDO or Windows Hello policy, Test a new version creates its passkey successor next to it in report-only. Promote turns the new one on and the old one off; Remove the old version deletes it. The older policies are marked "Recommended to retire" with a Move to link; they are never retired by themselves.
- New: break-glass by kind: CA091 (register with a one-time Temporary Access Pass) and CA092 (passkey in Microsoft Authenticator only) for the phone break-glass account; CA098 / CA099 keep their number, strength and groups.
- New: registration groups per level (device-bound, synced, MFA), filled from the tag values; the password reset group stays recognised.
- New: the deploy dialog's Allowed passkeys (device-bound only, or device-bound and synced); another choice is created as a new policy next to yours.
- New: setting Device-bound passkeys: allowed key models - the key models the device-bound passkey strength allows (empty = the shipped list).
- New: Get started lists the passkey strengths and can create the four of them: Passkey device-bound & TAP, Passkey & TAP (registration), Break-glass TAP only, and Break-glass Authenticator. The create is one prepared change that waits on Pending changes for a write grant for that one change (Policy.ReadWrite.AuthenticationMethod), as on Registration. Microsoft's built-in Phishing-resistant MFA is used as it is.

### Registration (authentication registration)
- Owner 2026-12-18: "i popose we add a menu item for Authentication Registration, where we can add our settings" / "include a best practice side by side design so we can baseline it for customers via eps".
- New: Conditional Access > Registration shows the passkey settings and profiles, Authenticator, the registration campaign, Temporary Access Pass, the custom strengths, and who in each registration group or wave has a device-bound, a synced or no passkey.
- New: each item of the best-practice design shows Matches, Differs or Missing. Old passkey profiles are marked legacy with a recommendation; they are never deleted.
- New: apply the design step by step - step 1 the EPS passkey profiles and the device-bound passkey strength (the same strength and key models the passkey policies use), step 2 the registration groups (the same registration groups the passkey policies use), Authenticator, the campaign and Temporary Access Pass, step 3 takes synced passkeys off All users after listing who would lose one, with a way back. Each step is one prepared change that waits on Pending changes for its per-change write grant (Policy.ReadWrite.AuthenticationMethod); no standing right is added. Items not proven yet stay blocked.
- New: checks - a profile that stores synced passkeys with attestation on, device-bound people who can register synced passkeys or get one through SMS or voice, a device-bound strength without a key list.

### Break-glass page
- Owner 2026-12-18: "maybe we need to have a separate menu item for break glass specific" / "you have the design i see it" / "i also was that eps can setup azure monitor sign-in monitoring".
- New: Security > Break-glass shows each break-glass account's kind (phone passkey or security key, from the account's method on the break-glass list), whether it works, its last sign-in, its Global Administrator role and its sign-in methods - red when they are not as the kind needs. The engine reads them at most hourly (Graph beta GET only).
- New: the break-glass policies (CA091, CA092, CA098, CA099) with deployed / on, the policies that do not leave the break-glass accounts out, and a Move to link for the older CA095-CA097.
- New: the Azure Monitor alarm: the trusted admins (mail and SMS) are set on the page; the alarm also alerts when a break-glass account signs in without its passkey or security key, or gets a sign-in method added or removed. The page shows whether each rule is deployed and who the alarm reaches; when it last fired is in Azure Monitor. The alarm's deploy script gives the engine read-only access (Reader) to each alarm rule and the alarm's action group, nothing else.
- New: a weekly check: every break-glass account is enabled, left out of other policies and has its sign-in methods.

## 2.1.151 - Pending changes, every Intune kind with groups to link, and new group names
- In short: every change that waits is in one list and goes on by itself when it is let through; Intune shows every kind of policy and app with a suggested group; new groups say first who they are for.
- New: Operations > Jobs > Pending changes lists every change that waits: what it is, who asked, when, why it waits and the result. Jobs shows a red count while something is held or waits for an approver.
- New: a change that a safety limit holds now stays held, not done. When a SuperAdmin lets it through on Guards, it goes on by itself.
- New: Cancel a change that has not started yet; approve or refuse a rule or tag change that waits for a second person (never your own); a Conditional Access or Intune change waiting for its package approver is refused here and approved on its own page; try a failed change again with one click.
- Change: Pending changes replaces Waiting for approval and the Intune Waiting requests; old links open Pending changes. Held work also goes on by itself after an approval or a setting change.
- New: Intune shows every kind of policy and app - settings, compliance, security, scripts, apps (also the ones not assigned yet), app protection, app configuration, Windows updates, Autopilot and macOS scripts - and you can link groups to each.
- New: Each Intune policy suggests the group it should have, by its platform and kind. Link suggested group opens Assign to a group with that group picked; nothing is linked by itself.
- New: Filter Intune by assigned, not assigned, EPS groups or Entra dynamic groups - every tile is a filter.
- New: The Gap column shows how far the members of each policy's groups are from the expected number. It is green only at 0, and you can sort and filter on it.
- New: a policy's new pilot and exclusion groups are named for who they are for first, then the policy number, for example EPS_Entra_CA_BreakGlassAccounts_CA095_Pilot_Assigned. Groups you have keep their names and keep working; nothing is renamed by itself.
- New: on the Groups page a SuperAdmin sees the old and new names and renames the groups Entra Policy Suite made in one step. The groups keep their members and the policies still work. The earlier names can be put back.
- New: the password reset registration group can be an EPS-assigned group too. It follows the package's choice like every other group; a policy keeps the group it uses until you switch it.
- Fix: a job with nothing to do (for example user tagging with no rules) that has not run in the last day no longer shows as failing in the status Entra Policy Suite reports.

## 2.1.150 - One Groups page, groups kept up to date within minutes, and far fewer settings
- In short: you choose how each package's groups are filled, Entra Policy Suite creates the groups and checks their members by itself, and you move on.
- New: one Groups page with one choice per package (Conditional Access, Intune): Entra dynamic or EPS-assigned. All the groups of the package are created and their members checked by themselves.
- New: you switch a package from one way to the other, and back. A check runs first and shows what changes before anything is changed.
- New: groups and their members are kept up to date within minutes. New users and devices are in their groups within minutes, not after the next nightly run.
- New: with EPS-assigned, the break-glass groups are filled from your break-glass list. A member added or removed by hand is put back, and an alert goes out.
- New: everything that runs shows its progress by name: what is done, to what, and how far it is.
- New: Tagging > Users and devices shows the tag values of every user and device, with search, filters and export, and reads one again on request.
- Change: far fewer settings. Settings shows the settings that differ between installations; the others keep a good default. The safety limits are in Settings > Guards. The tagging limits stay on (500 or 5 % tag changes, 100 or 1 % overwrites of a value a user already has). The limits on how many members may leave a group are removed; Stop all writes is off by default. Always kept: your break-glass accounts are protected, and a group a policy uses is never emptied.
- Change: every Microsoft Graph call uses the beta API.
- Change: a security release is installed at once, at the next 15-minute check, instead of in the nightly window. Work that is running goes on.
- Fix: the web app uses about half the memory.

## 2.1.149 - Requests are checked more strictly, and the image an install runs is reported within the hour
- Security: Requests are checked more strictly.
- Security: The image an install runs is reported within the hour.

## 2.1.148 - Move many Conditional Access policies to a stage at once, and deploy the templates that are ready
- In short: you no longer move your policies to the next stage one at a time.
- New: tick policies on Conditional Access > Policies and choose "Move to a stage ...". A list shows each policy, from which stage to which, its break-glass check and whether it can be moved. Those that cannot are left out by name and do not stop the others.
- New: the policies are moved one after another, the break-glass policies first and the ones that block or ask for a managed device last. The list shows the result of each, and "Try the rest again".
- New: when Security defaults is on in Microsoft Entra, the move stops at the first answer and says it in plain words.
- New: the Deploy window reads the groups by itself, also after Create. "Deploy the ... that are ready" deploys the templates whose groups are there and leaves the others out by name with the reason.
- New: the list in the Deploy window can be sorted and filtered. On Templates, a search or a filter keeps the rows you ticked.
- Fix: groups with names over 120 characters are found and created. Microsoft Graph refuses to look up such a name the usual way, and one of them made other groups unreadable.
- Fix: a new policy is no longer reported as different from its template when Microsoft only added its own defaults. A deployment of many templates no longer waits for it.

## 2.1.147 - An alert when a break-glass account is gone, one roll back for a whole switch, and faster group pages
- In short: you get a critical mail when a break-glass account on your list is deleted or disabled, one Roll back undoes a whole switch to the EPS groups, and the Groups pages have their filters and saved views back.
- New: Entra Policy Suite checks the break-glass accounts on your list, at most every 10 minutes, also when Conditional Access is off here. A deleted or disabled account gives a critical mail and shows on Home and on the list: which account, how many working ones are left, and what to do.
- New: Roll back on a Conditional Access policy undoes every group of the same switch together and names them first. With a second approver on, groups still roll back one at a time.
- New: the Conditional Access and Intune Groups pages have quick filters and saved views again. On EPS-assigned groups > Groups you pause, resume or delete several groups at once, also with twins side by side.
- New: Get Started asks an installation in use to confirm once who fills the groups and how new names start.
- Fix: a person who was deleted in Entra no longer makes a whole membership run fail. The run goes on, and its log says who it was. Any other change that fails is logged with its reason.
- Fix (framework SQLADMIN-SUPPORT-NEVER-1): setup stops before it changes anything when the Support app has access to the SQL admin group.
- Fix: the pages that show groups open faster.
- Fix: Create on the Groups page says when another change is running, instead of naming a role you have.
- Fix (framework SECURITY-PACK-1): the script that drains a hybrid worker before a patch keeps a local log.

## 2.1.146 - A shorter Get Started, new group names, and nothing deployed before its groups are there
- In short: Get Started asks only what every installation needs, Entra Policy Suite 2 runs side by side with the older Entra Policy Suite scripts with its own names, and a policy or assignment is deployed only when its groups exist.
- New: Get Started has seven steps - access, tenant and rights, mail, Conditional Access for this app, who fills the groups, names, and modules. Groups are no longer asked for, checked or created there. What only one module needs is set up in that module, when you want to use it.
- New: one Groups page. The administrative units come first, then the groups of the type you chose, also before they exist, each with a light: green means the group has exactly the expected people. Create one, the selected or all missing groups. Where older groups exist, their member numbers and the difference show next to the new ones.
- Change: on the Conditional Access and Intune Groups pages the column filters take the place of the quick filters and saved views. Pausing or deleting several groups at once is on EPS-assigned groups > Groups, with "Twins side by side" off.
- Change: with EPS-assigned chosen, a policy that was moved to the EPS groups goes back with Roll back in its Actions menu.
- New: Intune > Assignments says what it is for and leaves out the Microsoft defaults that cannot be assigned.
- New: the top menu follows the order of the work: Tagging, EPS-assigned groups, Conditional Access, Intune. Every link still works.
- New: you choose one prefix for names, EPS_ by default, and see the real names before you save. New groups and new Conditional Access policies get it. Groups and policies already in use keep their names.
- New: what the older scripts made is never taken over, renamed or deleted, and a policy of theirs with the same CA number does not stop a deployment. While the scripts tag your users, Entra Policy Suite 2 only reads the tags.
- New: Conditional Access and Intune check the same three things before anything is deployed: the prefix is chosen, the group type is chosen, and every group needed is in the tenant. Missing groups are listed and can be created in the same window. Switching a policy off or rolling it back is never stopped.
- Change: groups are created only when a person presses Create. Entra Policy Suite no longer makes missing EPS groups by itself; it still fills and checks the ones that exist.
- New: undo takes back exactly the change you choose and marks what others have changed since. A change made before its details were recorded can only be restored from a backup.
- New: the Runs page shows how far the service jobs are and when they are expected to end.
- Fix: when several groups had the same name, the page called the group missing and Create made one more. The groups are now shown with what to do, and Create does not make another one. A create that Microsoft Entra does not answer is not sent again in the same run.
- Fix: setup checks that every job it changes can still start.
- Fix (framework ALERT-MAIL-1): warning mails follow the alert level you choose in Settings. Critical mails, and mails about changed tags and changed Conditional Access policies, are always sent.
- Fix: the scripts that export and import the configuration and install the hybrid worker are complete files. They download nothing.
- Fix (framework DEPLOY-3): an update moves the image-update job and reads it back before the update job moves itself, so the update job is always the last part to change. A problem with the image-update job is shown in the update's result.
- Fix (framework DELIVERY-CONTRACT-1): setup uses an existing key vault only when it can prove the vault belongs to this installation. A vault name typed at the prompt is no longer enough. A setup resumed on another computer without its setup record now stops at the vault and says why.
- Fix (framework GUARD-1): a guard that holds a change is recorded in the audit trail as guard.event.trip, and a released hold as guard.release.approve. Older entries keep their names and are still shown.
- Fix (framework SUPPORT-APP-DB-1): the support access check also confirms who signed the support procedure and that its signing key is gone.
- Fix (framework CUSTOMER-TRUST-LAYER-1): a root certificate that becomes weak again is recorded in the audit trail again, and the warning on the Settings card stays while a weak root is in use.
- Fix (framework SETTING-INFO-1): the full syncs to wait before a targeting switch has its own setting, with More info, and is saved.
- Fix: a backup's details are shown only to the people who may see that backup, also when it is opened directly.
- Fix: an "update now" request made while setup is running stays waiting, instead of being marked done.
- Fix: the setup scripts' local logs hide every secret value, also lists and values from a called script.
- Fix: a job you switched off is no longer reported to Invardia with its last failed run.
- Fix: two settings no longer show a "Read more" link to a page that does not exist.

## 2.1.144 - Security fixes, on the Microsoft base image your installation runs
- Fix: the security fixes of 2.1.143 (below), built on the Microsoft base image your installation already runs, so the update installs without waiting for the newer Microsoft image. The newer image follows through the image-update job as soon as Invardia releases it to your ring.
- Fix (framework SEC-NO-LIMITS-1): the image-update job uses Invardia's shared tool 1.0.0, so a security image update has no 1-hour or 24-hour hold.

## 2.1.143 - Security fixes
- Fix (framework RIGHTS-1.7): user tagging in **Preview** writes nothing, so it is no longer a reason for the setup to grant the engine the Exchange rights (Exchange.ManageAsApp and the Exchange Recipient Administrator role). They are still granted when user tagging writes (**Apply**), when the identity report runs (it reads mailbox types) or when a rule reads mailbox types - so a default installation still holds them, because the identity report is on by default. A right already held is kept and reported as not needed; nothing is removed.
- Fix (framework CUSTOMER-TRUST-LAYER-1): on a private installation that trusts your own root certificates, the image-update job (the job that installs Microsoft's image updates) now trusts them too, so its calls work behind your TLS inspection. It holds its own checked copy, like the web app and the update job, compared with the copy in your key vault after every change and renewed with the web app's. Its identity gets no new permission.
- Fix (framework CUSTOMER-TRUST-LAYER-1 v7): on a private installation, your own self-signed root certificate with an RSA key of 1024 to 2047 bits is now accepted, on your company's responsibility, with a warning - shown when it is set up and on the Settings card, and recorded in the audit trail with its subject, SHA-256 thumbprint and key size. A key under 1024 bits, and any intermediate certificate under 2048 bits, are still refused. 2048 bits or more is recommended; the security level of the installation's own connections is not lowered, so some connections may still refuse a key under 2048 bits - reissue the certificate with 2048 bits or more when you can.

## 2.1.142 - One alert level, a local log for every setup script, one hub network script, full documentation on GitHub and safer updates
- Owner decision 2026-12-16 (155babf9, by mail): the hub network script is named "Initialize-EpsHubNetwork.ps1 (recommended: same pattern as our other scripts)". Framework items are preapproved ("when things ae defined in the framework, then it is preapproved", 2026-12-16).
- In short: one alert level for the whole installation, every setup script keeps a local log, one hub network script for every customer, the full documentation in the GitHub release, and setup and updates that never run into each other.
- Fix (review 2.1.142, framework UPDATE-1.6 h): while setup run by a person holds its mark on the update job, the update job's whole run changes nothing in Azure (no license step, no build pool, jobs, image-update or web app step, no install) - it says so and the next run goes on. Setup starts the update job at its end only after it took its mark off.
- Fix (review 2.1.142): the alert that the Conditional Access check failed reaches everyone it is addressed to, like the break-glass alert it guards; a guard-hold mail every recipient switched off counts as not sent (it is mailed again at the next hold); the mail about non-managed users follows the Notifications page.
- Fix (review 2.1.142): with **Request the license from Invardia automatically** off, the update job also leaves an enrollment key unclaimed (only says it); the switch is named in the Switched off bar. The build pool is not made again while the image-update job runs or the pool is in use. An installation that had Pro and is now Community can still remove a custom package it made (making and changing one stay Pro).
- Fix (framework DEPLOY-3 v2): the update job moves itself to the new version only as the very last step - after every other job and the web app are on the new version, read back, and the start check of the new version passed. When that check fails, the other parts go back and the update job stays on its previous version. A move of the update job itself that does not take keeps its previous version, is said in the update's report, and is tried again by its next run.
- Fix (framework UPDATE-1.6 h): setup run again by a person and the automatic update never change the installation at the same time. Setup stops at once while the update job runs, and marks itself on the update job while it changes anything; the update installs nothing while that mark is there (a mark left by a setup that died runs out after 6 hours). A rollback puts back only the parts the update itself moved.
- Fix (framework DELIVERY-CONTRACT-1, installer rule 11g.3 and 11d; private network installations): the update job makes a missing build pool before it builds, finishes a pool it began to make again, and makes an older S1 pool again at S2 when no build runs on it - only in the installation's own network, never leaving it without a pool. A missing return route on a hub-and-spoke network is reported in the update run; the update never makes one.
- Fix (framework JOB-PROGRESS point 1, Invardia's ruling 2026-12-16): the three service jobs - the job that applies saved changes, the database setup and the support access job - now write their progress while they run (their step, and their end) to a table of their own (schema v57, add only: eps.ServiceRun). The Runs page shows them above the runs as service jobs with their step, and the heartbeat sends them as running steps. They never write a running row to the run table, so nothing that waits for, stops or cleans up running jobs (the update hold, the hung-run stop, the urgent update, the image clean-up, the run limit, the stall watch) sees them - also the older version that runs the update to this one. Their one finished run row stays as before.
- Fix (framework UPDATE-1.6 g): a new switch, **Settings > Updates > Request the license from Invardia automatically** (on by default). Off, the update job still runs and says in its run what it would request or claim, but sends nothing to Invardia for the licence and changes nothing; a licence the installation already holds keeps working.
- Fix (framework ACA-WRITE-API-1 point 3): after the update job changes a job's queue trigger, and after a job rename, the queue rule's identity is read back and a waiting message is seen to start a run before the change counts as done; otherwise it is said in the run.
- New (framework ALERT-MAIL-1 point 3): one alert level for the whole installation - **Settings > Alert mail > Alert level**: **Critical only**, **Standard** (critical and warnings, the default) or **Everything**. Once it is saved, every alert mail on **Administration > Alerts & reports** mails at it (the alert mail's own level is shown greyed with a link to the setting) and the installation reports it to Invardia. Until it is saved, each alert mail keeps the level it was saved with. Critical alerts are mailed at every level; a lower level only mails less, every alert stays on its page. A change is audited.
- Fix (framework MAIL-2 points 1 + 2): each person's **Notifications** settings now apply to every mail Entra Policy Suite sends, not only to the alert and report mails of Alerts & reports and the Get Started reminder: the tamper mail (Tamper Detection), the Conditional Access mails (Conditional Access findings), guard holds and the data quality alert (Runs needing attention), held group removals (Changes waiting for a grant or an approver) and the identity report, the Targeting reports and the passkey rollout digest (reports). A type switched off, or an alert under the person's lowest severity, is not mailed to them; the mail's button opens the page they chose. Three security mails still reach everyone they are addressed to: a HIGH tamper value, a policy without the break-glass exclusion and a change of which account is a break-glass account. With nothing set, every mail is as before. The PDF of point 3 is the print page's Export PDF, linked from the report (Invardia's ruling 2026-12-16).
- Fix (framework ENV-REPORT-1): the **System Documentation** now names, read live, the app registration (from the running web app, with its object id), the SQL admin group (from the SQL server), each break-glass account and the mail sender, beside the managed identities. Its feature list now holds every feature of the settings catalog, also one that was never saved and runs at its default (marked "default (never saved)").
- Behind the scenes (framework ENDPOINTS + HEARTBEAT-FIELDS v14, live at Invardia 2026-12-16): the hourly health report and the setup report to Invardia carry the installation's own resource group, and the setup report also its addresses (the web app and its API), so Invardia holds them per environment.
- Behind the scenes (framework ASSET-COUNTS + TELEMETRY-SAME-1): the users count reported to Invardia is the enabled member users, as in every product, counted from the same read the user tagging already makes (no new scan); the guests and every user object are reported beside it. A run that is going now reports its expected end. Nothing changes at your installation.
- Fix (framework SETTING-INFO-1): every field of a package's settings (**EPS fills groups**, the stops, the first fill, the group types, who creates groups, the name prefixes and the name tokens) has its own **More info**: what it does, what on and off mean, the risk, who may change it and the default - the settings catalog's text, as on the Settings page. The per-package settings for the group types (Intune), who creates groups and the name tokens are now in the settings catalog too, so the Settings page shows them read-only with where they are set.
- Fix (framework CONFIG-1): on **Backups / Undo** the list of commits shows a SuperAdmin every commit, an Admin only the commits they made, and a Reader none. Before, every role saw everyone's commits (an Admin could already undo only their own).
- Fix (framework CONFIG-1): a change the product makes itself - the v1 import (one commit id for the whole import), the update job, the engine closing a stop it no longer needs, the cleared relay address after a test mail and the hybrid worker's drain - now gets a commit id in the change journal like every change a person makes. The worker's drain carries the same id on its audit row.
- Fix (framework SECURITY-PACK-1): the **License** page and **Get Started** link the security review pack on invardia.com, for your security team.
- Behind the scenes (framework PUB-6): custom targeting packages are a Pro feature, so their code and their license check now live only in the Pro package; the Community copy refuses a custom package without it. The publish check now also finds a Pro feature's license check left in a free file.
- Behind the scenes (framework SUPPORT-ADD-PERSON-1): the suite for Invardia support adding a person now names the rule's core points in one check.
- New (framework SECURITY-PACK-1, the scripts): every script you run to install or set up Entra Policy Suite writes a local log of the run on your own machine - the script, the version, who ran it, its parameters (a key value hidden) and every line it printed - and prints where the log is (Entra Policy Suite/logs in your local application data folder). A script another one starts writes into the same log. One shared helper, no module; the install launcher carries it inline.
- New (framework SCRIPT-PLUS-PREFILLED-COMMAND): the hub owner's step of a private install is one published script, `Initialize-EpsHubNetwork.ps1` (the same file for every installation, at invardia.com/support/eps/): -SpokeVnetId, -HubVnetId, -ZoneId, -InstallerObjectId and -TenantId; it shows its plan first and makes the hub side of the peering, the zone links and the installing person's role with -Apply. The install no longer writes a script of its own for the hub owner: its network hand-off names this command with the values filled in.
- New (framework DOCS-1): the Community release on GitHub carries the documentation pages (docs/public) with their screenshots, and the README links each page. Only the sources of the invardia.com product pages stay out.
- Docs (owner decision): the published pages describe the Support app without the description of its rights for now - it is optional, does not exist until you create it, and Invardia tells you what it can do at each level before you do. The security pack follows the same text.
- Fix (framework DOC-NAMES-1): the install script's help and the script pages name the jobs, the web app and the Container Apps environment by their role (the database setup job, the web app, ...), never by an Azure name; the names stay in the naming table of the install guide.
- Behind the scenes (framework INSTALL-1 point 6, switched OFF): the Pro install launcher can ask for the narrow "Invardia Install" sign-in for the package download instead of the Azure sign-in, sign in once more when the tenant has not approved it yet, and else stop with the administrator approval link. It stays off until Invardia confirms the first-install flow; until then the launcher signs in as before.
- Behind the scenes (framework PERF-REGRESS-1 points 1 and 4): the speed check of a release now compares user tagging, device tagging and the targeting groups step by step too - each of those runs stores the version it ran on and the heartbeat sends them as steps of the last run - and the ring call carries the numbers of every step that moved by more than 10 %.
- Behind the scenes (framework RELEASE-FLOW-2 point 6): a content check that fails only on findings the released version already had is taken out of the release gate (the same check is run on the previous release and must fail the same way) and named in the ring call; its fix ships as its own text release. A new finding still stops the release.
- Behind the scenes (framework RELAPPROVE-1): the ring approval watcher no longer has its own publish mode - Invardia releases rings 2 and 3 at the owner's click; the watcher only reads back and confirms.

## 2.1.141 - Held group changes counted in the menu, a clearer switched-off bar, the v1 culture from a list, and engine fixes
- Fix (framework PENDING-1): every open safety stop - for a group, a package or the whole tenant, whether it holds additions, removals or a mass change - is now a red count on **Operations > Guards** in the menu and its group, and Home has a line "N safety stops wait for a review" that opens Guards. Counted on every page load; it clears when they are let through. Before, such a run ended Succeeded with only a "Partly held" line and nothing in the menu.
- Fix (framework SETTING-OFF-BAR-1): the "Switched off" bar picks its switches by a mark in the settings catalog instead of by a name ending in "Enabled". It now also names **Restore foreign changes automatically** and the two **tag at once when it changes** switches (users, devices) when they are off. A switch inside a feature that is itself off is left to the feature's line.
- Fix (framework NON-INTRUSIVE): on a Community installation the "Switched off" bar no longer lists the Pro features. A Pro feature is named only where it lives: its menu entry marked (Pro) and the License page.
- Fix (framework WIZARD-1): the v1 server's culture (Import v1, the import step of Get Started, and the rules' CSV import) is picked from a list you can search by language or code, instead of a plain text box. The culture you used last stays filled in; empty still means the invariant culture.
- Behind the scenes: every job of your installation has its own starting size. The database setup job and the image-update job start at 0.5 vCPU / 1 GiB, the support access job and the network checks at 0.25 vCPU / 0.5 GiB. Before, they had no row and would have read as too small and been raised to 2 vCPU / 4 GiB when size raising is switched on. Nothing changes at your installation.
- Behind the scenes (Invardia's own environment only): the monthly job that watches Microsoft's Conditional Access templates gets the 7-day run limit every job has, and no longer stops its own work after 25 minutes. Your installation's jobs already had the 7-day limit.
- Behind the scenes: the update job's own security-image path is taken out. Microsoft's image updates are installed only by the image-update job every installation already runs (every 15 minutes), the one Invardia shares across its products. The update job now installs released versions only. Nothing changes in how fast a security image reaches you.
- Behind the scenes: the daily data health report to Invardia no longer reports a source you have switched off as unread - also when all jobs or the job's own schedule are switched off, not only the feature itself. It is named as not used. The report now also carries the installation's id, so Invardia files it under the right installation.
- Fix: a Pro installation that takes part in a pre-release wave now shows **Ring <N> - Pre-release (<name>)** in its header and reports the wave to Invardia. Before, the Pro update read the version of a wave but not its name, so the header and the report said nothing about the wave. Community installations already showed it.
- Internal (TEST-RUN-1): a release's test gate starts at most 2 parallel test runs (was 3); a selection of more parts is merged into 2 by the suites' measured times.
- Internal (BRANCH-HYGIENE-1): the branch clean-up keeps a merged branch without a version in its name until the first release that carries it is live, and keeps every branch an open hand-over, a release candidate or an open review points at, each with its reason.
- Internal (BACKLOG-1): the backlog pushed to Invardia shows an item as ring 2 or ring 3 once the version it was built in runs there, read from Invardia's release state; before, it stayed at ring 1.
- Script documentation (SCRIPT-DOC-1): every handed-over script description carries the version it was handed over with (many said 2.0.0), and a script that first downloads its release prints its documentation link as its very first line.
- API reference (APIDOC-1): every MCP tool in the reference has one example call, generated from its route; the API and MCP page shows it per tool (the page stays closed while the MCP server is off).
- Internal (RIGHTS-1): a test proves that every Azure role the installer assigns goes to the identity, at the scope, that the rights list names, and that every always-needed Azure role on the list is assigned that way. No right changed.

## 2.1.140 - Support level none closes its request queue, and support can add a person you ask for (not in use yet)
- Owner decision 2026-12-16 (5fc9dae0, option C): "Build a logged support "add a person" action (next release)".
- In short: at support level none, Invardia support can no longer send read requests to your installation. The support action that adds a person you asked for is built but not in use yet.
- Fix: at support level **none**, the update job removes the queues Invardia support sends its read requests to (also the one of the earlier support read job, on an older installation), and checks that they are gone, so nothing can be sent. This happens where the installation reads its support level from Invardia (it has its install key). When you raise the level to read or higher, the support read queue is made again and checked; the earlier one is not. If Azure has not kept the Support app's earlier right on the new queue, the update says so, and a one-time grant is needed: run the install again, or Invardia support gives it. Before, at none the Support app could still send a request to those queues; nothing answered it.
- Built, not in use yet: during a support session you allowed at the **setup** level, Invardia support will be able to give an existing person of your own tenant the role Reader, Admin or SuperAdmin, or a higher role than they have. It never removes or lowers anyone, never changes the last SuperAdmin, never adds a group, a guest or an account of another tenant, and never creates an account. Every SuperAdmin gets a mail naming the person, the role, the ticket and the reason; **People & roles > App access** marks the row "added by Invardia support" with the date and the ticket, and the audit trail has the change. It starts working only when Invardia opens its support connection to installations; until then nothing changes.
- Behind the scenes: no new Entra or Azure permission and no new database right. A support change is signed by Invardia and checked by Entra Policy Suite itself; a person is added with the same step as a save on People & roles.

## 2.1.139 - The daily analysis on the Jobs page, and the end of a support access in the audit trail
- In short: the Jobs page shows the daily analysis of your policies, the audit trail shows when a support access ended, and smaller fixes.
- Fix: **Operations > Jobs** shows that CA Policy Analyzer analyzes every policy once a day, and when it runs next. Before, it said **Only by Run now**.
- Fix: **Operations > Audit** has a row when the access of Invardia support ends: which ticket, who opened it and when it ended.
- Change: a password or access key is never typed into the web app. The way to type one there was never switched on at any installation and is taken out. Keep the SMTP password and the Git access key in your own Key Vault, as before: the settings page explains how, with Microsoft's own steps.
- Change: when you run setup again, it changes only resources it made itself or that you confirm. For one it cannot recognise, it asks you to type its name; with -Quiet it stops and says why. Doors you closed stay closed.
- Behind the scenes: no new Entra or Azure permission. The web app reads, but no longer changes, the passkey rollout tables (the engine applies those changes, as since 2.1.138). The web app and the engine lose their database rights on the table that could hold typed values; nothing in this version uses it. Because rights are taken away, an update that cannot finish stays held for Invardia support and does not go back to the version you had. Your installation updates by itself.

## 2.1.138 - Pilot members in one dialog, exceptions until a date, every policy analyzed daily, and people added by hand stay
- In short: one dialog shows and changes who is in a pilot; one user can be left out of your policies until a date; a policy changed outside Entra Policy Suite can be put back or kept; every policy that is on is analyzed once a day; switching many policies to EPS groups is faster and says first what is left out and why. **People you add to a group by hand now stay in it - please check your groups, see below.**
- Fix: people you add to a group by hand stay in it. From 2.1.99 to 2.1.137, a person added by hand in Entra Policy Suite could be taken out again at its next run, when the group was set to keep people added by hand, or when the definition was set to that but the group itself was still on automatic. **What to check:** open EPS-assigned groups > Groups, choose the group and look at **Membership history** for a person who was added by hand and removed by Entra Policy Suite soon after. Add them again if they should be in the group. Undo of that run does not keep them: add them by hand. A group that is kept strictly from its definition still takes out everyone the definition does not want.
- New: **Pilot members ...** shows who the Pilot tag brings in and lets you add people by hand, with an end date if you want, for one or several policies. You find it on a pilot group, on the Targeting card of a policy and on the selection bar of Conditional Access > Policies. The preview names who comes in and who goes out before anything is sent.
- New: **Exclude until a date** on Conditional Access > Policies leaves one user out of your policies for at most 90 days and ends by itself. The preview lists the groups and policies first. A SuperAdmin does it, one user at a time, never a break-glass account.
- New: **Put back ...** and **Keep ...** on a policy that was changed outside Entra Policy Suite. Put back shows every setting first, checks the break-glass accounts, makes a backup and writes the recorded version. Keep makes the policy as it is now the recorded version; nothing in your tenant changes.
- New: every policy that is on or report-only is analyzed once a day (Settings > CA Policy Analyzer > Analyze every policy daily). It only reads. The Impacted column is then normally from today; an older number shows its date, and a policy without an analysis says **not analyzed**.
- New: one choice, **Groups: Entra dynamic or EPS-assigned**, in Get Started and in Settings. It decides how new groups are made, and only the groups your policies need are made. Until you choose, nothing changes; groups and policies you have are never changed by the choice.
- Change: **Use EPS groups ...** on many policies shows the policies that are left out first, with how many there are per reason and what to do, and the result repeats it. Groups that still have to be compared are compared by the dialog itself, once each, also when many policies share them.
- Fix: a policy whose Entra dynamic group and EPS group are both empty can be switched. Both groups are read again right before the change.
- Fix: a switch to EPS groups is confirmed at once. Before, it waited up to a minute per group and was recorded as different although it was right. The include and the exclude groups of one policy are now changed together in one step. A change that waits for its turn in a large batch is no longer closed as failed while the others are still being applied.
- Change: a change that has waited for more than 24 hours is refused. Make it again.
- Change: the restore on the Backups page is for SuperAdmins. An undo marks what a later change changed again and leaves it alone.
- Fix: when the hybrid worker cannot read your local AD, the identity report says it is not complete, and its mail is not sent. Before, it looked complete with old values.
- Fix: a second failing job gets its own mail, also while the first one is still failing. An alert source that could not be read is no longer reported as solved. "Microsoft throttled this run" is said only when Microsoft did throttle it.
- Fix: from 2.1.120 to 2.1.137, the page Alerts & reports opened only with none or with two or more alert recipients. It now also opens with exactly one.
- Fix: on Get Started, the Create button of a group that Entra Policy Suite does not manage is now greyed also when there is only one such group.
- Fix: switching user or device tagging on while differences against v1 are open asks you to confirm exactly those differences, on every page.
- Fix: the passkey rollout counts no people for a persona nobody has, and its changes show their progress like every other change.
- Fix: a normal start of the web app is no longer reported to Invardia as a failed health check.
- Change: many pages show less and say it plainer. The state of a page comes first; rare columns and technical details are one click away. The biggest changes: the page of one policy, moving a policy to another stage, and Templates (Conditional Access); Move to EPS groups and the Groups page; Waiting for approval, Test runs and Tag history; Runs, Jobs, Hybrid worker and Backups / Undo; Tamper Detection; Settings. No page has moved and no menu has a new name.
- Change: forms now say what is missing when a field is empty.
- Change: some buttons have plainer names: Review and stage is now **Review and send**, Build twins is **Make EPS groups**, Apply (writes tags) is **Write tags ...**, and Hand over to the update job is **Save secret**.
- Change: a filter on a column can show only the values you pick, and an Admin can set one number format for everyone (Settings > Platform).
- Behind the scenes: no new Entra or Azure permission. The database gets two new tables for the exceptions; the update adds them by itself. New settings: Analyze every policy daily (on), Groups (not set) and Number format for everyone (automatic). Your installation updates by itself.

## 2.1.137 - Security update: more reliable updates of the Microsoft base image
- In short: Security update: the job that keeps Microsoft's base image up to date on each install is more reliable. No feature changes.
- Fix: the job that takes Microsoft's newest base image every 15 minutes now tells a network fault from a faulty image, and starts the build pool of a private install itself when it needs it.
- Microsoft's base image itself did not change with this update.
- Behind the scenes: no new Entra or Azure permission, no setting and no database change. Your installation updates by itself.

## 2.1.136 - Fix: changes you save are applied again
- In short: in 2.1.135, changes saved in the web app (for example **Use EPS groups**) stayed on **Applying** and were not applied. Saving works again. Changes saved while on 2.1.135 were not applied: make them again after this update.
- Fix: in 2.1.135 a change saved in the web app, for example **Use EPS groups** on Conditional Access > Policies, stayed on **Applying** and nothing was changed. Fixed: saved changes are applied again. **Changes saved while on 2.1.135 were not applied: make them again after this update.** A change that waited for over 60 minutes is shown as failed.
- Fix: a run that cannot take a waiting change is now shown as **Failed** on Operations > Runs, with the reason, and an alert is sent when the database refuses it. Before, it ended as succeeded and nobody was told.
- Fix: when one person saves many changes at once, the run stays until all of them are taken, instead of leaving some to wait.
- Behind the scenes: no new Entra or Azure permission, no setting and no database change. Your installation updates by itself.

## 2.1.135 - Templates with several break-glass accounts, an Operations menu, faster saves, simpler views
- In short: creating policies from templates works again when more than one break-glass account is switched on; Conditional Access policies are checked every hour and a changed policy names who changed it; saves apply faster and show their progress; a new Operations menu; simpler tables and dialogs; and smaller fixes for named locations, device tagging, requested runs, break-glass accounts and the hybrid worker.
- Fix: creating policies from templates was refused when more than one break-glass account was switched on. Fixed: the templates are created again, and every break-glass account is still excluded from each policy as before.
- New: your Conditional Access policies are read and checked every hour, inside the existing hourly run - no extra job and no extra cost. The break-glass check covers every policy, also the ones you have not adopted, and lists its findings. A changed adopted policy shows **Changed by**: who changed it, from the Entra audit log. The check only reads; it never changes a policy.
- Change: saves apply faster. The run that starts when you save now applies your change itself, instead of waiting for the next configuration run, and checks the result sooner. A progress tray at the bottom of the page shows each save that is still running until it is done.
- New: an **Operations** menu holds Jobs, Runs, Guards and Audit (with the **Support reads** button). **Home** is one link again, and Security keeps Tamper Detection of Attribute Changes, Identity Gaps and Release timeline. Bookmarks and links to the old places still work.
- Change: simpler tables and dialogs. A small table shows only the controls it needs, about six columns at first, and counts before lists. A dialog says in one sentence what will happen, shows the list and has one main button; "nothing to do" is no longer shown as an error. This covers Get Started's create dialogs, Home, Conditional Access > Policies, Package settings, Guards and more.
- Change: **Tagging > Rules** is easier to read: the first view is called **List**, each condition is on its own line, and the side panel opens only for the rule you select (close it with the x).
- Change: the result of a bulk action is grouped by reason, so you see for example how many items were done and how many were skipped for the same reason, instead of one line per item.
- Change: Settings > Alert mail fills in the command to set up the mail sender, so you can copy it as it is.
- Fix: a named location is no longer reported as failed right after it was created successfully. Device tagging no longer fails when there are no devices to tag.
- Fix: a run you request is shown at once on Operations > Runs, with the reason it is waiting when it cannot start yet. A dry run that was changed from a real run says so on its row.
- Fix: a break-glass account that is switched off can now be removed from Entra Policy Suite's list (the account in Entra is not touched), and searching in Add a break-glass account finds the accounts in your tenant again.
- Fix: the hybrid worker is optional when you have no users synced from Active Directory, and buttons on the Groups page that cannot be used are greyed with the reason.

## 2.1.134 - Security update: the Microsoft base image and the image update
- In short: Security update: Microsoft's base image is updated to its newest version, and the image update that applies such patches on each install now handles a healthy web app correctly and retries short platform faults. No feature changes.
- Behind the scenes: no new Entra or Azure permission, no setting and no database change. Your installation updates by itself.

## 2.1.133 - Switch many policies to EPS groups at once, users in scope on every switch, an Impacted column
- In short: on Conditional Access > Policies you can switch several selected policies to EPS groups, or back to Entra dynamic groups, in one go; every switch preview now shows the users in scope before and after; a new Impacted column shows the analysis count; a Use EPS groups / Use Entra dynamic groups switch now waits when the people in scope would change; in Get Started and on Conditional Access > Groups you pick the groups to create with check boxes, and Create the missing groups no longer stops at groups it did not know.
- New: select several policies on Conditional Access > Policies and choose **Use EPS groups ...** or **Use Entra dynamic groups ...** on the selection bar. You see one preview for all of them, with the same checks as the switch of one policy. A policy that cannot switch yet is left out, with the reason and how to release it; the others go ahead after one confirm. Each policy is then sent as its own request, recorded in the audit log and read back, and each result is shown. A SuperAdmin who manages the Conditional Access package sends it.
- New: the switch preview, for one policy or many, shows **Users in scope**: how many people the policy reaches through the switched groups now and after, for example "Users in scope: 1,234 now -> 1,234 with EPS groups - the same people". When they are not the same people, the line is red, says how many more and how many fewer, and **See who** lists them by name.
- Change: a Use EPS groups / Use Entra dynamic groups switch now waits when the people in scope before and after are not the same, or cannot be known yet (a group's member list is not stored, for example over 5,000 members), unless the differences were accepted on Move to EPS groups. Before, an include slot could switch when its two groups differed by at most 2 members or 2%. It waits until both groups hold the same people: **Read the members again** on both groups (or wait for the next sync), then open the switch again - or accept the differences on Move to EPS groups.
- New: an **Impacted** column on Conditional Access > Policies shows how many users the last analysis found impacted, as a link that opens the analysis, or **-** when the policy was never analyzed. Sort by it, or filter it on **0**, **1 or more** or **never analyzed**; it is exported with the table. The wider **Analysis** column is now hidden at first (show it under **Columns**), and the table remembers the columns each person shows or hides.
- New: in Get Started (the missing groups and administrative units) and on Conditional Access > Groups > Create groups, each missing group and unit has a check box. Pick the ones you want and choose **Create selected (N)**: one preview for what you picked, and only those are made.
- Fix: **Create the missing groups** in Get Started no longer stops when the list holds groups Entra Policy Suite did not know. Before, the two NonManaged user groups (Entra-CA-Users-NonManaged-All-Dynamic and Entra-CA-Users-NonManaged-Req-MFA-All-Dynamic) were unknown, so nothing was made. They are now known groups, and a group that cannot be made is listed with the reason while the others go ahead.
- Change: the two non-managed user groups now have the names v1 and the policy templates use: Entra-CA-Users-NonManaged-All-Dynamic and Entra-CA-Users-NonManaged-Req-MFA-All-Dynamic, and their -Assigned groups. Groups with the old names from Entra Policy Suite's own group list (Entra-CA-Users-Non-Managed-All-Dynamic, Entra-CA-Users-Non-Managed-Req-MFA-All-Dynamic and their -Assigned groups) are no longer managed by Entra Policy Suite. A group your v1 import named stays managed under its name. They are not changed or deleted. The new groups show as missing until you create them in Get Started or on Conditional Access > Groups > Create groups. When no policy uses the old groups any more, you can delete them in Microsoft Entra.
- Fix: the release checks Invardia runs before a version goes to more customers: a step that the release itself removed is no longer compared in the speed check, an accepted speed hold is checked against the owner's recorded decision, a release waits for the pictures of the documentation pages before ring 1, and smaller fixes from the review of the previous release. These checks do not change your installation.

## 2.1.132 - Release checks handle a newly installed test site
- In short: two fixes to the release checks Invardia runs before a version goes to rings 2 and 3. Your installation is not changed by this version.
- Fix: the speed check before rings 2 and 3 no longer holds a version when the small ring-1 test site was installed after the version rings 2 and 3 run today, so it has no earlier run to compare with (it reported nothing on that version or older). The check then uses the proof run on Invardia's own installation alone, together with the test site's health line, and the release record for rings 2 and 3 says so. A new kind of failure on the test site still holds the version.
- Fix: an owner decision that accepts a held speed check now covers a missing run, a missing earlier run to compare with (when the test site was there before), or a slower step or total run time - before, only a slower step. A new kind of failure, a run history that cannot be read, a run that skipped steps, an incomplete list of the installations to measure and a version for rings 2 and 3 that cannot be read are not covered: they are fixed and the check runs again. One decision still covers one version only, every use is recorded, and the release record says the speed check was held and accepted.
- Behind the scenes: only the release tool and its tests changed; no engine, web app, database or permission change.

## 2.1.131 - A reused break-glass sign-in name is caught, the switched-off bar follows your settings at once
- In short: when a break-glass account's sign-in name now belongs to another user, the stored account stays protected and you choose what happens; the switched-off bar reads your settings at every page load; the hourly status report names the source commit of each running image; three smaller fixes.
- New: when a break-glass account's sign-in name now points to a different user (the name was given to someone else, or the account was made again), the stored account stays the break-glass account, the new user gets no break-glass tag and no exclusion, and one High finding is raised on Tamper Detection, with no Accept and no Restore - also when the tamper monitor is switched off (the hourly break-glass check raises it). You choose **Keep the stored account** (Admin) or **Use the new account instead** (SuperAdmin; checked again live, audited and mailed to the alert recipients). This also holds when the account was deleted and its sign-in name came back later. Until you choose, the new user is never taken out of an exclusion group, disabled as a stale account, or stripped of a break-glass tag; after Keep it is treated as any other user. A finding that no longer matches closes by itself as Closed (account changed). See Tamper monitor in the docs.
- Fix: the bar at the top of a page that lists switched-off settings now reads the setting values at every page load, with no cache in the page or the web app, so it is gone on the next page load after you turn the setting on. Before, it could stay for up to 15 minutes.
- New: the hourly status report names the source commit of each running image. Each image Entra Policy Suite builds carries its source commit as a standard image label, and the Microsoft base image patch keeps it (the shared image update job is now version 0.2.18). An image built before this version sends no commit.
- Fix: Pro, stale identities: when a break-glass account cannot be checked, the refusal message no longer shows the account's internal key (the key is kept in the run log), and an AD break-glass account whose synced user could not be read has its own message: try again shortly.
- Fix: when Entra answers that a user or group is not found, Entra Policy Suite reads the answer's error code first, so a missing object is recognized the same way every time.
- Fix: a setting changed through the Invardia support link is recorded with the source support in the change history, never as a change made in the web app.
- Behind the scenes: no new Entra or Azure permission and no database schema change. The release check before rings 2 and 3 measures the small ring-1 installation on its newest normal run since the last rings 2/3 version, so it no longer waits for a run on exactly the asked version; the test runner never runs the same lane again on the same commit after a failure. Your installation updates by itself.

## 2.1.130 - The web app's idle time is reported, tagging goes on when the break-glass check cannot run
- In short: the hourly status report says where the 24x7 / on-demand choice came from and how many of the last 24 hours the web app was idle; a tagging run no longer stops when the break-glass accounts cannot be checked; break-glass and identity report messages are shorter and say what to do.
- New: the hourly status report says where the choice between 24x7 and on demand came from (the default, the install, the settings page, or the Support app with your yes) and, once a day, in how many of the 24 hours before it the web app ran no copy at all. A failed read is never reported as 0, and for 24 hours after the install or a change of the setting no idle count is reported (where the choice came from is still sent).
- Fix: when the break-glass accounts cannot be checked, a tagging run no longer stops whole. Every change that would give or take away a break-glass tag waits for the next run; every other tag change is written, for every user.
- Change: the messages about a break-glass account that cannot be found in Entra are shorter and say what to do (press Check the tenant in Get Started > Break-glass accounts and fix the account shown as not in the tenant); the account's key is kept in the run log. A change you make that would take someone out of an exclusion group or the break-glass group is refused until it is fixed; a membership change whose break-glass check cannot be made now says so plainly and asks you to try again shortly.
- Change: an AD break-glass account with a stored security identifier is also recognized by that identifier, so its synced user stays protected under another name. When the synced user of an AD break-glass account cannot be read, removals from exclusion groups and the break-glass group, and tag changes away from a break-glass value, wait for the next run (a change you make is refused), and the message says so instead of "not found". A user Entra answers "not found" for is no longer a reason to refuse a group change.
- Change: the identity report's notes for a source that is not licensed are one short line - for example "Mailbox type not known - not checked since (date): Exchange Online is not licensed, so the last read's findings are held (column Mailbox type as of). To read it again, license or switch on Exchange Online." - and the internal code is no longer shown on the page.
- Change: "Make the EPS groups and verify" says "see the reason above" when the reason is already shown; a refused tamper restore says to correct the tag in Entra, or in AD for a synced account; the tamper alert never offers to take a value away while a break-glass account cannot be found; the tagging run log line for a break-glass account reads "never changes or removes a tag on a break-glass account - it only gives it its break-glass value"; the Jobs doc names the Strict chip and its "ended early" form, and the Invardia support link's hourly schedule.
- Behind the scenes: no new Entra or Azure permission (the update job reads the web app's metric with the read it already makes for job sizes); no database schema change. The status report no longer sends the collection status Invardia does not take from Entra Policy Suite. Your installation updates by itself.

## 2.1.129 - Break-glass accounts stay protected: their tags, their groups, their accounts
- In short: a security release. Tagging gives a break-glass account its break-glass tag and otherwise never changes or removes its tags, and never gives the break-glass tag to anyone else; the tamper monitor always alerts when a break-glass account loses its break-glass tag, even when Entra Policy Suite made the change, and when a user who is not a break-glass account gets it; a new rule for the break-glass group or an exclusion group must keep every break-glass account in; the Pro stale clean-up never disables or enables a break-glass account, also under another name.
- Security: Tagging gives a break-glass account its break-glass tag and otherwise never changes or removes its tags, also after the account is renamed. While a break-glass account cannot be found in Entra, tagging removes the break-glass tag from no one.
- Security: Tagging never gives the break-glass tag to a user who is not in the break-glass list: if that user is a break-glass account, add it in Get Started > Break-glass accounts; if not, change the tag rule that gives the value.
- Security: A tagging run, its preview, an undo and the hybrid worker's Try again check the break-glass accounts against Entra first - also when the account was renamed and another rule, or the default value, would now decide its Classification. The run's changes list shows a skipped change with the reason; the run log names the account by its key, not its name. Such a change already waiting for the hybrid worker is marked superseded and never written.
- Security: While an enabled break-glass account cannot be found, no change that takes a Classification or Authentication tag away from its break-glass value is written that run (press Check the tenant in Get Started > Break-glass accounts to see which account to fix). When the break-glass accounts cannot be checked, a tagging run writes nothing and tries again on its next run.
- Security: the tamper monitor raises a High alert whenever a break-glass account loses Break_Glass_Account, and whenever a user who is not a break-glass account gets it - also when Entra Policy Suite itself made the change, and also when the writer is on the tamper monitor's allow list. Restoring such an alert puts the value back as it was; a restore checks the break-glass accounts against Entra first and never writes anything but its break-glass value on a break-glass account.
- Security: Conditional Access > Groups > Edit rule, Set rule and force update on the break-glass group or a dynamic exclusion group check every break-glass account against the new rule with Microsoft Entra first (the same check as Validate). The rule is not saved when a break-glass account would not match a new rule for the break-glass group, or would be taken out of an exclusion group, when an account cannot be found in Entra, or when the check cannot be made.
- Security: Pro, stale identities: disabling or enabling an account also compares the account itself with the break-glass accounts as Entra knows them now, so a break-glass account under another name is refused. When the break-glass accounts cannot be checked, or one cannot be found in Entra, nothing is changed and the review stays as it was.
- Behind the scenes: no new Entra or Azure permission (the rule check is the one Validate already uses); no database schema change. The test harness now refuses to run anywhere but the Azure test runner or the test machine. Your installation updates by itself.

## 2.1.128 - Use EPS groups runs its break-glass check again; a blocked change says why
- In short: "Use EPS groups ..." on a Conditional Access policy no longer stops on "the break-glass account(s) ... could not be resolved to an id" while the accounts exist; a blocked change shows its button greyed out, with why; Check the tenant, the header's Strict note and the monitor findings are easier to read; the identity report's notes and headings say what to do next.
- Fix: Use EPS groups on a Conditional Access policy no longer stops on "break-glass account could not be resolved": the engine now stores each break-glass account's id, so the check can run. The targeting read job checks every Entra break-glass account on every run (hourly): it fills a missing id, corrects one that changed and clears one whose account is gone, so your installation needs no action. Until an id is there, the plan says when the engine fills it - or that the account could not be found - and its confirm button stays greyed out. Every change Entra Policy Suite makes in the tenant still checks the break-glass accounts against Entra itself first; the stored id is never trusted on its own. While a break-glass account cannot be found in Entra, no one is taken out of an exclusion group or the break-glass group until it is fixed in Get Started > Break-glass accounts. Switching a break-glass account off or on clears its stored id; the next run looks it up again.
- Change: a blocked change shows its button greyed out, with why - "Use EPS groups ..." and the other Conditional Access plans show their confirm button disabled and a short "Blocked: ..." line beside it (the reason the check gives), instead of only Close.
- Change: Get Started: Check the tenant stands out while a step is open - it is the blue button until the step is ready (Next is the blue button again once it is), unless the step's own fix button is shown.
- Change: the header's Strict note is a short chip ("Strict · until 14 Dec 15:55") you can read on the dark bar; hover it for the whole line.
- Change: Conditional Access: the monitor findings take one line when none is open ("Monitor findings: none open", with a link that shows the cleared or accepted ones); an open finding shows the table as before.
- Change: the identity report page shows its notes without the coded counter at their start (the counts stay, short, in brackets at the end); the note about held AD values names the column "AD as of"; a column heading for findings not checked since a date says what it counts (users, or devices); the cards and the held column heading say the way out (license or switch on Intune or Exchange Online, or grant the missing right named in the report); the Home tile points to the report; the report mail's line for a source not checked since a date ends with "Grant the missing right named in the report."; a source whose right is not on the approved list now says its columns are empty this run.
- Behind the scenes: no new Entra or Azure permission (the engine already may change the break-glass list); no database schema change. Your installation updates by itself.

## 2.1.127 - The CA certificate's Key Vault item is switched off, never deleted; findings stay listed when a source is stale or not licensed
- In short: removing the CA certificate switches its Key Vault item off instead of deleting it; the identity report keeps findings listed as "not checked since" the last read when Exchange or Intune has not been read for more than 7 days, and as "not known - not checked since" it when the source is not licensed.
- Fix: removing the CA certificate (Set-EpsCustomerTrustCa.ps1 -Remove) now switches the Key Vault item customer-trust-ca off instead of deleting it, through Azure Resource Manager, so it also works for a private installation from outside its network. Setting it up again writes the new certificates and switches it back on. A Key Vault item deleted by an earlier version stops the setup with a message that says how an admin recovers it.
- Fix: when the identity report has not read Exchange or Intune for more than 7 days, its findings stay listed with the values of the last read, marked "not checked since" that date, instead of being left out. When Exchange Online or Intune is not licensed for your tenant, the findings of the last read are kept the same way, and the report stays complete, until the source answers again. They are never shown as fixed, never sent to Log Analytics as current, and no follow-up action can be set on them.
- Behind the scenes: after each update to a new version, the update job runs once more without installing anything, so the job, support query and database setup checks are current within minutes instead of at the next nightly check; the support query state is reported as confirmed only when it reads back so. No new Entra or Azure permission. Your installation updates by itself.

## 2.1.126 - Invardia sees the support query's state
- In short: after the next update check that installs nothing, the hourly status report says whether the support query job is in place, waits for its one-time permission, or is off at support level none; one doc line made more precise.
- New: after the next update check that installs nothing, the hourly status report says if the support query job is in place, waits for its one-time permission, or is off at support level none; a setting switches it off.
- Change: the identity report doc says how held AD values are marked when the date of the last read is not known.
- Behind the scenes: a test now checks that the sign-in switch keeps the image label; the API reference describes GET /api/version more precisely. No new Entra or Azure permission. Your installation updates by itself.

## 2.1.125 - A clear update notice, AD findings kept visible, one last report when the support link is switched off
- In short: the page says when Entra Policy Suite restarts after an update and which kind of update ran; the identity report keeps AD findings visible when the hybrid worker has not read AD recently; switching off the support link sends one last report saying so; updates move every job and the web app together.
- New: while Entra Policy Suite restarts after an update, the page says it is restarting and, once it is back, which kind of update ran: a feature update to the new version, or a Microsoft base image patch with no feature changes.
- New: when the hybrid worker has not read AD recently, the identity report keeps showing the AD values from the last read, marked "not known since <date>", so AD findings such as "Disabled in AD, enabled in Entra" stay visible instead of looking fixed.
- Change: while AD values are held, they are not sent to your Log Analytics workspace as current data, and the identity report does not accept an action (disable, delete) on a finding that rests on them until AD is read again.
- Change: when you switch off the support link, Entra Policy Suite now sends one last status report saying telemetry is off, then sends nothing more while it stays off.
- Change: during an update, every job and the web app get their new image and version label together, so the security image check always sees a consistent installation.
- Change: the security image update uses the newest shared updater; lists of role assignments, permissions and firewall rules are now always read in full.
- Change: the Support reads page, its button and the Home link say the reads were made through the support query; an empty list says "Invardia has made no reads in this installation."
- Change: the Settings page doc lists every settings area and the configuration export and import.
- Behind the scenes: the database setup job takes new setup inputs after the first update to a release: a change to its permissions list runs at once, any other change runs between job runs; your own root certificates on the job, when you use them, are kept, and a run that fails is tried again on the next update checks. No new Entra or Azure permission. Your installation updates by itself.

## 2.1.124 - The image-update job runs the code your installation runs
- Fix: the image-update job now runs the code your installation runs, so each update also updates the image-update job itself.

## 2.1.123 - Support reads shown in your portal, What's new by release, a sturdier image update
- In short: a new Support reads page shows every read Invardia made in your installation; What's new lists each release once; the image-update job reads every job list in full and keeps its engine identity setting; the heartbeat carries a few more facts for Invardia support.
- New: a new Support reads page (Security > Audit > Support reads, also linked from Home) shows every read Invardia made through the support query, for every role: when, the query, ticket, reason, the consent level the query needs, rows, size, outcome (an export also says when it started), the result hash and the request id. It shows the newest 200 reads and says so when there are more.
- Change: What's new lists each release once, by its own version; security updates are named by Microsoft's image on Security > Release timeline.
- Change: on Pro and trial installations, and Community installations that said yes to Invardia, the image-update job checks every 15 minutes and moves your installation to a newer Microsoft base image Invardia signed for your update ring and the version you run, without a separate version. It recognises the Microsoft base image of every installation reliably.
- Change: the engine identity on the image-update job is used only by the platform to read the install key from Key Vault, never by the job's code, and every update run checks and keeps that setting. The job itself runs as the update identity, as before.
- Change: lists of jobs, apps and runs are read in full however many there are, so the image-update job finds every job also in an installation with many jobs.
- Change: the heartbeat reports the installation's own telemetry setting, and whether the mail-sending identity's send right is limited to its sender mailbox.
- Change (Hybrid worker page): the token protection text names the accounts in words. The page warns that a worker name still belongs to an earlier installation of that worker only after the old worker has stopped reporting and the new one has been refused for 30 minutes.
- Change: the setting "Send the last run of each version to Invardia" is now on by default: the last identity report run of each version in the past 24 hours is sent with the hourly heartbeat. A SuperAdmin can switch it off in Settings.
- Change: the update records whether the support query job is in place or waiting for its one-time permission grant. A new setting, "Send the support query job's state to Invardia" (SuperAdmin), off by default, is ready for when Invardia's heartbeat takes it; this version sends nothing.
- Database: the web app reads the support query journal through a read-only procedure. No new Entra or Azure permission. Your installation updates by itself.

## 2.1.122 - Base images kept current by the shared image update, clearer token protection and guard texts, sturdier support changes and updates
- In short: each installation keeps its Microsoft base images current through Invardia's shared image update; support changes, support sessions and feature updates are recorded and judged more reliably; the Hybrid worker page, the Guards page, the settings help and the Release timeline say exactly what applies.
- New: each installation connected to Invardia (Pro and trial, and a Community installation that said yes to Invardia) keeps its Microsoft base images current through Invardia's shared image update. It runs in the installation's own resource group every 15 minutes as the existing update identity (and the engine identity, only to read the install key) - no new identity and no new permission - and the heartbeat reports the base image it runs.
- New: Invardia's portal shows each hybrid worker's token protection and drain state from the heartbeat.
- New: the guard hold mail, the targeting safety-stop mail, the tamper alert and the report-mail alerts end with a link to the environment's details and history in the Invardia portal, when the environment is known.
- New: the documentation has a Get Started page of its own - the steps, Previous / Save & next, How to fix and the daily reminder mail; the Jobs page areas are named with their jobs.
- New: the support read identity registers itself with Invardia on every update run, so Invardia support's read results reach the right installation.
- Change: Invardia support's read requests are plain JSON, and the support app's right to send them follows your support consent - given from the read level up, removed at none.
- Change: a support change request is checked at the web app too - a request for another installation, or one already used, is refused there before anything is queued. A support session refused while closed is recorded once; a new session replaces the one before it; a close from the Invardia support app is final; a support change that is rolled back keeps its audit detail.
- Change: each hybrid worker writes its heartbeat, drain state, update result and task state only to its own row, through database procedures bound to its own identity. The worker's earlier direct rights on its heartbeat stay for one more release, so a worker that has not updated itself yet keeps reporting.
- Change: before a feature update installs, the rights the new version adds are read live against that version's own list; the added rights are read without downloading the new version again on every check; the update's hold counters are kept even when they cannot be stored for a run, and such runs count until they reach the hold; its one alert after 24 hours is sent once, and a send that fails is tried again at the next update run (after an hour when the failed send could not be recorded); a Microsoft base-image patch is never held once its own package confirms it is image-only.
- Change: the update verification is Invardia's shared update verifier 1.0.2, the same in every product: it accepts only a signed manifest that is one JSON object without a schema field.
- Change (Hybrid worker page): when token protection is missing on a server shared with another product, the page says what token protection is and gives one next step - install the worker on a server of its own, then remove it from the shared server - its old row then shows as late, and an Admin removes it on the page with Remove worker; the update log path names the default install folders. A worker installed again under a new identity with the same name is shown with its fix: remove the old worker, then the new one registers.
- Change (Guards and Settings): the limits table is headed "Mass tag overwrite and tag change limits"; the help of the guard limit settings uses the one name "Mass tag overwrite" and says when a change waits: a run over a tag change limit gets a warning and writes its tags, while a person's Apply or undo that changes more objects than the limit waits for a SuperAdmin. The settings documentation names the SuperAdmin as the role that changes a guard limit.
- Change (Release timeline): the "Base image" column never shows an Entra Policy Suite version, and keeps a Microsoft .NET version.
- Change: when the installer stops because another team must act first, it ends with exit code 10 only, as the installer's help says.
- Change: at the end of every install, a read-only check of the Invardia Support app's SQL rights runs as a setup step; it says when it waits for the database setup job's result, and a standing right it finds is printed as a warning.
- Change: when no SQL admin group exists, an install run by the Invardia Support app waits (exit code 10) and names the customer's step, instead of making the app the SQL admin.
- Change: every script's help shows with Get-Help - the PowerShell 7 requirement line follows the help and the parameters.
- Change: the heartbeat reports the web app's sign-in layer again - the layer and its version, including the version of the built-in sign-in; when the web app cannot be read, the run log says so in one line.
- Change: when the settings database does not answer for a moment, the support access job tries again in the same run and notes it in one line; it is reported as a failure only when it happens three runs in a row, or when its earlier runs cannot be read either.
- Change: every failure report to Invardia carries the first line of its error, cleaned of names, ids and secrets, so support sees the cause at once.
- Change: a private installation's Get Started page (with a Copy button) and the hand-over list for your network team name, from one list, the hosts each subnet must reach without TLS inspection - including the image build's operating system updates from archive.ubuntu.com and security.ubuntu.com on TCP 80 from the endpoints subnet. The page looks the database address up again after a minute when a lookup failed.
- Internal: Invardia's own installations receive a separately signed vendor part, never part of a customer package; the release tool tidies merged release branches, keeps four-part numbers for image-only patches only, and checks the image-update rules; a setting that waited on Invardia is now on, and an unused update setting is removed; a full test gate runs as the final run of Invardia's shared test client; the publish check starts every free entry point in the staged public copy; the update's roll-back check treats a database right that a release narrows as a change it cannot roll back; the update job leaves image clean-up to the shared image update only when that job's last result is a healthy one (it swapped the images, found nothing new or nothing to move, or is building or waiting) and it has a successful run in the last 7 days.
- Database: the hybrid worker's heartbeat, drain, update result and task stop are written through procedures bound to the worker's own row (its earlier direct rights on the heartbeat table stay for one more release, for workers that have not updated yet); the web app reads whether a support request was used through a read-only procedure; a support session records who closed it. No new Entra or Azure permission. Your installation updates by itself.

## 2.1.121 - Invardia-signed support changes, a clearer private install, drain and notification refinements
- Owner decision 2026-12-10 (500b88c4, option A): "Invardia-signed application requests".
- Owner decision 2026-12-11 (1ae9f825): "Patch tonight; jobs restart by themselves within a minute; PIM and EPS build a drain switch".
- New: Invardia support changes (a catalogued fix, a support setting) now run only on a request Invardia signs for this installation; it is checked in the web app and again in the engine, and each request is used once. Invardia support can end an open support session (recorded in the audit log); an ended session (each one has its own session id) is never opened again. Support-query helper 1.0.3.
- New: a private installation lists, before it creates anything, which hosts each subnet must reach without TLS inspection and which DNS it needs.
- Change: when the installer stops because another team must act first (DNS records for a private network, or network parts that are not there yet), it ends with exit code 10 (exit code 4 is still treated the same for this release).
- Change: a feature update waits while a right that the new version needs is missing at your installation. The run names the right and the setup step; Invardia support grants it, and the update then installs by itself. If a right cannot be read for 3 runs in a row, the update also waits; after 24 hours of waiting Invardia support is alerted once. A security release and a Microsoft base-image patch are never held.
- Change: the last SuperAdmin cannot be removed or demoted.
- Change (hybrid worker): a worker's drain command acts only for its own worker; drain requests that change nothing are recorded in the audit log; Drain offers a wait of 15, 30, 60 or 120 minutes; drain times use the database clock.
- Security (hybrid worker): token protection - on its own server, only the worker's own accounts can get the server's managed identity token; the worker's hourly update keeps this in place, and the Hybrid worker page shows its token protection per worker, with the next step when it is missing or failed and where the update log is.
- Change (Notifications): an Admin sees Change greyed with "needs: SuperAdmin" on a SuperAdmin's row; "Saved - applied within a minute" stays after a reload.
- Change: each guard has one name on Guards - the tagging hold is "Mass tag overwrite" in Held now, the hold limits, the guard list and the Data quality limits, which say when it holds (while Entra fills the groups from tags) and when it only warns (while Entra Policy Suite fills them); holds show the severity "held". The Release timeline's first column is "Base image" and names Microsoft's base image (never an Entra Policy Suite version) or, for a code release, what the release was; the page shows the Microsoft .NET base version your installation runs now, and a ring not reached yet shows "not yet".
- Change (Sign-in impact mail): the subject, the summary and the button name the page as the menu does, "Sign-in impact"; the columns are "Display name" and "User principal name".
- Internal: a performance acceptance counts for one version only and is logged; the gate log shows the number of changed files; the code checks cover pro/ and the publish exclude list.
- Database: a table that records each used support request, the support session id on support events, and the worker identity and its token-protection state on the hybrid worker's heartbeat, added by the update. Inside Entra Policy Suite's own database the engine may record a used support request. No new Entra or Azure permission. Your installation updates by itself.

## 2.1.120 - Drain the hybrid worker before patching, impacted users named in the CA Policy Analyzer mail
- Owner decision 2026-12-11 (1ae9f825): "Patch tonight; jobs restart by themselves within a minute; PIM and EPS build a drain switch".
- Owner request 2026-12-11 (SUP-2026-00962): "it would be nie to show impacted users with less than 50 or a direct link to see more".
- Owner decision 2026-12-11 (d9d532f5): "A) Queue start - the existing wake pattern".
- New: drain a hybrid worker before you patch its server (Home > Jobs & schedule > Hybrid worker > Drain). It takes no new work and lets running jobs finish, waiting up to 15 minutes; the Drain column then says drained (safe to patch) or timed out (jobs still running). Undrain resumes it, and AD changes queued meanwhile run then. Admin only, recorded in the audit log. Your server's patch automation can drain it itself with Invoke-EpsWorkerDrain on the worker server (it waits and says when it is safe to patch). Every drain clears itself after the server restarts, or at the end of its hold (the wait plus 60 minutes by default); a drained worker is shown on Home and Jobs with the AD changes waiting.
- New: the CA Policy Analyzer mail names the impacted users (display name and sign-in name) when there are fewer than 50; with 50 or more it lists the first 20 and links straight to each policy's full list of impacted users. Names go only to people with a role in Entra Policy Suite.
- Change: the update job reads its own queue as its own identity, and runs a start message only when it is one of its allowed actions (a normal run, an image-only security update, a forced update); any other message is removed and not run. Updates keep working while the rights are moved at each installation.
- Change: only a SuperAdmin can change a SuperAdmin's notifications; the two pinned security alerts are described as "cannot be switched off on this page".
- Change: Save on Notifications applies at once without a second confirmation; the row shows "Saved - applied within a minute".
- Change: a run held by a safety limit is shown as "Held" on Home, Jobs, Runs and the run page; a held tagging run on Jobs & schedule offers Preview first, Let it through once and Change the limit (greyed with the role needed for others); the Release timeline shows the time of its last read.
- Change: the Get Started reminder row under Alerts & reports leaves out people who switched it off; a Community installation no longer lists the Pro parts under Guards > Parts after an update.
- Permissions (from the rights list, owner decision d9d532f5): the update job's identity id-eps-updater gets Storage Queue Data Message Processor and Storage Queue Data Reader on the queue eps-update only; the engine identity keeps Storage Queue Data Message Sender there and no longer needs Message Processor or Reader on that queue. Inside Entra Policy Suite's own database the engine may record a worker's drain request, and the hybrid worker may drain or clear only itself (its other heartbeat write rights are narrowed). No new Entra permission.
- Database: new columns for the hybrid worker's drain state, added by the update. Your installation updates by itself.
## 2.1.119 - Guards that only hold real damage, a cleaner menu, notifications per person
- Owner decision 2026-12-09 (GUARD-BUSINESS-1): "Why does this keep failing. Kill these guards that block my business. I thought we had a plan to reduce this".
- Change: a tagging run that changes much more than usual now runs and writes its tags, with one line in Guards > Data quality and the daily Data quality alert mail. While Entra fills your groups from the tags (the default), a run that changes or clears many more tags than the limit writes the new tags and holds the changed and cleared ones until a SuperAdmin lets it through once (at most one Action needed mail a day).
- Change: a mass removal across the tenant now holds only the removals; additions to groups are written.
- Change: Guards lists exactly what holds - a mass removal from a group a policy uses, emptying such a group, a mass removal across the tenant and a change to the break-glass group. Everything else warns.
- Change: Guards shows each part of Entra Policy Suite as Testing after an update that changed it, and Stable after 3 good days.
- Change: the menu has at most four tabs per area. Operations is gone: Runs, Guards, Jobs & schedule and Backups are under Home; Audit and Identity Gaps are under the new Security area. Other pages are buttons on their tab. Every old link still opens its page.
- New: Administration > Alerts & reports > Notifications - per person, the page the mail button opens, each report and alert type on or off, and the lowest alert severity. Nothing set means every mail as before; a high tamper value and a missing break-glass exclusion always arrive.
- Change: Alerts & reports also lists the mails Entra Policy Suite sends by itself (Get Started, data quality, tamper detections, guard holds) with recipients and next run.
- Change: report and alert mails show their times in your installation's time zone, with the zone named.
- Change: Security > Release timeline names an image-only security update by Microsoft's base image.
- New (owner decisions 15f4b90b "Approve all as listed" and 48ae1150 "Approve the two queue rights", 2026-12-10): the support query for Invardia support - a fixed set of read-only views of your installation's own data, read by a separate job only when Invardia support asks for one of them. It switches on when Invardia enables it and your installation has its one-time grant; until then nothing runs. The earlier support read stays in place until the new one has answered once.
- Permissions (from the rights list): a new managed identity id-eps-support-read with AcrPull on the installation's registry, Storage Queue Data Message Processor and Storage Queue Data Reader on the queue eps-support-query only, and a read-only database user (SELECT on the epssupportread views, EXECUTE on the support query journal, VIEW DEFINITION, no access to the eps schema); the Invardia Support app gets Storage Queue Data Message Sender on the queue eps-support-query only. No new Entra permission.
- Database: one new table for the notification settings, one new column for the release timeline, and the support query's views and journal, added by the update. Your installation updates by itself.
## 2.1.118 - Sign-in proof on every change, steadier updates
- Owner decision 2026-12-10 (9526ef9d, option B): "Sync: In sync / Slightly off / Out of sync".
- Change (security): each change uses its own sign-in proof. A request the web app refuses for your role or the page's check does not use the proof, so the page can send it again.
- Change: when the sign-in proof cannot be checked, a change is answered with a plain "try again in a minute".
- Change: the engine clears sign-in proof records older than two days on each scheduled check.
- Change: the database setup confirms the web app may record sign-in proofs before the web app is updated.
- Fix: the engine asks for "update now" on every scheduled check while updates are on; a check that could not ask records why in its run.
- Fix: the "Job run limits" setup control is measured from the update job's own read, no longer always "unknown".
- Change: the Entra rule spot-check for target groups looks at a bounded sample of users and devices instead of loading all of them.
- Change: the "Target groups out of sync" alert, its mail and its check use the Sync wording (owner decision 9526ef9d).
- Change: Export-EpsConfig, Import-EpsConfig and Install-EpsHybridWorker check the downloaded release against Invardia's signed release record (SHA-256 and size) before they run it, and print where it came from.
- Database: one new permission inside Entra Policy Suite's own database (the web app may add sign-in proof records). No new Entra or Azure permission. Your installation updates by itself.
## 2.1.117 - A person picker everywhere, a sign-in proof per change, Targeting Packages finished
- Owner decision 2026-12-10 (framework WIZARD-1 v2): "where is the dropdown so i can select a person everywhere in the gui" / "this is a framework design requirement that i can use dropdown to select people".
- Security: includes the fix for a High security finding (removes unused Microsoft developer tools from the image) - first shipped in 2.1.116, which never reached your release ring on its own.
- Fix: Export-EpsConfig, Import-EpsConfig and the other configuration scripts failed to sign a person in with "Cannot validate argument" / "The variable cannot be validated" since 2.1.89. Fixed. Until this version, import and export of a configuration in the web app (Settings > "Import a configuration...") was the way around it. A new build check refuses any script that changes one of its own checked parameters.
- Change: every person, group or mail field in the web app has the search-by-name list, and accepts a typed address. Break-glass account, CA Analyzer "Alert to", package second approvers, group-rule test user, targeting trace and "Who (responsible)" got the list in this version.
- Change: alert mails about runs and about the hybrid worker can go to a mail-enabled group or an address outside the tenant; those mails leave out the tenant id. Alerts about your own root certificates go only to people with a role. Every mail with tenant data ("Mail this", tamper, Conditional Access findings, waiting changes, target groups) still goes only to people with a role in Entra Policy Suite. A refused recipient is named with the reason when you enter it, when you save and in the subscription's "Last check".
- Change (security, framework SECURITY-BASELINE-1): one sign-in proof belongs to one change; a proof used for another change is refused. A refused change shows the server's reason in the browser.
- Change: Export-EpsConfig and Import-EpsConfig download exactly the version your installation runs (test builds of your release ring included), not the newest public version.
- Change: the support scripts are each one self-contained file (framework SUPPORT-DL-1); the configuration scripts and the hybrid worker installer stay small launchers that download the version you run.
- Change (framework GUARD-STRICT v2): after an engine update, Strict mode records a change that reaches half of a limit as a warning under Guards > Data quality and in the daily data quality mail, with what to check. Limits stay as you set them and no work stops.
- Change: Targeting Packages - Intune devices are matched to Entra devices (devices enrolled twice and shared devices are flagged); the limit of 15,000 dynamic groups is checked before a group is made; a hand-picked member can have an end date; a SuperAdmin can set the words used in group names; a sample of a dynamic group's members is checked with Entra where EPS and the group disagree; a rule changed by hand on the Groups page is shown with who changed it; groups are created in batches; run items and lists load faster; the status words are "In sync / Slightly off / Out of sync" (owner decision 9526ef9d).
- Change: the private-install network check imports its image again unless the registry tag reads back at the pinned digest.
- Change: the 5-minute support job stops after 270 seconds; for 24 hours after an engine update the installation reports every 15 minutes.
- Fix: a wrongly formed enrollment key in the installer gets the installer's own message.
- Database: two new tables for Targeting (device map, spot check) and one for sign-in proofs, added by the update. No new permission. Your installation updates by itself.

## 2.1.116 - The engine image no longer carries unused developer tools
- Owner decision 2026-12-07 (framework COMMUNITY-IMAGE-PATCH-2): "security + stability deviations is #1 prio" / "all solutions and all customers running the latest secure image, if not fix it".
- Security: the engine image no longer carries the developer tools from Microsoft's image (DotnetTools). They were never used by Entra Policy Suite, and one of them held a library with a known security issue (Microsoft.Bcl.Cryptography 10.0.2). The image build now fails if that library is in the image.
- No new permission, setting or database change. Your installation updates by itself.

## 2.1.115 - Safer sign-in evidence, private installs that finish on their own, shared root-certificate wording
- Owner decision 2026-12-09 (EPS session, on a private install): "you run cmdlet" / "1" (that install's stops are fixed in the installer).
- Change (security, framework SECURITY-BASELINE-1): how a change that waits to run proves who asked for it was strengthened. A request that was waiting during the update must be asked again.
- Change: a configuration import sent by script is refused with "ask again from the web app or the script" until this version reaches your release ring publicly; nothing is changed. Until then, import a configuration in the web app: Settings > "Import a configuration...". Exports by script keep working.
- Change: a change in the web app asks the browser to renew its sign-in when the sign-in is about to end, then goes on by itself.
- Change: a change sent without a sign-in proof EPS can check (for example from an MCP client or Cloud Shell) is refused at once with the reason; nothing is queued. Make the change in the web app or with the current script.
- Change: an application (the API for applications) can no longer make a change - settings import, a support fix or a support setting is refused with the reason and nothing is changed. Reading is not affected.
- Change: on an install whose sign-in uses version 1 access tokens, the update keeps only the app's own address as the accepted audience of the web app's sign-in, read back after the change. A client of your own must ask for a token for api://<the app's client id>/... (the EPS scripts already do). The web app may restart once during that update.
- Change (security): the web app's sign-in checks were tightened on the API for people and on the API for applications.
- Change: the support link reports which token version the web app's sign-in uses (1 or 2).
- Fix: a private install whose network already has a DNS zone link under another name uses that link instead of stopping ("A virtual network cannot be linked to multiple zones with overlapping namespaces").
- Fix: a private install imports the network check image into its own registry by itself and leaves the registry as private as before, checked after every import.
- Change: your own root certificates (customer trust layer 1.0.4): the setup script, Settings, Home, the alert mails and the network check use the same words as every Invardia product.
- Change: removing your root certificates (-Remove) takes them off every part, deletes them from the install's key vault (recoverable, never purged) and marks them removed. Setting them up again restores and replaces them.
- Change: when your root certificates cannot be read, the update job and the web app keep the current setup, and the support link says why.

## 2.1.114 - Fewer stops and quieter alerts: only a change that does not heal waits, a faster and quieter tenant check
- Owner decision 2026-12-09 (EPS session): "Kill these guards that block my business" / "1b 2 agree".
- Fix: a group no Conditional Access policy and no Intune assignment uses is filled at once, without a safety stop. Since 2.1.111 this did not work: the check that the policy and Intune reads were complete always failed, so every group counted as used and every first fill stopped.
- Change: only a change that does not heal by itself waits for a review (framework rule BLOCKERS-VS-ANOMALIES): a mass removal from a group a policy uses (more than the larger of 50 members and 10 % of the group), a run that would empty such a group, and every change to the break-glass group. Only the removals wait; the additions of the same run are written.
- Change: emptying a group a policy uses always waits for a review, however small the group. A group nothing uses may be emptied.
- Change: a run where only removals wait, and its additions were written, is shown as "Partly held: N removal(s) wait for a review; M addition(s) written", not as a held run.
- Fix: a stop mail that could not be sent (mail not set up, or a send error) is tried again at the next run. A stop of every write in the tenant still mails at once.
- Change: additions and first fills never wait. They are written, journaled, and can be undone on the run page. A large addition is shown as an anomaly line on the run page instead.
- Change: "Hold the first fill of a group for a review" is now off by default. The first-fill stops that are open are closed at the next run and their groups are filled.
- Change: a stop raised under the old rules (for example a large addition, or one removal from an exclude group) is closed at the next run. The change is checked again under the new rules.
- Change: each stop says in numbers why it waits: the removals, the group's members, and the limit.
- Change: at most one "Action needed" mail a day per install, listing every held change. A stop of every write in the tenant still mails at once.
- Unchanged: the kill switches, Undo, and the break-glass account protection. A break-glass account is never taken out of an exclusion and never put into an include group.
- Owner (ticket SUP-2026-00997, on the mail "[PROD] internal - Warning: Data quality alert"): "I dont see why these numbers are a warning ?????".
- Fix: the Data quality alert no longer warns about the number of changes a run planned or made (Planned / Applied). A Targeting run that moved 267 group members after three quiet runs did its work - that is not bad data, and a dangerous volume is already stopped by the Targeting and tagging safety limits. The alert now judges only the objects EPS read (a big drop or jump) and failed writes (only when they rise; fewer failures is good news).
- Change: each number in the Data quality alert mail now says in plain words why it is a warning and what to do.
- Owner report 2026-12-09 (Get started, Check the tenant, Break-glass): "bug" / "same user".
- Fix: a break-glass account whose own setting does not say "password never expires" was shown as "to check: the password expires", even when its domain never lets passwords expire. The check now reads the domain's password policy: never expires there = fine; expires there = to check, with the days. When the domain's policy cannot be read, the account is fine with a note: set "password never expires" on break-glass accounts if your domain expires passwords.
- Fix: Get started now shows a break-glass account spelled as in Entra (upper / lower case), so the heading and the break-glass list name the same account.
- Fix: Global Administrator given through a role-assignable group now counts. Global Administrator only as eligible (PIM) is said plainly: a break-glass account needs it active and permanent.
- Change: when a Conditional Access policy does not exclude the break-glass accounts, the heading names the policy (up to three, then "+n more").
- Owner decision 2026-12-09 (EPS session, on Get Started > "Check the tenant"): "what is the problem" / "why is the chk so slow, when you run many parallel steps" / "you can make scale out to many parallel thread".
- Fix: empty groups are no longer flagged. A target, pilot or exclude group that exists but has no members now shows ok, "empty (0 members) - fine unless you expect members", and no longer counts as "to check". Still to check: a dynamic group whose rule is paused or differs from the stored one, and an empty pilot group while a policy of its template is On.
- Fix: the tenant check is faster. It now reads the groups and their member counts 20 at a time in one Graph request (Graph $batch), sends up to 6 of those requests at the same time, instead of one by one, and waits and tries again when Graph says it is busy.
- Change: when your own root certificates cannot be read, the alert mail and the Home line now say "The customer CA certificate in Entra Policy Suite cannot be read" - "Entra Policy Suite could not read your company's CA certificate on its last check, so it kept the current setup unchanged. Ask Invardia support to check it." (the same words in every Invardia product).

## 2.1.113 - Your own root certificates for a private install behind TLS inspection
- Owner decision 2026-12-09 (Invardia session): "this is an optional security option that must be opt-in with support to onboard thrugh the support app + cmdlets during setup" / "no gui option, but info and alerts should be shown in gui. we must also get warnings when the cert expire".
- New: your own root certificates (opt-in, for a private install whose firewall inspects TLS). Invardia sets them up with you with Set-EpsCustomerTrustCa.ps1 (-WhatIf first; -Remove turns them off). They are kept outside the product image, in the install's own Key Vault, and carried by every job and the web app after every update. The web app holds its own copy of the checked certificates, so it never needs a Key Vault right.
- New: the Settings page shows "Your own root certificates: on / off" with each certificate's subject, SHA-256 thumbprint and expiry (read only). Home and the alert mails warn when a certificate expires within 30, 14 and 7 days and when it has expired: one mail per stage, no daily repeat.
- Change: the heartbeat to Invardia carries the certificates' subject, thumbprint and expiry (never the certificates themselves), so Invardia can warn you in time too.

## 2.1.112 - EPS groups or Entra dynamic groups per policy and Intune object, Intune stages, exact member checks
- Owner decision 2026-12-09 (EPS session): "it makes no sense at all to show the migrate on the group, that is not how a it admin works" / "it must be possible to swtich easy between eps assigned vs. entra dynamics groups in fx ca policy and intune config" / "i'm missing the same action opportunity in intune with pilot, switch to other groups etc" / "i have not accepted any migration and it will alwats be per policy".
- New: every Conditional Access policy and every Intune object has "Use EPS groups ..." and "Use Entra dynamic groups ..." in its Actions menu, both ways, one policy or object at a time. An action that cannot run yet is shown greyed with what it needs. A missing EPS group is made and verified first; then the plan, one confirm, a backup, the switch and a read-back.
- Change: "Move to its EPS group ..." (2.1.110) is now "Use EPS groups ...", and works back too ("Use Entra dynamic groups ..."). Going back to a paused Entra dynamic group offers "Resume it now" first.
- Change: Move to EPS groups no longer migrates or rolls back in bulk ("3. Migrate" and "Roll back" are gone). It still builds the EPS groups, verifies them and pauses old groups; a policy moves from its own Actions menu.
- New: a Targeting card on each Conditional Access policy page (Include / Exclude groups, filled by Entra or by EPS, members, expected and the gap) and a Groups column (EPS groups / Entra dynamic / mixed) with a filter on the policy list.
- New: Intune > Assignments has an Actions menu per object: Move to Pilot 1 / Pilot 2 / Pilot 3 / Production, Use EPS / Entra dynamic groups, Unassign, Roll back the last change. A stage move keeps the intent and assignment filter of the groups it replaces (and refuses when they differ or would uninstall); a move to Production removes only the pilot groups. Unassigning the last include needs "remove all assignments" ticked.
- New: an "Assigned" filter on Intune > Assignments (not assigned / to EPS groups / to Entra dynamic groups), and every tile there is a filter.
- New: the groups list shows Expected, the Dynamic group and its gap, the Assigned group and its gap, and Dynamic vs Assigned from the member verify (with its age), side by side by default. A gap is green only at 0, sorts and filters. A "Compare twins" tab on a group lists who is only in the Dynamic group and who only in the Assigned group, with CSV / Excel export.
- Change: "Match" now means exactly the members expected (gap 0); a small difference is shown as "Small difference", never green. "In step" is gone.
- Change: the audit row of a twin build reads "Twin groups created: <names>".

## 2.1.111 - Faster pages, fewer stops and clicks: unused groups fill by themselves, no reason boxes, stops let through together
- Owner decision 2026-12-09 (EPS session): "there is simple too many blocking that kills the product" / "how can i release all guards in one go" / "can i chg a value so it release autatically" / "and turn off all the reason shit, i hate it".
- Change: a group that no Conditional Access policy or Intune assignment uses is filled without safety stops (also an unused break-glass twin). Stops already open on such groups close by themselves at the next run. Break-glass accounts stay protected in every group.
- New: on Safety stops, tick several stops (or "Select all shown") and let them through together, with one preview and one click.
- New: a run stopped by a safety limit lists its stops on its own page, with "Let it through once" and "Change the limit ...". The wording "Stopped by a safety limit" / "Let it through once" is used everywhere.
- New: setting "Hold the first fill of a group for a review" (on by default). Switching it off closes the open first-fill stops at the next run; the size and mass-change stops still apply.
- Change: no reason is asked anywhere; the audit records "no reason given". The plan, the confirm click and the typed confirmation of a delete stay.
- Change: after an update, strict mode only warns: the limits stay as set, and a run that halved limits would have stopped is marked so on its page and on Guards.
- Change: safety stops are no longer listed among switched-off settings.
- Fix: membership runs showed "Preview only" while Entra Policy Suite filled groups; they now show Apply.
- New: the web app answers several requests at the same time (4 workers), so pages no longer wait behind each other; its health check always answers at once. Peak memory with 4 workers is about 500 MB of 1 GB.
- Fix: each page asks for the same data once (the Runs page asked up to six times on installs with Pro features).
- Fix: the runs that need attention load about 30 times faster on large installs.
- Internal: a page-speed check in the release gate (at most 5 requests per page; SQL routes under 0.5 s). Named exceptions: the five EPS-assigned groups list routes and the settings read are held to 2 s (they build their rows in PowerShell; 250-634 ms measured) - follow-ups PERF-TGT-LISTS-1 and PERF-SETTINGS-1 bring them under 0.5 s. The release reports the web app's slowest routes after each update.
## 2.1.110 - Home opens at once; template differences; break-glass findings you can accept; group work in fewer clicks
- Owner decision 2026-12-09 (EPS session): "yes build the cache" / "yes C" / "where is the view button to show the differences and what to fix" / "it is used so it should be managed" / "multiselect delete group option if it is not used anymore" / "why a cap" / "just create them + verify"; decided by mail: 70c8f69b, 6ac8f69b, 371072cf, 6dc8f69b.
- New: Home opens in about a second. Its numbers are worked out after each run and kept, and every tile shows when its number was last updated. A number not worked out yet says "unknown".
- New: "differs (N)" on the Conditional Access list opens what differs from the template (setting, template value, your value, what to do), with "Make it like the template ..." through the policy's own Edit.
- New: a SuperAdmin can accept a break-glass finding for 90 days with a reason. It is hidden as accepted and comes back by itself when the policy changes or the 90 days end.
- Change: no break-glass finding for a policy that cannot reach the break-glass accounts: one that blocks only device code flow or authentication transfer, or one that includes only named users or groups that hold none of them.
- New: "Move to its EPS group ..." in a Conditional Access policy's Actions menu when its group has an EPS-assigned twin and EPS fills groups is on.
- Change: a group whose name does not follow the naming but that a Conditional Access policy or Intune assignment uses is managed by its use. It keeps its name; "Rename to the standard name ..." is optional.
- New: "Unmanaged groups" is now "Not linked - can be deleted": tick the groups nothing uses and delete them (SuperAdmin, plan, reason, typed confirmation). Each group is saved first and can be restored for 30 days. The Members column is filled.
- New: while EPS fills groups is on, Entra Policy Suite creates every missing twin group and checks each pair. Move to EPS groups has "Create missing twins and verify now".
- Change: pick any number of groups for a group action. The plan is worked out 50 at a time and shown as one, and the change is sent in parts with a progress line.
- Fix: Intune groups that use the Autopilot order id (devicePhysicalIds) or the MDM app id (deviceManagementAppId) can now get an Assigned twin: Entra Policy Suite reads and compares both.
- New: Move to EPS groups filters by step, twin, verify result, linked or not, moved and rule.
- Fix: ticking a row no longer reloads the list or jumps to the top. "Select all N shown" selects every row the filter shows.
- Fix: the named-locations job finds its locations by their id. When two locations share a name, the run succeeds with a warning, and Operations > Named locations has "Remove duplicate ...".
- Change: Settings shows the "EPS-assigned groups" areas as one area with sections. Values Entra Policy Suite keeps for itself are no longer on the page; a SuperAdmin finds them under "Engine state".
- Fix: on Home's "The last run of each job", jobs that write no tags (for example Backup) no longer show "Writes tags".
- New: a new install sets up its alert mail sender (a shared mailbox) by itself.
- New: Invardia support can change a short, fixed list of diagnostic settings during an open support session; every change is logged and mailed to your admins.
- New: Invardia support can read a summary of the database's performance (totals only, no data).
- Change: a SuperAdmin can release a held run from the Guards view by default.
- Change: troubleshoot support access is read only.
- Fix: when Entra Policy Suite cannot tell when it last mailed, it sends no mail instead of mailing again.
- Fix: security updates from Microsoft are described by Microsoft's image, its version and its release date.
- Fix: an update that names an invalid version is refused and logged; nothing is installed.
- Fix: Go live, deploying templates in bulk, retrying a hybrid worker change and undoing a targeting run ask for a reason again before they change your tenant (the reason box did not show unless notes were switched on). "Back up now" no longer asks for one: a backup only reads.
- Change: "Not linked - can be deleted" also leaves out a group that is a member of another group, assigns licences or has app role assignments. Restore makes a new group with the saved name, rule, members and owners.
- Internal: the release sends its proof request right after ring 0, confirms the runs completed, then makes the ring 1 call at once (Invardia holds it until its quality check passes); Community gets image-only security updates on every ring like Pro; release tools refuse an invalid version; old build-registry images are removed by the publisher app only.
## 2.1.109 - Held-run and data quality mails on by default; named locations Microsoft cannot take are reported
- Change: the mail when a guard holds a run and the daily Data quality alert mail are on by default (were off since 2.1.104). A setting you switched off stays off.
- Fix: a service tag with more than 2000 IP ranges, or a range wider than /8, is not sent to Microsoft (it would refuse the whole named location). Its named location keeps its last ranges, and the run log says which tag to replace with a smaller one, for example a regional tag. A failed named-location write now reports its own code (eps-rule-0106) with the kind of failure, instead of an unclassified error.
- Fix: a job the engine check could not start (its queue refused or timed out) reports its own code (eps-run-0105) with the queue and the cause; a CA Policy Analyzer run that could not evaluate some users reports eps-rule-0103.
- Internal: EPS's internal job images are built and re-pointed by the publisher identity only; the speed check before ring 1 measures internal and counts its proof run, the small customer install is measured before rings 2 and 3; the Community publish client is pinned to Invardia's newest; after a Community publish the public install link is read back.
## 2.1.108 - Home opens with fact tiles; mails link to the result
- New: Home opens with fact tiles: users and devices in the last tagging runs, identity gaps High and Medium, adopted Conditional Access policies with drift and break-glass findings, guard holds, jobs that need attention, and the version with its update ring. Each tile opens its page; what needs attention is listed below. A fact that could not be read says unknown, never 0.
- New: every alert, warning and report mail has a link, "Open in the web app", that opens the result (the CA Policy Analyzer mail opens the analysis itself when one policy is impacted). Before, only the support link and update jobs knew the web app's address, so the other jobs' mails came without it. A job learns the address after the update or support link job has run once.
- Fix: a user tagging rule that names an Entra group that does not exist is now reported as a rule to fix (eps-rule-0105), naming the rule and the group, instead of as a tagging source that could not be read (eps-src-0101). A source that really could not be read is still eps-src-0101.
- Fix: when Invardia releases an older version as a rollback, the update job now installs it. It moves to a lower version only when Invardia's release itself says it is a rollback; any other lower version is left alone.
- Fix: the update job's clean-up of old images now also removes an image that was locked: it unlocks it first, then deletes it, and says so in the update log. Images younger than 24 hours are kept.
- Change: how often the web app restarted and failed its health check in the last hour and day is reported to Invardia with the heartbeat. The support link job reads the web app's restart counts every hour, and the update job reads the web app's log each night. The last hour comes from the newer read; the last 24 hours take the higher count of the two. When it cannot be read, nothing is sent.
- Fix: on Home, a fact that could not be read says unknown: the guard holds when their read fails, an identity view with no count, and the drift and break-glass findings until the CA monitor has run once.
- Fix: when the engine check cannot hand a job its start message because Azure Storage timed out or answered with a server error once, the check now ends Succeeded with a warning and the next check tries again. Only when the same job's message fails on 3 checks in a row is the check reported as partly failed, naming the queue.
- Fix: the data health report sends the time its state began as an ISO date on every cycle (from the second cycle it was sent in a local date format).
- Change: the setup report says why a check is unknown (for example the read failed this time, or the job has not run yet), from a fixed list.
## 2.1.107 - The web app stays up while pages load; unknown device views are said as unknown
- Fix: a busy Home page could make Azure restart the web app again and again ("The app is restarting"): the web app answers one request at a time, and its health check waited behind the page's many requests.
- Fix: a page now sends at most four requests at a time; the rest wait their turn. A change you click goes before waiting reads.
- Fix: Azure now waits longer before it restarts the web app: the health check may take 10 seconds and has to fail 6 times in a row (was 3 seconds and 3 times), and the first check comes after 5 seconds. The health check path is unchanged. New installs get this, and the update job sets it on the web app of an existing install and reads it back.
- Change: the setup report, the data health verdict and held-run records are switched on by default (Settings > Invardia support link). The setup report is sent; the data health verdict and held-run records are sent once Invardia accepts them (until then they are tried once a day, without an error). A setting you switched off stays off. Only an install with its own Invardia key sends them; an anonymous Community install sends nothing.
- Fix: the yellow "switched off" bar on each page lists only what someone switched off that normally runs; a feature that is off by default is no longer listed. The bar has a Hide button; it comes back when its list changes.
- Fix: in the identity report, a device view whose device list could not be read says "unknown - the device list was not read since <date>" in the menu, never "nothing found"; the High and Medium cards name such views; its export starts with a line saying the result is unknown since that date; and the next complete report shows no false "+N since the previous snapshot" against it.
## 2.1.106 - Rights not needed are not missing; the identity report holds only what a failed read feeds; service tags read again
- Fix: a feature write right (User.ReadWrite.All, Device.ReadWrite.All) whose feature writes nothing - tagging in Preview, the tamper monitor without automatic restore, or the feature off - is reported "not needed", never "missing", on the Optional components page and in the update job's rights check. A right still held is reported as held and kept; nothing is removed.
- Fix: when the Exchange (or Intune) read is refused because its right is missing, the identity report is now written. Only the mailbox type column (or the device columns and the Devices list) keeps the values of its last read, with that date, for at most 7 days; after that it is unknown. A user whose value is unknown is left out of the views that depend on it, and each such view says how many. A part not read for 7 days is reported once (eps-src-0106). The run stays partial; it sends no workbook mail and no Log Analytics rows.
- Fix: the named-locations job reads Microsoft's published service-tag file again (it is served as a file, and was read as its raw bytes). Microsoft's service-tag API stays the first source; each source that fails says why. A run that can read no source changes nothing and reports its own code (eps-src-0105) instead of the general one.
- Fix: the update job records the sequence of the release it applied; a release offered under an older sequence than the one applied is not installed, and one that would install nothing is read as before.
- Internal: the release tool's proof request to internal is sent once per version (a re-run skips it), and Invardia's base-image check that stays unavailable after its retries is reported as "send it again later", not as a failed ring call.
## 2.1.105 - The identity report keeps going without the Exchange right; write rights only when something writes
- Fix: when Exchange refuses the engine (401 or 403: Exchange.ManageAsApp and the Exchange Recipient Administrator role missing), the identity report no longer fails. The run is partial, the last complete report stays, and the run log names the right and the command that grants it (Grant-EpsEnginePermissions -Exchange). Any other Exchange answer still stops the run as before.
- Fix: the tagging write rights (User.ReadWrite.All, Device.ReadWrite.All) are needed only when tagging is in Apply mode, and User.ReadWrite.All for the tamper monitor only with its automatic restore on. Tagging in Preview writes nothing, so Get Started no longer lists these rights as missing; a new install in Preview gets no Device.ReadWrite.All. Choosing Apply still asks for the grant first.
- Fix: a work job started without its queue message now logs "nothing to do" as a warning instead of a silent success.
- Fix (switched off by default): a Key Vault value handed over from the web app that can never be stored (its integrity check fails, or the Key Vault refuses to open it) is removed and recorded as refused; a failure to record it is logged.
- Fix: the "Install new versions" off text says exactly what the off setting still does (one anonymous read of the signed release channel; at most the version the install runs is sent with it). The unused "Support access through the database's own step" setting is no longer listed.
- Fix: the Get Started step "Every role runs as its standard identity" says when its last read was made by an earlier version, and the update job always records which roles it read.
- Off by default (built, switched off until Invardia serves it): the updater takes Microsoft's image patch of the version it runs from the separate imagePatch answer, only when it is signed, made for the running version (named inside the signed part) and for this install's ring, and is a newer image-only build of that version.
## 2.1.104 - Security patches for the version you run; the right named before you save
- New: every install gets Microsoft's security patch on the code version it runs (an image-only patch of that version), as soon as Invardia serves these patches; Community installs get the unattended security patches as Pro does.
- New: a setting that writes in your tenant (tagging Apply, automatic restore, the stale-account disable) checks the engine's right before it is saved; a missing right shows the grant command and nothing is saved.
- New: "Targeting Groups" is now called "EPS-assigned groups" in the menu, the settings, the mails and the docs; addresses, setting keys and job names stay.
- New: Administration > System Documentation (made by the update job, export PDF or JSON); a progress bar and expected end for running jobs; Operations > Guards (what a guard holds, the guard mode, the data quality checks).
- New: switching tagging on while differences against your v1 import are open asks you to confirm them by name.
- Off by default (built, switched off until decided): the mail when a guard holds a run, the daily Data quality alert mail, releasing a held run from the Guards view, raising job sizes by themselves, setting secret values in the web app, and sending setup, health and guard records to Invardia.
- Fix: the update ring follows Invardia's record of it; a license that could not be installed is shown on the License page; deleting a group checks its live Intune use (and stops when Intune cannot be read); Undo this run is refused when the run's changes are not the ones shown; every interval job counts its next start from when it finished.
## Security update: Microsoft's .NET 10.0.16 SDK image (8 Dec)
FIX-ONLY: defects only - no feature, right, setting or schema change
- Security update: the engine's container image moves to Microsoft's newest base image (.NET 10.0.16), with the security fixes Microsoft published. The same code as 2.1.103.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## 2.1.103 - Works out of the box; move to EPS-filled groups step by step; work starts when there is work
- New: on by default (a setting you chose stays): user and device tagging (Preview), tamper monitor (automatic restore on new installs; existing installs keep it off, and Get Started recommends it), CA Policy Analyzer, Conditional Access monitor, identity report, per-user sign-in methods, targeting read, membership engine (computes only) and the targeting reports (weekly).
- New: one switch "EPS fills groups" (off by default - Entra dynamic rules fill the groups) replaces the per-package live, linked-groups and second-approver switches; one guard set for every EPS-filled group: big changes held, never emptied or written from an incomplete read, first fill previewed, break-glass accounts kept, and the undo of a run.
- New: Targeting Groups > Move to EPS groups - build the twins, verify the members match, move CA policies and Intune assignments (plan, backup, confirm, read back), pause the old dynamic groups; one-click rollback.
- New: delete, pause / resume and multi-select on the groups, and rename to the new prefix, each planned and read back.
- New: the engine wakes when work waits (a save, commit, Run now, a finished job with requests behind it); the timer remains only for scheduled starts and the directory check.
- Existing installs keep automatic restore off and user and device tagging as they were (Preview, or off where Apply was chosen but tagging was never switched on). The Get Started tenant check names any write right the engine needs for what is switched on, so you can grant it.
- Fix: a throttled run is shown as throttled, not failed; a failed AD write is retried once when its cause (schema or delegation) is fixed; the Hybrid worker page names its hourly update and only warns when it missed; every Container Apps write uses api-version 2025-01-01; the heartbeat carries the error code per step, alerts, capabilities and licenses.
## 2.1.102 - Get Started is a real wizard; a private network install names TLS inspection
- New: Get Started is a step-by-step wizard. Each step holds the real fields and actions (mail, break-glass, groups, adopting your policies, tags, the hybrid worker test, templates) and saves through the same route as its own page; Previous, Save & next and Save & exit; done is worked out from the data; the step is in the address.
- New: when a firewall inspects or breaks HTTPS (TLS/SSL inspection), the installer and its check from inside the network say so, name the host and list the hosts to allow on TCP 443 and exclude from inspection. The install guide has a "Firewall and TLS inspection" part.
- New: new users and devices are tagged within minutes: Entra Policy Suite reads only what changed in Entra and tags those; the daily full run still checks everyone. (Also tag a user / a device at once when it changes is now on by default; switch it off in Settings > User tagging / Device tagging.)
- New: Get Started > Break-glass accounts has one button for the policies that do not leave out your break-glass accounts: it shows the plan per policy (adopted, Exclude before and after, can apply and why not), then a SuperAdmin applies it one policy at a time through each policy's own Edit (backup first, read back), stopping at the first that is not done; CA095-CA099 never get the exclusion in production (their pilot stages keep it, as the templates do), and one that has it gets it taken out. The step shows one line and the button; the details are behind "Show details".
- Fix: after a save the page follows the change - Saving, Applying, then Applied ✓ with the result (a setting: the value read back from the store), or Not done with the reason - and no longer promises 5 minutes; a change usually applies within a minute. After 3 minutes the page says it is still being applied and that the result is in the audit trail.
- Fix: an export that is too big for the page is now refused at once, without reading the rows first, so the web app keeps answering.
- Fix: an update that installs a new version (10-15 minutes) is no longer reported to Invardia as a long-running or stuck run.
## 2.1.101 - Pages load quickly again: the list of what is switched off is prepared by the engine
- Fix: the bar at the top of each page that names what is switched off is prepared by the engine (about every 15 minutes, and at once after a settings change; just after the update the page says it is being prepared); the web app only reads it. Since 2.1.99 the web app worked the list out itself on every page, which on a busy install could keep it from answering for a while (pages said "Loading ... still waiting").
## 2.1.100 - An install in a private network finishes from anywhere: its checks and database setup run inside the network
- Fix: in a private network (-PrivateNetwork) the DNS check of the private endpoints and the database setup run inside the network as one-time Container Apps jobs, started and read back through Azure. The machine that runs the installer needs no line of sight to the private addresses any more; before, the install stopped at the DNS check when it ran from outside the network.
- Fix: the images those jobs use come from the install's own private registry (copied in by Azure first), so nothing inside the network pulls from a public registry.
- Fix: running the installer again continues from the first missing step; what Azure already shows as complete is skipped, never created again or deleted.
- Fix: at the end the installer lists each destination the network blocked, with source, destination and port, and says separately when the network's DNS servers cannot resolve a public name (also in network-hand-off.txt).
## 2.1.99 - Create and fill your targeting groups from Entra Policy Suite, and see on every page which setting is off
- New: Targeting Groups > Definitions - define a group per package and create its Dynamic group, its Assigned group or both. Entra Policy Suite fills an Assigned group itself, at once (Entra can take up to a day to fill a Dynamic group in a large tenant). Create Assigned twin is offered on a Dynamic group without one. Creating a group is your action: a preview with the name, the rule and the expected members, a reason, and a SuperAdmin (or a package Manager when the package allows it).
- New: the condition configurator - per group, the dimensions and for each the condition (equals, does not equal, starts with, contains, is one of, matches) and the values, with the group name, the Entra rule and the expected members shown while you edit.
- New: Targeting Groups > Groups (every targeting group with Edit logic, Add / remove members, Create Assigned twin, Check and the twins side by side) and Package settings.
- New: custom packages (Pro) - a SuperAdmin creates and edits them: naming, dimensions, group types, managers and second approver.
- New: a Conditional Access policy's Actions menu has Change targeting when a group it uses has a Dynamic or Assigned twin, in both directions, with a preview of who enters or leaves.
- New: every page shows at the top which setting, switch, licence or grant it depends on is off, what that stops, and where an Admin turns it on.
- New: Passkey rollout - choose which personas it counts (users, admins and break-glass accounts by default), take a person out or put one in with a reason, see who is ready and who is not, and who outside the scope already has a passkey.
- New: Export Excel next to every Export CSV; Mail this sends a report daily, weekly or when it changes, and alerts per kind, to people with a role in the app (Administration > Alerts & reports).
- New: an Admin removes a hybrid worker that no longer reports, with a note (optional). The failed AD changes card shows the last 7 days; older ones can be marked as handled.
- Fix: groups whose rule reads your tags (extensionAttribute6, 7 or 8) show their expected members again - one account that Microsoft Graph returns without extension attributes no longer blocks the count.
- Fix: a tagging rule on a group that does not exist counts as not a member again, and the run names the group; before, the run left those tags as they were.
- Fix: the Dimensions page loads; the column filters show their values and counts; every page says Loading until it is drawn and names a request that fails.
- Fix: the menus are named Targeting Groups and Identity Gaps; Tamper Detection of Attribute Changes and License optimization (disabled users or no sign-in) are named for what they show. Old links open the same pages.
- Fix: when new work jobs of an update wait for the one-time queue grant, the update says so, with the jobs and queues, instead of "nothing to do".
## 2.1.98 - The docs describe the Rules and Tag values pages as they work now
- Fix: the docs describe the Rules page's default view, one row per rule as in v1, with the tag type and its extension attribute, the values for AD-synced and cloud users, and the conditions.
- Fix: the docs describe the Tag values page with users and devices apart, the overview of which extension attributes are in use, and a card per tag type with its buttons.
- Fix: the docs say the time zone is picked from a list, and that a busy update check waits for the next scheduled check instead of using the install's own ring.
## 2.1.97 - Rules imported from v1 run in your CSV order again, and tagging runs stopped by the safety limit clear by themselves
- Fix: tagging rules imported from v1 with 2.1.93 or older were sorted by persona, so they ran in another order than v1 ran them (top to bottom of the CSV, first match wins) and the mass-change guard held the tagging runs. Once, after the update, the engine puts every imported rule back in its CSV order (the main file first, then the other files, then the line). Rules you made in the app keep their place right after the rule they follow now. A rule set where you moved an imported rule by hand, or that was imported with 2.1.94 or newer (where you chose the order), is kept as it is. Each move is in the rule history and the audit trail ("v1 order restored to the CSV order"), and the run log says how many rules moved.
- Fix: after that, the next tagging run on everyone is a Preview that writes nothing. When it finds no mass change, the older runs on everyone that the safety limit stopped are closed as replaced by that Preview and the attention item clears. When it still finds a mass change, those runs stay stopped and the run log says so; you release a real mass change as before.
- Fix: package roles and licence checks apply to every way a page's data is reached, including large exports built in the background.
- Fix: when the list of people named in the Conditional Access and Intune packages cannot be read, the app uses the last list it read, or asks you to try again in a minute.
- Fix: creating authentication strengths, named locations and break-glass accounts in Get Started, and searching the tenant for named locations and authentication strengths, follow the Conditional Access package role like the other Conditional Access pages.
- Fix: the API reference lists the export routes and the package people picker as routes of the app (they are not in the API for scripts).
- Fix: when your SQL database refuses a step of the database setup, the report to Invardia support names the step and the SQL error and carries its own error code, so support can act on it.

## 2.1.96 - Menus by area with Get Started first, Conditional Access and Intune by package role, safer changes, expected members for almost every Targeting group
- New: the menu is grouped by area - Get Started (first, with its count of open steps), Home, Conditional Access, Intune, Tagging, Targeting, Identity, Operations, Administration, Security (Release timeline) and Help. Old links open the page in its new place, and each page title matches its menu label.
- Change: renamed pages and labels: "Stage" everywhere for a policy's lifecycle step, "In step", "Changes outside Entra Policy Suite", "Waiting for approval"; Policy guidance is a tab on Policies, Groups has a Create groups tab, People & roles has App access and Package access tabs. Report columns, states and rule operators use plain words, and dimension values are edited in a grid.
- New: Conditional Access pages and actions follow the Conditional Access package role, and Intune pages and actions the Intune package role (the lower of the app role and the package role counts). A package with nobody named in it narrows nothing, so access stays as it was until you name people.
- New: "Pilot this policy" on each Conditional Access policy row; a group that may not change members says why.
- New: Intune > Waiting requests lists changes that wait for the one-time write grant, with a count in the menu; the person who asked can run it ("Run it now") once the grant is given.
- New: package access is given to people and groups picked from the directory (by their id), never by a typed name.
- Fix: the hybrid worker's AD permission check asks for every extension attribute your user tag types use, also one with no rules yet, so a new rule never waits for a second AD permission grant. Device tags are written in Entra and need no AD permission.
- Fix: a scoped Apply or undo is measured against the last full Apply and the tenant-wide limits, a filter that matches almost everyone is refused, and an Apply or undo over the change limit needs a SuperAdmin.
- Fix: a Conditional Access change that was sent but could not be read back is recorded as "sent, not confirmed" with its backup, and can be rolled back; a create that timed out is looked up by name before it is sent again, so no duplicates.
- Fix: the monitor for changes made outside Entra Policy Suite recovers by itself when its delta link expires, and a newly watched attribute is not reported as a change.
- Fix: an approved request runs exactly what was approved, and requests waiting more than 24 hours expire (ask again).
- Fix: tables page through large results, have a column chooser and export, sort with the keyboard and show the focus; the stop switch shows only in Dry run and Live.
- Fix: the targeting sync reads every attribute the shipped group rules use (the enrollment profile, management type, device IDs, the management app, the extension attributes of users and devices) - in the daily full read from the list, and for a new object right away - so the expected member count is shown for nearly every managed group. A widened pilot group whose rule is written in an older form is counted by its rule as written; anything truly unknown still shows no count.
- Fix: the first read of users and devices, and the first read after new attributes are added, only sets the starting point and never counts as a mass change. A mass-change stop that such a read raised in 2.1.95 stays in place and is marked "safe to release" on the Targeting page; a SuperAdmin releases it there with the impact preview and a reason.
- Fix: a hybrid worker cycle stops taking new work after 25 minutes, every AD search has a time limit, and a watchdog ends a cycle that runs longer than 35 minutes. The worker's hourly update task stops a worker task that hangs, and the Overview, Jobs and the Hybrid worker page say "worker task hung since <time>".
- Fix: jobs an update creates are made exactly as the installer makes them, so they start from their queue. When the update may not give the queue rights, the job is not made yet: the update says plainly which queue waits for a one-time permission grant and how to give it (Grant-EpsEnginePermissions with -JobQueues, or Invardia support), and it never reports the version as up to date until the job is there.
- Fix: each AD tag change carries its AD user on the change record, and the worker refuses a queued change for another user (changes queued before the update still run).
- Fix: a licence must name Entra Policy Suite in its signed part; a licence without it, or for another product, is not accepted (Community features stay).
- Fix: the Targeting content notices a change that only differs in upper or lower case. Note: above 5,000 synced objects the members view of a group lists its members with their state, but no "missing" list (the expected count still covers everyone).
- Fix: after an update the new version must prove it started (the web app's new revision runs and the support link's first run finishes). One that does not come up is rolled back to the version before it when its database step only added things; otherwise the update is held and support is alerted - old code is never put back on a database a newer version changed.
- Fix: a job a new version adds that waits for its one-time permission grant stops the update before the database step, and the hybrid worker's update gives its self-test 3 minutes and finds an update that was stopped in the middle of its switch.
- Fix: the install takes the enrollment key from a hidden prompt (-AskEnrollmentKey), a file or an environment variable, so it is not kept in the command history.
- Change: every change to your tenant (Conditional Access, groups, Intune, tags written back, a tagging run that writes) needs a reason, in the app and in the API for scripts - a call without one is refused with "a reason is needed" (send `reason` in the body). The API reference says which routes require it. Other changes keep the reason optional.
- Fix: an export of more than 20,000 rows is built by the engine in the background and downloads on the page when it is ready, so a large export no longer holds the web app; such a file holds at most 25 MB (narrow the filter for more) and downloads compressed. An Excel export of the identity report holds up to 20,000 rows; a bigger view comes as a CSV file.
- Change: the mass-change guard limits of user and device tagging are changed by a SuperAdmin only (an Admin sees them).
- Change: a large export of a Conditional Access or Intune page follows the same package role as the page; when the package roles cannot be read for a moment, those pages ask you to try again in a minute.
- Fix: the hybrid worker's setup never removes a database user that has the worker's name but belongs to another identity - it stops and names the user.
## 2.1.95 - The Targeting page loads, and clearer menus by area
- Fix: the Targeting page no longer fails to load ("Could not load: Unexpected end of JSON input") - the targeting content is read once when the web app starts, every targeting call answers in plain words, and a page with nothing synced yet says how to switch the targeting sync on.
- New: clearer menus by area - Conditional Access (Policies, Policy guidance, Groups, Group setup, ...), a new Intune menu (Groups, Objects and assignments) and Targeting (All packages, Custom packages, Dimensions, Why in scope, Unmanaged groups, Reports, Package access). A person sees the items of the packages they may see; old links still open the same page.
- Fix: jobs a new version adds are created automatically by the update - with their queues and the rights on them - when the update identity may do so; otherwise the update log names the missing right.
## 2.1.94 - Targeting Groups for Conditional Access and Intune
- New: Targeting Groups - Conditional Access and Intune packages built from dimensions. Dynamic and Assigned groups sit side by side with the same members (member-level parity).
- New: a group grid with filters and saved views, a twin view of each Dynamic and Assigned pair, the member list with export, and a trace of why a member is in scope.
- New: Conditional Access policy guidance per package (Minimum / Recommended / Optional) with a break-glass check; Intune objects with their assignments and filters, and a linking wizard with presets.
- New: a membership engine with Auto and Manual modes. Everything is OFF or a dry run until you switch it on. Switching to Assigned groups and rolling back are operator actions with a preview first.
- New: access roles and a second approver per package; scheduled reports by mail and as a stored file.
- New: default name prefixes EPS_Entra_CA_ and EPS_Intune_, names with underscores only, and a read-only preview of the renames.
- Fix: the v1 import keeps the CSV row order by default - the first matching row wins, as in v1.
- Fix: tagging rules show their Priority (the processing order) in the list and the grid, and a rule can be moved up or down.
- One permission change: the engine reads Intune configuration, apps, service configuration and scripts (read only). Your installation updates by itself.
- One database change: new tables for Targeting Groups; nothing is removed or changed.
## 2.1.93 - A 60-day trial, and the identity report on large Exchange tenants
- New: start a 60-day trial of Pro - the installer and the install launcher take -Edition Community, Trial or Pro; a trial asks Invardia for its license right after the install, as Pro does. After 60 days the Pro features switch off and the installation carries on as Community; nothing is deleted.
- New: two pages in the docs - "Community edition: the scripts you run" and "Start a 60-day trial".
- Fix: the identity report reads every page of a large Exchange Online tenant's recipients (each page is asked for exactly as Exchange gives it, with the same headers); before, the second page could be refused with "Invalid Operation" and the run failed. The run log names each page, and a refusal has its own code with what to do.
- Fix: database auditing with no filter is set without an empty filter, which Azure refuses.
## 2.1.92 - Get Started as a step-by-step guide, Settings one area at a time
- New: Get Started is a guide of steps, first in the menu with the number of required steps still open. Each step has its own fields, Previous / Save & next, and Import v1 inside its step. Each check names what is missing, worst first, with how to fix it.
- New: the Overview names the next setup step to finish and links to it.
- New: Settings shows one area at a time, with quick links, a search across all areas, and after each save the value read back from the database.
- New: Tag types and rules follow the v1 structure - users and devices apart, one row per rule, the extension attribute shown clearly, values and fallbacks under More info. Pickers for people and groups search a list the engine keeps.
- New: every setting has "Read more on invardia.com", and every script command has "What does this script do?".
- New: a daily mail lists required setup steps not done yet; on an existing install, steps new in this version join that mail 14 days after the update.
- New: the identity report also follows the owners of groups managed with PIM for Groups, with no limit on the number of groups.
- New: the install parameter is now -UpdateRing (-Ring still works); the install registers the Azure resource providers it needs and waits until they are ready; a new install's database is named sqldb-eps (existing installs keep theirs).
- Fix: a security update that only changes the container images is installed within 15 minutes also when the jobs or the update job are switched off.
- Fix: the update job never installs a new major version by itself; it waits until that version is planned.
- Fix: when Invardia answers an update check with "busy", the check waits for the next scheduled check instead of falling back to the install's own ring.
- Fix: running the install again keeps the sizes you pinned and the database's own tags.
- Fix: the "New" badge on What's new has the brand colour in the light theme too.
## 2.1.91 - Database auditing turns on without waiting for the next update
- Fix: database auditing is now checked and put right on every run of the update job, not only when a new version is installed - so it turns on at the first update check on this version. (2.1.89 could not turn it on, and 2.1.90 only did so while installing the next version.)
- Fix: the "How to fix" command for alert mail lists each recipient separately and takes only plain mail addresses, so the copied command works with more than one recipient.
- Fix: a stuck run that someone marked as seen shows as needing attention again if it then ends with an error, and that error can then be marked as seen too.
## 2.1.90 - Clearer screens: what is wrong and how to fix it
- New: everything red now says what it is and how to fix it. A red count opens "Needs your attention" with each problem in one line, Open the run, Run again and Mark as seen; the counts refresh every minute and clear when the job's next real run succeeds. A test run or a run on a few people never hides or raises a red.
- New: Get started has a "How to fix" column on every check - a button that creates it, the exact command with your values filled in and who must run it, or a link to where it is set. The heading of each step names what is missing and what is to check, and ready is green.
- New: the Jobs page is grouped by area (Tagging, Conditional Access, Identity reporting, Platform), Run now is next to each job's name, and a failed job shows why. A failed run opens with "What went wrong".
- New: tag values are shown on each tag type, with Add value; a rule editor picks up newly committed values at once. A rule's matched list marks a user whose value was already right with "correct in Entra".
- New: plain words across the app - no error codes, setting keys or internal names; long page texts are cut to two sentences with Read more.
- Fix: reading Exchange recipients failed on the second page when Exchange kept the field list in its next-page link, so the identity report failed and tagging rules that need mailbox data decided nobody (tags were left as they were). Such a run now also shows as needing attention instead of green.
- Fix: an Exchange error is now shown as text in the run log, not as a list of numbers.
- New: Database auditing turns on with the next update (2.1.91): the database then records every sign-in and every change to rights, structure and the audit itself in your own Log Analytics workspace, audit records are kept 90 days, and only the product's own routine database traffic is left out - every person and every other identity stays fully audited.
- Fix: an Invardia support session gets database admin rights for at most 8 hours from when it was first opened, also when it is renewed. A new support session starts a new 8-hour window.
- Fix: a job run that Azure scheduled but never started is now stopped and closed by the update job and shown in its log, so it no longer holds the next update.
- New: the Community edition is now licensed under the PolyForm Shield License 1.0.0. The Pro terms ship only in the Pro package.
## 2.1.89 - Tighter support access, safer updates and a signed licence check
- Security: Invardia support gets database admin rights only while a support session is open (also for troubleshooting), and when the session ends only what it added is removed and its open connections are ended. Expired access is removed every few minutes and on every update.
- Security: the installer and the setup scripts accept an application sign-in only from your own Invardia support application.
- Security: the licence check reads the product name only from the signed part of the licence.
- Fix: updates wait and ask again when Invardia is busy, and a blocked update now says which run blocks it and raises an alert instead of waiting for ever.
- Fix: a run that stopped making progress is closed and stopped. Every job keeps its full time limit, so long runs in large tenants are never cut off.
- New: the web app runs on demand by default; a new setting keeps it running around the clock. The status report to Invardia is sent every hour.
- New: new installations get longer unique names for Azure resources, and a name that is already taken is explained in plain words.
## 2.1.88 - Buttons say what happens, tag types are clearer, and a v1 import keeps v1's tags
- Fix: Save on a job schedule now saves the new schedule. Before, after a dialog was closed with Esc, the next OK could also send the earlier action instead.
- Fix: after you start a run or save a change, the page follows it and shows when it is done, refused or failed, with the reason. A button for a feature that is switched off now says so when you click it, with a link to the setting.
- Fix: when you switch a feature on and the engine is missing a permission it needs, the page now says which one and which script adds it.
- Fix: Read the policy list now reads and stores the list only. Before, it could run on without storing the list.
- Fix: a v1 import now gives the rules the order v1 really used, so the tags match v1. Tag types v1 did not use are imported switched off, and tagging stays off until you have checked a Preview.
- New: the Tag types page is split into users and devices. Each tag type shows its extension attribute and whether it is active, with real buttons; the values are under More info. An overview shows which extension attributes are in use.
- New: Get Started is the first item in the main menu, with the number of open steps. The security image releases are under a new Security menu, as Release timeline.
- New: the time zone setting is a list to pick from.
- New: the scheduler's own runs show what it did with each job and why.

## 2.1.87 - A Pro install connects to Invardia support again
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: a Pro install now stores the connection key Invardia sends when the licence is installed. Before, the key was not stored, so the install did not send its health reports.
- Fix: Invardia support can now name the first SuperAdmin of the web app for you. Before, the setup script for this stopped when Invardia support ran it.

## 2.1.86 - What's new for 2.1.84 corrected
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: What's new for 2.1.84 no longer says that 2.1.82 is listed as fixes only. 2.1.82 is listed as a feature update.

## Security update: Microsoft's .NET 10.0.15 SDK image (3 Dec)
FIX-ONLY: defects only - no feature, right, setting or schema change
- Security update: the engine's container image moves to Microsoft's newest base image (.NET 10.0.15), with the security fixes Microsoft published. The same code as 2.1.85.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## 2.1.85 - Two help page sentences say plainly what happens
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: the hybrid worker page and the Jobs and runs page are reworded in two places.
- Fix: What's new lists 2.1.82 as a feature update again, because it also changed the database.

## 2.1.84 - The help pages and What's new say exactly what the product does
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: the hybrid worker page now has a Prepare the server section: how to build a server for the worker, and how to join it to your domain by hand.
- Fix: the Settings, Jobs and runs, and Install pages are corrected where they did not match the product.
- Fix: What's new for 2.1.75 to 2.1.82 is reworded to say what changed, and lists 2.1.82 as fixes only.
- Correction in 2.1.86: 2.1.82 is listed as a feature update, because it also changed the database; this item covers 2.1.75 to 2.1.81.

## Security update: Microsoft's .NET 10.0.15 SDK image (2 Dec)
FIX-ONLY: defects only - no feature, right, setting or schema change
- Security update: the engine's container image moves to Microsoft's newest base image (.NET 10.0.15), with the security fixes Microsoft published. The same code as 2.1.83.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## 2.1.83 - Your installation now takes its updates on the ring Invardia has on record for it, and a private install recognises a hub peering that already exists
- New: an installation with an install key now takes its updates on the update ring Invardia has on record for it. It uses its own ring setting only when Invardia cannot be reached.
- Fix: a private install now sees a peering to your hub that already exists under another name: the network hand-off list says it is done, and no second peering is made.

## 2.1.82 - The support read job runs with fewer rights, the 4-hourly status report keeps its rhythm, and a re-run of the install explains at once what it leaves unchanged
- Fix: the support read job now records its own finished runs through a fixed database step, with only the rights it needs.
- Fix: the 4-hourly status report now counts from the last report sent, so an extra run of the support link no longer delays the next one.
- Fix: a re-run of the install now says at once why it leaves the user and device write rights unchanged, instead of retrying for about three minutes.
- Fix: waiting requests stopped by an urgent update now say to ask again after the update, and removing the hybrid worker also deletes its settings file.

## 2.1.81 - An update Invardia support orders reaches the install at once, and the hybrid worker's messages and script reference say exactly what the scripts do
- New: when Invardia support asks for an urgent update, the install stops its running work, installs that version or newer from its ring's signed release, starts a full run and reports the result at once. Updates you switched off stay off.
- Fix: a run stopped by an urgent update shows as Cancelled, keeps its undo, raises no tamper alarm and does not count as a failure.
- Fix: the worker's messages, help and script reference now say what each script changes and what removing the worker leaves behind.

## 2.1.80 - The hybrid worker sets up its own way to the database, and installs are more reliable on new subscriptions and private networks
- New: the access setup adds the database firewall rule for a worker reaching a public database, and links the private DNS zone for a private install. The worker install checks the way to the database before it installs anything.
- New: only administrators can write to the worker's program folder, and its logs are kept in a protected folder of their own.
- Fix: after the sign-in setup, the install waits until the web app runs, restarts it once if it does not start, and says so if it still does not.
- Fix: the install registers the storage service on a subscription that never used it, and waits while Entra ID finishes creating a new app.
- Fix: a private install waits up to 45 minutes for Azure to create the registry's build pool, and says to run it again if Azure takes longer.
- Fix: the AD setup says clearly when your AD schema has no extension attributes, instead of failing with a raw error.

## 2.1.79 - The rights check names a job queue an older installation never got
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: the rights check no longer reports a job queue that an older installation never got as a missing right. It names the queue and says to re-run the install.
- Fix: the report after an update is sent once.

## 2.1.78 - Identity rights are checked on each job queue
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: the rights check reads each job queue separately, so a right missing on one queue is reported for that queue.
- Fix: after an update, its result and the rights check reach Invardia support within minutes instead of at the next 4-hourly report.

## 2.1.77 - Every public release is checked before it is published
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: the public GitHub release of a version is published only through Invardia's approval, from exactly the approved code.
- Fix: the example server names in the scripts are now neutral.

## 2.1.76 - Updates keep only the images that run, every identity's rights are checked on each update, and alert mail through a relay is clearer
- New: after an update, the images that are no longer used are removed from your registry once a job has run on the new version, so security scans show only what runs.
- New: each update reads the rights every Entra Policy Suite identity holds and compares them with its approved list. A missing or extra right is reported to Invardia support; nothing is changed.
- New: the alert mail settings say which address mail comes from while your SMTP relay still sends from the old one, until a test mail from the new address passes; the sender mailbox's help text says what happens through a relay.
- Security: a break-glass policy that requires an authentication strength is exempt only when that strength is the FIDO strength set for this install.
- Fix: changing the sender mailbox now waits correctly while Microsoft still uses an older sign-in, keeps a scope another role still uses, says when the new sender is checked, and refuses to start on an engine too old to check it.
- Fix: a normal update and a security image update can no longer move the web app at the same time, and an update run that finds nothing to install puts back its setting for running two at once.

## 2.1.75 - Security image updates install faster and on their own, a new overview of them, and failed alert mails are sent again
- New: Security image release overview - a page that lists each security image release for this install: when the new base image was detected, when work started, and when each update ring got it. A time Invardia holds no record of is shown as such, never estimated.
- Security: a security update of the base image now installs on its own short path within 15 minutes - images only, no database or settings step, and never waiting for a running update. A running job keeps its image until it ends. The update job may now run two at a time: one normal update and one image update.
- Security: Invardia support's read access no longer includes sign-in tokens, and its settings view shows addresses, names and lists only as set or empty.
- Security: the hybrid worker's folder can be changed only by SYSTEM and administrators. An update sets this before the new worker starts, so a worker is never left stopped; if it cannot, the worker stays on its version and the reason is shown.
- Security: once a day Entra Policy Suite checks the database admin group and shows on the Overview page how many people are permanent members (never who).
- A Conditional Access analyzer alert or a support notice that could not be sent is sent again on the next cycle, so none is lost.
- Conditional Access analyzer results older than the log keep time (90 days by default) are now removed every hour. Run records and the audit trail are kept.
- The passkey summary is now sent only to owners whose address is in one of your tenant's verified domains.
- A break-glass policy that is off or report-only is shown as such, not as missing.
- Every page, the security pack and the settings now state the same rights.
- One database change (two columns and one table are added; nothing is removed) and one permission change (the engine may remove its own old analyzer results). Your installation updates by itself.

## 2.1.74 - Mail through an SMTP relay keeps the From address the relay accepts
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: with an SMTP relay, the From address the relay already accepts stays the From. Since 2.1.72, an install that also had a different sender saved could send from that sender instead, which the relay may refuse. The saved sender becomes the From only when its test mail passes (Settings > Alert mail > Send a test mail).
- The status report this installation sends to Invardia support now shows whether mail goes through Microsoft Graph or an SMTP relay, and when the last mail was sent or could not be sent.
- Nothing else changes: no permission, setting or database change. Your installation updates by itself.

## 2.1.73 - Break-glass accounts can always sign in, and a mail sender change is proven before it switches
- Security: a Conditional Access change that would stop a break-glass account from signing in is refused - when it is deployed, moved to a stage, edited, copied, promoted or rolled back. Only the break-glass templates may include the break-glass accounts, and only with a control they can meet: MFA for the MFA accounts, the FIDO authentication strength for the FIDO accounts. CA095 - the block of the MFA break-glass accounts outside your trusted locations - is unchanged, as designed. A policy that is off or report-only is never refused, so CA095 deploys in every group method.
- Security: changes the web app hands to the engine are checked again by the engine - who may make them and what they change - before they run.
- Security: Initialize-EpsMailSender.ps1 switches the sender only after Entra Policy Suite itself may send as the new mailbox, and puts the old rights back when anything fails (also a send right for the whole tenant it removed). The daily report to Invardia support shows a change still waiting for Exchange as pending, and names the sender.
- No new permission, setting or database change. Your installation updates by itself.

## 2.1.72 - Every mail comes from one sender, changing the sender works, and the send right is checked every day
- Security: every mail from Entra Policy Suite now comes from the one sender mailbox (Mail.Sender) - also through an SMTP relay. The separate SMTP from address is gone from the settings and the v1 import; an existing one is moved into the sender once (and, when the relay signs in, into the new setting SMTP user name), so no install stops sending.
- Security: changing the sender works. Initialize-EpsMailSender.ps1 gives the right for the new mailbox first, checks with Exchange that it works (Exchange can take up to 2 hours), and only then switches the sender and removes the right for the old mailbox. If the new right does not work in time, it is removed again and the old sender stays. With -SmtpRelay it sets up mail through your SMTP relay.
- Security: once a day, and before the first mail of each run, Entra Policy Suite checks - without sending anything - that it may send as the sender mailbox and as no other one, and that it holds no tenant-wide send right. The result is in the daily report to Invardia support.
- No new permission: the check uses the send right the engine already has. The settings change (one sender, the SMTP user name, the check mailbox); the database changes once (the move above). Your installation updates by itself.

## 2.1.71 - A quieter change notice, and admins through PIM for Groups are counted again
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: after you make a change, the notice bar shows one plain line - "Sent - the engine applies it within 5 minutes" - and never technical request text. Once you close it, it stays closed until your next change; the result is shown in the status line at the bottom.
- Fix: the Identity report reads Privileged Identity Management for Groups per role group, as Microsoft Graph requires. Before, the read failed ("PIM for Groups could not be read") and people who reach an admin role only through PIM for Groups were not counted as admins.
- Nothing else changes: no permission, setting or database change. Your installation updates by itself.

## 2.1.70 - Copying, deploying and removing a Conditional Access policy no longer reports a false error
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: right after Entra Policy Suite creates a Conditional Access policy (Clone, Deploy from a template), Microsoft can take a few seconds before the new policy can be read. The check that reads it back now waits for it, up to a minute, instead of reporting an error - before, the copy was created (off) but not recorded, and the page showed an error.
- Fix: after Remove, the check that the policy is gone waits up to a minute for Microsoft to confirm it, so a removed policy is no longer reported as still there.
- Fix: Edit and moving a policy between stages also wait for Microsoft before they report.
- Nothing else changes: no permission, setting or database change. Your installation updates by itself.

## 2.1.68 - The support access check completes again
- Fix: since 2.1.66 the support access check stored the level Setup in a database field that did not yet allow it, so every check ended as failed. The support access itself was applied as you chose. The database now allows the level; the update makes that change by itself.
- Nothing else changes: no feature or permission change. Your installation updates by itself.

## 2.1.67 - A first install is checked against Invardia's signature, and every page states the same security facts
- Fix (security): the Community launcher installs only the release Invardia signed for your ring and checks its size and SHA-256 against the signed ones, as every update does. A -Version that is not that release is refused; leave it out, and the installation updates by itself.
- Docs: the security page, the security pack, the settings and the product pages now state the same facts as the architecture page - the highly privileged rights (also the update job's and the database setup job's), the support levels Troubleshoot and Setup, what the Key Vault holds and who reads it, the append-only audit trail and its limit, and one sentence on updates: a security update within 15 minutes, other releases at the nightly run.
- Nothing else changes: no feature, permission or database change, and no setting is added or changed - only the description of the Updates settings group says when an update installs. Your installation updates by itself.

## 2.1.66 - Invardia support uses the shared levels: Troubleshoot reads only, Setup adds a time-boxed admin session
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix (security): an installation that chose Troubleshoot for Invardia's Support app now gives it read access only; to let Invardia support use database admin during a support session, choose Setup in the Invardia customer portal. Setup gives read, plus database admin only during a session you open, for at most 8 hours.
- Docs: the support pages, the architecture page and the install parameters use the levels Troubleshoot and Setup; two wording fixes in the install guide; the architecture page names the Support app's credential plainly.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## 2.1.65 - The architecture page lists the highly privileged rights and says where each claim stops
FIX-ONLY: defects only - no feature, right, setting or schema change
- Docs: the architecture page has a section on the highly privileged rights - the engine's Conditional Access, group, administrative unit and authentication method write rights, the update job's Contributor right on the resource group and the database setup job's admin role - with what each could do and how it is limited. The Conditional Access gate is enforced by the engine.
- Docs: the append-only audit trail says its limit (the database server's admin is outside it) and points to Azure SQL auditing; the managed-identity sign-in names the two keys that do exist (the Invardia connection key and the Support app's credential); support access says who can ask for a read, what it reads and how you stop it.
- Docs: the architecture page covers Community and Pro and says that a security update installs within 15 minutes; the database network (firewall, private network); the install ring is 0-3; the docs overview no longer says Community only; a Pro Business line says nothing stops working above the user limit.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## 2.1.64 - Security updates install within 15 minutes, not at night
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: a security update released to your installation's ring (a new base image on the version it runs) is found within 15 minutes and installed at once. Before, it waited for the nightly update at 03:00 unless Invardia asked for an update now.
- Docs: Jobs and runs says when a security update installs.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## 2.1.63 - The install guide shows each part's standard and earlier name
FIX-ONLY: defects only - no feature, right, setting or schema change
- Docs: the install guide's table of names has the columns Role, Standard name, Earlier name and Identity. The earlier names of the engine job and the update job (installs made before 2.0.55) are in the table, not only in the text below it.
- Docs: the 2.1.59 release notes and What's new now say what 2.1.59 fixed: it completed the 2.1.58 fix for the 4-hour reports to Invardia.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## Security update: Microsoft's .NET 10.0.15 SDK image (23 Nov, rebuilt)
FIX-ONLY: defects only - no feature, right, setting or schema change
- Security update: the engine's container image moves to Microsoft's newest base image (.NET 10.0.15), with the security fixes Microsoft published. The same code as 2.1.62.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## Security update: Microsoft's .NET 10.0.15 SDK image (23 Nov)
FIX-ONLY: defects only - no feature, right, setting or schema change
- Security update: the engine's container image moves to Microsoft's newest base image (.NET 10.0.15), with the security fixes Microsoft published. The same code as 2.1.62.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## 2.1.62 - The security pack lists only the product's own identities
FIX-ONLY: defects only - no feature, right, setting or schema change
- Docs: the security pack's identities table lists only the identities Entra Policy Suite creates and uses - its managed identities, the web sign-in registration and the hybrid worker's gMSA. The person who runs the install is now described as a requirement of the install (Owner on the subscription and Global Administrator or Privileged Role Administrator), not as an identity.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## 2.1.61 - The Jobs docs say when an update stops a job run
FIX-ONLY: defects only - no feature, right, setting or schema change
- Docs: the Jobs and runs page's Update row now says what 2.1.60 does - a job run that has stopped working is stopped so the update can go on; a run that still writes to its log is never stopped.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## Security update: Microsoft's .NET 10.0.15 SDK image (23 Nov, on 2.1.60)
FIX-ONLY: defects only - no feature, right, setting or schema change
- Security update: the engine's container image moves to Microsoft's newest base image (.NET 10.0.15), with the security fixes Microsoft published. The same code as 2.1.60.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## 2.1.60 - A job run that stopped working no longer holds an update back
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: an update waits for running jobs. When a job run has gone more than 10 times past its usual length, has run for at least 2 hours and has written nothing to its log since it started, the update now stops that one run, checks that it stopped, records it on the run (support code eps-run-0103, reported to Invardia) and goes on. Before, such a run held the update back until it timed out.
- A run that writes to its log, or whose progress moved in the last hour, is never stopped, however long it takes.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## 2.1.59 - The 4-hour reports to Invardia stay on schedule in every case
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: completes the fix of 2.1.58. When the report right after an update came at a time a regular report was also due, it still moved the 4-hour schedule, so the next regular report came about an hour early and the one after it late. Now only a regular report sets the schedule.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## 2.1.58 - The connection to Invardia reports every 4 hours, also after an update
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: after an update, the Invardia support link reports the new version at once, and that report no longer moves the 4-hour schedule. Before, the next regular report could be skipped and Invardia heard nothing from the installation for up to 8 hours.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## 2.1.57 - The security pack names each part by its role, with one table of names
FIX-ONLY: defects only - no feature, right, setting or schema change
- Docs: the security pack has one table of names (Role, Standard name, Earlier name, Identity) - the one place it names the Azure resources and identities; the rest of the pack names each part by its role.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.
## 2.1.56 - The earlier sign-in's code removed, a support code on every failed run, corrected docs
- Fix: the code of the earlier sign-in front, unused since 2.1.37 (Microsoft's built-in Container Apps sign-in), is removed from the install and the update. Nothing changes for a running installation: it already runs Microsoft's built-in sign-in.
- Fix: every job run that does not end OK now carries a stable error code for Invardia support - an update that stopped (by the step where it stopped), a CA Policy Analyzer run that reached its sign-in cap, and any other run - so support can name the cause and the next step.
- Fix: the install steps and the settings texts name the scheduler job by its role ("the scheduler job", "the next scheduler check").
- Docs: the install and security pages describe Microsoft's built-in sign-in (no sign-in key in the Key Vault, no Key Vault right for the web app, the one sign-in session container), and the tamper monitor page says that an accepted change closes at the next monitor run, after the engine checks your own sign-in.
- Not changed: features, permissions, settings and the database.
## Security update: Microsoft's .NET 10.0.15 SDK image (19 Nov)
FIX-ONLY: defects only - no feature, right, setting or schema change
- Security update: the engine's container image moves to Microsoft's newest base image (.NET 10.0.15), with the security fixes Microsoft published. The same code as 2.1.55.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## 2.1.55 - Security: the API for scripts and the MCP server are switched off
- Fix (security): the MCP server (/mcp), the API for scripts (/mcp/api/*) and their sign-in information
  (/.well-known/oauth-protected-resource) are switched off on every install and on new installs, whatever the license:
  404 before any sign-in is read. Administration > API and MCP says they are off and shows no way in; the License page
  says "comes in a later release". Opening them again is a later, deliberate decision, install by install.
- Fix (security): when they are opened, a person may make at most 60 calls a minute on them (429 after that, recorded in
  the audit trail once a minute).
- The product pages say the API and MCP access come in a later release.
- Not changed: sign-in to the web app and its pages, the connection to Invardia.

## 2.1.53 - Security: the API for applications is switched off
- Fix (security): the API for applications (/api/app/* - settings by code and Support fixes, new in 2.1.52) is switched
  off on every install and on new installs. The address answers 404 before any sign-in is read. The install and the
  update no longer add what that API needs to the app registration (its app role and sign-in settings), the update enrols no Support
  application, and Set-EpsApiAuth.ps1 changes nothing. Opening it again is a later, deliberate decision and a release.
- Not changed: sign-in to the web app, the API for scripts and the MCP server (a person's own sign-in), the connection
  to Invardia.

## 2.1.52 - The API for applications: settings by code, Support fixes on request
- New: an API for applications (/api/app/*). An application your administrator assigns the EPS.Api.Call role in Entra
  (Set-EpsApiAuth.ps1) and a SuperAdmin lists under Settings > Security > API applications (Reader or Admin) can export
  the settings, check an import (preview, nothing written) and import. The product's own settings are applied; a
  SuperAdmin, weakening or mass change waits in the commit queue for a SuperAdmin. Grants and tenant changes are only
  proposed - a person commits them. Security controls (sign-in, approvers, the audit trail, the API list itself and
  more) are never open to an application. Sign-ins are checked strictly: only an application of your own tenant, for this app.
- New: Support fixes, on request only. When you ask, your administrator runs Set-EpsApiAuth.ps1 -SupportApp; the update
  enrols the support application found by its tag. It can only apply a fix Entra Policy Suite offers for a reported
  failure (try a failed AD tag change again; re-run a report job), on a ticket, at most 25 an hour - each one audited and
  mailed to your administrators. Not enabled by default.
- New: the install run gives the registration the app role, the idtyp claim and v2 tokens; the update reports when they
  are missing. An example program (certificate or managed identity, no module) is in tools/examples.
## 2.1.51 - Fix-only: the hybrid worker page counts only real AD writes
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: on the hybrid worker page, the daily count of written AD changes no longer includes changes the worker skipped
  because a newer value for the same user came; those show in their own column.
## 2.1.50 - Optional rights are marked by feature
- New: each right that only an optional feature needs (user or device tagging, Exchange, the shared mailbox, Log
  Analytics, the hybrid worker, support access) names that feature in a fixed form, so a check of an install only
  expects the right while the feature is switched on. No right was added or removed.
## 2.1.49 - Fix-only: the Key Vault check is right again
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: the check that every secret is kept in Key Vault counted the web app's public sign-in id (the client id
  Microsoft's built-in sign-in needs) as a secret. It no longer does; any real secret outside Key Vault still counts.
## 2.1.48 - Fix-only: the new version is reported right after an update
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: after an update, the support link tells Invardia support the new version within minutes instead of at its next
  four-hourly report; an update no longer holds the support link back or waits for it.
## 2.1.47 - Fix-only: each job report says when the job finished
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: each report to Invardia support names when the job finished, not only when the report was sent, so an old
  problem is never mistaken for a new one.
## 2.1.46 - Fix-only: a passing hiccup during an update is reported as one
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: when an update stops before it changes anything because Azure or a download did not answer in time, the
  report to Invardia support says it will be tried again, so support waits for the next try instead of opening a
  ticket. A real failure (for example a build that cannot succeed) is reported as before.
## 2.1.45 - Fix-only: only recent job reports go to Invardia support
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: the support link sends the reports of jobs that finished in the last 24 hours only. Older reports are not sent,
  so a problem solved long ago is never reported as a new one.
## 2.1.44 - Fix-only: the job reports reach Invardia support again
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: since 8 November the support link sent only its regular status, not the reports of finished jobs - an old
  marker from a renamed job held the reading back. It now sends them again, oldest first, and its count of reports
  still to send is right.
## 2.1.43 - The sign-in check proves itself at start; the documentation's release is reported
- Fix: when the web app starts, it loads Microsoft's sign-in library and runs the same check a sign-in takes on made-up
  input (one accepted, two refused). If that fails, the web app does not start - a problem shows right after an update,
  not at someone's first sign-in.
- Fix: the regular report to Invardia support names the release the shipped documentation describes, so documentation
  that falls behind the releases is noticed automatically.
## 2.1.42 - Security update: sign-ins checked with Microsoft's own library
- Security update: the web app and the engine now check each person's Microsoft sign-in with Microsoft's own library
  (Microsoft.IdentityModel), pinned and checked in the image, instead of code of ours. Microsoft's built-in sign-in
  still stands in front of the web app; proven: it refuses a missing, forged or foreign token before the app.
- Fix: once the last of the earlier sign-in front's images is removed, the registry clean-up reports it as empty
  instead of a warning.
## 2.1.41 - Security update: the earlier sign-in's leftovers cleared, and the web session renewed in time
- Security update: once the web app uses Microsoft's built-in sign-in, the update removes the earlier sign-in front's
  images from your container registry and checks they are gone. An install run also removes the front's old Key Vault
  key when the person running it may (no product identity is given a Key Vault right for it).
- Change you will see: the web app renews your sign-in a few minutes before it ends, so you are not asked to sign in
  again while you work. An expired sign-in is still never accepted.
## 2.1.40 - Security update: the last traces of the earlier sign-in removed
- Security update: where the web app uses Microsoft's built-in sign-in, the database setup removes the tables the
  earlier sign-in front kept, and the web app's right to create tables. It is checked afterwards.
- Change: the web app's sign-in registration now needs only the address of Microsoft's built-in sign-in; the earlier
  address is reported as a leftover and never added back.
## 2.1.39 - Security update: the engine's Exchange right cut down to the tag attributes
- Security update: the new setup script Initialize-EpsExchangeTagRole.ps1 (run once by an Exchange administrator)
  gives the engine an Exchange role that can only read recipients and write CustomAttribute1 to CustomAttribute15 -
  no forwarding, no mailbox permissions, no other setting. Its second step then removes the engine's
  organization-wide Entra role Exchange Recipient Administrator.
- Change: once that role group is in place, the install and the engine-permission script no longer grant the
  Exchange Recipient Administrator role again.
## 2.1.38 - Security update: fewer rights for the update job, and security updates install at once
- Security update: the update job no longer holds any right to change the membership of the database's admin group.
  The installation makes the database setup identity a permanent member; the update job only checks that membership
  and reports it when it is gone. An update that needs the database setup then stops before anything moves.
- Security update: a security update now stops the jobs that are running and installs at once instead of waiting up to
  45 minutes for them. The stopped jobs run again on their next schedule. Other updates still wait.
## 2.1.37 - Security update: every public address behind Microsoft's sign-in
- Security update: each update run now checks every address of your installation that the internet can reach - the
  web app, its scripting interface and its AI-assistant interface (MCP) - and reports any that is not behind
  Microsoft's sign-in, lets requests through without one, or leaves a path open.
- Change: the release no longer carries the earlier sign-in front; your web app already uses Microsoft's built-in
  sign-in since 2.1.35.
## 2.1.36 - Security update: a safer move to Microsoft's sign-in, and one standard for every install
- Security update: the move to Microsoft's built-in sign-in now prepares the web app first, then turns the sign-in on,
  and only then changes the app. It waits while Azure is still busy with the app and tries again when Azure asks it to.
  A move that cannot finish leaves the earlier sign-in working and says why.
- Security update: each update run checks that the web app is set up exactly as the standard says (one container,
  Microsoft's sign-in with no secret, the account picker, the sign-in sessions in one storage container, no Key Vault
  right for the web app) and lists anything the earlier sign-in left behind. It only reports - nothing is removed.
## 2.1.35 - Security update: Microsoft's built-in sign-in in front of the web app
- Security update: Microsoft's own Container Apps sign-in now stands in front of the web app. A request without a
  sign-in never reaches the app: a browser goes to the Microsoft sign-in page, anything else is refused. No secret is
  used - the web app's own identity is the sign-in's credential - and the app still checks each person's sign-in itself.
  The earlier sign-in front is no longer used.
- Security update: the web app's identity holds no Key Vault right any more, and the update job can no longer change
  the web app's sign-in registration.
- Change you will see: the sign-in always lets you choose the account, so you can sign in with an admin account other
  than the one your browser is signed in with. When your session has ended there is also "Sign in with another account".
- Your update switches the web app by itself once the setup it needs is in place; until then it keeps the earlier
  sign-in and says what is missing.
## 2.1.34 - Security update: ready for Microsoft's built-in sign-in
- Security update: the web app's sign-in registration now also holds the address that Microsoft's built-in Container Apps
  sign-in uses. Your update adds it by itself. Nothing changes for you today; the coming move to Microsoft's sign-in then
  needs no step from an admin.
## 2.1.33 - Security update: closing a tamper alarm needs the admin's own sign-in
- Security update: when an admin accepts a change on the Tamper page, the engine now checks that admin's own sign-in
  before it closes the alarm - the same check a restore already has. The web app itself can no longer close a tamper
  alarm, and it can no longer change the stored licence (only reset a refused licence claim).
- Change you will see: an accepted change closes at the next monitor run (within minutes), not at once.
## 2.1.32 - Security update: the web app's start requests expire
FIX-ONLY: defects only - no feature, right, setting or schema change
- Security update: when the web app asks the engine to check for work right away, the engine now ignores a request
  older than 15 minutes, whatever expiry the request carries. Accepted and ignored requests are written to the job's log.
## 2.1.31 - Security updates from Microsoft install faster
- New: a security update that only moves your installation onto Microsoft's newest images (the same code) installs at once:
  it does not wait for running jobs and has no database step. A job that is running keeps going and the next run uses the
  new image.
- New: once a job has succeeded on the new image, the previous images are removed from your registry.
- New: your installation reports which image each job and the web app run (with its .NET version) to Invardia support, so
  support can see that every installation is patched.
- Fix: the image build no longer fails when the version file ends with a line break.
## 2.1.30 - A stopped update is reported to Invardia support at once
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: when an update stops while preparing the new version, your installation now tells Invardia support right away.
  Before, it waited for its next scheduled report, up to four hours later.
- Fix: a security update of Microsoft's image on the code you already run is recognised by the update check the same way in every Invardia product.
## Security update for the sign-in page: Microsoft's ASP.NET Core 10.0.15 security release (14 Nov, second try)
FIX-ONLY: defects only - no feature, right, setting or schema change
- Security update: the web app's sign-in front moves to 2.1.2 - its ASP.NET Core packages are on Microsoft's security release 10.0.15. The same engine code as 2.1.28.
- Fix: the first try of this security update could not be installed - the update stopped while preparing the new version and the installation kept running 2.1.28. This version installs.
## Security update for the sign-in page: Microsoft's ASP.NET Core 10.0.15 security release (14 Nov)
FIX-ONLY: defects only - no feature, right, setting or schema change
- Security update: the web app's sign-in front moves to 2.1.2 - its ASP.NET Core packages are on Microsoft's security release 10.0.15. The same engine code as 2.1.28.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## 2.1.28 - A group-scoped test run never quietly covers fewer people
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: a tagging run limited to the members of an Entra group now stops with the reason when that group name matches
  more than one group (or its remembered group was deleted) - nothing is evaluated or written - instead of running on
  fewer people than asked and saying the group is not in the tenant.
- Fix: a rule's list of matched people from an earlier run no longer disappears when a later run failed or matched
  nobody.
- Fix: an update that sends a change to Azure again after no answer sends it at most once more in all, also when Azure
  asks it to slow down in between.
## 2.1.27 - An update that cannot prepare the new version is reported at once
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: when an update stops while preparing the new version, your installation keeps running its current version and
  Invardia support is now told at once, instead of only after the same problem repeated several times.
## 2.1.26 - Pro installations update to the newest version again
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: a Pro installation could not install 2.1.24 or 2.1.25 - its update stopped while preparing the new version and
  the installation kept running the version before. Pro installations now update again, straight to this version.
  Community installations were not affected.
- Fix: the release notes describe each fix by what you see, in plain words.
## 2.1.25 - An update that could not check its release again says so, and tries again
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: just before it installs, an update checks its release once more. When Invardia does not answer that check, it
  now asks again once, a few seconds later, instead of stopping at once.
- Fix: when the update still cannot confirm its release, its run now says exactly that and it tries again within the
  hour. Before, it said it had waited for running jobs, even when none were running.
## 2.1.24 - What's new in the app
- New: Help > What's new shows every release of Entra Policy Suite, newest first, in plain words: what is new and what was
  fixed, with anything you need to do shown first. A "New" badge on the menu shows after an update until you open the page.
- New: the same text is on GitHub (WHATSNEW.md) and on invardia.com.
## 2.1.23 - The hybrid worker catches up with an update sooner
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: when the hybrid worker checks for its update while your installation is still updating, it now checks again 10
  minutes later instead of an hour later. It still only takes the version your installation runs.
## 2.1.22 - The admin views say when the admin list may be incomplete
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: when the identity report could not read some role groups, the admin views and the Admin column now say "May be
  incomplete" with how many groups could not be read, instead of looking complete.
## 2.1.21 - AD tag changes are never left waiting without work for the hybrid worker
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: when recording the outcome of a large tagging run stopped part way, the AD changes already marked as waiting for
  the hybrid worker could be left without the work the worker takes, so they were never written. They now always get it,
  and a change is never queued twice.
- Fix: when that work cannot be queued, the tagging run, the undo and the tamper restore now end as failed with the
  reason, instead of reporting success with changes nobody writes.
- Fix: an undo that cannot record its outcome now ends as failed with the reason at once, and the undo's answer on the
  page says why.
## 2.1.20 - The hybrid worker never leaves an older tag value in AD
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: the hybrid worker now writes tag changes to on-premises AD in the order they were queued. When a newer value for
  the same user and attribute is already written or waiting, the older one is skipped and never written, so an older
  value can no longer end up in AD after a newer one. The worker page shows why it was skipped.
- Fix: "Try again" on a failed AD tag change is refused when a newer value for that user and attribute is already
  written or waiting, and a tamper restore waits until a newer queued tag value is written.
- Fix: two hybrid workers taking work at the same time no longer risk blocking each other.
## 2.1.19 - A dropped connection no longer fails a report, and a tag restore goes through the right directory
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: when a read from Microsoft Graph or Exchange Online gets no answer at all (for example a connection that could
  not be set up), it is sent once more after a few seconds instead of failing the whole run. Only reads are sent again,
  never a change.
- Fix: a job run that fails now always says why in its run record, not only in its log.
- Fix: restoring a tampered tag on a user that is synced from on-premises AD is now written by the hybrid worker in AD,
  as tagging does. The tamper event stays open until the restored value is read back; if the worker cannot write it,
  the event says so.
- Fix: restoring a tampered tag on a mail-enabled cloud user now uses the Exchange Online path when Entra refuses the
  change, as tagging does.
## 2.1.18 - Finishing an interrupted update no longer rebuilds it
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: when an update that stopped part way is finished, it only moves the parts left behind. The image is not built
  again and the database step is not repeated, because both were already done.
- Fix: when Azure is still busy with a request that was sent once more, the update waits for it (at most 5 minutes)
  instead of stopping.
- Fix: a request that Azure did not answer and that was sent once more is now shown in the update's run log and run
  summary.
## 2.1.17 - An update that is interrupted by Azure finishes within minutes
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: when Azure does not answer a request during an update, the update sends that request once more instead of
  stopping. Starting a job is never sent twice.
- Fix: when an update still stops part way, the next check (within minutes) finishes it, instead of leaving some parts
  on the new version and some on the old one until the next update. While that lasts, the update's run says which
  parts are on which version, and which part it stopped at.
## 2.1.16 - Undo and restore are recorded before they change anything, and a repeating analyzer problem is reported once
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: undoing a tagging run and restoring a tampered tag now record each change before it is made, then its outcome -
  as tagging itself does since 2.1.15 - so a change is never made without a record of it.
- Fix: when the CA Policy Analyzer cannot evaluate some users, the run says how many, and when that repeats run after run
  it is reported to Invardia support as one item, not once per run.
- Fix: whether a partial CA Policy Analyzer run is only partial because of its sign-in limit is now recorded as such,
  instead of being read from the wording of its log.
## 2.1.15 - Reports never show partial results as complete, and tagging changes are recorded before they are made
- Fix: a CA Policy Analyzer run that could not evaluate every user, or that reached its sign-in limit, is now marked as
  partial. Its results are kept, but each policy page keeps showing the last complete analysis with its date. Its alert
  mail still goes out and says in its first line that the run is partial and how many sign-ins were read - the number of
  impacted users is then "at least" that many.
- Fix: when the review of a Conditional Access policy fails, the policy keeps its last review (with the date it was made)
  as long as the policy itself has not changed.
- Fix: when a group that holds an Entra role cannot be read, the identity report says that its members' admin role is
  unknown, instead of showing them as having no role.
- Fix: when the Intune devices cannot be read although the right for it is one Entra Policy Suite uses, the identity
  report run is partial: nothing from it is shown and the report keeps its last complete run. Grant the right again and
  the next run is complete.
- Fix: when a break-glass account cannot be found, the Conditional Access monitor says the check cannot run and names
  the account. A policy that leaves out an account that IS found is still reported as a lock-out risk.
- Fix: when two Entra groups share the name a tagging rule uses, or the group the rule was linked to is gone, the tags
  that depend on it are left as they are instead of falling back to the default value.
- Fix: a v1 rule that uses a condition type that does not exist is no longer imported; the import plan names it. A rule
  like that which is already stored stays as it is.
- Fix: user and device tagging now records each change before it is made and then marks its outcome, so a change is never
  made without a record of it. The engine gets one new database right for this.
- Fix: every request Entra Policy Suite sends to Microsoft Graph and Azure now carries its text as UTF-8 and says so.
  Microsoft has started to refuse mails whose text has characters such as æ, ø or å when they were not sent that way.
## 2.1.14 - A source that cannot be read never changes a tag, and a check that cannot run never clears a finding
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: when user or device tagging could not read a source a rule needs (for example AD group membership from the
  hybrid worker, Entra group membership, Exchange recipients or the licence list), the rule was treated as "no match"
  and the next rule or the fallback value was written. Now such a tag is left exactly as it is - no new value and no
  fallback - and each one is named on the run's changes page as "Unknown". Every other tag is applied as usual and the
  run still ends OK. If the source itself fails to read, only the rules that need it are affected.
- Fix: a rule whose condition fails (an invalid pattern, a condition that errors or a condition type that does not
  exist) no longer stops the whole run: that rule's tags are left as they are and named, the rest of the run goes on.
- Fix: an open Conditional Access finding stays open until a run confirms it again. Until then it is marked "awaiting
  a re-check since" with the date.
- These cases are reported with a stable warning code in the run's report to Invardia support, so they are followed up.
## 2.1.13 - The image clean-up keeps the scan results and signatures of the images it keeps
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: Microsoft Defender for Cloud attaches its scan results (and a signature on them) to each image in your registry.
  The clean-up now keeps these for every image it keeps, instead of treating them as old leftovers. Images that are
  removed take their own scan results with them.
## 2.1.12 - The image clean-up keeps everything your installation runs or needs, and says what it does as it does it
- What is kept is now decided from what your installation records, not from version numbers: every image a job, the
  web app or an active revision ran before the update and runs after it, the images named in the last update's
  release record, every part of a multi-platform image and every image another kept image is built on. If any of this
  cannot be read, nothing is deleted in that repository and the next update tries again.
- Before the first image is deleted, the update writes a release record (what the new version runs and what the
  previous one ran) to the database and reads it back; if it cannot, nothing is deleted.
- The run log says, per repository and as it happens, how many images there are, how many are kept and why, how many
  will be deleted, and afterwards how many were deleted and how many are left. These lines are kept at every log level.
  The totals also go to the audit trail and to the update's report to Invardia.
- At most 100 images per repository are deleted in one update; a larger backlog continues at the next update.
- Invardia support can switch the clean-up off for an installation (`EPS_Updater_ImagePrune = off` on the update job);
  an installation run keeps that setting.
- Note: the clean-up runs in the update job that installs the next version, so this behaviour starts with the update
  after 2.1.12.
## 2.1.11 - Old images are removed from your registry after each update
- After an update has installed and every job and the web app read back healthy on the new version, the update job
  deletes the older Entra Policy Suite images from your installation's own container registry. It keeps the image you
  run now and the one before it (for a rollback one version down); an older version is rebuilt from its release when
  needed. Microsoft Defender for Cloud scans every image stored in a registry, so old images kept showing
  vulnerabilities that the running version no longer has.
- Only the installation's own images (the engine and the sign-in front) in its own registry are touched; nothing is
  deleted before the new version reads back healthy. The run and the audit trail say how many were deleted and kept.
## 2.1.10 - Mails name the environment by its handle
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: 2.1.9 named the environment by its display name, which can be just "PROD". Every mail now names it by its handle,
  as Invardia holds it - for example "[PROD] contoso-prod - Warning: ..." - and adds the display name only when it says
  more than the handle.
## 2.1.9 - Every mail says which environment sent it
- Every mail Entra Policy Suite sends (tamper alerts, CA monitor and CA Policy Analyzer alerts, the identity report, the
  passkey rollout, the test mail) now starts with its environment: the subject reads for example
  "[PROD] internal - Warning: ..." and the first line of the mail names the environment and the tenant (name and id).
  The name is the one Invardia holds for your environment; an installation not connected to Invardia uses its own name.
- When the tenant name is not set in Settings, the mail uses your directory's own display name.
- The Invardia support link now also reports how healthy the database statistics are (whether they refresh in the
  background, the share that is out of date, and when they were last refreshed), so a slow page is caught early.
## 2.1.8 - Connect a Community installation to Invardia, only if you say yes
- The install asks once: "Connect this install to Invardia: health reports + updates on request?" The answer is no
  unless you type y. Answer it ahead with `-ConnectToInvardia yes` or `-ConnectToInvardia no`; a re-run keeps a yes,
  and `-ConnectToInvardia no` takes it back.
- Yes: at its next update run the installation gets its own key from Invardia (no licence needed). It then sends the
  support link's health reports (numbers and states only - never a user, device, tag value or name) and can be asked
  by Invardia to update now.
- No (the default): nothing changes - the installation stays anonymous.
## 2.1.7 - A Community installation sends Invardia nothing unless you say yes
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: 2.1.6 let a Community installation check its edition with Invardia once a day (tenant id, install id and
  version) without asking you. A Community installation now sends nothing for it - it simply runs the free features -
  unless you said yes at install to connect it to Invardia. Pro installations are unchanged.
- Everything else in 2.1.6 stays: the real edition on the resource group, the support link prepared at install, and the
  update job run right after the install.

## 2.1.6 - Pro and Community installations are set up the same way
- Fix: every installation's resource group was tagged edition=community, Pro included. It now carries the real edition.
- Fix: a Community installation prepares the Invardia support link the same way as Pro (the place for its key and the
  engine's right to read it are made at install), so the link works without running the install again.
- Fix: every installation runs its update job right after the install, not only Pro - it is current at once.
- Every installation checks its edition with Invardia the same way, once a day: a Community installation is told it is
  Community (the free features) - no request and no mail on Invardia's side; a licence or trial for your tenant still
  arrives by itself.
- Only the licensed features and where the package comes from differ between Pro and Community.

## 2.1.5 - Ready for same-day security patches of Microsoft's base images
- Your installation, its update and its hybrid worker now accept a security patch of Microsoft's base image on the code
  they already run. When Microsoft publishes a new base image with security fixes, Invardia releases it as such a patch
  - the same code on the new image - and it reaches your installation within a day, without waiting for the next release.
- The update check is the same one PIM Manager uses (3.1.8), so every Invardia product reads these versions alike.

## 2.1.4 - Security fix: the engine and the sign-in front run on .NET 10.0.15
FIX-ONLY: defects only - no feature, right, setting or schema change
- Security fix: the engine's container image moves to .NET 10.0.15 (Microsoft's image of 10 November 2026). It carries
  Microsoft's latest security fixes for the .NET runtime.
- Security fix: the web app's sign-in front moves to 2.1.1 - the same fix, on .NET 10.0.15, the front every Invardia product
  runs. Signing in works as before.
- Nothing else changes: no feature, setting, permission or database change. Your installation updates by itself.

## 2.1.3 - An update held back by running jobs is tried again within the hour
FIX-ONLY: defects only - no feature, right, setting or schema change
- Fix: when the nightly update had to wait for running jobs and gave up, it waited a whole day for the next night.
  Now the installation tries again every hour until the update is installed, for at most 24 hours. If it has to give up
  3 times in a row, Invardia support is told at once. Nothing changes while a job runs - the update still installs only
  between runs.
- The update's message says what happens next ("tries again within the hour") instead of "retries next night".
- Fix: the hybrid worker's check that it may write the tag attributes in Active Directory failed as a whole when a rule
  writes an attribute your AD schema does not have (an AD without the Exchange schema has no extensionAttribute1-15
  unless added). Get started now shows that attribute as missing, with what to do, and checks the others.

## 2.1.2 - Key Vault and updater checks in Get started
- New in Get started: two checks of your installation's Key Vault, read by the update job every night - purge protection
  is on, and every secret Entra Policy Suite uses is in Key Vault (none in app settings or job definitions). The check
  names a count, never a secret.
- Invardia support now sees when your updater last ran and whether it installed a release, found nothing to do, or
  failed - so an installation that stopped updating is noticed.

## 2.1.1 - The hybrid worker keeps up with your installation
- Fix: the hybrid worker could stay on an old version. Its update followed the version your installation ran BEFORE its
  last nightly update, so after every update night it waited another day. The installation now keeps its running
  version current for the worker every 5 minutes.
- The worker checks for its update every hour instead of once a day at 05:30. A worker installed earlier switches its own
  task to every hour after its next update; nothing to do on the server.
- With the worker current, its check that it may write the tag attributes in Active Directory is answered again, and the
  Get started step shows ok or missing instead of unknown.

## 2.1.0 - Entra Policy Suite 2.1
Entra Policy Suite 2.1 is a minor release: nothing breaks and there is nothing to do. Your installation updates from
2.0 by itself, on its ring, like every update.
- New since 2.0.120: the engine runs on .NET 10 and PowerShell 7.6 on Microsoft's own container image, and the web
  app's sign-in front on .NET 10.
- New since 2.0.123: a job that hangs is caught, stopped and started once more, and Invardia support is told at once
  (error code eps-run-0101).
- New since 2.0.124: the job that reports to Invardia is the Invardia support link; one report that could not be
  delivered no longer turns it amber, and you are never mailed about it.
- What 2.0 brought, and 2.1 carries on: Conditional Access management (the template library, adopting your policies,
  the stage lifecycle, monitors and the CA Policy Analyzer), user and device tagging with the Rules grid, test runs, the
  commit queue and undo, the identity report, the tamper monitor and alert mail, named locations from Azure service tags,
  nightly backups, the hybrid worker for Active Directory, the private network install, and updates that install
  themselves on your ring.

## 2.0.125 - The Invardia support link name in the run log and the on/off setting
- The run log of the Invardia support link now names it that way ("Invardia support link: ..."), not "uplink".
- Its on/off setting is labelled Invardia support link and says what turning it off means: it stops all reports to
  Invardia support.

## 2.0.124 - The Invardia support link: its own name, and no alarm for one missed report
- The job that reports to Invardia is now called the Invardia support link on the Jobs page, the overview, the settings
  and in the documentation. It sends Entra Policy Suite's health and run results to Invardia support, so support can see
  problems and updates can roll out. It is not a link to another tenant.
- A report that could not be delivered no longer turns the job amber at once: the run stays green with the line "1 report
  could not be delivered; it is retried next cycle". Only 3 undelivered cycles in a row turn it amber. A delivered cycle
  clears the count.
- You are never mailed when a report cannot be delivered; Invardia sees a missing report itself.

## 2.0.123 - A job that hangs is caught, stopped and started again
- New: every job now reports its progress while it runs. A run that makes no progress for 60 minutes, or runs more
  than twice its usual length (at least 30 minutes) without progress, is stopped and started once more. Before, a
  hanging job ran until its time limit.
- A run that hangs again within 24 hours stays stopped and shows on Jobs & runs with the reason. A run a person asked
  for is not repeated without them: ask for it again. An update is never stopped half-way.
- Invardia support is told at once about a job that hung (error code eps-run-0101) and looks at it; it closes by
  itself after the next good run of the job.

## 2.0.121 - The update brings the web app's sign-in front to .NET 10
- Fix: an install that was already up to date did not move its web app's sign-in front to the version the release
  pins (the update stopped with "Cannot bind argument to parameter 'Path'"). It now does, on its next update run.
- Security fix: the sign-in front is version 2.1.0 on .NET 10 LTS - the same front every Invardia product runs.
- Signing in works as before: the same Microsoft Entra sign-in, the same roles, nothing to change in your tenant.

## 2.0.120 - .NET 10 for the web app's sign-in front too
- Security fix: the web app's sign-in front moves to version 2.0.0 on .NET 10 LTS (a small Ubuntu chiseled runtime, no
  shell or package manager) with its libraries on their current patched versions. With 2.0.119 every part of Entra
  Policy Suite now runs on .NET 10 LTS and PowerShell 7.6 LTS.
- Signing in works as before: the same Microsoft Entra sign-in, the same roles, nothing to change in your tenant.

## 2.0.119 - .NET 10 and PowerShell 7.6: the product moves off the versions whose support ended
- Security fix: .NET 8 and PowerShell 7.4 reached the end of Microsoft's support on 10 November 2026 and receive no
  more security fixes. Every job and the web app's pages now run on .NET 10 LTS and PowerShell 7.6 LTS (both supported
  to November 2028), from Microsoft's .NET 10 image, which the .NET team rebuilds on every security update.
- The image also takes the operating system's security updates when it is built; the build stops if it does not run
  PowerShell 7.6 on .NET 10.
- Security fix: the web app's sign-in front moves to version 1.4.6, on a smaller patched runtime image (Ubuntu
  chiseled, no shell or package manager). It moves to .NET 10 in a following version.
- Nothing in your directory, the database, the rights or the settings changes. The update installs like any other.

## 2.0.118 - Security patch: the container images on today's patched base images
- Security fix: the engine image (every job and the web app's pages) is built on the current .NET SDK base and takes
  the operating system's security updates when it is built, with the latest security fixes. Nothing else in the
  product changes.
- A private network install: the image build now also reaches archive.ubuntu.com and security.ubuntu.com for the
  security updates; they are on the network hand-off list. A subnet the install made needs no change; if your firewall allows only listed
  hosts, add these two before the update installs.
- The pages on invardia.com now match the code: the Conditional Access changes a SuperAdmin can make, what is on after
  the install, every identity and its rights, all jobs and settings, every install parameter and script.

## 2.0.117 - Optional components, rights are never taken away by themselves, the AD step finishes itself
- Turning a feature off no longer takes its rights away: the install reports the right as not needed and keeps it.
  Nothing is removed by itself; you can take a right away with Grant-EpsEnginePermissions.ps1 -Remove.
- New page Administration > Optional components: each optional part (writing to users, writing to devices, Exchange,
  alert mails, Log Analytics, the hybrid worker and its AD writes, support access) with whether it is on, which of its
  rights are missing and the script that adds exactly those rights. The page only reads.
- Three new scripts add the rights of one component each: Enable-EpsUserTagging, Enable-EpsDeviceTagging and
  Enable-EpsExchangeAccess. Run with -WhatIf, each one shows what it would add and changes nothing; the grant is
  read back.
- The Active Directory step of the hybrid worker finishes by itself: the worker reads the delegation back, and the step
  clears once the rights are there. Nobody has to come back and mark it done.
- The tamper monitor no longer reports Entra Policy Suite's own tag changes as tampering.
- The architecture and security pages list every identity by its role and the rights it holds, the optional
  components, how updates arrive and the newer jobs.

## 2.0.116 - Requests start at once, identity views say what they assume, a clearer GUI
- A change you commit, a Run now or an analysis you ask for now starts within seconds: the web app wakes the engine
  check right after it writes the request, instead of waiting for the next 5-minute check. The wake-up runs one normal
  engine check with all its guards. The web app gets one narrow new right for it. If the wake-up cannot be sent, the 5-minute check starts the request as before.
- Each identity report view lists what it assumes: where each fact comes from (the MFA registration report, Entra and
  AD sign-ins, the tags, Intune, the hybrid worker's AD read) and who is left out. The list is worked out from the
  fields the view actually checks, so it cannot drift from it.
- The audit log says what a request did ("Adopt CA policy 62f1960c…", "Commit the queue") instead of the raw request;
  the full target is on the hover.
- The rules page: New rule and Test run are the actions; Test runs, Deleted rules and Condition types sit in one More
  menu. A rule imported from v1 shows a "from v1" badge, with the v1 rows on its hover.
- Tamper events and tag changes show the tag (Classification) instead of the attribute it is stored in.
- Settings: the alert mail choices are in words (Off, from a mailbox of yours, through your SMTP relay).
- Get started: the v1 import steps are folded until opened.
- One spelling across the app and the docs: "Analyze".

## 2.0.115 - Per-user sign-in methods, corrected identity report views, red markers for what waits for you
- A new background job reads each user's sign-in methods one by one (every method, and the device behind Windows Hello
  for Business and Microsoft Authenticator) and keeps them per user. A user is read again only when the MFA registration
  report shows a change, or after 90 days; admins are read first; nobody is skipped. Until a user is read, the report
  says unknown, never 'no MFA'. Off by default (Settings > Per-user sign-in methods).
- The release flow follows the rule that nothing is public before the rings 2/3 approval: test rings get a pre-release.
- "Active without MFA" and "No MFA, but a company smartphone" now list the right users: enabled users who are not
  registered for MFA.
- An admin is now anyone who can reach a directory role: active or eligible, directly or through a role group, and
  through PIM for Groups when the engine may read it (the run says so when it may not).
- The inactivity and guest views count non-interactive sign-ins too, and the guest view finds every guest account.
- "SSPR on, not registered" leaves out guests, and "MFA users - not compliant" lists enabled users only.
- The AD OU views stay empty until an OU pattern is set (before, every AD user counted as in the wrong OU).
- The licence check knows the Microsoft 365 E5 and E3 bundles without Teams (EEA), so users who hold them are no longer
  listed as missing a licence.
- The engine is granted three more read-only rights at its next install run: PIM for Groups eligibility and assignments
  (so admins through PIM for Groups are seen) and the users' authentication methods (for the per-user sign-in methods
  that follow). Nothing is removed.
- The menu shows a red count on an item, and the total on its menu group, when something waits for you or did not
  complete: changes waiting in the commit queue (or that failed there), jobs whose last run failed, partly failed, was
  held or is stuck, open tamper events, and a late hybrid worker or a failed AD write. The Overview lists each with a
  link. Work that runs within its normal time is not counted.
- The Identity report colours a view's name by its severity only when the view finds something; a check that finds
  nothing is shown plain.
- The Actions menu of a row is as wide as its longest action, so no action wraps over two lines.
- The Conditional Access policy list shows what is happening to each policy right after its stage: the analysis it
  waits for (requested or running) or had last (impacted of in scope, with a link), and the monitors that cover it.
  The template comparison follows. A requested analysis shows on its row at once.
- A monitor name may now hold spaces (for example "int users"); the field says which characters it takes and drops any
  other as you type, instead of refusing the name on Save.
- In a Pro install the menu no longer marks its Pro pages "(Pro)"; the mark stays only where a Pro feature is not on.
- In the rule editor, picking the value for AD-synced users proposes the value for cloud users: its cloud counterpart
  when the tag type has one (for example Internal_User_AD_Synced_MFA gives Internal_User_Cloud_MFA), else the same value.
  "Same as AD-synced" and "Use the cloud peer" set it in one click; a value you pick yourself is kept.

## 2.0.112 - Committing without a reason works again
- Committing changes in the commit queue without a reason failed with "internal error". A reason is optional, and a
  commit without one is written again.
- A run page showed a placeholder word instead of "-" in its number cards when a number was not known; it shows "-"
  again.

## 2.0.111 - Easier to read: larger text, clearer buttons
- The text in the web app is larger (body 14 px, nothing under 12 px) and the buttons are bigger.
- The main action on a page is the filled button. Actions that write or remove something are red: Discard all in the
  commit queue, Disable on a policy page, and Apply on a scheduled job. In the commit queue, Commit all is the main
  button and testing first is the second one.
- A Conditional Access policy page shows its current stage as a marker, and its stage moves are no longer loud buttons.
- The panel of the selected rule stays in view while you scroll down the rules.
- The commit queue names the fields in words (for example "Value for AD-synced users") and a new item no longer looks
  like a deletion.
- The tag type list says what its mode means, for example "the first matching rule wins".
- Conditional Access groups say "not read yet" instead of 0 before the groups were read, and Create shows only on a
  missing group.
- Settings: Save stands out once a field is changed; the internal name moved into a tooltip.
- Long page explanations show two lines and open with "Read more".
- Smaller wording fixes: "Written to" instead of "Dir", "not reported yet" instead of "?", "open tamper events" on the
  overview, and the CSV import's delete option says DELETE in red.

## 2.0.110 - Tag values are picked from a list, and the Tag types page loads again
- The Tag types page showed "Could not load" as soon as one value was set by two or more rules. It loads again.
- In the rule editor, a tag type with a list of values now gives a dropdown of exactly those values for AD-synced and
  cloud users, instead of a text field that refused any value not on the list. A tag type without a list keeps a text
  field. A pattern value (for generated values) adds "Other value matching ...", and a value an older rule holds that is
  no longer on the list stays visible and marked.
- Editing a value cell in the rules grid uses the same dropdown.

## 2.0.109 - An install run finds the update job by its real name
- An install run now finds the update job under the name it has in your install. Before, on an install made with 2.0.55
  or later, or after -RenameJobs, a re-run with the Community launcher did not see that the install is Pro, and a new
  Pro install did not start its first licence request at once (the nightly run still asked).
- The install guide's naming table no longer lists the old job names; it says how an older install moves to the names
  shown.
- The rights list describes the hybrid worker's AD rights as they are now set up: one permission group at the domain
  root.
## 2.0.108 - Standard job names, and the hybrid worker's AD rights at the domain root
- An install made before 2.0.55 can move its schedule check job and its update job to the standard job names with one
  install run with -RenameJobs. Each new job is made from the old one's settings and proven with one run before the old
  one is removed. The identities, their rights and the web address do not change. Without the switch the install only
  shows the plan.
- The database role of the schedule check gets its standard name in place; its members and permissions stay.
- The AD script of the hybrid worker gives its rights to a permission group with the worker's gMSA as its only member,
  at the domain root, for the tag attributes you list (users, and computers with -ObjectClasses computer). It reads every
  change back. You now list your attributes; there is no default.
- The install guide has one table with the names you will see in Azure and Entra ID; the rest of the documentation
  names each part by its role.
- Each identity's rights are listed in one file the install and the tests check against.

## 2.0.107 - An install run never removes a Graph permission
- An install run no longer removes a Graph permission the engine or the updater holds outside its list (2.0.106 would
  have). It adds what is missing and only names an extra permission; nothing is taken away.
- The setup step "Engine Graph permissions beyond its list" is now a report only: it stays green and names any extra
  permission as kept.
- The write permissions are still granted only while a feature that writes is on, as before (unchanged since 2.0.99).

## 2.0.106 - The engine and the updater keep exactly the Graph permissions they need
- A Graph permission the engine or the updater no longer needs is now removed by the next install run, and read back.
  Before, a permission that was granted once and later dropped from the list stayed for good.
- Getting started and the setup steps now show a step "Engine holds no Graph permission beyond its list". It names any
  extra permission, and the install run that removes it.
- The security pack and the install help no longer describe a separate scheduler identity: the engine identity runs the
  schedule check (as it has since 2.0.56).
- The hybrid worker guide names Entra Policy Suite's own worker identity for a server that also runs another product's
  worker.

## 2.0.105 - Every job reports its runs, and a failing job retries with smaller batches
- Backups are saved under file names that are valid on every system. A policy name with a character such as ':' or '?'
  no longer gives a backup file that Windows cannot open.
- The identity report reads the on-premises security identifier (objectSid) of AD users correctly in the Linux
  container, without a Windows-only component.
- Every job now records its runs: the database setup, the support access check, the support reads and the configuration
  changes appear under Jobs & runs and are reported to Invardia like every other job.
- A job whose last runs did not complete runs with smaller batches and pages: half the size after each failed run, at
  most eight times smaller. A size that keeps timing out is no longer retried unchanged.
- Two new alerts to Invardia: a job that has not completed its last three runs, and records Invardia had to skip. Both
  close by themselves when the cause is gone.
- The engine may read the web app (and nothing else in Azure) to report which version of the sign-in front it runs. A new
  install gets this right; an existing install gets it on its next install run.

## 2.0.104 - A failure that repeats is reported as one, never retried forever
- A job that does not complete three runs in a row is now reported to Invardia as a repeated failure, with how many runs
  and the last kind of error. Invardia opens a fix request for it. This covers every job that records its runs. It also
  covers the update job when it has to give up for the night three nights in a row, and the tamper monitor when its
  alert mail cannot be sent while mail is set up. A missing permission stays a step for you, never a product fault.
- The report to Invardia no longer gets stuck on one record. A run record that Invardia refuses for its content no
  longer holds back the records of other jobs, and after three refusals in a row it is skipped. A refused alert no longer
  stops the run records either.

## 2.0.103 - Every change to this repository is scanned for secrets
- 2.0.103 contains everything in 2.0.102 (the hybrid worker updates itself) plus only this: the public repository's
  secret scan. There is no product change.
- This GitHub repository now checks every push and pull request for secrets (keys, tokens, passwords) with gitleaks,
  in addition to GitHub's own secret scanning. A finding fails the check. The scanner is a pinned version whose
  download is verified before it runs, and it never prints a found value.
- Nothing changes in the product itself: an installation updated to 2.0.103 runs the same code as 2.0.102.

## 2.0.102 - The hybrid worker updates itself
- The hybrid worker now updates itself once a day. A new scheduled task on the worker server runs as SYSTEM and moves
  the worker to the version your Entra Policy Suite installation runs. It never runs ahead of it, and never goes back.
- It takes only a release Invardia signed. It checks every release before anything changes. A release that fails a
  check is refused and the worker keeps running.
- The new version is unpacked next to the running one, then the worker switches over. The previous version is kept.
  The new version then tests itself, and if that test fails the worker switches back by itself.
- The worker runs only the Community files, also for a Pro installation. A release with Pro code among the worker's
  files is refused.
- The Hybrid worker page shows each worker's last daily update.
- To add the daily update to a worker installed before 2.0.102, run `Install-EpsHybridWorker.ps1` on it once more. The
  worker server needs outbound HTTPS to invardia.com and to the release download.
- An install run done through Invardia's Support app now reads which features are switched on before it changes the
  engine's write permissions.

## 2.0.101 - Support can read a private installation, safely
- A private installation can now be read by Invardia support without opening anything: a new job inside your network
  runs ONE read from a short list this release ships (recent runs, job schedules, settings, the licence state without
  the licence itself, the hybrid workers, the update runs) when Invardia support asks for it. It never runs a query or
  script sent to it, refuses an old request, writes the result only to its own log, and every request is recorded in
  the audit.
- The job has its own identity that can only read those tables and write the audit. Invardia's Support app can only ask
  for one of those reads, and only if you allowed it.
- An install run adds the job, its queue and its identity. The update alone does not.

## 2.0.100 - The Entra Policy Suite logo
- The web app's header shows the Invardia Entra Policy Suite logo - the Community or Pro logo, depending on your
  licence - and the browser tab shows the Entra Policy Suite app icon.
- Alert mails carry the logo in their header. A mail client that blocks images shows the product name instead.
- The README carries the logo too, and the product's texts say "tag" where they said "label".

## 2.0.99 - Fewer standing rights, and the install checks you first
- The engine now reads users and devices with read-only permissions (`User.Read.All`, `Device.Read.All`). It holds the
  write permissions only while a feature that writes is switched on: `User.ReadWrite.All` while user tagging, the
  tamper monitor or (Pro) the stale identity clean-up's disable action is on, `Device.ReadWrite.All` while device
  tagging is on. The install grants a write permission when a feature needs it and removes it when none does. The
  setup checks show which one is needed and the command that grants it.
- Pro: the stale identity clean-up disables approved accounts only while the new SuperAdmin setting "Allow the clean-up
  to disable approved accounts" is on (off by default). Reviewing and marking the list works as before.
- Creating a break-glass account without the write permission now stops with the permission named and the command that
  grants it.
- Before it creates anything, the install now checks that you hold Owner on the subscription (or Contributor and User
  Access Administrator) and an active Global Administrator or Privileged Role Administrator role, and that the region
  has room for a Container Apps environment and a SQL server. It lists everything missing at once.
- New script Grant-EpsUpdaterPermissions.ps1: gives the update identity a Microsoft Graph permission it is missing (only
  the ones Entra Policy Suite declares for it), read back.

## 2.0.98 - "Update now" for Pro installations
- Fixed: on a Pro installation the 15-minute "update now" check from 2.0.97 was refused by Invardia, because it did
  not send the installation's licence. It now sends it, so "update now" works for Pro as it does for Community.

## 2.0.97 - "Update now" works within minutes
- When Invardia marks a release "update now" for your ring, Entra Policy Suite now starts its update within about 15
  minutes instead of waiting for the nightly update. It starts once per version, only when updates are switched on, and
  it waits for the usual reasons (for example while another update is running). The nightly update stays as before.
- The Pro install script now says that it downloads the signed Pro package from Invardia.
- The setup scripts on invardia.com now run the Entra Policy Suite version they were published for by default, instead
  of the newest release (-EpsVersion still picks another).

## 2.0.96 - A smaller Pro package
- The Pro package now carries only what an installation runs and updates from (the engine, the database files, the
  setup and worker scripts, the sign-in front and the Pro features), plus the readme and these release notes. Our own
  development notes are no longer included. Nothing changes in how Entra Policy Suite works.

## 2.0.95 - The ownership handover completes
- Fixed: when Invardia's Support app ran the install, it is now always removed as owner of the sign-in registration
  (after the update identity is in place, as before).
- The install now waits a little for Entra to show a new owner before it judges the change, instead of reporting a
  warning for an owner that was in fact added.

## 2.0.94 - The web app's sign-in registration is owned by the installation itself
- The web app's sign-in registration in Entra is now owned by the installation's own update identity, not by whoever
  ran the install. When Invardia's Support app ran the install, it removes itself as owner at the end of the run (after
  the update identity is in place, so the registration always has an owner). A person who installs stays owner.
- The update identity gets one new permission for this, which reaches only the registration it owns: it keeps that
  registration's own settings as they should be on every update. The tenant-wide consent and who is assigned to the app are still set by the install.
- An install run that is not allowed to change the registration no longer stops there: it says so, and the update
  identity applies the change on its next run.

## 2.0.93 - Clearer run reports to Invardia
- When the scheduler could not start a job, its run now says which job and why. A start that only timed out on the
  job's queue (a short storage hiccup - the next check a few minutes later starts the job) is reported as that, so it
  is not mistaken for a real failure.
- The scheduler's runs are reported to Invardia as "eps-engine", the same name as its role everywhere else. Nothing
  changes in your installation's Azure resources.
- Coming from 2.0.90, this version also brings 2.0.91 and 2.0.92 (below): updates that re-read the release after a
  wait, the tamper check's settings kept current by the update, and the updater stopping a job execution that has
  been stuck for hours. That last rule is built and tested, and has not yet been needed at an installation.

## 2.0.92 - The tamper check's settings reach every installation
- The update now also keeps the tamper check's settings current on every installation, so an installation gets them
  with its next update. Nothing else in a job's settings is changed.

## 2.0.91 - Updates that do not get stuck
- An update that had to wait for a running job now reads the release again before it downloads. Before, a long wait
  could leave it with an expired download link, and the update stopped (nothing was changed) until the next night.
- A job execution that has been running for hours without starting its run is now stopped by the updater (it is
  logged and reported), instead of holding the update back. A stuck tamper check is now stopped quickly, so the next
  checks always run.
- Every job prints a first line when it starts, and the tamper check prints each stage, so a job that stops is easy
  to place in its log.
- Adding the hybrid worker's database user no longer has to wait for the jobs to finish: it changes only users and
  roles, never a table. Anything else the database setup does still waits until no job runs.
- Pro: the MCP server's tool names are now lower-case with underscores (for example get_rules_object_type_id), the
  form MCP clients and invardia.com expect, and each tool says whether it only reads.

## 2.0.90 - Pro: the API for your scripts and an MCP server for AI assistants
- Pro: your own scripts reach Entra Policy Suite through its API, and AI assistants through its MCP server - always as
  the signed-in person, with that person's own role (Reader, Admin or SuperAdmin). There is no key to hand out and no
  app identity: you take your own token with the Azure CLI, and only people assigned to the app get one. A change goes
  through the same checks as on the pages (the commit queue, the engine's signed request) and the audit trail shows it as
  yours. Settings, the access list, restores and deletes stay in the app.
- Administration > API and MCP (Pro) shows the addresses of your installation, the line that gives you your token, an
  example for a script, the line to add the MCP server to Claude Code, and the tools your role gets.
- The install now pre-authorises the Azure CLI for the app's own sign-in scope, so taking your token asks for no extra
  consent. It grants nothing by itself. Existing installations get it on their next install run.
- The API reference handed to invardia.com now includes the MCP server's tools (mcp.json).

## 2.0.89 - The first Pro release, with the License page fixed
- The first Pro release: Entra Policy Suite Pro and the 60-day trial are ordered at invardia.com. The license and the
  signed Pro update channel were proven end to end at Invardia's own installation (2.0.88), and this version was walked
  through page by page as an administrator with a Pro license: Passkey rollout, Stale identities, License optimization
  and Policy as code.
- Administration > License works again: it showed only "Could not load" in every edition. It now lists the edition, the
  state, the dates and the Pro features by the names of their pages; API access, the MCP server and several tenants
  (MSP) say "licensed - comes in a later release" instead of "yes".
- The header names the edition the license gives (Pro Enterprise, Pro Business, Pro (trial)); it said "Community" always.
- A page opened while the Pro pages were still loading could be drawn twice, one copy under the other. Each page now
  draws once.
- Stale identities: "Mark disable" and "Mark keep" ask for the reason in the app's own dialog, not the browser's prompt.
- License optimization and Policy as code link to their own settings section, by the name the Settings page uses.
- The texts that said Pro and the trial open later now say they are ordered at invardia.com.

## 2.0.88 - License request messages and the policy as code Key Vault right
- The first Pro release: the license and the signed Pro update channel were proven end to end at Invardia's own
  installation - the license was requested, signed by Invardia, checked and kept in the installation's Key Vault, and
  this version was then taken from the signed Pro channel and installed by the product's own update job.
- When Invardia refuses a license request, the update run's log now shows Invardia's reason, not only the HTTP code.
- Policy as code: Git push and read need a Key Vault right that Entra Policy Suite never grants itself. Until your Key
  Vault administrator grants it, push and read refuse and name the right. The zip download of the policy files works
  without it.

## 2.0.87 - Pro: the license path, the trial, the License page and the first Pro features
- (2.0.86 was published on GitHub but never released to an install: its documentation pack failed a spelling check. 2.0.87 is the same release with that text fixed.)
- New: Entra Policy Suite Pro and the trial, the same way as PIM Manager and SecurityInsight. Pro and the trial open
  when Invardia announces them. Everything Entra Policy Suite does today stays in Community - no install loses anything.
- New: the Pro install line - the same two lines, line 1 from invardia.com/support/eps/. The Pro launcher signs you in
  to the tenant you install into and takes the Pro package from Invardia (signed by Invardia and checked before
  anything runs), never from GitHub. The Community line from GitHub is unchanged.
- New: the license comes by itself. A Pro install asks Invardia for its license from the update job (right after the
  install, then every night), checks it - Invardia's signature, this product, this tenant, the dates - and keeps it in
  the install's own Key Vault. It renews by itself before it ends, and takes a re-issued license by itself. Nobody
  pastes or uploads a license. A Community install never asks.
- New: Administration > License - the edition (Community, Pro Enterprise, Pro Business or the trial), who it is for,
  how long it is valid (and the 30 days of grace after), users against the license, the license request, the install
  key, which Pro features it switches on, and a link to buy or renew. "Claim again" (SuperAdmin) asks Invardia once
  more after a refusal.
- New: Pro Business covers up to 1,000 users in scope in one tenant. At 90 % and at or over the limit the Overview,
  the License page and the user tagging run say so. Nothing stops: tagging and collection go on.
- New: a Pro install takes its updates from Invardia's signed Pro channel on its update ring; a Community install
  keeps the Community channel.
- The heartbeat to Invardia carries the edition from the verified license, the license's state and its id.
- Pro - available when Pro launches: **Passkey rollout** (Identity report): per persona, how many people can sign in
  with a passkey, a security key or Windows Hello for Business, a target date and owner per persona, the daily progress
  and whether the target is on track, the list of who is not ready (CSV), and an optional daily mail to the persona's
  owner (off by default). Nothing in the tenant changes.
- Pro - available when Pro launches: **Stale identities** (Identity report): users and guests with no sign-in for 90
  days (a setting), never signed in, or disabled but still licensed. An Admin marks each keep or disable with a reason,
  a SuperAdmin approves, and only then are the approved accounts disabled - each read back, recorded and audited, and
  enabled again from the same page. Break-glass and service accounts are never listed; accounts synced from AD are
  disabled in AD.
- Pro - available when Pro launches: **License optimization** (Identity report). The licenses to review from the
  newest identity report - on disabled accounts, on accounts with no sign-in for a while (90 days, a setting), and
  licenses a suite of the same person already holds - plus the service plans switched off for everyone who has a
  license. Each is priced with your own price table (EUR per user per month; it starts with list prices you can change),
  with the saving per month and per year, per license and per persona, and an Excel download. Read only: Entra Policy
  Suite never removes or changes a license.
- Pro - available when Pro launches: **Policy as code** (Conditional Access). Your managed policies as JSON - one file
  per policy and an index - as a zip, or pushed to your GitHub or Azure DevOps repository as one commit. Review changes
  there with a pull request, then read the merged commit back: per policy new, changed or the same, and the policies Git
  does not have. You pick what to apply, and it goes through the same restore as the Backups page (the plan, the
  break-glass check, a backup first, a new policy created off, never a delete). The Git access key stays in your Key
  Vault; Entra Policy Suite reads it when it pushes or reads and never stores it.
- The identity report keeps each user's licenses as part numbers and the service plans switched off per license.

## 2.0.85 - the product pages for Invardia's shop
- Invardia's product page for Entra Policy Suite: the edition table (Community, Pro, Pro Business - every feature in
  plain words; Pro Business up to 1,000 users in one tenant), the description, fresh screenshots of the current version,
  the install lines, support and what comes next. Pro and the trial open when Invardia announces them.
- Fixed: the architecture page said Community sends nothing to Invardia - it sends counts and states once Invardia has
  issued its key, and a SuperAdmin can switch that off.
## 2.0.84 - the update job keeps the database setup identity in the SQL admin group
- New: the update job keeps the database setup identity a member of the SQL admin group on every run, and renews a
  time-limited Privileged Identity Management for Groups assignment before it ends - the install no longer has to be
  run again for that. An update checks the membership again right before it updates the database, and does not touch
  the database when the membership cannot be made. A SQL admin group that is not role-assignable is reported, never
  changed.
- The update job's identity needs a few more Microsoft Graph permissions for this (listed in the security pack). Run
  the install again once to grant them; the update job reports any it lacks.
- New: -ReplaceSqlAdminGroup (an install switch, never done without it) replaces a SQL admin group that is not
  role-assignable: the old group is renamed '<name>-old' and kept, a new role-assignable group gets its members, and
  the server's admin moves to it on a run at least 24 hours later - then the database setup job runs at once, and if
  it cannot sign in the admin is moved back. Plan it first with -WhatIf.

## 2.0.83 - tagging test runs, the identity report in Log Analytics, v1's report mail and SMTP relay, analyzer options, log levels, and the policy Edit form picks instead of typing

- Fixed: a tag type's fallback value (the value every object no rule decides gets) is no longer offered for removal on
  Tag types, and is refused if asked: change the fallback first.
- Fixed: Jobs shows each next start in the same time zone as the schedule - the install's time zone, named in both
  column headers - and the time is picked on a 24-hour clock.
- Changed: a Test run started while changes wait in the commit queue tests those waiting changes unless you choose
  otherwise; the commit queue shows a change field by field (what changes, before and after) instead of two raw texts,
  and with a second approver your own staged changes are left for another admin to commit.
- Changed: in the rules grid on a laptop screen the rule panel folds away (one click opens it), a rule with a change
  waiting is marked on its row, and "In the selected rules, set ... to ..." says what the bulk set does.
- Changed: people are picked from the directory, not typed, in a Test run, a saved scope and "Never tag these users".
- Changed: the Audit page shows readable actions and the changes by default (reads - views, exports, checks, sign-ins -
  one choice away), each change field by field; Tamper puts Accept / Restore first; a tag change links its run; the
  Overview's last runs open their run; the identity report shows readable labels and method names, offers a column's
  values in its filter, and opens the tag changes of the person you look at; the undo of a tagging run and of a commit
  of the rules each say what the other one is for.
- Changed: the install puts the database setup job's identity into the SQL admin group itself - directly, or, where
  that is not allowed, as an active Privileged Identity Management member of the group (permanent, or for the longest
  time the group's policy allows, with the end date shown so the install is run again before it). When neither is
  allowed, the install stops and names both reasons and the right that is missing; it no longer runs the database
  steps as you instead.
- Changed: a new install creates the SQL admin group as a role-assignable group, so only a Privileged Role
  Administrator or a Global Administrator can change who administers the database. An existing group that is not
  role-assignable is reported by the install and left as it is.
- New: test the changes waiting in the commit queue BEFORE you commit them - "Test these staged changes" on the commit
  queue and the Rules page, or "Which rules" in the Test run dialog. The test uses the rules as the commit would make
  them and writes nothing; commit them afterwards and Go live runs exactly those rules on everyone. A test run that
  was started before this version has to be run again once before it can go live.
- Changed: a commit says what it starts - for example "User tagging APPLY - it writes the tags on 92 users (the last
  run on everyone)". The commit queue lists what waits (tick to commit or discard) apart from what was committed, with
  before and after side by side. "Test this rule" in a rule's side panel tests it on the people you pick.
- Changed: Jobs offers what each job does - Preview / Apply and a scope only for tagging; "Back up now", "Run the report
  now", "Check for an update now" and Run now for the others; internal jobs are no longer listed. The schedule is
  picked (every day / week / month / every few minutes or hours, and the time), not typed, with On / Off and a Next
  run column. Runs can be filtered on every job, and every job has a readable name.
- Changed: the Overview's numbers are links to what they count, and an install that is not set up yet says so with a
  link to Get started.
- Changed: tagging rules - the persona is picked from the ones the rules use (or typed new), a group condition picks
  its group from the tenant, a tag value shows the rules that set it (and can only be removed when none does), the
  grid's conditions wrap and its filter pane can be folded away, and leaving the grid with edits that are not staged
  asks first.
- Changed: the identity report shows its columns by readable names, its filter starts on the name, and a click on a
  person or device opens every value they have with "Test run on this user".
- Fixed: tables no longer show a filter box over a column of buttons; the tag changes of an object are one click from
  the Tamper page.
- New: the identity report in Log Analytics, as v1 did it. After each report run, every user's row goes to the table
  EntraUsersMetadata_CL in your workspace in v1's columns, and v1's exposure lists are read back with the Entra sign-in
  logs: service accounts and shared device users signing in from a trusted or a non-trusted location, their sign-ins,
  and those with no sign-in in 90 days. They are on the Identity page under Exposure (Log Analytics) and export to Excel
  as v1's workbook. An account with a capital letter in its user principal name is now found too (v1 missed it).
- Set it up once with the new script Initialize-EpsLogAnalytics.ps1: it makes the table (or adds what a table v1 made
  lacks, keeping its columns), a data collection endpoint and rule, and gives the engine two rights only - Monitoring
  Metrics Publisher on that one rule and Log Analytics Reader on that one workspace. No new Microsoft Graph permission.
  Then a SuperAdmin switches on Settings > Identity report > Send the report to Log Analytics (off by default).
- New: test runs for tagging. The Test run button on the Rules page tries the rules on the people you pick - a list,
  a group, an OU, a filter or a saved scope - for all tag types or the ones you choose: Test writes nothing, Apply
  writes only their tags. Tagging > Test runs shows each run: the counts per tag value and per rule, and per person
  every tag as it is now and as the rules want it, with the rule that decided it; open a person for the whole decision,
  rule by rule. It replaces "Try on a user".
- New: Go live on a test of all tag types runs the same rules once on everyone (a SuperAdmin, with a reason). It is
  refused when the rules changed after the test - test again first - and the mass-change guard still holds it. The
  scheduled tagging runs go on as before; Go live does not change them.
- New: the Matched count on the Rules page explains itself. "who?" next to it (and "Who it matched" in the side panel)
  lists who the rule decided in the last run - each with the value the rule set and the value it had - searchable, as
  CSV, and from any recent run; open a tested person's whole decision, or start a test run on anyone in the list. A rule
  that decided nobody says why (switched off, never wins because an earlier rule takes every match, changed after the
  run, or nobody met all its conditions) and shows the closest misses from the latest test run.
- New: Administration > Settings can export the whole configuration as one file - the tagging rules, tag types and
  values, condition types, saved scopes, the settings and the CA Policy Analyzer's personas and monitors - and import
  such a file. An import shows every change first (new, changed, the same, refused); you untick what you want to keep,
  and each change goes through the same checks as on its own page. Secrets, approvals and records are never in the file
  and never imported. SuperAdmin only.
- New: Remove policies on the Conditional Access page deletes policies that are off - the ones you select, or every
  policy whose name matches a pattern such as *-Initial-*, as v1 could. Only policies that are off are removed; you see
  the exact list, type the count to confirm, and a backup of each is taken first. SuperAdmin only.
- New: a backup's named locations and authentication strengths can be put back - made again when they are gone, their
  definition back when they changed. Nothing is ever deleted.
- Changed: promoting a new version of a template now also sets the template's shared dynamic pilot group as v1 did (Prod
  pauses its rule), before either policy changes; if the group cannot be set, nothing is changed.
- New: the identity report workbook can go to its own recipients (Settings > Identity report > Who gets the workbook),
  as v1 mailed it to its own list; empty sends it to the alert recipients as before.
- New: alert mail and the report can go through your own SMTP relay, as v1 sent its mail (Settings > Alert mail = smtp,
  with the server, port, TLS and from address). When the relay needs a password, it stays in your Key Vault: you name
  the secret and give the engine read on it; Entra Policy Suite reads it when it sends and never stores or shows it.
  Without a secret the mail is sent anonymously. Send a test mail works for both kinds.
- New in the CA Policy Analyzer (More options), as v1's evaluator had them: policy numbers and ranges such as 6,200-249,
  only the policies that are on, report-only or off, a fixed window from - to instead of the last hours (for one
  analysis; a monitor keeps reading the last hours), and at most a number of sign-ins. An analysis exports to Excel and
  HTML as well as CSV.
- New: the log level per feature, as v1's verbose switches (Settings > Logging): Off keeps only warnings and errors,
  Normal (the default) the information lines, Verbose also one line per planned tag change. Run logs are kept 90 days
  by default (Keep run logs), the runs themselves and the audit trail always.
- New: Import v1 also reads v1's Automation-DefaultVariables.psm1 (from v1's FUNCTIONS folder) for the identity
  report's mail and OUs, the mail relay and the tag attributes - only those values; a password is never imported. Get
  started shows each break-glass account's v1 tag values next to it.
- Conditional Access > Groups: every row has its actions first - Check (read that group now), Create, Edit rule, Set rule,
  Members, force update and Copy id (the group's object id for the Microsoft Entra admin center) - also before the groups were read.
  A page not read yet says so, with a button to read the groups; the page updates itself when the engine is done.
- Edit rule: the rule in your tenant and v1's rule side by side, and an editor. Validate asks Microsoft Entra to check
  the rule before anything is saved, and whether a test user would be a member. A SuperAdmin saves it with a reason; it
  is kept as your rule for that group, so Set rule, the force update and the stage moves keep it. Back to v1's rule
  puts v1's rule back.
- A pilot group's own rule is its Pilot1 base: each stage widens its _pilot1 part as v1 does, and Prod pauses it.
- New: in the Conditional Access Edit and Clone form every list of users, groups, roles, applications and named locations
  shows its entries as names with an Add button: search by name among what Entra Policy Suite already knows, add All /
  None / guests and the other special values with one click, and an Admin can search the whole tenant for the rest.
  Break-glass accounts and groups are marked, and removing one warns you that an enabled policy without them is refused.
- New: every setting with a fixed set of choices is a check box or a dropdown - Block access or Grant access with the
  controls, client apps, platforms, risk levels, user actions, authentication flows, sign-in frequency, persistent
  browser, Conditional Access App Control - and the authentication strength is picked from your tenant's strengths by
  name. Typing is only needed in Advanced (JSON).
- New: the choices come from Microsoft Graph. A new monthly job reads which values each policy setting allows and your
  tenant's authentication strengths, named locations and directory roles; a value Microsoft adds later is offered too,
  marked "new from Graph", and listed on the job's run. It only reads; Run now reads at once (Jobs). Run the install
  again once to add the job; until it has run, the form uses the list that ships with this release.
- Get started: every step says how to fix what it found - a link to the page that does it, or the command to run with
  a Copy button. A step that needs an earlier one waits until that one is ready, and says which.
- A policy's page shows who it hits: Analyse this policy (the last 7 days, read only) and the last analysis's count of
  impacted users - also in the dialog before you move a policy to Pilot2, Pilot3 or Prod. "Pick more in the Analyzer"
  opens the Analyzer with the policy ticked.
- Conditional Access > Policies: each row starts with its Actions (open, edit, clone, analyse, move to a stage, adopt or
  release); the cards at the top filter the list; the state reads On, Report-only or Off; Deploy a new policy from a
  template is one click away.
- Templates show what a template does in words (the JSON is still there behind a toggle), link the policy deployed from
  it, and deploy a selection at the stage you pick (off or Pilot1). Template updates offer "Test the new version next to
  it" per policy.
- People are picked, not typed: the members of a group and the people on the Access page; a person's role changes in
  place.
- Settings: a search box and an index of the groups; a link to a setting from another page lands on its group. The group
  targeting method is a choice of v1's three; the authentication strength and location names and the region are picked
  from lists; a setting a script sets shows the command to run.
- Hybrid worker: the connection test shows the worker's answer when it comes; failed AD changes can be tried again
  several at once.
- Faster pages after a big run: the database now refreshes its statistics in the background, and after a tagging run,
  the identity report, a backup, the CA Policy Analyzer, the service-tag job or an import the engine refreshes only the
  statistics that run made out of date. No data changes, and a refresh that cannot run never stops the job.
- Changed: "Analyse this policy" reads the sign-ins since the policy's last change (its stage move or its adoption) and
  says whose sign-ins those are - at Pilot1 the pilot group's report-only sign-ins. Before Prod the dialog says plainly
  that users outside the pilot group were not in that analysis. The line shows the new answer by itself when it is in.
- Changed: Get started's "Fix it" commands are ready to run with your tenant and subscription filled in; an Admin is
  told what to ask a SuperAdmin for; a step that waits for an earlier one has its buttons switched off until then; the
  three group targeting methods are explained. The Overview counts a step that only informs as ready.
- Changed: the policy list's actions are one menu button; the open-findings card filters the list; the documentation
  shows readable columns and On / Report-only / Off (all columns on a switch); templates name their strengths and
  controls in words; the last SuperAdmin is not offered Remove.
## 2.0.82 - deploy templates, the hybrid worker page, Get started creates what is missing, backup and undo
- New: Conditional Access > Templates shows which templates are in your tenant already, and a SuperAdmin deploys a
  template as a NEW policy - off, or report-only for the pilot group - one at a time or the selected ones. What it
  creates is shown first: the policy, every group it uses and whether the group is there. The groups it needs that are
  missing are created first, as v1's setup did; the policy is then created and managed from here at once.
- New: when a newer version of a template comes with a release, the policy's page offers to test it NEXT TO your
  policy: a second policy, named with its version, report-only for the pilot group; your policy is not touched. When it
  is ready, Promote turns the new version on and your old one off (kept); Roll back puts the old one back as it was.
  After a promote, the old version can be removed - you type its name to confirm.
- Every one of these is a SuperAdmin's own action with a reason: the policies are read again first, a change is refused
  when a policy changed since you looked or when the result would no longer exclude the break-glass accounts, and every
  change is read back and recorded in the policy's history and the audit trail. Nothing deploys, promotes or removes a
  policy by itself.
- New page Administration > Hybrid worker: every worker with its scheduled task (running, disabled, last result, next
  run), the AD domain and domain controller it uses, the account it runs as, its version against this release and when
  it last reported (late after a time you set). Below: the AD changes waiting for it and the ones that failed with why,
  the numbers per day, and the three steps to add a worker with this install's values filled in, ready to copy.
- New: Test connection (Admin) asks a worker, on its next cycle, what it is connected to and whether it can read AD
  users; it reads AD only. Try again (Admin) queues a failed AD tag change once more as a new change, the failed one
  stays in the history.
- New: several AD forests or domains, as v1's environments (Internal_Prod, DMZ_Prod, ...): list them in Settings >
  Hybrid worker by user principal name suffix, install one worker per environment with -Environment, and each AD change
  goes to the worker of its user's environment. The Overview shows one line about the workers, with a link to the page.
- New: Get started creates what v1's setup created, each after you saw the change and gave a reason (SuperAdmin), applied
  by the engine and read back:
  - the two authentication strengths the templates name - FIDO2 + Temporary Access Pass (limited to v1's 11 key models)
    and Windows Hello for Business + Temporary Access Pass - when they are missing; an existing strength is never changed
  - the denied-countries named location with v1's countries and unknown countries; when it is there, the countries of
    v1's list it lacks are added and none is taken out
  - a trusted location (your office or NAT IP ranges), or new ranges for one you named before
  - the break-glass accounts of your list that are not in the tenant, as cloud accounts that must change their password
    at the first sign-in. Entra Policy Suite never shows or keeps the password: set it, or a Temporary Access Pass, in
    Entra, register the FIDO2 key and give the role yourself, as with v1
- New: the named-locations job from v1 - each day it keeps the named locations 'Azure.Network.ServiceTag.<tag>' up to date
  with the IP prefixes of your Azure service tags (the tag list from v1's file, imported on the Import v1 page), and
  changes a location only when its prefixes changed or it is missing. It changes no other named location and no policy.
  Switch it on with the setting NamedLocations.Enabled (off by default); the region is the setting NamedLocations.Region.
  Switch v1's own job off when you switch this one on.
- The engine needs one more Microsoft Graph permission for the strengths, Policy.ReadWrite.AuthenticationMethod: run the
  install again once (Get started, step 1, shows when it is granted).
- New: Administration > Backups / Undo. Every night every Conditional Access policy (adopted or not), named location and
  authentication strength is backed up, together with the tagging configuration (rules, tag types and values, condition
  types, saved scopes and the settings - never a secret); the newest 30 are kept, and "Back up now" takes one at any time.
  A backup can be downloaded as JSON files, one per policy, as v1 exported them.
- New: a backup is also taken just BEFORE every change Entra Policy Suite makes to a policy, and before every commit of
  the tagging rules. If that backup cannot be written, the change is not made.
- New: put policies back from a backup - pick them, see what changes for each, approve. A policy that is no longer in
  your tenant is created again, off. A tagging configuration backup is restored as the same changes the pages make
  (each checked; with the commit queue on, staged for a commit).
- New: Undo. Every change made to a policy from here can be undone from its page (a copy or a deployed policy is turned
  off, never deleted); a tagging run can be undone (each tag goes back to its old value - a tag changed since is left as
  it is, and the mass-change guard applies); a commit of the tagging rules can be undone. An undo is a new change: shown
  first, approved with a reason, checked like any change (for a policy: SuperAdmin, read again first, refused when the
  result would no longer exclude the break-glass accounts). Nothing is restored by itself.

## 2.0.81 - edit and clone a Conditional Access policy, and the groups your policies use
- New: Edit on an adopted policy's page changes any part of it - its name, state, the users, groups and roles it
  includes or excludes, applications, user actions, client apps, platforms, locations, sign-in and user risk, the
  grant controls and authentication strength, and the session controls - in a form, with an Advanced (JSON) box for
  anything the form does not show. Groups, users, roles and named locations can be typed by name.
- New: Clone creates a new policy from an adopted one with your changes. The copy is always created off and is
  adopted at once; move it through the stages when it is ready.
- Both are SuperAdmin only and always your own action: Check shows what changes before anything is sent, you approve
  it with a reason, and the engine reads the policy again first. It refuses when the policy changed since you looked,
  or when the result would no longer exclude the break-glass accounts. Every change is read back, recorded in the
  policy's history and the audit trail. Nothing edits or copies a policy by itself.
- Fixed: the Settings page lines every setting up in three columns (name, value, buttons), so Save and More info stay
  on screen on a wide window.
- Fixed: an install with a private registry makes its build pool the way Azure accepts it, and a pool being replaced
  is finished by the next run instead of being left out.
- New page Conditional Access > Groups: every group the policies use - the target groups, the break-glass group, the
  registration group, and each adopted policy's exclude and pilot groups - with whether it is in your tenant, its
  members, whether a dynamic group's rule is as it should be, and its administrative unit.
- A SuperAdmin can create a missing group exactly as v1 did, set a dynamic group's rule back, change the members of a
  pilot or exclude group, run v1's group force update for one policy, and create the three administrative units and
  place the groups in them. Each change is shown first and needs a reason; the engine applies it and reads it back.
  Nothing changes a group by itself.
- Get started: a missing group can be created from its step.
- A stage move now also sets the policy's dynamic pilot group for the stage, as v1 did (Pilot1 to Pilot3 widen it, Prod
  pauses its rule). If the group cannot be set, the policy is not changed.
- The engine needs two more Microsoft Graph permissions for this, Group.ReadWrite.All and
  AdministrativeUnit.ReadWrite.All: run the install again once (Get started, step 1, shows when they are granted).

## 2.0.80 - the report backlog in the heartbeat
- The 4-hourly heartbeat tells Invardia how many run reports are still waiting to be sent and how old the oldest
  is (0 when it has caught up), so a backlog shows up at once.

## 2.0.79 - run reports catch up with Invardia (fix)
- Fixed: an install with many runs could fall behind in reporting them to Invardia (at one install about two days),
  because each 4-hour report sent at most 20 records. A report now sends up to 100, in rounds of 20 with a pause
  between rounds to stay within the allowed request rate, so a backlog is cleared within a few reports.
- A job with a failed run or an update run is reported first. Each job's runs are still sent oldest first, so
  nothing is skipped.

## 2.0.78 - a saved monitor you can follow (fix)
- Fixed: "Add to monitor..." seemed to do nothing. Its answer appeared at the top of the page, out of sight when the
  page was scrolled. Notices now float at the bottom right, visible wherever you are on the page.
- Fixed: a new or changed monitor was not shown after a reload, with nothing to say why. The engine applies a saved
  monitor at its next check (within 5 minutes). The Monitors list now shows what is still waiting, and after a
  reload the page goes on following your waiting changes until they are applied.
- "Add to monitor..." names a monitor that is saved but not applied yet, and does not change a monitor while a change
  to it is still waiting, so one change never overwrites the other.

## 2.0.77 - the build pool in the heartbeat
- A private-network install tells Invardia the state of its registry build pool (size, instances running, when it
  was checked), as the update job read it. An install without a pool sends nothing for it.
- A heartbeat value with an entry named "count" that is 0 is no longer dropped as empty.

## 2.0.76 - the update waits for running jobs (fix)
- In 2.0.74 and 2.0.75 the update stopped before it could check which jobs were running, so it installed nothing. It
  changed nothing, and nothing else was affected. Now it checks, waits for running jobs and installs. An install on
  2.0.74 or 2.0.75 needs one install run to get this release; later updates install by themselves again.
- Only Entra Policy Suite's own jobs are waited for, never another product's job in the same resource group.

## 2.0.75 - a private install's build pool runs only while it builds
- **Superseded by 2.0.76 - do not install** (the update in this release stops safely before it installs anything; see
  2.0.76). Its GitHub release is marked pre-release.
- On a private-network install, the registry's build pool has no running instances between builds. Installing or
  updating starts two instances for the image build and stops them again afterwards, also when the build fails, and
  checks that they stopped. A build on the pool may take up to 90 minutes. A pool made by an earlier release is made
  again in the new size, with no instances running.

## 2.0.74 - updates install only between runs
- **Superseded by 2.0.76 - do not install** (the update in this release stops safely before it installs anything; see
  2.0.76). Its GitHub release is marked pre-release.
- An update never changes the database while another job runs. When a new release is due, no new job starts (a "Run
  now" waits); the update waits until the running jobs have finished - at most 45 minutes - and only then installs.
  If they are still running after 45 minutes, nothing is changed and the update tries again the next night; Invardia
  is told. Nothing that runs is ever stopped.

## 2.0.73 - support access in the heartbeat
- The heartbeat to Invardia reports the support access the install applied: the support level in effect and that its
  read access is in place - as the support-access job read it back, never a guessed value.

## 2.0.72 - sign-in front 1.4.5
- The web app's sign-in front is version 1.4.5 (wording only; it behaves as 1.4.4). An install run builds it in your
  registry; the updater keeps the front an install run deployed.

## 2.0.71 - the shared update verifier, current wording
- The update verifier that Entra Policy Suite shares with Invardia's other products is taken at its newest version
  (wording only; it checks the same things).

## 2.0.70 - a fuller audit trail, and a stricter launcher
- The audit trail now also records: each person's sign-in to the web app (at most once per 8 hours), who looked at
  the identity report and at a CA analysis's sign-in rows (once per person per view per hour), the download of the
  alarm inputs, every run of the database setup job with its result, and every release the updater installed.
- The install launcher checks every release before it runs anything.
- Wording in shipped files describes what the product does.

## 2.0.69 - importing v1 data without a database right
- New page Overview > Import v1 (SuperAdmin): upload the files from v1's DATA folder (and v1's user tagging script for
  the attribute per tag type). Reading them saves nothing: the page shows, area by area, what would be added, what would
  change (old and new value) and what is already so, with the hints on the rules. Import, and Entra Policy Suite writes
  it within 5 minutes - the rules, tag types and values, settings, break-glass accounts, administrative units, target
  groups and service tags. The change history and the audit trail record who imported what. A new import replaces the
  rules an earlier v1 import made; rules made in the app are never touched.
- Nobody needs a database right to import v1 any more. Import-EpsV1Data.ps1 still shows the plan from the v1 folder, but
  it writes nothing: with -Apply it lists the files to upload on the Import v1 page. -ConnectionString is no longer used.
- The install takes -SupportAppId (with -SupportAccess) and -Resume, with the same names and meaning as Invardia's other
  products: -SupportAppId names your Invardia Support app by its id and gives it a starting support level (default:
  troubleshoot - read, plus admin only during an open support session) until your organization's level from the
  Invardia portal arrives; -Resume continues an interrupted install with the same values and is refused when there is
  none.
- The install lines are the same everywhere: two lines, Community from GitHub, Pro from invardia.com.

## 2.0.68 - the external alarm without a database right
- The Tamper page has a new button for Admins and SuperAdmins: Download the alarm inputs. It gives one file with the
  break-glass accounts, the watched tag attributes and the known writers.
- Deploy-EpsAzureMonitorAlerts.ps1 builds the external Azure Monitor alarm from that file (-InputFile) and no longer
  reads the database. Run it again with a fresh file after any of those change.

## 2.0.67 - adding a hybrid worker without a database right
- Grant-EpsHybridWorkerAccess.ps1 gives (or with -Remove takes away) the hybrid worker's database access through the
  install's database setup job, which reads the result back: you need the right to start a job in the install's resource
  group, no database right. An install made before 2.0.59 is changed as before.

## 2.0.66 - mail settings without a database right
- Initialize-EpsMailSender.ps1 stores the mail settings (mode, sender, recipients, environment name) through the
  install's database setup job: you need the right to start a job in the install's resource group, no database right.
  The job takes only these settings, checks every value and writes the change to the audit trail. An install made
  before 2.0.59 is changed as before.

## 2.0.65 - the updater keeps a private install's Key Vault private
- On every run, the update job of a private network install checks that the install's Key Vault is still private (public
  access off, deny by default, trusted Azure services allowed, no IP or network rules). A vault that lost those settings -
  for example after it was recovered - is set private again and read back. A public install is not changed.

## 2.0.64 - support access audited; naming a SuperAdmin without a database right
- Fixed: every change to the Support app's database access is now in the audit trail, and so is a support session that
  was refused.
- Set-EpsWebAccess.ps1 names a SuperAdmin through the install's database setup job when there is none: you need the
  right to start a job in the install's resource group, no database right. Admin and Reader are given in the web app's
  Access page. An install made before 2.0.59 is changed as before.

## 2.0.63 - support access follows the level set in the Invardia portal
- A new job, run every 5 minutes as the database setup identity, asks Invardia for the support access level your
  organization set for this install in the Invardia customer portal and applies it to the database:
  - none: the Invardia Support app has no database user;
  - read: the Support app can read the product's tables, nothing more;
  - troubleshoot / setup: read, plus database admin only while Invardia has an open support session for this install,
    at most 8 hours, removed again when the session closes or its time has passed.
- If Invardia cannot be reached, the last level keeps applying, and an admin window still ends at its time. Every
  change is read back and written to the audit trail. No part of the product (engine, web app, worker) can raise or
  lower it.
- An install run adds the job.

## 2.0.62 - support consent from the Invardia portal
- The install keeps the support access level your organization sets for it in the Invardia customer portal (none, read,
  or troubleshoot / setup), as Invardia sends it with the answer to the install's own heartbeat. The web app can only
  read it.
- A support session that goes beyond that level, or that arrives before any level was received, is not taken: it is
  recorded as closed and the refusal is written to the audit trail.
- Fixed: the install now reads its environment name from Invardia.

## 2.0.61 - setup steps for the database job and the updater
- The heartbeat to Invardia reports two more setup steps: whether the database setup job has set up the database, and
  whether the update job has its own identity to install releases. Each comes from a real record (the job's own record
  in the database, and the last update run), never from a remembered value.
- When the database setup job is in use, the version of the sign-in front the web app runs is recorded through that job,
  so the person who installs needs no database right for it either.

## 2.0.60 - the updater installs approved releases
- The nightly update job now installs a release Invardia approved for your update ring: it downloads the release and
  checks it against the signed size and SHA-256, builds the new image in your own container registry (on the build pool
  of a private install), updates the database with the database setup job, then moves every job and the web app to the
  new image and reads each one back. A stage that fails stops the update before anything moves; the next night tries
  again. When a job is running, the update waits for the next night.
- The update job does this as its own identity, with rights on the install's resource group only.
  The engine identity still holds no Azure right. An install run with this release adds the identity; until then the
  update job only checks, as before.
- Each stage of an update is reported to Invardia as it happens.
- Fixed: 2.0.59 read the SQL admin group's members back from the group, which leaves the setup job's identity out for
  an installer without directory read rights - the install then ran the database steps the old way. The membership is
  now read from the identity's side.

## 2.0.59 - nobody needs database admin rights to install
- The database is now set up by a one-time job inside your install, with its own identity: the schema, one
  least-privilege role per identity, their database users, the sign-in front's state and you as the first SuperAdmin.
  Every user is read back before the install goes on.
- The Azure SQL server's admin is a security group (or your own with -SqlAdminGroupId) that holds the job's identity.
  The person who installs needs no SQL right. A private install needs no machine inside the network for its database
  steps.
- An existing install keeps its SQL admin. A group admin gets the job's identity added; a server whose admin is a person
  goes on as before, and the installer says so.
- The install's final check now reads the scheduler run's result from Azure instead of from the database.

## 2.0.58 - long runs reported to Invardia in the agreed shape
- While a job runs, the heartbeat reports it the way Invardia reads it: running, which job, since when, and how its
  length compares with its usual one.
- When Invardia refuses a field of the heartbeat and names it, the heartbeat is sent again without only that field;
  the rest of the report still arrives.
- Fixed: 2.0.57 did not raise an existing S0 database to S1 (Azure reports an S0 database's size in another form than
  the install compared). An install run now raises it.

## 2.0.57 - the database starts larger, and the sign-in version in the heartbeat
- A new install's database starts at Standard S1 with 250 GB (was S0). An install run raises an existing S0 or Basic
  database to S1; a database you sized yourself is left as it is.
- The heartbeat to Invardia now reports the version of the sign-in front the web app runs. The install records it at
  every deploy, so no extra Azure right is needed.

## 2.0.56 - the scheduler runs as the engine identity in every install
- An install made before 2.0.55 moves its scheduler job to the engine identity, as new installs do. Its job names and
  other Azure names stay as they are.
- After the install has run the scheduler that way, it removes the old scheduler identity: its role assignments, its database user and the identity itself, each read back. Nothing is removed before that.

## 2.0.55 - standard names for new installs, and the return route for a private install
- A new install uses the standard names: resource group rg-eps; the scheduler job and the update job get the standard
  job names (see the install guide's naming table); registry, SQL server, Key Vault and storage end in six characters
  derived from the install. The scheduler now runs as the engine identity, so a new install has two managed identities
  (the engine identity and the web identity).
- An existing install keeps every Azure name it has. Run without -ResourceGroup, the installer and the setup scripts
  find an install in rg-entrapolicysuite and stay there.
- Private install behind a hub firewall: new optional -InternalRanges and -FirewallIp. On a network the install makes,
  it creates the route table rt-eps on the apps subnet (your ranges back through the firewall, BGP route propagation
  off) and reads it back. Without it, replies to your network time out. On your own network the route is on the
  network hand-off list.

## 2.0.54 - the install waits instead of failing, and reads back what it links
- When the install needs something from you first, it now says it is WAITING instead of failing: missing DNS records,
  or no proof yet from inside your network. The step shows "waiting" with the reason, and the installer ends with exit
  code 4. Run the same command again when it is done; it resumes at that step.
- Private install: every private DNS zone link the install makes is read back before the install goes on.
- Private install: when your sign-in may not read your hub network or your central DNS zones, or write records in
  them, the install warns you and puts it on the network hand-off list as a task for your network team. It no longer
  stops.
- A build pool or Key Vault left in a failed state by an earlier run is created again when the install resumes.
- Two stop messages no longer suggest removing something that may be in use elsewhere.

## 2.0.53 - private install: the build pool's way out
- Azure now creates new subnets without internet access. In a private install, the registry's build pool runs in the
  endpoints subnet and needs a way out: the subnet the install makes now has default outbound access on, and one it made
  in an earlier run is set the same way.
- Before the build pool is created, the install checks the subnet's way out (a NAT gateway, a 0.0.0.0/0 route, or
  default outbound access). When you bring your own subnet and it has none, the install says so before it creates
  anything, and tells you what to add. Your subnet is never changed.

## 2.0.52 - Exchange rights only where they are used
- The engine holds the Exchange Online permission and the Exchange Recipient Administrator role only while user tagging,
  the identity report or a rule with a mailbox condition is on. A new install grants neither. An install run removes them
  when none of these is on any more, and grants them again when one is switched on. Alert mail does not need them.
- The setup step for the Exchange role now says whether it is needed, and the command that grants or removes it.

## 2.0.51 - security findings to Invardia by default
- Send security findings to Invardia (Uplink.Alerts.Enabled) is on by default: Invardia now takes all six kinds (tag
  changes made outside Entra Policy Suite, high-severity tag changes, Conditional Access drift, a deleted policy, a
  missing break-glass exclusion, a silent hybrid worker). A SuperAdmin can switch it off. An install that switched it off
  keeps it off.

## 2.0.50 - standard identity names, the read-back
- Fixed: right after a rename, Microsoft Graph can return the old name for a while; the install stopped instead of
  waiting. It now waits up to two minutes for the new name.

## 2.0.49 - standard identity names
- The web app's app registration and enterprise application are named Entra Policy Suite (with the resource group in
  brackets only when several installs share one tenant). An install made before is renamed in place by its next install
  run: same object, same app id, nobody loses access.
- A SQL admin group still named after the old product name gets its standard name in place, and the SQL
  server's admin entry follows it. A group you named yourself keeps its name.
- The install lists what it renamed at the end.

## 2.0.48 - the update check reads the install key
- Fixed: the update check did not read the per-install key from the Key Vault, so it never asked Invardia whether an
  update is wanted now and never reported a new version.

## 2.0.47 - the update check says more
- The update check's run log always says what happened with the "update now" question to Invardia, including why
  it was not asked.

## 2.0.46 - the update check
- New job: every night at 03:00 the update job asks Invardia which Entra Policy Suite version is approved for this
  install's update ring, checks that the answer is genuine and complete, and records what it would install in its run.
  In this release it only checks: it downloads and installs nothing. With the per-install key it also reports a new
  version to Invardia once. New setting Update.Enabled (on by default) switches it off.

## 2.0.45 - the product name, the rest
- The installer's closing line, two messages and the generated security review pack and API reference also say
  Entra Policy Suite.

## 2.0.44 - the product name
- The product is called Entra Policy Suite everywhere you read it: the web app's title, the mails (the header and the
  subject, e.g. `[Entra Policy Suite]`), the Azure Monitor alert names, the script help and the documentation. The
  GitHub repository, the installer, the support path and the Azure resource names stay EntraPolicySuite, so an existing
  install updates in place and nothing is renamed.

## 2.0.43 - wording
- The product page text of the CA Policy Analyzer uses US spelling, like the rest of the documentation.

## 2.0.42 - mails with a button, the update ring, a script for the engine's permissions
- Every mail EntraPolicySuite sends has the product's header, one blue button that opens the page the mail is about
  (the Tamper page, Conditional Access, the CA Policy Analyzer, the identity report, the mail settings) and a link to
  the web app. The test mail and the identity report mail now use the same subject format as every other mail.
- New script Grant-EpsEnginePermissions.ps1: gives the engine a permission it is missing after the install, or takes
  one away (-Remove). Only the permissions EntraPolicySuite declares for its engine can be asked for; -WhatIf shows the
  plan; every change is read back.
- The install's resource group gets the standard tags (product, ring, edition, hosting, tenant, owner, purpose); a
  re-run keeps the tags you set yourself.
- New install parameter -Ring: the update ring this install belongs to, reported to Invardia.
## 2.0.41 - private network install: re-installs and resumes
- Fixed: re-installing a private install into the same resource group stopped at the Key Vault key when the vault was
  recovered from an earlier install. The install now sets the vault's network rules every time before it makes the key.
- Fixed: an install resumed from before the jobs step could stop at the web app ("applications/ -> 405").
## 2.0.40 - private network install: the Key Vault key, a stricter region check
- Fixed: a private network install stopped at the Key Vault key. The private Key Vault still has public access off and
  no IP or network rules, and now lets trusted Azure services through, so the install can create its key.
- The region check now also catches a refused region on a fresh install (no resource group yet), and its test storage
  account uses the same settings as the real one, so a policy your install passes does not stop the check.
- The web sign-in step waits for Microsoft Entra to show the new app before it gives consent, instead of failing once.
## 2.0.39 - the region check explains an Azure Policy
- When an Azure Policy in your subscription refuses the region check's test resources, the install now says so in plain
  words and names the policy, then goes on. Before, it showed only Azure's generic message.
## 2.0.38 - private network install fixed, the region is checked first
- Fixed: a private network install stopped at its first private endpoint ("the private endpoint ... gives no address").
  The install now reads each endpoint's addresses from its network interface.
- Before anything is created, the install checks that Azure accepts new resources in the chosen region for your
  subscription. If it does not, it stops, creates nothing, and names regions that do.
## 2.0.37 - the security pack, Conditional Access docs corrected
- The security pack for reviewers is now delivered with each release: architecture, identities, every permission and
  why, data, vendor access, supply chain, change control, hardening, compliance, uninstall and scripts. It is generated
  from the code, so it always matches the version you run.
- Fixed: the documentation still said EntraPolicySuite cannot change a Conditional Access policy. It can make one
  change, on approval: a SuperAdmin moves an adopted policy to another stage after seeing what changes. The install
  documentation now lists the permission for it.
- The install's script description no longer mentions a custom role that installs since 2.0.10 no longer create.
## 2.0.36 - move a policy to any stage, the stage preview shows names
- Conditional Access: a SuperAdmin can move an adopted policy to any stage - Pilot1, Pilot2, Pilot3 or Prod, up or
  down - or disable it. A move that skips stages says which. The Move stage column has one "Move to ..." list per policy.
- Fixed: the move dialog showed "System.Object[]" instead of the users and groups the policy has now, and listed them
  as a change even when they stayed the same.
- The environment name in the page header, in alert mails and in the report to Invardia is now the name Invardia keeps
  for the install, when it reports to Invardia. The Environment name setting is the fallback.
## 2.0.35 - a private install checks everything first, a shorter install line
- A private network install now checks everything it needs before it creates anything: your network and its two
  subnets, the hub network, and every private DNS zone EntraPolicySuite uses in your central DNS zones resource group.
  Anything missing is listed at once, in plain words, and nothing is created. Fix the list and run the same command
  again, or leave out -PrivateDnsZonesResourceGroupId and the install makes its own zones.
- The install line names only what you must give: `-TenantId <tenant id> -SubscriptionId <subscription id>`. The region
  is West Europe unless you add `-Location <region>`.
- The support scripts at invardia.com/support/eps/ come with a full README: the install lines and every script with
  its documentation page and SHA-256.
## 2.0.34 - what an install tells Invardia, sign-in on a second run
- For installs that report to Invardia: the heartbeat now gives the install's addresses (the web app and its API) and,
  while a job runs, how long it has been running against its usual length.
- The setup scripts for mail, web access and alerts now always sign in again on a second run in the same PowerShell
  window, instead of reusing an earlier sign-in that has expired or belongs to another tenant.
- The install line names the region: `-TenantId <tenant id> -SubscriptionId <subscription id> -Location <region>`.
- Every script a person runs is now handed over to Invardia for invardia.com/support/eps/, each as one self-contained
  file. It downloads the release, checks it against the release's SHA-256, and runs the script from it.
## 2.0.33 - every policy has its persona, template library 2.0-v1.1
- A Conditional Access policy shows its persona even when none of your managed personas takes it: its template's
  persona, or, for a policy without a template, the persona its name says. CA000-CA0xx are Global, CA095-CA099
  BreakGlassAccounts. Your managed personas still come first.
- **Template library 2.0-v1.1:** each template's persona now comes from the template's name, which fixes v1's spelling
  slips (Users-Internals, Users-Internal-Developerss, Users-Externals) and CA262. The 29 corrected templates are version
  v1.1. Conditional Access > Template updates shows each change, old against new, for you to adopt.
- Personas you don't manage yet are marked as coming from the template in Manage personas. Editing one makes it yours.
- CA Policy Analyzer: the "read a large log in parts" field is gone. EPS decides: a window longer than a day is read a
  day at a time.
- Get started opens with how to bring v1 over: the tagging rules in the browser (Tagging Rules > Import CSV), or
  everything with the import script, step by step.
- Tagging Rules grid: one number column, # (the run order). The rule's id shows when you point at the number.
## 2.0.32 - the menus open
- The six menus opened in 2.0.31 but stayed hidden under the menu bar. They now fold out, on a click and when you point
  at them.
## 2.0.31 - six menus instead of sixteen tabs
- The menu has six groups: **Overview**, **Tagging**, **Conditional Access**, **Identity report**, **Jobs & runs** and
  **Administration**. Each group opens a list of its pages, every page with one line on what it is for. The group
  you are in is highlighted.
- The full name "Entra Policy Suite" next to EPS in the header is now light and easy to read.
## 2.0.30 - an action per user in the identity report
- Every user in the identity report has four follow-up fields: **Action** (Disable, Delete, Investigate, Remove from
  cloud sync), **Status** (Not started, In progress, Closed), **Who** (who is responsible) and **Notes**.
- Tick users, or take every user a view and its filters show (up to 5,000), and set the fields on all of them at once.
  For example: filter to the service accounts that are synced to the cloud, then set "Remove from cloud sync", the team,
  and a note.
- A field you leave as it is stays unchanged; "clear" empties it.
- The fields are kept per user across report runs. They show in every user view and can be filtered, sorted, pivoted and
  exported like any other column.
- Setting them needs Admin and is journaled and audited. It is a record for follow-up: nothing in the tenant or AD
  changes.
## 2.0.29 - alerts to Invardia accepted, EPS in the header, rules collapsed
- Alerts sent to Invardia (for installs that report) carry only the fields Invardia's alert contract takes.
- The header says **EPS**, with "Entra Policy Suite" in smaller letters.
- Tagging Rules: the groups start collapsed (Expand all opens them; a search shows what it finds). The value column says
  **Tag Value**, and Matched explains itself when you point at it: how many accounts the rule matched in the last run.
- Get started: the mail-sender step's text no longer reads like a command.
## 2.0.28 - Get started
- A new page, **Get started**, lists what EntraPolicySuite needs before the templates, tagging and reports work: what
  v1's scripts set up first. **Check now** reads the tenant and changes nothing. Each item shows as ready, missing or
  to check, with what was found. There are 13 steps:
  1. The engine's Graph permissions and Exchange role, and the licences the templates need.
  2. The break-glass accounts: cloud-only, password never expires, Global Administrator, their group, excluded from
     every policy.
  3. The FIDO2 and Windows Hello authentication strengths (compared with v1's: the allowed methods and the 11 key
     models), and the authentication methods switched on.
  4. The group targeting method, now a choice of v1's three, and the group names that follow from it.
  5. The target groups: in the tenant, with members, the dynamic rule as stored.
  6. The pilot and exclude groups of your adopted policies.
  7. The administrative units.
  8. Named locations: denied countries and a trusted location for your offices.
  9. The tag attributes, the rules, and the AD Connect sync account left out.
  10. The alert mail.
  11. The hybrid worker.
  12. The report's AD OU patterns.
  13. The templates that need an input.
- The break-glass accounts can now be added and changed on the page (SuperAdmin), where until now only the v1 import
  filled the list. This changes EntraPolicySuite's list only, never the tenant. Never write a password there.
- The heartbeat to Invardia (for installs that report) now says, from a real check each time, whether every one-time
  setup step is in place, such as each of the engine's Graph permissions.
- Creating what is missing, as v1 did, comes in the next releases, one step at a time, each after you see the plan.
## 2.0.27 - stage buttons for Conditional Access policies
- On the Conditional Access page, a SuperAdmin moves an adopted policy one stage at a time: Initial (off), Pilot1
  (report-only for the pilot group), Pilot2 / Pilot3 (on for the pilot group), Prod (on for its targets), one stage
  back, or off (Disable). The policy page shows the stages, a button for each move, and the moves made.
- Each move first shows what changes: the name, the state and who the policy includes, now and after the move. A move
  that enforces the policy (Pilot2, Pilot3, Prod) needs a tick that you checked who it enforces for.
- What a move changes is what the v1 scripts' stage modes did, for the group-targeting method you set. EntraPolicySuite
  never changes a group: with dynamic pilot groups, the move says which pilot values the group's rule must take, and
  you change the rule yourself.
- The engine applies the move within 5 minutes. It reads the policy again first, and refuses (changing nothing) when:
  - the policy changed since you looked at it
  - a group the stage needs is not in the tenant
  - the break-glass accounts would not stay excluded
  Turning a policy off is always allowed.
- It then makes the one change and reads the policy back. The move is journaled, audited and kept in the policy's
  history, and the monitor does not report your own move as a drift.
- **Run the install again after the update:** the engine needs the Microsoft Graph permission
  Policy.ReadWrite.ConditionalAccess for the stage buttons. To leave it out, use
  `-ExcludeGraphRole Policy.ReadWrite.ConditionalAccess`; the buttons then say the tenant refused the move.
- Nothing changes a Conditional Access policy by itself: no schedule, job, monitor or template update writes one.
## 2.0.26 - template updates you control
- Conditional Access has a new tab, **Template updates**. When a release brings a newer template library, nothing
  changes by itself. The tab lists what is new, changed or removed since the library your install took. For each
  changed template it shows the settings side by side (before and after), and how each of your policies with that
  CA number differs from the new template. Each template can be exported as JSON, as it is now and as you took it.
- Persona changes in the library (a CA number added to a persona, or taken out) are listed per persona. **Apply** adds
  or removes the numbers as name rules in your persona, and creates the persona if you do not have it. **Skip** leaves
  your persona as it is. Either way the change is not offered again.
- A template change is only **marked as seen**. The next update then compares from that version. Your policies are never
  changed: if you want what a new template does, make the change yourself in the tenant.
- Every take needs Admin, has a reason, and is applied by the engine, journaled and audited.
- This release has the same library as before (2.0-v1), so the tab says "Nothing new". The engine records the library
  your install took at its next read of the policy list.
## 2.0.25 - personas and monitors: leave out any policy
- A persona can leave out a policy its name rules take: in Manage personas, untick it and it stays out; tick it again
  to take it back.
- "Remove from monitor..." on the Conditional Access page now removes any policy. A policy you picked one by one is
  unpicked; a policy that comes in through a persona or an older series rule is left out of that monitor. The
  confirmation says per policy what happens. "Add to monitor..." takes a left-out policy back.
- The CA Policy Analyzer form shows a monitor's left-out policies as "left out of this monitor", each with "take back".
  Unticking a policy that a ticked persona takes leaves it out of that monitor.
- The Persona column on the Conditional Access page shows the personas you manage: every persona that takes the policy
  ("no persona" when none). Filtering on a persona finds a policy that is in several.
- Personas and monitors work on your real policies. The built-in personas are a starting list, made once from your
  policies when the analyzer first runs; after that it is yours. You can delete the last persona: an empty list stays
  empty. Policies in no persona are listed under "No persona".
- The analyzer still only reads: nothing changes a Conditional Access policy.
## 2.0.24 - one CA Policy Analyzer form, personas you manage
- The CA Policy Analyzer has ONE form: pick a new monitor or an existing one at the top, then 1. which policies,
  2. which sign-ins (the last 24 hours, 3, 7, 14 or 30 days) and 3. Analyse now or Save as monitor. Analyse first and
  save the same choice as a monitor, or save it straight away. Edit on a monitor loads it into the same form.
- The less common options (non-interactive sign-ins, guests, disabled accounts, reading a large log in parts) are under
  a closed "More options". "Read the policy list" is now a small "Refresh the list" link beside the policy count.
- Personas are a list you manage (Manage personas): create one, rename it, add or remove policies and name rules
  (CA2 = every CA2xx, CA006 = the CA006 policies, CA6* = a wildcard), delete it. The template personas are the starting
  list. A policy can be in several personas, or none. A monitor that names a persona follows a rename, and takes a
  change at its next run. A persona a monitor uses is deleted only after the page names those monitors and you confirm.
- The Series box is gone. A monitor saved with series keeps running them; the form shows them and lets you remove them.
- Each policy in the list shows the monitors it is in. On the Conditional Access page, select policies and choose
  "Add to monitor..." or "Remove from monitor...".
- The persona groups sort as intended: Global first, the personas A-Z, policies without a persona last.
- The analyzer still only reads: nothing changes a Conditional Access policy.

## 2.0.23 - bulk changes in one engine check, full-width pages
- A bulk change (for example adopting many Conditional Access policies at once) is applied in ONE engine check:
  the engine takes every waiting configuration change together instead of one per check.
- The bar at the top says what really happens: the engine picks changes up at its next check (every 5 minutes), and it
  counts how many are applied and how many are waiting. A second click while a selection is still being sent sends
  nothing twice.
- Pages use the full width of the window on a laptop and a desktop alike: the explanations, info boxes, settings
  fields, table cells and the search box are no longer capped.

## 2.0.22 - a readable rule editor
- Tagging Rules: new, edit, duplicate and restore open the rule in a wide dialog. Each field (persona, tag type, the
  value, notes) has its own full-width line, so long tag types, values and notes are readable, and each condition is a
  row of type, target and Remove, with its explanation under it. The dialog closes after a save; the bar at the top
  follows the change.

## 2.0.21 - private network install
- Private network install: add `-PrivateNetwork` to install EntraPolicySuite inside your own virtual network. The web app
  then has no public address (reachable from your network, still behind the Entra sign-in), and the database, Key Vault,
  job queues and container registry are created with public access off and reached through private endpoints and
  private DNS zones. Bring your own network (`-VnetId`) or let the install make one (`-VnetAddressPrefix`, default
  10.230.0.0/24); use your central DNS zones (`-PrivateDnsZonesResourceGroupId`); optionally peer with your hub
  (`-HubVnetId -PeerToHub`) and link the zones to it (`-LinkZonesToHub`). The parameter names are the same as in
  SecurityInsight.
- The install checks DNS from the machine it runs on before it touches any data, prints the exact DNS records your
  network needs when a name does not resolve, and continues where it stopped when you run it again. At the end a check
  from inside the network proves the web app and every job before the install reports success.
- The network hand-off: the peering, DNS zones and records, outbound addresses and the check to run are printed and
  saved next to the install journal, with a ready-to-run script for the owner of your hub network.
- An existing public install moves to the private network with the same command and `-PrivateNetwork`; `-WhatIf`
  shows the plan first.
- The two-line install passes every install parameter on (the private network ones included);
  `tools/setup/install-parameters.json` lists them all with their defaults.
- The scripts print the README on GitHub as their documentation link.

## 2.0.20 - the first public release of 2.0
EntraPolicySuite moves from scripts to your own Azure: Container Apps jobs, Azure SQL and a web app your admins sign in
to with Microsoft Entra ID.
- **Install in two lines** (PowerShell 7 or Azure Cloud Shell, browser sign-in, no modules): `Start-EpsInstall.ps1`
  downloads the release, checks it against GitHub's SHA-256 digest and runs the installer. `-WhatIf` shows the plan;
  a stopped install resumes.
- **User and device tagging** with rules as cards (persona, tag type, value, conditions), a preview of every run before
  it applies, rule guards, scopes, and an import of your v1 rule files.
- **Tagging Rules page** with grouping, Expand all / Collapse all, multi-select filters and bulk actions.
- **Tag tamper monitor**: a change to a watched tag that EntraPolicySuite did not make is alerted; accept or restore it.
- **Conditional Access**: the template library, a review of your policies against it with a Persona column, adopt /
  release (also several at once), and a documentation export. EntraPolicySuite never writes a Conditional Access policy.
- **CA Policy Analyzer**: policies grouped by persona (Global first); pick a persona, a series (CA2 = the whole CA2xx
  series, shown as you type) or single policies; monitors per persona, each with its own alert recipients.
- **Identity report** with gap views and a workbook download.
- **Hybrid worker** for AD-synced users.
- **Access and audit**: SuperAdmin / Admin / Reader roles and an append-only audit trail; a note on a change is optional.
- Every feature is off after the install.
