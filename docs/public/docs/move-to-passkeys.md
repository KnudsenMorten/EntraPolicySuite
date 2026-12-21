# Move to passkeys

**Pro.** Move to passkeys moves the people of one group from MFA to passkeys, wave by wave, at a pace your helpdesk can take. Entra Policy Suite makes the plan, counts and shows the progress. Every change in your tenant starts with your click.

Open it from **Conditional Access > Authentication methods > Move to passkeys** (the first card on that page).

What Community has stays in Community: the registration waves, the registration-based groups, Back to MFA and the Temporary Access Passes on the Authentication methods page. Move to passkeys uses them.

## Why now

Microsoft ends its own text message and voice codes for sign-in. A person who has only those must register a passkey before they can go on signing in. The plan asks these people first.

## Who does what

| Who | Does |
|---|---|
| An Admin of Entra Policy Suite | Makes and keeps the plan, prepares each wave |
| A SuperAdmin of Entra Policy Suite | Starts and ends each wave, and records the write grant of its campaign change |
| An administrator of Conditional Access | Turns the passkey policy on when the page says **Ready to turn on** |
| A Reader | Sees the plan, the numbers and everything that was done, and exports them |

## Make the plan

Click **Make a plan**. The wizard has five steps. You can go back and forth; nothing is kept until you click **Keep the plan**.

1. **Who.** One persona (for example Internal_User), or everybody the passkey rollout counts. Guests and disabled accounts are left out. Service accounts, shared mailboxes and meeting rooms are left out by their persona. People who have Windows Hello only are shown, but not asked: Windows Hello works on that one PC only.
2. **How fast.** How many calls the helpdesk can take for this a day, and of 100 people, how many call when they are asked and when the passkey becomes required. People a day = calls a day x 100 / (the two numbers added). With 2 calls a day, 10 and 5: 13 new people a day. No new people on weekends or on the dates you give. Who goes first: the people with only a text message or a voice call, or everybody in order. The two numbers are a guess, not a measurement.
3. **How long we ask.** Weeks of asking, days between two reminders, and what happens at the end: stay on MFA and be listed, registration required by Microsoft, or a Temporary Access Pass. Microsoft has one registration campaign for the whole tenant, with one reminder setting for everybody. Set the reminder days in the campaign on the Authentication methods page.
4. **Ready to start.** What to check on the Authentication methods page before wave 1: passkeys and the Temporary Access Pass are on, the campaign asks for passkeys, the registration-based group exists, the passkey policy is in report-only, and the break-glass accounts are known.
5. **The plan.** The waves with the dates people are asked and their number of people, the end date, and two texts to copy: one for the people, one for the helpdesk. You send them yourself.

One wave holds one week of new people. A wave holds at most 5,000 people.

## Run the plan

The page shows one step at a time under **Next**:

1. **Prepare wave N.** Saves the wave as a registration wave named "Move to passkeys - wave N". Nothing in your tenant changes.
2. **Start wave N.** A SuperAdmin starts it. Its people are put in the nudge group, and one change adds the group to the registration campaign. That change waits for its write grant on **Pending changes**; see [A right for one change](rights-for-one-change). Microsoft asks the people at their next sign-in.
3. The next wave is proposed when the one before has started. It is never started by itself.

A person is moved as soon as the passkey works: Entra Policy Suite puts the person in the registration-based group at its next check (every 15 minutes while a wave runs). There is no waiting time. The passkey policy includes that group. The MFA policy stays on for everybody, so nobody is ever without MFA.

**Ready to turn on.** The passkey policy runs in report-only for 7 days after the first wave starts. Then, when people have registered, the page says **Ready to turn on** with the numbers. Turn the policy on in **Conditional Access > Policies**. Entra Policy Suite never turns it on by itself.

**Somebody lost the phone or the passkey.** On the Authentication methods page: **Back to MFA** first, then a Temporary Access Pass if the person cannot sign in. See [Temporary Access Passes](temporary-access-pass).

**What Entra Policy Suite does by itself.** Only what keeps people safe: a person whose passkey is gone or not used for 30 days goes back under MFA, and the people of an ended wave leave the nudge group. **Stop all writes** stops this too.

## The numbers

| Number | Means |
|---|---|
| Have a passkey | People of the target with a passkey or a security key, from the identity report |
| Registered in the waves | People of a started wave with a passkey in use |
| Being asked | People of a started wave with no passkey yet |
| Not asked yet | People of the target with no passkey who are in no started wave |
| Fell back | People with a passkey that is not used for 30 days |
| Back to MFA | People taken back to MFA with Back to MFA |
| Windows Hello only | Shown, not asked |

A running wave's people are read every 15 minutes. The identity report's numbers are as old as its last run.

## Everything that was done

The list **Everything that was done** shows, for the whole move or one wave:

- every click: who, when, why, and what it changed;
- every change of the registration campaign: before, after, and Microsoft's answer;
- every person added to or taken out of the nudge group and the registration-based groups, and whether it was written.

Filter it by period, person and wave.

## Export and mail

The numbers per wave, the people (per wave or all) and the change log each have **Export CSV**, **Export Excel** and **Mail this**. Mail this sends the list on a schedule (every day, every Monday or when it changes) with the Excel file, to people with a role in Entra Policy Suite. Every mail is in **Administration > Alerts & reports**. See [Alerts and reports](alerts-and-reports).

## Change the plan

**Change the plan** opens the wizard with the plan's answers. A new plan replaces the one before for the waves not made yet. The waves already made stay as they are on the Authentication methods page.
