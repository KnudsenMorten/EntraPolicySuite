# Get Started

**Get Started** is the first item in the menu: eight steps, then you can start. What a module needs is in the module's own **Set up**, for when you want to use it. A Reader can open it; who can save a step depends on its fields.

## The menu count and Home

- While a step is open, the **Get Started** menu item shows how many steps are still open. When all are done the number goes away; the menu item stays.
- **Home** then shows **Finish setup - next:** with the next step, what is still open in it and a link to it, and how many steps are done.
- The count is the same everywhere: it comes from your data, never from a tick by hand.

## The page

At the top the page shows **N of M steps done**, how many are still open, and a progress bar. Below it is one chip per step: a check mark for a step that is done and **!** for one that is still open. Click a chip to open that step.

On an install in a private network, the page also has a **Network** panel for your network team: the hosts each subnet reaches (to allow on your firewall; the HTTPS ones also left out of TLS inspection), and the DNS the install needs - the same list the installer printed. Open it and press **Copy** to copy the whole list. An install on a public network does not show it. See [Install](install).

The page opens the first step that is still open. Each step is one card:

- **STEP X OF N**.
- The step's name and one sentence on what it is for.
- Whether it is done, not needed in this tenant, or open - and what is still open.
- The step's own fields, and the actions the step needs.

## The steps

| Step | What it covers |
|---|---|
| 1. Access | Who may use Entra Policy Suite: at least two named SuperAdmins, and the Admins and Readers |
| 2. Tenant and rights | The install's names and time zone, and the rights the engine always needs in your tenant |
| 3. Break-glass accounts | Your emergency accounts, at least two: the list tagging, the groups and every policy use. No Conditional Access policy is turned on without them. **Not now** goes on without them. |
| 4. Mail sender and alert recipients | Who the alert mails come from and who gets them, with **Send a test mail** |
| 5. Conditional Access for this app | Your own Conditional Access policy protects the sign-in to Entra Policy Suite. You make the policy in the Microsoft Entra admin center and confirm it here. |
| 6. Who fills the groups | Entra Policy Suite, from the tags (**EPS-assigned**, filled in for you), or Microsoft Entra, from a rule (**Entra dynamic**). No group is made here. |
| 7. Names | How the names of new groups and policies start: **EPS_** or your own, with examples. Nothing you have is renamed. |
| 8. Modules | What you want to use: user tagging, device tagging, Conditional Access, Intune, the identity report. None is also fine. |

## Set up a module

A module that is on has its own **Set up**, with the same kind of steps. It is on the module's own page (**Conditional Access > Policies**, **Tagging > Rules**) until it is done, and you can open it again there. Do it when you want to use the module: it is not counted in Get Started, and no mail is sent about it.

| Module | Steps |
|---|---|
| Conditional Access | Authentication methods and strengths, named locations. A strength or a location is needed only when a policy you deploy uses it. |
| Tagging | Tag attributes and rules, tagging mode, hybrid AD worker |

Intune and the identity report have no Set up: they work when they are on. The AD OU fields of the identity report are in **Settings > Identity report**.

**Does something else already write these tags on your users?** The Tagging set up asks this first. The answer is **No** in a new tenant; leave it. If you still run the older Entra Policy Suite scripts, choose **Yes**: Entra Policy Suite then reads the tags and writes none, and **Live** cannot be chosen. Stop their tagging, turn on **Tagging in the older scripts is stopped**, then choose **Live**.

**Groups are not made in Get Started.** You create the groups a policy or an Intune assignment needs when you deploy or assign it. **Groups** shows all of them.

**An installation that was in use before 2.1.146** is asked to confirm two things once: who fills the groups, and how new names start. Both are recommended, not required, so they are not red and not counted in the menu. What fits is filled in; **Save & next** is enough. Until they are confirmed, the Groups pages create no new group, and deploying a policy or assigning a new group waits too.

## Break-glass accounts

The list is in **Get Started**, step **Break-glass accounts**. **Settings** has an entry **Break-glass accounts** that opens the same list, and Conditional Access links to it. Entra Policy Suite leaves these accounts out of the Conditional Access policies it deploys, except the ones made for them, and never takes their break-glass tag or group away.

- The step is done with two accounts that work. With fewer, a new installation has it open. **Not now** (a SuperAdmin) goes on without: the step stays as a recommendation and says what follows. An installation in use before 2.1.146 only gets the recommendation.
- For each account the list shows whether it works in Entra (found and enabled), whether it has its break-glass tag, and whether it is in the break-glass group now. **Not read yet** means the hourly read has not seen the account.
- While an account has no break-glass tag yet, line 1 of **What comes next** says so, with **Run tagging now** when tagging is **Live**.

## Previous, Save & next

- **Save & next** saves the step's fields and opens the next step. On the last step it is **Save & finish**. **Save & exit** saves and goes to **Home**.
- A save works the same way as on the Settings page: the change is checked, the engine applies it, and the value is read back from the database. The page then says what was saved, read back from the store.
- A save that is refused stays on the step, with the reason under its field. Nothing of the step is saved then.
- **Previous** goes back one step and saves nothing. On step 1 it is there but cannot be pressed.
- A step with nothing to save has **Next** (or **Exit**, and **Finish** on the last step).
- Enter in a one-line field of a step is **Save & next**.
- A step whose fields your role cannot change says who can (an Admin or a SuperAdmin). **Next** still moves on.
- **Save & finish** goes to **Home**. The last step also shows **What comes next**, in the order that works best: **1. Tag your users**, **2. Create the administrative units for the groups**, **3. Create the groups**, **4. Assign the groups to their targets** (Conditional Access and Intune, each when it is on). Each line shows how far you are. It is optional, and you can start from each module's own page.

## Each step does its own work

Everything a step needs is done in the step itself, not on another page:

- **Mail**: the mode, the sender and the alert recipients (picked by name), a test mail, and the command an Exchange admin runs once for the sender mailbox.
- **Tag attributes and rules**: setting the attribute of a tag type that has none, and adding the AD Connect sync account to **Never tag these users**.
- **Hybrid AD worker**: the workers and how they report, the commands that add a worker, and a connection test.
- What is done outside Entra Policy Suite (a group's members, an authentication method in the Microsoft Entra admin center, your own Conditional Access policy for this app) is said in words, with who does it. A confirmation you save is what marks such a step done.
- Each step ends with a small **Also on its own page** line, for when you want the full page.

## What is read from your tenant, and How to fix

A step that depends on your tenant shows what Entra Policy Suite read there. You do not start that: when an Admin opens the page and the last read is older than 5 minutes, the tenant is read again by itself, and the page shows the new result. It only reads.

- The step's heading names what is missing and what to check.
- The findings are listed worst first: missing, to check, not read yet, ready, then information. Missing is red, to check is amber, ready is green.
- Each finding has a **How to fix** column with one of:
  - a button that creates or fills in what is missing - it shows the plan first, and a SuperAdmin presses it (others see it greyed out, with who presses it);
  - the command to run, with this install's values filled in, a **Copy** button and who runs it;
  - where to go in a Microsoft admin center, or the page in Entra Policy Suite.
- A fix that fills in a field of the step puts the value in the field; **Save & next** then saves it.
- A step that needs another step first says **Do this first:** with that step, and its actions wait until that step is ready.
- Each action in a step is followed until it is done or refused, and the outcome is shown there.

## The daily reminder mail

While a required step is open, the alert recipients get one mail a day, **Get Started not completed**. It names each open required step and what is open in it, with an **Open Get Started** button. It is sent between 07:00 and 19:00 in the install's time zone, and stops by itself when every required step is done. A module that is not set up is never in it.

On an install that existed before a release added a new required step, that step joins the mail 14 days after the release reached the install. The page, the menu count and Home show it from the first day.

Each person can switch this mail off for themselves under **Notifications**. See [The setup reminder mail](alerts-and-reports#the-setup-reminder-mail).

## The same settings on the Settings page

Each setting a step shows is also on **Settings**, in its own area. The Settings page shows one area at a time, with quick links and a search across all areas, and every setting has **More info** - with **Read more on invardia.com** where invardia.com has a page for it. See [Settings](settings).

Verified against Entra Policy Suite 2.1.122 on 2026-12-12
