# EPS-assigned groups

*Formerly named Targeting Groups.*

Your Conditional Access policies and Intune profiles reach people and devices through groups. A targeting package (Conditional Access, Intune, or a custom package with Pro) describes those groups once: what each group is for and who belongs in it. From that one description Entra Policy Suite builds the group name, the Entra dynamic membership rule and its own list of the members it expects, so a Dynamic group and an Assigned group of the same purpose always agree.

The pages are under the **EPS-assigned groups** menu. Each page follows the role a person has in the package (Viewer, Operator or Manager), and the app checks every call again.

## Groups

**EPS-assigned groups > Groups** lists every targeting group of every package, read from your tenant: its purpose, stage, and its members expected and actual. **Twins side by side** (on by default) puts the Dynamic and the Assigned group of one purpose on one row, with three controls side by side:

- **Dynamic gap** - the Dynamic group's members against the number expected.
- **Assigned gap** - the Assigned group's members (Entra Policy Suite fills it) against the number expected.
- **Dynamic vs Assigned** - the exact gap of the last member verify: the people and devices in only one of the two groups, and how long ago it was verified.

**Expected** is the number of members Entra Policy Suite works out from the group's definition. A gap is green only at 0. **In sync** means exactly the members expected. A small difference shows as **Slightly off**, never green; a larger one as **Out of sync**. Every gap column sorts and filters.

Each row has its actions:

- **View members** - who is in the group, who should be, and who was added by hand.
- **Edit logic** - opens the definition behind the group in the configurator (below).
- **Add / remove members** - for an Assigned group in the Manual mode. A group in an Auto mode is kept by Entra Policy Suite from its definition. In the mode **Auto - allow hand-added members** you add and take out the people added by hand; someone the definition brings in is changed by their tag.
- **Pilot members ...** - on a pilot group: who the Pilot tag brings in and who you add by name (see Pilot members below).
- **Create Assigned twin** - on a Dynamic group without one (see Create groups below).
- **Check** - reads the members again and compares them with the expected members.
- **Compare twins** - a tab on a group that has a twin: who is only in the Dynamic group and who is only in the Assigned group, with **Export CSV** and **Export Excel**.
- **Export CSV** and **Export Excel** - the members as a file.
- **Pause** and **Resume** - on a Dynamic group, Entra stops or starts evaluating its rule; the group, its rule and its members are kept. On an Assigned group that Entra Policy Suite fills, **Pause filling** and **Resume filling** stop or start the filling; its members stay. A Manual group has nothing to pause. A Manager of the package (with the Admin role) does this.
- **Delete** - only a group Entra Policy Suite made and that no Conditional Access policy or Intune assignment uses. The plan names every use that holds it back. Right before each delete the engine reads the group, your Conditional Access policies and your Intune assignments again; a use found then, or Intune that cannot be read then, stops the delete. You type the group's name to confirm. Its definition and its members are kept in the change journal first, and the group is read back after. A SuperAdmin deletes groups.

**Several groups at once.** Tick the rows (or tick the box in the header for every row shown) and pick **Pause**, **Resume** or **Delete** above the table. To delete several groups you type `delete <n> groups` to confirm.

Every one of these changes shows its plan first: what changes, the checks, and before and after. Nothing changes before you send it. The engine checks the plan again, changes one group at a time, reads each one back, and stops at the first one that fails.

## Pilot members

**Pilot members ...** shows and changes who is in a pilot. The first line says how many people are in it, and how many came by the tag and by hand. You open it from a pilot group on this page, from the **Targeting** card of a Conditional Access policy, or for up to 200 selected policies on **Conditional Access > Policies**.

One group can get its people in two ways at the same time:

- **From the tag** - people whose Pilot tag (`extensionAttribute8`) names the stage come in by themselves. This part is read only here; your user tagging rules set the tag.
- **Added by you** - people you pick by name, each with an optional end date. They stay until someone takes them out or the date has passed, also when the tag does not name them.

The stages add up: Pilot 2 includes Pilot 1, and Pilot 3 includes both. A person the tag brings in at a later stage is shown with the stage they join at. A person with both reasons is listed once, with both reasons.

1. Pick the people to add, with an end date when you want one, or press **Take out** on a person added by hand. A person who also has the tag shows **Keep by the tag only**: it ends your own pick, and the person stays in by the tag.
2. **Show the change** lists what is left out and why, who comes in and who goes out of each group, and whether the group is filled in another way from now on. Nothing is sent yet.
3. Confirm once. Each group is checked again, written on its own and followed to its result. A group that several policies use is written once, and the dialog names every policy that uses it.

Good to know:

- A group that holds people from the tag and people you added is set to **Auto - allow hand-added members**. The preview says so first. Changing how a group is filled needs Manager in the package; adding people needs Operator. Both need the Admin role.
- A Manual group stays Manual. Tick **Also fill it from the Pilot tag** to use both ways; the preview names who comes in.
- While a policy still uses its Entra dynamic group, the dialog says **Not in use yet**: the people you add by hand count for that policy only after **Use EPS groups ...** on it.
- A break-glass account is never added. A role-assignable group, a group with devices and an excluded group are read only here.
- A pilot group without an EPS group shows **Make the EPS group ...** first. The Entra dynamic group is never changed.

## Rename to the target name prefix

**Rename preview** on a package's group list shows the groups that are not on the package's target name prefix yet, with the name each would get (for example from `Entra-CA-` to `EPS_Entra_CA_`). A SuperAdmin ticks the groups and picks **Rename**, or renames every group that can take its new name at once. A group keeps its object id: Conditional Access policies and Intune assignments name a group by its id, so a rename changes nothing they target. A group that Conditional Access finds by its name, a break-glass group and a group whose new name is already taken keep their name, and the plan says why.

## Move to EPS groups

**EPS-assigned groups > Move to EPS groups** gets the EPS groups ready: the Assigned groups that Entra Policy Suite fills, next to your Entra Dynamic groups. Each Dynamic group shows where it is. Tick the groups and pick the action:

- **1. Make EPS groups** - makes the EPS group of each Dynamic group: an assigned group that Entra Policy Suite fills. No policy uses it yet.
- **2. Verify** - reads each Dynamic group's members now and compares them with the members Entra Policy Suite works out. **Show** lists the differences by name. A group is ready when the two lists are the same, or when an Admin picks **Accept differences**. Nothing in your tenant changes.
- **4. Pause old groups** - pauses each Dynamic group that nothing uses any more. The group, its rule and its members are kept.

Policies never move in bulk. Step 3 reads **Switch per policy**: each Conditional Access policy and each Intune object moves to its EPS groups from its own **Actions** menu (see the next section).

**Make the missing EPS groups and check all now** makes every missing EPS group, one for each purpose, and checks each pair. It works while **EPS fills groups** is on. No policy uses these groups yet, and no policy changes. Entra Policy Suite makes no group by itself: a group is created only when a person clicks.

The table shows the group, its step, its EPS group, the members of both, the check and what uses it. Under **Columns** you can also show and filter on whether the EPS group is made, the verify result, linked or not, moved and rule.

Building twins runs in the job that runs operators' targeting changes: while the setting **Run the operators' switch, roll back and Intune link requests** is off, the plan says so and nothing is sent. A SuperAdmin switches it on in **Settings**.

## Use EPS groups or Entra dynamic groups

Every Conditional Access policy and every Intune object has **Use EPS groups ...** and **Use Entra dynamic groups ...** in its **Actions** menu. Each works on that one policy or object.

- **Use EPS groups ...** replaces each Entra dynamic group in it with its EPS group: the Assigned twin of the same definition, which Entra Policy Suite fills. A missing EPS group is made and its members verified first.
- To undo a switch, use **Roll back to the groups before ...** in the policy's **Actions** menu on **Conditional Access > Policies** (Intune: **Roll back the last change ...** in the object's **Actions** menu). With Groups set to Entra dynamic, **Use Entra dynamic groups ...** puts the Entra dynamic groups back. When a Dynamic group is paused, **Resume it now** comes first.
- People added by hand make the EPS group differ from the Entra dynamic group. **Use EPS groups ...** names them, and you accept exactly these people in the same dialog; the accept is recorded with your name. Someone added later needs a new accept, and any other difference still stops the switch. The way back to the Entra dynamic groups stops while people added by hand would lose the policy. It names them and gives the two ways: take them out in **Pilot members ...**, or give them the Pilot tag.
- People added by hand to the EPS group of an **Exclude** are never accepted: after the switch the policy would no longer apply to them. The policy is left out, with their names. A SuperAdmin takes them out on **EPS-assigned groups > Groups** first, or gives them the tag that brings them into the Entra dynamic group. If they are the only members, the group is never emptied: then use the tag.
- You see the plan and confirm once. The policy is backed up, switched and read back. A Conditional Access policy is checked so that your break-glass accounts are never locked out. An Intune assignment is written under its own write grant, as with any change of targeting.
- An action that cannot run yet is shown greyed, with what it needs. A SuperAdmin who is a Manager of the package makes the change.

A Conditional Access policy's page has a **Targeting** card: its Include and Exclude groups, who fills each (Entra or EPS), the members, the number expected and the gap. The policy list has a **Groups** column (**EPS groups**, **Entra dynamic** or **mixed**) that filters.

## Intune assignments

**Intune > Assignments** is where you decide who gets each Intune policy and app:

1. Make the policy in Intune.
2. Tick it here.
3. **Assign to a group**: choose the EPS group that gets it. You see the result before anything changes.

Microsoft's own enrollment defaults apply to everybody and cannot be assigned to a group. They are not listed; a line below the table says how many there are.

## Intune stages

**Intune > Assignments** has an **Actions** menu on each Intune object:

- **Move to Pilot 1 ...**, **Move to Pilot 2 ...**, **Move to Pilot 3 ...** and **Move to Production ...** - a stage move keeps the intent and the assignment filter of the groups it replaces. It refuses when they differ, or when the move would uninstall. For Production you pick the Production group; only the pilot groups are removed.
- **Use EPS groups ...** and **Use Entra dynamic groups ...** - as above.
- **Unassign ...** - tick the groups to unassign. Removing the last include group needs **Remove all assignments** ticked.
- **Roll back the last change ...** - puts the object's last change back.

The **Assigned** filter shows the objects not assigned, assigned to EPS groups or assigned to Entra dynamic groups. Every tile on the page is a filter of the table.

## Definitions and the configurator

**EPS-assigned groups > Definitions** lists the definitions of a package: what each group is for, its target (users, devices or both), its role (include or exclude), its stage, its group types and the groups it already has. A Manager of the package (with the Admin role) can make a **New definition**, **Edit**, **Duplicate** or **Remove** one. A definition is removed only while it has no group; a shipped definition you change stays your edit through every update.

The configurator is the form behind New, Edit and Duplicate:

- **The dimensions.** Each dimension of the package (for example persona, operating system, tier or language) is a row. Pick its value; the value becomes part of the group name.
- **A condition per dimension.** Where a dimension reads an attribute, choose its condition - equals, does not equal, starts with, contains, is one of, or matches - and its values, comma separated. Left empty, the dimension reads its value as shipped.
- **Shown live.** While you edit, the page shows the group name for each group type, the Entra dynamic rule (with its length against Entra's limit of 3,072 characters) and the number of members Entra Policy Suite expects, with a few names as examples.

Saving a definition changes nothing in your tenant. A definition that already has groups keeps the parts of its name; use **Duplicate** for a new one.

## Create groups

From a definition you create its **Dynamic** group, its **Assigned** group, or both. A Dynamic group without an Assigned twin offers **Create Assigned twin**, and an Assigned group without a Dynamic twin offers **Create Dynamic twin**.

- **Preview first.** The preview names each group that will be created, its rule and the expected members by name. Nothing is created before you send it, under the red **Changes your tenant** banner.
- **Who may create.** A SuperAdmin, or a Manager of the package when the package allows it: **Creating groups** in the package's settings (off by default, set by a SuperAdmin). An exclude group or a break-glass group is created only by a SuperAdmin.
- **Who fills the group.** Entra fills a Dynamic group from its rule; in a large tenant this can take up to a day. Entra Policy Suite fills an Assigned group itself, from its own evaluation of the same definition, while **EPS fills groups** is on (see below). While it is off, Entra dynamic rules fill your groups and Entra Policy Suite only shows the changes it would make.
- **Switched on first.** Creating groups runs only while the targeting requests are switched on in the settings. When they are off, the bar under the page title says so and links to the setting.

The engine checks the preview again before it creates anything, never creates a group whose name is already in your tenant, and reads each new group back.

### The Groups page of Conditional Access and Intune

**Conditional Access > Groups** and **Intune > Groups** list the groups your installation uses, as the type you chose (EPS-assigned or Entra dynamic), under the name each has or will get - also before it is created.

- **1. Administrative units** (Conditional Access). The units hold your target, pilot and exclude groups. Create them first: each new group then goes into its unit. If a unit is missing when you create groups, the same window offers to create it first. A deployment does not wait for the units.
- **2. Groups.** Each group has a light with a word. **Ready** (green): it has exactly the people who should be in it. **Filling** or **Differs** (yellow): people are missing or extra - click to see who. **Check it** (red): the wrong type or rule, or several groups with one name. **Filled by hand** (gray): a person decides who is in it. An empty exclusion group says **Empty** (yellow). **Missing** or **Not read yet** (gray). A group with more than 5,000 members says **Too large to compare by person** and shows the two counts (gray). A group with your own rule is compared with that rule.
- **Create.** **Create** on a row, **Create selected (N)**, or **Create the N missing groups**. You see what is made first. A SuperAdmin creates the Conditional Access groups.
- **Compared with your older groups.** When your tenant has groups with older names for the same purpose, each row shows how many members the older group has and the difference. Click the difference for the names, with **Export CSV** and **Export Excel**.
- **Other groups.** Groups of the other type and groups with other names are listed apart at the bottom, with what uses them. The ones your policies still use keep their actions and show when their rule differs. Before you choose who fills the groups, your groups are the main list.
- **Actions** on a row: members, **Edit rule** and **Set rule** for an Entra dynamic group, **Place in its unit**, **Check**, **Copy id** and more. The break-glass and registration groups are always Entra dynamic.
## Change targeting from a policy

On **Conditional Access > Policies**, a policy's **Actions** menu has **Change targeting ...** when one of its groups has a twin. It moves one slot from the Dynamic group to its Assigned twin, or back, after a preview of who gains or loses the policy. A SuperAdmin who is a Manager of the Conditional Access package makes the change. To move all of a policy's groups at once, use **Use EPS groups ...** or **Use Entra dynamic groups ...**.

## EPS fills groups
One switch decides who fills the Assigned targeting groups, for every package: **EPS fills groups** (**EPS-assigned groups > Groups > Package settings**, a SuperAdmin's).

- **Off (the default).** Entra dynamic rules fill your groups. Entra Policy Suite still works out the members each group should have and shows the changes it would make, but writes nothing.
- **On.** Entra Policy Suite writes the members of the Assigned groups, on schedule, under one guard set for every group it fills: only a change that does not heal by itself waits for a review (a mass removal from a group a policy uses, a run that would empty such a group, and every change to the break-glass group); additions and first fills are written, journaled and can be undone (Package settings: **Hold the first fill of a group for a review**, off by default); a group that no policy or Intune assignment uses is filled without any stop (a group counts as used when a Conditional Access policy or an Intune assignment includes or excludes it, a switch or link to it was asked in the last 2 days, it is role-assignable, an SSPR group, or a member of another group - and every group counts as used while the last Conditional Access or Intune read failed or is older than 24 hours. Not seen as a use: authentication-method policy targets and app or license assignments - give such a group a policy link, or keep this review on), a group is never emptied or written from an incomplete read, and break-glass accounts are never taken out of an exclusion or put into a broad group. A SuperAdmin can undo the membership changes of one run from its run page.
- **A person or device that is gone.** When someone who should join a group was deleted in Entra, the run skips them and goes on; its log says who. Any other member change that fails is named in the log with the reason Entra gave, and a failed run shows the first one.

The kill switches stop every membership write at once, whatever this switch says.

## Package settings

**EPS-assigned groups > Groups > Package settings** starts with the one switch **EPS fills groups** (On or Off, for every package) and its button, then **Held changes** (each, or several ticked at once, can be let through once after one preview), then one row per package with its **Settings** (the stops, the group types allowed, **Creating groups**; the name prefixes and this tenant's name parts under **Advanced naming**) and its **People** (who manages the package).

## Custom packages (Pro)

With Pro, a SuperAdmin makes your own packages for other purposes on the same dimensions under **EPS-assigned groups > Definitions > Custom packages**: **New custom package**, **Edit package** and **Remove package**. A custom package has an id, a name, a purpose, a name prefix, a naming template, the dimensions it uses and their order in the name, the group types it allows and its people. Every name Entra Policy Suite builds uses the underscore (`_`): a dash is refused in the prefix and the template. A package is removed only while it has no group and no definition; nothing in the tenant changes.

## Other pages

- **Why is it in scope?** - why a user or device is in a group, and which policies reach it.
- **Reports** - pilot, guidance gaps, wrong targeting, break-glass, unassigned and coverage gaps. Each report has **Export CSV**, **Export Excel** and **Mail this** (see [Alerts and reports](alerts-and-reports)).
- **Dimensions** - what each dimension reads and its values.
- **Not linked - can be deleted** - groups whose name follows no package and that no Conditional Access policy or Intune assignment uses. A SuperAdmin ticks them and uses **Delete selected ...** (the plan and the typed confirmation). Each group is saved first and **Deleted groups** has **Restore ...** for 30 days.
- A group whose name follows no package but that a policy or an Intune assignment uses is **managed by its use**: it keeps its name, its package comes from its name prefix and its role from the use. **Rename to the standard name ...** is an optional SuperAdmin action; the group keeps its object id, so no policy changes.
- Any number of groups can be ticked for an action. The plan is worked out 50 groups at a time and shown as one plan; the change is sent in parts of 50 with a progress line.

The naming of the groups is described under **Targeting naming** in [What Entra Policy Suite does](overview).

Verified against Entra Policy Suite 2.1.114 on 2026-12-10
