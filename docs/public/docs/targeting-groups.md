# Groups

Your Conditional Access policies and Intune assignments reach people and devices through groups. A package (Conditional Access, Intune, or a custom package with Pro) holds the groups you need: what each is for and who belongs in it. Entra Policy Suite creates them, keeps them filled, and shows when one is not right.

**Groups** in the menu is one page. Pick **Conditional Access** or **Intune** at the top. The page follows your role in the package (Viewer, Operator or Manager), and the app checks every call again.

## The Groups page

**1. Who fills the groups.** One choice for the whole package, saved by a SuperAdmin:

- **Entra dynamic** - Microsoft Entra fills them by a rule. In a large tenant this can take up to a day.
- **EPS-assigned** - Entra Policy Suite fills them from the tags.

Conditional Access and Intune each have their own choice. The password reset registration group follows the choice like every other group. A policy keeps the group it uses until you switch it. Under EPS-assigned the break-glass groups are EPS-assigned too, filled only from your break-glass list (the Break-glass accounts step of Get Started): a member added or removed by hand is put back on the next run, and an alert goes out.

**2. Groups.** The complete list of the package, also the groups that are not there yet. The Conditional Access package has 50 groups. Each group shows what it is for, its state, its members now and expected, and which policies or Intune objects use it. **Create the missing groups** makes all the missing ones in one go; a new group may be empty. For Conditional Access the administrative units they belong in are made first, in the same click. When a new version adds groups, the page names them.

**Groups per policy** at the end of the list holds the pilot and exclusion group of each policy, counted apart from the groups for people; **Groups from before** holds groups with an older name.

**Names of a policy's groups.** The name says first who the group is for, then the policy number: `EPS_Entra_CA_BreakGlassAccounts_CA095_Pilot_Assigned`. Groups that were made with the policy number first keep working. The page shows them once with **See the new names**: the list of old and new names and one button, **Rename**. A SuperAdmin starts it; nothing is renamed by itself. The groups keep their members, and the policies still work, because a policy uses the group's id and not its name. The earlier names can be put back from **Groups per policy**. Groups with an older name and groups somebody else made are not renamed.

**3. Members.** One line says how many groups have the right members and names the others. You never have to read the groups: the page reads what is older than 10 minutes by itself.

Click the name of a group to see its members, its rule and what uses it. There you also **Change members** of a group that people fill by hand, or **Delete the group ...** when nothing uses it.

### The two groups for non-managed users have new names

In version 2.1.133 the two groups for non-managed users got the names the policy templates use. Each has an Entra dynamic group (the name ends with `-Dynamic`) and an EPS-assigned group (`-Assigned`).

| Old name | Name since 2.1.133 |
|---|---|
| `Entra-CA-Users-Non-Managed-All-...` | `Entra-CA-Users-NonManaged-All-...` |
| `Entra-CA-Users-Non-Managed-Req-MFA-All-...` | `Entra-CA-Users-NonManaged-Req-MFA-All-...` |

If your groups have another prefix, for example `EPS_Entra_CA_`, look for **NonManaged** in the list on this page.

Entra Policy Suite no longer manages the groups with the old names. It does not fill them, change them or delete them. A group whose name came with an import from the older scripts stays managed under its name.

Do this if your installation is from before 2.1.133:

1. Create the new groups with **Create the missing groups**.
2. Look for policies that still use a group with an old name, and move them to the new group.
3. When no policy uses the old groups any more, delete them in Microsoft Entra.

## Switch who fills the groups

Choose the other way and press **Save**. Nothing changes before a check:

1. The groups of the other kind exist. If not, create them from the same window. You can do this long before you switch.
2. Every policy (or Intune object) that uses the groups can move. The list shows its groups now and then, and how many people it reaches now and then. One that cannot move yet says why. The break-glass accounts stay excluded from every Conditional Access policy that moves.

You can close the window at any time while it prepares the list. Then you move one policy that you pick, look at it, and move the others. Each is backed up, moved and read back, one at a time, and the first one that fails stops the rest. If you close the window while policies are moved, the one being moved ends and no other starts. The page then says how many are moved. Click **Go on** in that message to continue. Later, the Groups page says that the switch is not finished, with **Go on with the switch** and the way back beside it.

The groups you leave are kept and stay filled, so you switch back the same way.

A change can end in four ways: **Done**, **Partly done** (it says what is not), **Accepted, not shown yet** (Microsoft has it; Entra Policy Suite looks again by itself) and **Failed**. When it is not certain whether a change was made, the list says so at that policy or Intune object before you move it again.

For Intune you confirm the list once. Your confirmation records the write grant for one change of each object in the list, for at most an hour. An object that changed since you opened the list is left out.

The engine also needs the right to change Intune, and the install does not give it. A Global Administrator gives it for this switch. If the window stops with **Entra Policy Suite has no right to change Intune right now**, open **Operations > Jobs > Pending changes**: the window of the waiting change shows the command. When the right is there, click **Go on**. Take the right away when the switch is done. See [A right for one change](rights-for-one-change).

## Pilot members

**Pilot members ...** shows and changes who is in a pilot. The first line says how many people are in it, and how many came by the tag and by hand. You open it from the **Targeting** card of a Conditional Access policy, or for up to 200 selected policies on **Conditional Access > Policies**.

One group can get its people in two ways at the same time:

- **From the tag** - people whose Pilot tag (`extensionAttribute8`) names the stage come in by themselves. This part is read only here; your user tagging rules set the tag.
- **Added by you** - people you pick by name, each with an optional end date. They stay until someone takes them out or the date has passed, also when the tag does not name them.

The stages add up: Pilot 2 includes Pilot 1, and Pilot 3 includes both. A person the tag brings in at a later stage is shown with the stage they join at. A person with both reasons is listed once, with both reasons.

1. Pick the people to add, with an end date when you want one, or press **Take out** on a person added by hand. A person who also has the tag shows **Keep by the tag only**: it ends your own pick, and the person stays in by the tag.
2. **Show the change** lists what is left out and why, who comes in and who goes out of each group, and whether the group is filled in another way from now on. Nothing is sent yet.
3. Confirm once. Each group is checked again, written on its own and followed to its result. A group that several policies use is written once, and the dialog names every policy that uses it.

Good to know:

- A group that holds people from the tag and people you added is set to **Keep people added by hand**. The preview says so first. Changing how a group is filled needs Manager in the package; adding people needs Operator. Both need the Admin role.
- A group filled by hand stays filled by hand. Tick **Also fill it from the Pilot tag** to use both ways; the preview names who comes in.
- A break-glass account is never added. A role-assignable group, a group with devices and an excluded group are read only here.
- A pilot group without an EPS-assigned group shows **Make the EPS-assigned group ...** first. The Entra dynamic group is never changed.

## Intune assignments

**Intune > Assignments** is where you decide who gets each Intune policy and app:

1. Make the policy in Intune.
2. Tick it here.
3. **Assign to a group**: choose the EPS-assigned group that gets it. You see the result before anything changes. Click **Apply**.
4. The change now waits. Entra Policy Suite has no standing right to change Intune, so each Intune object you picked is one change on **Operations > Jobs > Pending changes**, with the object, its kind and the group by name.
5. A Global Administrator gives the engine the right, with the command in the window **Record the Intune write grant**. A SuperAdmin then records the grant there, for each change.
6. If you recorded the grant yourself, the change runs at once. If somebody else did, click the name of your change on **Pending changes**, then **Run it now**. The assignments are backed up first, and read back after.
7. When the last change is done, the Global Administrator takes the right away again.

You need the Admin role and Manager in the Intune package to assign. Only a SuperAdmin records the grant. The steps, the messages and the commands are in [A right for one change](rights-for-one-change).

**Which right.** It depends on the kind of object, and the window names it:

- Most policies, and **platform scripts**, need `DeviceManagementConfiguration.ReadWrite.All`.
- **Remediation scripts, shell scripts and custom attribute scripts** need `DeviceManagementScripts.ReadWrite.All`. This right lets its holder run scripts on every device that Intune manages, so its grant is recorded for at most 60 minutes.
- Apps, and the policies for apps, need `DeviceManagementApps.ReadWrite.All`.
- Enrollment and Autopilot profiles need `DeviceManagementServiceConfig.ReadWrite.All`.

A change to a platform script that was prepared before version 2.1.158 needs the new right too. Open its window again for the command.

A policy set is assigned in Intune itself. It is shown here, but you cannot link a group to it.
Microsoft's own enrollment defaults apply to everybody and cannot be assigned to a group. They are not listed; a line below the table says how many there are.

## Intune stages

**Intune > Assignments** has an **Actions** menu on each Intune object:

- **Move to Pilot 1 ...**, **Move to Pilot 2 ...**, **Move to Pilot 3 ...** and **Move to Production ...** - a stage move keeps the intent and the assignment filter of the groups it replaces. It refuses when they differ, or when the move would uninstall. For Production you pick the Production group; only the pilot groups are removed.
- **Unassign ...** - tick the groups to unassign. Removing the last include group needs **Remove all assignments** ticked.
- **Roll back the last change ...** - puts the object's last change back.

Each of these is a change of its own. It waits for the right and the write grant in the same way as **Assign to a group** above.

The **Assigned** filter shows the objects that are assigned or not. Every tile on the page is a filter of the table.

## Custom packages (Pro)

With Pro, a SuperAdmin makes your own packages for other purposes on the same dimensions on **Groups**, under **Custom packages**: **New custom package**, **Edit package** and **Remove package**. A custom package has an id, a name, a purpose, a name prefix, a naming template, the dimensions it uses and their order in the name, the group types it allows and its people. Every name Entra Policy Suite builds uses the underscore (`_`): a dash is refused in the prefix and the template. A package is removed only while it has no group and no definition; nothing in the tenant changes.
