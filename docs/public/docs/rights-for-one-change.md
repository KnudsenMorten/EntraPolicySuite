# A right for one change

Some changes need a strong right in Microsoft Entra or Intune. The install does not give the engine these rights. You give the right when a change needs it, and take it away again when the change is done.

Two things are needed, and both are for one change:

- **The right** is given in Microsoft Entra ID, with a command. It stays there until somebody takes it away.
- **The write grant** is recorded in Entra Policy Suite. It says that the right may be used for this one change, for a limited time, once.

Without both, the change waits and nothing is written.

## Which changes need it

| Change | Right |
|---|---|
| Sign-in method settings: **Conditional Access > Authentication methods**, registration waves and the passkey strengths | `Policy.ReadWrite.AuthenticationMethod` |
| [Temporary Access Passes](temporary-access-pass) | `UserAuthMethod-TAP.ReadWrite.All` |
| Intune: settings catalog policies, configuration profiles, compliance and endpoint security policies, Windows update profiles and platform scripts | `DeviceManagementConfiguration.ReadWrite.All` |
| Intune: remediation scripts, shell scripts and custom attribute scripts | `DeviceManagementScripts.ReadWrite.All` |
| Intune: enrollment profiles and Autopilot profiles | `DeviceManagementServiceConfig.ReadWrite.All` |
| Intune: apps, app protection policies and app configurations | `DeviceManagementApps.ReadWrite.All` |

You do not have to remember this. The window for the change names the right it needs.

## Where a change waits

Open **Operations > Jobs > Pending changes**. A change that needs a right has the state **Held**, and **Why it waits** says that it waits for its write grant. For Intune, the line names the object, its kind and the group.

A SuperAdmin sees a button on the line: **Record the Intune write grant**, or **Record the sign-in methods write grant**. It opens the window with the commands.

## For the Global Administrator: give the right

A Privileged Role Administrator can do this too. You also need to be able to read the Azure resource group of Entra Policy Suite. Use PowerShell 7.2 or later, or Azure Cloud Shell.

1. Ask the SuperAdmin for the first command in the window. It has your installation's values in it. It downloads `Grant-EpsEnginePermissions.ps1` and runs it for the one right the change needs.
2. Read which right it names, and ask what the change is for.
3. Run the command and sign in in the browser. It prints the version of the script it downloaded and what it did.

| The script says | What it means |
|---|---|
| **granted** | The engine has the right. It can take about 30 minutes before the engine can use it. |
| **already there** | The engine holds the right already. Go on with recording the grant. |
| **This script does not know the right ...** | Nothing was changed. The script is too old: download it again from the same address. |
| **refused** | The reason is on the same line, often a missing role. Nothing was given for that right. |

Add `-WhatIf` to the command to see the plan without changing anything.

## For the SuperAdmin: record the grant

Do this after the right is given. You need to be a Manager of the Intune package when people are named in it (**Administration > People & roles > Package access**).

1. Open the window from **Pending changes**.
2. Set **Valid for**. The window suggests 120 minutes, and you can choose from 5 to 240.
3. Click **Record the grant** and confirm.

For `DeviceManagementScripts.ReadWrite.All` the window suggests 60 minutes, and 60 is the most. The window says why: **This right lets its holder run scripts on every device that Intune manages. Remove it as soon as the change is done.**

A change that needs more than one right, such as the Intune baseline, needs one grant for each. Open the window again after the first.

What happens next depends on who asked for the change:

- **You asked for it yourself.** The change runs at once when you record the grant.
- **Somebody else asked for it.** That person runs the change. For Intune: click the name of the change on **Pending changes**, then **Run it now**. For sign-in method settings: **Run it now** is on **Administration > People & roles > Package access**.
- **It is a Temporary Access Pass.** The person who asked makes the passes on the page where they were prepared.

If the result says **needs delegation** and that the right is not there yet, nothing is wrong: wait, and run the change again. If the time of the grant runs out, the change is kept. Record the grant again.

A grant is used up by one run, also when that run fails or is refused.

## Take the right away

Do this as soon as the change is done, also when it failed or was cancelled. Entra Policy Suite never takes the right away by itself.

A Global Administrator or Privileged Role Administrator runs the second command in the window. It is the same script, with `-Remove`. When the change has ended, the command is also at the end of its result on **Pending changes**.

If several changes need the same right, take it away after the last one.

## A right is left behind

When the engine still holds a right that was given for one change, and no change that waits or runs has a valid grant for it, Entra Policy Suite shows it:

- **Pending changes** shows at the top: **A right is left behind**, with the name of the right, when it was first seen, when it was last read, and the command that removes it.
- **Home** says **1 right is left behind**, with a link to Pending changes.

You also see this when the right was given but the grant was never recorded, or when the grant ran out while the change still waits.

What to do: if the change still has to run, record the grant again. If not, a Global Administrator or Privileged Role Administrator runs the command. The line goes away when the engine reads its rights the next time. While such a right is there, that is normally within about an hour.

If the engine cannot read its rights, the page keeps the last answer, with the time of that read.

## Held from before

An installation made before version 2.1.156 has the right `Policy.ReadWrite.AuthenticationMethod` from its install, and keeps it. Pending changes then says: **held from before**. There is nothing to do, it is not shown as left behind, and the window asks for no command. You still record the grant for each change.

If you take that right away, it is from then on a right for one change, as on a newer installation.

## What is recorded

The audit trail has who recorded a grant and for which change. Microsoft Entra's own audit log has who gave the right and who took it away. See [Access and audit](access-and-audit).

Verified against Entra Policy Suite 2.1.159 on 2026-12-19
